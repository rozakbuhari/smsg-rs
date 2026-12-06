use crate::cdr::{CdrEvent, CdrEventKind, CdrPipeline, format_status_code};
use crate::cluster_ha::ClusterEsmeRouter;
use crate::config::EngineConfig;
use crate::dlr::{
    dispatch_dlr_receipt, dispatch_level1_dlr, emit_dlr_cdr, handle_inbound_dlr, is_inbound_dlr,
};
use crate::interceptor::InterceptorClient;
use crate::mo::handle_inbound_mo;
use crate::privacy::redact_content;
use chrono::{Duration as ChronoDuration, Utc};
use compact_str::CompactString;
use parking_lot::RwLock;
use smsg_core::{Cid, DlrMsgIdBase, Money, SmppClientConfig, TraceContext};
use smsg_router::{GatewaySnapshot, SnapshotStore};
use smsg_smpp::{
    CommandStatus, PduBody, SmppClientError, SmppClientHandle, SmppClientSession, SmppClientState,
    SmppClientStats, SmppServerRegistry, SubmitSm, Tlv, tlv_tag,
};
use smsg_sms::{MoReassembler, normalize_smsc_id};
use smsg_store::traits::ArrivalSignal;
use smsg_store::{
    AnyDlrStore, AnyLedger, AnyMessageLog, BillingEvent, DlrCdrMeta, DlrKey, DlrRegistration,
    DlrStore, EgressDisposition, EgressOutcome, LeasedPart, Ledger, MessageLog, MtPart,
    PartitionKey,
};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::{Notify, Semaphore};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{Instrument, debug, info, info_span, warn};

/// Returns Jasmin's `submit_error_retrial` policy `(max_retries, delay_secs)` for an SMPP status code.
///
/// - `ESME_RSYSERR` (`0x08`): 2 retries, 30s delay
/// - `ESME_RTHROTTLED` (`0x58`): 20 retries, 30s delay
/// - `ESME_RMSGQFUL` (`0x14`): 2 retries, 180s delay
/// - `ESME_RINVSCHED` (`0x61`): 2 retries, 300s delay
pub fn submit_error_retrial_policy(status: CommandStatus) -> Option<(u32, u64)> {
    match status.as_u32() {
        0x0000_0008 => Some((2, 30)),  // ESME_RSYSERR
        0x0000_0058 => Some((20, 30)), // ESME_RTHROTTLED
        0x0000_0014 => Some((2, 180)), // ESME_RMSGQFUL
        0x0000_0061 => Some((2, 300)), // ESME_RINVSCHED
        _ => None,
    }
}

struct ConnectorPool {
    config: SmppClientConfig,
    handles: Vec<SmppClientHandle>,
    notify: Arc<Notify>,
    cancel: CancellationToken,
    tasks: Vec<JoinHandle<()>>,
}

struct ConnectorSlot {
    handle: SmppClientHandle,
    notify: Arc<Notify>,
    cancel: CancellationToken,
    tasks: Vec<JoinHandle<()>>,
}

type ClusterBoundChecker = Arc<dyn Fn(&Cid) -> bool + Send + Sync>;

/// Manages upstream SMPP client bind pools, live bind health, egress lease workers,
/// and inbound DLR/MO routing tasks.
pub struct ConnectorManager {
    pools: RwLock<HashMap<Cid, ConnectorPool>>,
    slots: RwLock<HashMap<(Cid, u16), ConnectorSlot>>,
    cluster_bound_checker: RwLock<Option<ClusterBoundChecker>>,
    cluster_esme_router: RwLock<Option<Arc<ClusterEsmeRouter>>>,
    snapshots: Arc<SnapshotStore>,
    message_log: Arc<AnyMessageLog>,
    dlr_store: Arc<AnyDlrStore>,
    ledger: Arc<AnyLedger>,
    smpp_registry: Arc<SmppServerRegistry>,
    interceptor_client: Arc<InterceptorClient>,
    mo_reassembler: Arc<MoReassembler>,
    cdr: Arc<CdrPipeline>,
    engine_config: EngineConfig,
}

impl ConnectorManager {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        snapshots: Arc<SnapshotStore>,
        message_log: Arc<AnyMessageLog>,
        dlr_store: Arc<AnyDlrStore>,
        ledger: Arc<AnyLedger>,
        smpp_registry: Arc<SmppServerRegistry>,
        interceptor_client: Arc<InterceptorClient>,
        mo_reassembler: Arc<MoReassembler>,
        cdr: Arc<CdrPipeline>,
        engine_config: EngineConfig,
    ) -> Self {
        Self {
            pools: RwLock::new(HashMap::new()),
            slots: RwLock::new(HashMap::new()),
            cluster_bound_checker: RwLock::new(None),
            cluster_esme_router: RwLock::new(None),
            snapshots,
            message_log,
            dlr_store,
            ledger,
            smpp_registry,
            interceptor_client,
            mo_reassembler,
            cdr,
            engine_config,
        }
    }

    /// Attaches a cluster-wide lease health predicate so [`Self::is_bound`] returns `true`
    /// when `cid` is bound locally OR held by another live cluster node.
    pub fn set_cluster_bound_checker(&self, checker: ClusterBoundChecker) {
        *self.cluster_bound_checker.write() = Some(checker);
    }

    /// Attaches a [`ClusterEsmeRouter`] so inbound DLRs and MOs can route across cluster nodes.
    pub fn set_cluster_esme_router(&self, router: Arc<ClusterEsmeRouter>) {
        *self.cluster_esme_router.write() = Some(router);
    }

    /// Returns `true` if at least one bind in connector `cid`'s pool or leased slots is
    /// currently bound locally, OR if `cid` is held by another live cluster node.
    pub fn is_bound(&self, cid: &Cid) -> bool {
        if let Some(pool) = self.pools.read().get(cid)
            && pool.handles.iter().any(|h| h.state().is_bound())
        {
            return true;
        }
        if self
            .slots
            .read()
            .iter()
            .any(|((c, _), s)| c == cid && s.handle.state().is_bound())
        {
            return true;
        }
        self.cluster_bound_checker
            .read()
            .as_ref()
            .is_some_and(|checker| checker(cid))
    }

    /// Returns `true` if at least one bind in connector `cid`'s pool or leased slots can submit MT PDUs.
    pub fn can_submit(&self, cid: &Cid) -> bool {
        if let Some(pool) = self.pools.read().get(cid)
            && pool.handles.iter().any(|h| h.state().can_submit())
        {
            return true;
        }
        self.slots
            .read()
            .iter()
            .any(|((c, _), s)| c == cid && s.handle.state().can_submit())
    }

    /// Returns the live `SmppClientStats` handles for all binds of connector `cid`.
    pub fn connector_stats(&self, cid: &Cid) -> Vec<Arc<SmppClientStats>> {
        let mut out: Vec<Arc<SmppClientStats>> = self
            .pools
            .read()
            .get(cid)
            .map(|p| p.handles.iter().map(|h| h.stats().clone()).collect())
            .unwrap_or_default();
        for ((c, _), s) in self.slots.read().iter() {
            if c == cid {
                out.push(s.handle.stats().clone());
            }
        }
        out
    }

    /// Returns the current bind states for all managed connectors.
    pub fn list_connector_states(&self) -> Vec<(Cid, Vec<SmppClientState>)> {
        let mut grouped: HashMap<Cid, Vec<SmppClientState>> = HashMap::new();
        for (cid, pool) in self.pools.read().iter() {
            grouped
                .entry(cid.clone())
                .or_default()
                .extend(pool.handles.iter().map(SmppClientHandle::state));
        }
        for ((cid, _), slot) in self.slots.read().iter() {
            grouped
                .entry(cid.clone())
                .or_default()
                .push(slot.handle.state());
        }
        grouped.into_iter().collect()
    }

    /// Wakes the egress worker(s) for `cid` immediately after new MT parts are appended.
    pub fn notify_egress(&self, cid: &Cid) {
        if let Some(pool) = self.pools.read().get(cid) {
            pool.notify.notify_one();
        }
        for ((c, _), slot) in self.slots.read().iter() {
            if c == cid {
                slot.notify.notify_one();
            }
        }
    }

    /// Starts (or restarts) an upstream SMPP connector pool with `cfg.binds.max(1)` binds.
    pub async fn start_connector(&self, cfg: SmppClientConfig) {
        let cid = cfg.cid.clone();
        self.stop_connector(&cid).await;

        let bind_count = (cfg.binds as usize).max(1);
        let cancel = CancellationToken::new();
        let notify = Arc::new(Notify::new());
        let rr_cursor = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::with_capacity(bind_count);
        let mut tasks = Vec::with_capacity(bind_count * 2 + 1);

        let esme_router = self.cluster_esme_router.read().clone();

        for bind_idx in 0..bind_count {
            let (handle, mut inbound_rx, session_join) =
                SmppClientSession::spawn(cfg.clone(), 1024);
            handles.push(handle);
            tasks.push(session_join);

            // Spawn inbound DLR/MO dispatcher for this bind.
            let cid_in = cid.clone();
            let dlr_base = cfg.dlr_msgid_base;
            let dlr_store = self.dlr_store.clone();
            let smpp_registry = self.smpp_registry.clone();
            let snapshots = self.snapshots.clone();
            let interceptor_client = self.interceptor_client.clone();
            let mo_reassembler = self.mo_reassembler.clone();
            let router_in = esme_router.clone();
            let cdr_in = self.cdr.clone();
            let engine_cfg = self.engine_config.clone();
            let in_cancel = cancel.clone();

            let inbound_task = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = in_cancel.cancelled() => break,
                        maybe_pdu = inbound_rx.recv() => {
                            let Some(inbound) = maybe_pdu else {
                                break;
                            };
                            if is_inbound_dlr(&inbound) {
                                handle_inbound_dlr(
                                    &cid_in,
                                    dlr_base,
                                    &inbound,
                                    &dlr_store,
                                    &smpp_registry,
                                    router_in.as_ref(),
                                    &cdr_in,
                                    &engine_cfg,
                                ).await;
                            } else {
                                handle_inbound_mo(
                                    &cid_in,
                                    inbound,
                                    &snapshots,
                                    &interceptor_client,
                                    &mo_reassembler,
                                    &smpp_registry,
                                    router_in.as_ref(),
                                    &cdr_in,
                                    &engine_cfg,
                                ).await;
                            }
                        }
                    }
                }
                debug!(cid = %cid_in, bind_idx, "inbound DLR/MO task stopped");
            });
            tasks.push(inbound_task);
        }

        // Spawn connector egress worker task.
        let worker_handles = handles.clone();
        let worker_cfg = cfg.clone();
        let worker_rr = rr_cursor.clone();
        let worker_notify = notify.clone();
        let worker_cancel = cancel.clone();
        let message_log = self.message_log.clone();
        let dlr_store = self.dlr_store.clone();
        let ledger = self.ledger.clone();
        let smpp_registry = self.smpp_registry.clone();
        let router_egress = esme_router;
        let cdr_egress = self.cdr.clone();
        let engine_cfg = self.engine_config.clone();

        let egress_task = tokio::spawn(async move {
            run_connector_egress_worker(
                worker_cfg,
                worker_handles,
                worker_rr,
                worker_notify,
                worker_cancel,
                message_log,
                dlr_store,
                ledger,
                smpp_registry,
                router_egress,
                cdr_egress,
                engine_cfg,
            )
            .await;
        });
        tasks.push(egress_task);

        info!(cid = %cid, binds = bind_count, "started SMPP connector pool");
        self.pools.write().insert(
            cid,
            ConnectorPool {
                config: cfg,
                handles,
                notify,
                cancel,
                tasks,
            },
        );
    }

    /// Gracefully unbinds and stops connector `cid` if running.
    pub async fn stop_connector(&self, cid: &Cid) {
        let removed = self.pools.write().remove(cid);
        let Some(pool) = removed else {
            return;
        };

        for h in &pool.handles {
            h.unbind().await;
            h.shutdown();
        }
        pool.cancel.cancel();
        pool.notify.notify_waiters();

        for task in pool.tasks {
            let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
        }
        let has_remaining =
            self.slots.read().keys().any(|(c, _)| c == cid) || self.pools.read().contains_key(cid);
        if !has_remaining {
            self.message_log.release_connector(cid).await;
        }
        info!(cid = %cid, "stopped SMPP connector pool");
    }

    /// Reconciles active connector pools against a newly loaded [`GatewaySnapshot`].
    pub async fn reconcile(&self, snapshot: &GatewaySnapshot) {
        let existing: Vec<(Cid, SmppClientConfig)> = {
            let guard = self.pools.read();
            guard
                .iter()
                .map(|(cid, pool)| (cid.clone(), pool.config.clone()))
                .collect()
        };

        // Stop removed or disabled connectors.
        for (cid, _) in &existing {
            match snapshot.smpp_connectors.get(cid) {
                Some(cfg) if cfg.enabled => {}
                _ => self.stop_connector(cid).await,
            }
        }

        // Start new/enabled connectors or restart modified ones.
        for (cid, cfg) in &snapshot.smpp_connectors {
            if !cfg.enabled {
                continue;
            }
            let needs_start = match existing.iter().find(|(c, _)| c == cid) {
                Some((_, old_cfg)) => old_cfg != cfg,
                None => true,
            };
            if needs_start {
                self.start_connector(cfg.clone()).await;
            }
        }
    }

    /// Starts (or restarts) a single leased bind slot `(cid, slot)` for Cluster Mode,
    /// spawning one `SmppClientSession`, its inbound DLR/MO dispatcher, and an egress worker.
    pub async fn start_connector_slot(&self, cfg: SmppClientConfig, slot: u16) {
        let cid = cfg.cid.clone();
        self.stop_connector_slot(&cid, slot).await;

        let cancel = CancellationToken::new();
        let notify = Arc::new(Notify::new());
        let rr_cursor = Arc::new(AtomicUsize::new(0));
        let esme_router = self.cluster_esme_router.read().clone();

        let (handle, mut inbound_rx, session_join) = SmppClientSession::spawn(cfg.clone(), 1024);
        let mut tasks = Vec::with_capacity(3);
        tasks.push(session_join);

        // Inbound DLR/MO dispatcher for this leased slot.
        let cid_in = cid.clone();
        let dlr_base = cfg.dlr_msgid_base;
        let dlr_store = self.dlr_store.clone();
        let smpp_registry = self.smpp_registry.clone();
        let snapshots = self.snapshots.clone();
        let interceptor_client = self.interceptor_client.clone();
        let mo_reassembler = self.mo_reassembler.clone();
        let router_in = esme_router.clone();
        let cdr_in = self.cdr.clone();
        let engine_cfg = self.engine_config.clone();
        let in_cancel = cancel.clone();

        let inbound_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = in_cancel.cancelled() => break,
                    maybe_pdu = inbound_rx.recv() => {
                        let Some(inbound) = maybe_pdu else {
                            break;
                        };
                        if is_inbound_dlr(&inbound) {
                            handle_inbound_dlr(
                                &cid_in,
                                dlr_base,
                                &inbound,
                                &dlr_store,
                                &smpp_registry,
                                router_in.as_ref(),
                                &cdr_in,
                                &engine_cfg,
                            ).await;
                        } else {
                            handle_inbound_mo(
                                &cid_in,
                                inbound,
                                &snapshots,
                                &interceptor_client,
                                &mo_reassembler,
                                &smpp_registry,
                                router_in.as_ref(),
                                &cdr_in,
                                &engine_cfg,
                            ).await;
                        }
                    }
                }
            }
            debug!(cid = %cid_in, slot, "cluster slot inbound DLR/MO task stopped");
        });
        tasks.push(inbound_task);

        // Egress worker task for this leased slot.
        let worker_handles = vec![handle.clone()];
        let worker_cfg = cfg.clone();
        let worker_notify = notify.clone();
        let worker_cancel = cancel.clone();
        let message_log = self.message_log.clone();
        let dlr_store = self.dlr_store.clone();
        let ledger = self.ledger.clone();
        let smpp_registry = self.smpp_registry.clone();
        let cdr_egress = self.cdr.clone();
        let engine_cfg = self.engine_config.clone();

        let egress_task = tokio::spawn(async move {
            run_connector_egress_worker(
                worker_cfg,
                worker_handles,
                rr_cursor,
                worker_notify,
                worker_cancel,
                message_log,
                dlr_store,
                ledger,
                smpp_registry,
                esme_router,
                cdr_egress,
                engine_cfg,
            )
            .await;
        });
        tasks.push(egress_task);

        info!(cid = %cid, slot, "started cluster SMPP connector slot");
        self.slots.write().insert(
            (cid, slot),
            ConnectorSlot {
                handle,
                notify,
                cancel,
                tasks,
            },
        );
    }

    /// Gracefully unbinds and closes ONLY the specified `(cid, slot)` session and stops its
    /// egress and inbound tasks.
    pub async fn stop_connector_slot(&self, cid: &Cid, slot: u16) {
        let removed = self.slots.write().remove(&(cid.clone(), slot));
        let Some(entry) = removed else {
            return;
        };

        entry.handle.unbind().await;
        entry.handle.shutdown();
        entry.cancel.cancel();
        entry.notify.notify_waiters();

        for task in entry.tasks {
            let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
        }
        let has_remaining =
            self.slots.read().keys().any(|(c, _)| c == cid) || self.pools.read().contains_key(cid);
        if !has_remaining {
            self.message_log.release_connector(cid).await;
        }
        info!(cid = %cid, slot, "stopped cluster SMPP connector slot");
    }

    /// Stops all active connector pools and leased cluster slots cleanly.
    pub async fn shutdown_all(&self) {
        let cids: Vec<Cid> = self.pools.read().keys().cloned().collect();
        for cid in cids {
            self.stop_connector(&cid).await;
        }
        let slot_keys: Vec<(Cid, u16)> = self.slots.read().keys().cloned().collect();
        for (cid, slot) in slot_keys {
            self.stop_connector_slot(&cid, slot).await;
        }
    }

    /// Synchronously aborts all active connector pools and leased slots without graceful unbind
    /// (used on `GatewayEngine::drop` to prevent orphaned tasks/sockets on abrupt teardown).
    pub fn abort_all_sync(&self) {
        for (_, pool) in self.pools.write().drain() {
            for h in &pool.handles {
                h.shutdown();
            }
            pool.cancel.cancel();
            pool.notify.notify_waiters();
            for task in pool.tasks {
                task.abort();
            }
        }
        for (_, slot) in self.slots.write().drain() {
            slot.handle.shutdown();
            slot.cancel.cancel();
            slot.notify.notify_waiters();
            for task in slot.tasks {
                task.abort();
            }
        }
        self.message_log.abort_streams_sync();
    }
}

struct EgressWorkerCtx {
    cfg: SmppClientConfig,
    handles: Vec<SmppClientHandle>,
    rr_cursor: Arc<AtomicUsize>,
    message_log: Arc<AnyMessageLog>,
    dlr_store: Arc<AnyDlrStore>,
    ledger: Arc<AnyLedger>,
    smpp_registry: Arc<SmppServerRegistry>,
    cluster_esme_router: Option<Arc<ClusterEsmeRouter>>,
    cdr: Arc<CdrPipeline>,
    engine_cfg: EngineConfig,
}

#[allow(clippy::too_many_arguments)]
async fn run_connector_egress_worker(
    cfg: SmppClientConfig,
    handles: Vec<SmppClientHandle>,
    rr_cursor: Arc<AtomicUsize>,
    notify: Arc<Notify>,
    cancel: CancellationToken,
    message_log: Arc<AnyMessageLog>,
    dlr_store: Arc<AnyDlrStore>,
    ledger: Arc<AnyLedger>,
    smpp_registry: Arc<SmppServerRegistry>,
    cluster_esme_router: Option<Arc<ClusterEsmeRouter>>,
    cdr: Arc<CdrPipeline>,
    engine_cfg: EngineConfig,
) {
    let total_window = ((cfg.max_window as usize).max(1)) * handles.len().max(1);
    let window_sem = Arc::new(Semaphore::new(total_window));
    let lease_ttl = Duration::from_secs(cfg.response_timeout_secs.max(30) + 30);
    let cid = cfg.cid.clone();
    let arrival_signal = message_log.arrival_signal(&cid);
    let partition_keys = [
        PartitionKey::new(cid.clone(), 3),
        PartitionKey::new(cid.clone(), 2),
        PartitionKey::new(cid.clone(), 1),
        PartitionKey::new(cid.clone(), 0),
    ];

    let ctx = Arc::new(EgressWorkerCtx {
        cfg,
        handles,
        rr_cursor,
        message_log,
        dlr_store,
        ledger,
        smpp_registry,
        cluster_esme_router,
        cdr,
        engine_cfg,
    });

    loop {
        if cancel.is_cancelled() {
            break;
        }

        let available = window_sem.available_permits();
        if available == 0 {
            let permit = tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                res = window_sem.acquire() => match res {
                    Ok(p) => p,
                    Err(_) => break,
                },
            };
            drop(permit);
            continue;
        }

        let arrival_seen = arrival_signal.as_ref().map(ArrivalSignal::snapshot);
        let mut leased_any = false;
        let mut remaining = available;

        // Lease highest priority first (3 -> 2 -> 1 -> 0).
        for key in &partition_keys {
            if remaining == 0 {
                break;
            }
            let batch = match ctx.message_log.lease(key, remaining, lease_ttl).await {
                Ok(b) => b,
                Err(err) => {
                    warn!(cid = %cid, prio = key.priority, error = %err, "MessageLog::lease failed");
                    break;
                }
            };
            if batch.is_empty() {
                continue;
            }
            leased_any = true;
            remaining = remaining.saturating_sub(batch.len());

            for leased in batch {
                let permit = match window_sem.clone().try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => match window_sem.clone().acquire_owned().await {
                        Ok(p) => p,
                        Err(_) => break,
                    },
                };
                let task_ctx = Arc::clone(&ctx);

                tokio::spawn(async move {
                    let _permit = permit;
                    process_leased_part(leased, &task_ctx).await;
                });
            }
        }

        if !leased_any {
            if let (Some(sig), Some(seen)) = (arrival_signal.as_ref(), arrival_seen) {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    _ = notify.notified() => {}
                    _ = sig.wait_since(seen) => {}
                    _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                }
            } else {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    _ = notify.notified() => {}
                    _ = tokio::time::sleep(Duration::from_millis(10)) => {}
                }
            }
        }
    }
}

async fn process_leased_part(leased: LeasedPart, ctx: &EgressWorkerCtx) {
    let trace_id = leased
        .part
        .traceparent
        .as_deref()
        .and_then(TraceContext::parse)
        .map(|tc| tc.trace_id_hex());
    let span = info_span!(
        "egress_submit",
        cid = %ctx.cfg.cid,
        msg_id = %leased.part.parent_msg_id,
        part_no = leased.part.part_no,
        trace_id = trace_id.as_deref().unwrap_or("")
    );

    process_leased_part_inner(leased, ctx)
        .instrument(span)
        .await;
}

async fn process_leased_part_inner(leased: LeasedPart, ctx: &EgressWorkerCtx) {
    let cfg = &ctx.cfg;
    let handles = &ctx.handles;
    let rr_cursor = &ctx.rr_cursor;
    let message_log = &ctx.message_log;
    let dlr_store = &ctx.dlr_store;
    let ledger = &ctx.ledger;
    let smpp_registry = &ctx.smpp_registry;
    let cluster_esme_router = ctx.cluster_esme_router.as_ref();
    let cdr = &ctx.cdr;
    let engine_cfg = &ctx.engine_cfg;
    let part = &leased.part;

    // 1. Check validity period expiration.
    if let Some(exp) = part.expires_at
        && Utc::now() > exp
    {
        warn!(
            cid = %cfg.cid,
            msg_id = %part.parent_msg_id,
            part_no = part.part_no,
            "MT part expired before submission; dead-lettering"
        );
        let disp = EgressDisposition {
            record_id: leased.record_id,
            parent_msg_id: part.parent_msg_id,
            part_no: part.part_no,
            outcome: EgressOutcome::DeadLetter {
                reason: CompactString::const_new("validity_expired"),
            },
            settle_late_bill: None,
        };
        let _ = message_log.settle_egress(disp).await;
        emit_dead_letter_cdr(
            cdr,
            &leased,
            cfg,
            engine_cfg,
            None,
            CompactString::const_new("validity_expired"),
            leased.attempts,
        );
        if let Some(ref origin) = leased.dlr_origin {
            dispatch_level1_dlr(
                part.parent_msg_id,
                "",
                "EXPIRED",
                false,
                origin,
                smpp_registry,
                cluster_esme_router,
                engine_cfg,
            )
            .await;
        }
        return;
    }

    // 2. Pick a ready TX/TRX bind handle.
    let Some(handle) = pick_ready_handle(handles, rr_cursor) else {
        handle_not_ready(
            &leased,
            cfg,
            message_log,
            smpp_registry,
            cluster_esme_router,
            cdr,
            engine_cfg,
        )
        .await;
        return;
    };

    // 3. Build SubmitSm PDU and send.
    let pdu = build_submit_sm_pdu(part);
    debug!(
        cid = %cfg.cid,
        msg_id = %part.parent_msg_id,
        part_no = part.part_no,
        total_parts = part.total_parts,
        dst = %part.destination_addr,
        content = %redact_content(&part.short_message, cfg.log_privacy || engine_cfg.log_privacy),
        "submitting MT part to upstream SMSC"
    );

    match handle.submit_sm(pdu).await {
        Ok(resp_pdu) => {
            let status = resp_pdu.command_status();
            if status.is_ok() {
                let raw_smsc_id = match &resp_pdu.body {
                    PduBody::SubmitSmResp(r) => r.message_id.clone(),
                    _ => CompactString::default(),
                };
                handle_submit_success(
                    &leased,
                    cfg,
                    raw_smsc_id,
                    message_log,
                    dlr_store,
                    ledger,
                    smpp_registry,
                    cluster_esme_router,
                    cdr,
                    engine_cfg,
                )
                .await;
            } else {
                handle_submit_remote_error(
                    &leased,
                    cfg,
                    status,
                    message_log,
                    smpp_registry,
                    cluster_esme_router,
                    cdr,
                    engine_cfg,
                )
                .await;
            }
        }
        Err(SmppClientError::RemoteStatus(status)) => {
            handle_submit_remote_error(
                &leased,
                cfg,
                status,
                message_log,
                smpp_registry,
                cluster_esme_router,
                cdr,
                engine_cfg,
            )
            .await;
        }
        Err(err) => {
            warn!(
                cid = %cfg.cid,
                msg_id = %part.parent_msg_id,
                error = %err,
                "upstream submit_sm transport/window error; scheduling retry"
            );
            handle_not_ready(
                &leased,
                cfg,
                message_log,
                smpp_registry,
                cluster_esme_router,
                cdr,
                engine_cfg,
            )
            .await;
        }
    }
}

fn pick_ready_handle<'a>(
    handles: &'a [SmppClientHandle],
    rr_cursor: &AtomicUsize,
) -> Option<&'a SmppClientHandle> {
    if handles.is_empty() {
        return None;
    }
    let start = rr_cursor.fetch_add(1, Ordering::Relaxed) % handles.len();
    for offset in 0..handles.len() {
        let h = &handles[(start + offset) % handles.len()];
        if h.state().can_submit() {
            return Some(h);
        }
    }
    None
}

fn build_submit_sm_pdu(part: &MtPart) -> SubmitSm {
    let mut tlvs = Vec::new();
    if let Some(sar_ref) = part.sar_ref
        && part.total_parts > 1
    {
        tlvs.push(Tlv::u16(tlv_tag::SAR_MSG_REF_NUM, sar_ref));
        tlvs.push(Tlv::u8(tlv_tag::SAR_TOTAL_SEGMENTS, part.total_parts));
        tlvs.push(Tlv::u8(tlv_tag::SAR_SEGMENT_SEQNUM, part.part_no));
    }
    if part.total_parts > 1 {
        let more = u8::from(part.part_no < part.total_parts);
        tlvs.push(Tlv::u8(tlv_tag::MORE_MESSAGES_TO_SEND, more));
    }
    for custom in &part.custom_tlvs {
        if let Ok(wire) = Tlv::from_custom(custom)
            && !tlvs.iter().any(|t| t.tag == wire.tag)
        {
            tlvs.push(wire);
        }
    }

    let short_message = if part.short_message.len() > 255 {
        tlvs.push(Tlv::octet_string(
            tlv_tag::MESSAGE_PAYLOAD,
            part.short_message.clone(),
        ));
        bytes::Bytes::new()
    } else {
        part.short_message.clone()
    };

    SubmitSm {
        service_type: part.service_type.clone(),
        source_addr_ton: part.source_addr_ton,
        source_addr_npi: part.source_addr_npi,
        source_addr: part.source_addr.clone(),
        dest_addr_ton: part.dest_addr_ton,
        dest_addr_npi: part.dest_addr_npi,
        destination_addr: part.destination_addr.clone(),
        esm_class: part.esm_class,
        protocol_id: part.protocol_id,
        priority_flag: part.priority,
        schedule_delivery_time: part.schedule_delivery_time.clone().unwrap_or_default(),
        validity_period: part.validity_period.clone().unwrap_or_default(),
        registered_delivery: part.registered_delivery,
        replace_if_present_flag: part.replace_if_present_flag,
        data_coding: part.data_coding,
        sm_default_msg_id: part.sm_default_msg_id,
        short_message,
        tlvs,
    }
}

fn emit_dead_letter_cdr(
    cdr: &CdrPipeline,
    leased: &LeasedPart,
    cfg: &SmppClientConfig,
    engine_cfg: &EngineConfig,
    status_code: Option<CompactString>,
    reason: CompactString,
    trials: u32,
) {
    if !cdr.is_enabled() {
        return;
    }
    let part = &leased.part;
    let log_privacy = cfg.log_privacy || engine_cfg.log_privacy;
    cdr.emit(CdrEvent {
        kind: CdrEventKind::DeadLettered,
        ts: Utc::now(),
        msg_id: part.parent_msg_id,
        server_msgid: None,
        client_ref: part.client_ref.clone(),
        uid: part.uid.clone(),
        gid: part.gid.clone(),
        source_connector: part
            .source_connector
            .clone()
            .unwrap_or_else(|| CompactString::const_new("http")),
        routed_cid: Some(CompactString::new(cfg.cid.as_str())),
        source_addr: part.source_addr.clone(),
        destination_addr: part.destination_addr.clone(),
        parts: part.total_parts,
        unit_rate_micros: part.unit_rate_micros,
        total_charge_micros: part.total_charge_micros,
        short_message: cdr.format_short_message(&part.short_message, log_privacy),
        status: CompactString::const_new("DEAD_LETTER"),
        status_code,
        dlr_err: Some(reason),
        trials,
        tags: part.tags.to_vec(),
    });
}

#[allow(clippy::too_many_arguments)]
async fn handle_submit_success(
    leased: &LeasedPart,
    cfg: &SmppClientConfig,
    raw_smsc_id: CompactString,
    message_log: &Arc<AnyMessageLog>,
    dlr_store: &Arc<AnyDlrStore>,
    ledger: &Arc<AnyLedger>,
    smpp_registry: &Arc<SmppServerRegistry>,
    cluster_esme_router: Option<&Arc<ClusterEsmeRouter>>,
    cdr: &Arc<CdrPipeline>,
    engine_cfg: &EngineConfig,
) {
    let part = &leased.part;

    // 0. Emit Acked CDR event (before any early-DLR replay so ordering is Submitted -> Acked -> DlrUpdated).
    if cdr.is_enabled() {
        let log_privacy = cfg.log_privacy || engine_cfg.log_privacy;
        cdr.emit(CdrEvent {
            kind: CdrEventKind::Acked,
            ts: Utc::now(),
            msg_id: part.parent_msg_id,
            server_msgid: (!raw_smsc_id.is_empty()).then(|| raw_smsc_id.clone()),
            client_ref: part.client_ref.clone(),
            uid: part.uid.clone(),
            gid: part.gid.clone(),
            source_connector: part
                .source_connector
                .clone()
                .unwrap_or_else(|| CompactString::const_new("http")),
            routed_cid: Some(CompactString::new(cfg.cid.as_str())),
            source_addr: part.source_addr.clone(),
            destination_addr: part.destination_addr.clone(),
            parts: part.total_parts,
            unit_rate_micros: part.unit_rate_micros,
            total_charge_micros: part.total_charge_micros,
            short_message: cdr.format_short_message(&part.short_message, log_privacy),
            status: CompactString::const_new("ESME_ROK"),
            status_code: Some(format_status_code(0)),
            dlr_err: None,
            trials: leased.attempts.saturating_add(1),
            tags: part.tags.to_vec(),
        });
    }

    // 1. Register DLR correlation & replay any stashed early receipts.
    if part.registered_delivery != 0
        && let Some(ref origin) = leased.dlr_origin
        && !raw_smsc_id.is_empty()
    {
        let canonical_id = normalize_smsc_id(&raw_smsc_id, DlrMsgIdBase::Same);
        let key = DlrKey::new(cfg.cid.clone(), canonical_id);
        let cdr_meta = cdr.is_enabled().then(|| DlrCdrMeta {
            uid: part.uid.clone(),
            gid: part.gid.clone(),
            client_ref: part.client_ref.clone(),
            source_connector: part.source_connector.clone(),
            source_addr: part.source_addr.clone(),
            destination_addr: part.destination_addr.clone(),
            parts: part.total_parts,
            unit_rate_micros: part.unit_rate_micros,
            total_charge_micros: part.total_charge_micros,
            tags: part.tags.clone(),
        });
        let reg = DlrRegistration {
            parent_msg_id: part.parent_msg_id,
            origin: origin.clone(),
            expiry_secs: cfg.dlr_expiry_secs,
            cdr_meta,
        };
        match dlr_store.on_submit_resp(key, reg.clone()).await {
            Ok(early_receipts) => {
                for receipt in early_receipts {
                    debug!(
                        cid = %cfg.cid,
                        msg_id = %part.parent_msg_id,
                        stat = %receipt.stat,
                        "replaying stashed early DLR receipt"
                    );
                    emit_dlr_cdr(cdr, &cfg.cid, &reg, &receipt);
                    dispatch_dlr_receipt(
                        &reg,
                        &receipt,
                        smpp_registry,
                        cluster_esme_router,
                        engine_cfg,
                    )
                    .await;
                }
            }
            Err(err) => {
                warn!(cid = %cfg.cid, msg_id = %part.parent_msg_id, error = %err, "DlrStore::on_submit_resp failed");
            }
        }
    }

    // 2. Dispatch Level 1 DLR (or optional synthetic SMPP ACCEPTD receipt).
    if let Some(ref origin) = leased.dlr_origin {
        dispatch_level1_dlr(
            part.parent_msg_id,
            &raw_smsc_id,
            "ESME_ROK",
            true,
            origin,
            smpp_registry,
            cluster_esme_router,
            engine_cfg,
        )
        .await;
    }

    // 3. Idempotent late-billing settlement on `(parent_msg_id, part_no)`.
    let settle_late_bill = if let Some(ref charge) = leased.charge
        && charge.late > Money::ZERO
    {
        let ev = BillingEvent {
            parent_msg_id: part.parent_msg_id,
            part_no: part.part_no,
            uid: charge.uid.clone(),
            amount: charge.late,
        };
        if let Err(err) = ledger.settle(ev).await {
            warn!(uid = %charge.uid, msg_id = %part.parent_msg_id, error = %err, "Ledger::settle failed");
        }
        Some((charge.uid.clone(), charge.late))
    } else {
        None
    };

    // 4. Commit terminal Ack disposition to WAL.
    let disp = EgressDisposition {
        record_id: leased.record_id,
        parent_msg_id: part.parent_msg_id,
        part_no: part.part_no,
        outcome: EgressOutcome::Ack {
            smsc_msg_id: (!raw_smsc_id.is_empty()).then_some(raw_smsc_id),
            status: 0,
        },
        settle_late_bill,
    };
    if let Err(err) = message_log.settle_egress(disp).await {
        warn!(cid = %cfg.cid, msg_id = %part.parent_msg_id, error = %err, "MessageLog::settle_egress(Ack) failed");
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_submit_remote_error(
    leased: &LeasedPart,
    cfg: &SmppClientConfig,
    status: CommandStatus,
    message_log: &Arc<AnyMessageLog>,
    smpp_registry: &Arc<SmppServerRegistry>,
    cluster_esme_router: Option<&Arc<ClusterEsmeRouter>>,
    cdr: &Arc<CdrPipeline>,
    engine_cfg: &EngineConfig,
) {
    let part = &leased.part;
    let status_name = CompactString::from(format!("{status:?}"));

    if let Some((max_retries, delay_secs)) = submit_error_retrial_policy(status)
        && leased.attempts < max_retries
    {
        let due = Utc::now() + ChronoDuration::seconds(delay_secs as i64);
        warn!(
            cid = %cfg.cid,
            msg_id = %part.parent_msg_id,
            ?status,
            attempt = leased.attempts + 1,
            max_retries,
            delay_secs,
            "upstream submit_sm returned retryable error; scheduling RetryAt"
        );
        let disp = EgressDisposition {
            record_id: leased.record_id,
            parent_msg_id: part.parent_msg_id,
            part_no: part.part_no,
            outcome: EgressOutcome::RetryAt {
                due,
                reason: status_name,
            },
            settle_late_bill: None,
        };
        let _ = message_log.settle_egress(disp).await;
        return;
    }

    warn!(
        cid = %cfg.cid,
        msg_id = %part.parent_msg_id,
        ?status,
        attempts = leased.attempts,
        "upstream submit_sm failed permanently; dead-lettering"
    );
    let disp = EgressDisposition {
        record_id: leased.record_id,
        parent_msg_id: part.parent_msg_id,
        part_no: part.part_no,
        outcome: EgressOutcome::DeadLetter {
            reason: status_name.clone(),
        },
        settle_late_bill: None,
    };
    let _ = message_log.settle_egress(disp).await;
    emit_dead_letter_cdr(
        cdr,
        leased,
        cfg,
        engine_cfg,
        Some(format_status_code(status.as_u32())),
        status_name.clone(),
        leased.attempts.saturating_add(1),
    );

    if let Some(ref origin) = leased.dlr_origin {
        dispatch_level1_dlr(
            part.parent_msg_id,
            "",
            &status_name,
            false,
            origin,
            smpp_registry,
            cluster_esme_router,
            engine_cfg,
        )
        .await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_not_ready(
    leased: &LeasedPart,
    cfg: &SmppClientConfig,
    message_log: &Arc<AnyMessageLog>,
    smpp_registry: &Arc<SmppServerRegistry>,
    cluster_esme_router: Option<&Arc<ClusterEsmeRouter>>,
    cdr: &Arc<CdrPipeline>,
    engine_cfg: &EngineConfig,
) {
    let part = &leased.part;
    let now = Utc::now();
    let age_secs = now
        .signed_duration_since(part.created_at)
        .num_seconds()
        .max(0) as u64;

    if age_secs >= engine_cfg.submit_not_ready_max_age_secs {
        warn!(
            cid = %cfg.cid,
            msg_id = %part.parent_msg_id,
            age_secs,
            "MT part exceeded submit_not_ready_max_age_secs; dead-lettering"
        );
        let disp = EgressDisposition {
            record_id: leased.record_id,
            parent_msg_id: part.parent_msg_id,
            part_no: part.part_no,
            outcome: EgressOutcome::DeadLetter {
                reason: CompactString::const_new("submit_not_ready_max_age"),
            },
            settle_late_bill: None,
        };
        let _ = message_log.settle_egress(disp).await;
        emit_dead_letter_cdr(
            cdr,
            leased,
            cfg,
            engine_cfg,
            None,
            CompactString::const_new("submit_not_ready_max_age"),
            leased.attempts.saturating_add(1),
        );
        if let Some(ref origin) = leased.dlr_origin {
            dispatch_level1_dlr(
                part.parent_msg_id,
                "",
                "ESME_RSUBMITFAIL",
                false,
                origin,
                smpp_registry,
                cluster_esme_router,
                engine_cfg,
            )
            .await;
        }
        return;
    }

    let due = now + ChronoDuration::seconds(engine_cfg.submit_not_ready_retry_secs as i64);
    let disp = EgressDisposition {
        record_id: leased.record_id,
        parent_msg_id: part.parent_msg_id,
        part_no: part.part_no,
        outcome: EgressOutcome::RetryAt {
            due,
            reason: CompactString::const_new("connector_not_ready"),
        },
        settle_late_bill: None,
    };
    let _ = message_log.settle_egress(disp).await;
}
