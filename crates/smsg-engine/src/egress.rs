use crate::cdr::{CdrEvent, CdrEventKind, CdrPipeline, format_status_code};
use crate::cluster_ha::{ClusterEsmeRouter, ClusterMoReassembler};
use crate::config::EngineConfig;
use crate::dlr::{
    DlrDispatchCtx, LiveDlrCache, TaskDrainTracker, dispatch_dlr_receipt_with_ctx,
    dispatch_level1_dlr_with_ctx, emit_dlr_cdr_with_tlvs, handle_inbound_dlr_with_ctx,
    is_inbound_dlr, observe_dlr_turnaround,
};
use crate::interceptor::InterceptorClient;
use crate::metrics::GatewayTelemetry;
use crate::mo::{MoDispatchCtx, handle_inbound_mo_with_ctx};
use crate::privacy::redact_content;
use chrono::{Duration as ChronoDuration, Utc};
use compact_str::CompactString;
use parking_lot::{Mutex, RwLock};
use smsg_core::{Cid, Money, SmppClientConfig, TraceContext};
use smsg_router::{GatewaySnapshot, SnapshotStore};
use smsg_smpp::{
    CommandStatus, MAX_SHORT_MESSAGE_LEN, PduBody, SmppClientError, SmppClientHandle,
    SmppClientSession, SmppClientState, SmppClientStats, SmppServerRegistry, SubmitSm, Tlv,
    tlv_tag,
};
use smsg_sms::{MoReassembler, normalize_submit_resp_id};
use smsg_store::traits::ArrivalSignal;
use smsg_store::{
    AnyDlrStore, AnyLedger, AnyMessageLog, BillingEvent, DlrCdrMeta, DlrKey, DlrOrigin,
    DlrRegistration, DlrStore, EgressDisposition, EgressOutcome, LeasedPart, Ledger, MessageLog,
    MtPart, PartitionKey, RefundEvent,
};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{Notify, Semaphore};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{Instrument, debug, info, info_span, warn};
use uuid::Uuid;

const LEVEL1_DEDUP_MAX_ENTRIES: usize = 50_000;
const LEVEL1_DEDUP_TTL: Duration = Duration::from_secs(300);
const GRACEFUL_UNBIND_TIMEOUT: Duration = Duration::from_secs(5);
const GRACEFUL_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Bounded dedup map ensuring Level-1 HTTP DLRs fire at most ONCE per logical multipart message.
#[derive(Clone, Default)]
struct Level1MultipartDedup {
    seen: Arc<Mutex<HashMap<Uuid, Instant>>>,
}

impl Level1MultipartDedup {
    fn try_claim(&self, parent_msg_id: Uuid) -> bool {
        let now = Instant::now();
        let mut guard = self.seen.lock();
        if guard.len() >= LEVEL1_DEDUP_MAX_ENTRIES {
            guard.retain(|_, ts| now.duration_since(*ts) < LEVEL1_DEDUP_TTL);
            if guard.len() >= LEVEL1_DEDUP_MAX_ENTRIES {
                guard.clear();
            }
        }
        use std::collections::hash_map::Entry;
        match guard.entry(parent_msg_id) {
            Entry::Occupied(_) => false,
            Entry::Vacant(v) => {
                v.insert(now);
                true
            }
        }
    }
}

/// Returns Jasmin's `submit_error_retrial` policy `(max_retries, delay_secs)` for an SMPP status code.
///
/// - `ESME_RSYSERR` (`0x08`): 2 retries, 30s delay
/// - `ESME_RMSGQFUL` (`0x14`): 2 retries, 180s delay
/// - `ESME_RTHROTTLED` (`0x58`): 20 retries, 30s delay
/// - `ESME_RINVSCHED` (`0x61`): 2 retries, 300s delay
/// - `ESME_RX_T_APPN` (`0x64`): 2 retries, 30s delay
pub fn submit_error_retrial_policy(status: CommandStatus) -> Option<(u32, u64)> {
    match status.as_u32() {
        0x0000_0008 => Some((2, 30)),  // ESME_RSYSERR
        0x0000_0058 => Some((20, 30)), // ESME_RTHROTTLED
        0x0000_0014 => Some((2, 180)), // ESME_RMSGQFUL
        0x0000_0061 => Some((2, 300)), // ESME_RINVSCHED
        0x0000_0064 => Some((2, 30)),  // ESME_RX_T_APPN
        _ => None,
    }
}

struct ConnectorPool {
    config: SmppClientConfig,
    handles: Vec<SmppClientHandle>,
    notify: Arc<Notify>,
    egress_cancel: CancellationToken,
    inbound_cancel: CancellationToken,
    egress_tracker: TaskDrainTracker,
    egress_task: JoinHandle<()>,
    session_tasks: Vec<JoinHandle<()>>,
    inbound_tasks: Vec<JoinHandle<()>>,
}

struct ConnectorSlot {
    handle: SmppClientHandle,
    notify: Arc<Notify>,
    egress_cancel: CancellationToken,
    inbound_cancel: CancellationToken,
    egress_tracker: TaskDrainTracker,
    egress_task: JoinHandle<()>,
    session_task: JoinHandle<()>,
    inbound_task: JoinHandle<()>,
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
    telemetry: Arc<GatewayTelemetry>,
    engine_config: EngineConfig,
    outbound_tracker: TaskDrainTracker,
    dlr_dispatch_ctx: DlrDispatchCtx,
    mo_dispatch_ctx: RwLock<MoDispatchCtx>,
    level1_dedup: Level1MultipartDedup,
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
        Self::new_with_telemetry(
            snapshots,
            message_log,
            dlr_store,
            ledger,
            smpp_registry,
            interceptor_client,
            mo_reassembler,
            cdr,
            Arc::new(GatewayTelemetry::new()),
            LiveDlrCache::new(),
            engine_config,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_with_telemetry(
        snapshots: Arc<SnapshotStore>,
        message_log: Arc<AnyMessageLog>,
        dlr_store: Arc<AnyDlrStore>,
        ledger: Arc<AnyLedger>,
        smpp_registry: Arc<SmppServerRegistry>,
        interceptor_client: Arc<InterceptorClient>,
        mo_reassembler: Arc<MoReassembler>,
        cdr: Arc<CdrPipeline>,
        telemetry: Arc<GatewayTelemetry>,
        live_dlr: LiveDlrCache,
        engine_config: EngineConfig,
    ) -> Self {
        let shared_http_client = interceptor_client.http_client().clone();
        let outbound_tracker = TaskDrainTracker::default();
        let dlr_dispatch_ctx = DlrDispatchCtx::new(
            shared_http_client.clone(),
            outbound_tracker.clone(),
            telemetry.clone(),
            live_dlr,
        );
        let mo_dispatch_ctx = MoDispatchCtx::new(
            shared_http_client,
            outbound_tracker.clone(),
            telemetry.clone(),
        );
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
            telemetry,
            engine_config,
            outbound_tracker,
            dlr_dispatch_ctx,
            mo_dispatch_ctx: RwLock::new(mo_dispatch_ctx),
            level1_dedup: Level1MultipartDedup::default(),
        }
    }

    /// Returns the shared [`GatewayTelemetry`] attached to this connector manager.
    #[inline]
    pub fn telemetry(&self) -> &Arc<GatewayTelemetry> {
        &self.telemetry
    }

    /// Attaches a cluster-wide lease health predicate so [`Self::is_bound`] returns `true`
    /// when `cid` is submittable locally OR submittable on another live cluster node.
    pub fn set_cluster_bound_checker(&self, checker: ClusterBoundChecker) {
        *self.cluster_bound_checker.write() = Some(checker);
    }

    /// Attaches a [`ClusterEsmeRouter`] so inbound DLRs and MOs can route across cluster nodes.
    pub fn set_cluster_esme_router(&self, router: Arc<ClusterEsmeRouter>) {
        *self.cluster_esme_router.write() = Some(router);
    }

    /// Attaches a [`ClusterMoReassembler`] so multi-bind MOs split across cluster nodes reassemble.
    pub fn set_cluster_mo_reassembler(&self, reassembler: Arc<ClusterMoReassembler>) {
        let mut guard = self.mo_dispatch_ctx.write();
        guard.cluster_mo_reassembler = Some(reassembler);
    }

    /// Returns `true` if at least one bind in connector `cid`'s pool or leased slots can
    /// submit MT PDUs locally (`can_submit()`, excluding `BoundRx`-only binds), OR if
    /// another live cluster node reports a submittable bind for `cid`.
    pub fn is_bound(&self, cid: &Cid) -> bool {
        if self.can_submit(cid) {
            return true;
        }
        self.cluster_bound_checker
            .read()
            .as_ref()
            .is_some_and(|checker| checker(cid))
    }

    /// Returns `true` if the specific leased cluster slot `(cid, slot)` is currently bound
    /// and able to submit MT PDUs (`BoundTx` or `BoundTrx`).
    pub fn slot_can_submit(&self, cid: &Cid, slot: u16) -> bool {
        self.slots
            .read()
            .get(&(cid.clone(), slot))
            .is_some_and(|s| s.handle.state().can_submit())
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
        let egress_cancel = CancellationToken::new();
        let inbound_cancel = CancellationToken::new();
        let egress_tracker = TaskDrainTracker::default();
        let notify = Arc::new(Notify::new());
        let rr_cursor = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::with_capacity(bind_count);
        let mut session_tasks = Vec::with_capacity(bind_count);
        let mut inbound_tasks = Vec::with_capacity(bind_count);

        let esme_router = self.cluster_esme_router.read().clone();
        let mo_dispatch = self.mo_dispatch_ctx.read().clone();

        for bind_idx in 0..bind_count {
            let interface_version = cfg.effective_interface_version();
            let (session, handle, mut inbound_rx) = SmppClientSession::new(cfg.clone(), 1024);
            let session = session.with_interface_version(interface_version);
            let session_join = tokio::spawn(session.run_forever());
            handles.push(handle);
            session_tasks.push(session_join);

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
            let dlr_ctx_in = self.dlr_dispatch_ctx.clone();
            let mo_ctx_in = mo_dispatch.clone();
            let in_cancel = inbound_cancel.clone();

            let inbound_task = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = in_cancel.cancelled() => break,
                        maybe_pdu = inbound_rx.recv() => {
                            let Some(inbound) = maybe_pdu else {
                                break;
                            };
                            if is_inbound_dlr(&inbound) {
                                handle_inbound_dlr_with_ctx(
                                    &cid_in,
                                    dlr_base,
                                    &inbound,
                                    &dlr_store,
                                    &smpp_registry,
                                    router_in.as_ref(),
                                    &cdr_in,
                                    &engine_cfg,
                                    Some(&dlr_ctx_in),
                                ).await;
                            } else {
                                handle_inbound_mo_with_ctx(
                                    &cid_in,
                                    inbound,
                                    &snapshots,
                                    &interceptor_client,
                                    &mo_reassembler,
                                    &smpp_registry,
                                    router_in.as_ref(),
                                    &cdr_in,
                                    &engine_cfg,
                                    Some(&mo_ctx_in),
                                ).await;
                            }
                        }
                    }
                }
                debug!(cid = %cid_in, bind_idx, "inbound DLR/MO task stopped");
            });
            inbound_tasks.push(inbound_task);
        }

        // Spawn connector egress worker task.
        let worker_handles = handles.clone();
        let worker_cfg = cfg.clone();
        let worker_rr = rr_cursor.clone();
        let worker_notify = notify.clone();
        let worker_cancel = egress_cancel.clone();
        let worker_tracker = egress_tracker.clone();
        let message_log = self.message_log.clone();
        let dlr_store = self.dlr_store.clone();
        let ledger = self.ledger.clone();
        let smpp_registry = self.smpp_registry.clone();
        let router_egress = esme_router;
        let cdr_egress = self.cdr.clone();
        let engine_cfg = self.engine_config.clone();
        let dlr_ctx_egress = self.dlr_dispatch_ctx.clone();
        let level1_dedup = self.level1_dedup.clone();

        let egress_task = tokio::spawn(async move {
            run_connector_egress_worker(
                worker_cfg,
                worker_handles,
                worker_rr,
                worker_notify,
                worker_cancel,
                worker_tracker,
                message_log,
                dlr_store,
                ledger,
                smpp_registry,
                router_egress,
                cdr_egress,
                engine_cfg,
                dlr_ctx_egress,
                level1_dedup,
            )
            .await;
        });

        info!(cid = %cid, binds = bind_count, "started SMPP connector pool");
        self.pools.write().insert(
            cid,
            ConnectorPool {
                config: cfg,
                handles,
                notify,
                egress_cancel,
                inbound_cancel,
                egress_tracker,
                egress_task,
                session_tasks,
                inbound_tasks,
            },
        );
    }

    /// Gracefully stops leasing, drains in-flight submits while still bound, awaits SMPP
    /// `unbind` completion (bounded 5s timeout) BEFORE forcing `shutdown()`, and stops inbound tasks.
    pub async fn stop_connector(&self, cid: &Cid) {
        let removed = self.pools.write().remove(cid);
        let Some(pool) = removed else {
            return;
        };

        // 1. Stop leasing new parts and drain in-flight submits while binds remain active.
        pool.egress_cancel.cancel();
        pool.notify.notify_waiters();
        let _ = tokio::time::timeout(Duration::from_secs(3), pool.egress_task).await;
        pool.egress_tracker.drain(GRACEFUL_DRAIN_TIMEOUT).await;

        // 2. Request graceful SMPP unbind and await session completion (up to 5s) before forcing shutdown.
        for h in &pool.handles {
            h.unbind().await;
        }
        for (h, session_task) in pool.handles.iter().zip(pool.session_tasks) {
            if tokio::time::timeout(GRACEFUL_UNBIND_TIMEOUT, session_task)
                .await
                .is_err()
            {
                warn!(cid = %cid, "SMPP client unbind timed out after 5s; forcing shutdown");
                h.shutdown();
            }
        }
        // Drain any remaining in-flight submit workers unblocked by forced session shutdown.
        if pool.egress_tracker.active_count() > 0 {
            pool.egress_tracker.drain(Duration::from_secs(3)).await;
        }

        // 3. Stop inbound DLR/MO tasks after sessions have closed.
        pool.inbound_cancel.cancel();
        for task in pool.inbound_tasks {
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

        let egress_cancel = CancellationToken::new();
        let inbound_cancel = CancellationToken::new();
        let egress_tracker = TaskDrainTracker::default();
        let notify = Arc::new(Notify::new());
        let rr_cursor = Arc::new(AtomicUsize::new(0));
        let esme_router = self.cluster_esme_router.read().clone();
        let mo_dispatch = self.mo_dispatch_ctx.read().clone();

        let interface_version = cfg.effective_interface_version();
        let (session, handle, mut inbound_rx) = SmppClientSession::new(cfg.clone(), 1024);
        let session = session.with_interface_version(interface_version);
        let session_task = tokio::spawn(session.run_forever());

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
        let dlr_ctx_in = self.dlr_dispatch_ctx.clone();
        let in_cancel = inbound_cancel.clone();

        let inbound_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = in_cancel.cancelled() => break,
                    maybe_pdu = inbound_rx.recv() => {
                        let Some(inbound) = maybe_pdu else {
                            break;
                        };
                        if is_inbound_dlr(&inbound) {
                            handle_inbound_dlr_with_ctx(
                                &cid_in,
                                dlr_base,
                                &inbound,
                                &dlr_store,
                                &smpp_registry,
                                router_in.as_ref(),
                                &cdr_in,
                                &engine_cfg,
                                Some(&dlr_ctx_in),
                            ).await;
                        } else {
                            handle_inbound_mo_with_ctx(
                                &cid_in,
                                inbound,
                                &snapshots,
                                &interceptor_client,
                                &mo_reassembler,
                                &smpp_registry,
                                router_in.as_ref(),
                                &cdr_in,
                                &engine_cfg,
                                Some(&mo_dispatch),
                            ).await;
                        }
                    }
                }
            }
            debug!(cid = %cid_in, slot, "cluster slot inbound DLR/MO task stopped");
        });

        // Egress worker task for this leased slot.
        let worker_handles = vec![handle.clone()];
        let worker_cfg = cfg.clone();
        let worker_notify = notify.clone();
        let worker_cancel = egress_cancel.clone();
        let worker_tracker = egress_tracker.clone();
        let message_log = self.message_log.clone();
        let dlr_store = self.dlr_store.clone();
        let ledger = self.ledger.clone();
        let smpp_registry = self.smpp_registry.clone();
        let cdr_egress = self.cdr.clone();
        let engine_cfg = self.engine_config.clone();
        let dlr_ctx_egress = self.dlr_dispatch_ctx.clone();
        let level1_dedup = self.level1_dedup.clone();

        let egress_task = tokio::spawn(async move {
            run_connector_egress_worker(
                worker_cfg,
                worker_handles,
                rr_cursor,
                worker_notify,
                worker_cancel,
                worker_tracker,
                message_log,
                dlr_store,
                ledger,
                smpp_registry,
                esme_router,
                cdr_egress,
                engine_cfg,
                dlr_ctx_egress,
                level1_dedup,
            )
            .await;
        });

        info!(cid = %cid, slot, "started cluster SMPP connector slot");
        self.slots.write().insert(
            (cid, slot),
            ConnectorSlot {
                handle,
                notify,
                egress_cancel,
                inbound_cancel,
                egress_tracker,
                egress_task,
                session_task,
                inbound_task,
            },
        );
    }

    /// Gracefully drains in-flight submits, awaits SMPP `unbind` completion (bounded 5s)
    /// BEFORE `shutdown()`, and closes ONLY the specified `(cid, slot)` session.
    pub async fn stop_connector_slot(&self, cid: &Cid, slot: u16) {
        let removed = self.slots.write().remove(&(cid.clone(), slot));
        let Some(entry) = removed else {
            return;
        };

        // 1. Stop leasing new parts and drain in-flight submits while slot bind is still active.
        entry.egress_cancel.cancel();
        entry.notify.notify_waiters();
        let _ = tokio::time::timeout(Duration::from_secs(3), entry.egress_task).await;
        entry.egress_tracker.drain(GRACEFUL_DRAIN_TIMEOUT).await;

        // 2. Request graceful SMPP unbind and await session exit (up to 5s) before forcing shutdown.
        entry.handle.unbind().await;
        if tokio::time::timeout(GRACEFUL_UNBIND_TIMEOUT, entry.session_task)
            .await
            .is_err()
        {
            warn!(cid = %cid, slot, "cluster SMPP slot unbind timed out after 5s; forcing shutdown");
            entry.handle.shutdown();
        }
        // Drain any remaining in-flight submit workers unblocked by forced session shutdown.
        if entry.egress_tracker.active_count() > 0 {
            entry.egress_tracker.drain(Duration::from_secs(3)).await;
        }

        // 3. Stop inbound DLR/MO task.
        entry.inbound_cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(3), entry.inbound_task).await;

        let has_remaining =
            self.slots.read().keys().any(|(c, _)| c == cid) || self.pools.read().contains_key(cid);
        if !has_remaining {
            self.message_log.release_connector(cid).await;
        }
        info!(cid = %cid, slot, "stopped cluster SMPP connector slot");
    }

    /// Stops all active connector pools and leased cluster slots cleanly, and drains all
    /// tracked outbound DLR and MO webhook/SMPP delivery tasks.
    pub async fn shutdown_all(&self) {
        let cids: Vec<Cid> = self.pools.read().keys().cloned().collect();
        for cid in cids {
            self.stop_connector(&cid).await;
        }
        let slot_keys: Vec<(Cid, u16)> = self.slots.read().keys().cloned().collect();
        for (cid, slot) in slot_keys {
            self.stop_connector_slot(&cid, slot).await;
        }
        if self.outbound_tracker.active_count() > 0 {
            self.outbound_tracker.drain(GRACEFUL_DRAIN_TIMEOUT).await;
        }
    }

    /// Synchronously aborts all active connector pools and leased slots without graceful unbind
    /// (used on `GatewayEngine::drop` to prevent orphaned tasks/sockets on abrupt teardown).
    pub fn abort_all_sync(&self) {
        for (_, pool) in self.pools.write().drain() {
            for h in &pool.handles {
                h.shutdown();
            }
            pool.egress_cancel.cancel();
            pool.inbound_cancel.cancel();
            pool.notify.notify_waiters();
            pool.egress_task.abort();
            for task in pool.session_tasks {
                task.abort();
            }
            for task in pool.inbound_tasks {
                task.abort();
            }
        }
        for (_, slot) in self.slots.write().drain() {
            slot.handle.shutdown();
            slot.egress_cancel.cancel();
            slot.inbound_cancel.cancel();
            slot.notify.notify_waiters();
            slot.egress_task.abort();
            slot.session_task.abort();
            slot.inbound_task.abort();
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
    dlr_dispatch_ctx: DlrDispatchCtx,
    level1_dedup: Level1MultipartDedup,
}

#[allow(clippy::too_many_arguments)]
async fn run_connector_egress_worker(
    cfg: SmppClientConfig,
    handles: Vec<SmppClientHandle>,
    rr_cursor: Arc<AtomicUsize>,
    notify: Arc<Notify>,
    cancel: CancellationToken,
    egress_tracker: TaskDrainTracker,
    message_log: Arc<AnyMessageLog>,
    dlr_store: Arc<AnyDlrStore>,
    ledger: Arc<AnyLedger>,
    smpp_registry: Arc<SmppServerRegistry>,
    cluster_esme_router: Option<Arc<ClusterEsmeRouter>>,
    cdr: Arc<CdrPipeline>,
    engine_cfg: EngineConfig,
    dlr_dispatch_ctx: DlrDispatchCtx,
    level1_dedup: Level1MultipartDedup,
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
        dlr_dispatch_ctx,
        level1_dedup,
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
                let track_guard = egress_tracker.track();

                tokio::spawn(async move {
                    let _permit = permit;
                    let _guard = track_guard;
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

/// Computes the per-part `(early_amount, late_amount, sms_count)` used both when refunding
/// a permanently failed/dead-lettered part and when re-charging it on billed DLQ replay.
pub(crate) fn per_part_recoverable_charge(
    charge: &smsg_store::ChargeToken,
    part_no: u8,
    refund_on_permanent_failure: bool,
) -> (Money, Money, u64) {
    let total_parts = i64::from(charge.parts.max(1));
    let early = if refund_on_permanent_failure && charge.early > Money::ZERO {
        let base = charge.early.micros() / total_parts;
        let rem = if part_no == 1 {
            charge.early.micros() % total_parts
        } else {
            0
        };
        Money::from_micros(base + rem)
    } else {
        Money::ZERO
    };
    let late = charge.late;
    let sms_count = if refund_on_permanent_failure && charge.parts > 0 {
        1
    } else {
        0
    };
    (early, late, sms_count)
}

async fn refund_or_release_on_failure(
    leased: &LeasedPart,
    ledger: &Arc<AnyLedger>,
    engine_cfg: &EngineConfig,
) {
    let Some(ref charge) = leased.charge else {
        return;
    };
    let part = &leased.part;
    let (early_refund, late_escrow_release, sms_count) =
        per_part_recoverable_charge(charge, part.part_no, engine_cfg.refund_on_permanent_failure);
    if early_refund <= Money::ZERO && late_escrow_release <= Money::ZERO && sms_count == 0 {
        return;
    }

    let ev = RefundEvent {
        parent_msg_id: part.parent_msg_id,
        part_no: part.part_no,
        uid: charge.uid.clone(),
        early_refund,
        late_escrow_release,
        sms_count,
    };
    if let Err(err) = ledger.refund_charge(ev).await {
        warn!(
            uid = %charge.uid,
            msg_id = %part.parent_msg_id,
            part_no = part.part_no,
            error = %err,
            "Ledger::refund_charge failed"
        );
    }
}

fn should_fire_level1_dlr(
    part: &MtPart,
    origin: &DlrOrigin,
    is_success: bool,
    level1_dedup: &Level1MultipartDedup,
) -> bool {
    if part.total_parts <= 1 || !matches!(origin, DlrOrigin::Http { .. }) {
        return true;
    }
    if is_success {
        // Fire Level-1 HTTP DLR once per logical multipart message (on the final segment).
        part.part_no == part.total_parts && level1_dedup.try_claim(part.parent_msg_id)
    } else {
        // Fire Level-1 HTTP failure DLR once per logical multipart message (on first failure).
        level1_dedup.try_claim(part.parent_msg_id)
    }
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
    let dlr_dispatch_ctx = &ctx.dlr_dispatch_ctx;
    let level1_dedup = &ctx.level1_dedup;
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
        refund_or_release_on_failure(&leased, ledger, engine_cfg).await;
        let disp = EgressDisposition {
            record_id: leased.record_id,
            parent_msg_id: part.parent_msg_id,
            part_no: part.part_no,
            outcome: EgressOutcome::DeadLetter {
                reason: CompactString::const_new("validity_expired"),
            },
            settle_late_bill: None,
            lease_generation: leased.lease_generation,
        };
        let _ = message_log.settle_egress(disp).await;
        dlr_dispatch_ctx
            .telemetry
            .dlq_enqueued_total
            .fetch_add(1, Ordering::Relaxed);
        emit_dead_letter_cdr(
            cdr,
            &leased,
            cfg,
            engine_cfg,
            None,
            CompactString::const_new("validity_expired"),
            leased.attempts,
        );
        if let Some(ref origin) = leased.dlr_origin
            && should_fire_level1_dlr(part, origin, false, level1_dedup)
        {
            dispatch_level1_dlr_with_ctx(
                part.parent_msg_id,
                "",
                "EXPIRED",
                false,
                origin,
                smpp_registry,
                cluster_esme_router,
                engine_cfg,
                Some(dlr_dispatch_ctx),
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
            ledger,
            smpp_registry,
            cluster_esme_router,
            cdr,
            engine_cfg,
            dlr_dispatch_ctx,
            level1_dedup,
        )
        .await;
        return;
    };

    // 3. Build SubmitSm PDU and send.
    let pdu = build_submit_sm_pdu(part, cfg);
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
                    dlr_dispatch_ctx,
                    level1_dedup,
                )
                .await;
            } else {
                handle_submit_remote_error(
                    &leased,
                    cfg,
                    status,
                    message_log,
                    ledger,
                    smpp_registry,
                    cluster_esme_router,
                    cdr,
                    engine_cfg,
                    dlr_dispatch_ctx,
                    level1_dedup,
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
                ledger,
                smpp_registry,
                cluster_esme_router,
                cdr,
                engine_cfg,
                dlr_dispatch_ctx,
                level1_dedup,
            )
            .await;
        }
        Err(SmppClientError::Codec(codec_err)) => {
            warn!(
                cid = %cfg.cid,
                msg_id = %part.parent_msg_id,
                error = %codec_err,
                "upstream submit_sm PDU failed codec encoding; dead-lettering permanently"
            );
            refund_or_release_on_failure(&leased, ledger, engine_cfg).await;
            let reason = CompactString::from(format!("codec_error: {codec_err}"));
            let disp = EgressDisposition {
                record_id: leased.record_id,
                parent_msg_id: part.parent_msg_id,
                part_no: part.part_no,
                outcome: EgressOutcome::DeadLetter {
                    reason: reason.clone(),
                },
                settle_late_bill: None,
                lease_generation: leased.lease_generation,
            };
            let _ = message_log.settle_egress(disp).await;
            dlr_dispatch_ctx
                .telemetry
                .dlq_enqueued_total
                .fetch_add(1, Ordering::Relaxed);
            emit_dead_letter_cdr(
                cdr,
                &leased,
                cfg,
                engine_cfg,
                None,
                reason,
                leased.attempts.saturating_add(1),
            );
            if let Some(ref origin) = leased.dlr_origin
                && should_fire_level1_dlr(part, origin, false, level1_dedup)
            {
                dispatch_level1_dlr_with_ctx(
                    part.parent_msg_id,
                    "",
                    "ESME_RSUBMITFAIL",
                    false,
                    origin,
                    smpp_registry,
                    cluster_esme_router,
                    engine_cfg,
                    Some(dlr_dispatch_ctx),
                )
                .await;
            }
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
                ledger,
                smpp_registry,
                cluster_esme_router,
                cdr,
                engine_cfg,
                dlr_dispatch_ctx,
                level1_dedup,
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

pub(crate) fn build_submit_sm_pdu(part: &MtPart, cfg: &SmppClientConfig) -> SubmitSm {
    let mut tlvs = Vec::new();
    if let Some(sar_ref) = part.sar_ref
        && part.total_parts > 1
    {
        tlvs.push(Tlv::u16(tlv_tag::SAR_MSG_REF_NUM, sar_ref));
        tlvs.push(Tlv::u8(tlv_tag::SAR_TOTAL_SEGMENTS, part.total_parts));
        tlvs.push(Tlv::u8(tlv_tag::SAR_SEGMENT_SEQNUM, part.part_no));
    }
    if part.total_parts > 1 && cfg.send_more_messages_to_send {
        let more = u8::from(part.part_no < part.total_parts);
        tlvs.push(Tlv::u8(tlv_tag::MORE_MESSAGES_TO_SEND, more));
    }
    for custom in &part.custom_tlvs {
        if custom.tag == tlv_tag::MESSAGE_PAYLOAD {
            continue;
        }
        if let Ok(wire) = Tlv::from_custom(custom)
            && !tlvs.iter().any(|t| t.tag == wire.tag)
        {
            tlvs.push(wire);
        }
    }

    let short_message = if part.short_message.len() > MAX_SHORT_MESSAGE_LEN {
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
        custom_tlvs: Vec::new(),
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
    dlr_dispatch_ctx: &DlrDispatchCtx,
    level1_dedup: &Level1MultipartDedup,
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
            custom_tlvs: Vec::new(),
        });
    }

    // 1. Register DLR correlation & replay any stashed early receipts.
    if part.registered_delivery != 0
        && let Some(ref origin) = leased.dlr_origin
        && !raw_smsc_id.is_empty()
    {
        let canonical_id = normalize_submit_resp_id(&raw_smsc_id, cfg.dlr_msgid_base);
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
        match dlr_store.on_submit_resp(key.clone(), reg.clone()).await {
            Ok(early_receipts) => {
                let (stashed_tlvs, is_intermediate) = if early_receipts.is_empty() {
                    (Vec::new(), false)
                } else {
                    dlr_dispatch_ctx.tlv_stash.take(&key)
                };
                for receipt in early_receipts {
                    let now = Utc::now();
                    dlr_dispatch_ctx
                        .telemetry
                        .dlr_early_total
                        .fetch_add(1, Ordering::Relaxed);
                    dlr_dispatch_ctx
                        .telemetry
                        .dlr_matched_total
                        .fetch_add(1, Ordering::Relaxed);
                    observe_dlr_turnaround(&dlr_dispatch_ctx.telemetry, &reg, now);
                    dlr_dispatch_ctx.live_dlr.record(
                        reg.parent_msg_id,
                        receipt.stat.clone(),
                        (!receipt.err.is_empty()).then(|| receipt.err.clone()),
                        now,
                    );
                    debug!(
                        cid = %cfg.cid,
                        msg_id = %part.parent_msg_id,
                        stat = %receipt.stat,
                        "replaying stashed early DLR receipt"
                    );
                    emit_dlr_cdr_with_tlvs(cdr, &cfg.cid, &reg, &receipt, &stashed_tlvs);
                    dispatch_dlr_receipt_with_ctx(
                        &reg,
                        &receipt,
                        &stashed_tlvs,
                        is_intermediate,
                        smpp_registry,
                        cluster_esme_router,
                        engine_cfg,
                        Some(dlr_dispatch_ctx),
                    )
                    .await;
                }
            }
            Err(err) => {
                warn!(cid = %cfg.cid, msg_id = %part.parent_msg_id, error = %err, "DlrStore::on_submit_resp failed");
            }
        }
    }

    // 2. Dispatch Level 1 DLR ONCE per logical multipart message (or optional synthetic SMPP ACCEPTD receipt).
    if let Some(ref origin) = leased.dlr_origin
        && should_fire_level1_dlr(part, origin, true, level1_dedup)
    {
        dispatch_level1_dlr_with_ctx(
            part.parent_msg_id,
            &raw_smsc_id,
            "ESME_ROK",
            true,
            origin,
            smpp_registry,
            cluster_esme_router,
            engine_cfg,
            Some(dlr_dispatch_ctx),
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
        lease_generation: leased.lease_generation,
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
    ledger: &Arc<AnyLedger>,
    smpp_registry: &Arc<SmppServerRegistry>,
    cluster_esme_router: Option<&Arc<ClusterEsmeRouter>>,
    cdr: &Arc<CdrPipeline>,
    engine_cfg: &EngineConfig,
    dlr_dispatch_ctx: &DlrDispatchCtx,
    level1_dedup: &Level1MultipartDedup,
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
            lease_generation: leased.lease_generation,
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
    refund_or_release_on_failure(leased, ledger, engine_cfg).await;
    let disp = EgressDisposition {
        record_id: leased.record_id,
        parent_msg_id: part.parent_msg_id,
        part_no: part.part_no,
        outcome: EgressOutcome::DeadLetter {
            reason: status_name.clone(),
        },
        settle_late_bill: None,
        lease_generation: leased.lease_generation,
    };
    let _ = message_log.settle_egress(disp).await;
    dlr_dispatch_ctx
        .telemetry
        .dlq_enqueued_total
        .fetch_add(1, Ordering::Relaxed);
    emit_dead_letter_cdr(
        cdr,
        leased,
        cfg,
        engine_cfg,
        Some(format_status_code(status.as_u32())),
        status_name.clone(),
        leased.attempts.saturating_add(1),
    );

    if let Some(ref origin) = leased.dlr_origin
        && should_fire_level1_dlr(part, origin, false, level1_dedup)
    {
        dispatch_level1_dlr_with_ctx(
            part.parent_msg_id,
            "",
            &status_name,
            false,
            origin,
            smpp_registry,
            cluster_esme_router,
            engine_cfg,
            Some(dlr_dispatch_ctx),
        )
        .await;
    }
}

fn effective_requeue_delay_secs(cfg: &SmppClientConfig, engine_cfg: &EngineConfig) -> u64 {
    const DEFAULT_CONNECTOR_REQUEUE_SECS: u64 = 120;
    const DEFAULT_ENGINE_RETRY_SECS: u64 = 30;
    if cfg.requeue_delay_secs != DEFAULT_CONNECTOR_REQUEUE_SECS && cfg.requeue_delay_secs > 0 {
        cfg.requeue_delay_secs
    } else if engine_cfg.submit_not_ready_retry_secs != DEFAULT_ENGINE_RETRY_SECS {
        engine_cfg.submit_not_ready_retry_secs
    } else if cfg.requeue_delay_secs > 0 {
        cfg.requeue_delay_secs
    } else {
        engine_cfg.submit_not_ready_retry_secs
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_not_ready(
    leased: &LeasedPart,
    cfg: &SmppClientConfig,
    message_log: &Arc<AnyMessageLog>,
    ledger: &Arc<AnyLedger>,
    smpp_registry: &Arc<SmppServerRegistry>,
    cluster_esme_router: Option<&Arc<ClusterEsmeRouter>>,
    cdr: &Arc<CdrPipeline>,
    engine_cfg: &EngineConfig,
    dlr_dispatch_ctx: &DlrDispatchCtx,
    level1_dedup: &Level1MultipartDedup,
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
        refund_or_release_on_failure(leased, ledger, engine_cfg).await;
        let disp = EgressDisposition {
            record_id: leased.record_id,
            parent_msg_id: part.parent_msg_id,
            part_no: part.part_no,
            outcome: EgressOutcome::DeadLetter {
                reason: CompactString::const_new("submit_not_ready_max_age"),
            },
            settle_late_bill: None,
            lease_generation: leased.lease_generation,
        };
        let _ = message_log.settle_egress(disp).await;
        dlr_dispatch_ctx
            .telemetry
            .dlq_enqueued_total
            .fetch_add(1, Ordering::Relaxed);
        emit_dead_letter_cdr(
            cdr,
            leased,
            cfg,
            engine_cfg,
            None,
            CompactString::const_new("submit_not_ready_max_age"),
            leased.attempts.saturating_add(1),
        );
        if let Some(ref origin) = leased.dlr_origin
            && should_fire_level1_dlr(part, origin, false, level1_dedup)
        {
            dispatch_level1_dlr_with_ctx(
                part.parent_msg_id,
                "",
                "ESME_RSUBMITFAIL",
                false,
                origin,
                smpp_registry,
                cluster_esme_router,
                engine_cfg,
                Some(dlr_dispatch_ctx),
            )
            .await;
        }
        return;
    }

    let retry_secs = effective_requeue_delay_secs(cfg, engine_cfg);
    let due = now + ChronoDuration::seconds(retry_secs as i64);
    let disp = EgressDisposition {
        record_id: leased.record_id,
        parent_msg_id: part.parent_msg_id,
        part_no: part.part_no,
        outcome: EgressOutcome::RetryAt {
            due,
            reason: CompactString::const_new("connector_not_ready"),
        },
        settle_late_bill: None,
        lease_generation: leased.lease_generation,
    };
    let _ = message_log.settle_egress(disp).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use smallvec::SmallVec;
    use smsg_core::{CustomTlv, TlvValueType};
    use smsg_smpp::find_tlv;

    fn sample_part(body_len: usize, total_parts: u8) -> MtPart {
        MtPart {
            parent_msg_id: Uuid::now_v7(),
            part_no: 1,
            total_parts,
            cid: Cid::new_unchecked("smsc1"),
            priority: 0,
            source_addr: CompactString::const_new("ACME"),
            destination_addr: CompactString::const_new("628123"),
            short_message: Bytes::from(vec![b'A'; body_len]),
            data_coding: 0,
            esm_class: 0,
            registered_delivery: 0,
            validity_period: None,
            schedule_delivery_time: None,
            protocol_id: 0,
            replace_if_present_flag: 0,
            sm_default_msg_id: 0,
            service_type: CompactString::default(),
            source_addr_ton: 5,
            source_addr_npi: 0,
            dest_addr_ton: 1,
            dest_addr_npi: 1,
            custom_tlvs: SmallVec::from_vec(vec![CustomTlv {
                tag: tlv_tag::MESSAGE_PAYLOAD,
                value_type: TlvValueType::OctetString,
                value: Bytes::from_static(b"dup"),
            }]),
            sar_ref: (total_parts > 1).then_some(7),
            created_at: Utc::now(),
            expires_at: None,
            traceparent: None,
            client_ref: None,
            uid: None,
            gid: None,
            source_connector: None,
            unit_rate_micros: 0,
            total_charge_micros: 0,
            tags: SmallVec::new(),
        }
    }

    #[test]
    fn build_submit_sm_pdu_switches_at_254_strips_dup_0424_and_gates_more_messages() {
        let mut cfg = SmppClientConfig::new(Cid::new_unchecked("smsc1"), "127.0.0.1", 2775);

        // 254 bytes stays in short_message; rogue 0x0424 custom TLV is stripped.
        let p254 = build_submit_sm_pdu(&sample_part(254, 1), &cfg);
        assert_eq!(p254.short_message.len(), 254);
        assert!(find_tlv(&p254.tlvs, tlv_tag::MESSAGE_PAYLOAD).is_none());

        // 255 bytes moves into MESSAGE_PAYLOAD with empty short_message and NO duplicate 0x0424.
        let p255 = build_submit_sm_pdu(&sample_part(255, 1), &cfg);
        assert!(p255.short_message.is_empty());
        let mp_tlvs: Vec<_> = p255
            .tlvs
            .iter()
            .filter(|t| t.tag == tlv_tag::MESSAGE_PAYLOAD)
            .collect();
        assert_eq!(mp_tlvs.len(), 1);
        assert_eq!(mp_tlvs[0].value.len(), 255);

        // MORE_MESSAGES_TO_SEND gated by cfg.send_more_messages_to_send
        let p_multi_on = build_submit_sm_pdu(&sample_part(10, 2), &cfg);
        assert_eq!(
            find_tlv(&p_multi_on.tlvs, tlv_tag::MORE_MESSAGES_TO_SEND).and_then(Tlv::as_u8),
            Some(1)
        );
        cfg.send_more_messages_to_send = false;
        let p_multi_off = build_submit_sm_pdu(&sample_part(10, 2), &cfg);
        assert!(find_tlv(&p_multi_off.tlvs, tlv_tag::MORE_MESSAGES_TO_SEND).is_none());
    }
}
