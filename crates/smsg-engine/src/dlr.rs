use crate::cdr::{CdrEvent, CdrEventKind, CdrPipeline};
use crate::cluster_ha::ClusterEsmeRouter;
use crate::config::EngineConfig;
use crate::metrics::GatewayTelemetry;
use crate::throwers::{
    HttpDlrPayload, throw_http_dlr_with_client_and_telemetry, throw_http_dlr_with_tlvs,
};
use bytes::Bytes;
use chrono::{DateTime, Utc};
use compact_str::CompactString;
use moka::sync::Cache;
use parking_lot::Mutex;
use smsg_core::{Cid, CustomTlv, DlrLevel, DlrMsgIdBase, TlvValueType};
use smsg_smpp::{
    DataSm, DeliverError, DeliverSm, InboundPdu, MAX_SHORT_MESSAGE_LEN, SmppServerRegistry, Tlv,
    find_tlv, tlv_tag,
};
use smsg_sms::{
    DlrPduMode, OutboundReceiptParams, build_outbound_receipt, default_dlr_dlvrd_for_stat,
    default_dlr_err_for_stat, is_final_dlr_state, normalize_parsed_dlr_id, parse_dlr_with_coding,
};
use smsg_store::{DlrKey, DlrOrigin, DlrReceiptRecord, DlrRegistration, DlrStore};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{Notify, Semaphore};
use tracing::{debug, warn};
use uuid::Uuid;

/// Maximum concurrent outbound DLR webhook / SMPP delivery tasks per engine.
pub const DEFAULT_DLR_CONCURRENCY: usize = 512;
const DLR_TLV_STASH_MAX_ENTRIES: usize = 10_000;
const DLR_TLV_STASH_TTL: Duration = Duration::from_secs(300);
const ESM_CLASS_INTERMEDIATE_NOTIFICATION: u8 = 0x20;

/// Lightweight active-task counter allowing graceful shutdown to await in-flight
/// egress, DLR, and MO tasks with a bounded timeout.
#[derive(Clone, Default)]
pub(crate) struct TaskDrainTracker {
    active: Arc<AtomicUsize>,
    notify: Arc<Notify>,
}

pub(crate) struct TaskDrainGuard {
    active: Arc<AtomicUsize>,
    notify: Arc<Notify>,
}

impl Drop for TaskDrainGuard {
    fn drop(&mut self) {
        if self.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.notify.notify_waiters();
        }
    }
}

impl TaskDrainTracker {
    pub(crate) fn track(&self) -> TaskDrainGuard {
        self.active.fetch_add(1, Ordering::AcqRel);
        TaskDrainGuard {
            active: Arc::clone(&self.active),
            notify: Arc::clone(&self.notify),
        }
    }

    pub(crate) fn active_count(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }

    pub(crate) async fn drain(&self, timeout: Duration) {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if self.active.load(Ordering::Acquire) == 0 {
                return;
            }
            let notified = self.notify.notified();
            if self.active.load(Ordering::Acquire) == 0 {
                return;
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                warn!(
                    remaining = self.active.load(Ordering::Acquire),
                    "timed out waiting for in-flight tasks to drain"
                );
                return;
            }
        }
    }
}

type StashedDlrEntry = (Instant, Vec<CustomTlv>, bool);

/// Bounded in-memory stash preserving inbound DLR custom/vendor TLVs across early-receipt
/// correlation (when `deliver_sm` arrives before `submit_sm_resp` registers the DLR key).
#[derive(Clone, Default)]
pub(crate) struct DlrTlvStash {
    entries: Arc<Mutex<HashMap<DlrKey, StashedDlrEntry>>>,
}

impl DlrTlvStash {
    pub(crate) fn insert(&self, key: DlrKey, tlvs: Vec<CustomTlv>, is_intermediate: bool) {
        if tlvs.is_empty() && !is_intermediate {
            return;
        }
        let now = Instant::now();
        let mut guard = self.entries.lock();
        if guard.len() >= DLR_TLV_STASH_MAX_ENTRIES {
            guard.retain(|_, (ts, _, _)| now.duration_since(*ts) < DLR_TLV_STASH_TTL);
            if guard.len() >= DLR_TLV_STASH_MAX_ENTRIES
                && let Some(oldest_key) = guard
                    .iter()
                    .min_by_key(|(_, (ts, _, _))| *ts)
                    .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_key);
            }
        }
        guard.insert(key, (now, tlvs, is_intermediate));
    }

    pub(crate) fn take(&self, key: &DlrKey) -> (Vec<CustomTlv>, bool) {
        self.entries
            .lock()
            .remove(key)
            .map(|(_, tlvs, is_inter)| (tlvs, is_inter))
            .unwrap_or_default()
    }
}

/// Live correlated DLR state kept in a bounded cache so `GatewayEngine::get_message_status`
/// can enrich `submit_log` rows immediately (before async CDR persistence finishes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LiveDlrState {
    pub(crate) status: CompactString,
    pub(crate) err: Option<CompactString>,
    pub(crate) received_at: DateTime<Utc>,
}

/// Bounded in-memory cache of the most recent correlated DLR receipt per `parent_msg_id`.
#[derive(Clone)]
pub(crate) struct LiveDlrCache {
    entries: Cache<Uuid, LiveDlrState>,
}

impl Default for LiveDlrCache {
    fn default() -> Self {
        Self::new()
    }
}

/// Monotonic severity rank for message status aggregation:
/// - `1`: non-terminal / intermediate (`SUBMITTED`, `ENROUTE`, `ACCEPTD`, `SCHEDULED`)
/// - `2`: terminal success (`DELIVRD`)
/// - `3`: terminal failure (`UNDELIV`, `EXPIRED`, `REJECTD`, `DELETED`, `UNKNOWN`, `DEAD_LETTER`, `FAILED`, `SKIPPED`)
///
/// Ensures intermediate DLRs never downgrade terminal states and multipart failure parts are not
/// clobbered by another part's `DELIVRD`/`ENROUTE` receipt.
pub(crate) fn status_monotonic_rank(status: &str) -> u8 {
    match status.to_ascii_uppercase().as_str() {
        "UNDELIV" | "EXPIRED" | "REJECTD" | "DELETED" | "UNKNOWN" | "DEAD_LETTER" | "FAILED"
        | "SKIPPED" => 3,
        "DELIVRD" => 2,
        "ENROUTE" | "ACCEPTD" | "SCHEDULED" | "SUBMITTED" => 1,
        _ => 0,
    }
}

impl LiveDlrCache {
    pub(crate) fn new() -> Self {
        Self {
            entries: Cache::builder()
                .max_capacity(250_000)
                .time_to_live(Duration::from_secs(24 * 3600))
                .build(),
        }
    }

    pub(crate) fn record(
        &self,
        msg_id: Uuid,
        status: CompactString,
        err: Option<CompactString>,
        received_at: DateTime<Utc>,
    ) {
        let incoming_rank = status_monotonic_rank(status.as_str());
        if let Some(existing) = self.entries.get(&msg_id) {
            let existing_rank = status_monotonic_rank(existing.status.as_str());
            if existing_rank > incoming_rank {
                return;
            }
            if existing_rank == incoming_rank && existing.received_at > received_at {
                return;
            }
        }
        self.entries.insert(
            msg_id,
            LiveDlrState {
                status,
                err,
                received_at,
            },
        );
    }

    pub(crate) fn get(&self, msg_id: &Uuid) -> Option<LiveDlrState> {
        self.entries.get(msg_id)
    }
}

/// Computes end-to-end DLR turnaround duration from `DlrRegistration` (using `sub_date` or the
/// UUIDv7 creation timestamp embedded in `parent_msg_id`) and observes it into `telemetry`.
pub(crate) fn observe_dlr_turnaround(
    telemetry: &GatewayTelemetry,
    reg: &DlrRegistration,
    now: DateTime<Utc>,
) {
    let submitted_at = match &reg.origin {
        DlrOrigin::Smpps { sub_date, .. } => Some(*sub_date),
        DlrOrigin::Http { .. } => reg.parent_msg_id.get_timestamp().and_then(|ts| {
            let (secs, nanos) = ts.to_unix();
            DateTime::from_timestamp(secs as i64, nanos)
        }),
    };
    if let Some(sub_ts) = submitted_at
        && let Ok(dur) = now.signed_duration_since(sub_ts).to_std()
    {
        telemetry.dlr_turnaround_latency.observe(dur);
    }
}

/// Shared runtime resources for bounded, tracked outbound DLR dispatch.
#[derive(Clone)]
pub(crate) struct DlrDispatchCtx {
    pub(crate) http_client: reqwest::Client,
    pub(crate) semaphore: Arc<Semaphore>,
    pub(crate) tracker: TaskDrainTracker,
    pub(crate) tlv_stash: DlrTlvStash,
    pub(crate) telemetry: Arc<GatewayTelemetry>,
    pub(crate) live_dlr: LiveDlrCache,
}

impl DlrDispatchCtx {
    pub(crate) fn new(
        http_client: reqwest::Client,
        tracker: TaskDrainTracker,
        telemetry: Arc<GatewayTelemetry>,
        live_dlr: LiveDlrCache,
    ) -> Self {
        Self {
            http_client,
            semaphore: Arc::new(Semaphore::new(DEFAULT_DLR_CONCURRENCY)),
            tracker,
            tlv_stash: DlrTlvStash::default(),
            telemetry,
            live_dlr,
        }
    }
}

/// Returns `true` if an inbound `deliver_sm` or `data_sm` carries an SMSC Delivery Receipt
/// or Intermediate Delivery Notification (`esm_class & 0x3C == 0x20`).
pub fn is_inbound_dlr(inbound: &InboundPdu) -> bool {
    match inbound {
        InboundPdu::DeliverSm { pdu, .. } => {
            pdu.is_delivery_receipt()
                || (find_tlv(&pdu.tlvs, tlv_tag::RECEIPTED_MESSAGE_ID).is_some()
                    && find_tlv(&pdu.tlvs, tlv_tag::MESSAGE_STATE).is_some())
        }
        InboundPdu::DataSm { pdu, .. } => {
            pdu.is_delivery_receipt()
                || (find_tlv(&pdu.tlvs, tlv_tag::RECEIPTED_MESSAGE_ID).is_some()
                    && find_tlv(&pdu.tlvs, tlv_tag::MESSAGE_STATE).is_some())
        }
    }
}

/// Returns `true` if `stat` represents a failure terminal delivery state (for SMPP
/// `registered_delivery & 0x03 == 0x02` failure-only receipts).
#[inline]
pub fn is_failure_dlr_state(stat: &str) -> bool {
    stat.eq_ignore_ascii_case("UNDELIV")
        || stat.eq_ignore_ascii_case("EXPIRED")
        || stat.eq_ignore_ascii_case("REJECTD")
        || stat.eq_ignore_ascii_case("DELETED")
}

/// Extracts carrier/vendor custom TLVs from an inbound DLR PDU, excluding standard
/// payload/correlation TLVs that are handled explicitly (`message_payload`,
/// `receipted_message_id`, `message_state`, `payload_type`).
pub fn extract_dlr_custom_tlvs(tlvs: &[Tlv]) -> Vec<CustomTlv> {
    tlvs.iter()
        .filter(|t| {
            !matches!(
                t.tag,
                tlv_tag::MESSAGE_PAYLOAD
                    | tlv_tag::RECEIPTED_MESSAGE_ID
                    | tlv_tag::MESSAGE_STATE
                    | tlv_tag::PAYLOAD_TYPE
            )
        })
        .map(|t| CustomTlv {
            tag: t.tag,
            value_type: TlvValueType::OctetString,
            value: t.value.clone(),
        })
        .collect()
}

/// Parses an inbound SMSC DLR from either `deliver_sm` or `data_sm`, normalizes the
/// SMSC message ID using `dlr_msgid_base`, correlates via `DlrStore::on_receipt`,
/// and dispatches the correlated receipt to its HTTP or SMPP origin.
#[allow(clippy::too_many_arguments)]
pub async fn handle_inbound_dlr<D: DlrStore>(
    cid: &Cid,
    dlr_msgid_base: DlrMsgIdBase,
    inbound: &InboundPdu,
    dlr_store: &Arc<D>,
    smpp_registry: &Arc<SmppServerRegistry>,
    cluster_esme_router: Option<&Arc<ClusterEsmeRouter>>,
    cdr: &Arc<CdrPipeline>,
    config: &EngineConfig,
) {
    handle_inbound_dlr_with_ctx(
        cid,
        dlr_msgid_base,
        inbound,
        dlr_store,
        smpp_registry,
        cluster_esme_router,
        cdr,
        config,
        None,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_inbound_dlr_with_ctx<D: DlrStore>(
    cid: &Cid,
    dlr_msgid_base: DlrMsgIdBase,
    inbound: &InboundPdu,
    dlr_store: &Arc<D>,
    smpp_registry: &Arc<SmppServerRegistry>,
    cluster_esme_router: Option<&Arc<ClusterEsmeRouter>>,
    cdr: &Arc<CdrPipeline>,
    config: &EngineConfig,
    dispatch_ctx: Option<&DlrDispatchCtx>,
) {
    let (parsed, extra_tlvs, is_intermediate) = match inbound {
        InboundPdu::DeliverSm { pdu, .. } => (
            parse_deliver_sm_dlr(pdu),
            extract_dlr_custom_tlvs(&pdu.tlvs),
            pdu.is_intermediate_notification(),
        ),
        InboundPdu::DataSm { pdu, .. } => (
            parse_data_sm_dlr(pdu),
            extract_dlr_custom_tlvs(&pdu.tlvs),
            pdu.is_intermediate_notification(),
        ),
    };

    let Some(parsed) = parsed else {
        warn!(cid = %cid, "inbound DLR PDU could not be parsed (missing id or stat)");
        return;
    };

    let canonical_id = normalize_parsed_dlr_id(&parsed, dlr_msgid_base);
    let receipt = DlrReceiptRecord {
        id_smsc: parsed.id,
        sub: parsed.sub,
        dlvrd: parsed.dlvrd,
        submit_date: parsed.submit_date,
        done_date: parsed.done_date,
        stat: parsed.stat.clone(),
        err: parsed.err,
        text: parsed.text,
        is_final: !is_intermediate && is_final_dlr_state(&parsed.stat),
    };

    let key = DlrKey::new(cid.clone(), canonical_id.clone());
    match dlr_store
        .on_receipt_outcome(key.clone(), receipt.clone())
        .await
    {
        Ok(smsg_store::DlrReceiptOutcome::Matched(reg)) => {
            if let Some(ctx) = dispatch_ctx {
                let now = Utc::now();
                ctx.telemetry
                    .dlr_matched_total
                    .fetch_add(1, Ordering::Relaxed);
                observe_dlr_turnaround(&ctx.telemetry, &reg, now);
                ctx.live_dlr.record(
                    reg.parent_msg_id,
                    receipt.stat.clone(),
                    (!receipt.err.is_empty()).then(|| receipt.err.clone()),
                    now,
                );
            }
            debug!(
                cid = %cid,
                smsc_id = %canonical_id,
                parent_msg_id = %reg.parent_msg_id,
                stat = %receipt.stat,
                is_intermediate,
                extra_tlvs = extra_tlvs.len(),
                "correlated inbound DLR receipt"
            );
            emit_dlr_cdr_with_tlvs(cdr, cid, &reg, &receipt, &extra_tlvs);
            dispatch_dlr_receipt_with_ctx(
                &reg,
                &receipt,
                &extra_tlvs,
                is_intermediate,
                smpp_registry,
                cluster_esme_router,
                config,
                dispatch_ctx,
            )
            .await;
        }
        Ok(smsg_store::DlrReceiptOutcome::StashedEarly) => {
            if let Some(ctx) = dispatch_ctx {
                // Early DLRs are stashed ahead of `submit_sm_resp` and will be counted as
                // `dlr_early_total` + `dlr_matched_total` when replayed; do not count as a miss.
                ctx.tlv_stash.insert(key, extra_tlvs, is_intermediate);
            }
            debug!(
                cid = %cid,
                smsc_id = %canonical_id,
                stat = %receipt.stat,
                "stashed early DLR ahead of submit_sm_resp"
            );
        }
        Ok(smsg_store::DlrReceiptOutcome::Duplicate) => {
            debug!(
                cid = %cid,
                smsc_id = %canonical_id,
                stat = %receipt.stat,
                "ignored duplicate terminal DLR receipt"
            );
        }
        Ok(smsg_store::DlrReceiptOutcome::Expired) => {
            if let Some(ctx) = dispatch_ctx {
                ctx.telemetry.dlr_miss_total.fetch_add(1, Ordering::Relaxed);
            }
            debug!(
                cid = %cid,
                smsc_id = %canonical_id,
                stat = %receipt.stat,
                "DLR registration expired before receipt arrived"
            );
        }
        Err(err) => {
            warn!(cid = %cid, smsc_id = %canonical_id, error = %err, "DlrStore::on_receipt_outcome failed");
        }
    }
}

fn parse_deliver_sm_dlr(pdu: &DeliverSm) -> Option<smsg_sms::ParsedDlr> {
    let payload_tlv = find_tlv(&pdu.tlvs, tlv_tag::MESSAGE_PAYLOAD).map(|t| t.value.as_ref());
    let receipted_id = find_tlv(&pdu.tlvs, tlv_tag::RECEIPTED_MESSAGE_ID).map(Tlv::as_c_str_lossy);
    let msg_state = find_tlv(&pdu.tlvs, tlv_tag::MESSAGE_STATE).and_then(Tlv::as_u8);
    parse_dlr_with_coding(
        &pdu.short_message,
        payload_tlv,
        receipted_id.as_deref(),
        msg_state,
        pdu.data_coding,
    )
}

fn parse_data_sm_dlr(pdu: &DataSm) -> Option<smsg_sms::ParsedDlr> {
    let payload_tlv = find_tlv(&pdu.tlvs, tlv_tag::MESSAGE_PAYLOAD).map(|t| t.value.as_ref());
    let receipted_id = find_tlv(&pdu.tlvs, tlv_tag::RECEIPTED_MESSAGE_ID).map(Tlv::as_c_str_lossy);
    let msg_state = find_tlv(&pdu.tlvs, tlv_tag::MESSAGE_STATE).and_then(Tlv::as_u8);
    parse_dlr_with_coding(
        b"",
        payload_tlv,
        receipted_id.as_deref(),
        msg_state,
        pdu.data_coding,
    )
}

/// Dispatches a Level 1 (`submit_sm_resp`) DLR notification for HTTP Level 1/3 origins
/// or an optional synthetic `ACCEPTD` SMPP receipt when
/// `config.smpp_receipt_on_success_submit_sm_resp` is enabled.
#[allow(clippy::too_many_arguments)]
pub async fn dispatch_level1_dlr(
    parent_msg_id: Uuid,
    smsc_msg_id: &str,
    message_status: &str,
    is_success: bool,
    origin: &DlrOrigin,
    smpp_registry: &Arc<SmppServerRegistry>,
    cluster_esme_router: Option<&Arc<ClusterEsmeRouter>>,
    config: &EngineConfig,
) {
    dispatch_level1_dlr_with_ctx(
        parent_msg_id,
        smsc_msg_id,
        message_status,
        is_success,
        origin,
        smpp_registry,
        cluster_esme_router,
        config,
        None,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn dispatch_level1_dlr_with_ctx(
    parent_msg_id: Uuid,
    smsc_msg_id: &str,
    message_status: &str,
    is_success: bool,
    origin: &DlrOrigin,
    smpp_registry: &Arc<SmppServerRegistry>,
    cluster_esme_router: Option<&Arc<ClusterEsmeRouter>>,
    config: &EngineConfig,
    dispatch_ctx: Option<&DlrDispatchCtx>,
) {
    match origin {
        DlrOrigin::Http {
            url,
            method,
            level,
            connector,
            traceparent,
        } => {
            if !matches!(level, DlrLevel::SmscOnly | DlrLevel::All) {
                return;
            }
            let payload = HttpDlrPayload {
                id: parent_msg_id,
                id_smsc: CompactString::new(smsc_msg_id),
                message_status: CompactString::new(message_status),
                level: DlrLevel::SmscOnly,
                connector: connector.clone(),
                sub: None,
                dlvrd: None,
                submit_date: None,
                done_date: None,
                err: None,
                text: None,
            };
            spawn_http_dlr_task(
                url.clone(),
                *method,
                payload,
                Vec::new(),
                traceparent.clone(),
                config.clone(),
                dispatch_ctx,
            )
            .await;
        }
        DlrOrigin::Smpps { .. } => {
            let synthetic_stat = if is_success && config.smpp_receipt_on_success_submit_sm_resp {
                Some(("ACCEPTD", false))
            } else if !is_success {
                let stat = if message_status.eq_ignore_ascii_case("EXPIRED") {
                    "EXPIRED"
                } else {
                    "UNDELIV"
                };
                Some((stat, true))
            } else {
                None
            };
            if let Some((stat, is_final)) = synthetic_stat {
                let now_str = Utc::now().format("%y%m%d%H%M").to_string();
                let synthetic = DlrReceiptRecord {
                    id_smsc: CompactString::new(smsc_msg_id),
                    sub: CompactString::const_new("001"),
                    dlvrd: CompactString::const_new(default_dlr_dlvrd_for_stat(stat)),
                    submit_date: CompactString::new(&now_str),
                    done_date: CompactString::new(&now_str),
                    stat: CompactString::const_new(stat),
                    err: CompactString::const_new(default_dlr_err_for_stat(stat)),
                    text: CompactString::default(),
                    is_final,
                };
                let reg = DlrRegistration {
                    parent_msg_id,
                    origin: origin.clone(),
                    expiry_secs: 0,
                    cdr_meta: None,
                };
                dispatch_dlr_receipt_with_ctx(
                    &reg,
                    &synthetic,
                    &[],
                    false,
                    smpp_registry,
                    cluster_esme_router,
                    config,
                    dispatch_ctx,
                )
                .await;
            }
        }
    }
}

/// Emits a [`CdrEventKind::DlrUpdated`] event for a correlated carrier delivery receipt.
#[allow(dead_code)]
pub(crate) fn emit_dlr_cdr(
    cdr: &CdrPipeline,
    cid: &Cid,
    reg: &DlrRegistration,
    receipt: &DlrReceiptRecord,
) {
    emit_dlr_cdr_with_tlvs(cdr, cid, reg, receipt, &[]);
}

/// Emits a [`CdrEventKind::DlrUpdated`] event preserving inbound DLR custom/vendor TLVs.
pub(crate) fn emit_dlr_cdr_with_tlvs(
    cdr: &CdrPipeline,
    cid: &Cid,
    reg: &DlrRegistration,
    receipt: &DlrReceiptRecord,
    extra_tlvs: &[CustomTlv],
) {
    if !cdr.is_enabled() {
        return;
    }
    let meta = reg.cdr_meta.as_ref();
    let source_connector = meta
        .and_then(|m| m.source_connector.clone())
        .unwrap_or_else(|| match &reg.origin {
            DlrOrigin::Http { .. } => CompactString::const_new("http"),
            DlrOrigin::Smpps { .. } => CompactString::const_new("smpps"),
        });
    let (source_addr, destination_addr) = match meta {
        Some(m) => (m.source_addr.clone(), m.destination_addr.clone()),
        None => match &reg.origin {
            DlrOrigin::Smpps {
                source_addr,
                destination_addr,
                ..
            } => (source_addr.clone(), destination_addr.clone()),
            DlrOrigin::Http { .. } => (CompactString::default(), CompactString::default()),
        },
    };
    cdr.emit(CdrEvent {
        kind: CdrEventKind::DlrUpdated,
        ts: Utc::now(),
        msg_id: reg.parent_msg_id,
        server_msgid: (!receipt.id_smsc.is_empty()).then(|| receipt.id_smsc.clone()),
        client_ref: meta.and_then(|m| m.client_ref.clone()),
        uid: meta.and_then(|m| m.uid.clone()),
        gid: meta.and_then(|m| m.gid.clone()),
        source_connector,
        routed_cid: Some(CompactString::new(cid.as_str())),
        source_addr,
        destination_addr,
        parts: meta.map_or(1, |m| m.parts),
        unit_rate_micros: meta.map_or(0, |m| m.unit_rate_micros),
        total_charge_micros: meta.map_or(0, |m| m.total_charge_micros),
        short_message: None,
        status: receipt.stat.clone(),
        status_code: None,
        dlr_err: (!receipt.err.is_empty()).then(|| receipt.err.clone()),
        trials: 0,
        tags: meta.map(|m| m.tags.to_vec()).unwrap_or_default(),
        custom_tlvs: extra_tlvs.to_vec(),
    });
}

/// Dispatches a correlated carrier DLR receipt to its registered HTTP or SMPP origin.
pub async fn dispatch_dlr_receipt(
    reg: &DlrRegistration,
    receipt: &DlrReceiptRecord,
    smpp_registry: &Arc<SmppServerRegistry>,
    cluster_esme_router: Option<&Arc<ClusterEsmeRouter>>,
    config: &EngineConfig,
) {
    dispatch_dlr_receipt_with_ctx(
        reg,
        receipt,
        &[],
        false,
        smpp_registry,
        cluster_esme_router,
        config,
        None,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn dispatch_dlr_receipt_with_ctx(
    reg: &DlrRegistration,
    receipt: &DlrReceiptRecord,
    extra_tlvs: &[CustomTlv],
    is_intermediate: bool,
    smpp_registry: &Arc<SmppServerRegistry>,
    cluster_esme_router: Option<&Arc<ClusterEsmeRouter>>,
    config: &EngineConfig,
    dispatch_ctx: Option<&DlrDispatchCtx>,
) {
    match &reg.origin {
        DlrOrigin::Http {
            url,
            method,
            level,
            connector,
            traceparent,
        } => {
            if matches!(level, DlrLevel::SmscOnly) {
                // Level 1 only wants submit_sm_resp callbacks, not terminal SMSC receipts.
                return;
            }
            let payload = HttpDlrPayload {
                id: reg.parent_msg_id,
                id_smsc: receipt.id_smsc.clone(),
                message_status: receipt.stat.clone(),
                level: *level,
                connector: connector.clone(),
                sub: Some(receipt.sub.clone()),
                dlvrd: Some(receipt.dlvrd.clone()),
                submit_date: Some(receipt.submit_date.clone()),
                done_date: Some(receipt.done_date.clone()),
                err: Some(receipt.err.clone()),
                text: Some(receipt.text.clone()),
            };
            spawn_http_dlr_task(
                url.clone(),
                *method,
                payload,
                extra_tlvs.to_vec(),
                traceparent.clone(),
                config.clone(),
                dispatch_ctx,
            )
            .await;
        }
        DlrOrigin::Smpps {
            system_id,
            source_addr,
            destination_addr,
            source_addr_ton,
            source_addr_npi,
            dest_addr_ton,
            dest_addr_npi,
            registered_delivery,
            ..
        } => {
            // Respect SMPP v3.4 §5.2.17 registered_delivery bits:
            // - bits 0..1: 0x00 = none, 0x01 = success & failure, 0x02 = failure terminal states only
            // - bit 4 (0x10): intermediate delivery notifications requested
            let rd_mode = registered_delivery & 0x03;
            let want_intermediate = (registered_delivery & 0x10) != 0;
            if is_intermediate {
                if !want_intermediate {
                    return;
                }
            } else {
                if rd_mode == 0 {
                    return;
                }
                if rd_mode == 0x02 && !is_failure_dlr_state(receipt.stat.as_str()) {
                    return;
                }
            }

            let msg_id_str = reg.parent_msg_id.to_string();
            let now_str = Utc::now().format("%y%m%d%H%M").to_string();
            let is_missing = |s: &str| s.is_empty() || s.eq_ignore_ascii_case("ND");
            let sub = if is_missing(receipt.sub.as_str()) {
                "001"
            } else {
                receipt.sub.as_str()
            };
            let dlvrd = if is_missing(receipt.dlvrd.as_str()) {
                default_dlr_dlvrd_for_stat(receipt.stat.as_str())
            } else {
                receipt.dlvrd.as_str()
            };
            let err = if is_missing(receipt.err.as_str()) {
                default_dlr_err_for_stat(receipt.stat.as_str())
            } else {
                receipt.err.as_str()
            };
            let submit_date = if is_missing(receipt.submit_date.as_str()) {
                now_str.as_str()
            } else {
                receipt.submit_date.as_str()
            };
            let done_date = if is_missing(receipt.done_date.as_str()) {
                now_str.as_str()
            } else {
                receipt.done_date.as_str()
            };
            let outbound = build_outbound_receipt(OutboundReceiptParams {
                original_source_addr: source_addr.as_str(),
                original_source_ton: *source_addr_ton,
                original_source_npi: *source_addr_npi,
                original_dest_addr: destination_addr.as_str(),
                original_dest_ton: *dest_addr_ton,
                original_dest_npi: *dest_addr_npi,
                message_id: &msg_id_str,
                stat: receipt.stat.as_str(),
                err,
                sub,
                dlvrd,
                submit_date,
                done_date,
                text: receipt.text.as_str(),
                mode: config.dlr_pdu_mode,
            });

            let esm_class = if is_intermediate {
                ESM_CLASS_INTERMEDIATE_NOTIFICATION
            } else {
                outbound.esm_class
            };

            let mut tlvs = vec![
                Tlv::c_octet_string(
                    tlv_tag::RECEIPTED_MESSAGE_ID,
                    outbound.receipted_message_id.as_bytes(),
                ),
                Tlv::u8(tlv_tag::MESSAGE_STATE, outbound.message_state),
            ];
            for custom in extra_tlvs {
                if !tlvs.iter().any(|t| t.tag == custom.tag)
                    && let Ok(wire) = Tlv::from_custom(custom)
                {
                    tlvs.push(wire);
                }
            }

            let reg_clone = smpp_registry.clone();
            let router_clone = cluster_esme_router.cloned();
            let sys_id = system_id.clone();

            let permit = match dispatch_ctx {
                Some(ctx) => match ctx.semaphore.clone().try_acquire_owned() {
                    Ok(p) => Some(p),
                    Err(_) => match tokio::time::timeout(
                        Duration::from_secs(5),
                        ctx.semaphore.clone().acquire_owned(),
                    )
                    .await
                    {
                        Ok(Ok(p)) => Some(p),
                        _ => {
                            warn!(system_id = %sys_id, "DLR dispatch concurrency limit saturated; dropping SMPP receipt");
                            return;
                        }
                    },
                },
                None => None,
            };
            let track_guard = dispatch_ctx.map(|ctx| ctx.tracker.track());

            if config.dlr_pdu_mode == DlrPduMode::DataSm {
                let data_pdu = DataSm {
                    service_type: CompactString::default(),
                    source_addr_ton: outbound.source_addr_ton,
                    source_addr_npi: outbound.source_addr_npi,
                    source_addr: outbound.source_addr,
                    dest_addr_ton: outbound.dest_addr_ton,
                    dest_addr_npi: outbound.dest_addr_npi,
                    destination_addr: outbound.dest_addr,
                    esm_class,
                    registered_delivery: 0,
                    data_coding: 0,
                    tlvs,
                };
                tokio::spawn(async move {
                    let _permit = permit;
                    let _guard = track_guard;
                    match reg_clone
                        .deliver_data_sm(sys_id.as_str(), data_pdu.clone(), Duration::from_secs(30))
                        .await
                    {
                        Ok(status) => {
                            debug!(system_id = %sys_id, ?status, "delivered SMPP DataSm receipt to ESME");
                        }
                        Err(DeliverError::NoBoundReceiver(_)) if router_clone.is_some() => {
                            let router = router_clone.expect("checked is_some");
                            match router.publish_data_sm(sys_id.as_str(), &data_pdu).await {
                                Ok(()) => {
                                    debug!(system_id = %sys_id, "forwarded SMPP DataSm receipt via ClusterEsmeRouter");
                                }
                                Err(err) => {
                                    warn!(system_id = %sys_id, error = %err, "failed to forward SMPP DataSm receipt via ClusterEsmeRouter");
                                }
                            }
                        }
                        Err(err) => {
                            warn!(system_id = %sys_id, error = %err, "failed to deliver SMPP DataSm receipt to ESME");
                        }
                    }
                });
            } else {
                let raw_body = outbound.short_message.unwrap_or_default();
                let short_message = if raw_body.len() > MAX_SHORT_MESSAGE_LEN {
                    tlvs.retain(|t| t.tag != tlv_tag::MESSAGE_PAYLOAD);
                    tlvs.push(Tlv::octet_string(tlv_tag::MESSAGE_PAYLOAD, raw_body));
                    Bytes::new()
                } else {
                    raw_body
                };
                let pdu = DeliverSm {
                    service_type: CompactString::default(),
                    source_addr_ton: outbound.source_addr_ton,
                    source_addr_npi: outbound.source_addr_npi,
                    source_addr: outbound.source_addr,
                    dest_addr_ton: outbound.dest_addr_ton,
                    dest_addr_npi: outbound.dest_addr_npi,
                    destination_addr: outbound.dest_addr,
                    esm_class,
                    protocol_id: 0,
                    priority_flag: 0,
                    schedule_delivery_time: CompactString::default(),
                    validity_period: CompactString::default(),
                    registered_delivery: 0,
                    replace_if_present_flag: 0,
                    data_coding: 0,
                    sm_default_msg_id: 0,
                    short_message,
                    tlvs,
                };
                tokio::spawn(async move {
                    let _permit = permit;
                    let _guard = track_guard;
                    match reg_clone
                        .deliver_to_user(sys_id.as_str(), pdu.clone(), Duration::from_secs(30))
                        .await
                    {
                        Ok(status) => {
                            debug!(system_id = %sys_id, ?status, "delivered SMPP receipt to ESME");
                        }
                        Err(DeliverError::NoBoundReceiver(_)) if router_clone.is_some() => {
                            let router = router_clone.expect("checked is_some");
                            match router.publish_deliver_sm(sys_id.as_str(), &pdu).await {
                                Ok(()) => {
                                    debug!(system_id = %sys_id, "forwarded SMPP receipt via ClusterEsmeRouter");
                                }
                                Err(err) => {
                                    warn!(system_id = %sys_id, error = %err, "failed to forward SMPP receipt via ClusterEsmeRouter");
                                }
                            }
                        }
                        Err(err) => {
                            warn!(system_id = %sys_id, error = %err, "failed to deliver SMPP receipt to ESME");
                        }
                    }
                });
            }
        }
    }
}

async fn spawn_http_dlr_task(
    url_owned: String,
    method_copy: smsg_core::HttpMethod,
    payload: HttpDlrPayload,
    extra_tlvs: Vec<CustomTlv>,
    tp_owned: Option<String>,
    cfg: EngineConfig,
    dispatch_ctx: Option<&DlrDispatchCtx>,
) {
    let permit = match dispatch_ctx {
        Some(ctx) => match ctx.semaphore.clone().try_acquire_owned() {
            Ok(p) => Some(p),
            Err(_) => match tokio::time::timeout(
                Duration::from_secs(5),
                ctx.semaphore.clone().acquire_owned(),
            )
            .await
            {
                Ok(Ok(p)) => Some(p),
                _ => {
                    warn!(url = %url_owned, "DLR dispatch concurrency limit saturated; dropping HTTP DLR callback");
                    return;
                }
            },
        },
        None => None,
    };
    let track_guard = dispatch_ctx.map(|ctx| ctx.tracker.track());
    let shared_client = dispatch_ctx.map(|ctx| ctx.http_client.clone());
    let telemetry = dispatch_ctx.map(|ctx| ctx.telemetry.clone());

    tokio::spawn(async move {
        let _permit = permit;
        let _guard = track_guard;
        if let Some(client) = shared_client {
            throw_http_dlr_with_client_and_telemetry(
                &client,
                &url_owned,
                method_copy,
                &payload,
                &extra_tlvs,
                tp_owned.as_deref(),
                &cfg,
                telemetry.as_deref(),
            )
            .await;
        } else {
            throw_http_dlr_with_tlvs(
                &url_owned,
                method_copy,
                &payload,
                &extra_tlvs,
                tp_owned.as_deref(),
                &cfg,
            )
            .await;
        }
    });
}
