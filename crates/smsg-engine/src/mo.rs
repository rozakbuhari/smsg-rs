use crate::cdr::{CdrEvent, CdrEventKind, CdrPipeline};
use crate::cluster_ha::{ClusterEsmeRouter, ClusterMoReassembler};
use crate::config::EngineConfig;
use crate::dlr::TaskDrainTracker;
use crate::interceptor::{InterceptOutcome, InterceptorClient};
use crate::metrics::GatewayTelemetry;
use crate::privacy::redact_content;
use crate::throwers::{HttpMoPayload, throw_http_mo, throw_http_mo_with_client_and_telemetry};
use bytes::Bytes;
use chrono::Utc;
use compact_str::CompactString;
use parking_lot::Mutex;
use smallvec::SmallVec;
use smsg_core::{Cid, CustomTlv, MoConnectorRef, RoutableMo, TlvValueType};
use smsg_router::{
    FilterContext, GatewaySnapshot, MoRouteKind, SnapshotStore, select_mo_connector,
};
use smsg_smpp::{
    DeliverError, DeliverSm, InboundPdu, MAX_SHORT_MESSAGE_LEN, SmppServerRegistry, Tlv, find_tlv,
    tlv_tag,
};
use smsg_sms::{
    ESM_CLASS_UDHI, MoReassembler, NationalLanguageShift, decode_text_with_shift,
    detect_multipart_with_nli, strip_udh_and_parse_nli,
};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use tracing::{debug, warn};
use uuid::Uuid;

/// Maximum concurrent asynchronous MO interceptor / webhook dispatch tasks per engine.
pub const DEFAULT_MO_CONCURRENCY: usize = 256;
const NLI_CACHE_MAX_ENTRIES: usize = 10_000;
const NLI_CACHE_TTL: Duration = Duration::from_secs(300);

type NliKey = (Cid, CompactString, CompactString, u16, u8);

/// Shared runtime resources for bounded, non-HOL-blocking MO delivery and cluster reassembly.
#[derive(Clone)]
pub(crate) struct MoDispatchCtx {
    pub(crate) http_client: reqwest::Client,
    pub(crate) semaphore: Arc<Semaphore>,
    pub(crate) tracker: TaskDrainTracker,
    pub(crate) cluster_mo_reassembler: Option<Arc<ClusterMoReassembler>>,
    pub(crate) telemetry: Arc<GatewayTelemetry>,
    nli_cache: Arc<Mutex<HashMap<NliKey, (Instant, NationalLanguageShift)>>>,
}

impl MoDispatchCtx {
    pub(crate) fn new(
        http_client: reqwest::Client,
        tracker: TaskDrainTracker,
        telemetry: Arc<GatewayTelemetry>,
    ) -> Self {
        Self {
            http_client,
            semaphore: Arc::new(Semaphore::new(DEFAULT_MO_CONCURRENCY)),
            tracker,
            cluster_mo_reassembler: None,
            telemetry,
            nli_cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn record_nli(&self, key: NliKey, nli: NationalLanguageShift) {
        if nli.is_default() {
            return;
        }
        let now = Instant::now();
        let mut guard = self.nli_cache.lock();
        if guard.len() >= NLI_CACHE_MAX_ENTRIES {
            guard.retain(|_, (ts, _)| now.duration_since(*ts) < NLI_CACHE_TTL);
            if guard.len() >= NLI_CACHE_MAX_ENTRIES
                && let Some(oldest) = guard
                    .iter()
                    .min_by_key(|(_, (ts, _))| *ts)
                    .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest);
            }
        }
        guard.insert(key, (now, nli));
    }

    fn take_nli(&self, key: &NliKey) -> NationalLanguageShift {
        self.nli_cache
            .lock()
            .remove(key)
            .map(|(_, nli)| nli)
            .unwrap_or(NationalLanguageShift::DEFAULT)
    }
}

/// Handles an inbound non-DLR `deliver_sm` or `data_sm` (MO message):
/// 1. Extracts `RoutableMo` + SAR TLVs + all non-payload/non-SAR TLVs.
/// 2. Reassembles multipart MOs (with NLI UDH decoding, cluster-coordinated via NATS KV when
///    running in Cluster Mode) BEFORE MO interceptors & `ShortMessageFilter` route matching.
/// 3. Runs optional MO Webhook Interceptor and resolves `MORoutingTable` (`Default`, `Static`,
///    `RandomRoundrobin`, `Weighted`, mixed-type sequential `Failover`).
/// 4. Dispatches via a bounded Semaphore-gated task pool when `dispatch_ctx` is attached so
///    slow MO webhooks never HOL-block SMSC binds.
#[allow(clippy::too_many_arguments)]
pub async fn handle_inbound_mo(
    cid: &Cid,
    inbound: InboundPdu,
    snapshots: &Arc<SnapshotStore>,
    interceptor_client: &Arc<InterceptorClient>,
    mo_reassembler: &Arc<MoReassembler>,
    smpp_registry: &Arc<SmppServerRegistry>,
    cluster_esme_router: Option<&Arc<ClusterEsmeRouter>>,
    cdr: &Arc<CdrPipeline>,
    config: &EngineConfig,
) {
    handle_inbound_mo_with_ctx(
        cid,
        inbound,
        snapshots,
        interceptor_client,
        mo_reassembler,
        smpp_registry,
        cluster_esme_router,
        cdr,
        config,
        None,
    )
    .await;
}

fn filter_uses_short_message(f: &smsg_router::FilterDef) -> bool {
    match f {
        smsg_router::FilterDef::ShortMessage(_) | smsg_router::FilterDef::Length { .. } => true,
        smsg_router::FilterDef::Not(inner) => filter_uses_short_message(inner),
        smsg_router::FilterDef::Any(list) => list.iter().any(filter_uses_short_message),
        _ => false,
    }
}

fn route_is_smpps_only(kind: &MoRouteKind) -> bool {
    match kind {
        MoRouteKind::Default(c) | MoRouteKind::Static(c) => matches!(c, MoConnectorRef::Smpps(_)),
        MoRouteKind::RandomRoundrobin(list) | MoRouteKind::Failover(list) => {
            !list.is_empty() && list.iter().all(|c| matches!(c, MoConnectorRef::Smpps(_)))
        }
        MoRouteKind::Weighted(list) => {
            !list.is_empty()
                && list
                    .iter()
                    .all(|t| matches!(t.connector, MoConnectorRef::Smpps(_)))
        }
    }
}

/// Returns `true` iff this multipart MO segment is guaranteed to route directly to an
/// SMPP Server pass-through target without any MO interceptor or `ShortMessage` filter
/// needing the reassembled body.
fn is_raw_smpps_passthrough(snapshot: &GatewaySnapshot, routable: &RoutableMo) -> bool {
    let ctx = FilterContext::from_mo(routable);
    if snapshot.mo_interceptors.resolve(&ctx).is_some()
        || snapshot
            .mo_interceptors
            .routes()
            .any(|r| r.filters.iter().any(filter_uses_short_message))
    {
        return false;
    }
    let Some(route) = snapshot.mo_routes.resolve(&ctx) else {
        return false;
    };
    if !route_is_smpps_only(&route.kind) || route.filters.iter().any(filter_uses_short_message) {
        return false;
    }
    // Ensure no higher-order MO route depends on ShortMessage/Length that could match after reassembly.
    !snapshot
        .mo_routes
        .routes()
        .any(|r| r.order > route.order && r.filters.iter().any(filter_uses_short_message))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_inbound_mo_with_ctx(
    cid: &Cid,
    inbound: InboundPdu,
    snapshots: &Arc<SnapshotStore>,
    interceptor_client: &Arc<InterceptorClient>,
    mo_reassembler: &Arc<MoReassembler>,
    smpp_registry: &Arc<SmppServerRegistry>,
    cluster_esme_router: Option<&Arc<ClusterEsmeRouter>>,
    cdr: &Arc<CdrPipeline>,
    config: &EngineConfig,
    dispatch_ctx: Option<&MoDispatchCtx>,
) {
    let (mut routable, sar, service_type, mut raw_tlvs) = extract_routable_mo(cid, &inbound);

    // 1. Run multipart reassembly & NLI UDH extraction BEFORE MO interceptors and MO route
    //    matching (`ShortMessageFilter`) so UDH prefixes never break text filters (`jookies/jasmin#513`).
    //    Pure SMPP-to-SMPP pass-through routes (no MO interceptor, no ShortMessage filter) keep
    //    raw segments intact for downstream ESME reassembly.
    let initial_snapshot = snapshots.load_full();
    let raw_passthrough = is_raw_smpps_passthrough(&initial_snapshot, &routable);

    let (mp_hdr, mut nli) = if raw_passthrough {
        (None, NationalLanguageShift::DEFAULT)
    } else {
        detect_multipart_with_nli(
            routable.esm_class,
            routable.data_coding,
            &routable.short_message,
            sar,
        )
    };
    let mut parts_count: u8 = 1;

    if let Some(hdr) = mp_hdr {
        let slice = routable.short_message.slice(hdr.body_offset..);
        if hdr.total <= 1 {
            routable.short_message = slice;
            routable.esm_class &= !ESM_CLASS_UDHI;
            strip_sar_tlvs(&mut raw_tlvs);
        } else {
            parts_count = hdr.total;
            let assembled = if let Some(cluster_reass) =
                dispatch_ctx.and_then(|c| c.cluster_mo_reassembler.as_ref())
            {
                match cluster_reass
                    .insert(
                        &routable.cid,
                        routable.source_addr.as_str(),
                        routable.destination_addr.as_str(),
                        hdr,
                        nli,
                        slice.clone(),
                    )
                    .await
                {
                    Ok(opt) => opt,
                    Err(err) => {
                        warn!(cid = %cid, error = %err, "ClusterMoReassembler failed; falling back to local MoReassembler");
                        local_reassemble_with_nli(
                            &routable,
                            hdr,
                            nli,
                            slice,
                            mo_reassembler,
                            dispatch_ctx,
                        )
                    }
                }
            } else {
                local_reassemble_with_nli(&routable, hdr, nli, slice, mo_reassembler, dispatch_ctx)
            };

            let Some((full_body, final_nli)) = assembled else {
                debug!(
                    cid = %cid,
                    from = %routable.source_addr,
                    ref_num = hdr.ref_num,
                    seq = hdr.seq,
                    total = hdr.total,
                    "buffered multipart MO segment awaiting completion"
                );
                return;
            };
            routable.short_message = full_body;
            nli = final_nli;
            routable.esm_class &= !ESM_CLASS_UDHI;
            strip_sar_tlvs(&mut raw_tlvs);
        }
    } else if (routable.esm_class & ESM_CLASS_UDHI) != 0 && !nli.is_default() {
        let (offset, parsed_nli) =
            strip_udh_and_parse_nli(routable.esm_class, &routable.short_message);
        if offset > 0 && offset <= routable.short_message.len() {
            routable.short_message = routable.short_message.slice(offset..);
            routable.esm_class &= !ESM_CLASS_UDHI;
        }
        nli = parsed_nli;
    }

    debug!(
        cid = %cid,
        from = %routable.source_addr,
        to = %routable.destination_addr,
        parts = parts_count,
        content = %redact_content(&routable.short_message, config.log_privacy),
        "received inbound MO"
    );

    if cdr.is_enabled() {
        cdr.emit(CdrEvent {
            kind: CdrEventKind::MoReceived,
            ts: routable.datetime,
            msg_id: Uuid::now_v7(),
            server_msgid: None,
            client_ref: None,
            uid: None,
            gid: None,
            source_connector: CompactString::new(cid.as_str()),
            routed_cid: Some(CompactString::new(cid.as_str())),
            source_addr: routable.source_addr.clone(),
            destination_addr: routable.destination_addr.clone(),
            parts: parts_count,
            unit_rate_micros: 0,
            total_charge_micros: 0,
            short_message: cdr.format_short_message(&routable.short_message, config.log_privacy),
            status: CompactString::const_new("MO_RECEIVED"),
            status_code: None,
            dlr_err: None,
            trials: 1,
            tags: routable.tags.to_vec(),
            custom_tlvs: routable.custom_tlvs.to_vec(),
        });
    }

    let decoded_nli_text = (!nli.is_default())
        .then(|| decode_text_with_shift(&routable.short_message, routable.data_coding, nli));

    if let Some(ctx) = dispatch_ctx {
        // Decouple MO webhook interceptor + HTTP/SMPP delivery from the bind's `inbound_task`
        // via a bounded Semaphore-gated task pool so slow webhooks never HOL-block SMSC binds.
        let permit = match ctx.semaphore.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => match tokio::time::timeout(
                Duration::from_secs(5),
                ctx.semaphore.clone().acquire_owned(),
            )
            .await
            {
                Ok(Ok(p)) => p,
                _ => {
                    warn!(cid = %cid, "MO dispatch concurrency limit saturated; dropping MO");
                    return;
                }
            },
        };
        let guard = ctx.tracker.track();
        let http_client = Some(ctx.http_client.clone());
        let telemetry = Some(ctx.telemetry.clone());
        let cid_owned = cid.clone();
        let snapshots_owned = Arc::clone(snapshots);
        let interceptor_owned = Arc::clone(interceptor_client);
        let registry_owned = Arc::clone(smpp_registry);
        let router_owned = cluster_esme_router.cloned();
        let cfg_owned = config.clone();

        tokio::spawn(async move {
            let _permit = permit;
            let _guard = guard;
            process_reassembled_mo(
                &cid_owned,
                routable,
                decoded_nli_text,
                service_type,
                raw_tlvs,
                &snapshots_owned,
                &interceptor_owned,
                &registry_owned,
                router_owned.as_ref(),
                http_client.as_ref(),
                telemetry.as_deref(),
                &cfg_owned,
            )
            .await;
        });
    } else {
        process_reassembled_mo(
            cid,
            routable,
            decoded_nli_text,
            service_type,
            raw_tlvs,
            snapshots,
            interceptor_client,
            smpp_registry,
            cluster_esme_router,
            None,
            None,
            config,
        )
        .await;
    }
}

fn local_reassemble_with_nli(
    routable: &RoutableMo,
    hdr: smsg_sms::MultipartHeader,
    nli: NationalLanguageShift,
    slice: Bytes,
    mo_reassembler: &Arc<MoReassembler>,
    dispatch_ctx: Option<&MoDispatchCtx>,
) -> Option<(Bytes, NationalLanguageShift)> {
    let nli_key = (
        routable.cid.clone(),
        routable.source_addr.clone(),
        routable.destination_addr.clone(),
        hdr.ref_num,
        hdr.total,
    );
    if let Some(ctx) = dispatch_ctx
        && !nli.is_default()
    {
        ctx.record_nli(nli_key.clone(), nli);
    }
    let assembled = mo_reassembler.insert(
        routable.cid.clone(),
        routable.source_addr.clone(),
        routable.destination_addr.clone(),
        hdr,
        slice,
    )?;
    let final_nli = if !nli.is_default() {
        nli
    } else if let Some(ctx) = dispatch_ctx {
        ctx.take_nli(&nli_key)
    } else {
        NationalLanguageShift::DEFAULT
    };
    Some((assembled, final_nli))
}

fn resolve_mo_with_nli<'a, R>(
    table: &'a smsg_router::CompiledTable<R>,
    routable: &RoutableMo,
    decoded_nli_text: Option<&str>,
) -> Option<&'a R> {
    if let Some(decoded) = decoded_nli_text {
        let mut ctx = FilterContext::from_mo(routable);
        ctx.short_message = decoded.as_bytes();
        // data_coding=4 decodes via UTF-8 lossy in smsg-router, allowing ShortMessageFilter
        // regexes to match Turkish/Spanish/Portuguese NLI characters accurately.
        ctx.data_coding = 4;
        if let Some(hit) = table.resolve(&ctx) {
            return Some(hit);
        }
    }
    table.resolve(&FilterContext::from_mo(routable))
}

#[allow(clippy::too_many_arguments)]
async fn process_reassembled_mo(
    cid: &Cid,
    mut routable: RoutableMo,
    mut decoded_nli_text: Option<String>,
    service_type: CompactString,
    raw_tlvs: Vec<Tlv>,
    snapshots: &Arc<SnapshotStore>,
    interceptor_client: &Arc<InterceptorClient>,
    smpp_registry: &Arc<SmppServerRegistry>,
    cluster_esme_router: Option<&Arc<ClusterEsmeRouter>>,
    http_client: Option<&reqwest::Client>,
    telemetry: Option<&GatewayTelemetry>,
    config: &EngineConfig,
) {
    let snapshot = snapshots.load_full();

    // 2. Optional MO Webhook Interceptor (runs post-reassembly)
    if let Some(rule) = resolve_mo_with_nli(
        &snapshot.mo_interceptors,
        &routable,
        decoded_nli_text.as_deref(),
    ) {
        match interceptor_client.intercept_mo(rule, &mut routable).await {
            Ok(InterceptOutcome::Continue {
                mutated_body_or_coding,
            }) => {
                if mutated_body_or_coding {
                    // Interceptor replaced body/coding directly; drop stale NLI decode override.
                    decoded_nli_text = None;
                }
            }
            Ok(InterceptOutcome::ShortCircuitOk { message_id }) => {
                debug!(cid = %cid, %message_id, "MO short-circuited by interceptor");
                return;
            }
            Err(err) => {
                warn!(cid = %cid, error = %err, "MO rejected/failed by interceptor");
                return;
            }
        }
    }

    // 3. Resolve MO Route (runs post-reassembly & post-interceptor)
    let Some(route) =
        resolve_mo_with_nli(&snapshot.mo_routes, &routable, decoded_nli_text.as_deref())
    else {
        warn!(cid = %cid, from = %routable.source_addr, to = %routable.destination_addr, "no MO route matched");
        return;
    };

    // 4. Dispatch per route kind (unified mixed-type sequential FailoverMO vs single target)
    match &route.kind {
        MoRouteKind::Failover(targets) => {
            dispatch_mo_failover(
                targets,
                &routable,
                decoded_nli_text.as_deref(),
                &service_type,
                &raw_tlvs,
                &snapshot,
                smpp_registry,
                cluster_esme_router,
                http_client,
                telemetry,
                config,
            )
            .await;
        }
        _ => {
            let target = select_mo_connector(route, |c| match c {
                MoConnectorRef::Http(http_cid) => snapshot.http_connectors.contains_key(http_cid),
                MoConnectorRef::Smpps(sys_id) => {
                    smpp_registry.active_bind_count(sys_id.as_str()) > 0
                        || cluster_esme_router
                            .is_some_and(|r| r.is_esme_bound_in_cluster(sys_id.as_str()))
                }
            });
            if let Some(target) = target {
                dispatch_mo_target(
                    &target,
                    &routable,
                    decoded_nli_text.as_deref(),
                    &service_type,
                    &raw_tlvs,
                    &snapshot,
                    smpp_registry,
                    cluster_esme_router,
                    http_client,
                    telemetry,
                    config,
                )
                .await;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_mo_failover(
    targets: &[MoConnectorRef],
    routable: &RoutableMo,
    decoded_nli_text: Option<&str>,
    service_type: &CompactString,
    raw_tlvs: &[Tlv],
    snapshot: &GatewaySnapshot,
    smpp_registry: &Arc<SmppServerRegistry>,
    cluster_esme_router: Option<&Arc<ClusterEsmeRouter>>,
    http_client: Option<&reqwest::Client>,
    telemetry: Option<&GatewayTelemetry>,
    config: &EngineConfig,
) {
    let mut cached_http_payload: Option<HttpMoPayload> = None;

    for target in targets {
        match target {
            MoConnectorRef::Http(http_cid) => {
                let Some(http_conn) = snapshot.http_connectors.get(http_cid) else {
                    warn!(http_cid = %http_cid, "MO HTTP connector not found in snapshot");
                    continue;
                };
                let payload = cached_http_payload.get_or_insert_with(|| {
                    build_http_mo_payload(routable, routable.short_message.clone())
                });
                let ok = match http_client {
                    Some(client) => {
                        throw_http_mo_with_client_and_telemetry(
                            client,
                            &http_conn.base_url,
                            http_conn.method,
                            payload,
                            decoded_nli_text,
                            None,
                            config,
                            telemetry,
                        )
                        .await
                    }
                    None => {
                        throw_http_mo(&http_conn.base_url, http_conn.method, payload, None, config)
                            .await
                    }
                };
                if ok {
                    return;
                }
            }
            MoConnectorRef::Smpps(system_id) => {
                if deliver_mo_to_smpps(
                    system_id,
                    routable,
                    service_type,
                    raw_tlvs,
                    smpp_registry,
                    cluster_esme_router,
                )
                .await
                {
                    return;
                }
            }
        }
    }
    warn!(cid = %routable.cid, "all FailoverMO targets failed");
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_mo_target(
    target: &MoConnectorRef,
    routable: &RoutableMo,
    decoded_nli_text: Option<&str>,
    service_type: &CompactString,
    raw_tlvs: &[Tlv],
    snapshot: &GatewaySnapshot,
    smpp_registry: &Arc<SmppServerRegistry>,
    cluster_esme_router: Option<&Arc<ClusterEsmeRouter>>,
    http_client: Option<&reqwest::Client>,
    telemetry: Option<&GatewayTelemetry>,
    config: &EngineConfig,
) {
    match target {
        MoConnectorRef::Smpps(system_id) => {
            let _ = deliver_mo_to_smpps(
                system_id,
                routable,
                service_type,
                raw_tlvs,
                smpp_registry,
                cluster_esme_router,
            )
            .await;
        }
        MoConnectorRef::Http(http_cid) => {
            let Some(http_conn) = snapshot.http_connectors.get(http_cid) else {
                warn!(http_cid = %http_cid, "MO HTTP connector not found in snapshot");
                return;
            };
            let payload = build_http_mo_payload(routable, routable.short_message.clone());
            match http_client {
                Some(client) => {
                    let _ = throw_http_mo_with_client_and_telemetry(
                        client,
                        &http_conn.base_url,
                        http_conn.method,
                        &payload,
                        decoded_nli_text,
                        None,
                        config,
                        telemetry,
                    )
                    .await;
                }
                None => {
                    let _ = throw_http_mo(
                        &http_conn.base_url,
                        http_conn.method,
                        &payload,
                        None,
                        config,
                    )
                    .await;
                }
            }
        }
    }
}

fn strip_sar_tlvs(tlvs: &mut Vec<Tlv>) {
    tlvs.retain(|t| {
        !matches!(
            t.tag,
            tlv_tag::SAR_MSG_REF_NUM | tlv_tag::SAR_TOTAL_SEGMENTS | tlv_tag::SAR_SEGMENT_SEQNUM
        )
    });
}

fn build_http_mo_payload(routable: &RoutableMo, body: Bytes) -> HttpMoPayload {
    HttpMoPayload {
        id: Uuid::now_v7(),
        from: routable.source_addr.clone(),
        to: routable.destination_addr.clone(),
        origin_connector: routable.cid.clone(),
        raw_content: body.to_vec(),
        priority: routable.priority_flag,
        coding: routable.data_coding,
        validity: routable.validity_period.clone(),
        custom_tlvs: routable.custom_tlvs.iter().cloned().collect(),
    }
}

async fn deliver_mo_to_smpps(
    system_id: &CompactString,
    routable: &RoutableMo,
    service_type: &CompactString,
    raw_tlvs: &[Tlv],
    smpp_registry: &Arc<SmppServerRegistry>,
    cluster_esme_router: Option<&Arc<ClusterEsmeRouter>>,
) -> bool {
    // Strip any incoming `message_payload` (0x0424) TLV so we strictly satisfy SMPP v3.4
    // §4.6.1 / §5.3.2.32 (never emitting both `short_message` and `message_payload` together,
    // and switching cleanly to `message_payload` when payload > 254 octets).
    let mut tlvs: Vec<Tlv> = raw_tlvs
        .iter()
        .filter(|t| t.tag != tlv_tag::MESSAGE_PAYLOAD)
        .cloned()
        .collect();
    for custom in &routable.custom_tlvs {
        if custom.tag != tlv_tag::MESSAGE_PAYLOAD
            && !tlvs.iter().any(|t| t.tag == custom.tag)
            && let Ok(wire) = Tlv::from_custom(custom)
        {
            tlvs.push(wire);
        }
    }

    let short_message = if routable.short_message.len() > MAX_SHORT_MESSAGE_LEN {
        tlvs.push(Tlv::octet_string(
            tlv_tag::MESSAGE_PAYLOAD,
            routable.short_message.clone(),
        ));
        Bytes::new()
    } else {
        routable.short_message.clone()
    };

    let pdu = DeliverSm {
        service_type: service_type.clone(),
        source_addr_ton: routable.source_addr_ton,
        source_addr_npi: routable.source_addr_npi,
        source_addr: routable.source_addr.clone(),
        dest_addr_ton: routable.dest_addr_ton,
        dest_addr_npi: routable.dest_addr_npi,
        destination_addr: routable.destination_addr.clone(),
        esm_class: routable.esm_class,
        protocol_id: 0,
        priority_flag: routable.priority_flag,
        schedule_delivery_time: CompactString::default(),
        validity_period: routable.validity_period.clone().unwrap_or_default(),
        registered_delivery: 0,
        replace_if_present_flag: 0,
        data_coding: routable.data_coding,
        sm_default_msg_id: 0,
        short_message,
        tlvs,
    };

    match smpp_registry
        .deliver_to_user(system_id.as_str(), pdu.clone(), Duration::from_secs(30))
        .await
    {
        Ok(status) => {
            debug!(system_id = %system_id, ?status, "delivered MO to SMPP Server user");
            status.is_ok()
        }
        Err(DeliverError::NoBoundReceiver(_))
            if cluster_esme_router
                .is_some_and(|r| r.is_esme_bound_in_cluster(system_id.as_str())) =>
        {
            let router = cluster_esme_router.expect("checked is_some_and");
            match router.publish_deliver_sm(system_id.as_str(), &pdu).await {
                Ok(()) => {
                    debug!(system_id = %system_id, "forwarded MO via ClusterEsmeRouter");
                    true
                }
                Err(err) => {
                    warn!(system_id = %system_id, error = %err, "failed to forward MO via ClusterEsmeRouter");
                    false
                }
            }
        }
        Err(err) => {
            warn!(system_id = %system_id, error = %err, "failed to deliver MO to SMPP Server user");
            false
        }
    }
}

fn extract_sar(tlvs: &[Tlv]) -> Option<(u16, u8, u8)> {
    let ref_num = find_tlv(tlvs, tlv_tag::SAR_MSG_REF_NUM).and_then(Tlv::as_u16)?;
    let total = find_tlv(tlvs, tlv_tag::SAR_TOTAL_SEGMENTS).and_then(Tlv::as_u8)?;
    let seq = find_tlv(tlvs, tlv_tag::SAR_SEGMENT_SEQNUM).and_then(Tlv::as_u8)?;
    Some((ref_num, total, seq))
}

/// Preserves ALL non-payload, non-SAR TLVs (both standard `< 0x1400` like `0x0501`/`0x060B`
/// and vendor `>= 0x1400`) on HTTP MO webhooks and MO interceptors.
fn extract_custom_tlvs(tlvs: &[Tlv]) -> SmallVec<[CustomTlv; 4]> {
    tlvs.iter()
        .filter(|t| {
            !matches!(
                t.tag,
                tlv_tag::MESSAGE_PAYLOAD
                    | tlv_tag::SAR_MSG_REF_NUM
                    | tlv_tag::SAR_TOTAL_SEGMENTS
                    | tlv_tag::SAR_SEGMENT_SEQNUM
            )
        })
        .map(|t| CustomTlv {
            tag: t.tag,
            value_type: TlvValueType::OctetString,
            value: t.value.clone(),
        })
        .collect()
}

type ExtractedMo = (RoutableMo, Option<(u16, u8, u8)>, CompactString, Vec<Tlv>);

fn extract_routable_mo(cid: &Cid, inbound: &InboundPdu) -> ExtractedMo {
    match inbound {
        InboundPdu::DeliverSm { pdu, .. } => {
            let short_message = Bytes::copy_from_slice(pdu.effective_message_bytes());
            let sar = extract_sar(&pdu.tlvs);
            let custom_tlvs = extract_custom_tlvs(&pdu.tlvs);
            let validity_period =
                (!pdu.validity_period.is_empty()).then(|| pdu.validity_period.clone());
            let routable = RoutableMo {
                cid: cid.clone(),
                source_addr: pdu.source_addr.clone(),
                destination_addr: pdu.destination_addr.clone(),
                short_message,
                data_coding: pdu.data_coding,
                esm_class: pdu.esm_class,
                priority_flag: pdu.priority_flag,
                validity_period,
                source_addr_ton: pdu.source_addr_ton,
                source_addr_npi: pdu.source_addr_npi,
                dest_addr_ton: pdu.dest_addr_ton,
                dest_addr_npi: pdu.dest_addr_npi,
                tags: SmallVec::new(),
                custom_tlvs,
                datetime: Utc::now(),
            };
            (routable, sar, pdu.service_type.clone(), pdu.tlvs.clone())
        }
        InboundPdu::DataSm { pdu, .. } => {
            let short_message = Bytes::copy_from_slice(pdu.effective_message_bytes());
            let sar = extract_sar(&pdu.tlvs);
            let custom_tlvs = extract_custom_tlvs(&pdu.tlvs);
            let routable = RoutableMo {
                cid: cid.clone(),
                source_addr: pdu.source_addr.clone(),
                destination_addr: pdu.destination_addr.clone(),
                short_message,
                data_coding: pdu.data_coding,
                esm_class: pdu.esm_class,
                priority_flag: 0,
                validity_period: None,
                source_addr_ton: pdu.source_addr_ton,
                source_addr_npi: pdu.source_addr_npi,
                dest_addr_ton: pdu.dest_addr_ton,
                dest_addr_npi: pdu.dest_addr_npi,
                tags: SmallVec::new(),
                custom_tlvs,
                datetime: Utc::now(),
            };
            (routable, sar, pdu.service_type.clone(), pdu.tlvs.clone())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, http::StatusCode, routing::post};
    use smsg_core::{HttpConnector, HttpMethod};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn dispatch_mo_failover_iterates_mixed_smpps_and_http_targets_in_order() {
        let http_hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = http_hits.clone();
        let app = Router::new().route(
            "/mo",
            post(move || {
                let h = hits_bg.clone();
                async move {
                    h.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::OK, crate::throwers::JASMIN_ACK_BODY)
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let http_cid = Cid::new("http_backup").unwrap();
        let mut snapshot = GatewaySnapshot::default();
        snapshot.http_connectors.insert(
            http_cid.clone(),
            HttpConnector {
                cid: http_cid.clone(),
                base_url: format!("http://{addr}/mo"),
                method: HttpMethod::Post,
            },
        );
        let routable = RoutableMo {
            cid: Cid::new_unchecked("smsc1"),
            source_addr: CompactString::const_new("628111"),
            destination_addr: CompactString::const_new("2001"),
            short_message: Bytes::from_static(b"HELLO"),
            data_coding: 0,
            esm_class: 0,
            priority_flag: 0,
            validity_period: None,
            source_addr_ton: 1,
            source_addr_npi: 1,
            dest_addr_ton: 2,
            dest_addr_npi: 1,
            tags: SmallVec::new(),
            custom_tlvs: SmallVec::new(),
            datetime: Utc::now(),
        };
        let registry = Arc::new(SmppServerRegistry::new());
        let cfg = EngineConfig {
            allow_private_webhooks: true,
            mo_max_retries: 0,
            ..Default::default()
        };

        // Target 0 is an unbound SMPP ESME; target 1 is a live HTTP backup.
        let targets = vec![
            MoConnectorRef::Smpps(CompactString::const_new("unbound_esme")),
            MoConnectorRef::Http(http_cid),
        ];
        dispatch_mo_failover(
            &targets,
            &routable,
            None,
            &CompactString::default(),
            &[],
            &snapshot,
            &registry,
            None,
            None,
            None,
            &cfg,
        )
        .await;
        assert_eq!(
            http_hits.load(Ordering::SeqCst),
            1,
            "mixed FailoverMO must fail over from unbound SMPP target to HTTP backup"
        );
        server.abort();
    }
}
