use crate::cdr::{CdrEvent, CdrEventKind, CdrPipeline};
use crate::cluster_ha::ClusterEsmeRouter;
use crate::config::EngineConfig;
use crate::interceptor::{InterceptOutcome, InterceptorClient};
use crate::privacy::redact_content;
use crate::throwers::{HttpMoPayload, throw_http_mo};
use bytes::Bytes;
use chrono::Utc;
use compact_str::CompactString;
use smallvec::SmallVec;
use smsg_core::{Cid, CustomTlv, MoConnectorRef, RoutableMo, TlvValueType};
use smsg_router::{
    FilterContext, GatewaySnapshot, MoRouteKind, SnapshotStore, select_mo_connector,
};
use smsg_smpp::{DeliverError, DeliverSm, InboundPdu, SmppServerRegistry, Tlv, find_tlv, tlv_tag};
use smsg_sms::{MoReassembler, detect_multipart};
use std::sync::Arc;
use std::time::Duration;
use tracing::{debug, warn};
use uuid::Uuid;

/// Handles an inbound non-DLR `deliver_sm` or `data_sm` (MO message):
/// 1. Extracts `RoutableMo` + SAR TLVs.
/// 2. Runs optional MO Webhook Interceptor.
/// 3. Resolves `MORoutingTable` (`Default`, `Static`, `RandomRoundrobin`, `Weighted`, sequential `Failover`).
/// 4. SMPP Server targets receive raw segments; HTTP targets receive reassembled single messages
///    via `MoReassembler` (any-order safe) and `deliverSmThrower`.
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
    let (mut routable, sar, service_type, raw_tlvs) = extract_routable_mo(cid, &inbound);

    debug!(
        cid = %cid,
        from = %routable.source_addr,
        to = %routable.destination_addr,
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
            parts: 1,
            unit_rate_micros: 0,
            total_charge_micros: 0,
            short_message: cdr.format_short_message(&routable.short_message, config.log_privacy),
            status: CompactString::const_new("MO_RECEIVED"),
            status_code: None,
            dlr_err: None,
            trials: 1,
            tags: routable.tags.to_vec(),
        });
    }

    let snapshot = snapshots.load_full();

    // 1. Optional MO Webhook Interceptor
    if let Some(rule) = snapshot
        .mo_interceptors
        .resolve(&FilterContext::from_mo(&routable))
    {
        match interceptor_client.intercept_mo(rule, &mut routable).await {
            Ok(InterceptOutcome::Continue { .. }) => {}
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

    // 2. Resolve MO Route
    let Some(route) = snapshot
        .mo_routes
        .resolve(&FilterContext::from_mo(&routable))
    else {
        warn!(cid = %cid, from = %routable.source_addr, to = %routable.destination_addr, "no MO route matched");
        return;
    };

    // 3. Dispatch per route kind (sequential FailoverMO vs single selected target)
    match &route.kind {
        MoRouteKind::Failover(targets) => {
            dispatch_mo_failover(
                targets,
                &routable,
                sar,
                &service_type,
                &raw_tlvs,
                &snapshot,
                mo_reassembler,
                smpp_registry,
                cluster_esme_router,
                config,
            )
            .await;
        }
        _ => {
            let target = select_mo_connector(route, |c| match c {
                MoConnectorRef::Http(http_cid) => snapshot.http_connectors.contains_key(http_cid),
                MoConnectorRef::Smpps(sys_id) => {
                    smpp_registry.active_bind_count(sys_id.as_str()) > 0
                        || cluster_esme_router.is_some()
                }
            });
            if let Some(target) = target {
                dispatch_mo_target(
                    &target,
                    &routable,
                    sar,
                    &service_type,
                    &raw_tlvs,
                    &snapshot,
                    mo_reassembler,
                    smpp_registry,
                    cluster_esme_router,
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
    sar: Option<(u16, u8, u8)>,
    service_type: &CompactString,
    raw_tlvs: &[Tlv],
    snapshot: &GatewaySnapshot,
    mo_reassembler: &Arc<MoReassembler>,
    smpp_registry: &Arc<SmppServerRegistry>,
    cluster_esme_router: Option<&Arc<ClusterEsmeRouter>>,
    config: &EngineConfig,
) {
    // For HTTP FailoverMO, reassemble once before trying HTTP connectors sequentially.
    let is_http_failover = targets
        .first()
        .is_some_and(|t| matches!(t, MoConnectorRef::Http(_)));

    if is_http_failover {
        let Some(final_body) = reassemble_if_multipart(routable, sar, mo_reassembler) else {
            return;
        };
        let payload = build_http_mo_payload(routable, final_body);
        for target in targets {
            if let MoConnectorRef::Http(http_cid) = target {
                let Some(http_conn) = snapshot.http_connectors.get(http_cid) else {
                    warn!(http_cid = %http_cid, "MO HTTP connector not found in snapshot");
                    continue;
                };
                if throw_http_mo(
                    &http_conn.base_url,
                    http_conn.method,
                    &payload,
                    None,
                    config,
                )
                .await
                {
                    return;
                }
            }
        }
        warn!(cid = %routable.cid, "all FailoverMO HTTP connectors failed");
    } else {
        for target in targets {
            if let MoConnectorRef::Smpps(system_id) = target
                && deliver_mo_to_smpps(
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
        warn!(cid = %routable.cid, "all FailoverMO SMPP Server targets failed");
    }
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_mo_target(
    target: &MoConnectorRef,
    routable: &RoutableMo,
    sar: Option<(u16, u8, u8)>,
    service_type: &CompactString,
    raw_tlvs: &[Tlv],
    snapshot: &GatewaySnapshot,
    mo_reassembler: &Arc<MoReassembler>,
    smpp_registry: &Arc<SmppServerRegistry>,
    cluster_esme_router: Option<&Arc<ClusterEsmeRouter>>,
    config: &EngineConfig,
) {
    match target {
        MoConnectorRef::Smpps(system_id) => {
            // SMPP Server targets always receive raw segments directly without reassembly.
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
            let Some(final_body) = reassemble_if_multipart(routable, sar, mo_reassembler) else {
                return;
            };
            let payload = build_http_mo_payload(routable, final_body);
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

fn reassemble_if_multipart(
    routable: &RoutableMo,
    sar: Option<(u16, u8, u8)>,
    mo_reassembler: &Arc<MoReassembler>,
) -> Option<Bytes> {
    if let Some(hdr) = detect_multipart(
        routable.esm_class,
        routable.data_coding,
        &routable.short_message,
        sar,
    ) {
        let slice = routable.short_message.slice(hdr.body_offset..);
        mo_reassembler.insert(
            routable.cid.clone(),
            routable.source_addr.clone(),
            routable.destination_addr.clone(),
            hdr,
            slice,
        )
    } else {
        Some(routable.short_message.clone())
    }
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
    let mut tlvs = raw_tlvs.to_vec();
    for custom in &routable.custom_tlvs {
        if !tlvs.iter().any(|t| t.tag == custom.tag)
            && let Ok(wire) = Tlv::from_custom(custom)
        {
            tlvs.push(wire);
        }
    }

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
        short_message: routable.short_message.clone(),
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
        Err(DeliverError::NoBoundReceiver(_)) if cluster_esme_router.is_some() => {
            let router = cluster_esme_router.expect("checked is_some");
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

fn extract_custom_tlvs(tlvs: &[Tlv]) -> SmallVec<[CustomTlv; 4]> {
    tlvs.iter()
        .filter(|t| t.tag >= 0x1400)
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
