use crate::cdr::{CdrEvent, CdrEventKind, CdrPipeline};
use crate::cluster_ha::ClusterEsmeRouter;
use crate::config::EngineConfig;
use crate::throwers::{HttpDlrPayload, throw_http_dlr};
use chrono::Utc;
use compact_str::CompactString;
use smsg_core::{Cid, DlrLevel, DlrMsgIdBase};
use smsg_smpp::{
    DataSm, DeliverError, DeliverSm, InboundPdu, SmppServerRegistry, Tlv, find_tlv, tlv_tag,
};
use smsg_sms::{
    ESM_CLASS_DELIVERY_RECEIPT, OutboundReceiptParams, build_outbound_receipt,
    default_dlr_dlvrd_for_stat, default_dlr_err_for_stat, is_final_dlr_state, normalize_smsc_id,
    parse_dlr,
};
use smsg_store::{DlrKey, DlrOrigin, DlrReceiptRecord, DlrRegistration, DlrStore};
use std::sync::Arc;
use std::time::Duration;
use tracing::{debug, warn};
use uuid::Uuid;

/// Returns `true` if an inbound `deliver_sm` or `data_sm` carries an SMSC Delivery Receipt.
pub fn is_inbound_dlr(inbound: &InboundPdu) -> bool {
    match inbound {
        InboundPdu::DeliverSm { pdu, .. } => {
            pdu.is_delivery_receipt()
                || (find_tlv(&pdu.tlvs, tlv_tag::RECEIPTED_MESSAGE_ID).is_some()
                    && find_tlv(&pdu.tlvs, tlv_tag::MESSAGE_STATE).is_some())
        }
        InboundPdu::DataSm { pdu, .. } => {
            (pdu.esm_class & ESM_CLASS_DELIVERY_RECEIPT) != 0
                || (find_tlv(&pdu.tlvs, tlv_tag::RECEIPTED_MESSAGE_ID).is_some()
                    && find_tlv(&pdu.tlvs, tlv_tag::MESSAGE_STATE).is_some())
        }
    }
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
    let parsed = match inbound {
        InboundPdu::DeliverSm { pdu, .. } => parse_deliver_sm_dlr(pdu),
        InboundPdu::DataSm { pdu, .. } => parse_data_sm_dlr(pdu),
    };

    let Some(parsed) = parsed else {
        warn!(cid = %cid, "inbound DLR PDU could not be parsed (missing id or stat)");
        return;
    };

    let canonical_id = normalize_smsc_id(&parsed.id, dlr_msgid_base);
    let receipt = DlrReceiptRecord {
        id_smsc: parsed.id,
        sub: parsed.sub,
        dlvrd: parsed.dlvrd,
        submit_date: parsed.submit_date,
        done_date: parsed.done_date,
        stat: parsed.stat.clone(),
        err: parsed.err,
        text: parsed.text,
        is_final: is_final_dlr_state(&parsed.stat),
    };

    let key = DlrKey::new(cid.clone(), canonical_id.clone());
    match dlr_store.on_receipt(key, receipt.clone()).await {
        Ok(Some(reg)) => {
            debug!(
                cid = %cid,
                smsc_id = %canonical_id,
                parent_msg_id = %reg.parent_msg_id,
                stat = %receipt.stat,
                "correlated inbound DLR receipt"
            );
            emit_dlr_cdr(cdr, cid, &reg, &receipt);
            dispatch_dlr_receipt(&reg, &receipt, smpp_registry, cluster_esme_router, config).await;
        }
        Ok(None) => {
            debug!(
                cid = %cid,
                smsc_id = %canonical_id,
                stat = %receipt.stat,
                "stashed early DLR or ignored already-dispatched receipt"
            );
        }
        Err(err) => {
            warn!(cid = %cid, smsc_id = %canonical_id, error = %err, "DlrStore::on_receipt failed");
        }
    }
}

fn parse_deliver_sm_dlr(pdu: &DeliverSm) -> Option<smsg_sms::ParsedDlr> {
    let payload_tlv = find_tlv(&pdu.tlvs, tlv_tag::MESSAGE_PAYLOAD).map(|t| t.value.as_ref());
    let receipted_id = find_tlv(&pdu.tlvs, tlv_tag::RECEIPTED_MESSAGE_ID).map(Tlv::as_c_str_lossy);
    let msg_state = find_tlv(&pdu.tlvs, tlv_tag::MESSAGE_STATE).and_then(Tlv::as_u8);
    parse_dlr(
        &pdu.short_message,
        payload_tlv,
        receipted_id.as_deref(),
        msg_state,
    )
}

fn parse_data_sm_dlr(pdu: &DataSm) -> Option<smsg_sms::ParsedDlr> {
    let payload_tlv = find_tlv(&pdu.tlvs, tlv_tag::MESSAGE_PAYLOAD).map(|t| t.value.as_ref());
    let receipted_id = find_tlv(&pdu.tlvs, tlv_tag::RECEIPTED_MESSAGE_ID).map(Tlv::as_c_str_lossy);
    let msg_state = find_tlv(&pdu.tlvs, tlv_tag::MESSAGE_STATE).and_then(Tlv::as_u8);
    parse_dlr(b"", payload_tlv, receipted_id.as_deref(), msg_state)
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
            let url_owned = url.clone();
            let method_copy = *method;
            let tp_owned = traceparent.clone();
            let cfg = config.clone();
            tokio::spawn(async move {
                throw_http_dlr(&url_owned, method_copy, &payload, tp_owned.as_deref(), &cfg).await;
            });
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
                dispatch_dlr_receipt(&reg, &synthetic, smpp_registry, cluster_esme_router, config)
                    .await;
            }
        }
    }
}

/// Emits a [`CdrEventKind::DlrUpdated`] event for a correlated carrier delivery receipt.
pub(crate) fn emit_dlr_cdr(
    cdr: &CdrPipeline,
    cid: &Cid,
    reg: &DlrRegistration,
    receipt: &DlrReceiptRecord,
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
            let url_owned = url.clone();
            let method_copy = *method;
            let tp_owned = traceparent.clone();
            let cfg = config.clone();
            tokio::spawn(async move {
                throw_http_dlr(&url_owned, method_copy, &payload, tp_owned.as_deref(), &cfg).await;
            });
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
            // Respect SMPP registered_delivery bits 0..1:
            // 0x00 = no receipt; 0x01 = success & failure; 0x02 = failure only.
            let rd_mode = registered_delivery & 0x03;
            if rd_mode == 0 {
                return;
            }
            if rd_mode == 0x02 && receipt.stat.eq_ignore_ascii_case("DELIVRD") {
                return;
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

            let mut tlvs = vec![
                Tlv::c_octet_string(
                    tlv_tag::RECEIPTED_MESSAGE_ID,
                    outbound.receipted_message_id.as_bytes(),
                ),
                Tlv::u8(tlv_tag::MESSAGE_STATE, outbound.message_state),
            ];
            if outbound.short_message.is_none() {
                // In DataSm mode we still deliver over the server's deliver_sm channel with TLVs.
                tlvs.push(Tlv::u8(tlv_tag::PAYLOAD_TYPE, 0));
            }

            let pdu = DeliverSm {
                service_type: CompactString::default(),
                source_addr_ton: outbound.source_addr_ton,
                source_addr_npi: outbound.source_addr_npi,
                source_addr: outbound.source_addr,
                dest_addr_ton: outbound.dest_addr_ton,
                dest_addr_npi: outbound.dest_addr_npi,
                destination_addr: outbound.dest_addr,
                esm_class: outbound.esm_class,
                protocol_id: 0,
                priority_flag: 0,
                schedule_delivery_time: CompactString::default(),
                validity_period: CompactString::default(),
                registered_delivery: 0,
                replace_if_present_flag: 0,
                data_coding: 0,
                sm_default_msg_id: 0,
                short_message: outbound.short_message.unwrap_or_default(),
                tlvs,
            };

            let reg_clone = smpp_registry.clone();
            let router_clone = cluster_esme_router.cloned();
            let sys_id = system_id.clone();
            tokio::spawn(async move {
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
