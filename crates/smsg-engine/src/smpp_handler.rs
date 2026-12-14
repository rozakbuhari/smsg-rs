use crate::GatewayEngine;
use crate::ingress::{MtSource, MtSubmitRequest, schedule_md5_upgrade};
use bytes::Bytes;
use compact_str::CompactString;
use smallvec::SmallVec;
use smsg_core::{BindMode, CustomTlv, TlvValueType, TraceContext, Uid};
use smsg_smpp::{
    BindAuthResult, BindRequest, CommandStatus, DataSm, SessionInfo, SmppServerHandler, SubmitSm,
    SubmitSmOutcome, Tlv, find_tlv, tlv_tag,
};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use tracing::{debug, warn};

/// Bridges `smsg_smpp::SmppServer` callbacks directly into [`GatewayEngine`].
pub struct EngineSmppServerHandler {
    engine: Arc<GatewayEngine>,
}

impl EngineSmppServerHandler {
    pub fn new(engine: Arc<GatewayEngine>) -> Self {
        Self { engine }
    }

    fn record_bind_failure(&self, ip: std::net::IpAddr) {
        if self.engine.auth_cache.record_auth_failure(ip) {
            self.engine
                .telemetry
                .auth_ip_lockouts_total
                .fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl SmppServerHandler for EngineSmppServerHandler {
    async fn authenticate_bind(
        &self,
        req: &BindRequest,
        mode: BindMode,
        peer_addr: SocketAddr,
    ) -> BindAuthResult {
        if self.engine.auth_cache.is_ip_blocked(peer_addr.ip()) {
            self.engine
                .telemetry
                .auth_ip_lockouts_total
                .fetch_add(1, Ordering::Relaxed);
            debug!(system_id = %req.system_id, %peer_addr, "SMPP bind rejected: peer IP temporarily throttled");
            return BindAuthResult::Rejected(CommandStatus::EsmeRbindfail);
        }

        let snapshot = self.engine.snapshots.load_full();
        let Some(user) = snapshot.user_by_username(req.system_id.as_str()) else {
            self.record_bind_failure(peer_addr.ip());
            debug!(system_id = %req.system_id, %peer_addr, "SMPP bind rejected: unknown system_id");
            return BindAuthResult::Rejected(CommandStatus::EsmeRinvsysid);
        };

        let group_enabled = snapshot.is_group_enabled(&user.gid);
        if !user.enabled || !group_enabled {
            self.record_bind_failure(peer_addr.ip());
            warn!(uid = %user.uid, system_id = %req.system_id, "SMPP bind rejected: user or group disabled");
            return BindAuthResult::Rejected(CommandStatus::EsmeRbindfail);
        }

        if self.engine.smpp_registry.is_banned(user.uid.as_str()) {
            self.record_bind_failure(peer_addr.ip());
            warn!(uid = %user.uid, system_id = %req.system_id, "SMPP bind rejected: user is banned");
            return BindAuthResult::Rejected(CommandStatus::EsmeRbindfail);
        }

        if !user.smpps.bind {
            self.record_bind_failure(peer_addr.ip());
            warn!(uid = %user.uid, system_id = %req.system_id, "SMPP bind rejected: smpps.bind=false");
            return BindAuthResult::Rejected(CommandStatus::EsmeRbindfail);
        }

        if !user.smpps.is_ip_allowed(peer_addr.ip()) {
            self.record_bind_failure(peer_addr.ip());
            warn!(uid = %user.uid, system_id = %req.system_id, %peer_addr, "SMPP bind rejected: IP not in allowlist");
            return BindAuthResult::Rejected(CommandStatus::EsmeRbindfail);
        }

        let auth_ok = if let Some(hit) =
            self.engine
                .auth_cache
                .try_verify_cached(user, group_enabled, req.password.as_str())
        {
            self.engine
                .telemetry
                .auth_cache_hits_total
                .fetch_add(1, Ordering::Relaxed);
            hit
        } else {
            self.engine
                .telemetry
                .auth_cache_misses_total
                .fetch_add(1, Ordering::Relaxed);
            let Some(verified) = self
                .engine
                .auth_cache
                .verify(
                    user,
                    group_enabled,
                    req.password.as_str(),
                    Some(peer_addr.ip()),
                )
                .await
            else {
                if self.engine.auth_cache.is_ip_blocked(peer_addr.ip()) {
                    self.engine
                        .telemetry
                        .auth_ip_lockouts_total
                        .fetch_add(1, Ordering::Relaxed);
                }
                debug!(uid = %user.uid, system_id = %req.system_id, %peer_addr, "SMPP bind rejected: invalid password");
                return BindAuthResult::Rejected(CommandStatus::EsmeRinvpaswd);
            };
            verified
        };

        if auth_ok.needs_md5_upgrade && user.password.is_legacy_md5() {
            schedule_md5_upgrade(
                user.clone(),
                req.password.to_string(),
                self.engine.config_store.clone(),
                self.engine.snapshots.clone(),
            );
        }

        if matches!(mode, BindMode::Receiver | BindMode::Transceiver)
            && let Some(ref router) = self.engine.cluster_esme_router
        {
            router.notify_bind(req.system_id.as_str());
        }

        debug!(uid = %user.uid, system_id = %req.system_id, ?mode, %peer_addr, "SMPP bind authenticated");
        BindAuthResult::Ok {
            uid: CompactString::new(user.uid.as_str()),
            max_bindings: user.smpps.max_bindings,
        }
    }

    async fn on_submit_sm(&self, session: &SessionInfo, pdu: SubmitSm) -> SubmitSmOutcome {
        let raw_body = Bytes::copy_from_slice(pdu.effective_message_bytes());
        let sar_ref = find_tlv(&pdu.tlvs, tlv_tag::SAR_MSG_REF_NUM).and_then(Tlv::as_u16);
        let custom_tlvs = extract_custom_tlvs(&pdu.tlvs);

        let req = MtSubmitRequest {
            username: session.system_id.clone(),
            password: None,
            authenticated_uid: Some(Uid::new_unchecked(session.uid.as_str())),
            peer_ip: Some(session.peer_addr.ip()),
            source_addr: (!pdu.source_addr.is_empty()).then_some(pdu.source_addr),
            destination_addr: pdu.destination_addr,
            content: None,
            hex_content: None,
            raw_short_message: Some(raw_body),
            coding: Some(pdu.data_coding),
            esm_class: Some(pdu.esm_class),
            priority: Some(pdu.priority_flag),
            validity_period: (!pdu.validity_period.is_empty()).then_some(pdu.validity_period),
            schedule_delivery_time: (!pdu.schedule_delivery_time.is_empty())
                .then_some(pdu.schedule_delivery_time),
            protocol_id: Some(pdu.protocol_id),
            replace_if_present_flag: Some(pdu.replace_if_present_flag),
            sm_default_msg_id: Some(pdu.sm_default_msg_id),
            service_type: (!pdu.service_type.is_empty()).then_some(pdu.service_type),
            source_addr_ton: Some(pdu.source_addr_ton),
            source_addr_npi: Some(pdu.source_addr_npi),
            dest_addr_ton: Some(pdu.dest_addr_ton),
            dest_addr_npi: Some(pdu.dest_addr_npi),
            dlr: None,
            dlr_url: None,
            dlr_level: None,
            dlr_method: None,
            registered_delivery: Some(pdu.registered_delivery),
            tags: SmallVec::new(),
            custom_tlvs,
            sar_ref,
            traceparent: Some(TraceContext::new_root().to_traceparent()),
            client_ref: None,
            source_connector: Some(CompactString::const_new("smpps")),
            idempotency_key: None,
            api_key: None,
        };

        map_submit_result(self.engine.submit_mt(MtSource::Smpps, req).await)
    }

    async fn on_data_sm(&self, session: &SessionInfo, pdu: DataSm) -> SubmitSmOutcome {
        let raw_body = Bytes::copy_from_slice(pdu.effective_message_bytes());
        let sar_ref = find_tlv(&pdu.tlvs, tlv_tag::SAR_MSG_REF_NUM).and_then(Tlv::as_u16);
        let custom_tlvs = extract_custom_tlvs(&pdu.tlvs);

        let req = MtSubmitRequest {
            username: session.system_id.clone(),
            password: None,
            authenticated_uid: Some(Uid::new_unchecked(session.uid.as_str())),
            peer_ip: Some(session.peer_addr.ip()),
            source_addr: (!pdu.source_addr.is_empty()).then_some(pdu.source_addr),
            destination_addr: pdu.destination_addr,
            content: None,
            hex_content: None,
            raw_short_message: Some(raw_body),
            coding: Some(pdu.data_coding),
            esm_class: Some(pdu.esm_class),
            priority: None,
            validity_period: None,
            schedule_delivery_time: None,
            protocol_id: None,
            replace_if_present_flag: None,
            sm_default_msg_id: None,
            service_type: (!pdu.service_type.is_empty()).then_some(pdu.service_type),
            source_addr_ton: Some(pdu.source_addr_ton),
            source_addr_npi: Some(pdu.source_addr_npi),
            dest_addr_ton: Some(pdu.dest_addr_ton),
            dest_addr_npi: Some(pdu.dest_addr_npi),
            dlr: None,
            dlr_url: None,
            dlr_level: None,
            dlr_method: None,
            registered_delivery: Some(pdu.registered_delivery),
            tags: SmallVec::new(),
            custom_tlvs,
            sar_ref,
            traceparent: Some(TraceContext::new_root().to_traceparent()),
            client_ref: None,
            source_connector: Some(CompactString::const_new("smpps")),
            idempotency_key: None,
            api_key: None,
        };

        map_submit_result(self.engine.submit_mt(MtSource::Smpps, req).await)
    }

    async fn on_session_closed(&self, session: &SessionInfo) {
        if let Some(ref router) = self.engine.cluster_esme_router {
            router.notify_unbind(session.system_id.as_str());
        }
        debug!(
            session_id = session.session_id,
            uid = %session.uid,
            system_id = %session.system_id,
            "SMPP server session closed"
        );
    }
}

fn map_submit_result(
    res: Result<crate::ingress::MtSubmitResult, smsg_core::GatewayError>,
) -> SubmitSmOutcome {
    match res {
        Ok(ok) => {
            let message_id = ok
                .custom_message_id
                .unwrap_or_else(|| CompactString::from(ok.msg_id.to_string()));
            SubmitSmOutcome::Accepted {
                message_id,
                tlvs: Vec::new(),
            }
        }
        Err(err) => SubmitSmOutcome::Rejected {
            status: CommandStatus::from_u32(err.smpp_status()),
            fatal_disconnect: err.smpp_fatal_disconnect(),
        },
    }
}

fn extract_custom_tlvs(tlvs: &[Tlv]) -> SmallVec<[CustomTlv; 4]> {
    tlvs.iter()
        .filter(|t| t.tag != tlv_tag::MESSAGE_PAYLOAD)
        .map(|t| CustomTlv {
            tag: t.tag,
            value_type: TlvValueType::OctetString,
            value: t.value.clone(),
        })
        .collect()
}
