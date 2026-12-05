use crate::security::{
    TRACEPARENT_HEADER, WEBHOOK_SIGNATURE_HEADER, WEBHOOK_TIMESTAMP_HEADER, build_ssrf_safe_client,
    sign_webhook_payload, validate_webhook_url,
};
use bytes::Bytes;
use chrono::Utc;
use compact_str::CompactString;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use smsg_core::{CustomTlv, GatewayError, PduParamLocks, RoutableMo, RoutableMt, smpp_status};
use smsg_router::InterceptorRule;
use std::time::Duration;
use tracing::warn;
use uuid::Uuid;

/// Invocation mode passed to HTTP webhook interceptors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterceptorMode {
    Send,
    RateCheck,
    Mo,
}

/// JSON request payload POSTed to a matched [`InterceptorRule::url`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InterceptorPayload {
    pub mode: InterceptorMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uid: Option<CompactString>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gid: Option<CompactString>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<CompactString>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cid: Option<CompactString>,
    pub source_addr: CompactString,
    pub destination_addr: CompactString,
    pub short_message_hex: String,
    pub data_coding: u8,
    pub esm_class: u8,
    pub priority_flag: u8,
    pub registered_delivery: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub validity_period: Option<CompactString>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schedule_delivery_time: Option<CompactString>,
    pub protocol_id: u8,
    pub replace_if_present_flag: u8,
    pub sm_default_msg_id: u8,
    pub service_type: CompactString,
    pub source_addr_ton: u8,
    pub source_addr_npi: u8,
    pub dest_addr_ton: u8,
    pub dest_addr_npi: u8,
    pub tags: Vec<CompactString>,
    pub custom_tlvs: Vec<CustomTlv>,
}

impl InterceptorPayload {
    pub fn from_mt(mode: InterceptorMode, mt: &RoutableMt) -> Self {
        Self {
            mode,
            uid: Some(CompactString::new(mt.uid.as_str())),
            gid: Some(CompactString::new(mt.gid.as_str())),
            username: Some(mt.username.clone()),
            cid: None,
            source_addr: mt.source_addr.clone(),
            destination_addr: mt.destination_addr.clone(),
            short_message_hex: hex::encode(&mt.short_message),
            data_coding: mt.data_coding,
            esm_class: mt.esm_class,
            priority_flag: mt.priority_flag,
            registered_delivery: mt.registered_delivery,
            validity_period: mt.validity_period.clone(),
            schedule_delivery_time: mt.schedule_delivery_time.clone(),
            protocol_id: mt.protocol_id,
            replace_if_present_flag: mt.replace_if_present_flag,
            sm_default_msg_id: mt.sm_default_msg_id,
            service_type: mt.service_type.clone(),
            source_addr_ton: mt.source_addr_ton,
            source_addr_npi: mt.source_addr_npi,
            dest_addr_ton: mt.dest_addr_ton,
            dest_addr_npi: mt.dest_addr_npi,
            tags: mt.tags.iter().cloned().collect(),
            custom_tlvs: mt.custom_tlvs.iter().cloned().collect(),
        }
    }

    pub fn from_mo(mo: &RoutableMo) -> Self {
        Self {
            mode: InterceptorMode::Mo,
            uid: None,
            gid: None,
            username: None,
            cid: Some(CompactString::new(mo.cid.as_str())),
            source_addr: mo.source_addr.clone(),
            destination_addr: mo.destination_addr.clone(),
            short_message_hex: hex::encode(&mo.short_message),
            data_coding: mo.data_coding,
            esm_class: mo.esm_class,
            priority_flag: mo.priority_flag,
            registered_delivery: 0,
            validity_period: mo.validity_period.clone(),
            schedule_delivery_time: None,
            protocol_id: 0,
            replace_if_present_flag: 0,
            sm_default_msg_id: 0,
            service_type: CompactString::default(),
            source_addr_ton: mo.source_addr_ton,
            source_addr_npi: mo.source_addr_npi,
            dest_addr_ton: mo.dest_addr_ton,
            dest_addr_npi: mo.dest_addr_npi,
            tags: mo.tags.iter().cloned().collect(),
            custom_tlvs: mo.custom_tlvs.iter().cloned().collect(),
        }
    }
}

/// JSON response returned by an HTTP webhook interceptor.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct InterceptorResponse {
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub http_status: Option<u16>,
    #[serde(default)]
    pub smpp_status: Option<u32>,
    #[serde(default)]
    pub extra_message_id: Option<CompactString>,
    #[serde(default)]
    pub set_source_addr: Option<CompactString>,
    #[serde(default)]
    pub set_destination_addr: Option<CompactString>,
    #[serde(default)]
    pub set_short_message_hex: Option<String>,
    #[serde(default)]
    pub set_data_coding: Option<u8>,
    #[serde(default)]
    pub add_tags: Vec<CompactString>,
    #[serde(default)]
    pub remove_tags: Vec<CompactString>,
    #[serde(default)]
    pub lock_params: Vec<String>,
    #[serde(default)]
    pub add_custom_tlvs: Vec<CustomTlv>,
}

/// Outcome of running an MT or MO webhook interceptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InterceptOutcome {
    /// Continue pipeline; `mutated_body_or_coding` indicates whether MT must re-split.
    Continue { mutated_body_or_coding: bool },
    /// Interceptor short-circuited with `smpp_status == 0` (accept without routing/charging).
    ShortCircuitOk { message_id: CompactString },
}

/// SSRF-guarded HTTP client for invoking MT and MO webhook interceptors.
#[derive(Clone)]
pub struct InterceptorClient {
    client: reqwest::Client,
    allow_private: bool,
    allowed_cidrs: Vec<IpNet>,
    webhook_signing_secret: Option<String>,
}

impl InterceptorClient {
    pub fn new(allow_private: bool, allowed_cidrs: Vec<IpNet>) -> Self {
        Self::new_with_signing(allow_private, allowed_cidrs, None)
    }

    pub fn new_with_signing(
        allow_private: bool,
        allowed_cidrs: Vec<IpNet>,
        webhook_signing_secret: Option<String>,
    ) -> Self {
        let client = build_ssrf_safe_client(allow_private, &allowed_cidrs, Duration::from_secs(30));
        Self {
            client,
            allow_private,
            allowed_cidrs,
            webhook_signing_secret,
        }
    }

    async fn invoke(
        &self,
        rule: &InterceptorRule,
        payload: &InterceptorPayload,
        traceparent: Option<&str>,
    ) -> Result<Option<InterceptorResponse>, GatewayError> {
        let url = match validate_webhook_url(&rule.url, self.allow_private, &self.allowed_cidrs)
            .await
        {
            Ok(u) => u,
            Err(err) => {
                if rule.fail_open {
                    warn!(url = %rule.url, error = %err, "interceptor URL blocked/invalid (fail_open)");
                    return Ok(None);
                }
                return Err(GatewayError::InterceptorFailed(err.to_string()));
            }
        };

        let body_bytes = serde_json::to_vec(payload).map_err(|err| {
            GatewayError::InterceptorFailed(format!(
                "failed to serialize interceptor payload: {err}"
            ))
        })?;

        let timeout = Duration::from_millis(rule.timeout_ms.max(1));
        let mut req = self
            .client
            .post(url)
            .timeout(timeout)
            .header(reqwest::header::CONTENT_TYPE, "application/json");
        if let Some(secret) = self
            .webhook_signing_secret
            .as_deref()
            .filter(|s| !s.is_empty())
        {
            let ts = Utc::now().timestamp();
            let sig = sign_webhook_payload(secret, ts, &body_bytes);
            req = req
                .header(WEBHOOK_TIMESTAMP_HEADER, ts.to_string())
                .header(WEBHOOK_SIGNATURE_HEADER, sig);
        }
        if let Some(tp) = traceparent.map(str::trim).filter(|s| !s.is_empty()) {
            req = req.header(TRACEPARENT_HEADER, tp);
        }

        let resp = match req.body(body_bytes).send().await {
            Ok(r) => r,
            Err(err) => {
                if rule.fail_open {
                    warn!(url = %rule.url, error = %err, "interceptor HTTP request failed (fail_open)");
                    return Ok(None);
                }
                return Err(GatewayError::InterceptorUnavailable(err.to_string()));
            }
        };

        let status = resp.status();
        if !status.is_success() {
            if rule.fail_open {
                warn!(url = %rule.url, %status, "interceptor returned non-2xx status (fail_open)");
                return Ok(None);
            }
            if status.is_server_error() {
                return Err(GatewayError::InterceptorUnavailable(format!(
                    "interceptor HTTP {status}"
                )));
            }
            return Err(GatewayError::InterceptorFailed(format!(
                "interceptor HTTP {status}"
            )));
        }

        let parsed: InterceptorResponse = match resp.json().await {
            Ok(v) => v,
            Err(err) => {
                if rule.fail_open {
                    warn!(url = %rule.url, error = %err, "interceptor invalid JSON response (fail_open)");
                    return Ok(None);
                }
                return Err(GatewayError::InterceptorFailed(format!(
                    "invalid interceptor JSON: {err}"
                )));
            }
        };

        Ok(Some(parsed))
    }

    /// Executes an MT webhook interceptor rule against `routable`.
    pub async fn intercept_mt(
        &self,
        rule: &InterceptorRule,
        mode: InterceptorMode,
        routable: &mut RoutableMt,
    ) -> Result<InterceptOutcome, GatewayError> {
        self.intercept_mt_with_traceparent(rule, mode, routable, None)
            .await
    }

    /// Executes an MT webhook interceptor rule against `routable`, propagating an optional
    /// W3C `traceparent` header.
    pub async fn intercept_mt_with_traceparent(
        &self,
        rule: &InterceptorRule,
        mode: InterceptorMode,
        routable: &mut RoutableMt,
        traceparent: Option<&str>,
    ) -> Result<InterceptOutcome, GatewayError> {
        let payload = InterceptorPayload::from_mt(mode, routable);
        let Some(resp) = self.invoke(rule, &payload, traceparent).await? else {
            return Ok(InterceptOutcome::Continue {
                mutated_body_or_coding: false,
            });
        };

        let mut mutated_body_or_coding = false;

        if let Some(src) = resp.set_source_addr {
            routable.source_addr = src;
        }
        if let Some(dst) = resp.set_destination_addr {
            routable.destination_addr = dst;
        }
        if let Some(hex_body) = resp.set_short_message_hex {
            let bytes = hex::decode(hex_body.trim()).map_err(|e| {
                GatewayError::InterceptorFailed(format!(
                    "invalid set_short_message_hex from interceptor: {e}"
                ))
            })?;
            routable.short_message = Bytes::from(bytes);
            mutated_body_or_coding = true;
        }
        if let Some(dc) = resp.set_data_coding {
            routable.data_coding = dc;
            mutated_body_or_coding = true;
        }
        for tag in resp.add_tags {
            routable.add_tag(tag);
        }
        if !resp.remove_tags.is_empty() {
            routable
                .tags
                .retain(|t| !resp.remove_tags.iter().any(|r| r == t));
        }
        for name in &resp.lock_params {
            if let Some(flag) = PduParamLocks::from_param_name(name) {
                routable.locks.insert(flag);
            }
        }
        for tlv in resp.add_custom_tlvs {
            routable.custom_tlvs.push(tlv);
        }

        evaluate_action(
            resp.action.as_deref(),
            resp.http_status,
            resp.smpp_status,
            resp.extra_message_id,
            mutated_body_or_coding,
        )
    }

    /// Executes an MO webhook interceptor rule against `routable`.
    pub async fn intercept_mo(
        &self,
        rule: &InterceptorRule,
        routable: &mut RoutableMo,
    ) -> Result<InterceptOutcome, GatewayError> {
        self.intercept_mo_with_traceparent(rule, routable, None)
            .await
    }

    /// Executes an MO webhook interceptor rule against `routable`, propagating an optional
    /// W3C `traceparent` header.
    pub async fn intercept_mo_with_traceparent(
        &self,
        rule: &InterceptorRule,
        routable: &mut RoutableMo,
        traceparent: Option<&str>,
    ) -> Result<InterceptOutcome, GatewayError> {
        let payload = InterceptorPayload::from_mo(routable);
        let Some(resp) = self.invoke(rule, &payload, traceparent).await? else {
            return Ok(InterceptOutcome::Continue {
                mutated_body_or_coding: false,
            });
        };

        let mut mutated_body_or_coding = false;

        if let Some(src) = resp.set_source_addr {
            routable.source_addr = src;
        }
        if let Some(dst) = resp.set_destination_addr {
            routable.destination_addr = dst;
        }
        if let Some(hex_body) = resp.set_short_message_hex {
            let bytes = hex::decode(hex_body.trim()).map_err(|e| {
                GatewayError::InterceptorFailed(format!(
                    "invalid set_short_message_hex from interceptor: {e}"
                ))
            })?;
            routable.short_message = Bytes::from(bytes);
            mutated_body_or_coding = true;
        }
        if let Some(dc) = resp.set_data_coding {
            routable.data_coding = dc;
            mutated_body_or_coding = true;
        }
        for tag in resp.add_tags {
            routable.add_tag(tag);
        }
        if !resp.remove_tags.is_empty() {
            routable
                .tags
                .retain(|t| !resp.remove_tags.iter().any(|r| r == t));
        }
        for tlv in resp.add_custom_tlvs {
            routable.custom_tlvs.push(tlv);
        }

        evaluate_action(
            resp.action.as_deref(),
            resp.http_status,
            resp.smpp_status,
            resp.extra_message_id,
            mutated_body_or_coding,
        )
    }
}

fn evaluate_action(
    action: Option<&str>,
    http_status: Option<u16>,
    smpp_status_opt: Option<u32>,
    extra_message_id: Option<CompactString>,
    mutated_body_or_coding: bool,
) -> Result<InterceptOutcome, GatewayError> {
    if smpp_status_opt == Some(smpp_status::ESME_ROK) {
        let message_id =
            extra_message_id.unwrap_or_else(|| CompactString::from(Uuid::now_v7().to_string()));
        return Ok(InterceptOutcome::ShortCircuitOk { message_id });
    }

    let explicit_reject = action.is_some_and(|a| a.eq_ignore_ascii_case("reject"));
    let non_zero_smpp = smpp_status_opt.is_some_and(|s| s != smpp_status::ESME_ROK);
    let error_http = http_status.is_some_and(|s| s >= 400);

    if explicit_reject || non_zero_smpp || error_http {
        return Err(GatewayError::InterceptorRejected {
            http_status: http_status.unwrap_or(400),
            smpp_status: smpp_status_opt.unwrap_or(smpp_status::ESME_RSUBMITFAIL),
        });
    }

    Ok(InterceptOutcome::Continue {
        mutated_body_or_coding,
    })
}
