use crate::security::{
    DEFAULT_INTERCEPTOR_MAX_BYTES, MAX_LOG_BODY_EXCERPT_BYTES, TRACEPARENT_HEADER,
    WEBHOOK_SIGNATURE_HEADER, WEBHOOK_TIMESTAMP_HEADER, build_ssrf_safe_client, read_bounded_body,
    sanitize_log_excerpt, sign_webhook_payload, try_build_ssrf_safe_client, validate_webhook_url,
};
use bytes::Bytes;
use chrono::Utc;
use compact_str::CompactString;
use ipnet::IpNet;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use smsg_core::{
    Cid, CustomTlv, GatewayError, MtQuotas, PduParamLocks, RoutableMo, RoutableMt, smpp_status,
};
use smsg_router::InterceptorRule;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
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

/// Live user quota snapshot included in MT webhook interceptor payloads (`Send` and `RateCheck`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterceptorUserQuotas {
    #[serde(default)]
    pub balance_micros: Option<i64>,
    #[serde(default)]
    pub submit_sm_count: Option<u64>,
}

impl InterceptorUserQuotas {
    #[inline]
    pub fn from_mt_quotas(quotas: &MtQuotas) -> Self {
        Self {
            balance_micros: quotas.balance.map(|m| m.micros()),
            submit_sm_count: quotas.submit_sm_count,
        }
    }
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_quotas: Option<InterceptorUserQuotas>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parts_count: Option<usize>,
}

impl InterceptorPayload {
    pub fn from_mt(mode: InterceptorMode, mt: &RoutableMt) -> Self {
        Self::from_mt_with_quotas(mode, mt, None, None)
    }

    pub fn from_mt_with_quotas(
        mode: InterceptorMode,
        mt: &RoutableMt,
        user_quotas: Option<InterceptorUserQuotas>,
        parts_count: Option<usize>,
    ) -> Self {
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
            user_quotas,
            parts_count,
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
            user_quotas: None,
            parts_count: None,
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
    pub set_service_type: Option<CompactString>,
    #[serde(default)]
    pub set_source_addr_ton: Option<u8>,
    #[serde(default)]
    pub set_source_addr_npi: Option<u8>,
    #[serde(default)]
    pub set_dest_addr_ton: Option<u8>,
    #[serde(default)]
    pub set_dest_addr_npi: Option<u8>,
    #[serde(default)]
    pub set_priority_flag: Option<u8>,
    #[serde(default)]
    pub set_validity_period: Option<CompactString>,
    #[serde(default)]
    pub set_esm_class: Option<u8>,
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
    mo_interceptor_errors: Arc<RwLock<HashMap<Cid, AtomicU64>>>,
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
            mo_interceptor_errors: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Fallible constructor sharing a pre-built SSRF-safe [`reqwest::Client`].
    pub fn from_client(
        client: reqwest::Client,
        allow_private: bool,
        allowed_cidrs: Vec<IpNet>,
        webhook_signing_secret: Option<String>,
    ) -> Self {
        Self {
            client,
            allow_private,
            allowed_cidrs,
            webhook_signing_secret,
            mo_interceptor_errors: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Fallible constructor building an SSRF-safe [`reqwest::Client`] with [`crate::security::SsrfSafeResolver`].
    pub fn try_new_with_signing(
        allow_private: bool,
        allowed_cidrs: Vec<IpNet>,
        webhook_signing_secret: Option<String>,
    ) -> Result<Self, GatewayError> {
        let client =
            try_build_ssrf_safe_client(allow_private, &allowed_cidrs, Duration::from_secs(30))?;
        Ok(Self {
            client,
            allow_private,
            allowed_cidrs,
            webhook_signing_secret,
            mo_interceptor_errors: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    /// Returns the cumulative number of MO webhook interceptor failures/rejections observed for
    /// upstream SMPP connector `cid`.
    pub fn mo_error_count(&self, cid: &Cid) -> u64 {
        self.mo_interceptor_errors
            .read()
            .get(cid)
            .map(|c| c.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    /// Records an MO webhook interceptor error or rejection for upstream SMPP connector `cid`.
    pub fn record_mo_error(&self, cid: &Cid) {
        if let Some(counter) = self.mo_interceptor_errors.read().get(cid) {
            counter.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let mut map = self.mo_interceptor_errors.write();
        map.entry(cid.clone())
            .or_insert_with(|| AtomicU64::new(0))
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Returns a reference to the shared SSRF-safe HTTP client.
    pub fn http_client(&self) -> &reqwest::Client {
        &self.client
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

        let body_bytes = match read_bounded_body(resp, DEFAULT_INTERCEPTOR_MAX_BYTES).await {
            Ok(b) => b,
            Err(err) => {
                if rule.fail_open {
                    warn!(url = %rule.url, error = %err, "interceptor response exceeded size limit or failed to read (fail_open)");
                    return Ok(None);
                }
                return Err(GatewayError::InterceptorFailed(err.to_string()));
            }
        };

        let parsed: InterceptorResponse = match serde_json::from_slice(&body_bytes) {
            Ok(v) => v,
            Err(err) => {
                let excerpt = sanitize_log_excerpt(&body_bytes, MAX_LOG_BODY_EXCERPT_BYTES);
                if rule.fail_open {
                    warn!(url = %rule.url, error = %err, body = %excerpt, "interceptor invalid JSON response (fail_open)");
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
        self.intercept_mt_with_context(rule, mode, routable, None, None, traceparent)
            .await
    }

    /// Executes an MT webhook interceptor rule against `routable`, attaching live user quotas,
    /// initial segment `parts_count`, and an optional W3C `traceparent` header.
    pub async fn intercept_mt_with_context(
        &self,
        rule: &InterceptorRule,
        mode: InterceptorMode,
        routable: &mut RoutableMt,
        user_quotas: Option<InterceptorUserQuotas>,
        parts_count: Option<usize>,
        traceparent: Option<&str>,
    ) -> Result<InterceptOutcome, GatewayError> {
        let payload =
            InterceptorPayload::from_mt_with_quotas(mode, routable, user_quotas, parts_count);
        let Some(resp) = self.invoke(rule, &payload, traceparent).await? else {
            return Ok(InterceptOutcome::Continue {
                mutated_body_or_coding: false,
            });
        };

        let mut mutated_body_or_coding = false;

        if let Some(src) = resp.set_source_addr
            && !routable.locks.contains(PduParamLocks::SOURCE_ADDR)
        {
            if src.as_bytes().contains(&0) {
                return Err(GatewayError::InterceptorFailed(
                    "interceptor set_source_addr contains NUL byte".into(),
                ));
            }
            routable.source_addr = src;
        }
        if let Some(dst) = resp.set_destination_addr
            && !routable.locks.contains(PduParamLocks::DESTINATION_ADDR)
        {
            if dst.as_bytes().contains(&0) {
                return Err(GatewayError::InterceptorFailed(
                    "interceptor set_destination_addr contains NUL byte".into(),
                ));
            }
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
        if let Some(st) = resp.set_service_type
            && !routable.locks.contains(PduParamLocks::SERVICE_TYPE)
        {
            if st.as_bytes().contains(&0) {
                return Err(GatewayError::InterceptorFailed(
                    "interceptor set_service_type contains NUL byte".into(),
                ));
            }
            routable.service_type = st;
            routable.locks.insert(PduParamLocks::SERVICE_TYPE);
        }
        if let Some(ton) = resp.set_source_addr_ton
            && !routable.locks.contains(PduParamLocks::SOURCE_ADDR_TON)
        {
            routable.source_addr_ton = ton;
            routable.locks.insert(PduParamLocks::SOURCE_ADDR_TON);
        }
        if let Some(npi) = resp.set_source_addr_npi
            && !routable.locks.contains(PduParamLocks::SOURCE_ADDR_NPI)
        {
            routable.source_addr_npi = npi;
            routable.locks.insert(PduParamLocks::SOURCE_ADDR_NPI);
        }
        if let Some(ton) = resp.set_dest_addr_ton
            && !routable.locks.contains(PduParamLocks::DEST_ADDR_TON)
        {
            routable.dest_addr_ton = ton;
            routable.locks.insert(PduParamLocks::DEST_ADDR_TON);
        }
        if let Some(npi) = resp.set_dest_addr_npi
            && !routable.locks.contains(PduParamLocks::DEST_ADDR_NPI)
        {
            routable.dest_addr_npi = npi;
            routable.locks.insert(PduParamLocks::DEST_ADDR_NPI);
        }
        if let Some(prio) = resp.set_priority_flag
            && !routable.locks.contains(PduParamLocks::PRIORITY_FLAG)
        {
            if prio > 3 {
                return Err(GatewayError::InterceptorFailed(format!(
                    "interceptor set_priority_flag {prio} out of range 0..=3"
                )));
            }
            routable.priority_flag = prio;
            routable.locks.insert(PduParamLocks::PRIORITY_FLAG);
        }
        if let Some(vp) = resp.set_validity_period
            && !routable.locks.contains(PduParamLocks::VALIDITY_PERIOD)
        {
            if vp.as_bytes().contains(&0) {
                return Err(GatewayError::InterceptorFailed(
                    "interceptor set_validity_period contains NUL byte".into(),
                ));
            }
            routable.validity_period = (!vp.is_empty()).then_some(vp);
            routable.locks.insert(PduParamLocks::VALIDITY_PERIOD);
        }
        if let Some(esm) = resp.set_esm_class {
            routable.esm_class = esm;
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
        let cid = routable.cid.clone();
        let res = self.intercept_mo_inner(rule, routable, traceparent).await;
        if res.is_err() {
            self.record_mo_error(&cid);
        }
        res
    }

    async fn intercept_mo_inner(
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
        if let Some(ton) = resp.set_source_addr_ton {
            routable.source_addr_ton = ton;
        }
        if let Some(npi) = resp.set_source_addr_npi {
            routable.source_addr_npi = npi;
        }
        if let Some(ton) = resp.set_dest_addr_ton {
            routable.dest_addr_ton = ton;
        }
        if let Some(npi) = resp.set_dest_addr_npi {
            routable.dest_addr_npi = npi;
        }
        if let Some(prio) = resp.set_priority_flag {
            if prio > 3 {
                return Err(GatewayError::InterceptorFailed(format!(
                    "interceptor set_priority_flag {prio} out of range 0..=3"
                )));
            }
            routable.priority_flag = prio;
        }
        if let Some(vp) = resp.set_validity_period {
            routable.validity_period = (!vp.is_empty()).then_some(vp);
        }
        if let Some(esm) = resp.set_esm_class {
            routable.esm_class = esm;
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

#[cfg(test)]
mod tests {
    use super::*;
    use smallvec::SmallVec;
    use smsg_core::{Cid, Gid, Money, Uid};

    fn sample_mt() -> RoutableMt {
        RoutableMt {
            uid: Uid::new_unchecked("u1"),
            gid: Gid::new_unchecked("g1"),
            username: CompactString::const_new("alice"),
            source_addr: CompactString::const_new("ACME"),
            destination_addr: CompactString::const_new("628123456789"),
            short_message: Bytes::from_static(b"hello"),
            data_coding: 0,
            esm_class: 0,
            priority_flag: 0,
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
            tags: SmallVec::new(),
            custom_tlvs: SmallVec::new(),
            locks: PduParamLocks::empty(),
            datetime: Utc::now(),
        }
    }

    #[test]
    fn mt_payload_includes_quotas_and_parts_and_stays_backwards_compatible() {
        let mt = sample_mt();
        let quotas = MtQuotas {
            balance: Some(Money::from_micros(2_500_000)),
            submit_sm_count: Some(42),
            ..Default::default()
        };
        let payload = InterceptorPayload::from_mt_with_quotas(
            InterceptorMode::Send,
            &mt,
            Some(InterceptorUserQuotas::from_mt_quotas(&quotas)),
            Some(3),
        );
        let val = serde_json::to_value(&payload).unwrap();
        assert_eq!(val["user_quotas"]["balance_micros"], 2_500_000);
        assert_eq!(val["user_quotas"]["submit_sm_count"], 42);
        assert_eq!(val["parts_count"], 3);

        // Legacy JSON without user_quotas / parts_count deserializes cleanly.
        let mut legacy_val = val.clone();
        legacy_val.as_object_mut().unwrap().remove("user_quotas");
        legacy_val.as_object_mut().unwrap().remove("parts_count");
        let decoded: InterceptorPayload = serde_json::from_value(legacy_val).unwrap();
        assert_eq!(decoded.user_quotas, None);
        assert_eq!(decoded.parts_count, None);

        // MO payloads omit user_quotas and parts_count.
        let mo = RoutableMo {
            cid: Cid::new_unchecked("smpp_01"),
            source_addr: CompactString::const_new("628123456789"),
            destination_addr: CompactString::const_new("9988"),
            short_message: Bytes::from_static(b"STOP"),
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
        let mo_val = serde_json::to_value(InterceptorPayload::from_mo(&mo)).unwrap();
        assert!(mo_val.get("user_quotas").is_none());
        assert!(mo_val.get("parts_count").is_none());
    }
}
