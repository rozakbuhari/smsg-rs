use crate::config::EngineConfig;
use crate::metrics::GatewayTelemetry;
use crate::security::{
    DEFAULT_WEBHOOK_ACK_MAX_BYTES, MAX_LOG_BODY_EXCERPT_BYTES, TRACEPARENT_HEADER,
    WEBHOOK_SIGNATURE_HEADER, WEBHOOK_TIMESTAMP_HEADER, read_bounded_body_truncating,
    sanitize_log_excerpt, sign_webhook_payload, try_build_ssrf_safe_client, validate_webhook_url,
};
use chrono::Utc;
use compact_str::CompactString;
use ipnet::IpNet;
use parking_lot::Mutex;
use smsg_core::{Cid, CustomTlv, DlrLevel, HttpMethod};
use smsg_sms::decode_text;
use std::collections::HashMap;
use std::sync::OnceLock;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use tracing::{debug, warn};
use uuid::Uuid;

pub const DLR_THROWER_USER_AGENT: &str = "Jasmin gateway/1.0 DLRThrower";
pub const MO_THROWER_USER_AGENT: &str = "Jasmin gateway/1.0 deliverSmThrower";
pub const JASMIN_ACK_BODY: &str = "ACK/Jasmin";

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CachedClientKey {
    allow_private: bool,
    allowed_cidrs: Vec<IpNet>,
    timeout_secs: u64,
}

fn shared_thrower_client(
    allow_private: bool,
    allowed_cidrs: &[IpNet],
    timeout: Duration,
) -> Result<reqwest::Client, smsg_core::GatewayError> {
    static CACHE: OnceLock<Mutex<HashMap<CachedClientKey, reqwest::Client>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let key = CachedClientKey {
        allow_private,
        allowed_cidrs: allowed_cidrs.to_vec(),
        timeout_secs: timeout.as_secs().max(1),
    };
    if let Some(existing) = cache.lock().get(&key).cloned() {
        return Ok(existing);
    }
    let client = try_build_ssrf_safe_client(allow_private, allowed_cidrs, timeout)?;
    let mut guard = cache.lock();
    if guard.len() >= 64 {
        guard.clear();
    }
    guard.insert(key, client.clone());
    Ok(client)
}

/// Payload for an HTTP DLR callback (Levels 1, 2, or 3).
#[derive(Debug, Clone)]
pub struct HttpDlrPayload {
    pub id: Uuid,
    pub id_smsc: CompactString,
    pub message_status: CompactString,
    pub level: DlrLevel,
    /// Origin connector ID (fixed across all DLR levels 1, 2, 3).
    pub connector: Cid,
    pub sub: Option<CompactString>,
    pub dlvrd: Option<CompactString>,
    pub submit_date: Option<CompactString>,
    pub done_date: Option<CompactString>,
    pub err: Option<CompactString>,
    pub text: Option<CompactString>,
}

/// Payload for an HTTP MO (`deliverSmThrower`) callback.
#[derive(Debug, Clone)]
pub struct HttpMoPayload {
    pub id: Uuid,
    pub from: CompactString,
    pub to: CompactString,
    pub origin_connector: Cid,
    pub raw_content: Vec<u8>,
    pub priority: u8,
    pub coding: u8,
    pub validity: Option<CompactString>,
    pub custom_tlvs: Vec<CustomTlv>,
}

/// Dispatches an HTTP DLR webhook (GET or POST) enforcing SSRF validation,
/// `User-Agent: Jasmin gateway/1.0 DLRThrower`, HTTP `< 400` + trimmed body `== "ACK/Jasmin"`,
/// non-retry on permanent `4xx` (except `408`/`429`), bounded response reads (4 KiB),
/// bounded retries, optional HMAC-SHA256 signing, and optional W3C `traceparent` propagation.
pub async fn throw_http_dlr(
    url: &str,
    method: HttpMethod,
    payload: &HttpDlrPayload,
    traceparent: Option<&str>,
    config: &EngineConfig,
) -> bool {
    throw_http_dlr_with_tlvs(url, method, payload, &[], traceparent, config).await
}

/// Dispatches an HTTP DLR webhook using a cached SSRF-safe client, optionally attaching
/// preserved inbound carrier/vendor TLVs (`custom_tlvs`).
pub async fn throw_http_dlr_with_tlvs(
    url: &str,
    method: HttpMethod,
    payload: &HttpDlrPayload,
    custom_tlvs: &[CustomTlv],
    traceparent: Option<&str>,
    config: &EngineConfig,
) -> bool {
    let timeout = Duration::from_secs(config.dlr_http_timeout_secs.max(1));
    let client = match shared_thrower_client(
        config.allow_private_webhooks,
        &config.allowed_webhook_cidrs,
        timeout,
    ) {
        Ok(c) => c,
        Err(err) => {
            warn!(url = %url, error = %err, "failed to acquire SSRF-safe HTTP client for DLR webhook");
            return false;
        }
    };
    throw_http_dlr_with_client(
        &client,
        url,
        method,
        payload,
        custom_tlvs,
        traceparent,
        config,
    )
    .await
}

/// Dispatches an HTTP DLR webhook reusing a caller-supplied SSRF-safe [`reqwest::Client`].
pub async fn throw_http_dlr_with_client(
    client: &reqwest::Client,
    url: &str,
    method: HttpMethod,
    payload: &HttpDlrPayload,
    custom_tlvs: &[CustomTlv],
    traceparent: Option<&str>,
    config: &EngineConfig,
) -> bool {
    throw_http_dlr_with_client_and_telemetry(
        client,
        url,
        method,
        payload,
        custom_tlvs,
        traceparent,
        config,
        None,
    )
    .await
}

/// Internal variant of [`throw_http_dlr_with_client`] recording webhook telemetry into
/// [`GatewayTelemetry`] when supplied.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn throw_http_dlr_with_client_and_telemetry(
    client: &reqwest::Client,
    url: &str,
    method: HttpMethod,
    payload: &HttpDlrPayload,
    custom_tlvs: &[CustomTlv],
    traceparent: Option<&str>,
    config: &EngineConfig,
    telemetry: Option<&GatewayTelemetry>,
) -> bool {
    let level_str = match payload.level {
        DlrLevel::SmscOnly => "1",
        DlrLevel::TerminalOnly => "2",
        DlrLevel::All => "3",
    };

    let mut params: Vec<(&str, String)> = vec![
        ("id", payload.id.to_string()),
        ("id_smsc", payload.id_smsc.to_string()),
        ("message_status", payload.message_status.to_string()),
        ("level", level_str.to_owned()),
        ("connector", payload.connector.as_str().to_owned()),
    ];
    if let Some(ref sub) = payload.sub {
        params.push(("sub", sub.to_string()));
    }
    if let Some(ref dlvrd) = payload.dlvrd {
        params.push(("dlvrd", dlvrd.to_string()));
    }
    if let Some(ref subdate) = payload.submit_date {
        params.push(("subdate", subdate.to_string()));
    }
    if let Some(ref donedate) = payload.done_date {
        params.push(("donedate", donedate.to_string()));
    }
    if let Some(ref err) = payload.err {
        params.push(("err", err.to_string()));
    }
    if let Some(ref text) = payload.text {
        params.push(("text", text.to_string()));
    }
    if !custom_tlvs.is_empty()
        && let Ok(json) = serde_json::to_string(custom_tlvs)
    {
        params.push(("custom_tlvs", json));
    }

    let timeout = Duration::from_secs(config.dlr_http_timeout_secs.max(1));
    throw_with_retries(
        client,
        timeout,
        url,
        method,
        DLR_THROWER_USER_AGENT,
        &params,
        traceparent,
        config.webhook_signing_secret.as_deref(),
        config.allow_private_webhooks,
        &config.allowed_webhook_cidrs,
        config.dlr_max_retries,
        Duration::from_secs(config.dlr_retry_delay_secs),
        telemetry,
    )
    .await
}

/// Dispatches an HTTP MO webhook (`deliverSmThrower`, GET or POST) with exact Jasmin
/// parameter names (`id`, `from`, `to`, `origin-connector`, `content`, `binary`, `priority`,
/// `coding`, `validity`, `custom_tlvs`), SSRF validation, `ACK/Jasmin` check, permanent `4xx`
/// non-retry, bounded retries, optional HMAC-SHA256 signing, and optional W3C `traceparent`
/// propagation.
pub async fn throw_http_mo(
    url: &str,
    method: HttpMethod,
    payload: &HttpMoPayload,
    traceparent: Option<&str>,
    config: &EngineConfig,
) -> bool {
    let timeout = Duration::from_secs(config.mo_http_timeout_secs.max(1));
    let client = match shared_thrower_client(
        config.allow_private_webhooks,
        &config.allowed_webhook_cidrs,
        timeout,
    ) {
        Ok(c) => c,
        Err(err) => {
            warn!(url = %url, error = %err, "failed to acquire SSRF-safe HTTP client for MO webhook");
            return false;
        }
    };
    throw_http_mo_with_client(&client, url, method, payload, None, traceparent, config).await
}

/// Dispatches an HTTP MO webhook reusing a caller-supplied SSRF-safe [`reqwest::Client`],
/// optionally overriding the decoded text `content` (e.g. when NLI shift tables were decoded).
pub async fn throw_http_mo_with_client(
    client: &reqwest::Client,
    url: &str,
    method: HttpMethod,
    payload: &HttpMoPayload,
    decoded_content_override: Option<&str>,
    traceparent: Option<&str>,
    config: &EngineConfig,
) -> bool {
    throw_http_mo_with_client_and_telemetry(
        client,
        url,
        method,
        payload,
        decoded_content_override,
        traceparent,
        config,
        None,
    )
    .await
}

/// Internal variant of [`throw_http_mo_with_client`] recording webhook telemetry into
/// [`GatewayTelemetry`] when supplied.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn throw_http_mo_with_client_and_telemetry(
    client: &reqwest::Client,
    url: &str,
    method: HttpMethod,
    payload: &HttpMoPayload,
    decoded_content_override: Option<&str>,
    traceparent: Option<&str>,
    config: &EngineConfig,
    telemetry: Option<&GatewayTelemetry>,
) -> bool {
    let decoded_content = match decoded_content_override {
        Some(text) => text.to_owned(),
        None => decode_text(&payload.raw_content, payload.coding),
    };
    let binary_hex = hex::encode(&payload.raw_content);

    let mut params: Vec<(&str, String)> = vec![
        ("id", payload.id.to_string()),
        ("from", payload.from.to_string()),
        ("to", payload.to.to_string()),
        (
            "origin-connector",
            payload.origin_connector.as_str().to_owned(),
        ),
        ("content", decoded_content),
        ("binary", binary_hex),
        ("priority", payload.priority.to_string()),
        ("coding", payload.coding.to_string()),
        (
            "validity",
            payload
                .validity
                .as_ref()
                .map(|v| v.to_string())
                .unwrap_or_default(),
        ),
    ];

    if !payload.custom_tlvs.is_empty()
        && let Ok(json) = serde_json::to_string(&payload.custom_tlvs)
    {
        params.push(("custom_tlvs", json));
    }

    let timeout = Duration::from_secs(config.mo_http_timeout_secs.max(1));
    throw_with_retries(
        client,
        timeout,
        url,
        method,
        MO_THROWER_USER_AGENT,
        &params,
        traceparent,
        config.webhook_signing_secret.as_deref(),
        config.allow_private_webhooks,
        &config.allowed_webhook_cidrs,
        config.mo_max_retries,
        Duration::from_secs(config.mo_retry_delay_secs),
        telemetry,
    )
    .await
}

fn serialize_form_params(params: &[(&str, String)]) -> String {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in params {
        ser.append_pair(k, v);
    }
    ser.finish()
}

#[inline]
fn is_permanent_4xx(status: reqwest::StatusCode) -> bool {
    let code = status.as_u16();
    (400..=499).contains(&code) && code != 408 && code != 429
}

#[allow(clippy::too_many_arguments)]
async fn throw_with_retries(
    client: &reqwest::Client,
    request_timeout: Duration,
    raw_url: &str,
    method: HttpMethod,
    user_agent: &str,
    params: &[(&str, String)],
    traceparent: Option<&str>,
    signing_secret: Option<&str>,
    allow_private: bool,
    allowed_cidrs: &[ipnet::IpNet],
    max_retries: u32,
    retry_delay: Duration,
    telemetry: Option<&GatewayTelemetry>,
) -> bool {
    let total_attempts = max_retries.saturating_add(1);
    let active_secret = signing_secret.filter(|s| !s.is_empty());
    let active_traceparent = traceparent.map(str::trim).filter(|s| !s.is_empty());

    for attempt in 1..=total_attempts {
        if attempt > 1
            && let Some(t) = telemetry
        {
            t.webhook_retry_total.fetch_add(1, Ordering::Relaxed);
        }
        let validated_url = match validate_webhook_url(raw_url, allow_private, allowed_cidrs).await
        {
            Ok(u) => u,
            Err(err) => {
                if let Some(t) = telemetry {
                    t.webhook_ssrf_blocked_total.fetch_add(1, Ordering::Relaxed);
                }
                warn!(url = %raw_url, error = %err, "webhook callback blocked by SSRF/URL validation");
                return false;
            }
        };

        let (mut req, signed_payload) = match method {
            HttpMethod::Get => {
                let mut target_url = validated_url;
                {
                    let mut qp = target_url.query_pairs_mut();
                    for (k, v) in params {
                        qp.append_pair(k, v);
                    }
                }
                let query_bytes = target_url.query().unwrap_or("").as_bytes().to_vec();
                let req = client
                    .get(target_url)
                    .timeout(request_timeout)
                    .header(reqwest::header::USER_AGENT, user_agent);
                (req, query_bytes)
            }
            HttpMethod::Post => {
                let body_bytes = serialize_form_params(params).into_bytes();
                let req = client
                    .post(validated_url)
                    .timeout(request_timeout)
                    .header(reqwest::header::USER_AGENT, user_agent)
                    .header(
                        reqwest::header::CONTENT_TYPE,
                        "application/x-www-form-urlencoded",
                    )
                    .body(body_bytes.clone());
                (req, body_bytes)
            }
        };

        if let Some(secret) = active_secret {
            let ts = Utc::now().timestamp();
            let sig = sign_webhook_payload(secret, ts, &signed_payload);
            req = req
                .header(WEBHOOK_TIMESTAMP_HEADER, ts.to_string())
                .header(WEBHOOK_SIGNATURE_HEADER, sig);
        }
        if let Some(tp) = active_traceparent {
            req = req.header(TRACEPARENT_HEADER, tp);
        }

        let rtt_start = Instant::now();
        match req.send().await {
            Ok(resp) => {
                let rtt = rtt_start.elapsed();
                let status = resp.status();
                if let Some(t) = telemetry {
                    t.webhook_rtt_latency.observe(rtt);
                    if status.is_client_error() {
                        t.webhook_4xx_total.fetch_add(1, Ordering::Relaxed);
                    } else if status.is_server_error() {
                        t.webhook_5xx_total.fetch_add(1, Ordering::Relaxed);
                    }
                }
                let (body_bytes, truncated) =
                    match read_bounded_body_truncating(resp, DEFAULT_WEBHOOK_ACK_MAX_BYTES).await {
                        Ok(res) => res,
                        Err(err) => {
                            warn!(
                                url = %raw_url,
                                attempt,
                                total_attempts,
                                %status,
                                error = %err,
                                "failed to read webhook response body"
                            );
                            if is_permanent_4xx(status) {
                                return false;
                            }
                            if attempt < total_attempts && !retry_delay.is_zero() {
                                tokio::time::sleep(retry_delay).await;
                            }
                            continue;
                        }
                    };
                let excerpt = sanitize_log_excerpt(&body_bytes, MAX_LOG_BODY_EXCERPT_BYTES);
                if is_permanent_4xx(status) {
                    warn!(
                        url = %raw_url,
                        %status,
                        body = %excerpt,
                        "webhook returned permanent 4xx; not retrying"
                    );
                    return false;
                }
                if !truncated
                    && status.as_u16() < 400
                    && String::from_utf8_lossy(&body_bytes).trim() == JASMIN_ACK_BODY
                {
                    if let Some(t) = telemetry {
                        t.webhook_success_total.fetch_add(1, Ordering::Relaxed);
                    }
                    debug!(url = %raw_url, attempt, "webhook acknowledged with ACK/Jasmin");
                    return true;
                }
                warn!(
                    url = %raw_url,
                    attempt,
                    total_attempts,
                    %status,
                    truncated,
                    body = %excerpt,
                    "webhook did not return <400 with ACK/Jasmin"
                );
            }
            Err(err) => {
                warn!(
                    url = %raw_url,
                    attempt,
                    total_attempts,
                    error = %err,
                    "webhook HTTP request failed"
                );
            }
        }

        if attempt < total_attempts && !retry_delay.is_zero() {
            tokio::time::sleep(retry_delay).await;
        }
    }

    false
}
