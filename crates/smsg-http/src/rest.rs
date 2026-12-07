use crate::legacy::{
    PING_RESPONSE, apply_mt_json_map, attach_traceparent, extract_traceparent,
    format_balance_value, format_rate_value, record_gateway_error, scan_form_into_mt_request,
    validate_mt_request_completeness,
};
use crate::proxy::{TrustedProxies, extract_client_ip_from_extensions};
use crate::{HttpExtraStats, HttpServerOptions, http_extra_stats, readyz_response};
use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{Extensions, HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{DateTime, Utc};
use compact_str::CompactString;
use serde::Deserialize;
use smsg_core::TraceContext;
use smsg_engine::{
    DEFAULT_WEBHOOK_ACK_MAX_BYTES, GatewayEngine, MAX_LOG_BODY_EXCERPT_BYTES, MtSource,
    MtSubmitRequest, TRACEPARENT_HEADER, WEBHOOK_SIGNATURE_HEADER, WEBHOOK_TIMESTAMP_HEADER,
    read_bounded_body_truncating, sanitize_log_excerpt, sign_webhook_payload, validate_webhook_url,
};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tracing::{debug, warn};
use uuid::Uuid;

const BATCH_DISPATCH_CONCURRENCY: usize = 64;

#[derive(Clone)]
struct RestState {
    engine: Arc<GatewayEngine>,
    extra_stats: Arc<HttpExtraStats>,
    trusted_proxies: TrustedProxies,
    batch_semaphore: Arc<Semaphore>,
    max_batch_recipients: usize,
    max_schedule_horizon: Duration,
}

/// Builds the Jasmin REST API router (`:1402`) with default options.
pub fn router(engine: Arc<GatewayEngine>) -> Router {
    router_with_options(engine, &HttpServerOptions::default())
}

/// Builds the Jasmin REST API router (`:1402`) with explicit [`HttpServerOptions`].
pub fn router_with_options(engine: Arc<GatewayEngine>, options: &HttpServerOptions) -> Router {
    let extra_stats = http_extra_stats(&engine);
    let state = RestState {
        engine,
        extra_stats,
        trusted_proxies: TrustedProxies::new(options.trusted_proxies.clone()),
        batch_semaphore: Arc::new(Semaphore::new(options.max_concurrent_batches.max(1))),
        max_batch_recipients: options.max_batch_recipients.max(1),
        max_schedule_horizon: options.max_schedule_horizon,
    };

    Router::new()
        .route("/ping", get(handle_ping))
        .route("/readyz", get(handle_readyz))
        .route("/secure/balance", get(handle_secure_balance))
        .route("/secure/rate", get(handle_secure_rate))
        .route("/secure/send", post(handle_secure_send))
        .route("/secure/sendbatch", post(handle_secure_sendbatch))
        .with_state(state)
}

async fn handle_readyz(State(state): State<RestState>) -> Response {
    readyz_response(&state.engine).await
}

fn json_resp(status: StatusCode, value: serde_json::Value) -> Response {
    let mut resp = (status, value.to_string()).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    resp
}

fn check_accept_json(headers: &HeaderMap) -> Result<(), Response> {
    let Some(accept_hdr) = headers.get(header::ACCEPT) else {
        return Ok(());
    };
    let Ok(accept) = accept_hdr.to_str() else {
        return Err(json_resp(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            serde_json::json!({ "message": "Unsupported Media Type" }),
        ));
    };
    let lower = accept.to_ascii_lowercase();
    if lower.is_empty()
        || lower.contains("application/json")
        || lower.contains("*/*")
        || lower.contains("application/*")
    {
        Ok(())
    } else {
        Err(json_resp(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            serde_json::json!({ "message": "Unsupported Media Type: Accept must allow application/json" }),
        ))
    }
}

/// Extracts `(username, password)` from `Authorization: Basic <base64(user:pass)>`.
pub(crate) fn extract_basic_auth(headers: &HeaderMap) -> Option<(String, String)> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let encoded = raw
        .strip_prefix("Basic ")
        .or_else(|| raw.strip_prefix("basic "))?
        .trim();
    let decoded = BASE64_STANDARD.decode(encoded).ok()?;
    let text = String::from_utf8(decoded).ok()?;
    let (user, pass) = text.split_once(':')?;
    if user.is_empty() {
        return None;
    }
    Some((user.to_owned(), pass.to_owned()))
}

fn unauthorized_basic() -> Response {
    let mut resp = json_resp(
        StatusCode::UNAUTHORIZED,
        serde_json::json!({ "message": "Authentication required" }),
    );
    resp.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Basic realm=\"Jasmin\""),
    );
    resp
}

async fn handle_ping(headers: HeaderMap) -> Response {
    if let Err(resp) = check_accept_json(&headers) {
        return resp;
    }
    json_resp(StatusCode::OK, serde_json::json!({ "data": PING_RESPONSE }))
}

async fn handle_secure_balance(
    State(state): State<RestState>,
    extensions: Extensions,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = check_accept_json(&headers) {
        return resp;
    }
    let Some((username, password)) = extract_basic_auth(&headers) else {
        return unauthorized_basic();
    };

    let engine = &state.engine;
    engine
        .http_stats
        .request_count
        .fetch_add(1, Ordering::Relaxed);
    engine
        .http_stats
        .balance_count
        .fetch_add(1, Ordering::Relaxed);

    let peer_ip = extract_client_ip_from_extensions(&extensions, &headers, &state.trusted_proxies);
    match engine.get_balance(&username, &password, peer_ip).await {
        Ok(res) => json_resp(
            StatusCode::OK,
            serde_json::json!({ "data": format_balance_value(&res) }),
        ),
        Err(err) => {
            record_gateway_error(engine, &state.extra_stats, &err);
            json_resp(
                err.http_status(),
                serde_json::json!({ "message": err.to_string() }),
            )
        }
    }
}

async fn handle_secure_rate(
    State(state): State<RestState>,
    extensions: Extensions,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    if let Err(resp) = check_accept_json(&headers) {
        return resp;
    }
    let Some((username, password)) = extract_basic_auth(&headers) else {
        return unauthorized_basic();
    };

    let engine = &state.engine;
    engine
        .http_stats
        .request_count
        .fetch_add(1, Ordering::Relaxed);
    engine.http_stats.rate_count.fetch_add(1, Ordering::Relaxed);

    let mut req = MtSubmitRequest {
        username: CompactString::new(username),
        password: Some(CompactString::new(password)),
        peer_ip: extract_client_ip_from_extensions(&extensions, &headers, &state.trusted_proxies),
        ..Default::default()
    };

    if let Some(q) = uri.query()
        && let Err(err) = scan_form_into_mt_request(q, &mut req, true, true, false)
    {
        return json_resp(
            err.http_status(),
            serde_json::json!({ "message": err.to_string() }),
        );
    }

    if let Err(err) = validate_mt_request_completeness(&req, true) {
        return json_resp(
            err.http_status(),
            serde_json::json!({ "message": err.to_string() }),
        );
    }

    match engine.check_rate(req).await {
        Ok(res) => json_resp(
            StatusCode::OK,
            serde_json::json!({ "data": format_rate_value(&res) }),
        ),
        Err(err) => {
            record_gateway_error(engine, &state.extra_stats, &err);
            json_resp(
                err.http_status(),
                serde_json::json!({ "message": err.to_string() }),
            )
        }
    }
}

async fn handle_secure_send(
    State(state): State<RestState>,
    extensions: Extensions,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = check_accept_json(&headers) {
        return resp;
    }
    let Some((username, password)) = extract_basic_auth(&headers) else {
        return unauthorized_basic();
    };

    let engine = &state.engine;
    engine
        .http_stats
        .request_count
        .fetch_add(1, Ordering::Relaxed);
    engine.http_stats.send_count.fetch_add(1, Ordering::Relaxed);

    let parsed: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            engine
                .http_stats
                .send_error_count
                .fetch_add(1, Ordering::Relaxed);
            return json_resp(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "message": format!("Invalid JSON body: {e}") }),
            );
        }
    };
    let Some(map) = parsed.as_object() else {
        engine
            .http_stats
            .send_error_count
            .fetch_add(1, Ordering::Relaxed);
        return json_resp(
            StatusCode::BAD_REQUEST,
            serde_json::json!({ "message": "JSON body must be an object" }),
        );
    };

    let mut req = MtSubmitRequest {
        username: CompactString::new(username),
        password: Some(CompactString::new(password)),
        peer_ip: extract_client_ip_from_extensions(&extensions, &headers, &state.trusted_proxies),
        traceparent: extract_traceparent(&headers),
        source_connector: Some(CompactString::const_new("rest")),
        ..Default::default()
    };

    if let Err(err) = apply_mt_json_map(&mut req, map, false, true, false) {
        engine
            .http_stats
            .send_error_count
            .fetch_add(1, Ordering::Relaxed);
        return json_resp(
            err.http_status(),
            serde_json::json!({ "message": err.to_string() }),
        );
    }

    if let Err(err) = validate_mt_request_completeness(&req, true) {
        engine
            .http_stats
            .send_error_count
            .fetch_add(1, Ordering::Relaxed);
        return json_resp(
            err.http_status(),
            serde_json::json!({ "message": err.to_string() }),
        );
    }

    match engine.submit_mt(MtSource::Http, req).await {
        Ok(res) => {
            engine
                .http_stats
                .send_success_count
                .fetch_add(1, Ordering::Relaxed);
            let id_str = res
                .custom_message_id
                .map(|s| s.into_string())
                .unwrap_or_else(|| res.msg_id.to_string());
            let data = if engine.config.jasmin_rest_quirks {
                // Preserves Jasmin REST's historical missing-trailing-quote quirk.
                format!("Success \"{id_str}")
            } else {
                id_str
            };
            let mut resp = json_resp(StatusCode::OK, serde_json::json!({ "data": data }));
            attach_traceparent(&mut resp, res.traceparent.as_deref());
            resp
        }
        Err(err) => {
            engine
                .http_stats
                .send_error_count
                .fetch_add(1, Ordering::Relaxed);
            record_gateway_error(engine, &state.extra_stats, &err);
            json_resp(
                err.http_status(),
                serde_json::json!({ "message": err.to_string() }),
            )
        }
    }
}

#[derive(Debug, Default, Deserialize)]
struct BatchConfig {
    callback_url: Option<String>,
    errback_url: Option<String>,
    schedule_at: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SendBatchPayload {
    #[serde(default)]
    batch_config: BatchConfig,
    #[serde(default)]
    globals: serde_json::Map<String, serde_json::Value>,
    messages: Vec<serde_json::Map<String, serde_json::Value>>,
}

async fn handle_secure_sendbatch(
    State(state): State<RestState>,
    extensions: Extensions,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = check_accept_json(&headers) {
        return resp;
    }
    let Some((username, password)) = extract_basic_auth(&headers) else {
        return unauthorized_basic();
    };

    let engine = &state.engine;
    engine
        .http_stats
        .request_count
        .fetch_add(1, Ordering::Relaxed);

    let peer_ip = extract_client_ip_from_extensions(&extensions, &headers, &state.trusted_proxies);

    // Pre-authenticate and enforce `http_bulk` authorization before accepting the batch.
    if let Err(err) = engine
        .authorize_http_bulk(&username, &password, peer_ip)
        .await
    {
        record_gateway_error(engine, &state.extra_stats, &err);
        return json_resp(
            err.http_status(),
            serde_json::json!({ "message": err.to_string() }),
        );
    }

    let payload: SendBatchPayload = match serde_json::from_slice(&body) {
        Ok(p) => p,
        Err(e) => {
            return json_resp(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "message": format!("Invalid sendbatch JSON: {e}") }),
            );
        }
    };

    if payload.messages.is_empty() {
        return json_resp(
            StatusCode::BAD_REQUEST,
            serde_json::json!({ "message": "messages array must not be empty" }),
        );
    }

    // Parse & strictly validate optional schedule_at (non-negative relative seconds or RFC3339).
    let delay = match parse_schedule_at(
        payload.batch_config.schedule_at.as_deref(),
        state.max_schedule_horizon,
    ) {
        Ok(d) => d,
        Err(msg) => {
            return json_resp(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "message": msg }),
            );
        }
    };

    // Resolve W3C trace context for the batch so every message inherits the same trace_id.
    let batch_traceparent =
        TraceContext::from_header_or_new(extract_traceparent(&headers).as_deref()).to_traceparent();

    // Build expanded MtSubmitRequest items (each `to` can be a string or an array of strings).
    let mut base_req = MtSubmitRequest {
        username: CompactString::new(&username),
        password: Some(CompactString::new(&password)),
        peer_ip,
        traceparent: Some(batch_traceparent.clone()),
        source_connector: Some(CompactString::const_new("rest")),
        ..Default::default()
    };
    if let Err(err) = apply_mt_json_map(&mut base_req, &payload.globals, false, true, false) {
        return json_resp(
            err.http_status(),
            serde_json::json!({ "message": err.to_string() }),
        );
    }

    let max_recipients = state.max_batch_recipients;
    let mut expanded: Vec<MtSubmitRequest> =
        Vec::with_capacity(payload.messages.len().min(max_recipients));
    for mut msg_map in payload.messages {
        let to_val = msg_map.remove("to");
        let recipients: Vec<String> = match to_val {
            Some(serde_json::Value::String(s)) => vec![s],
            Some(serde_json::Value::Array(arr)) => {
                if expanded.len().saturating_add(arr.len()) > max_recipients {
                    return json_resp(
                        StatusCode::BAD_REQUEST,
                        serde_json::json!({
                            "message": format!(
                                "batch recipient count exceeds maximum allowed ({max_recipients})"
                            )
                        }),
                    );
                }
                let mut list = Vec::with_capacity(arr.len());
                for item in arr {
                    if let Some(s) = item.as_str() {
                        list.push(s.to_owned());
                    } else {
                        return json_resp(
                            StatusCode::BAD_REQUEST,
                            serde_json::json!({ "message": "batch message 'to' array must contain strings" }),
                        );
                    }
                }
                list
            }
            _ => {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({ "message": "each batch message must include 'to'" }),
                );
            }
        };

        if expanded.len().saturating_add(recipients.len()) > max_recipients {
            return json_resp(
                StatusCode::BAD_REQUEST,
                serde_json::json!({
                    "message": format!(
                        "batch recipient count exceeds maximum allowed ({max_recipients})"
                    )
                }),
            );
        }

        let mut msg_req = base_req.clone();
        if let Err(err) = apply_mt_json_map(&mut msg_req, &msg_map, false, true, false) {
            return json_resp(
                err.http_status(),
                serde_json::json!({ "message": err.to_string() }),
            );
        }

        for to in recipients {
            let mut item = msg_req.clone();
            item.destination_addr = CompactString::new(to);
            expanded.push(item);
        }
    }

    if expanded.is_empty() {
        return json_resp(
            StatusCode::BAD_REQUEST,
            serde_json::json!({ "message": "batch must contain at least one recipient" }),
        );
    }

    // Bound total concurrent background batch tasks across the server.
    let Ok(batch_permit) = state.batch_semaphore.clone().try_acquire_owned() else {
        return json_resp(
            StatusCode::TOO_MANY_REQUESTS,
            serde_json::json!({ "message": "Too many concurrent background batches in progress" }),
        );
    };

    let message_count = expanded.len();
    let batch_id = Uuid::now_v7();
    let batch_id_str = batch_id.to_string();

    let callback_url = payload.batch_config.callback_url.filter(|u| !u.is_empty());
    let errback_url = payload.batch_config.errback_url.filter(|u| !u.is_empty());

    // Spawn native async batch dispatch directly into `engine.submit_mt`.
    let engine_bg = state.engine.clone();
    let extra_bg = state.extra_stats.clone();
    let batch_id_bg = batch_id_str.clone();
    let traceparent_bg = batch_traceparent.clone();
    tokio::spawn(async move {
        let _batch_permit = batch_permit;
        if let Some(wait) = delay {
            tokio::time::sleep(wait).await;
        }

        let http_client = engine_bg.webhook_http_client().clone();
        let sem = Arc::new(Semaphore::new(BATCH_DISPATCH_CONCURRENCY));
        let mut join_set = JoinSet::new();

        for req in expanded {
            let Ok(permit) = sem.clone().acquire_owned().await else {
                break;
            };
            let eng = engine_bg.clone();
            let extra = extra_bg.clone();
            let cb = callback_url.clone();
            let eb = errback_url.clone();
            let bid = batch_id_bg.clone();
            let tp = traceparent_bg.clone();
            let client = http_client.clone();

            join_set.spawn(async move {
                let _permit = permit;
                let to = req.destination_addr.to_string();
                eng.http_stats.send_count.fetch_add(1, Ordering::Relaxed);
                match eng.submit_mt(MtSource::Http, req).await {
                    Ok(res) => {
                        eng.http_stats
                            .send_success_count
                            .fetch_add(1, Ordering::Relaxed);
                        if let Some(url) = cb {
                            let id_str = res
                                .custom_message_id
                                .map(|s| s.into_string())
                                .unwrap_or_else(|| res.msg_id.to_string());
                            let status_text = format!("Success \"{id_str}\"");
                            fire_batch_callback(
                                &eng,
                                &client,
                                &url,
                                &bid,
                                &to,
                                "1",
                                &status_text,
                                Some(&tp),
                            )
                            .await;
                        }
                    }
                    Err(err) => {
                        eng.http_stats
                            .send_error_count
                            .fetch_add(1, Ordering::Relaxed);
                        record_gateway_error(&eng, &extra, &err);
                        if let Some(url) = eb {
                            let status_text = err.legacy_http_body();
                            fire_batch_callback(
                                &eng,
                                &client,
                                &url,
                                &bid,
                                &to,
                                "0",
                                &status_text,
                                Some(&tp),
                            )
                            .await;
                        }
                    }
                }
            });
        }

        // Wait for all items in this batch to finish before releasing `_batch_permit`.
        while join_set.join_next().await.is_some() {}
    });

    let mut resp = json_resp(
        StatusCode::OK,
        serde_json::json!({
            "data": {
                "batchId": batch_id_str,
                "messageCount": message_count,
            }
        }),
    );
    attach_traceparent(&mut resp, Some(&batch_traceparent));
    resp
}

pub(crate) fn parse_schedule_at(
    raw: Option<&str>,
    max_horizon: Duration,
) -> Result<Option<Duration>, String> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if let Ok(secs) = s.parse::<u64>() {
        if secs == 0 {
            return Ok(None);
        }
        let dur = Duration::from_secs(secs);
        if dur > max_horizon {
            return Err(format!(
                "schedule_at delay ({secs}s) exceeds maximum allowed horizon ({}s)",
                max_horizon.as_secs()
            ));
        }
        return Ok(Some(dur));
    }
    if let Ok(dt) = s.parse::<DateTime<Utc>>() {
        let diff = dt.signed_duration_since(Utc::now());
        if let Ok(std_dur) = diff.to_std() {
            if std_dur.is_zero() {
                return Ok(None);
            }
            if std_dur > max_horizon {
                return Err(format!(
                    "schedule_at timestamp '{}' exceeds maximum allowed horizon ({}s)",
                    s,
                    max_horizon.as_secs()
                ));
            }
            return Ok(Some(std_dur));
        }
        // Valid RFC3339 timestamp in the past -> dispatch immediately.
        return Ok(None);
    }
    Err(format!(
        "Invalid schedule_at '{s}': expected non-negative integer seconds or RFC3339 timestamp"
    ))
}

#[allow(clippy::too_many_arguments)]
async fn fire_batch_callback(
    engine: &GatewayEngine,
    client: &reqwest::Client,
    raw_url: &str,
    batch_id: &str,
    to: &str,
    status: &str,
    status_text: &str,
    traceparent: Option<&str>,
) {
    let mut url = match validate_webhook_url(
        raw_url,
        engine.config.allow_private_webhooks,
        &engine.config.allowed_webhook_cidrs,
    )
    .await
    {
        Ok(u) => u,
        Err(err) => {
            warn!(batch_id, url = raw_url, error = %err, "batch callback blocked by SSRF/URL validation");
            return;
        }
    };

    url.query_pairs_mut()
        .append_pair("batchId", batch_id)
        .append_pair("to", to)
        .append_pair("status", status)
        .append_pair("statusText", status_text);

    let query_bytes = url.query().unwrap_or("").as_bytes().to_vec();
    let timeout = Duration::from_secs(engine.config.dlr_http_timeout_secs.max(1));
    let mut req = client.get(url).timeout(timeout);

    if let Some(secret) = engine
        .config
        .webhook_signing_secret
        .as_deref()
        .filter(|s| !s.is_empty())
    {
        let ts = Utc::now().timestamp();
        let sig = sign_webhook_payload(secret, ts, &query_bytes);
        req = req
            .header(WEBHOOK_TIMESTAMP_HEADER, ts.to_string())
            .header(WEBHOOK_SIGNATURE_HEADER, sig);
    }
    if let Some(tp) = traceparent.map(str::trim).filter(|s| !s.is_empty()) {
        req = req.header(TRACEPARENT_HEADER, tp);
    }

    match req.send().await {
        Ok(resp) => {
            let status_code = resp.status();
            match read_bounded_body_truncating(resp, DEFAULT_WEBHOOK_ACK_MAX_BYTES).await {
                Ok((body_bytes, truncated)) => {
                    if status_code.is_success() {
                        debug!(
                            batch_id,
                            status = status_code.as_u16(),
                            truncated,
                            "batch callback delivered"
                        );
                    } else {
                        let excerpt = sanitize_log_excerpt(&body_bytes, MAX_LOG_BODY_EXCERPT_BYTES);
                        warn!(
                            batch_id,
                            status = status_code.as_u16(),
                            truncated,
                            body = %excerpt,
                            "batch callback returned non-2xx status"
                        );
                    }
                }
                Err(err) => {
                    warn!(
                        batch_id,
                        status = status_code.as_u16(),
                        error = %err,
                        "failed to read batch callback response body"
                    );
                }
            }
        }
        Err(err) => {
            warn!(batch_id, error = %err, "batch callback delivery failed");
        }
    }
}
