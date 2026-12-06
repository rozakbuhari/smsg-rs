use crate::legacy::{
    apply_mt_json_map, attach_traceparent, extract_traceparent, format_balance_value,
    format_rate_value, scan_form_into_mt_request, validate_mt_request_completeness,
};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, State};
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
    GatewayEngine, MtSource, MtSubmitRequest, build_ssrf_safe_client, validate_webhook_url,
};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::sync::Semaphore;
use tracing::{debug, warn};
use uuid::Uuid;

const BATCH_DISPATCH_CONCURRENCY: usize = 64;

/// Builds the Jasmin REST API router (`:1402`).
pub fn router(engine: Arc<GatewayEngine>) -> Router {
    Router::new()
        .route("/ping", get(handle_ping))
        .route("/secure/balance", get(handle_secure_balance))
        .route("/secure/rate", get(handle_secure_rate))
        .route("/secure/send", post(handle_secure_send))
        .route("/secure/sendbatch", post(handle_secure_sendbatch))
        .with_state(engine)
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

fn peer_ip_opt(extensions: &Extensions) -> Option<IpAddr> {
    extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(addr)| addr.ip())
}

async fn handle_ping(headers: HeaderMap) -> Response {
    if let Err(resp) = check_accept_json(&headers) {
        return resp;
    }
    json_resp(StatusCode::OK, serde_json::json!({ "data": "Jasmin/PONG" }))
}

async fn handle_secure_balance(
    State(engine): State<Arc<GatewayEngine>>,
    extensions: Extensions,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = check_accept_json(&headers) {
        return resp;
    }
    let Some((username, password)) = extract_basic_auth(&headers) else {
        return unauthorized_basic();
    };

    engine
        .http_stats
        .request_count
        .fetch_add(1, Ordering::Relaxed);
    engine
        .http_stats
        .balance_count
        .fetch_add(1, Ordering::Relaxed);

    match engine
        .get_balance(&username, &password, peer_ip_opt(&extensions))
        .await
    {
        Ok(res) => json_resp(
            StatusCode::OK,
            serde_json::json!({ "data": format_balance_value(&res) }),
        ),
        Err(err) => json_resp(
            err.http_status(),
            serde_json::json!({ "message": err.to_string() }),
        ),
    }
}

async fn handle_secure_rate(
    State(engine): State<Arc<GatewayEngine>>,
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

    engine
        .http_stats
        .request_count
        .fetch_add(1, Ordering::Relaxed);
    engine.http_stats.rate_count.fetch_add(1, Ordering::Relaxed);

    let mut req = MtSubmitRequest {
        username: CompactString::new(username),
        password: Some(CompactString::new(password)),
        peer_ip: peer_ip_opt(&extensions),
        ..Default::default()
    };

    if let Some(q) = uri.query()
        && let Err(err) = scan_form_into_mt_request(q, &mut req, true, true)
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
        Err(err) => json_resp(
            err.http_status(),
            serde_json::json!({ "message": err.to_string() }),
        ),
    }
}

async fn handle_secure_send(
    State(engine): State<Arc<GatewayEngine>>,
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
        peer_ip: peer_ip_opt(&extensions),
        traceparent: extract_traceparent(&headers),
        source_connector: Some(CompactString::const_new("rest")),
        ..Default::default()
    };

    if let Err(err) = apply_mt_json_map(&mut req, map, false, true) {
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
    State(engine): State<Arc<GatewayEngine>>,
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

    engine
        .http_stats
        .request_count
        .fetch_add(1, Ordering::Relaxed);

    let peer_ip = peer_ip_opt(&extensions);

    // Pre-validate credentials before accepting the batch.
    if let Err(err) = engine.get_balance(&username, &password, peer_ip).await {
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

    // Parse optional schedule_at (ISO-8601 RFC3339 or relative seconds).
    let delay = parse_schedule_at(payload.batch_config.schedule_at.as_deref());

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
    if let Err(err) = apply_mt_json_map(&mut base_req, &payload.globals, false, true) {
        return json_resp(
            err.http_status(),
            serde_json::json!({ "message": err.to_string() }),
        );
    }

    let mut expanded: Vec<MtSubmitRequest> = Vec::with_capacity(payload.messages.len());
    for mut msg_map in payload.messages {
        let to_val = msg_map.remove("to");
        let recipients: Vec<String> = match to_val {
            Some(serde_json::Value::String(s)) => vec![s],
            Some(serde_json::Value::Array(arr)) => {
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

        let mut msg_req = base_req.clone();
        if let Err(err) = apply_mt_json_map(&mut msg_req, &msg_map, false, true) {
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

    let message_count = expanded.len();
    let batch_id = Uuid::now_v7();
    let batch_id_str = batch_id.to_string();

    let callback_url = payload.batch_config.callback_url.filter(|u| !u.is_empty());
    let errback_url = payload.batch_config.errback_url.filter(|u| !u.is_empty());

    // Spawn native async batch dispatch directly into `engine.submit_mt`.
    let engine_bg = engine.clone();
    let batch_id_bg = batch_id_str.clone();
    tokio::spawn(async move {
        if let Some(wait) = delay {
            tokio::time::sleep(wait).await;
        }

        let http_client = build_ssrf_safe_client(
            engine_bg.config.allow_private_webhooks,
            &engine_bg.config.allowed_webhook_cidrs,
            Duration::from_secs(engine_bg.config.dlr_http_timeout_secs),
        );
        let sem = Arc::new(Semaphore::new(BATCH_DISPATCH_CONCURRENCY));

        for req in expanded {
            let Ok(permit) = sem.clone().acquire_owned().await else {
                break;
            };
            let eng = engine_bg.clone();
            let cb = callback_url.clone();
            let eb = errback_url.clone();
            let bid = batch_id_bg.clone();
            let client = http_client.clone();

            tokio::spawn(async move {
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
                            fire_batch_callback(&eng, &client, &url, &bid, &to, "1", &status_text)
                                .await;
                        }
                    }
                    Err(err) => {
                        eng.http_stats
                            .send_error_count
                            .fetch_add(1, Ordering::Relaxed);
                        if let Some(url) = eb {
                            let status_text = err.legacy_http_body();
                            fire_batch_callback(&eng, &client, &url, &bid, &to, "0", &status_text)
                                .await;
                        }
                    }
                }
            });
        }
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

fn parse_schedule_at(raw: Option<&str>) -> Option<Duration> {
    let s = raw?.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(secs) = s.parse::<u64>() {
        return (secs > 0).then(|| Duration::from_secs(secs));
    }
    if let Ok(dt) = s.parse::<DateTime<Utc>>() {
        let diff = dt.signed_duration_since(Utc::now());
        if let Ok(std_dur) = diff.to_std()
            && !std_dur.is_zero()
        {
            return Some(std_dur);
        }
    }
    None
}

async fn fire_batch_callback(
    engine: &GatewayEngine,
    client: &reqwest::Client,
    raw_url: &str,
    batch_id: &str,
    to: &str,
    status: &str,
    status_text: &str,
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

    match client.get(url).send().await {
        Ok(resp) => {
            debug!(
                batch_id,
                status = resp.status().as_u16(),
                "batch callback delivered"
            );
        }
        Err(err) => {
            warn!(batch_id, error = %err, "batch callback delivery failed");
        }
    }
}
