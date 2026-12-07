use crate::legacy::{
    apply_mt_json_map, attach_traceparent, extract_traceparent, record_gateway_error,
    validate_mt_request_completeness,
};
use crate::proxy::{TrustedProxies, extract_client_ip_from_extensions};
use crate::rest::extract_basic_auth;
use crate::{HttpExtraStats, HttpServerOptions, http_extra_stats};
use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{Extensions, HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use compact_str::CompactString;
use serde::Serialize;
use smsg_core::TraceContext;
use smsg_engine::{GatewayEngine, MtSource, MtSubmitRequest};
use std::sync::Arc;
use std::sync::atomic::Ordering;

#[derive(Clone)]
struct V2State {
    engine: Arc<GatewayEngine>,
    extra_stats: Arc<HttpExtraStats>,
    trusted_proxies: TrustedProxies,
    max_v2_batch_items: usize,
}

/// Builds the modern v2 JSON API router mounted on `:1402` alongside REST (default options).
pub fn router(engine: Arc<GatewayEngine>) -> Router {
    router_with_options(engine, &HttpServerOptions::default())
}

/// Builds the modern v2 JSON API router with explicit [`HttpServerOptions`].
pub fn router_with_options(engine: Arc<GatewayEngine>, options: &HttpServerOptions) -> Router {
    let extra_stats = http_extra_stats(&engine);
    let state = V2State {
        engine,
        extra_stats,
        trusted_proxies: TrustedProxies::new(options.trusted_proxies.clone()),
        max_v2_batch_items: options.max_v2_batch_items.max(1),
    };
    Router::new()
        .route("/v2/messages", post(handle_v2_send))
        .route("/v2/messages:batch", post(handle_v2_batch))
        .with_state(state)
}

fn json_resp(status: StatusCode, body: String) -> Response {
    let mut resp = (status, body).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    resp
}

fn json_error(status: StatusCode, msg: &str) -> Response {
    json_resp(status, serde_json::json!({ "error": msg }).to_string())
}

/// Extracts `(username, password)` from `Authorization: Basic ...` or `Authorization: Bearer ...`.
/// Bearer accepts either `user:pass` directly or base64-encoded `user:pass`.
fn extract_v2_auth(headers: &HeaderMap) -> Option<(String, String)> {
    if let Some(pair) = extract_basic_auth(headers) {
        return Some(pair);
    }
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let tok = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))?
        .trim();
    if let Some((u, p)) = tok.split_once(':')
        && !u.is_empty()
    {
        return Some((u.to_owned(), p.to_owned()));
    }
    let decoded = BASE64_STANDARD.decode(tok).ok()?;
    let text = String::from_utf8(decoded).ok()?;
    let (u, p) = text.split_once(':')?;
    if u.is_empty() {
        return None;
    }
    Some((u.to_owned(), p.to_owned()))
}

#[derive(Serialize)]
struct V2SendResponse {
    id: String,
    parts: usize,
}

async fn handle_v2_send(
    State(state): State<V2State>,
    extensions: Extensions,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some((username, password)) = extract_v2_auth(&headers) else {
        return json_error(
            StatusCode::UNAUTHORIZED,
            "Authorization required (Bearer or Basic)",
        );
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
            return json_error(StatusCode::BAD_REQUEST, &format!("Invalid JSON body: {e}"));
        }
    };
    let Some(map) = parsed.as_object() else {
        engine
            .http_stats
            .send_error_count
            .fetch_add(1, Ordering::Relaxed);
        return json_error(StatusCode::BAD_REQUEST, "JSON body must be an object");
    };

    let mut req = MtSubmitRequest {
        username: CompactString::new(username),
        password: Some(CompactString::new(password)),
        peer_ip: extract_client_ip_from_extensions(&extensions, &headers, &state.trusted_proxies),
        traceparent: extract_traceparent(&headers),
        source_connector: Some(CompactString::const_new("v2")),
        ..Default::default()
    };

    if let Err(err) = apply_mt_json_map(&mut req, map, false, true, false) {
        engine
            .http_stats
            .send_error_count
            .fetch_add(1, Ordering::Relaxed);
        return json_error(err.http_status(), &err.to_string());
    }
    if let Err(err) = validate_mt_request_completeness(&req, true) {
        engine
            .http_stats
            .send_error_count
            .fetch_add(1, Ordering::Relaxed);
        return json_error(err.http_status(), &err.to_string());
    }

    match engine.submit_mt(MtSource::Http, req).await {
        Ok(res) => {
            engine
                .http_stats
                .send_success_count
                .fetch_add(1, Ordering::Relaxed);
            let id = res
                .custom_message_id
                .map(|s| s.into_string())
                .unwrap_or_else(|| res.msg_id.to_string());
            let body = serde_json::to_string(&V2SendResponse {
                id,
                parts: res.parts,
            })
            .unwrap_or_default();
            let mut resp = json_resp(StatusCode::ACCEPTED, body);
            attach_traceparent(&mut resp, res.traceparent.as_deref());
            resp
        }
        Err(err) => {
            engine
                .http_stats
                .send_error_count
                .fetch_add(1, Ordering::Relaxed);
            record_gateway_error(engine, &state.extra_stats, &err);
            json_error(err.http_status(), &err.to_string())
        }
    }
}

#[derive(Serialize)]
#[serde(untagged)]
enum V2BatchItemResult {
    Accepted { id: String, parts: usize },
    Error { error: String, status: u16 },
}

#[derive(Serialize)]
struct V2BatchResponse {
    accepted: usize,
    failed: usize,
    results: Vec<V2BatchItemResult>,
}

async fn handle_v2_batch(
    State(state): State<V2State>,
    extensions: Extensions,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some((username, password)) = extract_v2_auth(&headers) else {
        return json_error(
            StatusCode::UNAUTHORIZED,
            "Authorization required (Bearer or Basic)",
        );
    };

    let engine = &state.engine;
    engine
        .http_stats
        .request_count
        .fetch_add(1, Ordering::Relaxed);

    let peer_ip = extract_client_ip_from_extensions(&extensions, &headers, &state.trusted_proxies);

    // Pre-authenticate and enforce `http_bulk` ONCE upfront before parsing/iterating items.
    if let Err(err) = engine
        .authorize_http_bulk(&username, &password, peer_ip)
        .await
    {
        record_gateway_error(engine, &state.extra_stats, &err);
        return json_error(err.http_status(), &err.to_string());
    }

    let parsed: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            return json_error(StatusCode::BAD_REQUEST, &format!("Invalid JSON body: {e}"));
        }
    };

    let items: &[serde_json::Value] = match &parsed {
        serde_json::Value::Array(arr) => arr.as_slice(),
        serde_json::Value::Object(obj) => match obj.get("messages").and_then(|v| v.as_array()) {
            Some(arr) => arr.as_slice(),
            None => {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "Expected JSON array or object with 'messages' array",
                );
            }
        },
        _ => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "Expected JSON array or object with 'messages' array",
            );
        }
    };

    if items.len() > state.max_v2_batch_items {
        return json_error(
            StatusCode::BAD_REQUEST,
            &format!(
                "batch item count ({}) exceeds maximum allowed ({})",
                items.len(),
                state.max_v2_batch_items
            ),
        );
    }

    let batch_traceparent =
        TraceContext::from_header_or_new(extract_traceparent(&headers).as_deref()).to_traceparent();
    let mut results = Vec::with_capacity(items.len());
    let mut accepted = 0usize;
    let mut failed = 0usize;

    for item in items {
        engine.http_stats.send_count.fetch_add(1, Ordering::Relaxed);

        let Some(map) = item.as_object() else {
            failed += 1;
            engine
                .http_stats
                .send_error_count
                .fetch_add(1, Ordering::Relaxed);
            results.push(V2BatchItemResult::Error {
                error: "batch item must be a JSON object".into(),
                status: StatusCode::BAD_REQUEST.as_u16(),
            });
            continue;
        };

        let mut req = MtSubmitRequest {
            username: CompactString::new(&username),
            password: Some(CompactString::new(&password)),
            peer_ip,
            traceparent: Some(batch_traceparent.clone()),
            source_connector: Some(CompactString::const_new("v2")),
            ..Default::default()
        };

        if let Err(err) = apply_mt_json_map(&mut req, map, false, true, false)
            .and_then(|()| validate_mt_request_completeness(&req, true))
        {
            failed += 1;
            engine
                .http_stats
                .send_error_count
                .fetch_add(1, Ordering::Relaxed);
            results.push(V2BatchItemResult::Error {
                error: err.to_string(),
                status: err.http_status().as_u16(),
            });
            continue;
        }

        match engine.submit_mt(MtSource::Http, req).await {
            Ok(res) => {
                accepted += 1;
                engine
                    .http_stats
                    .send_success_count
                    .fetch_add(1, Ordering::Relaxed);
                let id = res
                    .custom_message_id
                    .map(|s| s.into_string())
                    .unwrap_or_else(|| res.msg_id.to_string());
                results.push(V2BatchItemResult::Accepted {
                    id,
                    parts: res.parts,
                });
            }
            Err(err) => {
                failed += 1;
                engine
                    .http_stats
                    .send_error_count
                    .fetch_add(1, Ordering::Relaxed);
                record_gateway_error(engine, &state.extra_stats, &err);
                results.push(V2BatchItemResult::Error {
                    error: err.to_string(),
                    status: err.http_status().as_u16(),
                });
            }
        }
    }

    let body = serde_json::to_string(&V2BatchResponse {
        accepted,
        failed,
        results,
    })
    .unwrap_or_default();
    let mut resp = json_resp(StatusCode::ACCEPTED, body);
    attach_traceparent(&mut resp, Some(&batch_traceparent));
    resp
}
