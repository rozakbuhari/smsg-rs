use crate::legacy::{
    apply_mt_json_map, attach_traceparent, extract_traceparent, record_gateway_error,
    validate_mt_request_completeness,
};
use crate::openapi::openapi_spec_json;
use crate::proxy::{TrustedProxies, extract_client_ip_from_extensions};
use crate::rest::extract_basic_auth;
use crate::{HttpExtraStats, HttpServerOptions, http_extra_stats};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::header::HeaderName;
use axum::http::{Extensions, HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use compact_str::CompactString;
use serde::Serialize;
use smsg_core::{GatewayError, TraceContext, Uid};
use smsg_engine::{
    GatewayEngine, MtSource, MtSubmitRequest, is_api_key_token, validate_idempotency_key,
};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;

const PROBLEM_JSON_CONTENT_TYPE: &str = "application/problem+json";
const PROBLEM_TYPE_PREFIX: &str = "https://smsg-rs.dev/errors/";
const IDEMPOTENCY_KEY_HEADER: &str = "idempotency-key";
const IDEMPOTENCY_REPLAYED_HEADER: &str = "idempotency-replayed";
const WWW_AUTHENTICATE_V2: &str = "Bearer realm=\"smsg\", Basic realm=\"smsg\"";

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
        .route("/v2/messages/{id}", get(handle_v2_get_message))
        .route("/v2/balance", get(handle_v2_balance))
        .route("/v2/rate", post(handle_v2_rate))
        .route("/openapi.json", get(handle_openapi_json))
        .route("/v2/openapi.json", get(handle_openapi_json))
        .with_state(state)
}

/// Deterministic machine-readable error codes emitted in RFC 9457 Problem Details responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProblemCode {
    Unauthorized,
    Forbidden,
    InvalidRequest,
    InsufficientBalance,
    RateLimited,
    NoRoute,
    ConnectorUnavailable,
    NotFound,
    Conflict,
    InterceptorRejected,
    InternalError,
    ServiceUnavailable,
}

impl ProblemCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unauthorized => "UNAUTHORIZED",
            Self::Forbidden => "FORBIDDEN",
            Self::InvalidRequest => "INVALID_REQUEST",
            Self::InsufficientBalance => "INSUFFICIENT_BALANCE",
            Self::RateLimited => "RATE_LIMITED",
            Self::NoRoute => "NO_ROUTE",
            Self::ConnectorUnavailable => "CONNECTOR_UNAVAILABLE",
            Self::NotFound => "NOT_FOUND",
            Self::Conflict => "CONFLICT",
            Self::InterceptorRejected => "INTERCEPTOR_REJECTED",
            Self::InternalError => "INTERNAL_ERROR",
            Self::ServiceUnavailable => "SERVICE_UNAVAILABLE",
        }
    }

    pub const fn slug(self) -> &'static str {
        match self {
            Self::Unauthorized => "unauthorized",
            Self::Forbidden => "forbidden",
            Self::InvalidRequest => "invalid-request",
            Self::InsufficientBalance => "insufficient-balance",
            Self::RateLimited => "rate-limited",
            Self::NoRoute => "no-route",
            Self::ConnectorUnavailable => "connector-unavailable",
            Self::NotFound => "not-found",
            Self::Conflict => "conflict",
            Self::InterceptorRejected => "interceptor-rejected",
            Self::InternalError => "internal-error",
            Self::ServiceUnavailable => "service-unavailable",
        }
    }

    pub const fn title(self) -> &'static str {
        match self {
            Self::Unauthorized => "Unauthorized",
            Self::Forbidden => "Forbidden",
            Self::InvalidRequest => "Invalid Request",
            Self::InsufficientBalance => "Insufficient Balance",
            Self::RateLimited => "Rate Limited",
            Self::NoRoute => "No Route Found",
            Self::ConnectorUnavailable => "Connector Unavailable",
            Self::NotFound => "Not Found",
            Self::Conflict => "Conflict",
            Self::InterceptorRejected => "Interceptor Rejected",
            Self::InternalError => "Internal Server Error",
            Self::ServiceUnavailable => "Service Unavailable",
        }
    }
}

/// RFC 9457 Problem Details payload (`application/problem+json`).
#[derive(Debug, Clone, Serialize)]
pub struct ProblemDetails {
    #[serde(rename = "type")]
    pub problem_type: String,
    pub title: &'static str,
    pub status: u16,
    pub code: &'static str,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub smpp_status: Option<u32>,
}

impl ProblemDetails {
    pub fn new(
        status: StatusCode,
        code: ProblemCode,
        detail: impl Into<String>,
        smpp_status: Option<u32>,
    ) -> Self {
        Self {
            problem_type: format!("{PROBLEM_TYPE_PREFIX}{}", code.slug()),
            title: code.title(),
            status: status.as_u16(),
            code: code.as_str(),
            detail: detail.into(),
            smpp_status,
        }
    }

    pub fn from_gateway_error(err: &GatewayError) -> (StatusCode, Self) {
        let (status, code) = classify_gateway_error(err);
        let detail = match err {
            GatewayError::Internal(inner) => {
                tracing::error!(error = %inner, "internal gateway error on HTTP v2 API");
                "Internal server error".to_owned()
            }
            other => other.to_string(),
        };
        let problem = Self::new(status, code, detail, Some(err.smpp_status()));
        (status, problem)
    }
}

fn classify_gateway_error(err: &GatewayError) -> (StatusCode, ProblemCode) {
    match err {
        GatewayError::Authentication(_) => (StatusCode::UNAUTHORIZED, ProblemCode::Unauthorized),
        GatewayError::BindDenied(_) | GatewayError::Authorization(_) => {
            (StatusCode::FORBIDDEN, ProblemCode::Forbidden)
        }
        GatewayError::InvalidDestAddr(_)
        | GatewayError::InvalidSourceAddr(_)
        | GatewayError::InvalidPriority(_)
        | GatewayError::InvalidContent(_)
        | GatewayError::Validation(_)
        | GatewayError::InterceptorFailed(_) => {
            (StatusCode::BAD_REQUEST, ProblemCode::InvalidRequest)
        }
        GatewayError::Conflict(_) => (StatusCode::CONFLICT, ProblemCode::Conflict),
        GatewayError::Charging(_) => (
            StatusCode::PAYMENT_REQUIRED,
            ProblemCode::InsufficientBalance,
        ),
        GatewayError::ThroughputExceeded => {
            (StatusCode::TOO_MANY_REQUESTS, ProblemCode::RateLimited)
        }
        GatewayError::RouteNotFound => (StatusCode::UNPROCESSABLE_ENTITY, ProblemCode::NoRoute),
        GatewayError::ConnectorNotFound => (
            StatusCode::SERVICE_UNAVAILABLE,
            ProblemCode::ConnectorUnavailable,
        ),
        GatewayError::InterceptorUnavailable(_) | GatewayError::QueueFull(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            ProblemCode::ServiceUnavailable,
        ),
        GatewayError::InterceptorRejected { http_status, .. } => {
            let status = StatusCode::from_u16(*http_status)
                .ok()
                .filter(|s| s.is_client_error() || s.is_server_error())
                .unwrap_or(StatusCode::BAD_GATEWAY);
            (status, ProblemCode::InterceptorRejected)
        }
        GatewayError::Internal(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            ProblemCode::InternalError,
        ),
    }
}

fn json_resp(status: StatusCode, body: String) -> Response {
    let mut resp = (status, body).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    resp
}

fn problem_response(status: StatusCode, problem: ProblemDetails) -> Response {
    let body = serde_json::to_string(&problem).unwrap_or_else(|_| {
        "{\"type\":\"https://smsg-rs.dev/errors/internal-error\",\"title\":\"Internal Server Error\",\"status\":500,\"code\":\"INTERNAL_ERROR\",\"detail\":\"Failed to serialize problem details\"}".to_owned()
    });
    let mut resp = (status, body).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(PROBLEM_JSON_CONTENT_TYPE),
    );
    if status == StatusCode::UNAUTHORIZED {
        resp.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static(WWW_AUTHENTICATE_V2),
        );
    }
    resp
}

fn problem_error(status: StatusCode, code: ProblemCode, detail: impl Into<String>) -> Response {
    problem_response(status, ProblemDetails::new(status, code, detail, None))
}

fn problem_from_gateway_error(err: &GatewayError) -> Response {
    let (status, problem) = ProblemDetails::from_gateway_error(err);
    problem_response(status, problem)
}

#[derive(Debug, Clone)]
enum V2Auth {
    ApiKey(String),
    Basic { username: String, password: String },
}

/// Extracts authentication credentials from `Authorization`:
/// - `Bearer smsg_live_...` -> revocable Bearer API key.
/// - `Basic <base64(user:pass)>` -> username/password Basic auth.
/// - Any non-`smsg_live_` Bearer token is strictly rejected with `401 Unauthorized` RFC 9457 Problem Details.
fn extract_v2_auth(headers: &HeaderMap) -> Result<V2Auth, Response> {
    let Some(raw_header) = headers.get(header::AUTHORIZATION) else {
        return Err(problem_error(
            StatusCode::UNAUTHORIZED,
            ProblemCode::Unauthorized,
            "Authorization required (Bearer API key or Basic)",
        ));
    };
    let Ok(raw) = raw_header.to_str() else {
        return Err(problem_error(
            StatusCode::UNAUTHORIZED,
            ProblemCode::Unauthorized,
            "Malformed Authorization header",
        ));
    };

    if raw.starts_with("Basic ") || raw.starts_with("basic ") {
        let Some((username, password)) = extract_basic_auth(headers) else {
            return Err(problem_error(
                StatusCode::UNAUTHORIZED,
                ProblemCode::Unauthorized,
                "Invalid Basic Authorization header",
            ));
        };
        return Ok(V2Auth::Basic { username, password });
    }

    if let Some(tok) = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))
        .map(str::trim)
    {
        if !is_api_key_token(tok) {
            return Err(problem_error(
                StatusCode::UNAUTHORIZED,
                ProblemCode::Unauthorized,
                "Invalid Bearer token: expected a revocable API key starting with 'smsg_live_'; use Basic auth for username/password",
            ));
        }
        return Ok(V2Auth::ApiKey(tok.to_owned()));
    }

    Err(problem_error(
        StatusCode::UNAUTHORIZED,
        ProblemCode::Unauthorized,
        "Unsupported Authorization scheme (expected Bearer API key or Basic)",
    ))
}

/// Authenticates Basic username/password credentials against the live gateway snapshot and
/// [`smsg_core::AuthCache`] (recording cache hit/miss and IP lockout telemetry).
async fn authenticate_v2_basic(
    engine: &GatewayEngine,
    username: &str,
    password: &str,
    peer_ip: Option<IpAddr>,
) -> Result<Uid, GatewayError> {
    if let Some(ip) = peer_ip
        && engine.auth_cache.is_ip_blocked(ip)
    {
        engine
            .telemetry
            .auth_ip_lockouts_total
            .fetch_add(1, Ordering::Relaxed);
        return Err(GatewayError::Authentication(username.to_owned()));
    }

    let snapshot = engine.snapshots.load_full();
    let Some(user) = snapshot.user_by_username(username) else {
        if let Some(ip) = peer_ip
            && engine.auth_cache.record_auth_failure(ip)
        {
            engine
                .telemetry
                .auth_ip_lockouts_total
                .fetch_add(1, Ordering::Relaxed);
        }
        return Err(GatewayError::Authentication(username.to_owned()));
    };
    let group_enabled = snapshot.is_group_enabled(&user.gid);

    let success = if let Some(hit) =
        engine
            .auth_cache
            .try_verify_cached(user, group_enabled, password)
    {
        engine
            .telemetry
            .auth_cache_hits_total
            .fetch_add(1, Ordering::Relaxed);
        hit
    } else {
        engine
            .telemetry
            .auth_cache_misses_total
            .fetch_add(1, Ordering::Relaxed);
        match engine
            .auth_cache
            .verify(user, group_enabled, password, peer_ip)
            .await
        {
            Some(ok) => ok,
            None => {
                if let Some(ip) = peer_ip
                    && engine.auth_cache.is_ip_blocked(ip)
                {
                    engine
                        .telemetry
                        .auth_ip_lockouts_total
                        .fetch_add(1, Ordering::Relaxed);
                }
                return Err(GatewayError::Authentication(username.to_owned()));
            }
        }
    };

    if let Some(ip) = peer_ip
        && !user.smpps.is_ip_allowed(ip)
    {
        return Err(GatewayError::Authorization(
            "client IP not in user ip_allowlist".into(),
        ));
    }

    Ok(success.uid)
}

fn extract_idempotency_key_header(headers: &HeaderMap) -> Result<Option<String>, GatewayError> {
    let Some(raw_val) = headers.get(IDEMPOTENCY_KEY_HEADER) else {
        return Ok(None);
    };
    let raw_str = raw_val.to_str().map_err(|_| {
        GatewayError::Validation("Idempotency-Key header must be valid ASCII".into())
    })?;
    let trimmed = raw_str.trim();
    validate_idempotency_key(trimmed)?;
    Ok(Some(trimmed.to_owned()))
}

fn take_json_idempotency_key(
    map: &mut serde_json::Map<String, serde_json::Value>,
) -> Result<Option<String>, GatewayError> {
    let mut keys: Vec<String> = Vec::new();
    for field in ["idempotency_key", "idempotency-key"] {
        if let Some(val) = map.remove(field) {
            match val {
                serde_json::Value::Null => {}
                serde_json::Value::String(s) => {
                    let trimmed = s.trim();
                    validate_idempotency_key(trimmed)?;
                    keys.push(trimmed.to_owned());
                }
                _ => {
                    return Err(GatewayError::Validation(format!(
                        "Parameter '{field}' must be a string"
                    )));
                }
            }
        }
    }
    match keys.as_slice() {
        [] => Ok(None),
        [single] => Ok(Some(single.clone())),
        [first, second] if first == second => Ok(Some(first.clone())),
        _ => Err(GatewayError::Validation(
            "Conflicting 'idempotency_key' and 'idempotency-key' fields".into(),
        )),
    }
}

#[derive(Serialize)]
struct V2SendResponse {
    id: String,
    parts: usize,
    unit_rate_micros: i64,
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_ref: Option<String>,
    idempotency_replayed: bool,
}

async fn handle_v2_send(
    State(state): State<V2State>,
    extensions: Extensions,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let auth = match extract_v2_auth(&headers) {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    let engine = &state.engine;
    engine
        .http_stats
        .request_count
        .fetch_add(1, Ordering::Relaxed);
    engine.http_stats.send_count.fetch_add(1, Ordering::Relaxed);

    let peer_ip = extract_client_ip_from_extensions(&extensions, &headers, &state.trusted_proxies);
    let authed_uid = match &auth {
        V2Auth::ApiKey(tok) => engine
            .authenticate_api_key(tok, Some("messages:write"), peer_ip)
            .await
            .map(|u| u.uid),
        V2Auth::Basic { username, password } => {
            authenticate_v2_basic(engine, username, password, peer_ip).await
        }
    };
    let authed_uid = match authed_uid {
        Ok(uid) => uid,
        Err(err) => {
            engine
                .http_stats
                .send_error_count
                .fetch_add(1, Ordering::Relaxed);
            record_gateway_error(engine, &state.extra_stats, &err);
            return problem_from_gateway_error(&err);
        }
    };

    let header_idem_key = match extract_idempotency_key_header(&headers) {
        Ok(k) => k,
        Err(err) => {
            engine
                .http_stats
                .send_error_count
                .fetch_add(1, Ordering::Relaxed);
            return problem_from_gateway_error(&err);
        }
    };

    let mut parsed: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            engine
                .http_stats
                .send_error_count
                .fetch_add(1, Ordering::Relaxed);
            return problem_error(
                StatusCode::BAD_REQUEST,
                ProblemCode::InvalidRequest,
                format!("Invalid JSON body: {e}"),
            );
        }
    };
    let Some(map) = parsed.as_object_mut() else {
        engine
            .http_stats
            .send_error_count
            .fetch_add(1, Ordering::Relaxed);
        return problem_error(
            StatusCode::BAD_REQUEST,
            ProblemCode::InvalidRequest,
            "JSON body must be an object",
        );
    };

    let json_idem_key = match take_json_idempotency_key(map) {
        Ok(k) => k,
        Err(err) => {
            engine
                .http_stats
                .send_error_count
                .fetch_add(1, Ordering::Relaxed);
            return problem_from_gateway_error(&err);
        }
    };

    let idempotency_key = match (header_idem_key, json_idem_key) {
        (Some(h), Some(j)) if h != j => {
            engine
                .http_stats
                .send_error_count
                .fetch_add(1, Ordering::Relaxed);
            return problem_error(
                StatusCode::BAD_REQUEST,
                ProblemCode::InvalidRequest,
                "Conflicting Idempotency-Key header and JSON idempotency_key field",
            );
        }
        (Some(h), _) => Some(CompactString::new(h)),
        (None, Some(j)) => Some(CompactString::new(j)),
        (None, None) => None,
    };

    let mut req = MtSubmitRequest {
        authenticated_uid: Some(authed_uid),
        peer_ip,
        traceparent: extract_traceparent(&headers),
        source_connector: Some(CompactString::const_new("v2")),
        idempotency_key,
        ..Default::default()
    };

    if let Err(err) = apply_mt_json_map(&mut req, map, false, true, false) {
        engine
            .http_stats
            .send_error_count
            .fetch_add(1, Ordering::Relaxed);
        return problem_from_gateway_error(&err);
    }
    if let Err(err) = validate_mt_request_completeness(&req, false) {
        engine
            .http_stats
            .send_error_count
            .fetch_add(1, Ordering::Relaxed);
        return problem_from_gateway_error(&err);
    }

    let client_ref = req.client_ref.clone().map(CompactString::into_string);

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
                unit_rate_micros: res.unit_rate_micros,
                status: "accepted",
                client_ref,
                idempotency_replayed: res.idempotency_replayed,
            })
            .unwrap_or_default();
            let mut resp = json_resp(StatusCode::ACCEPTED, body);
            if res.idempotency_replayed {
                resp.headers_mut().insert(
                    HeaderName::from_static(IDEMPOTENCY_REPLAYED_HEADER),
                    HeaderValue::from_static("true"),
                );
            }
            attach_traceparent(&mut resp, res.traceparent.as_deref());
            resp
        }
        Err(err) => {
            engine
                .http_stats
                .send_error_count
                .fetch_add(1, Ordering::Relaxed);
            record_gateway_error(engine, &state.extra_stats, &err);
            problem_from_gateway_error(&err)
        }
    }
}

#[derive(Serialize)]
#[serde(untagged)]
enum V2BatchItemResult {
    Accepted {
        id: String,
        parts: usize,
        unit_rate_micros: i64,
        status: &'static str,
        #[serde(skip_serializing_if = "Option::is_none")]
        client_ref: Option<String>,
        idempotency_replayed: bool,
    },
    Error {
        status: u16,
        code: &'static str,
        error: String,
        detail: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        smpp_status: Option<u32>,
    },
}

impl V2BatchItemResult {
    fn from_gateway_error(err: &GatewayError) -> Self {
        let (status, code) = classify_gateway_error(err);
        let msg = err.to_string();
        Self::Error {
            status: status.as_u16(),
            code: code.as_str(),
            error: msg.clone(),
            detail: msg,
            smpp_status: Some(err.smpp_status()),
        }
    }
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
    let auth = match extract_v2_auth(&headers) {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    let engine = &state.engine;
    engine
        .http_stats
        .request_count
        .fetch_add(1, Ordering::Relaxed);

    let peer_ip = extract_client_ip_from_extensions(&extensions, &headers, &state.trusted_proxies);

    // Pre-authenticate and enforce `http_bulk` ONCE upfront before parsing/iterating items.
    let uid = match &auth {
        V2Auth::ApiKey(tok) => engine.authorize_http_bulk_with_api_key(tok, peer_ip).await,
        V2Auth::Basic { username, password } => {
            engine
                .authorize_http_bulk(username, password, peer_ip)
                .await
        }
    };
    let uid = match uid {
        Ok(u) => u,
        Err(err) => {
            record_gateway_error(engine, &state.extra_stats, &err);
            return problem_from_gateway_error(&err);
        }
    };

    let batch_idem_prefix = match extract_idempotency_key_header(&headers) {
        Ok(k) => k,
        Err(err) => return problem_from_gateway_error(&err),
    };

    let parsed: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            return problem_error(
                StatusCode::BAD_REQUEST,
                ProblemCode::InvalidRequest,
                format!("Invalid JSON body: {e}"),
            );
        }
    };

    let items: Vec<serde_json::Value> = match parsed {
        serde_json::Value::Array(arr) => arr,
        serde_json::Value::Object(mut obj) => match obj.remove("messages") {
            Some(serde_json::Value::Array(arr)) => arr,
            _ => {
                return problem_error(
                    StatusCode::BAD_REQUEST,
                    ProblemCode::InvalidRequest,
                    "Expected JSON array or object with 'messages' array",
                );
            }
        },
        _ => {
            return problem_error(
                StatusCode::BAD_REQUEST,
                ProblemCode::InvalidRequest,
                "Expected JSON array or object with 'messages' array",
            );
        }
    };

    if items.len() > state.max_v2_batch_items {
        return problem_error(
            StatusCode::BAD_REQUEST,
            ProblemCode::InvalidRequest,
            format!(
                "batch item count ({}) exceeds maximum allowed ({})",
                items.len(),
                state.max_v2_batch_items
            ),
        );
    }

    if let Some(ref prefix) = batch_idem_prefix
        && !items.is_empty()
    {
        let max_idx_digits = (items.len() - 1).to_string().len();
        if prefix.len() + 1 + max_idx_digits > smsg_engine::MAX_IDEMPOTENCY_KEY_LEN {
            return problem_error(
                StatusCode::BAD_REQUEST,
                ProblemCode::InvalidRequest,
                format!(
                    "batch Idempotency-Key prefix length ({}) plus ':{}' suffix exceeds maximum length of {} characters",
                    prefix.len(),
                    items.len() - 1,
                    smsg_engine::MAX_IDEMPOTENCY_KEY_LEN
                ),
            );
        }
    }

    let batch_traceparent =
        TraceContext::from_header_or_new(extract_traceparent(&headers).as_deref()).to_traceparent();
    let mut results = Vec::with_capacity(items.len());
    let mut accepted = 0usize;
    let mut failed = 0usize;

    for (idx, mut item) in items.into_iter().enumerate() {
        engine.http_stats.send_count.fetch_add(1, Ordering::Relaxed);

        let Some(map) = item.as_object_mut() else {
            failed += 1;
            engine
                .http_stats
                .send_error_count
                .fetch_add(1, Ordering::Relaxed);
            results.push(V2BatchItemResult::Error {
                status: StatusCode::BAD_REQUEST.as_u16(),
                code: ProblemCode::InvalidRequest.as_str(),
                error: "batch item must be a JSON object".into(),
                detail: "batch item must be a JSON object".into(),
                smpp_status: None,
            });
            continue;
        };

        let item_idem = match take_json_idempotency_key(map) {
            Ok(Some(k)) => Some(CompactString::new(k)),
            Ok(None) => match &batch_idem_prefix {
                Some(prefix) => {
                    let derived = format!("{prefix}:{idx}");
                    if let Err(err) = validate_idempotency_key(&derived) {
                        failed += 1;
                        engine
                            .http_stats
                            .send_error_count
                            .fetch_add(1, Ordering::Relaxed);
                        results.push(V2BatchItemResult::from_gateway_error(&err));
                        continue;
                    }
                    Some(CompactString::new(derived))
                }
                None => None,
            },
            Err(err) => {
                failed += 1;
                engine
                    .http_stats
                    .send_error_count
                    .fetch_add(1, Ordering::Relaxed);
                results.push(V2BatchItemResult::from_gateway_error(&err));
                continue;
            }
        };

        let mut req = MtSubmitRequest {
            authenticated_uid: Some(uid.clone()),
            peer_ip,
            traceparent: Some(batch_traceparent.clone()),
            source_connector: Some(CompactString::const_new("v2")),
            idempotency_key: item_idem,
            ..Default::default()
        };

        if let Err(err) = apply_mt_json_map(&mut req, map, false, true, false)
            .and_then(|()| validate_mt_request_completeness(&req, false))
        {
            failed += 1;
            engine
                .http_stats
                .send_error_count
                .fetch_add(1, Ordering::Relaxed);
            results.push(V2BatchItemResult::from_gateway_error(&err));
            continue;
        }

        let client_ref = req.client_ref.clone().map(CompactString::into_string);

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
                    unit_rate_micros: res.unit_rate_micros,
                    status: "accepted",
                    client_ref,
                    idempotency_replayed: res.idempotency_replayed,
                });
            }
            Err(err) => {
                failed += 1;
                engine
                    .http_stats
                    .send_error_count
                    .fetch_add(1, Ordering::Relaxed);
                record_gateway_error(engine, &state.extra_stats, &err);
                results.push(V2BatchItemResult::from_gateway_error(&err));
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

async fn handle_v2_get_message(
    State(state): State<V2State>,
    extensions: Extensions,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let auth = match extract_v2_auth(&headers) {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    let engine = &state.engine;
    engine
        .http_stats
        .request_count
        .fetch_add(1, Ordering::Relaxed);

    let peer_ip = extract_client_ip_from_extensions(&extensions, &headers, &state.trusted_proxies);
    let uid = match auth {
        V2Auth::ApiKey(tok) => {
            match engine
                .authenticate_api_key(&tok, Some("messages:read"), peer_ip)
                .await
            {
                Ok(user) => user.uid,
                Err(err) => {
                    record_gateway_error(engine, &state.extra_stats, &err);
                    return problem_from_gateway_error(&err);
                }
            }
        }
        V2Auth::Basic { username, password } => {
            match authenticate_v2_basic(engine, &username, &password, peer_ip).await {
                Ok(uid) => uid,
                Err(err) => {
                    record_gateway_error(engine, &state.extra_stats, &err);
                    return problem_from_gateway_error(&err);
                }
            }
        }
    };

    match engine.get_message_status(Some(&uid), &id).await {
        Ok(Some(info)) => {
            let body = serde_json::to_string(&info).unwrap_or_default();
            json_resp(StatusCode::OK, body)
        }
        Ok(None) => problem_error(
            StatusCode::NOT_FOUND,
            ProblemCode::NotFound,
            format!("Message '{id}' not found"),
        ),
        Err(err) => {
            record_gateway_error(engine, &state.extra_stats, &err);
            problem_from_gateway_error(&err)
        }
    }
}

#[derive(Serialize)]
struct V2BalanceResponse {
    balance_micros: Option<i64>,
    balance: Option<f64>,
    sms_count: Option<u64>,
}

async fn handle_v2_balance(
    State(state): State<V2State>,
    extensions: Extensions,
    headers: HeaderMap,
) -> Response {
    let auth = match extract_v2_auth(&headers) {
        Ok(a) => a,
        Err(resp) => return resp,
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
    let result = match auth {
        V2Auth::ApiKey(tok) => {
            match engine
                .authenticate_api_key(&tok, Some("balance:read"), peer_ip)
                .await
            {
                Ok(user) => engine.get_balance_for_uid(&user.uid).await,
                Err(err) => Err(err),
            }
        }
        V2Auth::Basic { username, password } => {
            engine.get_balance(&username, &password, peer_ip).await
        }
    };

    match result {
        Ok(res) => {
            let body = serde_json::to_string(&V2BalanceResponse {
                balance_micros: res.balance.map(|m| m.micros()),
                balance: res.balance.map(|m| m.to_f64()),
                sms_count: res.sms_count,
            })
            .unwrap_or_default();
            json_resp(StatusCode::OK, body)
        }
        Err(err) => {
            record_gateway_error(engine, &state.extra_stats, &err);
            problem_from_gateway_error(&err)
        }
    }
}

#[derive(Serialize)]
struct V2RateResponse {
    unit_rate_micros: i64,
    unit_rate: f64,
    parts: usize,
}

async fn handle_v2_rate(
    State(state): State<V2State>,
    extensions: Extensions,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let auth = match extract_v2_auth(&headers) {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    let engine = &state.engine;
    engine
        .http_stats
        .request_count
        .fetch_add(1, Ordering::Relaxed);
    engine.http_stats.rate_count.fetch_add(1, Ordering::Relaxed);

    let peer_ip = extract_client_ip_from_extensions(&extensions, &headers, &state.trusted_proxies);
    let mut req = MtSubmitRequest {
        peer_ip,
        traceparent: extract_traceparent(&headers),
        source_connector: Some(CompactString::const_new("v2")),
        ..Default::default()
    };

    match auth {
        V2Auth::ApiKey(tok) => {
            match engine
                .authenticate_api_key(&tok, Some("rate:read"), peer_ip)
                .await
            {
                Ok(user) => {
                    req.authenticated_uid = Some(user.uid);
                }
                Err(err) => {
                    record_gateway_error(engine, &state.extra_stats, &err);
                    return problem_from_gateway_error(&err);
                }
            }
        }
        V2Auth::Basic { username, password } => {
            match authenticate_v2_basic(engine, &username, &password, peer_ip).await {
                Ok(uid) => {
                    req.authenticated_uid = Some(uid);
                }
                Err(err) => {
                    record_gateway_error(engine, &state.extra_stats, &err);
                    return problem_from_gateway_error(&err);
                }
            }
        }
    }

    let parsed: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            return problem_error(
                StatusCode::BAD_REQUEST,
                ProblemCode::InvalidRequest,
                format!("Invalid JSON body: {e}"),
            );
        }
    };
    let Some(map) = parsed.as_object() else {
        return problem_error(
            StatusCode::BAD_REQUEST,
            ProblemCode::InvalidRequest,
            "JSON body must be an object",
        );
    };

    if let Err(err) = apply_mt_json_map(&mut req, map, true, true, false) {
        return problem_from_gateway_error(&err);
    }
    if let Err(err) = validate_mt_request_completeness(&req, false) {
        return problem_from_gateway_error(&err);
    }

    match engine.check_rate(req).await {
        Ok(res) => {
            let body = serde_json::to_string(&V2RateResponse {
                unit_rate_micros: res.unit_rate.micros(),
                unit_rate: res.unit_rate.to_f64(),
                parts: res.submit_sm_count,
            })
            .unwrap_or_default();
            json_resp(StatusCode::OK, body)
        }
        Err(err) => {
            record_gateway_error(engine, &state.extra_stats, &err);
            problem_from_gateway_error(&err)
        }
    }
}

async fn handle_openapi_json() -> Response {
    let mut resp = (StatusCode::OK, openapi_spec_json()).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    resp
}
