use crate::proxy::{TrustedProxies, extract_client_ip_from_extensions};
use crate::{HttpExtraStats, HttpServerOptions, http_extra_stats, readyz_response};
use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::header::HeaderName;
use axum::http::{Extensions, HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use compact_str::CompactString;
use smsg_core::{CustomTlv, GatewayError, HttpMethod, TRACEPARENT_HEADER, TlvValueType};
use smsg_engine::{BalanceResult, GatewayEngine, MtSource, MtSubmitRequest, RateCheckResult};
use std::borrow::Cow;
use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::Ordering;

pub const RELEASE_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const PING_RESPONSE: &str = "smsg-rs/PONG";

#[derive(Clone)]
struct LegacyState {
    engine: Arc<GatewayEngine>,
    extra_stats: Arc<HttpExtraStats>,
    trusted_proxies: TrustedProxies,
}

/// Builds the Jasmin Legacy HTTP API router (`:1401`) with default options.
pub fn router(engine: Arc<GatewayEngine>) -> Router {
    router_with_options(engine, &HttpServerOptions::default())
}

/// Builds the Jasmin Legacy HTTP API router (`:1401`) with explicit [`HttpServerOptions`].
pub fn router_with_options(engine: Arc<GatewayEngine>, options: &HttpServerOptions) -> Router {
    let extra_stats = http_extra_stats(&engine);
    let state = LegacyState {
        engine,
        extra_stats,
        trusted_proxies: TrustedProxies::new(options.trusted_proxies.clone()),
    };

    let mut app = Router::new()
        .route("/", get(handle_root))
        .route("/ping", get(handle_ping))
        .route("/readyz", get(handle_readyz))
        .route("/balance", get(handle_balance))
        .route("/rate", get(handle_rate))
        .route("/send", get(handle_send_get).post(handle_send_post));

    if options.expose_metrics {
        app = app.route("/metrics", get(handle_metrics));
    }

    app.with_state(state)
}

/// Builds a standalone Prometheus metrics + `/readyz` router for internal/admin binding.
pub fn metrics_router(engine: Arc<GatewayEngine>) -> Router {
    let extra_stats = http_extra_stats(&engine);
    let state = LegacyState {
        engine,
        extra_stats,
        trusted_proxies: TrustedProxies::default(),
    };
    Router::new()
        .route("/metrics", get(handle_metrics))
        .route("/readyz", get(handle_readyz))
        .with_state(state)
}

async fn handle_root() -> &'static str {
    RELEASE_VERSION
}

async fn handle_ping() -> &'static str {
    PING_RESPONSE
}

async fn handle_readyz(State(state): State<LegacyState>) -> Response {
    readyz_response(&state.engine).await
}

fn text_response(status: StatusCode, body: String) -> Response {
    let mut resp = (status, body).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp
}

fn json_response(status: StatusCode, body: String) -> Response {
    let mut resp = (status, body).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    resp
}

fn json_error_string(status: StatusCode, msg: &str) -> Response {
    let encoded = serde_json::to_string(msg).unwrap_or_else(|_| "\"Internal error\"".to_owned());
    json_response(status, encoded)
}

pub(crate) fn format_balance_value(res: &BalanceResult) -> serde_json::Value {
    let balance = match res.balance {
        Some(m) => serde_json::json!(m.to_f64()),
        None => serde_json::json!("ND"),
    };
    let sms_count = match res.sms_count {
        Some(c) => serde_json::json!(c),
        None => serde_json::json!("ND"),
    };
    serde_json::json!({
        "balance": balance,
        "sms_count": sms_count,
    })
}

pub(crate) fn format_rate_value(res: &RateCheckResult) -> serde_json::Value {
    serde_json::json!({
        "unit_rate": res.unit_rate.to_f64(),
        "submit_sm_count": res.submit_sm_count,
    })
}

pub(crate) fn record_gateway_error(
    engine: &GatewayEngine,
    extra_stats: &HttpExtraStats,
    err: &GatewayError,
) {
    match err {
        GatewayError::Authentication(_) | GatewayError::BindDenied(_) => {
            engine
                .http_stats
                .auth_error_count
                .fetch_add(1, Ordering::Relaxed);
        }
        GatewayError::ThroughputExceeded => {
            engine
                .http_stats
                .throughput_error_count
                .fetch_add(1, Ordering::Relaxed);
        }
        GatewayError::RouteNotFound | GatewayError::ConnectorNotFound => {
            engine
                .http_stats
                .route_error_count
                .fetch_add(1, Ordering::Relaxed);
        }
        GatewayError::Charging(_) => {
            extra_stats
                .charging_error_count
                .fetch_add(1, Ordering::Relaxed);
        }
        GatewayError::InterceptorUnavailable(_)
        | GatewayError::InterceptorRejected { .. }
        | GatewayError::InterceptorFailed(_) => {
            extra_stats
                .interceptor_error_count
                .fetch_add(1, Ordering::Relaxed);
        }
        GatewayError::Internal(_) | GatewayError::QueueFull(_) => {
            engine
                .http_stats
                .server_error_count
                .fetch_add(1, Ordering::Relaxed);
        }
        _ => {}
    }
}

/// Zero-extra-allocation percent-decoder for query/form keys and values.
/// Returns a borrowed slice when no `%` or `+` is present.
#[inline]
pub(crate) fn percent_decode_form(raw: &str) -> Cow<'_, str> {
    let bytes = raw.as_bytes();
    if !bytes.iter().any(|&b| b == b'%' || b == b'+') {
        return Cow::Borrowed(raw);
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    Cow::Owned(String::from_utf8_lossy(&out).into_owned())
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Parses `custom_tlvs` from a JSON value (either object `{"0x1401:OctetString": "v"}`
/// or array of 3-element tuples `[[0x1401, "OctetString", "v"]]` / `[["0x1401", "OctetString", "v"]]`).
pub(crate) fn parse_custom_tlvs_value(
    val: &serde_json::Value,
) -> Result<Vec<CustomTlv>, GatewayError> {
    let mut out = Vec::new();
    match val {
        serde_json::Value::Object(map) => {
            for (key, v) in map {
                let (tag_str, type_str) = key.split_once(':').ok_or_else(|| {
                    GatewayError::Validation(format!(
                        "invalid custom_tlvs key '{key}': expected '<tag>:<type>'"
                    ))
                })?;
                let tag = parse_tlv_tag(tag_str)?;
                let value_type = parse_tlv_type(type_str)?;
                let bytes = encode_tlv_value(value_type, v)?;
                out.push(CustomTlv {
                    tag,
                    value_type,
                    value: bytes,
                });
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                let arr = item.as_array().ok_or_else(|| {
                    GatewayError::Validation(
                        "custom_tlvs array entries must be [tag, type, value] tuples".into(),
                    )
                })?;
                if arr.len() != 3 {
                    return Err(GatewayError::Validation(
                        "custom_tlvs tuple must have exactly 3 elements: [tag, type, value]".into(),
                    ));
                }
                let tag = match &arr[0] {
                    serde_json::Value::Number(n) => n
                        .as_u64()
                        .and_then(|u| u16::try_from(u).ok())
                        .ok_or_else(|| {
                            GatewayError::Validation("invalid numeric TLV tag".into())
                        })?,
                    serde_json::Value::String(s) => parse_tlv_tag(s)?,
                    _ => {
                        return Err(GatewayError::Validation(
                            "TLV tag must be string or integer".into(),
                        ));
                    }
                };
                let type_str = arr[1].as_str().ok_or_else(|| {
                    GatewayError::Validation("TLV value_type must be a string".into())
                })?;
                let value_type = parse_tlv_type(type_str)?;
                let bytes = encode_tlv_value(value_type, &arr[2])?;
                out.push(CustomTlv {
                    tag,
                    value_type,
                    value: bytes,
                });
            }
        }
        serde_json::Value::String(s) => {
            let parsed: serde_json::Value = serde_json::from_str(s).map_err(|e| {
                GatewayError::Validation(format!("invalid custom_tlvs JSON string: {e}"))
            })?;
            return parse_custom_tlvs_value(&parsed);
        }
        _ => {
            return Err(GatewayError::Validation(
                "custom_tlvs must be a JSON object or tuple array".into(),
            ));
        }
    }
    Ok(out)
}

fn parse_tlv_tag(s: &str) -> Result<u16, GatewayError> {
    let trimmed = s.trim();
    if let Some(hex_part) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u16::from_str_radix(hex_part, 16)
            .map_err(|e| GatewayError::Validation(format!("invalid hex TLV tag '{s}': {e}")))
    } else {
        trimmed
            .parse::<u16>()
            .map_err(|e| GatewayError::Validation(format!("invalid TLV tag '{s}': {e}")))
    }
}

fn parse_tlv_type(s: &str) -> Result<TlvValueType, GatewayError> {
    match s.trim() {
        "Int1" | "int1" | "UInt1" => Ok(TlvValueType::Int1),
        "Int2" | "int2" | "UInt2" => Ok(TlvValueType::Int2),
        "Int4" | "int4" | "UInt4" => Ok(TlvValueType::Int4),
        "Int8" | "int8" | "UInt8" => Ok(TlvValueType::Int8),
        "OctetString" | "octet_string" => Ok(TlvValueType::OctetString),
        "COctetString" | "c_octet_string" => Ok(TlvValueType::COctetString),
        other => Err(GatewayError::Validation(format!(
            "unknown TLV value type '{other}'"
        ))),
    }
}

fn encode_tlv_value(ty: TlvValueType, v: &serde_json::Value) -> Result<Bytes, GatewayError> {
    match ty {
        TlvValueType::Int1 => {
            let n = value_to_u64(v)?;
            let b = u8::try_from(n)
                .map_err(|_| GatewayError::Validation(format!("Int1 value out of range: {n}")))?;
            Ok(Bytes::copy_from_slice(&[b]))
        }
        TlvValueType::Int2 => {
            let n = value_to_u64(v)?;
            let b = u16::try_from(n)
                .map_err(|_| GatewayError::Validation(format!("Int2 value out of range: {n}")))?;
            Ok(Bytes::copy_from_slice(&b.to_be_bytes()))
        }
        TlvValueType::Int4 => {
            let n = value_to_u64(v)?;
            let b = u32::try_from(n)
                .map_err(|_| GatewayError::Validation(format!("Int4 value out of range: {n}")))?;
            Ok(Bytes::copy_from_slice(&b.to_be_bytes()))
        }
        TlvValueType::Int8 => {
            let n = value_to_u64(v)?;
            Ok(Bytes::copy_from_slice(&n.to_be_bytes()))
        }
        TlvValueType::OctetString => {
            let s = value_to_str(v)?;
            Ok(Bytes::from(s.into_bytes()))
        }
        TlvValueType::COctetString => {
            let mut bytes = value_to_str(v)?.into_bytes();
            if !bytes.ends_with(&[0]) {
                bytes.push(0);
            }
            Ok(Bytes::from(bytes))
        }
    }
}

fn value_to_u64(v: &serde_json::Value) -> Result<u64, GatewayError> {
    match v {
        serde_json::Value::Number(n) => n
            .as_u64()
            .ok_or_else(|| GatewayError::Validation("TLV integer must be unsigned".into())),
        serde_json::Value::String(s) => s
            .trim()
            .parse::<u64>()
            .map_err(|e| GatewayError::Validation(format!("invalid TLV integer '{s}': {e}"))),
        _ => Err(GatewayError::Validation(
            "expected integer or numeric string for TLV int value".into(),
        )),
    }
}

fn value_to_str(v: &serde_json::Value) -> Result<String, GatewayError> {
    match v {
        serde_json::Value::String(s) => Ok(s.clone()),
        serde_json::Value::Number(n) => Ok(n.to_string()),
        serde_json::Value::Bool(b) => Ok(b.to_string()),
        _ => Err(GatewayError::Validation(
            "TLV string value must be string/number/bool".into(),
        )),
    }
}

fn parse_dlr_flag(val: &str) -> Result<bool, GatewayError> {
    if val.eq_ignore_ascii_case("yes") || val == "1" || val.eq_ignore_ascii_case("true") {
        Ok(true)
    } else if val.eq_ignore_ascii_case("no") || val == "0" || val.eq_ignore_ascii_case("false") {
        Ok(false)
    } else {
        Err(GatewayError::Validation(format!(
            "invalid dlr flag '{val}': expected 'yes' or 'no'"
        )))
    }
}

fn parse_dlr_method(val: &str) -> Result<HttpMethod, GatewayError> {
    if val.eq_ignore_ascii_case("GET") {
        Ok(HttpMethod::Get)
    } else if val.eq_ignore_ascii_case("POST") {
        Ok(HttpMethod::Post)
    } else {
        Err(GatewayError::Validation(format!(
            "invalid dlr-method '{val}': expected 'GET' or 'POST'"
        )))
    }
}

fn push_tags(req: &mut MtSubmitRequest, raw: &str) {
    for part in raw.split(',') {
        let trimmed = part.trim();
        if !trimmed.is_empty() {
            req.tags.push(CompactString::new(trimmed));
        }
    }
}

/// Applies a single key/value pair into `MtSubmitRequest`.
/// When `rate_mode` is `true`, only `/rate`-supported keys are accepted.
/// When `normalize_underscores` is `true`, `_` is normalized to `-` (preserving `custom_tlvs`).
/// When `allow_credentials` is `false` (REST `/secure/*` and `/v2/*`), `username` and
/// `password` keys are rejected so `Authorization` header credentials can never be overridden.
pub(crate) fn apply_mt_param(
    req: &mut MtSubmitRequest,
    raw_key: &str,
    val: &str,
    rate_mode: bool,
    normalize_underscores: bool,
    allow_credentials: bool,
) -> Result<(), GatewayError> {
    let key: Cow<'_, str> =
        if normalize_underscores && raw_key != "custom_tlvs" && raw_key.contains('_') {
            Cow::Owned(raw_key.replace('_', "-"))
        } else {
            Cow::Borrowed(raw_key)
        };

    match key.as_ref() {
        "username" => {
            if !allow_credentials {
                return Err(GatewayError::Validation(
                    "Parameter 'username' is not allowed here; authenticate via Authorization header"
                        .into(),
                ));
            }
            req.username = CompactString::new(val);
        }
        "password" => {
            if !allow_credentials {
                return Err(GatewayError::Validation(
                    "Parameter 'password' is not allowed here; authenticate via Authorization header"
                        .into(),
                ));
            }
            req.password = Some(CompactString::new(val));
        }
        "to" => req.destination_addr = CompactString::new(val),
        "from" => {
            if !val.is_empty() {
                req.source_addr = Some(CompactString::new(val));
            }
        }
        "content" => req.content = Some(val.to_owned()),
        "hex-content" => req.hex_content = Some(val.to_owned()),
        "coding" => {
            let c: u8 = val
                .parse()
                .map_err(|_| GatewayError::Validation(format!("invalid coding value '{val}'")))?;
            req.coding = Some(c);
        }
        "priority" => {
            let p: u8 = val.parse().map_err(|_| {
                GatewayError::InvalidPriority(format!("invalid priority value '{val}'"))
            })?;
            req.priority = Some(p);
        }
        "validity-period" => {
            if !val.is_empty() {
                req.validity_period = Some(CompactString::new(val));
            }
        }
        "tags" => push_tags(req, val),
        "sdt" if !rate_mode => {
            if !val.is_empty() {
                req.schedule_delivery_time = Some(CompactString::new(val));
            }
        }
        "dlr" if !rate_mode => {
            req.dlr = Some(parse_dlr_flag(val)?);
        }
        "dlr-url" if !rate_mode => {
            if !val.is_empty() {
                req.dlr_url = Some(val.to_owned());
            }
        }
        "dlr-level" if !rate_mode => {
            let lvl: u8 = val
                .parse()
                .map_err(|_| GatewayError::Validation(format!("invalid dlr-level '{val}'")))?;
            if !(1..=3).contains(&lvl) {
                return Err(GatewayError::Validation(format!(
                    "dlr-level must be 1, 2, or 3 (got {lvl})"
                )));
            }
            req.dlr_level = Some(lvl);
        }
        "dlr-method" if !rate_mode => {
            req.dlr_method = Some(parse_dlr_method(val)?);
        }
        "custom_tlvs" if !rate_mode => {
            let parsed: serde_json::Value = serde_json::from_str(val)
                .map_err(|e| GatewayError::Validation(format!("invalid custom_tlvs JSON: {e}")))?;
            for tlv in parse_custom_tlvs_value(&parsed)? {
                req.custom_tlvs.push(tlv);
            }
        }
        "client_ref" | "client-ref" | "campaign_id" | "campaign-id" if !rate_mode => {
            if !val.is_empty() {
                req.client_ref = Some(CompactString::new(val));
            }
        }
        other => {
            return Err(GatewayError::Validation(format!(
                "Unknown parameter: {other}"
            )));
        }
    }
    Ok(())
}

/// Applies a JSON object's entries into `MtSubmitRequest`.
pub(crate) fn apply_mt_json_map(
    req: &mut MtSubmitRequest,
    map: &serde_json::Map<String, serde_json::Value>,
    rate_mode: bool,
    normalize_underscores: bool,
    allow_credentials: bool,
) -> Result<(), GatewayError> {
    for (raw_key, v) in map {
        let key: Cow<'_, str> =
            if normalize_underscores && raw_key != "custom_tlvs" && raw_key.contains('_') {
                Cow::Owned(raw_key.replace('_', "-"))
            } else {
                Cow::Borrowed(raw_key)
            };

        if !allow_credentials && (key == "username" || key == "password") {
            return Err(GatewayError::Validation(format!(
                "Parameter '{key}' is not allowed in request body; authenticate via Authorization header"
            )));
        }

        if key == "custom_tlvs" && !rate_mode {
            for tlv in parse_custom_tlvs_value(v)? {
                req.custom_tlvs.push(tlv);
            }
            continue;
        }
        if key == "tags"
            && let serde_json::Value::Array(arr) = v
        {
            for item in arr {
                if let Some(s) = item.as_str() {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        req.tags.push(CompactString::new(trimmed));
                    }
                } else {
                    return Err(GatewayError::Validation(
                        "tags array entries must be strings".into(),
                    ));
                }
            }
            continue;
        }

        let str_val: Cow<'_, str> = match v {
            serde_json::Value::Null => continue,
            serde_json::Value::String(s) => Cow::Borrowed(s.as_str()),
            serde_json::Value::Bool(b) => Cow::Borrowed(if *b { "yes" } else { "no" }),
            serde_json::Value::Number(n) => Cow::Owned(n.to_string()),
            _ => {
                return Err(GatewayError::Validation(format!(
                    "unsupported JSON type for parameter '{raw_key}'"
                )));
            }
        };
        apply_mt_param(
            req,
            key.as_ref(),
            str_val.as_ref(),
            rate_mode,
            false,
            allow_credentials,
        )?;
    }
    Ok(())
}

/// Zero-extra-allocation scanner over URL query/form bytes (`a=1&b=2`).
pub(crate) fn scan_form_into_mt_request(
    raw: &str,
    req: &mut MtSubmitRequest,
    rate_mode: bool,
    normalize_underscores: bool,
    allow_credentials: bool,
) -> Result<(), GatewayError> {
    if raw.is_empty() {
        return Ok(());
    }
    for pair in raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (raw_k, raw_v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        let k = percent_decode_form(raw_k);
        let v = percent_decode_form(raw_v);
        apply_mt_param(
            req,
            k.as_ref(),
            v.as_ref(),
            rate_mode,
            normalize_underscores,
            allow_credentials,
        )?;
    }
    Ok(())
}

pub(crate) fn validate_mt_request_completeness(
    req: &MtSubmitRequest,
    require_credentials: bool,
) -> Result<(), GatewayError> {
    if require_credentials {
        if req.username.is_empty() {
            return Err(GatewayError::Validation(
                "Mandatory argument 'username' is missing".into(),
            ));
        }
        if req.password.as_deref().is_none_or(str::is_empty) {
            return Err(GatewayError::Validation(
                "Mandatory argument 'password' is missing".into(),
            ));
        }
    }
    if req.destination_addr.is_empty() {
        return Err(GatewayError::Validation(
            "Mandatory argument 'to' is missing".into(),
        ));
    }
    if req.content.is_some() && req.hex_content.is_some() {
        return Err(GatewayError::Validation(
            "Cannot specify both 'content' and 'hex-content'".into(),
        ));
    }
    Ok(())
}

/// Extracts an optional incoming W3C `traceparent` HTTP header value.
pub(crate) fn extract_traceparent(headers: &HeaderMap) -> Option<String> {
    headers
        .get(TRACEPARENT_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

/// Echoes the propagated W3C `traceparent` value on an HTTP response when present.
pub(crate) fn attach_traceparent(resp: &mut Response, traceparent: Option<&str>) {
    if let Some(tp) = traceparent
        && let Ok(val) = HeaderValue::from_str(tp)
    {
        resp.headers_mut()
            .insert(HeaderName::from_static(TRACEPARENT_HEADER), val);
    }
}

/// `GET /balance` (GET-only).
async fn handle_balance(
    State(state): State<LegacyState>,
    extensions: Extensions,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    let engine = &state.engine;
    engine
        .http_stats
        .request_count
        .fetch_add(1, Ordering::Relaxed);
    engine
        .http_stats
        .balance_count
        .fetch_add(1, Ordering::Relaxed);

    let mut username: Option<Cow<'_, str>> = None;
    let mut password: Option<Cow<'_, str>> = None;

    if let Some(q) = uri.query() {
        for pair in q.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (raw_k, raw_v) = pair.split_once('=').unwrap_or((pair, ""));
            let k = percent_decode_form(raw_k);
            let v = percent_decode_form(raw_v);
            match k.as_ref() {
                "username" => username = Some(v),
                "password" => password = Some(v),
                other => {
                    return json_error_string(
                        StatusCode::BAD_REQUEST,
                        &format!("Unknown parameter: {other}"),
                    );
                }
            }
        }
    }

    let Some(user) = username.filter(|s| !s.is_empty()) else {
        return json_error_string(
            StatusCode::BAD_REQUEST,
            "Mandatory argument 'username' is missing",
        );
    };
    let Some(pass) = password.filter(|s| !s.is_empty()) else {
        return json_error_string(
            StatusCode::BAD_REQUEST,
            "Mandatory argument 'password' is missing",
        );
    };

    let peer_ip = extract_client_ip_from_extensions(&extensions, &headers, &state.trusted_proxies);
    match engine
        .get_balance(user.as_ref(), pass.as_ref(), peer_ip)
        .await
    {
        Ok(res) => json_response(StatusCode::OK, format_balance_value(&res).to_string()),
        Err(err) => {
            record_gateway_error(engine, &state.extra_stats, &err);
            json_error_string(err.http_status(), &err.to_string())
        }
    }
}

/// `GET /rate` (GET-only).
async fn handle_rate(
    State(state): State<LegacyState>,
    extensions: Extensions,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    let engine = &state.engine;
    engine
        .http_stats
        .request_count
        .fetch_add(1, Ordering::Relaxed);
    engine.http_stats.rate_count.fetch_add(1, Ordering::Relaxed);

    let mut req = MtSubmitRequest {
        peer_ip: extract_client_ip_from_extensions(&extensions, &headers, &state.trusted_proxies),
        ..Default::default()
    };

    if let Some(q) = uri.query()
        && let Err(err) = scan_form_into_mt_request(q, &mut req, true, false, true)
    {
        return json_error_string(err.http_status(), &err.to_string());
    }

    if let Err(err) = validate_mt_request_completeness(&req, true) {
        return json_error_string(err.http_status(), &err.to_string());
    }

    match engine.check_rate(req).await {
        Ok(res) => json_response(StatusCode::OK, format_rate_value(&res).to_string()),
        Err(err) => {
            record_gateway_error(engine, &state.extra_stats, &err);
            json_error_string(err.http_status(), &err.to_string())
        }
    }
}

/// High-RPS hot path: `GET /send` scans `uri.query()` directly with zero intermediate JSON map.
async fn handle_send_get(
    State(state): State<LegacyState>,
    extensions: Extensions,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    let engine = &state.engine;
    engine
        .http_stats
        .request_count
        .fetch_add(1, Ordering::Relaxed);
    engine.http_stats.send_count.fetch_add(1, Ordering::Relaxed);

    let mut req = MtSubmitRequest {
        peer_ip: extract_client_ip_from_extensions(&extensions, &headers, &state.trusted_proxies),
        traceparent: extract_traceparent(&headers),
        source_connector: Some(CompactString::const_new("http")),
        ..Default::default()
    };

    if let Some(q) = uri.query()
        && let Err(err) = scan_form_into_mt_request(q, &mut req, false, false, true)
    {
        engine
            .http_stats
            .send_error_count
            .fetch_add(1, Ordering::Relaxed);
        return text_response(err.http_status(), err.legacy_http_body());
    }

    finish_legacy_send(&state, req).await
}

/// `POST /send` supporting query params, `application/x-www-form-urlencoded`, or `application/json`.
async fn handle_send_post(
    State(state): State<LegacyState>,
    extensions: Extensions,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Response {
    let engine = &state.engine;
    engine
        .http_stats
        .request_count
        .fetch_add(1, Ordering::Relaxed);
    engine.http_stats.send_count.fetch_add(1, Ordering::Relaxed);

    let mut req = MtSubmitRequest {
        peer_ip: extract_client_ip_from_extensions(&extensions, &headers, &state.trusted_proxies),
        traceparent: extract_traceparent(&headers),
        source_connector: Some(CompactString::const_new("http")),
        ..Default::default()
    };

    if let Some(q) = uri.query()
        && let Err(err) = scan_form_into_mt_request(q, &mut req, false, false, true)
    {
        engine
            .http_stats
            .send_error_count
            .fetch_add(1, Ordering::Relaxed);
        return text_response(err.http_status(), err.legacy_http_body());
    }

    if !body.is_empty() {
        let is_json = headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.to_ascii_lowercase().contains("application/json"));

        if is_json {
            let parsed: serde_json::Value = match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(e) => {
                    engine
                        .http_stats
                        .send_error_count
                        .fetch_add(1, Ordering::Relaxed);
                    let err = GatewayError::Validation(format!("Invalid JSON body: {e}"));
                    return text_response(err.http_status(), err.legacy_http_body());
                }
            };
            let Some(map) = parsed.as_object() else {
                engine
                    .http_stats
                    .send_error_count
                    .fetch_add(1, Ordering::Relaxed);
                let err = GatewayError::Validation("JSON body must be an object".into());
                return text_response(err.http_status(), err.legacy_http_body());
            };
            if let Err(err) = apply_mt_json_map(&mut req, map, false, false, true) {
                engine
                    .http_stats
                    .send_error_count
                    .fetch_add(1, Ordering::Relaxed);
                return text_response(err.http_status(), err.legacy_http_body());
            }
        } else {
            let form_str = String::from_utf8_lossy(&body);
            if let Err(err) = scan_form_into_mt_request(&form_str, &mut req, false, false, true) {
                engine
                    .http_stats
                    .send_error_count
                    .fetch_add(1, Ordering::Relaxed);
                return text_response(err.http_status(), err.legacy_http_body());
            }
        }
    }

    finish_legacy_send(&state, req).await
}

async fn finish_legacy_send(state: &LegacyState, req: MtSubmitRequest) -> Response {
    let engine = &state.engine;
    if let Err(err) = validate_mt_request_completeness(&req, true) {
        engine
            .http_stats
            .send_error_count
            .fetch_add(1, Ordering::Relaxed);
        return text_response(err.http_status(), err.legacy_http_body());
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
            let mut resp = text_response(StatusCode::OK, format!("Success \"{id_str}\""));
            attach_traceparent(&mut resp, res.traceparent.as_deref());
            resp
        }
        Err(err) => {
            engine
                .http_stats
                .send_error_count
                .fetch_add(1, Ordering::Relaxed);
            record_gateway_error(engine, &state.extra_stats, &err);
            text_response(err.http_status(), err.legacy_http_body())
        }
    }
}

/// `GET /metrics` — Renders all 40 Jasmin Prometheus metrics (`httpapi_*`, `smppc_*`, `smppsapi_*`)
/// plus `smsg_*` operational gauges, counters, and latency histograms in Prometheus text exposition format 0.0.4.
async fn handle_metrics(State(state): State<LegacyState>) -> Response {
    let engine = &state.engine;
    let mut out = String::with_capacity(24576);

    // ── 10 Jasmin httpapi_* counters ─────────────────────────────────────────
    let hs = &engine.http_stats;
    write_counter(
        &mut out,
        "httpapi_request_count",
        "Total HTTP API requests received.",
        hs.request_count.load(Ordering::Relaxed),
    );
    write_counter(
        &mut out,
        "httpapi_throughput_error_count",
        "Total HTTP API requests rejected due to user throughput limits.",
        hs.throughput_error_count.load(Ordering::Relaxed),
    );
    write_counter(
        &mut out,
        "httpapi_auth_error_count",
        "Total HTTP API authentication failures.",
        hs.auth_error_count.load(Ordering::Relaxed),
    );
    write_counter(
        &mut out,
        "httpapi_server_error_count",
        "Total HTTP API internal server errors.",
        hs.server_error_count.load(Ordering::Relaxed),
    );
    write_counter(
        &mut out,
        "httpapi_charging_error_count",
        "Total HTTP API submissions rejected due to insufficient balance or SMS quota.",
        state
            .extra_stats
            .charging_error_count
            .load(Ordering::Relaxed),
    );
    write_counter(
        &mut out,
        "httpapi_interceptor_error_count",
        "Total HTTP API submissions rejected or failed by MT webhook interceptors.",
        state
            .extra_stats
            .interceptor_error_count
            .load(Ordering::Relaxed),
    );
    write_counter(
        &mut out,
        "httpapi_route_error_count",
        "Total HTTP API submissions that failed MT route resolution.",
        hs.route_error_count.load(Ordering::Relaxed),
    );
    write_counter(
        &mut out,
        "httpapi_send_count",
        "Total HTTP API send requests processed.",
        hs.send_count.load(Ordering::Relaxed),
    );
    write_counter(
        &mut out,
        "httpapi_rate_count",
        "Total HTTP API rate check requests processed.",
        hs.rate_count.load(Ordering::Relaxed),
    );
    write_counter(
        &mut out,
        "httpapi_balance_count",
        "Total HTTP API balance check requests processed.",
        hs.balance_count.load(Ordering::Relaxed),
    );

    // ── 14 Jasmin smppsapi_* metrics ─────────────────────────────────────────
    let ss = &engine.smpp_stats;
    write_gauge(
        &mut out,
        "smppsapi_created_at",
        "Unix timestamp in seconds when the SMPP server stats collector started.",
        ss.created_at_unix,
    );
    write_gauge(
        &mut out,
        "smppsapi_last_received_pdu_at",
        "Unix timestamp in seconds of the most recent PDU received by the SMPP server.",
        ss.last_received_pdu_at_unix.load(Ordering::Relaxed),
    );
    write_gauge(
        &mut out,
        "smppsapi_last_sent_pdu_at",
        "Unix timestamp in seconds of the most recent PDU sent by the SMPP server.",
        ss.last_sent_pdu_at_unix.load(Ordering::Relaxed),
    );
    write_gauge(
        &mut out,
        "smppsapi_last_received_elink_at",
        "Unix timestamp in seconds of the most recent enquire_link received by the SMPP server.",
        ss.last_received_elink_at_unix.load(Ordering::Relaxed),
    );
    write_gauge(
        &mut out,
        "smppsapi_last_sent_elink_at",
        "Unix timestamp in seconds of the most recent enquire_link sent by the SMPP server.",
        ss.last_sent_elink_at_unix.load(Ordering::Relaxed),
    );
    write_gauge(
        &mut out,
        "smppsapi_connected_count",
        "Current number of active TCP/TLS connections to the SMPP server.",
        ss.connected_count.load(Ordering::Relaxed),
    );
    write_counter(
        &mut out,
        "smppsapi_bind_count",
        "Total successful ESME bind handshakes accepted by the SMPP server.",
        ss.bind_count.load(Ordering::Relaxed),
    );
    write_counter(
        &mut out,
        "smppsapi_unbind_count",
        "Total ESME unbind events recorded by the SMPP server.",
        ss.unbind_count.load(Ordering::Relaxed),
    );
    write_gauge(
        &mut out,
        "smppsapi_bound_connections_count",
        "Current number of bound ESME sessions on the SMPP server.",
        ss.bound_connections_count.load(Ordering::Relaxed),
    );
    write_counter(
        &mut out,
        "smppsapi_submit_sm_request_count",
        "Total submit_sm PDUs received by the SMPP server.",
        ss.submit_sm_request_count.load(Ordering::Relaxed),
    );
    write_counter(
        &mut out,
        "smppsapi_submit_sm_count",
        "Total submit_sm PDUs accepted with ESME_ROK by the SMPP server.",
        ss.submit_sm_count.load(Ordering::Relaxed),
    );
    write_counter(
        &mut out,
        "smppsapi_deliver_sm_count",
        "Total deliver_sm PDUs delivered to ESMEs by the SMPP server.",
        ss.deliver_sm_count.load(Ordering::Relaxed),
    );
    write_counter(
        &mut out,
        "smppsapi_data_sm_count",
        "Total data_sm PDUs accepted with ESME_ROK by the SMPP server.",
        ss.data_sm_count.load(Ordering::Relaxed),
    );
    write_counter(
        &mut out,
        "smppsapi_elink_count",
        "Total enquire_link PDUs exchanged on the SMPP server.",
        ss.elink_count.load(Ordering::Relaxed),
    );

    // ── 16 Jasmin smppc_* metrics (per cid) ──────────────────────────────────
    let snapshot = engine.snapshots.load_full();
    let mut cids: Vec<_> = snapshot.smpp_connectors.keys().cloned().collect();
    cids.sort();

    struct MetricDesc {
        name: &'static str,
        kind: &'static str,
        help: &'static str,
    }

    const SMPPC_METRICS: [MetricDesc; 16] = [
        MetricDesc {
            name: "smppc_created_at",
            kind: "gauge",
            help: "Unix timestamp in seconds when the upstream SMPP connector stats were created.",
        },
        MetricDesc {
            name: "smppc_last_received_pdu_at",
            kind: "gauge",
            help: "Unix timestamp in seconds of the most recent PDU received from the upstream SMSC.",
        },
        MetricDesc {
            name: "smppc_last_sent_pdu_at",
            kind: "gauge",
            help: "Unix timestamp in seconds of the most recent PDU sent to the upstream SMSC.",
        },
        MetricDesc {
            name: "smppc_last_received_elink_at",
            kind: "gauge",
            help: "Unix timestamp in seconds of the most recent enquire_link received from the upstream SMSC.",
        },
        MetricDesc {
            name: "smppc_last_sent_elink_at",
            kind: "gauge",
            help: "Unix timestamp in seconds of the most recent enquire_link sent to the upstream SMSC.",
        },
        MetricDesc {
            name: "smppc_last_seqNum",
            kind: "counter",
            help: "Cumulative outbound SMPP PDU sequence count across binds for the upstream connector.",
        },
        MetricDesc {
            name: "smppc_connected_count",
            kind: "counter",
            help: "Total transport connections established by the upstream SMPP connector.",
        },
        MetricDesc {
            name: "smppc_bound_count",
            kind: "counter",
            help: "Total successful SMPP bind handshakes completed by the upstream connector.",
        },
        MetricDesc {
            name: "smppc_disconnected_count",
            kind: "counter",
            help: "Total transport disconnections experienced by the upstream SMPP connector.",
        },
        MetricDesc {
            name: "smppc_submit_sm_request_count",
            kind: "counter",
            help: "Total submit_sm PDUs sent by the upstream SMPP connector.",
        },
        MetricDesc {
            name: "smppc_submit_sm_count",
            kind: "counter",
            help: "Total submit_sm PDUs acknowledged with ESME_ROK by the upstream SMSC.",
        },
        MetricDesc {
            name: "smppc_deliver_sm_count",
            kind: "counter",
            help: "Total deliver_sm PDUs received from the upstream SMSC.",
        },
        MetricDesc {
            name: "smppc_data_sm_count",
            kind: "counter",
            help: "Total data_sm PDUs exchanged successfully on the upstream SMPP connector.",
        },
        MetricDesc {
            name: "smppc_elink_count",
            kind: "counter",
            help: "Total enquire_link PDUs exchanged on the upstream SMPP connector.",
        },
        MetricDesc {
            name: "smppc_throttled_error_count",
            kind: "counter",
            help: "Total throttling or congestion responses received from the upstream SMSC.",
        },
        MetricDesc {
            name: "smppc_interceptor_error_count",
            kind: "counter",
            help: "Total MO webhook interceptor failures or rejections for inbound traffic from the upstream SMSC.",
        },
    ];

    struct AggSmppc {
        cid: String,
        vals: [u64; 16],
    }

    let mut per_cid = Vec::with_capacity(cids.len());

    for cid in &cids {
        let stats_list = engine.connectors.connector_stats(cid);
        let mut created_at = 0u64;
        let mut last_recv_pdu = 0u64;
        let mut last_sent_pdu = 0u64;
        let mut last_recv_elink = 0u64;
        let mut last_sent_elink = 0u64;
        let mut connected = 0u64;
        let mut bound = 0u64;
        let mut disconnected = 0u64;
        let mut submit_req = 0u64;
        let mut submit_ok = 0u64;
        let mut deliver = 0u64;
        let mut data_sm_req = 0u64;
        let mut data_sm = 0u64;
        let mut elink = 0u64;
        let mut throttled = 0u64;

        for st in &stats_list {
            if created_at == 0 || st.created_at_unix < created_at {
                created_at = st.created_at_unix;
            }
            last_recv_pdu = last_recv_pdu.max(st.last_received_pdu_at_unix.load(Ordering::Relaxed));
            last_sent_pdu = last_sent_pdu.max(st.last_sent_pdu_at_unix.load(Ordering::Relaxed));
            last_recv_elink =
                last_recv_elink.max(st.last_received_elink_at_unix.load(Ordering::Relaxed));
            last_sent_elink =
                last_sent_elink.max(st.last_sent_elink_at_unix.load(Ordering::Relaxed));
            connected += st.connected_count.load(Ordering::Relaxed);
            bound += st.bound_count.load(Ordering::Relaxed);
            disconnected += st.disconnected_count.load(Ordering::Relaxed);
            submit_req += st.submit_sm_request_count.load(Ordering::Relaxed);
            submit_ok += st.submit_sm_count.load(Ordering::Relaxed);
            deliver += st.deliver_sm_count.load(Ordering::Relaxed);
            data_sm_req += st.data_sm_request_count.load(Ordering::Relaxed);
            data_sm += st.data_sm_count.load(Ordering::Relaxed);
            elink += st.elink_count.load(Ordering::Relaxed);
            throttled += st.throttled_error_count.load(Ordering::Relaxed);
        }

        // Reflect actual outbound SMPP PDU sequence progression (bind + submit_sm + data_sm + enquire_link).
        let last_seq_num = bound
            .saturating_add(submit_req)
            .saturating_add(data_sm_req)
            .saturating_add(elink);
        let mo_interceptor_errors = engine.interceptor_client.mo_error_count(cid);

        per_cid.push(AggSmppc {
            cid: cid.to_string(),
            vals: [
                created_at,
                last_recv_pdu,
                last_sent_pdu,
                last_recv_elink,
                last_sent_elink,
                last_seq_num,
                connected,
                bound,
                disconnected,
                submit_req,
                submit_ok,
                deliver,
                data_sm,
                elink,
                throttled,
                mo_interceptor_errors,
            ],
        });
    }

    for (idx, desc) in SMPPC_METRICS.iter().enumerate() {
        let _ = writeln!(out, "# HELP {} {}", desc.name, desc.help);
        let _ = writeln!(out, "# TYPE {} {}", desc.name, desc.kind);
        for entry in &per_cid {
            let _ = writeln!(
                out,
                "{}{{cid=\"{}\"}} {}",
                desc.name, entry.cid, entry.vals[idx]
            );
        }
    }

    // ── smsg_* native gauges & counters ──────────────────────────────────────
    write_counter(
        &mut out,
        "smsg_http_send_success_count",
        "Total HTTP API message submissions accepted for delivery.",
        hs.send_success_count.load(Ordering::Relaxed),
    );
    write_counter(
        &mut out,
        "smsg_http_send_error_count",
        "Total HTTP API message submissions that returned an error.",
        hs.send_error_count.load(Ordering::Relaxed),
    );
    write_counter(
        &mut out,
        "smsg_smpps_interceptor_error_count",
        "Total SMPP server MT submissions rejected or failed by webhook interceptors.",
        ss.interceptor_error_count.load(Ordering::Relaxed),
    );
    write_gauge(
        &mut out,
        "smsg_wal_pending_messages",
        "Current number of pending message parts in the durable message log backlog.",
        engine.message_log.total_pending_backlog(),
    );
    write_gauge(
        &mut out,
        "smsg_wal_active_segments",
        "Current number of active rotating WAL segments on disk.",
        engine.message_log.active_segment_count() as u64,
    );
    write_counter(
        &mut out,
        "smsg_wal_last_seq",
        "Highest WAL sequence number persisted by the message log.",
        engine.message_log.last_wal_seq(),
    );
    write_gauge(
        &mut out,
        "smsg_dlr_active_hour_keyspaces",
        "Current number of active hourly DLR storage keyspaces.",
        engine.dlr_store.active_hour_keyspace_count() as u64,
    );
    write_gauge(
        &mut out,
        "smsg_snapshot_version",
        "Current monotonically increasing gateway configuration snapshot version.",
        snapshot.version,
    );
    write_gauge(
        &mut out,
        "smsg_process_resident_memory_bytes",
        "Resident set size (RSS) of the smsg process in bytes.",
        read_rss_bytes(),
    );

    // ── smsg_* latency histograms (lock-free Prometheus cumulative buckets) ──
    let t = &engine.telemetry;
    t.http_submit_latency.snapshot().render_prometheus(
        &mut out,
        "smsg_http_submit_duration_seconds",
        "End-to-end HTTP MT submission latency in seconds.",
    );
    t.grpc_submit_latency.snapshot().render_prometheus(
        &mut out,
        "smsg_grpc_submit_duration_seconds",
        "End-to-end gRPC MT submission latency in seconds.",
    );
    t.smpp_submit_latency.snapshot().render_prometheus(
        &mut out,
        "smsg_smpp_submit_duration_seconds",
        "End-to-end SMPP Server MT submission latency in seconds.",
    );
    t.wal_fsync_latency.snapshot().render_prometheus(
        &mut out,
        "smsg_wal_fsync_duration_seconds",
        "Durable WAL append and fsync latency in seconds.",
    );
    t.dlr_turnaround_latency.snapshot().render_prometheus(
        &mut out,
        "smsg_dlr_turnaround_duration_seconds",
        "End-to-end carrier DLR turnaround latency in seconds.",
    );
    t.webhook_rtt_latency.snapshot().render_prometheus(
        &mut out,
        "smsg_webhook_rtt_duration_seconds",
        "Outbound HTTP DLR and MO webhook round-trip latency in seconds.",
    );

    // ── smsg_* operational telemetry counters & gauges ───────────────────────
    write_counter(
        &mut out,
        "smsg_grpc_requests_total",
        "Total gRPC API requests handled by the gateway.",
        t.grpc_requests_total.load(Ordering::Relaxed),
    );
    write_counter(
        &mut out,
        "smsg_grpc_errors_total",
        "Total gRPC API requests that returned a non-OK status.",
        t.grpc_errors_total.load(Ordering::Relaxed),
    );
    write_gauge(
        &mut out,
        "smsg_grpc_active_streams",
        "Current number of active gRPC streaming RPCs.",
        t.grpc_active_streams.load(Ordering::Relaxed),
    );
    write_counter(
        &mut out,
        "smsg_dlq_enqueued_total",
        "Total MT messages moved into the dead-letter queue.",
        t.dlq_enqueued_total.load(Ordering::Relaxed),
    );
    write_counter(
        &mut out,
        "smsg_dlq_replayed_total",
        "Total dead-letter queue entries replayed back into the active log.",
        t.dlq_replayed_total.load(Ordering::Relaxed),
    );
    write_counter(
        &mut out,
        "smsg_dlq_purged_total",
        "Total dead-letter queue entries permanently purged.",
        t.dlq_purged_total.load(Ordering::Relaxed),
    );
    write_counter(
        &mut out,
        "smsg_dlr_matched_total",
        "Total carrier DLRs correlated immediately against registered MT records.",
        t.dlr_matched_total.load(Ordering::Relaxed),
    );
    write_counter(
        &mut out,
        "smsg_dlr_early_total",
        "Total carrier DLRs buffered early before MT submit_sm_resp registration completed.",
        t.dlr_early_total.load(Ordering::Relaxed),
    );
    write_counter(
        &mut out,
        "smsg_dlr_miss_total",
        "Total carrier DLRs that could not be matched to any registered MT record.",
        t.dlr_miss_total.load(Ordering::Relaxed),
    );
    write_counter(
        &mut out,
        "smsg_dlr_expired_total",
        "Total expired hourly DLR keyspaces evicted during housekeeping.",
        t.dlr_expired_total.load(Ordering::Relaxed),
    );
    write_counter(
        &mut out,
        "smsg_webhook_success_total",
        "Total outbound DLR/MO webhook deliveries acknowledged with HTTP 2xx.",
        t.webhook_success_total.load(Ordering::Relaxed),
    );
    write_counter(
        &mut out,
        "smsg_webhook_retry_total",
        "Total outbound DLR/MO webhook delivery retry attempts scheduled.",
        t.webhook_retry_total.load(Ordering::Relaxed),
    );
    write_counter(
        &mut out,
        "smsg_webhook_4xx_total",
        "Total outbound DLR/MO webhook responses returning HTTP 4xx client errors.",
        t.webhook_4xx_total.load(Ordering::Relaxed),
    );
    write_counter(
        &mut out,
        "smsg_webhook_5xx_total",
        "Total outbound DLR/MO webhook responses returning HTTP 5xx server errors.",
        t.webhook_5xx_total.load(Ordering::Relaxed),
    );
    write_counter(
        &mut out,
        "smsg_webhook_ssrf_blocked_total",
        "Total outbound webhook targets blocked by SSRF IP/DNS validation.",
        t.webhook_ssrf_blocked_total.load(Ordering::Relaxed),
    );
    write_counter(
        &mut out,
        "smsg_cdr_dropped_total",
        "Total CDR pipeline events dropped due to bounded channel saturation.",
        engine.cdr.dropped_count(),
    );
    write_counter(
        &mut out,
        "smsg_ha_self_fence_total",
        "Total cluster HA self-fence events triggered upon lease loss.",
        t.ha_self_fence_total.load(Ordering::Relaxed),
    );
    write_counter(
        &mut out,
        "smsg_ha_lease_acquired_total",
        "Total cluster HA connector lease acquisitions succeeded.",
        t.ha_lease_acquired_total.load(Ordering::Relaxed),
    );
    write_counter(
        &mut out,
        "smsg_ha_lease_released_total",
        "Total cluster HA connector leases cleanly released.",
        t.ha_lease_released_total.load(Ordering::Relaxed),
    );
    write_counter(
        &mut out,
        "smsg_auth_cache_hits_total",
        "Total user authentication requests satisfied from the in-memory auth cache.",
        t.auth_cache_hits_total.load(Ordering::Relaxed),
    );
    write_counter(
        &mut out,
        "smsg_auth_cache_misses_total",
        "Total user authentication requests requiring full hash verification.",
        t.auth_cache_misses_total.load(Ordering::Relaxed),
    );
    write_counter(
        &mut out,
        "smsg_auth_ip_lockouts_total",
        "Total authentication requests blocked by per-IP failure lockout.",
        t.auth_ip_lockouts_total.load(Ordering::Relaxed),
    );
    write_counter(
        &mut out,
        "smsg_idempotency_hits_total",
        "Total MT submissions served from the idempotency deduplication cache.",
        t.idempotency_hits_total.load(Ordering::Relaxed),
    );

    let mut resp = (StatusCode::OK, out).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    resp
}

#[inline]
fn write_counter(out: &mut String, name: &str, help: &str, value: u64) {
    let _ = writeln!(
        out,
        "# HELP {name} {help}\n# TYPE {name} counter\n{name} {value}"
    );
}

#[inline]
fn write_gauge(out: &mut String, name: &str, help: &str, value: u64) {
    let _ = writeln!(
        out,
        "# HELP {name} {help}\n# TYPE {name} gauge\n{name} {value}"
    );
}

/// Parses the `VmRSS:` line from Linux `/proc/self/status` and converts it to bytes.
/// Because the kernel computes `VmRSS` in KiB using its true `PAGE_SIZE`, this is accurate on
/// 4 KiB, 16 KiB, and 64 KiB page kernels (x86_64 and ARM64) without requiring `libc` or `unsafe`.
fn parse_proc_status_vm_rss_bytes(status: &str) -> Option<u64> {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let mut parts = rest.split_whitespace();
            let val: u64 = parts.next()?.parse().ok()?;
            let multiplier = match parts.next() {
                Some("kB") | Some("KB") | None => 1024u64,
                Some("mB") | Some("MB") => 1024 * 1024,
                Some("gB") | Some("GB") => 1024 * 1024 * 1024,
                Some("B") => 1,
                Some(_) => 1024,
            };
            return Some(val.saturating_mul(multiplier));
        }
    }
    None
}

fn read_rss_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = std::fs::read_to_string("/proc/self/status")
            && let Some(bytes) = parse_proc_status_vm_rss_bytes(&status)
        {
            return bytes;
        }
        0
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_proc_status_vm_rss_handles_units_and_missing_lines() {
        let sample = "\
Name:\tsmsg
VmPeak:\t  204800 kB
VmSize:\t  196608 kB
VmRSS:\t   42128 kB
Threads:\t12
";
        assert_eq!(parse_proc_status_vm_rss_bytes(sample), Some(42128 * 1024));
        assert_eq!(
            parse_proc_status_vm_rss_bytes("VmRSS: 16 mB\n"),
            Some(16 * 1024 * 1024)
        );
        assert_eq!(parse_proc_status_vm_rss_bytes("VmRSS: 512 B\n"), Some(512));
        assert_eq!(parse_proc_status_vm_rss_bytes("Name:\tsmsg\n"), None);
        assert_eq!(
            parse_proc_status_vm_rss_bytes("VmRSS: notanumber kB\n"),
            None
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn read_rss_bytes_matches_proc_self_status_on_linux() {
        let rss = read_rss_bytes();
        assert!(rss > 0, "expected positive RSS on Linux");
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let expected = parse_proc_status_vm_rss_bytes(&status).unwrap();
        // Allow small allocation jitter between consecutive reads (< 32 MiB).
        let diff = rss.abs_diff(expected);
        assert!(
            diff < 32 * 1024 * 1024,
            "read_rss_bytes ({rss}) diverged unexpectedly from /proc/self/status ({expected})"
        );
    }
}
