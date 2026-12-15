#[path = "admin_logs.rs"]
mod admin_logs;

use crate::proxy::{TrustedProxies, extract_client_ip};
use crate::tls::{TlsReloadRegistry, TlsReloadSummary};
use crate::{HttpExtraStats, HttpServerOptions, http_extra_stats, readyz_response};
use axum::Router;
use axum::extract::{ConnectInfo, Extension, Path, Query, Request, State};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{delete, get, post};
use chrono::Utc;
use compact_str::CompactString;
use governor::clock::{Clock, DefaultClock};
use governor::{DefaultKeyedRateLimiter, Quota};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use smsg_core::{
    BindMode, Cid, DlrMsgIdBase, Fid, GatewayError, Gid, Group, HttpConnector, MoConnectorRef,
    Money, MtCredential, MtQuotas, PasswordHash, RedactedSmppClientConfig, RedactedUser,
    SmppClientConfig, SmppsCredential, TlvRule, Uid, User, deserialize_opt_smpp_interface_version,
    validate_smpp_interface_version, validate_username,
};
use smsg_engine::{AuditEvent, GatewayEngine};
use smsg_router::{
    FilterContext, FilterDef, InterceptorRule, MoRoute, MoRouteKind, MtRoute, MtRouteKind,
    WeightedTarget, select_mo_connector, select_mt_connector, weight_share_percent,
};
use smsg_smpp::UserSmppStatsSnapshot;
use smsg_store::{
    ApiKeyRecord, ConfigStore, FilterRecord, InterceptorDirection, InterceptorRecord, Ledger,
    MoRouteRecord, MtRouteRecord, QuotaOp,
};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

const ADMIN_AUTH_PRUNE_INTERVAL: u64 = 256;
const ADMIN_AUTH_MAX_TRACKED_IPS: usize = 16_384;

/// Per-IP rate limiter for failed Admin Bearer authentication attempts with periodic
/// `retain_recent()` eviction to prevent brute-force attacks and audit ring eviction.
pub(crate) struct AdminAuthRateLimiter {
    limiter: DefaultKeyedRateLimiter<IpAddr>,
    blocked_until: Mutex<HashMap<IpAddr, Instant>>,
    ops: AtomicU64,
    max_entries: usize,
}

impl AdminAuthRateLimiter {
    pub(crate) fn new(max_failures_per_min: u32) -> Self {
        let quota =
            Quota::per_minute(NonZeroU32::new(max_failures_per_min.max(1)).expect("non-zero"));
        Self {
            limiter: DefaultKeyedRateLimiter::keyed(quota),
            blocked_until: Mutex::new(HashMap::new()),
            ops: AtomicU64::new(0),
            max_entries: ADMIN_AUTH_MAX_TRACKED_IPS,
        }
    }

    /// Returns `Some(retry_after_secs)` if `ip` is currently within a rate-limit block window.
    pub(crate) fn retry_after_secs(&self, ip: IpAddr) -> Option<u64> {
        let mut guard = self
            .blocked_until
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let until = *guard.get(&ip)?;
        let now = Instant::now();
        if now < until {
            Some(until.duration_since(now).as_secs().max(1))
        } else {
            guard.remove(&ip);
            None
        }
    }

    /// Records a failed Admin auth attempt for `ip`. Returns `Some(retry_after_secs)` when the
    /// IP exceeds the configured failure quota and enters rate-limit backoff.
    pub(crate) fn record_failure(&self, ip: IpAddr) -> Option<u64> {
        let ops = self.ops.fetch_add(1, Ordering::Relaxed) + 1;
        if ops.is_multiple_of(ADMIN_AUTH_PRUNE_INTERVAL) || self.limiter.len() > self.max_entries {
            self.prune();
        }
        match self.limiter.check_key(&ip) {
            Ok(()) => None,
            Err(not_until) => {
                let wait = not_until
                    .wait_time_from(DefaultClock::default().now())
                    .max(Duration::from_secs(1));
                let mut guard = self
                    .blocked_until
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if guard.len() >= self.max_entries {
                    let now = Instant::now();
                    guard.retain(|_, &mut until| now < until);
                }
                guard.insert(ip, Instant::now() + wait);
                Some(wait.as_secs().max(1))
            }
        }
    }

    /// Evicts expired IP states from the keyed rate limiter and block table.
    pub(crate) fn prune(&self) {
        self.limiter.retain_recent();
        self.limiter.shrink_to_fit();
        let now = Instant::now();
        let mut guard = self
            .blocked_until
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.retain(|_, &mut until| now < until);
        guard.shrink_to_fit();
    }

    #[cfg(test)]
    pub(crate) fn tracked_ips(&self) -> usize {
        self.limiter.len()
    }
}

#[derive(Clone)]
pub struct AdminState {
    pub engine: Arc<GatewayEngine>,
    pub admin_token: Option<String>,
    admin_token_hash: Option<[u8; 32]>,
    pub insecure_dev_admin: bool,
    extra_stats: Arc<HttpExtraStats>,
    trusted_proxies: TrustedProxies,
    auth_limiter: Arc<AdminAuthRateLimiter>,
    tls_reload_registry: Option<Arc<TlsReloadRegistry>>,
}

fn sha256_token(token: &str) -> [u8; 32] {
    let digest = Sha256::digest(token.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

#[derive(Clone)]
struct CorsState {
    allowed_origins: Arc<Vec<String>>,
    allow_any: bool,
}

impl CorsState {
    fn from_origins(origins: &[String]) -> Option<Self> {
        let cleaned: Vec<String> = origins
            .iter()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect();
        if cleaned.is_empty() {
            return None;
        }
        let allow_any = cleaned.iter().any(|o| o == "*");
        Some(Self {
            allowed_origins: Arc::new(cleaned),
            allow_any,
        })
    }

    fn resolve_origin(&self, origin: &str) -> Option<HeaderValue> {
        if self.allowed_origins.iter().any(|o| o == origin) {
            HeaderValue::from_str(origin).ok()
        } else if self.allow_any {
            Some(HeaderValue::from_static("*"))
        } else {
            None
        }
    }
}

const CORS_ALLOW_METHODS: &str = "GET, POST, PATCH, PUT, DELETE, OPTIONS";
const CORS_ALLOW_HEADERS: &str = "Authorization, Content-Type";

/// Builds the Admin REST API router (`127.0.0.1:8991`) with constant-time Bearer token auth
/// and CORS disabled.
pub fn router(
    engine: Arc<GatewayEngine>,
    admin_token: Option<String>,
    insecure_dev_admin: bool,
) -> Router {
    router_with_options(
        engine,
        admin_token,
        insecure_dev_admin,
        &HttpServerOptions::default(),
    )
}

/// Builds the Admin REST API router (`127.0.0.1:8991`) with constant-time Bearer token auth
/// and optional CORS origin allowlist.
pub fn router_with_cors(
    engine: Arc<GatewayEngine>,
    admin_token: Option<String>,
    insecure_dev_admin: bool,
    cors_allowed_origins: &[String],
) -> Router {
    let options = HttpServerOptions {
        cors_allowed_origins: cors_allowed_origins.to_vec(),
        ..HttpServerOptions::default()
    };
    router_with_options(engine, admin_token, insecure_dev_admin, &options)
}

/// Builds the Admin REST API router (`127.0.0.1:8991`) with explicit [`HttpServerOptions`].
pub fn router_with_options(
    engine: Arc<GatewayEngine>,
    admin_token: Option<String>,
    insecure_dev_admin: bool,
    options: &HttpServerOptions,
) -> Router {
    let extra_stats = http_extra_stats(&engine);
    let admin_token_hash = admin_token
        .as_deref()
        .filter(|t| !t.is_empty())
        .map(sha256_token);
    let state = AdminState {
        engine: engine.clone(),
        admin_token,
        admin_token_hash,
        insecure_dev_admin,
        extra_stats,
        trusted_proxies: TrustedProxies::new(options.trusted_proxies.clone()),
        auth_limiter: Arc::new(AdminAuthRateLimiter::new(
            options.admin_auth_max_failures_per_min,
        )),
        tls_reload_registry: options.tls_reload_registry.clone(),
    };

    let api_router = Router::new()
        // Groups
        .route("/admin/groups", get(list_groups).post(upsert_group))
        .route("/admin/groups/{gid}/enable", post(enable_group))
        .route("/admin/groups/{gid}/disable", post(disable_group))
        .route("/admin/groups/{gid}", delete(delete_group))
        // Users
        .route("/admin/users", get(list_users).post(upsert_user))
        .route(
            "/admin/users/{uid}",
            get(get_user).patch(patch_user).delete(delete_user),
        )
        .route("/admin/users/{uid}/enable", post(enable_user))
        .route("/admin/users/{uid}/disable", post(disable_user))
        .route("/admin/users/{uid}/unbind", post(unbind_user))
        .route("/admin/users/{uid}/ban", post(ban_user))
        .route("/admin/users/{uid}/quotas", post(update_user_quotas))
        // API Keys
        .route("/admin/api-keys", get(list_api_keys).post(create_api_key))
        .route("/admin/api-keys/{id}", delete(revoke_api_key))
        // SMPP Connectors
        .route(
            "/admin/connectors/smpp",
            get(list_smpp_connectors).post(upsert_smpp_connector),
        )
        .route(
            "/admin/connectors/smpp/{cid}/start",
            post(start_smpp_connector),
        )
        .route(
            "/admin/connectors/smpp/{cid}/stop",
            post(stop_smpp_connector),
        )
        .route(
            "/admin/connectors/smpp/{cid}",
            get(get_smpp_connector)
                .put(put_smpp_connector)
                .patch(patch_smpp_connector)
                .delete(delete_smpp_connector),
        )
        // HTTP Connectors
        .route(
            "/admin/connectors/http",
            get(list_http_connectors).post(upsert_http_connector),
        )
        .route(
            "/admin/connectors/http/{cid}",
            get(get_http_connector).delete(delete_http_connector),
        )
        // Filters
        .route("/admin/filters", get(list_filters).post(upsert_filter))
        .route("/admin/filters/{fid}", get(get_filter).delete(delete_filter))
        // Routes
        .route(
            "/admin/routes/mt",
            get(list_mt_routes)
                .post(upsert_mt_route)
                .delete(flush_mt_routes),
        )
        .route(
            "/admin/routes/mt/{order}",
            get(get_mt_route).delete(delete_mt_route),
        )
        .route(
            "/admin/routes/mo",
            get(list_mo_routes)
                .post(upsert_mo_route)
                .delete(flush_mo_routes),
        )
        .route(
            "/admin/routes/mo/{order}",
            get(get_mo_route).delete(delete_mo_route),
        )
        .route("/admin/routes/test", post(test_route))
        // Interceptors
        .route(
            "/admin/interceptors/mt",
            get(list_mt_interceptors).post(upsert_mt_interceptor),
        )
        .route(
            "/admin/interceptors/mt/{order}",
            delete(delete_mt_interceptor),
        )
        .route(
            "/admin/interceptors/mo",
            get(list_mo_interceptors).post(upsert_mo_interceptor),
        )
        .route(
            "/admin/interceptors/mo/{order}",
            delete(delete_mo_interceptor),
        )
        // Audit, Logs, Analytics, Cluster, DLQ & Stats
        .route("/admin/audit", get(list_audit_events))
        .route("/admin/logs", get(admin_logs::list_logs))
        .route(
            "/admin/analytics/summary",
            get(admin_logs::analytics_summary),
        )
        .route("/admin/analytics/daily", get(admin_logs::analytics_daily))
        .route("/admin/cluster", get(get_cluster_info))
        .route("/admin/dlq", get(list_dlq).delete(purge_dlq))
        .route("/admin/dlq/{id}/replay", post(replay_dlq))
        .route("/admin/stats", get(get_stats))
        .route("/admin/stats/users", get(get_users_stats))
        .route("/admin/stats/users/{uid}", get(get_user_stats))
        .route("/admin/stats/connectors/{cid}", get(get_connector_stats))
        .route("/admin/stats/smpps", get(get_smpps_stats))
        .route("/admin/tls/reload", post(reload_tls_certs))
        .layer(middleware::from_fn_with_state(state.clone(), bearer_auth_mw))
        .with_state(state);

    let probe_router = Router::new()
        .route("/readyz", get(handle_admin_readyz))
        .with_state(engine);

    let app = crate::ui::router().merge(probe_router).merge(api_router);
    if let Some(cors) = CorsState::from_origins(&options.cors_allowed_origins) {
        app.layer(middleware::from_fn_with_state(cors, cors_mw))
    } else {
        app
    }
}

async fn handle_admin_readyz(State(engine): State<Arc<GatewayEngine>>) -> Response {
    readyz_response(&engine).await
}

async fn cors_mw(State(cors): State<CorsState>, req: Request, next: Next) -> Response {
    let origin = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);

    if req.method() == Method::OPTIONS
        && let Some(ref orig) = origin
    {
        if let Some(allow_origin) = cors.resolve_origin(orig) {
            let mut resp = StatusCode::NO_CONTENT.into_response();
            let headers = resp.headers_mut();
            headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, allow_origin);
            headers.insert(
                header::ACCESS_CONTROL_ALLOW_METHODS,
                HeaderValue::from_static(CORS_ALLOW_METHODS),
            );
            headers.insert(
                header::ACCESS_CONTROL_ALLOW_HEADERS,
                HeaderValue::from_static(CORS_ALLOW_HEADERS),
            );
            headers.insert(header::VARY, HeaderValue::from_static("Origin"));
            return resp;
        }
        let mut resp = StatusCode::FORBIDDEN.into_response();
        resp.headers_mut()
            .insert(header::VARY, HeaderValue::from_static("Origin"));
        return resp;
    }

    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    if let Some(existing) = headers.get(header::VARY).and_then(|v| v.to_str().ok()) {
        if !existing
            .split(',')
            .any(|part| part.trim().eq_ignore_ascii_case("origin"))
            && let Ok(val) = HeaderValue::from_str(&format!("{existing}, Origin"))
        {
            headers.insert(header::VARY, val);
        }
    } else {
        headers.insert(header::VARY, HeaderValue::from_static("Origin"));
    }

    if let Some(ref orig) = origin
        && let Some(allow_origin) = cors.resolve_origin(orig)
    {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, allow_origin);
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static(CORS_ALLOW_METHODS),
        );
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static(CORS_ALLOW_HEADERS),
        );
    }
    resp
}

fn deserialize_some<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Deserialize::deserialize(deserializer).map(Some)
}

fn deserialize_some_interface_version<'de, D>(
    deserializer: D,
) -> Result<Option<Option<u8>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    deserialize_opt_smpp_interface_version(deserializer).map(Some)
}

#[derive(Clone)]
struct AuditContext {
    actor: &'static str,
    source_ip: Option<String>,
}

fn extract_source_ip(req: &Request, trusted: &TrustedProxies) -> Option<IpAddr> {
    let connect_info = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(addr)| *addr);
    extract_client_ip(connect_info, req.headers(), trusted.as_slice())
}

fn rate_limited_response(retry_after_secs: u64) -> Response {
    let mut resp = (
        StatusCode::TOO_MANY_REQUESTS,
        Json(serde_json::json!({ "error": "Too many failed authentication attempts" })),
    )
        .into_response();
    if let Ok(val) = HeaderValue::from_str(&retry_after_secs.to_string()) {
        resp.headers_mut().insert(header::RETRY_AFTER, val);
    }
    resp
}

fn record_audit(
    state: &AdminState,
    ctx: Option<&AuditContext>,
    event: &str,
    resource_type: &str,
    resource_id: impl Into<String>,
    outcome: &str,
    detail: Option<String>,
) {
    let actor = ctx.map(|c| c.actor).unwrap_or(if state.insecure_dev_admin {
        "admin_dev"
    } else {
        "admin_bearer"
    });
    let source_ip = ctx.and_then(|c| c.source_ip.clone());
    state.engine.audit.record(AuditEvent {
        ts: Utc::now(),
        event: event.to_owned(),
        actor: actor.to_owned(),
        source_ip,
        resource_type: resource_type.to_owned(),
        resource_id: resource_id.into(),
        outcome: outcome.to_owned(),
        detail,
    });
}

async fn bearer_auth_mw(State(state): State<AdminState>, mut req: Request, next: Next) -> Response {
    let client_ip = extract_source_ip(&req, &state.trusted_proxies);
    let source_ip = client_ip.map(|ip| ip.to_string());

    if state.insecure_dev_admin {
        req.extensions_mut().insert(AuditContext {
            actor: "admin_dev",
            source_ip,
        });
        return next.run(req).await;
    }

    let rate_key = client_ip.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    if let Some(retry_after) = state.auth_limiter.retry_after_secs(rate_key) {
        // Reject immediately without evaluating the token or flooding the audit ring buffer.
        return rate_limited_response(retry_after);
    }

    let Some(expected_hash) = state.admin_token_hash else {
        let ctx = AuditContext {
            actor: "admin_bearer",
            source_ip,
        };
        if let Some(retry_after) = state.auth_limiter.record_failure(rate_key) {
            record_audit(
                &state,
                Some(&ctx),
                "admin.auth_rate_limited",
                "admin",
                req.uri().path(),
                "denied",
                Some("admin auth rate limit exceeded".to_owned()),
            );
            return rate_limited_response(retry_after);
        }
        record_audit(
            &state,
            Some(&ctx),
            "admin.auth_denied",
            "admin",
            req.uri().path(),
            "denied",
            Some("admin token not configured".to_owned()),
        );
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "Admin token not configured" })),
        )
            .into_response();
    };

    let provided = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            s.strip_prefix("Bearer ")
                .or_else(|| s.strip_prefix("bearer "))
        })
        .map(str::trim);

    // Compare fixed-length 32-byte SHA-256 digests in constant time so token length is never leaked.
    let authorized = provided.is_some_and(|tok| {
        let provided_hash = sha256_token(tok);
        bool::from(provided_hash.as_slice().ct_eq(&expected_hash))
    });

    if !authorized {
        let ctx = AuditContext {
            actor: "admin_bearer",
            source_ip,
        };
        if let Some(retry_after) = state.auth_limiter.record_failure(rate_key) {
            record_audit(
                &state,
                Some(&ctx),
                "admin.auth_rate_limited",
                "admin",
                req.uri().path(),
                "denied",
                Some("admin auth rate limit exceeded".to_owned()),
            );
            return rate_limited_response(retry_after);
        }
        let reason = if provided.is_some() {
            "invalid bearer token"
        } else {
            "missing bearer token"
        };
        record_audit(
            &state,
            Some(&ctx),
            "admin.auth_denied",
            "admin",
            req.uri().path(),
            "denied",
            Some(reason.to_owned()),
        );
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "Unauthorized" })),
        )
            .into_response();
    }

    req.extensions_mut().insert(AuditContext {
        actor: "admin_bearer",
        source_ip,
    });
    next.run(req).await
}

fn err_resp(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(serde_json::json!({ "error": msg.into() }))).into_response()
}

fn ok_json<T: Serialize>(val: T) -> Response {
    (StatusCode::OK, Json(val)).into_response()
}

// ── Groups ───────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct GroupInput {
    gid: String,
    #[serde(default = "default_true")]
    enabled: bool,
}

fn default_true() -> bool {
    true
}

async fn list_groups(State(state): State<AdminState>) -> Response {
    match state.engine.config_store.list_groups().await {
        Ok(groups) => ok_json(groups),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn upsert_group(
    State(state): State<AdminState>,
    audit_ctx: Option<Extension<AuditContext>>,
    Json(input): Json<GroupInput>,
) -> Response {
    let gid = match Gid::new(input.gid) {
        Ok(g) => g,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let group = Group {
        gid,
        enabled: input.enabled,
    };
    if let Err(e) = state.engine.config_store.upsert_group(&group).await {
        record_audit(
            &state,
            audit_ctx.as_deref(),
            "group.upsert",
            "group",
            group.gid.as_str(),
            "error",
            Some(e.to_string()),
        );
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    if let Err(e) = state.engine.reload_snapshot().await {
        record_audit(
            &state,
            audit_ctx.as_deref(),
            "group.upsert",
            "group",
            group.gid.as_str(),
            "error",
            Some(e.to_string()),
        );
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    record_audit(
        &state,
        audit_ctx.as_deref(),
        "group.upsert",
        "group",
        group.gid.as_str(),
        "ok",
        Some(format!("enabled={}", group.enabled)),
    );
    ok_json(group)
}

async fn set_group_enabled(
    state: &AdminState,
    ctx: Option<&AuditContext>,
    raw_gid: String,
    enabled: bool,
) -> Response {
    let event = if enabled {
        "group.enable"
    } else {
        "group.disable"
    };
    let gid = match Gid::new(raw_gid) {
        Ok(g) => g,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let mut group = match state.engine.config_store.get_group(&gid).await {
        Ok(Some(g)) => g,
        Ok(None) => return err_resp(StatusCode::NOT_FOUND, format!("Group '{gid}' not found")),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    group.enabled = enabled;
    if let Err(e) = state.engine.config_store.upsert_group(&group).await {
        record_audit(
            state,
            ctx,
            event,
            "group",
            gid.as_str(),
            "error",
            Some(e.to_string()),
        );
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    if let Err(e) = state.engine.reload_snapshot().await {
        record_audit(
            state,
            ctx,
            event,
            "group",
            gid.as_str(),
            "error",
            Some(e.to_string()),
        );
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    record_audit(state, ctx, event, "group", gid.as_str(), "ok", None);
    ok_json(group)
}

async fn enable_group(
    State(state): State<AdminState>,
    audit_ctx: Option<Extension<AuditContext>>,
    Path(gid): Path<String>,
) -> Response {
    set_group_enabled(&state, audit_ctx.as_deref(), gid, true).await
}

async fn disable_group(
    State(state): State<AdminState>,
    audit_ctx: Option<Extension<AuditContext>>,
    Path(gid): Path<String>,
) -> Response {
    set_group_enabled(&state, audit_ctx.as_deref(), gid, false).await
}

async fn delete_group(
    State(state): State<AdminState>,
    audit_ctx: Option<Extension<AuditContext>>,
    Path(raw_gid): Path<String>,
) -> Response {
    let gid = match Gid::new(raw_gid) {
        Ok(g) => g,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    match state.engine.config_store.delete_group(&gid).await {
        Ok(true) => {
            if let Err(e) = state.engine.reload_snapshot().await {
                record_audit(
                    &state,
                    audit_ctx.as_deref(),
                    "group.delete",
                    "group",
                    gid.as_str(),
                    "error",
                    Some(e.to_string()),
                );
                return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
            }
            record_audit(
                &state,
                audit_ctx.as_deref(),
                "group.delete",
                "group",
                gid.as_str(),
                "ok",
                None,
            );
            ok_json(serde_json::json!({ "deleted": true, "gid": gid }))
        }
        Ok(false) => err_resp(StatusCode::NOT_FOUND, format!("Group '{gid}' not found")),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

// ── Users ────────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
#[serde(untagged)]
enum PasswordInput {
    Hash(PasswordHash),
    Plain(String),
}

#[derive(Deserialize)]
struct UserInput {
    uid: String,
    gid: String,
    username: String,
    password: PasswordInput,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    mt: MtCredential,
    #[serde(default)]
    smpps: SmppsCredential,
}

#[derive(Deserialize)]
struct ListUsersQuery {
    gid: Option<String>,
}

#[derive(Deserialize, Default)]
struct PatchMtAuthorizations {
    http_send: Option<bool>,
    http_bulk: Option<bool>,
    http_balance: Option<bool>,
    http_rate: Option<bool>,
    smpps_send: Option<bool>,
    http_long_content: Option<bool>,
    set_dlr_level: Option<bool>,
    http_set_dlr_method: Option<bool>,
    set_source_address: Option<bool>,
    set_priority: Option<bool>,
    set_validity_period: Option<bool>,
    set_hex_content: Option<bool>,
    set_schedule_delivery_time: Option<bool>,
}

#[derive(Deserialize, Default)]
struct PatchMtValueFilters {
    destination_address: Option<String>,
    source_address: Option<String>,
    priority: Option<String>,
    validity_period: Option<String>,
    content: Option<String>,
}

#[derive(Deserialize, Default)]
struct PatchMtDefaults {
    #[serde(default, deserialize_with = "deserialize_some")]
    source_address: Option<Option<CompactString>>,
}

#[derive(Deserialize, Default)]
struct PatchMtQuotas {
    #[serde(default, deserialize_with = "deserialize_some")]
    balance: Option<Option<Money>>,
    #[serde(default, deserialize_with = "deserialize_some")]
    early_decrement_percent: Option<Option<u8>>,
    #[serde(default, deserialize_with = "deserialize_some")]
    submit_sm_count: Option<Option<u64>>,
    #[serde(default, deserialize_with = "deserialize_some")]
    http_throughput: Option<Option<f64>>,
    #[serde(default, deserialize_with = "deserialize_some")]
    smpps_throughput: Option<Option<f64>>,
}

#[derive(Deserialize, Default)]
struct PatchMtCredential {
    authorizations: Option<PatchMtAuthorizations>,
    value_filters: Option<PatchMtValueFilters>,
    defaults: Option<PatchMtDefaults>,
    quotas: Option<PatchMtQuotas>,
}

#[derive(Deserialize, Default)]
struct PatchSmppsCredential {
    bind: Option<bool>,
    ip_allowlist: Option<Vec<IpNet>>,
    #[serde(default, deserialize_with = "deserialize_some")]
    max_bindings: Option<Option<u32>>,
}

#[derive(Deserialize, Default)]
struct PatchUserInput {
    gid: Option<String>,
    username: Option<String>,
    password: Option<PasswordInput>,
    enabled: Option<bool>,
    mt: Option<PatchMtCredential>,
    smpps: Option<PatchSmppsCredential>,
}

async fn list_users(
    State(state): State<AdminState>,
    Query(query): Query<ListUsersQuery>,
) -> Response {
    let filter_gid = match query
        .gid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => match Gid::new(raw) {
            Ok(g) => Some(g),
            Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
        },
        None => None,
    };

    match state.engine.config_store.list_users().await {
        Ok(mut users) => {
            if let Some(ref gid) = filter_gid {
                users.retain(|u| &u.gid == gid);
            }
            for user in &mut users {
                if let Some(live_quotas) = state.engine.ledger.get_quotas(&user.uid) {
                    user.mt.quotas = live_quotas;
                }
            }
            let redacted: Vec<RedactedUser> = users.into_iter().map(RedactedUser::from).collect();
            ok_json(redacted)
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn get_user(State(state): State<AdminState>, Path(raw_uid): Path<String>) -> Response {
    let uid = match Uid::new(raw_uid) {
        Ok(u) => u,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    match state.engine.config_store.get_user(&uid).await {
        Ok(Some(mut user)) => {
            if let Some(live_quotas) = state.engine.ledger.get_quotas(&uid) {
                user.mt.quotas = live_quotas;
            }
            ok_json(user.redacted())
        }
        Ok(None) => err_resp(StatusCode::NOT_FOUND, format!("User '{uid}' not found")),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn upsert_user(
    State(state): State<AdminState>,
    audit_ctx: Option<Extension<AuditContext>>,
    Json(input): Json<UserInput>,
) -> Response {
    let uid = match Uid::new(input.uid) {
        Ok(u) => u,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let gid = match Gid::new(input.gid) {
        Ok(g) => g,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let username = match validate_username(&input.username) {
        Ok(u) => u,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };

    let password = match input.password {
        PasswordInput::Hash(h) => h,
        PasswordInput::Plain(plain) => {
            match tokio::task::spawn_blocking(move || PasswordHash::hash_argon2(&plain)).await {
                Ok(Ok(hash)) => hash,
                Ok(Err(e)) => {
                    return err_resp(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("password hash error: {e}"),
                    );
                }
                Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
            }
        }
    };

    let prev_epoch = state
        .engine
        .config_store
        .get_user(&uid)
        .await
        .ok()
        .flatten()
        .map(|u| u.auth_epoch)
        .unwrap_or(0);

    let user = User {
        uid,
        gid,
        username,
        password,
        enabled: input.enabled,
        auth_epoch: prev_epoch.saturating_add(1),
        mt: input.mt,
        smpps: input.smpps,
    };

    if let Err(e) = state.engine.config_store.upsert_user(&user).await {
        record_audit(
            &state,
            audit_ctx.as_deref(),
            "user.upsert",
            "user",
            user.uid.as_str(),
            "error",
            Some(e.to_string()),
        );
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    if let Err(e) = state.engine.reload_snapshot().await {
        record_audit(
            &state,
            audit_ctx.as_deref(),
            "user.upsert",
            "user",
            user.uid.as_str(),
            "error",
            Some(e.to_string()),
        );
        return err_resp(StatusCode::BAD_REQUEST, e.to_string());
    }
    // Never include plaintext password or password hash in audit detail.
    record_audit(
        &state,
        audit_ctx.as_deref(),
        "user.upsert",
        "user",
        user.uid.as_str(),
        "ok",
        Some(format!(
            "gid={} username={} enabled={}",
            user.gid, user.username, user.enabled
        )),
    );
    ok_json(user.redacted())
}

async fn patch_user(
    State(state): State<AdminState>,
    audit_ctx: Option<Extension<AuditContext>>,
    Path(raw_uid): Path<String>,
    Json(input): Json<PatchUserInput>,
) -> Response {
    let uid = match Uid::new(raw_uid) {
        Ok(u) => u,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let mut user = match state.engine.config_store.get_user(&uid).await {
        Ok(Some(u)) => u,
        Ok(None) => return err_resp(StatusCode::NOT_FOUND, format!("User '{uid}' not found")),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    // Preserve live quotas from the in-memory ledger unless explicitly modified below.
    if let Some(live_quotas) = state.engine.ledger.get_quotas(&uid) {
        user.mt.quotas = live_quotas;
    }

    let mut updated_fields: Vec<&'static str> = Vec::new();

    if let Some(raw_gid) = input.gid {
        match Gid::new(raw_gid) {
            Ok(g) => {
                user.gid = g;
                updated_fields.push("gid");
            }
            Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
        }
    }

    if let Some(raw_username) = input.username {
        match validate_username(&raw_username) {
            Ok(u) => {
                if u != user.username {
                    match state
                        .engine
                        .config_store
                        .get_user_by_username(u.as_str())
                        .await
                    {
                        Ok(Some(existing)) if existing.uid != uid => {
                            return err_resp(
                                StatusCode::CONFLICT,
                                format!("Username '{u}' is already in use"),
                            );
                        }
                        Ok(_) => {}
                        Err(e) => {
                            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
                        }
                    }
                }
                user.username = u;
                updated_fields.push("username");
            }
            Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
        }
    }

    if let Some(pw_input) = input.password {
        let password = match pw_input {
            PasswordInput::Hash(h) => h,
            PasswordInput::Plain(plain) => {
                match tokio::task::spawn_blocking(move || PasswordHash::hash_argon2(&plain)).await {
                    Ok(Ok(hash)) => hash,
                    Ok(Err(e)) => {
                        return err_resp(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            format!("password hash error: {e}"),
                        );
                    }
                    Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
                }
            }
        };
        user.password = password;
        updated_fields.push("password");
    }

    let mut unban_after_validation = false;
    if let Some(enabled) = input.enabled {
        user.enabled = enabled;
        if enabled {
            unban_after_validation = true;
        }
        updated_fields.push("enabled");
    }

    let mut quota_ops: Vec<QuotaOp> = Vec::new();
    if let Some(mt) = input.mt {
        if let Some(auth) = mt.authorizations {
            let a = &mut user.mt.authorizations;
            if let Some(v) = auth.http_send {
                a.http_send = v;
            }
            if let Some(v) = auth.http_bulk {
                a.http_bulk = v;
            }
            if let Some(v) = auth.http_balance {
                a.http_balance = v;
            }
            if let Some(v) = auth.http_rate {
                a.http_rate = v;
            }
            if let Some(v) = auth.smpps_send {
                a.smpps_send = v;
            }
            if let Some(v) = auth.http_long_content {
                a.http_long_content = v;
            }
            if let Some(v) = auth.set_dlr_level {
                a.set_dlr_level = v;
            }
            if let Some(v) = auth.http_set_dlr_method {
                a.http_set_dlr_method = v;
            }
            if let Some(v) = auth.set_source_address {
                a.set_source_address = v;
            }
            if let Some(v) = auth.set_priority {
                a.set_priority = v;
            }
            if let Some(v) = auth.set_validity_period {
                a.set_validity_period = v;
            }
            if let Some(v) = auth.set_hex_content {
                a.set_hex_content = v;
            }
            if let Some(v) = auth.set_schedule_delivery_time {
                a.set_schedule_delivery_time = v;
            }
            updated_fields.push("mt.authorizations");
        }

        if let Some(vf) = mt.value_filters {
            let cur = &mut user.mt.value_filters;
            if let Some(v) = vf.destination_address {
                cur.destination_address = v;
            }
            if let Some(v) = vf.source_address {
                cur.source_address = v;
            }
            if let Some(v) = vf.priority {
                cur.priority = v;
            }
            if let Some(v) = vf.validity_period {
                cur.validity_period = v;
            }
            if let Some(v) = vf.content {
                cur.content = v;
            }
            if let Err(e) = cur.compile() {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    format!("invalid mt.value_filters regex: {e}"),
                );
            }
            updated_fields.push("mt.value_filters");
        }

        if let Some(defs) = mt.defaults {
            if let Some(src) = defs.source_address {
                user.mt.defaults.source_address = src;
            }
            updated_fields.push("mt.defaults");
        }

        if let Some(q) = mt.quotas {
            if let Some(bal) = q.balance {
                quota_ops.push(QuotaOp::SetBalance(bal));
            }
            if let Some(pct) = q.early_decrement_percent {
                if let Some(v) = pct
                    && (v == 0 || v > 100)
                {
                    return err_resp(
                        StatusCode::BAD_REQUEST,
                        "mt.quotas.early_decrement_percent must be within 1..=100",
                    );
                }
                quota_ops.push(QuotaOp::SetEarlyPercent(pct));
            }
            if let Some(cnt) = q.submit_sm_count {
                quota_ops.push(QuotaOp::SetSmsCount(cnt));
            }
            if let Some(tps) = q.http_throughput {
                if let Some(v) = tps
                    && (!v.is_finite() || v < 0.0)
                {
                    return err_resp(
                        StatusCode::BAD_REQUEST,
                        "mt.quotas.http_throughput must be finite and non-negative",
                    );
                }
                quota_ops.push(QuotaOp::SetHttpThroughput(tps));
            }
            if let Some(tps) = q.smpps_throughput {
                if let Some(v) = tps
                    && (!v.is_finite() || v < 0.0)
                {
                    return err_resp(
                        StatusCode::BAD_REQUEST,
                        "mt.quotas.smpps_throughput must be finite and non-negative",
                    );
                }
                quota_ops.push(QuotaOp::SetSmppsThroughput(tps));
            }
            updated_fields.push("mt.quotas");
        }
    }

    if let Some(smpps) = input.smpps {
        if let Some(bind) = smpps.bind {
            user.smpps.bind = bind;
        }
        if let Some(allowlist) = smpps.ip_allowlist {
            user.smpps.ip_allowlist = allowlist;
        }
        if let Some(max_bindings) = smpps.max_bindings {
            user.smpps.max_bindings = max_bindings;
        }
        updated_fields.push("smpps");
    }

    for op in quota_ops {
        match state.engine.ledger.apply_quota_change(&uid, op).await {
            Ok(q) => user.mt.quotas = q,
            Err(e) => {
                record_audit(
                    &state,
                    audit_ctx.as_deref(),
                    "user.patch",
                    "user",
                    uid.as_str(),
                    "error",
                    Some(e.to_string()),
                );
                return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
            }
        }
    }

    if unban_after_validation {
        state.engine.smpp_registry.unban_user(uid.as_str());
    }

    user.auth_epoch = user.auth_epoch.saturating_add(1);

    if let Err(e) = state.engine.config_store.upsert_user(&user).await {
        record_audit(
            &state,
            audit_ctx.as_deref(),
            "user.patch",
            "user",
            uid.as_str(),
            "error",
            Some(e.to_string()),
        );
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    if let Err(e) = state.engine.reload_snapshot().await {
        record_audit(
            &state,
            audit_ctx.as_deref(),
            "user.patch",
            "user",
            uid.as_str(),
            "error",
            Some(e.to_string()),
        );
        return err_resp(StatusCode::BAD_REQUEST, e.to_string());
    }

    // Never include plaintext password or password hash in audit detail.
    let detail = if updated_fields.is_empty() {
        Some("fields=none".to_owned())
    } else {
        Some(format!("fields={}", updated_fields.join(",")))
    };
    record_audit(
        &state,
        audit_ctx.as_deref(),
        "user.patch",
        "user",
        uid.as_str(),
        "ok",
        detail,
    );
    ok_json(user.redacted())
}

async fn set_user_enabled(
    state: &AdminState,
    ctx: Option<&AuditContext>,
    raw_uid: String,
    enabled: bool,
) -> Response {
    let event = if enabled {
        "user.enable"
    } else {
        "user.disable"
    };
    let uid = match Uid::new(raw_uid) {
        Ok(u) => u,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let mut user = match state.engine.config_store.get_user(&uid).await {
        Ok(Some(u)) => u,
        Ok(None) => return err_resp(StatusCode::NOT_FOUND, format!("User '{uid}' not found")),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    user.enabled = enabled;
    user.auth_epoch = user.auth_epoch.saturating_add(1);
    if enabled {
        state.engine.smpp_registry.unban_user(uid.as_str());
    }
    if let Err(e) = state.engine.config_store.upsert_user(&user).await {
        record_audit(
            state,
            ctx,
            event,
            "user",
            uid.as_str(),
            "error",
            Some(e.to_string()),
        );
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    if let Err(e) = state.engine.reload_snapshot().await {
        record_audit(
            state,
            ctx,
            event,
            "user",
            uid.as_str(),
            "error",
            Some(e.to_string()),
        );
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    record_audit(state, ctx, event, "user", uid.as_str(), "ok", None);
    ok_json(user.redacted())
}

async fn enable_user(
    State(state): State<AdminState>,
    audit_ctx: Option<Extension<AuditContext>>,
    Path(uid): Path<String>,
) -> Response {
    set_user_enabled(&state, audit_ctx.as_deref(), uid, true).await
}

async fn disable_user(
    State(state): State<AdminState>,
    audit_ctx: Option<Extension<AuditContext>>,
    Path(uid): Path<String>,
) -> Response {
    set_user_enabled(&state, audit_ctx.as_deref(), uid, false).await
}

async fn unbind_user(
    State(state): State<AdminState>,
    audit_ctx: Option<Extension<AuditContext>>,
    Path(raw_uid): Path<String>,
) -> Response {
    let uid = match Uid::new(raw_uid) {
        Ok(u) => u,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let kicked = state.engine.smpp_registry.unbind_user(uid.as_str(), false);
    record_audit(
        &state,
        audit_ctx.as_deref(),
        "user.unbind",
        "user",
        uid.as_str(),
        "ok",
        Some(format!("unbound_sessions={kicked}")),
    );
    ok_json(serde_json::json!({ "uid": uid, "unbound_sessions": kicked }))
}

async fn ban_user(
    State(state): State<AdminState>,
    audit_ctx: Option<Extension<AuditContext>>,
    Path(raw_uid): Path<String>,
) -> Response {
    let uid = match Uid::new(raw_uid) {
        Ok(u) => u,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let kicked = state.engine.smpp_registry.unbind_user(uid.as_str(), true);
    if let Ok(Some(mut user)) = state.engine.config_store.get_user(&uid).await {
        user.enabled = false;
        user.auth_epoch = user.auth_epoch.saturating_add(1);
        let _ = state.engine.config_store.upsert_user(&user).await;
        let _ = state.engine.reload_snapshot().await;
    }
    record_audit(
        &state,
        audit_ctx.as_deref(),
        "user.ban",
        "user",
        uid.as_str(),
        "ok",
        Some(format!("unbound_sessions={kicked}")),
    );
    ok_json(serde_json::json!({ "uid": uid, "banned": true, "unbound_sessions": kicked }))
}

#[derive(Deserialize)]
#[serde(untagged)]
enum QuotaOpsInput {
    Single(QuotaOp),
    Batch(Vec<QuotaOp>),
}

async fn update_user_quotas(
    State(state): State<AdminState>,
    audit_ctx: Option<Extension<AuditContext>>,
    Path(raw_uid): Path<String>,
    Json(input): Json<QuotaOpsInput>,
) -> Response {
    let uid = match Uid::new(raw_uid) {
        Ok(u) => u,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };

    let mut user = match state.engine.config_store.get_user(&uid).await {
        Ok(Some(u)) => u,
        Ok(None) => return err_resp(StatusCode::NOT_FOUND, format!("User '{uid}' not found")),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    let ops = match input {
        QuotaOpsInput::Single(op) => vec![op],
        QuotaOpsInput::Batch(list) => list,
    };
    if ops.is_empty() {
        return err_resp(StatusCode::BAD_REQUEST, "at least one quota op is required");
    }

    let ops_len = ops.len();
    let mut updated_quotas = user.mt.quotas.clone();
    for op in ops {
        match state.engine.ledger.apply_quota_change(&uid, op).await {
            Ok(q) => updated_quotas = q,
            Err(e) => {
                record_audit(
                    &state,
                    audit_ctx.as_deref(),
                    "user.quotas",
                    "user",
                    uid.as_str(),
                    "error",
                    Some(e.to_string()),
                );
                return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
            }
        }
    }

    user.mt.quotas = updated_quotas.clone();
    if let Err(e) = state.engine.config_store.upsert_user(&user).await {
        record_audit(
            &state,
            audit_ctx.as_deref(),
            "user.quotas",
            "user",
            uid.as_str(),
            "error",
            Some(e.to_string()),
        );
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    if let Err(e) = state.engine.reload_snapshot().await {
        record_audit(
            &state,
            audit_ctx.as_deref(),
            "user.quotas",
            "user",
            uid.as_str(),
            "error",
            Some(e.to_string()),
        );
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    record_audit(
        &state,
        audit_ctx.as_deref(),
        "user.quotas",
        "user",
        uid.as_str(),
        "ok",
        Some(format!("ops={ops_len}")),
    );
    ok_json(updated_quotas)
}

async fn delete_user(
    State(state): State<AdminState>,
    audit_ctx: Option<Extension<AuditContext>>,
    Path(raw_uid): Path<String>,
) -> Response {
    let uid = match Uid::new(raw_uid) {
        Ok(u) => u,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    match state.engine.config_store.delete_user(&uid).await {
        Ok(true) => {
            if let Err(e) = state.engine.reload_snapshot().await {
                record_audit(
                    &state,
                    audit_ctx.as_deref(),
                    "user.delete",
                    "user",
                    uid.as_str(),
                    "error",
                    Some(e.to_string()),
                );
                return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
            }
            record_audit(
                &state,
                audit_ctx.as_deref(),
                "user.delete",
                "user",
                uid.as_str(),
                "ok",
                None,
            );
            ok_json(serde_json::json!({ "deleted": true, "uid": uid }))
        }
        Ok(false) => err_resp(StatusCode::NOT_FOUND, format!("User '{uid}' not found")),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

// ── SMPP Connectors ──────────────────────────────────────────────────────────

#[derive(Deserialize, Default)]
struct PatchSmppTlsConfig {
    enabled: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_some")]
    ca_path: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_some")]
    cert_path: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_some")]
    key_path: Option<Option<String>>,
    danger_accept_invalid_certs: Option<bool>,
}

#[derive(Deserialize, Default)]
struct PatchSmppConnectorInput {
    host: Option<String>,
    port: Option<u16>,
    binds: Option<u16>,
    max_window: Option<u16>,
    tls: Option<PatchSmppTlsConfig>,
    bind_mode: Option<BindMode>,
    username: Option<CompactString>,
    password: Option<CompactString>,
    system_type: Option<CompactString>,
    #[serde(default, deserialize_with = "deserialize_some")]
    addr_range: Option<Option<CompactString>>,
    bind_ton: Option<u8>,
    bind_npi: Option<u8>,
    #[serde(default, deserialize_with = "deserialize_some")]
    source_addr: Option<Option<CompactString>>,
    source_addr_ton: Option<u8>,
    source_addr_npi: Option<u8>,
    dest_addr_ton: Option<u8>,
    dest_addr_npi: Option<u8>,
    service_type: Option<CompactString>,
    esm_class: Option<u8>,
    protocol_id: Option<u8>,
    priority_flag: Option<u8>,
    #[serde(default, deserialize_with = "deserialize_some")]
    validity_period: Option<Option<CompactString>>,
    replace_if_present_flag: Option<u8>,
    sm_default_msg_id: Option<u8>,
    data_coding: Option<u8>,
    bind_timeout_secs: Option<u64>,
    enquire_link_interval_secs: Option<u64>,
    inactivity_timeout_secs: Option<u64>,
    response_timeout_secs: Option<u64>,
    pdu_read_timeout_secs: Option<u64>,
    reconnect_on_loss: Option<bool>,
    reconnect_on_loss_delay_secs: Option<u64>,
    reconnect_on_failure: Option<bool>,
    reconnect_on_failure_delay_secs: Option<u64>,
    submit_throughput: Option<f64>,
    requeue_delay_secs: Option<u64>,
    dlr_expiry_secs: Option<u64>,
    dlr_msgid_base: Option<DlrMsgIdBase>,
    custom_tlvs: Option<Vec<TlvRule>>,
    log_privacy: Option<bool>,
    auto_detect_ton_npi: Option<bool>,
    send_more_messages_to_send: Option<bool>,
    apply_ton_npi_on_unknown: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_some_interface_version")]
    interface_version: Option<Option<u8>>,
    enabled: Option<bool>,
}

async fn list_smpp_connectors(State(state): State<AdminState>) -> Response {
    match state.engine.config_store.list_smpp_connectors().await {
        Ok(list) => {
            let redacted: Vec<RedactedSmppClientConfig> = list
                .into_iter()
                .map(RedactedSmppClientConfig::from)
                .collect();
            ok_json(redacted)
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn get_smpp_connector(
    State(state): State<AdminState>,
    Path(raw_cid): Path<String>,
) -> Response {
    let cid = match Cid::new(raw_cid) {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    match state.engine.config_store.get_smpp_connector(&cid).await {
        Ok(Some(cfg)) => ok_json(cfg.redacted()),
        Ok(None) => err_resp(
            StatusCode::NOT_FOUND,
            format!("Connector '{cid}' not found"),
        ),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn patch_smpp_connector(
    State(state): State<AdminState>,
    audit_ctx: Option<Extension<AuditContext>>,
    Path(raw_cid): Path<String>,
    Json(input): Json<PatchSmppConnectorInput>,
) -> Response {
    let cid = match Cid::new(raw_cid) {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let mut cfg = match state.engine.config_store.get_smpp_connector(&cid).await {
        Ok(Some(c)) => c,
        Ok(None) => {
            return err_resp(
                StatusCode::NOT_FOUND,
                format!("Connector '{cid}' not found"),
            );
        }
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    let mut updated_fields: Vec<&'static str> = Vec::new();
    if let Some(v) = input.host {
        if v.trim().is_empty() {
            return err_resp(StatusCode::BAD_REQUEST, "host cannot be empty");
        }
        cfg.host = v;
        updated_fields.push("host");
    }
    if let Some(v) = input.port {
        if v == 0 {
            return err_resp(StatusCode::BAD_REQUEST, "port must be non-zero");
        }
        cfg.port = v;
        updated_fields.push("port");
    }
    if let Some(v) = input.binds {
        if v == 0 {
            return err_resp(StatusCode::BAD_REQUEST, "binds must be >= 1");
        }
        cfg.binds = v;
        updated_fields.push("binds");
    }
    if let Some(v) = input.max_window {
        if v == 0 {
            return err_resp(StatusCode::BAD_REQUEST, "max_window must be >= 1");
        }
        cfg.max_window = v;
        updated_fields.push("max_window");
    }
    if let Some(tls) = input.tls {
        if let Some(v) = tls.enabled {
            cfg.tls.enabled = v;
        }
        if let Some(v) = tls.ca_path {
            cfg.tls.ca_path = v;
        }
        if let Some(v) = tls.cert_path {
            cfg.tls.cert_path = v;
        }
        if let Some(v) = tls.key_path {
            cfg.tls.key_path = v;
        }
        if let Some(v) = tls.danger_accept_invalid_certs {
            cfg.tls.danger_accept_invalid_certs = v;
        }
        updated_fields.push("tls");
    }
    if let Some(v) = input.bind_mode {
        cfg.bind_mode = v;
        updated_fields.push("bind_mode");
    }
    if let Some(v) = input.username {
        cfg.username = v;
        updated_fields.push("username");
    }
    if let Some(v) = input.password
        && !v.is_empty()
    {
        cfg.password = v;
        updated_fields.push("password");
    }
    if let Some(v) = input.system_type {
        cfg.system_type = v;
        updated_fields.push("system_type");
    }
    if let Some(v) = input.addr_range {
        cfg.addr_range = v;
        updated_fields.push("addr_range");
    }
    if let Some(v) = input.bind_ton {
        cfg.bind_ton = v;
        updated_fields.push("bind_ton");
    }
    if let Some(v) = input.bind_npi {
        cfg.bind_npi = v;
        updated_fields.push("bind_npi");
    }
    if let Some(v) = input.source_addr {
        cfg.source_addr = v;
        updated_fields.push("source_addr");
    }
    if let Some(v) = input.source_addr_ton {
        cfg.source_addr_ton = v;
        updated_fields.push("source_addr_ton");
    }
    if let Some(v) = input.source_addr_npi {
        cfg.source_addr_npi = v;
        updated_fields.push("source_addr_npi");
    }
    if let Some(v) = input.dest_addr_ton {
        cfg.dest_addr_ton = v;
        updated_fields.push("dest_addr_ton");
    }
    if let Some(v) = input.dest_addr_npi {
        cfg.dest_addr_npi = v;
        updated_fields.push("dest_addr_npi");
    }
    if let Some(v) = input.service_type {
        cfg.service_type = v;
        updated_fields.push("service_type");
    }
    if let Some(v) = input.esm_class {
        cfg.esm_class = v;
        updated_fields.push("esm_class");
    }
    if let Some(v) = input.protocol_id {
        cfg.protocol_id = v;
        updated_fields.push("protocol_id");
    }
    if let Some(v) = input.priority_flag {
        cfg.priority_flag = v;
        updated_fields.push("priority_flag");
    }
    if let Some(v) = input.validity_period {
        cfg.validity_period = v;
        updated_fields.push("validity_period");
    }
    if let Some(v) = input.replace_if_present_flag {
        cfg.replace_if_present_flag = v;
        updated_fields.push("replace_if_present_flag");
    }
    if let Some(v) = input.sm_default_msg_id {
        cfg.sm_default_msg_id = v;
        updated_fields.push("sm_default_msg_id");
    }
    if let Some(v) = input.data_coding {
        cfg.data_coding = v;
        updated_fields.push("data_coding");
    }
    if let Some(v) = input.bind_timeout_secs {
        cfg.bind_timeout_secs = v;
        updated_fields.push("bind_timeout_secs");
    }
    if let Some(v) = input.enquire_link_interval_secs {
        cfg.enquire_link_interval_secs = v;
        updated_fields.push("enquire_link_interval_secs");
    }
    if let Some(v) = input.inactivity_timeout_secs {
        cfg.inactivity_timeout_secs = v;
        updated_fields.push("inactivity_timeout_secs");
    }
    if let Some(v) = input.response_timeout_secs {
        cfg.response_timeout_secs = v;
        updated_fields.push("response_timeout_secs");
    }
    if let Some(v) = input.pdu_read_timeout_secs {
        cfg.pdu_read_timeout_secs = v;
        updated_fields.push("pdu_read_timeout_secs");
    }
    if let Some(v) = input.reconnect_on_loss {
        cfg.reconnect_on_loss = v;
        updated_fields.push("reconnect_on_loss");
    }
    if let Some(v) = input.reconnect_on_loss_delay_secs {
        cfg.reconnect_on_loss_delay_secs = v;
        updated_fields.push("reconnect_on_loss_delay_secs");
    }
    if let Some(v) = input.reconnect_on_failure {
        cfg.reconnect_on_failure = v;
        updated_fields.push("reconnect_on_failure");
    }
    if let Some(v) = input.reconnect_on_failure_delay_secs {
        cfg.reconnect_on_failure_delay_secs = v;
        updated_fields.push("reconnect_on_failure_delay_secs");
    }
    if let Some(v) = input.submit_throughput {
        if !v.is_finite() || v < 0.0 {
            return err_resp(
                StatusCode::BAD_REQUEST,
                "submit_throughput must be finite and non-negative",
            );
        }
        cfg.submit_throughput = v;
        updated_fields.push("submit_throughput");
    }
    if let Some(v) = input.requeue_delay_secs {
        cfg.requeue_delay_secs = v;
        updated_fields.push("requeue_delay_secs");
    }
    if let Some(v) = input.dlr_expiry_secs {
        cfg.dlr_expiry_secs = v;
        updated_fields.push("dlr_expiry_secs");
    }
    if let Some(v) = input.dlr_msgid_base {
        cfg.dlr_msgid_base = v;
        updated_fields.push("dlr_msgid_base");
    }
    if let Some(v) = input.custom_tlvs {
        cfg.custom_tlvs = v;
        updated_fields.push("custom_tlvs");
    }
    if let Some(v) = input.log_privacy {
        cfg.log_privacy = v;
        updated_fields.push("log_privacy");
    }
    if let Some(v) = input.auto_detect_ton_npi {
        cfg.auto_detect_ton_npi = v;
        updated_fields.push("auto_detect_ton_npi");
    }
    if let Some(v) = input.send_more_messages_to_send {
        cfg.send_more_messages_to_send = v;
        updated_fields.push("send_more_messages_to_send");
    }
    if let Some(v) = input.apply_ton_npi_on_unknown {
        cfg.apply_ton_npi_on_unknown = v;
        updated_fields.push("apply_ton_npi_on_unknown");
    }
    if let Some(v) = input.interface_version {
        if let Some(ver) = v
            && let Err(e) = validate_smpp_interface_version(ver)
        {
            return err_resp(StatusCode::BAD_REQUEST, e);
        }
        cfg.interface_version = v;
        updated_fields.push("interface_version");
    }
    if let Some(v) = input.enabled {
        cfg.enabled = v;
        updated_fields.push("enabled");
    }

    if let Err(e) = state.engine.config_store.upsert_smpp_connector(&cfg).await {
        record_audit(
            &state,
            audit_ctx.as_deref(),
            "connector.smpp.patch",
            "smpp_connector",
            cid.as_str(),
            "error",
            Some(e.to_string()),
        );
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    if let Err(e) = state.engine.reload_snapshot().await {
        record_audit(
            &state,
            audit_ctx.as_deref(),
            "connector.smpp.patch",
            "smpp_connector",
            cid.as_str(),
            "error",
            Some(e.to_string()),
        );
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    // Never log connector password in audit detail.
    let detail = if updated_fields.is_empty() {
        Some("fields=none".to_owned())
    } else {
        Some(format!("fields={}", updated_fields.join(",")))
    };
    record_audit(
        &state,
        audit_ctx.as_deref(),
        "connector.smpp.patch",
        "smpp_connector",
        cid.as_str(),
        "ok",
        detail,
    );
    ok_json(cfg.redacted())
}

/// Parses an `SmppClientConfig` JSON payload while allowing `"password"` to be omitted or null
/// (defaulting to `""` so existing stored passwords can be preserved on update) and ignoring
/// any echoed `"password_set"` field from a [`RedactedSmppClientConfig`].
fn parse_smpp_connector_payload(
    mut raw: serde_json::Value,
    path_cid: Option<&Cid>,
) -> Result<SmppClientConfig, Response> {
    let Some(obj) = raw.as_object_mut() else {
        return Err(err_resp(
            StatusCode::BAD_REQUEST,
            "SMPP connector payload must be a JSON object",
        ));
    };
    obj.remove("password_set");
    match obj.get("password") {
        None | Some(serde_json::Value::Null) => {
            obj.insert(
                "password".to_owned(),
                serde_json::Value::String(String::new()),
            );
        }
        _ => {}
    }
    if let Some(expected_cid) = path_cid {
        match obj.get("cid").and_then(|v| v.as_str()) {
            None => {
                obj.insert(
                    "cid".to_owned(),
                    serde_json::Value::String(expected_cid.to_string()),
                );
            }
            Some(body_cid) if body_cid != expected_cid.as_str() => {
                return Err(err_resp(
                    StatusCode::BAD_REQUEST,
                    format!(
                        "body cid '{body_cid}' does not match path cid '{}'",
                        expected_cid.as_str()
                    ),
                ));
            }
            Some(_) => {}
        }
    }
    serde_json::from_value::<SmppClientConfig>(raw).map_err(|e| {
        err_resp(
            StatusCode::BAD_REQUEST,
            format!("Invalid SMPP connector: {e}"),
        )
    })
}

async fn save_smpp_connector_inner(
    state: &AdminState,
    ctx: Option<&AuditContext>,
    mut cfg: SmppClientConfig,
    audit_event: &'static str,
) -> Response {
    if let Err(e) = Cid::new(cfg.cid.as_str()) {
        return err_resp(StatusCode::BAD_REQUEST, e.to_string());
    }
    if let Some(ver) = cfg.interface_version
        && let Err(e) = validate_smpp_interface_version(ver)
    {
        return err_resp(StatusCode::BAD_REQUEST, e);
    }
    // Preserve existing stored password when omitted or empty on update.
    if cfg.password.is_empty()
        && let Ok(Some(existing)) = state.engine.config_store.get_smpp_connector(&cfg.cid).await
        && !existing.password.is_empty()
    {
        cfg.password = existing.password;
    }
    if let Err(e) = state.engine.config_store.upsert_smpp_connector(&cfg).await {
        record_audit(
            state,
            ctx,
            audit_event,
            "smpp_connector",
            cfg.cid.as_str(),
            "error",
            Some(e.to_string()),
        );
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    if let Err(e) = state.engine.reload_snapshot().await {
        record_audit(
            state,
            ctx,
            audit_event,
            "smpp_connector",
            cfg.cid.as_str(),
            "error",
            Some(e.to_string()),
        );
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    record_audit(
        state,
        ctx,
        audit_event,
        "smpp_connector",
        cfg.cid.as_str(),
        "ok",
        Some(format!(
            "host={}:{} enabled={}",
            cfg.host, cfg.port, cfg.enabled
        )),
    );
    ok_json(cfg.redacted())
}

async fn upsert_smpp_connector(
    State(state): State<AdminState>,
    audit_ctx: Option<Extension<AuditContext>>,
    Json(raw): Json<serde_json::Value>,
) -> Response {
    let cfg = match parse_smpp_connector_payload(raw, None) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    save_smpp_connector_inner(&state, audit_ctx.as_deref(), cfg, "connector.smpp.upsert").await
}

async fn put_smpp_connector(
    State(state): State<AdminState>,
    audit_ctx: Option<Extension<AuditContext>>,
    Path(raw_cid): Path<String>,
    Json(raw): Json<serde_json::Value>,
) -> Response {
    let cid = match Cid::new(raw_cid) {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let cfg = match parse_smpp_connector_payload(raw, Some(&cid)) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    save_smpp_connector_inner(&state, audit_ctx.as_deref(), cfg, "connector.smpp.put").await
}

async fn set_smpp_connector_enabled(
    state: &AdminState,
    ctx: Option<&AuditContext>,
    raw_cid: String,
    enabled: bool,
) -> Response {
    let event = if enabled {
        "connector.smpp.start"
    } else {
        "connector.smpp.stop"
    };
    let cid = match Cid::new(raw_cid) {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let mut cfg = match state.engine.config_store.get_smpp_connector(&cid).await {
        Ok(Some(c)) => c,
        Ok(None) => {
            return err_resp(
                StatusCode::NOT_FOUND,
                format!("Connector '{cid}' not found"),
            );
        }
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    cfg.enabled = enabled;
    if let Err(e) = state.engine.config_store.upsert_smpp_connector(&cfg).await {
        record_audit(
            state,
            ctx,
            event,
            "smpp_connector",
            cid.as_str(),
            "error",
            Some(e.to_string()),
        );
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    if let Err(e) = state.engine.reload_snapshot().await {
        record_audit(
            state,
            ctx,
            event,
            "smpp_connector",
            cid.as_str(),
            "error",
            Some(e.to_string()),
        );
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    record_audit(
        state,
        ctx,
        event,
        "smpp_connector",
        cid.as_str(),
        "ok",
        None,
    );
    ok_json(cfg.redacted())
}

async fn start_smpp_connector(
    State(state): State<AdminState>,
    audit_ctx: Option<Extension<AuditContext>>,
    Path(cid): Path<String>,
) -> Response {
    set_smpp_connector_enabled(&state, audit_ctx.as_deref(), cid, true).await
}

async fn stop_smpp_connector(
    State(state): State<AdminState>,
    audit_ctx: Option<Extension<AuditContext>>,
    Path(cid): Path<String>,
) -> Response {
    set_smpp_connector_enabled(&state, audit_ctx.as_deref(), cid, false).await
}

async fn delete_smpp_connector(
    State(state): State<AdminState>,
    audit_ctx: Option<Extension<AuditContext>>,
    Path(raw_cid): Path<String>,
) -> Response {
    let cid = match Cid::new(raw_cid) {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    match state.engine.config_store.delete_smpp_connector(&cid).await {
        Ok(true) => {
            if let Err(e) = state.engine.reload_snapshot().await {
                record_audit(
                    &state,
                    audit_ctx.as_deref(),
                    "connector.smpp.delete",
                    "smpp_connector",
                    cid.as_str(),
                    "error",
                    Some(e.to_string()),
                );
                return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
            }
            record_audit(
                &state,
                audit_ctx.as_deref(),
                "connector.smpp.delete",
                "smpp_connector",
                cid.as_str(),
                "ok",
                None,
            );
            ok_json(serde_json::json!({ "deleted": true, "cid": cid }))
        }
        Ok(false) => err_resp(
            StatusCode::NOT_FOUND,
            format!("Connector '{cid}' not found"),
        ),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

// ── HTTP Connectors ──────────────────────────────────────────────────────────

async fn list_http_connectors(State(state): State<AdminState>) -> Response {
    match state.engine.config_store.list_http_connectors().await {
        Ok(list) => ok_json(list),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn get_http_connector(
    State(state): State<AdminState>,
    Path(raw_cid): Path<String>,
) -> Response {
    let cid = match Cid::new(raw_cid) {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    match state.engine.config_store.get_http_connector(&cid).await {
        Ok(Some(cfg)) => ok_json(cfg),
        Ok(None) => err_resp(
            StatusCode::NOT_FOUND,
            format!("HTTP connector '{cid}' not found"),
        ),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn upsert_http_connector(
    State(state): State<AdminState>,
    audit_ctx: Option<Extension<AuditContext>>,
    Json(cfg): Json<HttpConnector>,
) -> Response {
    if let Err(e) = Cid::new(cfg.cid.as_str()) {
        return err_resp(StatusCode::BAD_REQUEST, e.to_string());
    }
    if let Err(e) = state.engine.config_store.upsert_http_connector(&cfg).await {
        record_audit(
            &state,
            audit_ctx.as_deref(),
            "connector.http.upsert",
            "http_connector",
            cfg.cid.as_str(),
            "error",
            Some(e.to_string()),
        );
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    if let Err(e) = state.engine.reload_snapshot().await {
        record_audit(
            &state,
            audit_ctx.as_deref(),
            "connector.http.upsert",
            "http_connector",
            cfg.cid.as_str(),
            "error",
            Some(e.to_string()),
        );
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    record_audit(
        &state,
        audit_ctx.as_deref(),
        "connector.http.upsert",
        "http_connector",
        cfg.cid.as_str(),
        "ok",
        Some(format!("method={:?}", cfg.method)),
    );
    ok_json(cfg)
}

async fn delete_http_connector(
    State(state): State<AdminState>,
    audit_ctx: Option<Extension<AuditContext>>,
    Path(raw_cid): Path<String>,
) -> Response {
    let cid = match Cid::new(raw_cid) {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    match state.engine.config_store.delete_http_connector(&cid).await {
        Ok(true) => {
            if let Err(e) = state.engine.reload_snapshot().await {
                record_audit(
                    &state,
                    audit_ctx.as_deref(),
                    "connector.http.delete",
                    "http_connector",
                    cid.as_str(),
                    "error",
                    Some(e.to_string()),
                );
                return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
            }
            record_audit(
                &state,
                audit_ctx.as_deref(),
                "connector.http.delete",
                "http_connector",
                cid.as_str(),
                "ok",
                None,
            );
            ok_json(serde_json::json!({ "deleted": true, "cid": cid }))
        }
        Ok(false) => err_resp(
            StatusCode::NOT_FOUND,
            format!("HTTP connector '{cid}' not found"),
        ),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

// ── Filters ──────────────────────────────────────────────────────────────────

#[derive(Deserialize, Serialize)]
struct FilterInput {
    fid: String,
    filter: FilterDef,
}

async fn list_filters(State(state): State<AdminState>) -> Response {
    match state.engine.config_store.list_filters().await {
        Ok(list) => ok_json(list),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn get_filter(State(state): State<AdminState>, Path(raw_fid): Path<String>) -> Response {
    let fid = match Fid::new(raw_fid) {
        Ok(f) => f,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    match state.engine.config_store.list_filters().await {
        Ok(list) => match list.into_iter().find(|r| r.fid == fid) {
            Some(rec) => ok_json(rec),
            None => err_resp(StatusCode::NOT_FOUND, format!("Filter '{fid}' not found")),
        },
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn upsert_filter(
    State(state): State<AdminState>,
    audit_ctx: Option<Extension<AuditContext>>,
    Json(input): Json<FilterInput>,
) -> Response {
    let fid = match Fid::new(input.fid) {
        Ok(f) => f,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let payload_json = match serde_json::to_string(&input.filter) {
        Ok(j) => j,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let record = FilterRecord {
        fid,
        kind: CompactString::new("filter"),
        payload_json,
    };
    if let Err(e) = state.engine.config_store.upsert_filter(&record).await {
        record_audit(
            &state,
            audit_ctx.as_deref(),
            "filter.upsert",
            "filter",
            record.fid.as_str(),
            "error",
            Some(e.to_string()),
        );
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    if let Err(e) = state.engine.reload_snapshot().await {
        record_audit(
            &state,
            audit_ctx.as_deref(),
            "filter.upsert",
            "filter",
            record.fid.as_str(),
            "error",
            Some(e.to_string()),
        );
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    record_audit(
        &state,
        audit_ctx.as_deref(),
        "filter.upsert",
        "filter",
        record.fid.as_str(),
        "ok",
        None,
    );
    ok_json(record)
}

async fn delete_filter(
    State(state): State<AdminState>,
    audit_ctx: Option<Extension<AuditContext>>,
    Path(raw_fid): Path<String>,
) -> Response {
    let fid = match Fid::new(raw_fid) {
        Ok(f) => f,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    match state.engine.config_store.delete_filter(&fid).await {
        Ok(true) => {
            if let Err(e) = state.engine.reload_snapshot().await {
                record_audit(
                    &state,
                    audit_ctx.as_deref(),
                    "filter.delete",
                    "filter",
                    fid.as_str(),
                    "error",
                    Some(e.to_string()),
                );
                return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
            }
            record_audit(
                &state,
                audit_ctx.as_deref(),
                "filter.delete",
                "filter",
                fid.as_str(),
                "ok",
                None,
            );
            ok_json(serde_json::json!({ "deleted": true, "fid": fid }))
        }
        Ok(false) => err_resp(StatusCode::NOT_FOUND, format!("Filter '{fid}' not found")),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

// ── MT & MO Routes ───────────────────────────────────────────────────────────

async fn list_mt_routes(State(state): State<AdminState>) -> Response {
    match state.engine.config_store.list_mt_routes().await {
        Ok(recs) => {
            let routes: Vec<MtRoute> = recs
                .into_iter()
                .filter_map(|r| serde_json::from_str(&r.payload_json).ok())
                .collect();
            ok_json(routes)
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn get_mt_route(State(state): State<AdminState>, Path(order): Path<u32>) -> Response {
    match state.engine.config_store.list_mt_routes().await {
        Ok(recs) => match recs.into_iter().find(|r| r.order == order) {
            Some(rec) => match serde_json::from_str::<MtRoute>(&rec.payload_json) {
                Ok(route) => ok_json(route),
                Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
            },
            None => err_resp(StatusCode::NOT_FOUND, format!("MT route {order} not found")),
        },
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn flush_mt_routes(
    State(state): State<AdminState>,
    audit_ctx: Option<Extension<AuditContext>>,
) -> Response {
    let recs = match state.engine.config_store.list_mt_routes().await {
        Ok(r) => r,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let mut flushed = 0usize;
    for rec in recs {
        match state.engine.config_store.delete_mt_route(rec.order).await {
            Ok(true) => flushed += 1,
            Ok(false) => {}
            Err(e) => {
                record_audit(
                    &state,
                    audit_ctx.as_deref(),
                    "route.mt.flush",
                    "mt_route",
                    "*",
                    "error",
                    Some(e.to_string()),
                );
                return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
            }
        }
    }
    if let Err(e) = state.engine.reload_snapshot().await {
        record_audit(
            &state,
            audit_ctx.as_deref(),
            "route.mt.flush",
            "mt_route",
            "*",
            "error",
            Some(e.to_string()),
        );
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    record_audit(
        &state,
        audit_ctx.as_deref(),
        "route.mt.flush",
        "mt_route",
        "*",
        "ok",
        Some(format!("flushed={flushed}")),
    );
    ok_json(serde_json::json!({ "flushed": flushed }))
}

async fn upsert_mt_route(
    State(state): State<AdminState>,
    audit_ctx: Option<Extension<AuditContext>>,
    Json(route): Json<MtRoute>,
) -> Response {
    if let Err(e) = route.validate() {
        return err_resp(StatusCode::BAD_REQUEST, e.to_string());
    }
    let payload_json = match serde_json::to_string(&route) {
        Ok(j) => j,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let rec = MtRouteRecord {
        order: route.order,
        kind: CompactString::new("mt_route"),
        payload_json,
    };
    if let Err(e) = state.engine.config_store.upsert_mt_route(&rec).await {
        record_audit(
            &state,
            audit_ctx.as_deref(),
            "route.mt.upsert",
            "mt_route",
            route.order.to_string(),
            "error",
            Some(e.to_string()),
        );
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    if let Err(e) = state.engine.reload_snapshot().await {
        record_audit(
            &state,
            audit_ctx.as_deref(),
            "route.mt.upsert",
            "mt_route",
            route.order.to_string(),
            "error",
            Some(e.to_string()),
        );
        return err_resp(StatusCode::BAD_REQUEST, e.to_string());
    }
    record_audit(
        &state,
        audit_ctx.as_deref(),
        "route.mt.upsert",
        "mt_route",
        route.order.to_string(),
        "ok",
        None,
    );
    ok_json(route)
}

async fn delete_mt_route(
    State(state): State<AdminState>,
    audit_ctx: Option<Extension<AuditContext>>,
    Path(order): Path<u32>,
) -> Response {
    match state.engine.config_store.delete_mt_route(order).await {
        Ok(true) => {
            if let Err(e) = state.engine.reload_snapshot().await {
                record_audit(
                    &state,
                    audit_ctx.as_deref(),
                    "route.mt.delete",
                    "mt_route",
                    order.to_string(),
                    "error",
                    Some(e.to_string()),
                );
                return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
            }
            record_audit(
                &state,
                audit_ctx.as_deref(),
                "route.mt.delete",
                "mt_route",
                order.to_string(),
                "ok",
                None,
            );
            ok_json(serde_json::json!({ "deleted": true, "order": order }))
        }
        Ok(false) => err_resp(StatusCode::NOT_FOUND, format!("MT route {order} not found")),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn list_mo_routes(State(state): State<AdminState>) -> Response {
    match state.engine.config_store.list_mo_routes().await {
        Ok(recs) => {
            let routes: Vec<MoRoute> = recs
                .into_iter()
                .filter_map(|r| serde_json::from_str(&r.payload_json).ok())
                .collect();
            ok_json(routes)
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn get_mo_route(State(state): State<AdminState>, Path(order): Path<u32>) -> Response {
    match state.engine.config_store.list_mo_routes().await {
        Ok(recs) => match recs.into_iter().find(|r| r.order == order) {
            Some(rec) => match serde_json::from_str::<MoRoute>(&rec.payload_json) {
                Ok(route) => ok_json(route),
                Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
            },
            None => err_resp(StatusCode::NOT_FOUND, format!("MO route {order} not found")),
        },
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn flush_mo_routes(
    State(state): State<AdminState>,
    audit_ctx: Option<Extension<AuditContext>>,
) -> Response {
    let recs = match state.engine.config_store.list_mo_routes().await {
        Ok(r) => r,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let mut flushed = 0usize;
    for rec in recs {
        match state.engine.config_store.delete_mo_route(rec.order).await {
            Ok(true) => flushed += 1,
            Ok(false) => {}
            Err(e) => {
                record_audit(
                    &state,
                    audit_ctx.as_deref(),
                    "route.mo.flush",
                    "mo_route",
                    "*",
                    "error",
                    Some(e.to_string()),
                );
                return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
            }
        }
    }
    if let Err(e) = state.engine.reload_snapshot().await {
        record_audit(
            &state,
            audit_ctx.as_deref(),
            "route.mo.flush",
            "mo_route",
            "*",
            "error",
            Some(e.to_string()),
        );
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    record_audit(
        &state,
        audit_ctx.as_deref(),
        "route.mo.flush",
        "mo_route",
        "*",
        "ok",
        Some(format!("flushed={flushed}")),
    );
    ok_json(serde_json::json!({ "flushed": flushed }))
}

async fn upsert_mo_route(
    State(state): State<AdminState>,
    audit_ctx: Option<Extension<AuditContext>>,
    Json(route): Json<MoRoute>,
) -> Response {
    if let Err(e) = route.validate() {
        return err_resp(StatusCode::BAD_REQUEST, e.to_string());
    }
    let payload_json = match serde_json::to_string(&route) {
        Ok(j) => j,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let rec = MoRouteRecord {
        order: route.order,
        kind: CompactString::new("mo_route"),
        payload_json,
    };
    if let Err(e) = state.engine.config_store.upsert_mo_route(&rec).await {
        record_audit(
            &state,
            audit_ctx.as_deref(),
            "route.mo.upsert",
            "mo_route",
            route.order.to_string(),
            "error",
            Some(e.to_string()),
        );
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    if let Err(e) = state.engine.reload_snapshot().await {
        record_audit(
            &state,
            audit_ctx.as_deref(),
            "route.mo.upsert",
            "mo_route",
            route.order.to_string(),
            "error",
            Some(e.to_string()),
        );
        return err_resp(StatusCode::BAD_REQUEST, e.to_string());
    }
    record_audit(
        &state,
        audit_ctx.as_deref(),
        "route.mo.upsert",
        "mo_route",
        route.order.to_string(),
        "ok",
        None,
    );
    ok_json(route)
}

async fn delete_mo_route(
    State(state): State<AdminState>,
    audit_ctx: Option<Extension<AuditContext>>,
    Path(order): Path<u32>,
) -> Response {
    match state.engine.config_store.delete_mo_route(order).await {
        Ok(true) => {
            if let Err(e) = state.engine.reload_snapshot().await {
                record_audit(
                    &state,
                    audit_ctx.as_deref(),
                    "route.mo.delete",
                    "mo_route",
                    order.to_string(),
                    "error",
                    Some(e.to_string()),
                );
                return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
            }
            record_audit(
                &state,
                audit_ctx.as_deref(),
                "route.mo.delete",
                "mo_route",
                order.to_string(),
                "ok",
                None,
            );
            ok_json(serde_json::json!({ "deleted": true, "order": order }))
        }
        Ok(false) => err_resp(StatusCode::NOT_FOUND, format!("MO route {order} not found")),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

// ── Interceptors ─────────────────────────────────────────────────────────────

async fn list_interceptors_dir(state: &AdminState, dir: InterceptorDirection) -> Response {
    match state.engine.config_store.list_interceptors(dir).await {
        Ok(recs) => {
            let rules: Vec<InterceptorRule> = recs
                .into_iter()
                .filter_map(|r| serde_json::from_str(&r.payload_json).ok())
                .collect();
            ok_json(rules)
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn upsert_interceptor_dir(
    state: &AdminState,
    ctx: Option<&AuditContext>,
    dir: InterceptorDirection,
    rule: InterceptorRule,
) -> Response {
    let (event, res_type) = match dir {
        InterceptorDirection::Mt => ("interceptor.mt.upsert", "mt_interceptor"),
        InterceptorDirection::Mo => ("interceptor.mo.upsert", "mo_interceptor"),
    };
    if let Err(e) = rule.validate() {
        return err_resp(StatusCode::BAD_REQUEST, e.to_string());
    }
    let payload_json = match serde_json::to_string(&rule) {
        Ok(j) => j,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let rec = InterceptorRecord {
        order: rule.order,
        direction: dir,
        kind: CompactString::new("webhook"),
        payload_json,
    };
    if let Err(e) = state.engine.config_store.upsert_interceptor(&rec).await {
        record_audit(
            state,
            ctx,
            event,
            res_type,
            rule.order.to_string(),
            "error",
            Some(e.to_string()),
        );
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    if let Err(e) = state.engine.reload_snapshot().await {
        record_audit(
            state,
            ctx,
            event,
            res_type,
            rule.order.to_string(),
            "error",
            Some(e.to_string()),
        );
        return err_resp(StatusCode::BAD_REQUEST, e.to_string());
    }
    record_audit(
        state,
        ctx,
        event,
        res_type,
        rule.order.to_string(),
        "ok",
        None,
    );
    ok_json(rule)
}

async fn delete_interceptor_dir(
    state: &AdminState,
    ctx: Option<&AuditContext>,
    dir: InterceptorDirection,
    order: u32,
) -> Response {
    let (event, res_type) = match dir {
        InterceptorDirection::Mt => ("interceptor.mt.delete", "mt_interceptor"),
        InterceptorDirection::Mo => ("interceptor.mo.delete", "mo_interceptor"),
    };
    match state
        .engine
        .config_store
        .delete_interceptor(dir, order)
        .await
    {
        Ok(true) => {
            if let Err(e) = state.engine.reload_snapshot().await {
                record_audit(
                    state,
                    ctx,
                    event,
                    res_type,
                    order.to_string(),
                    "error",
                    Some(e.to_string()),
                );
                return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
            }
            record_audit(state, ctx, event, res_type, order.to_string(), "ok", None);
            ok_json(serde_json::json!({ "deleted": true, "order": order }))
        }
        Ok(false) => err_resp(
            StatusCode::NOT_FOUND,
            format!("Interceptor {order} not found"),
        ),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn list_mt_interceptors(State(state): State<AdminState>) -> Response {
    list_interceptors_dir(&state, InterceptorDirection::Mt).await
}

async fn upsert_mt_interceptor(
    State(state): State<AdminState>,
    audit_ctx: Option<Extension<AuditContext>>,
    Json(rule): Json<InterceptorRule>,
) -> Response {
    upsert_interceptor_dir(&state, audit_ctx.as_deref(), InterceptorDirection::Mt, rule).await
}

async fn delete_mt_interceptor(
    State(state): State<AdminState>,
    audit_ctx: Option<Extension<AuditContext>>,
    Path(order): Path<u32>,
) -> Response {
    delete_interceptor_dir(
        &state,
        audit_ctx.as_deref(),
        InterceptorDirection::Mt,
        order,
    )
    .await
}

async fn list_mo_interceptors(State(state): State<AdminState>) -> Response {
    list_interceptors_dir(&state, InterceptorDirection::Mo).await
}

async fn upsert_mo_interceptor(
    State(state): State<AdminState>,
    audit_ctx: Option<Extension<AuditContext>>,
    Json(rule): Json<InterceptorRule>,
) -> Response {
    upsert_interceptor_dir(&state, audit_ctx.as_deref(), InterceptorDirection::Mo, rule).await
}

async fn delete_mo_interceptor(
    State(state): State<AdminState>,
    audit_ctx: Option<Extension<AuditContext>>,
    Path(order): Path<u32>,
) -> Response {
    delete_interceptor_dir(
        &state,
        audit_ctx.as_deref(),
        InterceptorDirection::Mo,
        order,
    )
    .await
}

// ── Audit Log ────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct AuditListQuery {
    limit: Option<usize>,
}

async fn list_audit_events(
    State(state): State<AdminState>,
    Query(query): Query<AuditListQuery>,
) -> Response {
    let limit = query.limit.unwrap_or(100).clamp(1, 1000);
    ok_json(state.engine.audit.recent(limit))
}

// ── Stats ────────────────────────────────────────────────────────────────────

#[derive(Serialize)]
struct UserStatsResponse {
    uid: Uid,
    gid: Gid,
    username: CompactString,
    enabled: bool,
    quotas: MtQuotas,
    #[serde(flatten)]
    smpps: UserSmppStatsSnapshot,
}

fn build_connector_stats_summary(
    state: &AdminState,
    cid: &Cid,
    include_sessions: bool,
) -> serde_json::Value {
    let stats_list = state.engine.connectors.connector_stats(cid);
    let mut submit_req = 0u64;
    let mut submit_ok = 0u64;
    let mut submit_err = 0u64;
    let mut deliver = 0u64;
    let mut data_sm = 0u64;
    let mut bound = 0u64;
    let mut disconnected = 0u64;
    let mut in_flight = 0u64;
    let mut effective_window = 0u64;
    let mut elink = 0u64;
    let mut throttled = 0u64;
    let mut timeout = 0u64;
    let mut last_activity_unix = 0u64;
    let mut created_at_unix = 0u64;

    let mut sessions = Vec::new();
    for (idx, st) in stats_list.iter().enumerate() {
        let s_submit_req = st.submit_sm_request_count.load(Ordering::Relaxed);
        let s_submit_ok = st.submit_sm_count.load(Ordering::Relaxed);
        let s_submit_err = st.submit_sm_error_count.load(Ordering::Relaxed);
        let s_deliver = st.deliver_sm_count.load(Ordering::Relaxed);
        let s_data_sm = st.data_sm_count.load(Ordering::Relaxed);
        let s_bound = st.bound_count.load(Ordering::Relaxed);
        let s_disconnected = st.disconnected_count.load(Ordering::Relaxed);
        let s_in_flight = st.in_flight.load(Ordering::Relaxed);
        let s_effective_window = st.effective_window.load(Ordering::Relaxed);
        let s_elink = st.elink_count.load(Ordering::Relaxed);
        let s_throttled = st.throttled_error_count.load(Ordering::Relaxed);
        let s_timeout = st.timeout_count.load(Ordering::Relaxed);
        let s_last_act = st.last_activity_unix.load(Ordering::Relaxed);
        let s_created = st.created_at_unix;

        submit_req += s_submit_req;
        submit_ok += s_submit_ok;
        submit_err += s_submit_err;
        deliver += s_deliver;
        data_sm += s_data_sm;
        bound += s_bound;
        disconnected += s_disconnected;
        in_flight += s_in_flight;
        effective_window += s_effective_window;
        elink += s_elink;
        throttled += s_throttled;
        timeout += s_timeout;
        if s_last_act > last_activity_unix {
            last_activity_unix = s_last_act;
        }
        if s_created > 0 && (created_at_unix == 0 || s_created < created_at_unix) {
            created_at_unix = s_created;
        }

        if include_sessions {
            sessions.push(serde_json::json!({
                "slot": idx,
                "state": format!("{:?}", st.state()),
                "is_bound": st.state().is_bound(),
                "bound_count": s_bound,
                "disconnected_count": s_disconnected,
                "submit_sm_request_count": s_submit_req,
                "submit_sm_count": s_submit_ok,
                "submit_sm_error_count": s_submit_err,
                "deliver_sm_count": s_deliver,
                "data_sm_count": s_data_sm,
                "elink_count": s_elink,
                "throttled_error_count": s_throttled,
                "timeout_count": s_timeout,
                "in_flight": s_in_flight,
                "effective_window": s_effective_window,
                "last_activity_unix": s_last_act,
                "created_at_unix": s_created,
            }));
        }
    }

    let mut obj = serde_json::json!({
        "is_bound": state.engine.connectors.is_bound(cid),
        "binds": stats_list.len(),
        "bound_count": bound,
        "disconnected_count": disconnected,
        "submit_sm_request_count": submit_req,
        "submit_sm_count": submit_ok,
        "submit_sm_error_count": submit_err,
        "deliver_sm_count": deliver,
        "data_sm_count": data_sm,
        "elink_count": elink,
        "throttled_error_count": throttled,
        "timeout_count": timeout,
        "in_flight": in_flight,
        "effective_window": effective_window,
        "last_activity_unix": last_activity_unix,
        "created_at_unix": created_at_unix,
    });
    if include_sessions && let Some(map) = obj.as_object_mut() {
        map.insert("cid".to_owned(), serde_json::json!(cid));
        map.insert("sessions".to_owned(), serde_json::Value::Array(sessions));
    }
    obj
}

async fn get_stats(State(state): State<AdminState>) -> Response {
    let hs = &state.engine.http_stats;
    let http_json = serde_json::json!({
        "request_count": hs.request_count.load(Ordering::Relaxed),
        "send_count": hs.send_count.load(Ordering::Relaxed),
        "send_success_count": hs.send_success_count.load(Ordering::Relaxed),
        "send_error_count": hs.send_error_count.load(Ordering::Relaxed),
        "rate_count": hs.rate_count.load(Ordering::Relaxed),
        "balance_count": hs.balance_count.load(Ordering::Relaxed),
        "auth_error_count": hs.auth_error_count.load(Ordering::Relaxed),
        "throughput_error_count": hs.throughput_error_count.load(Ordering::Relaxed),
        "route_error_count": hs.route_error_count.load(Ordering::Relaxed),
        "charging_error_count": state.extra_stats.charging_error_count.load(Ordering::Relaxed),
        "interceptor_error_count": state.extra_stats.interceptor_error_count.load(Ordering::Relaxed),
        "server_error_count": hs.server_error_count.load(Ordering::Relaxed),
    });

    let smpps_json = state.engine.smpp_stats.snapshot();

    let snapshot = state.engine.snapshots.load_full();
    let mut connectors = serde_json::Map::new();
    for cid in snapshot.smpp_connectors.keys() {
        connectors.insert(
            cid.to_string(),
            build_connector_stats_summary(&state, cid, false),
        );
    }

    ok_json(serde_json::json!({
        "snapshot_version": snapshot.version,
        "http": http_json,
        "smpps": smpps_json,
        "smpp_connectors": connectors,
    }))
}

async fn reload_tls_certs(
    State(state): State<AdminState>,
    audit_ctx: Option<Extension<AuditContext>>,
) -> Response {
    let summary = match state.tls_reload_registry.clone() {
        Some(registry) => match tokio::task::spawn_blocking(move || registry.reload_all()).await {
            Ok(summary) => summary,
            Err(err) => {
                record_audit(
                    &state,
                    audit_ctx.as_deref(),
                    "tls.reload",
                    "tls",
                    "all",
                    "error",
                    Some(format!("join_error={err}")),
                );
                return err_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("TLS reload task failed: {err}"),
                );
            }
        },
        None => TlsReloadSummary::from_results(Vec::new()),
    };

    let outcome = if summary.failed == 0 { "ok" } else { "error" };
    let detail = Some(format!(
        "total={} reloaded={} failed={}",
        summary.total, summary.reloaded, summary.failed
    ));
    record_audit(
        &state,
        audit_ctx.as_deref(),
        "tls.reload",
        "tls",
        "all",
        outcome,
        detail,
    );

    let status = if summary.failed == 0 {
        StatusCode::OK
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    };
    (status, Json(summary)).into_response()
}

async fn get_users_stats(State(state): State<AdminState>) -> Response {
    let users = match state.engine.config_store.list_users().await {
        Ok(list) => list,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    let mut smpp_by_sys: HashMap<String, UserSmppStatsSnapshot> = state
        .engine
        .smpp_registry
        .all_user_stats_snapshots()
        .into_iter()
        .map(|s| (s.system_id.clone(), s))
        .collect();

    let views: Vec<UserStatsResponse> = users
        .into_iter()
        .map(|user| {
            let quotas = state
                .engine
                .ledger
                .get_quotas(&user.uid)
                .unwrap_or(user.mt.quotas);
            let smpps = smpp_by_sys
                .remove(user.username.as_str())
                .unwrap_or_else(|| UserSmppStatsSnapshot::empty(user.username.as_str()));
            UserStatsResponse {
                uid: user.uid,
                gid: user.gid,
                username: user.username,
                enabled: user.enabled,
                quotas,
                smpps,
            }
        })
        .collect();

    ok_json(views)
}

async fn get_user_stats(State(state): State<AdminState>, Path(raw_uid): Path<String>) -> Response {
    let uid = match Uid::new(raw_uid) {
        Ok(u) => u,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let user = match state.engine.config_store.get_user(&uid).await {
        Ok(Some(u)) => u,
        Ok(None) => return err_resp(StatusCode::NOT_FOUND, format!("User '{uid}' not found")),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let quotas = state
        .engine
        .ledger
        .get_quotas(&user.uid)
        .unwrap_or(user.mt.quotas);
    let smpps = state
        .engine
        .smpp_registry
        .user_stats_snapshot(user.username.as_str())
        .unwrap_or_else(|| UserSmppStatsSnapshot::empty(user.username.as_str()));

    ok_json(UserStatsResponse {
        uid: user.uid,
        gid: user.gid,
        username: user.username,
        enabled: user.enabled,
        quotas,
        smpps,
    })
}

async fn get_connector_stats(
    State(state): State<AdminState>,
    Path(raw_cid): Path<String>,
) -> Response {
    let cid = match Cid::new(raw_cid) {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let cfg = match state.engine.config_store.get_smpp_connector(&cid).await {
        Ok(Some(c)) => c,
        Ok(None) => {
            return err_resp(
                StatusCode::NOT_FOUND,
                format!("Connector '{cid}' not found"),
            );
        }
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let mut summary = build_connector_stats_summary(&state, &cid, true);
    if let Some(map) = summary.as_object_mut() {
        map.insert("enabled".to_owned(), serde_json::json!(cfg.enabled));
    }
    ok_json(summary)
}

async fn get_smpps_stats(State(state): State<AdminState>) -> Response {
    ok_json(state.engine.smpp_stats.snapshot())
}

// ── Cluster Info ─────────────────────────────────────────────────────────────

#[derive(Serialize)]
struct OwnedSlotView {
    cid: Cid,
    slot: u16,
}

#[derive(Serialize)]
struct ClusterInfoResponse {
    mode: &'static str,
    node_id: String,
    snapshot_version: u64,
    owned_slots: Vec<OwnedSlotView>,
}

async fn get_cluster_info(State(state): State<AdminState>) -> Response {
    let snapshot = state.engine.snapshots.load_full();
    let mode = if state.engine.cluster_mode {
        "cluster"
    } else {
        "standalone"
    };
    let (node_id, owned_slots) = match &state.engine.lease_controller {
        Some(ctrl) => {
            let mut slots = ctrl.owned_slots().await;
            slots.sort();
            let views = slots
                .into_iter()
                .map(|(cid, slot)| OwnedSlotView { cid, slot })
                .collect();
            (ctrl.node_id().to_owned(), views)
        }
        None => ("standalone".to_owned(), Vec::new()),
    };

    ok_json(ClusterInfoResponse {
        mode,
        node_id,
        snapshot_version: snapshot.version,
        owned_slots,
    })
}

// ── Dead-Letter Queue (DLQ) ──────────────────────────────────────────────────

#[derive(Deserialize)]
struct DlqListQuery {
    cid: Option<String>,
    limit: Option<usize>,
}

#[derive(Deserialize)]
struct DlqPurgeQuery {
    cid: Option<String>,
}

#[derive(Deserialize)]
struct DlqReplayQuery {
    #[serde(default)]
    complimentary: bool,
}

async fn list_dlq(State(state): State<AdminState>, Query(query): Query<DlqListQuery>) -> Response {
    let cid = match query
        .cid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => match Cid::new(raw) {
            Ok(c) => Some(c),
            Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
        },
        None => None,
    };
    let limit = query.limit.unwrap_or(100).clamp(1, 1000);
    match state.engine.list_dlq(cid.as_ref(), limit).await {
        Ok(entries) => ok_json(entries),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn replay_dlq(
    State(state): State<AdminState>,
    audit_ctx: Option<Extension<AuditContext>>,
    Path(id): Path<String>,
    Query(query): Query<DlqReplayQuery>,
) -> Response {
    match state
        .engine
        .replay_dlq_with_options(&id, query.complimentary)
        .await
    {
        Ok(true) => {
            let detail = query.complimentary.then(|| "complimentary=true".to_owned());
            record_audit(
                &state,
                audit_ctx.as_deref(),
                "dlq.replay",
                "dlq",
                id.as_str(),
                "ok",
                detail,
            );
            ok_json(serde_json::json!({
                "replayed": true,
                "id": id,
                "complimentary": query.complimentary,
            }))
        }
        Ok(false) => err_resp(StatusCode::NOT_FOUND, format!("DLQ entry '{id}' not found")),
        Err(e @ GatewayError::Charging(_)) => {
            record_audit(
                &state,
                audit_ctx.as_deref(),
                "dlq.replay",
                "dlq",
                id.as_str(),
                "error",
                Some(e.to_string()),
            );
            err_resp(StatusCode::PAYMENT_REQUIRED, e.to_string())
        }
        Err(e) => {
            record_audit(
                &state,
                audit_ctx.as_deref(),
                "dlq.replay",
                "dlq",
                id.as_str(),
                "error",
                Some(e.to_string()),
            );
            err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
        }
    }
}

async fn purge_dlq(
    State(state): State<AdminState>,
    audit_ctx: Option<Extension<AuditContext>>,
    Query(query): Query<DlqPurgeQuery>,
) -> Response {
    let cid = match query
        .cid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => match Cid::new(raw) {
            Ok(c) => Some(c),
            Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
        },
        None => None,
    };
    let resource_id = cid
        .as_ref()
        .map(ToString::to_string)
        .unwrap_or_else(|| "*".to_owned());
    match state.engine.purge_dlq(cid.as_ref()).await {
        Ok(count) => {
            record_audit(
                &state,
                audit_ctx.as_deref(),
                "dlq.purge",
                "dlq",
                resource_id,
                "ok",
                Some(format!("purged={count}")),
            );
            ok_json(serde_json::json!({ "purged": count, "cid": cid }))
        }
        Err(e) => {
            record_audit(
                &state,
                audit_ctx.as_deref(),
                "dlq.purge",
                "dlq",
                resource_id,
                "error",
                Some(e.to_string()),
            );
            err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
        }
    }
}

// ── Dry-Run Route Tester ─────────────────────────────────────────────────────

fn default_mt_direction() -> String {
    "mt".to_owned()
}

#[derive(Deserialize)]
struct RouteTestInput {
    #[serde(default = "default_mt_direction")]
    direction: String,
    username: Option<String>,
    uid: Option<String>,
    gid: Option<String>,
    cid: Option<String>,
    #[serde(default)]
    source_addr: String,
    #[serde(default)]
    destination_addr: String,
    #[serde(default)]
    content: String,
    #[serde(default)]
    data_coding: u8,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    user_submit_sm_count: Option<u64>,
    #[serde(default)]
    user_balance_micros: Option<i64>,
}

#[derive(Serialize)]
struct RouteTestWeightEntry {
    connector: String,
    weight: u32,
    configured_percent: f64,
    available: bool,
    effective_percent: f64,
}

#[derive(Serialize)]
struct RouteTestResponse {
    direction: &'static str,
    matched: bool,
    order: Option<u32>,
    kind: Option<&'static str>,
    connector: Option<String>,
    connectors: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    weights: Vec<RouteTestWeightEntry>,
    rate_micros: i64,
    rate: f64,
    filters: Vec<String>,
}

fn build_weight_summary<T>(
    targets: &[WeightedTarget<T>],
    format_connector: impl Fn(&T) -> String,
    is_available: impl Fn(&T) -> bool,
) -> Vec<RouteTestWeightEntry> {
    let configured_total: u64 = targets.iter().map(|t| u64::from(t.weight)).sum();
    let availability: Vec<bool> = targets.iter().map(|t| is_available(&t.connector)).collect();
    let effective_total: u64 = targets
        .iter()
        .zip(availability.iter())
        .filter_map(|(t, &avail)| (avail && t.weight > 0).then_some(u64::from(t.weight)))
        .sum();

    targets
        .iter()
        .zip(availability)
        .map(|(t, available)| {
            let configured_percent = weight_share_percent(t.weight, configured_total);
            let effective_percent = if available && t.weight > 0 {
                weight_share_percent(t.weight, effective_total)
            } else {
                0.0
            };
            RouteTestWeightEntry {
                connector: format_connector(&t.connector),
                weight: t.weight,
                configured_percent,
                available,
                effective_percent,
            }
        })
        .collect()
}

fn format_mo_connector_ref(r: &MoConnectorRef) -> String {
    match r {
        MoConnectorRef::Http(cid) => format!("http:{cid}"),
        MoConnectorRef::Smpps(sys_id) => format!("smpps:{sys_id}"),
    }
}

fn format_filter_def(f: &FilterDef) -> String {
    match f {
        FilterDef::Transparent => "Transparent".to_owned(),
        FilterDef::Connector(cid) => format!("Connector({cid})"),
        FilterDef::User(uid) => format!("User({uid})"),
        FilterDef::Group(gid) => format!("Group({gid})"),
        FilterDef::SourceAddr(pat) => format!("SourceAddr({pat})"),
        FilterDef::DestinationAddr(pat) => format!("DestinationAddr({pat})"),
        FilterDef::ShortMessage(pat) => format!("ShortMessage({pat})"),
        FilterDef::DateInterval { start, end } => format!("DateInterval({start}..={end})"),
        FilterDef::TimeInterval { start, end } => format!("TimeInterval({start}..={end})"),
        FilterDef::Tag(tag) => format!("Tag({tag})"),
        FilterDef::Not(inner) => format!("Not({})", format_filter_def(inner)),
        FilterDef::Any(list) => {
            let inner: Vec<String> = list.iter().map(format_filter_def).collect();
            format!("Any({})", inner.join(", "))
        }
        FilterDef::PrefixList(prefixes) => {
            let inner: Vec<&str> = prefixes.iter().map(CompactString::as_str).collect();
            format!("PrefixList({})", inner.join(", "))
        }
        FilterDef::Length { min, max } => format!("Length({min:?}..={max:?})"),
        FilterDef::DataCoding(dcs) => format!("DataCoding({dcs:?})"),
        FilterDef::Tlv { tag, value_hex } => match value_hex {
            Some(hex) => format!("Tlv(0x{tag:04x}={hex})"),
            None => format!("Tlv(0x{tag:04x})"),
        },
        FilterDef::QuotaThreshold {
            submit_sm_count_lte,
            balance_micros_lte,
        } => {
            let mut parts = Vec::new();
            if let Some(c) = submit_sm_count_lte {
                parts.push(format!("submit_sm_count<={c}"));
            }
            if let Some(b) = balance_micros_lte {
                parts.push(format!("balance_micros<={b}"));
            }
            format!("QuotaThreshold({})", parts.join(", "))
        }
    }
}

async fn test_route(
    State(state): State<AdminState>,
    Json(input): Json<RouteTestInput>,
) -> Response {
    let dir_str = input.direction.trim().to_ascii_lowercase();
    let direction: &'static str = match dir_str.as_str() {
        "" | "mt" => "mt",
        "mo" => "mo",
        other => {
            return err_resp(
                StatusCode::BAD_REQUEST,
                format!("Invalid direction '{other}': expected 'mt' or 'mo'"),
            );
        }
    };

    let snapshot = state.engine.snapshots.load_full();

    let mut uid: Option<Uid> = None;
    let mut gid: Option<Gid> = None;

    if let Some(uname) = input
        .username
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && let Some(user) = snapshot.user_by_username(uname)
    {
        uid = Some(user.uid.clone());
        gid = Some(user.gid.clone());
    }

    if let Some(raw_uid) = input
        .uid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        match Uid::new(raw_uid) {
            Ok(parsed) => {
                if gid.is_none()
                    && let Some(user) = snapshot.users_by_uid.get(&parsed)
                {
                    gid = Some(user.gid.clone());
                }
                uid = Some(parsed);
            }
            Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
        }
    }

    if let Some(raw_gid) = input
        .gid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        match Gid::new(raw_gid) {
            Ok(parsed) => gid = Some(parsed),
            Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
        }
    }

    let cid = match input
        .cid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw_cid) => match Cid::new(raw_cid) {
            Ok(parsed) => Some(parsed),
            Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
        },
        None => None,
    };

    let live_quotas = uid.as_ref().and_then(|u| {
        state.engine.ledger.get_quotas(u).or_else(|| {
            snapshot
                .users_by_uid
                .get(u)
                .map(|usr| usr.mt.quotas.clone())
        })
    });
    let user_balance_micros = input.user_balance_micros.or_else(|| {
        live_quotas
            .as_ref()
            .and_then(|q| q.balance.map(|m| m.micros()))
    });
    let user_submit_sm_count = input
        .user_submit_sm_count
        .or_else(|| live_quotas.as_ref().and_then(|q| q.submit_sm_count));

    let tags: Vec<CompactString> = input.tags.into_iter().map(CompactString::from).collect();
    let ctx = FilterContext {
        uid: uid.as_ref(),
        gid: gid.as_ref(),
        cid: cid.as_ref(),
        source_addr: input.source_addr.as_str(),
        destination_addr: input.destination_addr.as_str(),
        short_message: input.content.as_bytes(),
        data_coding: input.data_coding,
        tags: tags.as_slice(),
        custom_tlvs: &[],
        datetime: Utc::now(),
        user_balance_micros,
        user_submit_sm_count,
    };

    if direction == "mt" {
        if let Some(route) = snapshot.mt_routes.resolve(&ctx) {
            let (kind, connectors, weights) = match &route.kind {
                MtRouteKind::Default(c) => ("Default", vec![c.to_string()], Vec::new()),
                MtRouteKind::Static(c) => ("Static", vec![c.to_string()], Vec::new()),
                MtRouteKind::RandomRoundrobin(cs) => (
                    "RandomRoundrobin",
                    cs.iter().map(ToString::to_string).collect(),
                    Vec::new(),
                ),
                MtRouteKind::Failover(cs) => (
                    "Failover",
                    cs.iter().map(ToString::to_string).collect(),
                    Vec::new(),
                ),
                MtRouteKind::Weighted(targets) => (
                    "Weighted",
                    targets.iter().map(|t| t.connector.to_string()).collect(),
                    build_weight_summary(targets, ToString::to_string, |c| {
                        state.engine.connectors.is_bound(c)
                    }),
                ),
            };
            let selected = select_mt_connector(route, |c| state.engine.connectors.is_bound(c))
                .map(|c| c.to_string())
                .or_else(|| {
                    weights
                        .iter()
                        .find(|w| w.weight > 0)
                        .map(|w| w.connector.clone())
                })
                .or_else(|| connectors.first().cloned());
            let filters = route.filters.iter().map(format_filter_def).collect();
            return ok_json(RouteTestResponse {
                direction: "mt",
                matched: true,
                order: Some(route.order),
                kind: Some(kind),
                connector: selected,
                connectors,
                weights,
                rate_micros: route.rate.micros(),
                rate: route.rate.to_f64(),
                filters,
            });
        }
    } else if let Some(route) = snapshot.mo_routes.resolve(&ctx) {
        let mo_available = |c: &MoConnectorRef| match c {
            MoConnectorRef::Http(cid) => snapshot.http_connectors.contains_key(cid),
            MoConnectorRef::Smpps(sys_id) => {
                state
                    .engine
                    .smpp_registry
                    .active_bind_count(sys_id.as_str())
                    > 0
            }
        };
        let (kind, connectors, weights) = match &route.kind {
            MoRouteKind::Default(c) => ("Default", vec![format_mo_connector_ref(c)], Vec::new()),
            MoRouteKind::Static(c) => ("Static", vec![format_mo_connector_ref(c)], Vec::new()),
            MoRouteKind::RandomRoundrobin(cs) => (
                "RandomRoundrobin",
                cs.iter().map(format_mo_connector_ref).collect(),
                Vec::new(),
            ),
            MoRouteKind::Failover(cs) => (
                "Failover",
                cs.iter().map(format_mo_connector_ref).collect(),
                Vec::new(),
            ),
            MoRouteKind::Weighted(targets) => (
                "Weighted",
                targets
                    .iter()
                    .map(|t| format_mo_connector_ref(&t.connector))
                    .collect(),
                build_weight_summary(targets, format_mo_connector_ref, mo_available),
            ),
        };
        let selected = select_mo_connector(route, mo_available)
            .map(|c| format_mo_connector_ref(&c))
            .or_else(|| {
                weights
                    .iter()
                    .find(|w| w.weight > 0)
                    .map(|w| w.connector.clone())
            })
            .or_else(|| connectors.first().cloned());
        let filters = route.filters.iter().map(format_filter_def).collect();
        return ok_json(RouteTestResponse {
            direction: "mo",
            matched: true,
            order: Some(route.order),
            kind: Some(kind),
            connector: selected,
            connectors,
            weights,
            rate_micros: 0,
            rate: 0.0,
            filters,
        });
    }

    ok_json(RouteTestResponse {
        direction,
        matched: false,
        order: None,
        kind: None,
        connector: None,
        connectors: Vec::new(),
        weights: Vec::new(),
        rate_micros: 0,
        rate: 0.0,
        filters: Vec::new(),
    })
}

// ── API Keys ─────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct CreateApiKeyInput {
    uid: String,
    name: String,
    #[serde(default)]
    scopes: Vec<String>,
    expires_at: Option<i64>,
}

#[derive(Deserialize)]
struct ApiKeyListQuery {
    uid: Option<String>,
}

/// Redacted view of [`ApiKeyRecord`] that deliberately omits `key_hash`.
#[derive(Debug, Clone, Serialize)]
struct RedactedApiKeyRecord {
    key_id: String,
    key_prefix: String,
    uid: Uid,
    name: String,
    scopes: Vec<String>,
    created_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    revoked_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_used_at: Option<i64>,
}

impl From<ApiKeyRecord> for RedactedApiKeyRecord {
    fn from(rec: ApiKeyRecord) -> Self {
        Self {
            key_id: rec.key_id,
            key_prefix: rec.key_prefix,
            uid: rec.uid,
            name: rec.name,
            scopes: rec.scopes,
            created_at: rec.created_at,
            expires_at: rec.expires_at,
            revoked_at: rec.revoked_at,
            last_used_at: rec.last_used_at,
        }
    }
}

#[derive(Serialize)]
struct CreateApiKeyResponse {
    key: RedactedApiKeyRecord,
    token: String,
}

async fn create_api_key(
    State(state): State<AdminState>,
    audit_ctx: Option<Extension<AuditContext>>,
    Json(input): Json<CreateApiKeyInput>,
) -> Response {
    let uid = match Uid::new(input.uid) {
        Ok(u) => u,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };

    match state
        .engine
        .create_api_key(&uid, input.name, input.scopes, input.expires_at)
        .await
    {
        Ok((record, token)) => {
            let key_id = record.key_id.clone();
            let detail = format!("uid={} prefix={}", record.uid, record.key_prefix);
            record_audit(
                &state,
                audit_ctx.as_deref(),
                "api_key.create",
                "api_key",
                key_id,
                "ok",
                Some(detail),
            );
            (
                StatusCode::CREATED,
                Json(CreateApiKeyResponse {
                    key: RedactedApiKeyRecord::from(record),
                    token,
                }),
            )
                .into_response()
        }
        Err(err) => {
            let status = match &err {
                GatewayError::Validation(_) => StatusCode::BAD_REQUEST,
                other => other.http_status(),
            };
            record_audit(
                &state,
                audit_ctx.as_deref(),
                "api_key.create",
                "api_key",
                uid.as_str(),
                "error",
                Some(err.to_string()),
            );
            err_resp(status, err.to_string())
        }
    }
}

async fn list_api_keys(
    State(state): State<AdminState>,
    Query(query): Query<ApiKeyListQuery>,
) -> Response {
    let uid = match query
        .uid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => match Uid::new(raw) {
            Ok(u) => Some(u),
            Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
        },
        None => None,
    };

    match state.engine.list_api_keys(uid.as_ref()).await {
        Ok(records) => {
            let redacted: Vec<RedactedApiKeyRecord> = records
                .into_iter()
                .map(RedactedApiKeyRecord::from)
                .collect();
            ok_json(redacted)
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn revoke_api_key(
    State(state): State<AdminState>,
    audit_ctx: Option<Extension<AuditContext>>,
    Path(id): Path<String>,
) -> Response {
    match state.engine.revoke_api_key(&id).await {
        Ok(true) => {
            record_audit(
                &state,
                audit_ctx.as_deref(),
                "api_key.revoke",
                "api_key",
                id.as_str(),
                "ok",
                None,
            );
            ok_json(serde_json::json!({ "revoked": true, "key_id": id }))
        }
        Ok(false) => err_resp(
            StatusCode::NOT_FOUND,
            format!("API key '{id}' not found or already revoked"),
        ),
        Err(e) => {
            record_audit(
                &state,
                audit_ctx.as_deref(),
                "api_key.revoke",
                "api_key",
                id.as_str(),
                "error",
                Some(e.to_string()),
            );
            err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admin_auth_rate_limiter_blocks_and_prunes() {
        let limiter = AdminAuthRateLimiter::new(2);
        let ip_a: IpAddr = "203.0.113.10".parse().unwrap();
        let ip_b: IpAddr = "203.0.113.11".parse().unwrap();

        assert!(limiter.record_failure(ip_a).is_none());
        assert!(limiter.record_failure(ip_a).is_none());
        assert!(limiter.record_failure(ip_a).is_some());
        assert!(limiter.retry_after_secs(ip_a).is_some());

        // Independent IP is unaffected.
        assert!(limiter.retry_after_secs(ip_b).is_none());
        assert!(limiter.record_failure(ip_b).is_none());
        assert!(limiter.tracked_ips() >= 2);

        limiter.prune();
        assert!(limiter.tracked_ips() <= 2);
    }
}
