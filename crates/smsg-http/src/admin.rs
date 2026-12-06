use axum::Router;
use axum::extract::{ConnectInfo, Extension, Path, Query, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{delete, get, post};
use chrono::Utc;
use compact_str::CompactString;
use serde::{Deserialize, Serialize};
use smsg_core::{
    Cid, Fid, Gid, Group, HttpConnector, MoConnectorRef, MtCredential, PasswordHash,
    SmppClientConfig, SmppsCredential, Uid, User, validate_username,
};
use smsg_engine::{AuditEvent, GatewayEngine};
use smsg_router::{
    FilterContext, FilterDef, InterceptorRule, MoRoute, MoRouteKind, MtRoute, MtRouteKind,
    WeightedTarget, select_mo_connector, select_mt_connector, weight_share_percent,
};
use smsg_store::{
    ConfigStore, FilterRecord, InterceptorDirection, InterceptorRecord, Ledger, MessageLog,
    MoRouteRecord, MtRouteRecord, QuotaOp,
};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use subtle::ConstantTimeEq;

#[derive(Clone)]
pub struct AdminState {
    pub engine: Arc<GatewayEngine>,
    pub admin_token: Option<String>,
    pub insecure_dev_admin: bool,
}

/// Builds the Admin REST API router (`127.0.0.1:8991`) with constant-time Bearer token auth.
pub fn router(
    engine: Arc<GatewayEngine>,
    admin_token: Option<String>,
    insecure_dev_admin: bool,
) -> Router {
    let state = AdminState {
        engine,
        admin_token,
        insecure_dev_admin,
    };

    let api_router = Router::new()
        // Groups
        .route("/admin/groups", get(list_groups).post(upsert_group))
        .route("/admin/groups/{gid}/enable", post(enable_group))
        .route("/admin/groups/{gid}/disable", post(disable_group))
        .route("/admin/groups/{gid}", delete(delete_group))
        // Users
        .route("/admin/users", get(list_users).post(upsert_user))
        .route("/admin/users/{uid}", get(get_user).delete(delete_user))
        .route("/admin/users/{uid}/enable", post(enable_user))
        .route("/admin/users/{uid}/disable", post(disable_user))
        .route("/admin/users/{uid}/unbind", post(unbind_user))
        .route("/admin/users/{uid}/ban", post(ban_user))
        .route("/admin/users/{uid}/quotas", post(update_user_quotas))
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
        .route("/admin/connectors/smpp/{cid}", delete(delete_smpp_connector))
        // HTTP Connectors
        .route(
            "/admin/connectors/http",
            get(list_http_connectors).post(upsert_http_connector),
        )
        .route("/admin/connectors/http/{cid}", delete(delete_http_connector))
        // Filters
        .route("/admin/filters", get(list_filters).post(upsert_filter))
        .route("/admin/filters/{fid}", delete(delete_filter))
        // Routes
        .route("/admin/routes/mt", get(list_mt_routes).post(upsert_mt_route))
        .route("/admin/routes/mt/{order}", delete(delete_mt_route))
        .route("/admin/routes/mo", get(list_mo_routes).post(upsert_mo_route))
        .route("/admin/routes/mo/{order}", delete(delete_mo_route))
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
        // Audit, Cluster, DLQ & Stats
        .route("/admin/audit", get(list_audit_events))
        .route("/admin/cluster", get(get_cluster_info))
        .route("/admin/dlq", get(list_dlq).delete(purge_dlq))
        .route("/admin/dlq/{id}/replay", post(replay_dlq))
        .route("/admin/stats", get(get_stats))
        .layer(middleware::from_fn_with_state(state.clone(), bearer_auth_mw))
        .with_state(state);

    crate::ui::router().merge(api_router)
}

#[derive(Clone)]
struct AuditContext {
    actor: &'static str,
    source_ip: Option<String>,
}

fn extract_source_ip(req: &Request) -> Option<String> {
    if let Some(xff) = req
        .headers()
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(xff.to_owned());
    }
    if let Some(real_ip) = req
        .headers()
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(real_ip.to_owned());
    }
    req.extensions()
        .get::<ConnectInfo<std::net::SocketAddr>>()
        .map(|ci| ci.0.ip().to_string())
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
    let source_ip = extract_source_ip(&req);

    if state.insecure_dev_admin {
        req.extensions_mut().insert(AuditContext {
            actor: "admin_dev",
            source_ip,
        });
        return next.run(req).await;
    }

    let Some(expected) = state.admin_token.as_deref().filter(|t| !t.is_empty()) else {
        let ctx = AuditContext {
            actor: "admin_bearer",
            source_ip,
        };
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

    let authorized =
        provided.is_some_and(|tok| bool::from(tok.as_bytes().ct_eq(expected.as_bytes())));

    if !authorized {
        let ctx = AuditContext {
            actor: "admin_bearer",
            source_ip,
        };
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

async fn list_users(State(state): State<AdminState>) -> Response {
    match state.engine.config_store.list_users().await {
        Ok(mut users) => {
            for user in &mut users {
                if let Some(live_quotas) = state.engine.ledger.get_quotas(&user.uid) {
                    user.mt.quotas = live_quotas;
                }
            }
            ok_json(users)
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
            ok_json(user)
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
    ok_json(user)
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
    ok_json(user)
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

async fn list_smpp_connectors(State(state): State<AdminState>) -> Response {
    match state.engine.config_store.list_smpp_connectors().await {
        Ok(list) => ok_json(list),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn upsert_smpp_connector(
    State(state): State<AdminState>,
    audit_ctx: Option<Extension<AuditContext>>,
    Json(cfg): Json<SmppClientConfig>,
) -> Response {
    if let Err(e) = Cid::new(cfg.cid.as_str()) {
        return err_resp(StatusCode::BAD_REQUEST, e.to_string());
    }
    if let Err(e) = state.engine.config_store.upsert_smpp_connector(&cfg).await {
        record_audit(
            &state,
            audit_ctx.as_deref(),
            "connector.smpp.upsert",
            "smpp_connector",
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
            "connector.smpp.upsert",
            "smpp_connector",
            cfg.cid.as_str(),
            "error",
            Some(e.to_string()),
        );
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    record_audit(
        &state,
        audit_ctx.as_deref(),
        "connector.smpp.upsert",
        "smpp_connector",
        cfg.cid.as_str(),
        "ok",
        Some(format!(
            "host={}:{} enabled={}",
            cfg.host, cfg.port, cfg.enabled
        )),
    );
    ok_json(cfg)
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
    ok_json(cfg)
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
        "server_error_count": hs.server_error_count.load(Ordering::Relaxed),
    });

    let smpps_json = state.engine.smpp_stats.snapshot();

    let snapshot = state.engine.snapshots.load_full();
    let mut connectors = serde_json::Map::new();
    for cid in snapshot.smpp_connectors.keys() {
        let stats_list = state.engine.connectors.connector_stats(cid);
        let mut submit_req = 0u64;
        let mut submit_ok = 0u64;
        let mut submit_err = 0u64;
        let mut deliver = 0u64;
        let mut bound = 0u64;
        let mut disconnected = 0u64;
        let mut in_flight = 0u64;
        for st in &stats_list {
            submit_req += st.submit_sm_request_count.load(Ordering::Relaxed);
            submit_ok += st.submit_sm_count.load(Ordering::Relaxed);
            submit_err += st.submit_sm_error_count.load(Ordering::Relaxed);
            deliver += st.deliver_sm_count.load(Ordering::Relaxed);
            bound += st.bound_count.load(Ordering::Relaxed);
            disconnected += st.disconnected_count.load(Ordering::Relaxed);
            in_flight += st.in_flight.load(Ordering::Relaxed);
        }
        connectors.insert(
            cid.to_string(),
            serde_json::json!({
                "is_bound": state.engine.connectors.is_bound(cid),
                "binds": stats_list.len(),
                "bound_count": bound,
                "disconnected_count": disconnected,
                "submit_sm_request_count": submit_req,
                "submit_sm_count": submit_ok,
                "submit_sm_error_count": submit_err,
                "deliver_sm_count": deliver,
                "in_flight": in_flight,
            }),
        );
    }

    ok_json(serde_json::json!({
        "snapshot_version": snapshot.version,
        "http": http_json,
        "smpps": smpps_json,
        "smpp_connectors": connectors,
    }))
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
    match state.engine.message_log.list_dlq(cid.as_ref(), limit).await {
        Ok(entries) => ok_json(entries),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn replay_dlq(
    State(state): State<AdminState>,
    audit_ctx: Option<Extension<AuditContext>>,
    Path(id): Path<String>,
) -> Response {
    match state.engine.message_log.replay_dlq(&id).await {
        Ok(true) => {
            record_audit(
                &state,
                audit_ctx.as_deref(),
                "dlq.replay",
                "dlq",
                id.as_str(),
                "ok",
                None,
            );
            ok_json(serde_json::json!({ "replayed": true, "id": id }))
        }
        Ok(false) => err_resp(StatusCode::NOT_FOUND, format!("DLQ entry '{id}' not found")),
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
    match state.engine.message_log.purge_dlq(cid.as_ref()).await {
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
