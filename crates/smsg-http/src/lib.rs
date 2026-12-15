//! HTTP/REST/v2/Admin/Metrics surfaces for `smsg`.
//!
//! - [`legacy_router`]: Jasmin Legacy HTTP API (`:1401`) — `/`, `/ping`, `/metrics`,
//!   `/balance`, `/rate`, `/send`.
//! - [`rest_router`]: Jasmin REST API + modern v2 JSON API (`:1402`) — `/ping`,
//!   `/secure/balance`, `/secure/rate`, `/secure/send`, `/secure/sendbatch`,
//!   `/v2/messages`, `/v2/messages:batch`, `/v2/messages/{id}`, `/v2/balance`,
//!   `/v2/rate`, `/openapi.json`, `/v2/openapi.json`.
//! - [`admin_router`]: Admin REST API (`127.0.0.1:8991`) — constant-time Bearer auth +
//!   full CRUD for groups, users, API keys, quotas, connectors, filters, routes, interceptors, stats.

#![recursion_limit = "256"]

pub mod admin;
pub mod legacy;
pub mod openapi;
pub mod proxy;
pub mod rest;
pub mod tls;
pub mod ui;
pub mod v2;

pub use proxy::{TrustedProxies, extract_client_ip};
pub use tls::{
    DEFAULT_HTTP_HEADER_READ_TIMEOUT, DEFAULT_HTTP_MAX_CONNECTIONS,
    DEFAULT_HTTP_SHUTDOWN_DRAIN_TIMEOUT, DEFAULT_HTTP2_KEEP_ALIVE_INTERVAL,
    DEFAULT_HTTP2_KEEP_ALIVE_TIMEOUT, DEFAULT_TLS_WATCH_INTERVAL, HttpTlsConfig,
    HttpTransportLimits, ReloadableHttpTls, TlsListener, TlsListenerReloadResult,
    TlsReloadRegistry, TlsReloadSummary, load_tls_server_config, load_tls_server_config_from_files,
    serve_http, serve_http_reloadable, serve_http_reloadable_with_limits,
    serve_http_with_reloadable_tls, serve_http_with_tls, serve_listener_hardened,
};

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use ipnet::IpNet;
use smsg_engine::GatewayEngine;
use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;
use tokio::net::TcpListener;
use tower_http::timeout::{RequestBodyTimeoutLayer, TimeoutLayer};

/// Default per-request HTTP timeout (30 seconds).
pub const DEFAULT_HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Default HTTP request body size cap (2 MiB).
pub const DEFAULT_HTTP_MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
/// Default maximum expanded recipient count per `/secure/sendbatch` request.
pub const DEFAULT_MAX_BATCH_RECIPIENTS: usize = 10_000;
/// Default maximum item count per `/v2/messages:batch` request.
pub const DEFAULT_MAX_V2_BATCH_ITEMS: usize = 10_000;
/// Default maximum concurrent background `/secure/sendbatch` jobs.
pub const DEFAULT_MAX_CONCURRENT_BATCHES: usize = 64;
/// Default maximum `schedule_at` delay horizon for `/secure/sendbatch` (7 days).
pub const DEFAULT_MAX_SCHEDULE_HORIZON: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// Default per-IP failed Admin auth attempts per minute before returning `429 Too Many Requests`.
pub const DEFAULT_ADMIN_AUTH_MAX_FAILURES_PER_MIN: u32 = 10;

/// Shared configuration options for Legacy, REST/v2, and Admin HTTP routers.
#[derive(Debug, Clone)]
pub struct HttpServerOptions {
    /// Trusted reverse-proxy CIDRs allowed to supply `X-Forwarded-For` / `X-Real-IP`.
    /// Empty by default (forwarded headers are never trusted unless explicitly configured).
    pub trusted_proxies: Vec<IpNet>,
    /// Whether `GET /metrics` is exposed on the Legacy HTTP router (`:1401`).
    /// Defaults to `true` for backward compatibility; set `false` when serving `/metrics`
    /// on a dedicated internal/admin port via [`build_metrics_router`].
    pub expose_metrics: bool,
    /// Per-request timeout applied via `tower_http::timeout::TimeoutLayer` (and request body timeout).
    /// Set to `None` to disable. Defaults to [`DEFAULT_HTTP_REQUEST_TIMEOUT`] (30s).
    pub request_timeout: Option<Duration>,
    /// Maximum request body size in bytes (`DefaultBodyLimit`). Defaults to 2 MiB.
    pub max_body_bytes: usize,
    /// Maximum expanded recipients per `/secure/sendbatch` request. Defaults to 10,000.
    pub max_batch_recipients: usize,
    /// Maximum items per `/v2/messages:batch` request. Defaults to 10,000.
    pub max_v2_batch_items: usize,
    /// Maximum concurrent background `/secure/sendbatch` tasks. Defaults to 64.
    pub max_concurrent_batches: usize,
    /// Maximum `schedule_at` delay horizon for `/secure/sendbatch`. Defaults to 7 days.
    pub max_schedule_horizon: Duration,
    /// Optional CORS allowed origins (Admin API router).
    pub cors_allowed_origins: Vec<String>,
    /// Maximum failed Admin auth attempts per IP per minute before `429 Too Many Requests`.
    pub admin_auth_max_failures_per_min: u32,
    /// Optional shared TLS reload registry wired to `POST /admin/tls/reload`.
    pub tls_reload_registry: Option<Arc<TlsReloadRegistry>>,
}

impl Default for HttpServerOptions {
    fn default() -> Self {
        Self {
            trusted_proxies: Vec::new(),
            expose_metrics: true,
            request_timeout: Some(DEFAULT_HTTP_REQUEST_TIMEOUT),
            max_body_bytes: DEFAULT_HTTP_MAX_BODY_BYTES,
            max_batch_recipients: DEFAULT_MAX_BATCH_RECIPIENTS,
            max_v2_batch_items: DEFAULT_MAX_V2_BATCH_ITEMS,
            max_concurrent_batches: DEFAULT_MAX_CONCURRENT_BATCHES,
            max_schedule_horizon: DEFAULT_MAX_SCHEDULE_HORIZON,
            cors_allowed_origins: Vec::new(),
            admin_auth_max_failures_per_min: DEFAULT_ADMIN_AUTH_MAX_FAILURES_PER_MIN,
            tls_reload_registry: None,
        }
    }
}

/// Additional HTTP-layer Prometheus counters scoped per [`GatewayEngine`] instance
/// (tracking charging & interceptor errors across Legacy, REST, and v2 surfaces).
#[derive(Debug, Default)]
pub struct HttpExtraStats {
    pub charging_error_count: AtomicU64,
    pub interceptor_error_count: AtomicU64,
}

type ExtraStatsRegistry = Mutex<Vec<(Weak<GatewayEngine>, Arc<HttpExtraStats>)>>;

/// Returns the [`HttpExtraStats`] associated with a specific [`GatewayEngine`] instance,
/// lazily pruning entries whose engine has been dropped.
pub(crate) fn http_extra_stats(engine: &Arc<GatewayEngine>) -> Arc<HttpExtraStats> {
    static REGISTRY: OnceLock<ExtraStatsRegistry> = OnceLock::new();
    let registry = REGISTRY.get_or_init(|| Mutex::new(Vec::new()));
    let mut guard = registry
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    guard.retain(|(w, _)| w.strong_count() > 0);
    let target_weak = Arc::downgrade(engine);
    if let Some((_, existing)) = guard.iter().find(|(w, _)| w.ptr_eq(&target_weak)) {
        return existing.clone();
    }
    let stats = Arc::new(HttpExtraStats::default());
    guard.push((target_weak, stats.clone()));
    stats
}

/// Shared `/readyz` response helper calling [`GatewayEngine::readiness_check`].
pub(crate) async fn readyz_response(engine: &GatewayEngine) -> Response {
    let (status, body) = match engine.readiness_check().await {
        Ok(()) => (StatusCode::OK, serde_json::json!({ "status": "ok" })),
        Err(reason) => {
            tracing::warn!(error = %reason, "/readyz readiness check failed");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                serde_json::json!({ "status": "not_ready", "error": "service not ready" }),
            )
        }
    };
    let mut resp = (status, body.to_string()).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    resp
}

/// Applies configured request body size limits and HTTP timeouts to a router.
pub(crate) fn apply_http_limits(mut router: Router, options: &HttpServerOptions) -> Router {
    router = router.layer(DefaultBodyLimit::max(options.max_body_bytes));
    if let Some(timeout) = options.request_timeout {
        router = router.layer(RequestBodyTimeoutLayer::new(timeout)).layer(
            TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT, timeout),
        );
    }
    router
}

/// Builds the Jasmin Legacy HTTP API router (`:1401`) with default [`HttpServerOptions`].
pub fn legacy_router(engine: Arc<GatewayEngine>) -> Router {
    build_legacy_router_with_options(engine, HttpServerOptions::default())
}

/// Builds the Jasmin Legacy HTTP API router (`:1401`) with explicit [`HttpServerOptions`].
pub fn build_legacy_router_with_options(
    engine: Arc<GatewayEngine>,
    options: HttpServerOptions,
) -> Router {
    let router = legacy::router_with_options(engine, &options);
    apply_http_limits(router, &options)
}

/// Builds the combined Jasmin REST + modern v2 JSON API router (`:1402`) with default [`HttpServerOptions`].
pub fn rest_router(engine: Arc<GatewayEngine>) -> Router {
    build_rest_router_with_options(engine, HttpServerOptions::default())
}

/// Builds the combined Jasmin REST + modern v2 JSON API router (`:1402`) with explicit [`HttpServerOptions`].
pub fn build_rest_router_with_options(
    engine: Arc<GatewayEngine>,
    options: HttpServerOptions,
) -> Router {
    let router = rest::router_with_options(engine.clone(), &options)
        .merge(v2::router_with_options(engine, &options));
    apply_http_limits(router, &options)
}

/// Builds the Admin REST API router (`127.0.0.1:8991`) with default [`HttpServerOptions`].
pub fn admin_router(
    engine: Arc<GatewayEngine>,
    admin_token: Option<String>,
    insecure_dev_admin: bool,
) -> Router {
    build_admin_router_with_options(
        engine,
        admin_token,
        insecure_dev_admin,
        HttpServerOptions::default(),
    )
}

/// Builds the Admin REST API router (`127.0.0.1:8991`) with optional CORS origin allowlist.
pub fn admin_router_with_cors(
    engine: Arc<GatewayEngine>,
    admin_token: Option<String>,
    insecure_dev_admin: bool,
    cors_allowed_origins: &[String],
) -> Router {
    let options = HttpServerOptions {
        cors_allowed_origins: cors_allowed_origins.to_vec(),
        ..HttpServerOptions::default()
    };
    build_admin_router_with_options(engine, admin_token, insecure_dev_admin, options)
}

/// Builds the Admin REST API router (`127.0.0.1:8991`) with explicit [`HttpServerOptions`].
pub fn build_admin_router_with_options(
    engine: Arc<GatewayEngine>,
    admin_token: Option<String>,
    insecure_dev_admin: bool,
    options: HttpServerOptions,
) -> Router {
    let router = admin::router_with_options(engine, admin_token, insecure_dev_admin, &options);
    apply_http_limits(router, &options)
}

/// Builds a standalone Prometheus metrics + readiness router (`GET /metrics`, `GET /readyz`)
/// for dedicated internal/admin listener binding when `expose_metrics` is disabled on `:1401`.
pub fn build_metrics_router(engine: Arc<GatewayEngine>) -> Router {
    let options = HttpServerOptions::default();
    let router = legacy::metrics_router(engine);
    apply_http_limits(router, &options)
}

/// Binds a `socket2` TCP listener with `SO_REUSEADDR`, `SO_REUSEPORT` (Unix), and `TCP_NODELAY`.
pub fn bind_reuseport_listener(addr: SocketAddr) -> io::Result<TcpListener> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    #[cfg(all(unix, not(target_os = "solaris"), not(target_os = "illumos")))]
    socket.set_reuse_port(true)?;
    let _ = socket.set_nodelay(true);
    if addr.is_ipv6() {
        let _ = socket.set_only_v6(false);
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(4096)?;
    let std_listener: std::net::TcpListener = socket.into();
    TcpListener::from_std(std_listener)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{Body, to_bytes};
    use axum::http::{Method, Request, StatusCode, header};
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use smsg_core::{
        Cid, Gid, Group, Money, PasswordHash, RedactedSmppClientConfig, RedactedUser,
        SmppClientConfig, Uid, User,
    };
    use smsg_engine::EngineConfig;
    use smsg_router::{MtRoute, MtRouteKind};
    use smsg_store::{ConfigStore, Ledger, MtRouteRecord, QuotaOp};
    use tempfile::TempDir;
    use tower::ServiceExt;

    async fn spawn_mock_smsc() -> (u16, tokio::task::JoinHandle<()>) {
        use bytes::BytesMut;
        use smsg_smpp::{
            BindResp, CommandId, CommandStatus, Pdu, PduBody, PduHeader, SmppCodec, SubmitSmResp,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio_util::codec::{Decoder, Encoder};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut codec = SmppCodec::default();
                    let mut inp = BytesMut::with_capacity(4096);
                    let mut out = BytesMut::with_capacity(4096);
                    let mut seq = 1u64;
                    loop {
                        match stream.read_buf(&mut inp).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                        while let Ok(Some(pdu)) = codec.decode(&mut inp) {
                            let resp = match pdu.header.command_id {
                                CommandId::BindTransceiver => Some(Pdu {
                                    header: PduHeader::new(
                                        CommandId::BindTransceiverResp,
                                        CommandStatus::EsmeRok,
                                        pdu.header.sequence_number,
                                    ),
                                    body: PduBody::BindResp(BindResp {
                                        system_id: "mock".into(),
                                        tlvs: Default::default(),
                                    }),
                                }),
                                CommandId::SubmitSm => {
                                    let id = format!("{seq:x}");
                                    seq += 1;
                                    Some(Pdu {
                                        header: PduHeader::new(
                                            CommandId::SubmitSmResp,
                                            CommandStatus::EsmeRok,
                                            pdu.header.sequence_number,
                                        ),
                                        body: PduBody::SubmitSmResp(SubmitSmResp {
                                            message_id: id.into(),
                                            tlvs: Default::default(),
                                        }),
                                    })
                                }
                                CommandId::Unbind => Some(Pdu {
                                    header: PduHeader::new(
                                        CommandId::UnbindResp,
                                        CommandStatus::EsmeRok,
                                        pdu.header.sequence_number,
                                    ),
                                    body: PduBody::Empty,
                                }),
                                _ => None,
                            };
                            if let Some(r) = resp {
                                codec.encode(&r, &mut out).unwrap();
                                let _ = stream.write_all(&out).await;
                                out.clear();
                            }
                        }
                    }
                });
            }
        });
        (port, handle)
    }

    async fn setup_engine(
        quirks: bool,
        with_smsc: bool,
    ) -> (
        TempDir,
        Arc<GatewayEngine>,
        Option<tokio::task::JoinHandle<()>>,
    ) {
        let dir = TempDir::new().expect("tempdir");
        let cfg = EngineConfig {
            jasmin_rest_quirks: quirks,
            allow_private_webhooks: true,
            ..Default::default()
        };
        let engine = GatewayEngine::open(dir.path(), cfg)
            .await
            .expect("open engine");

        let gid = Gid::new("g1").unwrap();
        engine
            .config_store
            .upsert_group(&Group::new(gid.clone()))
            .await
            .unwrap();

        let mut user = User::new(
            Uid::new("u1").unwrap(),
            gid,
            "alice",
            PasswordHash::from_legacy_md5_plain("secret"),
        );
        user.mt.quotas.balance = Some(Money::from_f64_rounded(10.0));
        user.mt.quotas.submit_sm_count = Some(100);
        engine.config_store.upsert_user(&user).await.unwrap();

        let (port, smsc_handle) = if with_smsc {
            let (p, h) = spawn_mock_smsc().await;
            (p, Some(h))
        } else {
            (19999, None)
        };

        let cid = Cid::new("smsc1").unwrap();
        let mut conn = SmppClientConfig::new(cid.clone(), "127.0.0.1", port);
        conn.enabled = with_smsc;
        engine
            .config_store
            .upsert_smpp_connector(&conn)
            .await
            .unwrap();

        let route = MtRoute {
            order: 0,
            filters: vec![],
            kind: MtRouteKind::Default(cid.clone()),
            rate: Money::from_f64_rounded(0.05),
        };
        engine
            .config_store
            .upsert_mt_route(&MtRouteRecord {
                order: 0,
                kind: "mt_route".into(),
                payload_json: serde_json::to_string(&route).unwrap(),
            })
            .await
            .unwrap();

        engine.reload_snapshot().await.unwrap();
        if with_smsc {
            for _ in 0..50 {
                if engine.connectors.is_bound(&cid) {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            assert!(engine.connectors.is_bound(&cid), "mock SMSC should bind");
        }
        (dir, engine, smsc_handle)
    }

    async fn body_str(resp: axum::response::Response) -> String {
        let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn legacy_root_ping_and_metrics() {
        let (_dir, engine, _h) = setup_engine(true, false).await;
        let app = legacy_router(engine.clone());

        let r = app
            .clone()
            .oneshot(Request::get("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(body_str(r).await, env!("CARGO_PKG_VERSION"));

        let r = app
            .clone()
            .oneshot(Request::get("/ping").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(body_str(r).await, "smsg-rs/PONG");

        let r = app
            .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let text = body_str(r).await;
        // Verify representative counters from all 3 Jasmin families + smsg_*
        for metric in [
            "httpapi_request_count",
            "httpapi_send_count",
            "httpapi_balance_count",
            "httpapi_rate_count",
            "smppsapi_bound_connections_count",
            "smppsapi_submit_sm_count",
            "smppc_submit_sm_count",
            "smppc_bound_count",
            "smsg_wal_pending_messages",
            "smsg_snapshot_version",
        ] {
            assert!(text.contains(metric), "missing metric {metric}");
        }
        assert!(text.contains("cid=\"smsc1\""));
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn metrics_prometheus_format_help_type_rss_and_distinct_smppc_fields() {
        use bytes::Bytes;
        use smsg_core::{Cid, RoutableMo};
        use smsg_router::InterceptorRule;
        use std::collections::{HashMap, HashSet};

        let (_dir, engine, _h) = setup_engine(true, true).await;
        let app = legacy_router(engine.clone());

        // Trigger a real MO interceptor error for `smsc1` (invalid/blocked URL with fail_open=false)
        // so `smppc_interceptor_error_count{cid="smsc1"}` increments via `intercept_mo`.
        let mut mo = RoutableMo {
            cid: Cid::new("smsc1").unwrap(),
            source_addr: compact_str::CompactString::const_new("6281234"),
            destination_addr: compact_str::CompactString::const_new("6285678"),
            short_message: Bytes::from_static(b"hello mo"),
            data_coding: 0,
            esm_class: 0,
            priority_flag: 0,
            validity_period: None,
            source_addr_ton: 1,
            source_addr_npi: 1,
            dest_addr_ton: 1,
            dest_addr_npi: 1,
            tags: Default::default(),
            custom_tlvs: Default::default(),
            datetime: chrono::Utc::now(),
        };
        let bad_rule = InterceptorRule {
            order: 1,
            filters: vec![],
            url: "http://127.0.0.1:1/unreachable".to_string(),
            timeout_ms: 500,
            fail_open: false,
        };
        assert!(
            engine
                .interceptor_client
                .intercept_mo(&bad_rule, &mut mo)
                .await
                .is_err()
        );

        let r = app
            .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(
            r.headers()
                .get(axum::http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("text/plain; version=0.0.4; charset=utf-8")
        );

        let text = body_str(r).await;
        let mut seen_help: HashSet<String> = HashSet::new();
        let mut seen_type: HashMap<String, String> = HashMap::new();
        let mut samples: HashMap<String, u64> = HashMap::new();
        let mut pending_help_for: Option<String> = None;

        for (lineno, raw_line) in text.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            if let Some(rest) = line.strip_prefix("# HELP ") {
                let mut parts = rest.splitn(2, ' ');
                let name = parts
                    .next()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| panic!("line {}: missing metric name in HELP", lineno + 1));
                let desc = parts
                    .next()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| panic!("line {}: empty HELP text for {name}", lineno + 1));
                assert!(desc.len() >= 10, "HELP for {name} is too terse: {desc}");
                assert!(
                    pending_help_for.is_none(),
                    "line {}: consecutive # HELP without # TYPE for {name}",
                    lineno + 1
                );
                assert!(
                    seen_help.insert(name.to_string()),
                    "duplicate # HELP metadata for {name}"
                );
                pending_help_for = Some(name.to_string());
            } else if let Some(rest) = line.strip_prefix("# TYPE ") {
                let mut parts = rest.split_whitespace();
                let name = parts
                    .next()
                    .unwrap_or_else(|| panic!("line {}: missing metric name in TYPE", lineno + 1));
                let kind = parts
                    .next()
                    .unwrap_or_else(|| panic!("line {}: missing type kind for {name}", lineno + 1));
                assert!(
                    parts.next().is_none(),
                    "line {}: trailing tokens in TYPE for {name}",
                    lineno + 1
                );
                assert!(
                    matches!(kind, "counter" | "gauge" | "histogram"),
                    "line {}: unexpected TYPE kind '{kind}' for {name}",
                    lineno + 1
                );
                assert_eq!(
                    pending_help_for.take().as_deref(),
                    Some(name),
                    "line {}: # TYPE {name} must immediately follow # HELP {name}",
                    lineno + 1
                );
                assert!(
                    seen_type
                        .insert(name.to_string(), kind.to_string())
                        .is_none(),
                    "duplicate # TYPE metadata for {name}"
                );
            } else {
                assert!(
                    pending_help_for.is_none(),
                    "line {}: sample appeared after # HELP without # TYPE",
                    lineno + 1
                );
                let mut parts = line.split_whitespace();
                let metric_key = parts.next().expect("sample key");
                let val_str = parts.next().expect("sample value");
                assert!(parts.next().is_none(), "unexpected extra token on '{line}'");
                let base_name = metric_key.split('{').next().unwrap();
                let family_name = if seen_type.contains_key(base_name) {
                    base_name
                } else if let Some(parent) = base_name
                    .strip_suffix("_bucket")
                    .or_else(|| base_name.strip_suffix("_sum"))
                    .or_else(|| base_name.strip_suffix("_count"))
                    && seen_type.get(parent).map(String::as_str) == Some("histogram")
                {
                    parent
                } else {
                    panic!("sample '{metric_key}' emitted without prior # HELP and # TYPE");
                };
                assert!(
                    seen_help.contains(family_name) && seen_type.contains_key(family_name),
                    "sample '{metric_key}' emitted without prior # HELP and # TYPE"
                );
                if base_name.ends_with("_sum")
                    && seen_type.get(family_name).map(String::as_str) == Some("histogram")
                {
                    let val: f64 = val_str.parse().unwrap_or_else(|e| {
                        panic!("invalid float histogram _sum '{val_str}' on '{line}': {e}")
                    });
                    assert!(val.is_finite() && val >= 0.0);
                } else {
                    let val: u64 = val_str.parse().unwrap_or_else(|e| {
                        panic!("invalid numeric value '{val_str}' on '{line}': {e}")
                    });
                    samples.insert(metric_key.to_string(), val);
                }
            }
        }

        assert!(pending_help_for.is_none(), "dangling # HELP at EOF");
        // 10 httpapi_* + 14 smppsapi_* + 16 smppc_* + 9 smsg_* + 6 histograms + 23 telemetry = 78 metric families.
        assert_eq!(seen_help.len(), 78);
        assert_eq!(seen_type.len(), 78);

        // Timestamps and current gauges are typed as gauge (not counter).
        assert_eq!(
            seen_type
                .get("smppsapi_connected_count")
                .map(String::as_str),
            Some("gauge")
        );
        assert_eq!(
            seen_type
                .get("smppsapi_bound_connections_count")
                .map(String::as_str),
            Some("gauge")
        );
        assert_eq!(
            seen_type
                .get("smppc_last_received_pdu_at")
                .map(String::as_str),
            Some("gauge")
        );
        assert_eq!(
            seen_type
                .get("smsg_process_resident_memory_bytes")
                .map(String::as_str),
            Some("gauge")
        );

        #[cfg(target_os = "linux")]
        assert!(
            samples["smsg_process_resident_memory_bytes"] > 0,
            "smsg_process_resident_memory_bytes must report positive RSS on Linux"
        );

        // Verify distinct connector metrics (no longer placeholder/aliased).
        assert!(samples["smppc_connected_count{cid=\"smsc1\"}"] >= 1);
        assert!(samples["smppc_bound_count{cid=\"smsc1\"}"] >= 1);
        assert!(samples["smppc_last_sent_pdu_at{cid=\"smsc1\"}"] > 0);
        assert!(samples["smppc_last_received_pdu_at{cid=\"smsc1\"}"] > 0);
        assert_eq!(
            samples["smppc_last_received_elink_at{cid=\"smsc1\"}"], 0,
            "smppc_last_received_elink_at must not alias last_activity before an enquire_link is received"
        );
        assert_eq!(
            samples["smppc_last_sent_elink_at{cid=\"smsc1\"}"], 0,
            "smppc_last_sent_elink_at must not alias last_activity before an enquire_link is sent"
        );
        assert_eq!(
            samples["smppc_interceptor_error_count{cid=\"smsc1\"}"], 1,
            "smppc_interceptor_error_count must reflect real MO interceptor errors"
        );

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn legacy_balance_and_rate_and_method_restrictions() {
        let (_dir, engine, _h) = setup_engine(true, false).await;
        let app = legacy_router(engine.clone());

        // POST /balance -> 405
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/balance?username=alice&password=secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::METHOD_NOT_ALLOWED);

        // Unknown param -> 400
        let r = app
            .clone()
            .oneshot(
                Request::get("/balance?username=alice&password=secret&bogus=1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);

        // Valid GET /balance -> 200 JSON
        let r = app
            .clone()
            .oneshot(
                Request::get("/balance?username=alice&password=secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let v: serde_json::Value = serde_json::from_str(&body_str(r).await).unwrap();
        assert_eq!(v["balance"], 10.0);
        assert_eq!(v["sms_count"], 100);

        // POST /rate -> 405
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/rate?username=alice&password=secret&to=628111")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::METHOD_NOT_ALLOWED);

        // Valid GET /rate -> 200 JSON
        let r = app
            .clone()
            .oneshot(
                Request::get("/rate?username=alice&password=secret&to=628111&content=hello+world")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let v: serde_json::Value = serde_json::from_str(&body_str(r).await).unwrap();
        assert_eq!(v["unit_rate"], 0.05);
        assert_eq!(v["submit_sm_count"], 1);

        // Both content & hex-content -> 400
        let r = app
            .oneshot(
                Request::get(
                    "/rate?username=alice&password=secret&to=628111&content=hi&hex-content=6869",
                )
                .body(Body::empty())
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn legacy_send_validation_and_unknown_params() {
        let (_dir, engine, smsc_h) = setup_engine(true, true).await;
        let app = legacy_router(engine.clone());

        // Unknown param -> 400 text/plain Error "..."
        let r = app
            .clone()
            .oneshot(
                Request::get("/send?username=alice&password=secret&to=628111&content=hi&nope=1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        assert!(body_str(r).await.starts_with("Error \""));

        // Valid GET /send reaches route resolution and succeeds (Default route returns cid even if unbound).
        let r = app
            .clone()
            .oneshot(
                Request::get("/send?username=alice&password=secret&to=628111&content=hello+world")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let txt = body_str(r).await;
        assert!(txt.starts_with("Success \""), "got {txt}");

        // Valid POST /send JSON with custom_tlvs
        let r = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/send")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "username": "alice",
                            "password": "secret",
                            "to": "628111",
                            "content": "hello",
                            "custom_tlvs": { "0x1401:OctetString": "abc" }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let txt = body_str(r).await;
        assert!(txt.starts_with("Success \""), "got {txt}");

        engine.shutdown().await;
        if let Some(h) = smsc_h {
            h.abort();
        }
    }

    #[tokio::test]
    async fn rest_and_v2_auth_accept_quirks_and_send() {
        let (_dir, engine, smsc_h) = setup_engine(true, true).await;
        let app = rest_router(engine.clone());
        let basic = format!("Basic {}", BASE64_STANDARD.encode("alice:secret"));

        // Accept: text/xml -> 415
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/ping")
                    .header(header::ACCEPT, "text/xml")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

        // Accept: application/json -> 200 {"data": "smsg-rs/PONG"}
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/ping")
                    .header(header::ACCEPT, "application/json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let body: serde_json::Value = serde_json::from_str(&body_str(r).await).unwrap();
        assert_eq!(body["data"], "smsg-rs/PONG");

        // Missing Basic auth -> 401
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/secure/balance")
                    .header(header::ACCEPT, "application/json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

        // POST /secure/send with jasmin_rest_quirks=true
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/secure/send")
                    .header(header::ACCEPT, "application/json")
                    .header(header::AUTHORIZATION, &basic)
                    .body(Body::from(
                        serde_json::json!({
                            "to": "628111",
                            "content": "hello",
                            "validity_period": "60"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let v: serde_json::Value = serde_json::from_str(&body_str(r).await).unwrap();
        let data = v["data"].as_str().unwrap();
        assert!(
            data.starts_with("Success \""),
            "expected quirk prefix, got {data}"
        );
        assert!(
            !data.ends_with('"'),
            "expected Jasmin quirk missing trailing quote, got {data}"
        );

        // POST /v2/messages -> 202 Accepted { id, parts }
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v2/messages")
                    .header(header::AUTHORIZATION, &basic)
                    .body(Body::from(
                        serde_json::json!({
                            "to": "628111",
                            "content": "hello v2"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::ACCEPTED);
        let v: serde_json::Value = serde_json::from_str(&body_str(r).await).unwrap();
        assert!(v["id"].as_str().is_some());
        assert_eq!(v["parts"], 1);

        // POST /v2/messages:batch -> 403 Forbidden (RFC 9457) when http_bulk is false (default)
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v2/messages:batch")
                    .header(header::AUTHORIZATION, &basic)
                    .body(Body::from(
                        serde_json::json!([
                            { "to": "628111", "content": "msg1" }
                        ])
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::FORBIDDEN);

        // Enable http_bulk for alice -> POST /v2/messages:batch -> 202 Accepted
        let uid = Uid::new("u1").unwrap();
        let mut alice = engine.config_store.get_user(&uid).await.unwrap().unwrap();
        alice.mt.authorizations.http_bulk = true;
        engine.config_store.upsert_user(&alice).await.unwrap();
        engine.reload_snapshot().await.unwrap();

        let r = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v2/messages:batch")
                    .header(header::AUTHORIZATION, &basic)
                    .body(Body::from(
                        serde_json::json!([
                            { "to": "628111", "content": "msg1" },
                            { "to": "628222", "content": "msg2" }
                        ])
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::ACCEPTED);
        let v: serde_json::Value = serde_json::from_str(&body_str(r).await).unwrap();
        assert_eq!(v["accepted"], 2);
        assert_eq!(v["failed"], 0);

        engine.shutdown().await;
        if let Some(h) = smsc_h {
            h.abort();
        }
    }

    #[tokio::test]
    async fn admin_auth_and_crud_flow() {
        let (_dir, engine, _h) = setup_engine(false, false).await;
        let app = admin_router(engine.clone(), Some("super-secret-token".into()), false);

        // No token -> 401
        let r = app
            .clone()
            .oneshot(Request::get("/admin/groups").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

        // Wrong token -> 401
        let r = app
            .clone()
            .oneshot(
                Request::get("/admin/groups")
                    .header(header::AUTHORIZATION, "Bearer wrong-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

        let auth = "Bearer super-secret-token";

        // Create group g2
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/admin/groups")
                    .header(header::AUTHORIZATION, auth)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"gid":"g2"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);

        // Disable group g2
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/admin/groups/g2/disable")
                    .header(header::AUTHORIZATION, auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert!(
            !engine
                .snapshots
                .load_full()
                .is_group_enabled(&Gid::new("g2").unwrap())
        );

        // Adjust user u1 quotas via ledger
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/admin/users/u1/quotas")
                    .header(header::AUTHORIZATION, auth)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_string(&QuotaOp::AdjustBalance(Money::from_f64_rounded(
                            5.0,
                        )))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let q = engine
            .ledger
            .get_quotas(&Uid::new("u1").unwrap())
            .expect("live quotas");
        assert_eq!(q.balance, Some(Money::from_f64_rounded(15.0)));

        // GET /admin/stats
        let r = app
            .oneshot(
                Request::get("/admin/stats")
                    .header(header::AUTHORIZATION, auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let stats: serde_json::Value = serde_json::from_str(&body_str(r).await).unwrap();
        assert!(stats["http"].is_object());
        assert!(stats["smpps"].is_object());
        assert!(stats["smpp_connectors"]["smsc1"].is_object());

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn admin_ui_cluster_dlq_and_route_tester_flow() {
        use bytes::Bytes;
        use chrono::Utc;
        use compact_str::CompactString;
        use smsg_core::{HttpConnector, HttpMethod, MoConnectorRef};
        use smsg_router::{FilterDef, MoRoute, MoRouteKind};
        use smsg_store::{
            EgressDisposition, EgressOutcome, IngressEnvelope, MessageLog, MoRouteRecord, MtPart,
            PartitionKey,
        };
        use uuid::Uuid;

        let (_dir, engine, _h) = setup_engine(false, false).await;

        // Add second SMPP connector, an HTTP connector, a prioritized MT route, and an MO route.
        let cid2 = Cid::new("smsc2").unwrap();
        let mut conn2 = SmppClientConfig::new(cid2.clone(), "127.0.0.1", 19998);
        conn2.enabled = false;
        engine
            .config_store
            .upsert_smpp_connector(&conn2)
            .await
            .unwrap();

        let hook_cid = Cid::new("hook1").unwrap();
        engine
            .config_store
            .upsert_http_connector(&HttpConnector {
                cid: hook_cid.clone(),
                base_url: "http://127.0.0.1:18080/mo".into(),
                method: HttpMethod::Post,
            })
            .await
            .unwrap();

        let otp_route = MtRoute {
            order: 50,
            filters: vec![
                FilterDef::User(Uid::new("u1").unwrap()),
                FilterDef::DestinationAddr("^62811".into()),
                FilterDef::Tag(CompactString::new("otp")),
            ],
            kind: MtRouteKind::Static(cid2.clone()),
            rate: Money::from_micros(10_000),
        };
        engine
            .config_store
            .upsert_mt_route(&MtRouteRecord {
                order: 50,
                kind: "mt_route".into(),
                payload_json: serde_json::to_string(&otp_route).unwrap(),
            })
            .await
            .unwrap();

        let mo_route = MoRoute {
            order: 20,
            filters: vec![FilterDef::Connector(Cid::new("smsc1").unwrap())],
            kind: MoRouteKind::Static(MoConnectorRef::Http(hook_cid.clone())),
        };
        engine
            .config_store
            .upsert_mo_route(&MoRouteRecord {
                order: 20,
                kind: "mo_route".into(),
                payload_json: serde_json::to_string(&mo_route).unwrap(),
            })
            .await
            .unwrap();

        engine.reload_snapshot().await.unwrap();

        let app = admin_router(engine.clone(), Some("admin-secret".into()), false);
        let auth = "Bearer admin-secret";

        // 1. Embedded UI: GET / redirects to /ui and GET /ui returns static HTML WITHOUT auth.
        let r = app
            .clone()
            .oneshot(Request::get("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(r.headers().get(header::LOCATION).unwrap(), "/ui");

        let r = app
            .clone()
            .oneshot(Request::get("/ui").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(r.headers().get(header::CACHE_CONTROL).unwrap(), "no-store");
        assert_eq!(
            r.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
            "nosniff"
        );
        let html = body_str(r).await;
        assert!(html.contains("smsg Admin Console"));
        assert!(!html.contains("https://cdn."));
        assert!(!html.contains("admin-secret"));

        // 2. All new /admin/* endpoints reject unauthenticated requests with 401.
        for (method, uri) in [
            (Method::GET, "/admin/cluster"),
            (Method::GET, "/admin/dlq"),
            (Method::POST, "/admin/dlq/abc/replay"),
            (Method::DELETE, "/admin/dlq"),
            (Method::POST, "/admin/routes/test"),
        ] {
            let r = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(uri)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                r.status(),
                StatusCode::UNAUTHORIZED,
                "expected 401 for {uri}"
            );
        }

        // 3. GET /admin/cluster in standalone mode.
        let r = app
            .clone()
            .oneshot(
                Request::get("/admin/cluster")
                    .header(header::AUTHORIZATION, auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let cluster: serde_json::Value = serde_json::from_str(&body_str(r).await).unwrap();
        assert_eq!(cluster["mode"], "standalone");
        assert_eq!(cluster["node_id"], "standalone");
        assert!(cluster["snapshot_version"].as_u64().unwrap() >= 1);
        assert_eq!(cluster["owned_slots"].as_array().unwrap().len(), 0);

        // 4. POST /admin/routes/test: MT match via username, MT default fallback, MO match & miss.
        let bal_before = engine
            .ledger
            .get_quotas(&Uid::new("u1").unwrap())
            .unwrap()
            .balance;

        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/admin/routes/test")
                    .header(header::AUTHORIZATION, auth)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "direction": "mt",
                            "username": "alice",
                            "source_addr": "ACME",
                            "destination_addr": "62811999888",
                            "content": "OTP 1234",
                            "tags": ["otp"]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let rt: serde_json::Value = serde_json::from_str(&body_str(r).await).unwrap();
        assert_eq!(rt["direction"], "mt");
        assert_eq!(rt["matched"], true);
        assert_eq!(rt["order"], 50);
        assert_eq!(rt["kind"], "Static");
        assert_eq!(rt["connector"], "smsc2");
        assert_eq!(rt["connectors"], serde_json::json!(["smsc2"]));
        assert_eq!(rt["rate_micros"], 10_000);
        assert_eq!(rt["rate"], 0.01);
        assert_eq!(rt["filters"].as_array().unwrap().len(), 3);

        // Fallback to Default MT route (order 0) when tag doesn't match.
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/admin/routes/test")
                    .header(header::AUTHORIZATION, auth)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "username": "alice",
                            "destination_addr": "62811999888",
                            "content": "promo",
                            "tags": ["promo"]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let rt: serde_json::Value = serde_json::from_str(&body_str(r).await).unwrap();
        assert_eq!(rt["matched"], true);
        assert_eq!(rt["order"], 0);
        assert_eq!(rt["kind"], "Default");
        assert_eq!(rt["connector"], "smsc1");

        // Dry-run guarantee: balance untouched, WAL empty.
        assert_eq!(
            engine
                .ledger
                .get_quotas(&Uid::new("u1").unwrap())
                .unwrap()
                .balance,
            bal_before
        );
        assert_eq!(
            engine
                .message_log
                .pending_count(&PartitionKey::new(Cid::new("smsc1").unwrap(), 0)),
            0
        );

        // MO match and MO unmatched.
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/admin/routes/test")
                    .header(header::AUTHORIZATION, auth)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "direction": "mo",
                            "cid": "smsc1",
                            "source_addr": "628123",
                            "destination_addr": "9988",
                            "content": "STOP"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let rt: serde_json::Value = serde_json::from_str(&body_str(r).await).unwrap();
        assert_eq!(rt["direction"], "mo");
        assert_eq!(rt["matched"], true);
        assert_eq!(rt["order"], 20);
        assert_eq!(rt["connector"], "http:hook1");

        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/admin/routes/test")
                    .header(header::AUTHORIZATION, auth)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "direction": "mo",
                            "cid": "smsc2",
                            "source_addr": "628123",
                            "destination_addr": "9988"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let rt: serde_json::Value = serde_json::from_str(&body_str(r).await).unwrap();
        assert_eq!(rt["matched"], false);
        assert!(rt["order"].is_null());
        assert!(rt["kind"].is_null());
        assert!(rt["connector"].is_null());
        assert_eq!(rt["connectors"], serde_json::json!([]));
        assert_eq!(rt["rate_micros"], 0);

        // 5. DLQ endpoints: seed 2 dead-lettered messages, list, filter, replay, 404, purge.
        let key1 = PartitionKey::new(Cid::new("smsc1").unwrap(), 0);
        for dst in ["628111111", "628222222"] {
            let parent = Uuid::now_v7();
            let part = MtPart {
                parent_msg_id: parent,
                part_no: 1,
                total_parts: 1,
                cid: Cid::new("smsc1").unwrap(),
                priority: 0,
                source_addr: CompactString::new("ACME"),
                destination_addr: CompactString::new(dst),
                short_message: Bytes::from_static(b"hello"),
                data_coding: 0,
                esm_class: 0x03,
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
                custom_tlvs: Default::default(),
                sar_ref: None,
                created_at: Utc::now(),
                expires_at: None,
                traceparent: None,
                client_ref: None,
                uid: None,
                gid: None,
                source_connector: None,
                unit_rate_micros: 0,
                total_charge_micros: 0,
                tags: Default::default(),
            };
            engine
                .message_log
                .append_ingress(IngressEnvelope {
                    parent_msg_id: parent,
                    parts: [part].into_iter().collect(),
                    charge: None,
                    dlr_origin: None,
                })
                .await
                .unwrap();
        }
        let leased = engine
            .message_log
            .lease(&key1, 10, std::time::Duration::from_secs(30))
            .await
            .unwrap();
        assert_eq!(leased.len(), 2);
        for item in leased {
            engine
                .message_log
                .settle_egress(EgressDisposition {
                    record_id: item.record_id,
                    parent_msg_id: item.part.parent_msg_id,
                    part_no: item.part.part_no,
                    outcome: EgressOutcome::DeadLetter {
                        reason: CompactString::new("ESME_RINVDSTADR"),
                    },
                    settle_late_bill: None,
                    lease_generation: 0,
                })
                .await
                .unwrap();
        }

        // GET /admin/dlq
        let r = app
            .clone()
            .oneshot(
                Request::get("/admin/dlq?cid=smsc1&limit=10")
                    .header(header::AUTHORIZATION, auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let dlq_list: Vec<serde_json::Value> = serde_json::from_str(&body_str(r).await).unwrap();
        assert_eq!(dlq_list.len(), 2);
        let first_id = dlq_list[0]["id"].as_str().unwrap().to_owned();

        // POST /admin/dlq/{id}/replay
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/admin/dlq/{first_id}/replay"))
                    .header(header::AUTHORIZATION, auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let replayed: serde_json::Value = serde_json::from_str(&body_str(r).await).unwrap();
        assert_eq!(replayed["replayed"], true);
        assert_eq!(replayed["id"], first_id);
        assert_eq!(engine.message_log.pending_count(&key1), 1);

        // Replaying same ID again -> 404
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/admin/dlq/{first_id}/replay"))
                    .header(header::AUTHORIZATION, auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND);

        // DELETE /admin/dlq?cid=smsc1 -> purges remaining 1 entry
        let r = app
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri("/admin/dlq?cid=smsc1")
                    .header(header::AUTHORIZATION, auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let purged: serde_json::Value = serde_json::from_str(&body_str(r).await).unwrap();
        assert_eq!(purged["purged"], 1);
        assert_eq!(purged["cid"], "smsc1");

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn admin_audit_trail_records_events_and_jsonl_without_leaking_secrets() {
        use smsg_engine::AuditEvent;

        let dir = TempDir::new().expect("tempdir");
        let audit_path = dir.path().join("audit").join("control-plane.jsonl");
        let cfg = EngineConfig {
            allow_private_webhooks: true,
            audit_log_path: Some(audit_path.clone()),
            ..Default::default()
        };
        let engine = GatewayEngine::open(dir.path(), cfg)
            .await
            .expect("open engine");

        let admin_secret = "adm_super_secret_token_987";
        let wrong_secret = "wrong_leaked_bearer_456";
        let user_plain_pw = "UltraSecretUserPassword!23";
        let opts = HttpServerOptions {
            trusted_proxies: vec!["10.0.0.0/8".parse().unwrap()],
            ..HttpServerOptions::default()
        };
        let app =
            build_admin_router_with_options(engine.clone(), Some(admin_secret.into()), false, opts);
        let auth = format!("Bearer {admin_secret}");

        // 1. Auth rejection via trusted proxy -> records admin.auth_denied with real client IP.
        let mut req1 = Request::get("/admin/audit")
            .header(header::AUTHORIZATION, format!("Bearer {wrong_secret}"))
            .header("x-forwarded-for", "203.0.113.7")
            .body(Body::empty())
            .unwrap();
        req1.extensions_mut()
            .insert(axum::extract::ConnectInfo(SocketAddr::from((
                [10, 0, 0, 5],
                54321,
            ))));
        let r = app.clone().oneshot(req1).await.unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

        // 2. group.upsert
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/admin/groups")
                    .header(header::AUTHORIZATION, &auth)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"gid":"audit_grp"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);

        // 3. user.upsert with plaintext password -> must NOT leak password or hash.
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/admin/users")
                    .header(header::AUTHORIZATION, &auth)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "uid": "u_audit",
                            "gid": "audit_grp",
                            "username": "bob_audit",
                            "password": user_plain_pw,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);

        // 4. user.ban
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/admin/users/u_audit/ban")
                    .header(header::AUTHORIZATION, &auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);

        // 5. dlq.purge
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri("/admin/dlq")
                    .header(header::AUTHORIZATION, &auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);

        // 6. Query GET /admin/audit -> newest-first list containing all 5 events.
        let r = app
            .oneshot(
                Request::get("/admin/audit?limit=50")
                    .header(header::AUTHORIZATION, &auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let raw_json = body_str(r).await;
        assert!(!raw_json.contains(admin_secret));
        assert!(!raw_json.contains(wrong_secret));
        assert!(!raw_json.contains(user_plain_pw));
        assert!(!raw_json.contains("$argon2"));

        let events: Vec<AuditEvent> = serde_json::from_str(&raw_json).unwrap();
        let names: Vec<&str> = events.iter().map(|e| e.event.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "dlq.purge",
                "user.ban",
                "user.upsert",
                "group.upsert",
                "admin.auth_denied",
            ]
        );
        assert_eq!(events[4].outcome, "denied");
        assert_eq!(events[4].source_ip.as_deref(), Some("203.0.113.7"));
        assert_eq!(events[2].resource_type, "user");
        assert_eq!(events[2].resource_id, "u_audit");

        // 7. Verify append-only JSONL file persistence and secret hygiene.
        let file_contents = std::fs::read_to_string(&audit_path).expect("read audit jsonl");
        assert!(!file_contents.contains(admin_secret));
        assert!(!file_contents.contains(wrong_secret));
        assert!(!file_contents.contains(user_plain_pw));
        assert!(!file_contents.contains("$argon2"));
        let lines: Vec<AuditEvent> = file_contents
            .lines()
            .map(|l| serde_json::from_str(l).expect("valid audit jsonl line"))
            .collect();
        assert_eq!(lines.len(), 5);
        assert_eq!(lines[0].event, "admin.auth_denied");
        assert_eq!(lines[4].event, "dlq.purge");

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn outbound_webhooks_send_valid_hmac_signature_and_traceparent() {
        use axum::extract::Request as AxumRequest;
        use axum::routing::{get, post};
        use bytes::Bytes;
        use chrono::Utc;
        use compact_str::CompactString;
        use smsg_core::{DlrLevel, HttpMethod, RoutableMt};
        use smsg_engine::{
            HttpDlrPayload, HttpMoPayload, InterceptorClient, InterceptorMode, JASMIN_ACK_BODY,
            TRACEPARENT_HEADER, WEBHOOK_SIGNATURE_HEADER, WEBHOOK_TIMESTAMP_HEADER, throw_http_dlr,
            throw_http_mo, verify_webhook_signature,
        };
        use smsg_router::InterceptorRule;
        use std::sync::Mutex;
        use uuid::Uuid;

        #[derive(Debug, Clone)]
        struct CapturedWebhook {
            method: String,
            query: String,
            body: Vec<u8>,
            timestamp: Option<String>,
            signature: Option<String>,
            traceparent: Option<String>,
        }

        let captured: Arc<Mutex<Vec<CapturedWebhook>>> = Arc::new(Mutex::new(Vec::new()));
        let cap_dlr = captured.clone();
        let cap_int = captured.clone();

        let sink_app = Router::new()
            .route(
                "/hook",
                get({
                    let cap = cap_dlr.clone();
                    move |req: AxumRequest| {
                        let cap = cap.clone();
                        async move {
                            let query = req.uri().query().unwrap_or("").to_owned();
                            let headers = req.headers().clone();
                            let ts = headers
                                .get(WEBHOOK_TIMESTAMP_HEADER)
                                .and_then(|v| v.to_str().ok())
                                .map(ToOwned::to_owned);
                            let sig = headers
                                .get(WEBHOOK_SIGNATURE_HEADER)
                                .and_then(|v| v.to_str().ok())
                                .map(ToOwned::to_owned);
                            let tp = headers
                                .get(TRACEPARENT_HEADER)
                                .and_then(|v| v.to_str().ok())
                                .map(ToOwned::to_owned);
                            cap.lock().unwrap().push(CapturedWebhook {
                                method: "GET".to_owned(),
                                query,
                                body: Vec::new(),
                                timestamp: ts,
                                signature: sig,
                                traceparent: tp,
                            });
                            JASMIN_ACK_BODY
                        }
                    }
                })
                .post({
                    let cap = cap_dlr.clone();
                    move |req: AxumRequest| {
                        let cap = cap.clone();
                        async move {
                            let query = req.uri().query().unwrap_or("").to_owned();
                            let headers = req.headers().clone();
                            let body = to_bytes(req.into_body(), 1024 * 1024).await.unwrap();
                            let ts = headers
                                .get(WEBHOOK_TIMESTAMP_HEADER)
                                .and_then(|v| v.to_str().ok())
                                .map(ToOwned::to_owned);
                            let sig = headers
                                .get(WEBHOOK_SIGNATURE_HEADER)
                                .and_then(|v| v.to_str().ok())
                                .map(ToOwned::to_owned);
                            let tp = headers
                                .get(TRACEPARENT_HEADER)
                                .and_then(|v| v.to_str().ok())
                                .map(ToOwned::to_owned);
                            cap.lock().unwrap().push(CapturedWebhook {
                                method: "POST".to_owned(),
                                query,
                                body: body.to_vec(),
                                timestamp: ts,
                                signature: sig,
                                traceparent: tp,
                            });
                            JASMIN_ACK_BODY
                        }
                    }
                }),
            )
            .route(
                "/intercept",
                post(move |req: AxumRequest| {
                    let cap = cap_int.clone();
                    async move {
                        let headers = req.headers().clone();
                        let body = to_bytes(req.into_body(), 1024 * 1024).await.unwrap();
                        let ts = headers
                            .get(WEBHOOK_TIMESTAMP_HEADER)
                            .and_then(|v| v.to_str().ok())
                            .map(ToOwned::to_owned);
                        let sig = headers
                            .get(WEBHOOK_SIGNATURE_HEADER)
                            .and_then(|v| v.to_str().ok())
                            .map(ToOwned::to_owned);
                        let tp = headers
                            .get(TRACEPARENT_HEADER)
                            .and_then(|v| v.to_str().ok())
                            .map(ToOwned::to_owned);
                        cap.lock().unwrap().push(CapturedWebhook {
                            method: "POST".to_owned(),
                            query: String::new(),
                            body: body.to_vec(),
                            timestamp: ts,
                            signature: sig,
                            traceparent: tp,
                        });
                        axum::Json(serde_json::json!({ "action": "continue" }))
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, sink_app).await;
        });

        let secret = "whsec_e2e_signing_secret_42";
        let traceparent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let cfg = EngineConfig {
            allow_private_webhooks: true,
            dlr_max_retries: 0,
            mo_max_retries: 0,
            webhook_signing_secret: Some(secret.to_owned()),
            ..Default::default()
        };

        let dlr_payload = HttpDlrPayload {
            id: Uuid::now_v7(),
            id_smsc: CompactString::new("smsc-99"),
            message_status: CompactString::new("DELIVRD"),
            level: DlrLevel::All,
            connector: Cid::new("smsc1").unwrap(),
            sub: Some(CompactString::new("001")),
            dlvrd: Some(CompactString::new("001")),
            submit_date: Some(CompactString::new("2612051200")),
            done_date: Some(CompactString::new("2612051201")),
            err: Some(CompactString::new("000")),
            text: Some(CompactString::new("hello")),
        };

        let hook_url = format!("http://{addr}/hook");
        assert!(
            throw_http_dlr(
                &hook_url,
                HttpMethod::Post,
                &dlr_payload,
                Some(traceparent),
                &cfg
            )
            .await
        );
        assert!(
            throw_http_dlr(
                &hook_url,
                HttpMethod::Get,
                &dlr_payload,
                Some(traceparent),
                &cfg
            )
            .await
        );

        let mo_payload = HttpMoPayload {
            id: Uuid::now_v7(),
            from: CompactString::new("628111"),
            to: CompactString::new("9988"),
            origin_connector: Cid::new("smsc1").unwrap(),
            raw_content: b"STOP".to_vec(),
            priority: 0,
            coding: 0,
            validity: None,
            custom_tlvs: Vec::new(),
        };
        assert!(
            throw_http_mo(
                &hook_url,
                HttpMethod::Post,
                &mo_payload,
                Some(traceparent),
                &cfg
            )
            .await
        );

        let int_client = InterceptorClient::new_with_signing(true, vec![], Some(secret.to_owned()));
        let rule = InterceptorRule {
            order: 1,
            filters: vec![],
            url: format!("http://{addr}/intercept"),
            timeout_ms: 5_000,
            fail_open: false,
        };
        let mut routable = RoutableMt {
            uid: Uid::new("u1").unwrap(),
            gid: Gid::new("g1").unwrap(),
            username: CompactString::new("alice"),
            source_addr: CompactString::new("ACME"),
            destination_addr: CompactString::new("628111"),
            short_message: Bytes::from_static(b"hi"),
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
            tags: Default::default(),
            custom_tlvs: Default::default(),
            locks: Default::default(),
            datetime: Utc::now(),
        };
        int_client
            .intercept_mt_with_traceparent(
                &rule,
                InterceptorMode::Send,
                &mut routable,
                Some(traceparent),
            )
            .await
            .expect("interceptor ok");

        server_handle.abort();

        let now = Utc::now().timestamp();
        let records = captured.lock().unwrap().clone();
        assert_eq!(records.len(), 4);

        for rec in &records {
            assert_eq!(rec.traceparent.as_deref(), Some(traceparent));
            let ts: i64 = rec
                .timestamp
                .as_deref()
                .expect("missing X-Smsg-Timestamp")
                .parse()
                .expect("numeric timestamp");
            let sig = rec.signature.as_deref().expect("missing X-Smsg-Signature");
            let signed_bytes = if rec.method == "GET" {
                rec.query.as_bytes()
            } else {
                rec.body.as_slice()
            };
            assert!(
                verify_webhook_signature(secret, ts, signed_bytes, sig, now, 60),
                "HMAC verification failed for {} webhook",
                rec.method
            );
            assert!(
                !verify_webhook_signature("wrong-secret", ts, signed_bytes, sig, now, 60),
                "wrong secret must fail verification"
            );
        }
    }

    #[tokio::test]
    async fn admin_weighted_mt_and_mo_routes_crud_and_route_tester() {
        use smsg_core::{HttpConnector, HttpMethod, SmppClientConfig};

        let (_tmp, engine, _smsc) = setup_engine(false, false).await;

        // Seed a second SMPP connector and two HTTP connectors for MO weighted testing.
        let mut smpp2 = SmppClientConfig::new(Cid::new("smsc2").unwrap(), "127.0.0.1", 19998);
        smpp2.enabled = false;
        engine
            .config_store
            .upsert_smpp_connector(&smpp2)
            .await
            .unwrap();
        engine
            .config_store
            .upsert_http_connector(&HttpConnector {
                cid: Cid::new("hook_v1").unwrap(),
                base_url: "http://127.0.0.1:18080/v1".into(),
                method: HttpMethod::Post,
            })
            .await
            .unwrap();
        engine.reload_snapshot().await.unwrap();

        let app = admin_router(engine.clone(), Some("secret".into()), false);
        let auth = "Bearer secret";

        // 1. Invalid weighted MT route (all-zero weights) is rejected with 400.
        let bad_resp = app
            .clone()
            .oneshot(
                Request::post("/admin/routes/mt")
                    .header(header::AUTHORIZATION, auth)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"order":40,"filters":[],"kind":{"Weighted":[{"cid":"smsc1","weight":0}]},"rate":10000}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);

        // 2. Valid weighted MT route is accepted (using `cid` alias and `connector`).
        let ok_resp = app
            .clone()
            .oneshot(
                Request::post("/admin/routes/mt")
                    .header(header::AUTHORIZATION, auth)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"order":40,"filters":[{"DestinationAddr":"^62811"}],"kind":{"Weighted":[{"connector":"smsc1","weight":70},{"cid":"smsc2","weight":30}]},"rate":12500}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_resp.status(), StatusCode::OK);

        // 3. Dry-run MT route test reports Weighted kind, connectors, and weight shares.
        let test_resp = app
            .clone()
            .oneshot(
                Request::post("/admin/routes/test")
                    .header(header::AUTHORIZATION, auth)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"direction":"mt","destination_addr":"6281199999"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(test_resp.status(), StatusCode::OK);
        let test_json: serde_json::Value =
            serde_json::from_str(&body_str(test_resp).await).unwrap();
        assert_eq!(test_json["matched"], true);
        assert_eq!(test_json["order"], 40);
        assert_eq!(test_json["kind"], "Weighted");
        assert_eq!(
            test_json["connectors"],
            serde_json::json!(["smsc1", "smsc2"])
        );
        assert_eq!(test_json["weights"].as_array().unwrap().len(), 2);
        assert_eq!(test_json["weights"][0]["weight"], 70);
        assert_eq!(test_json["weights"][0]["configured_percent"], 70.0);
        assert_eq!(test_json["weights"][1]["weight"], 30);
        assert_eq!(test_json["weights"][1]["configured_percent"], 30.0);

        // 4. Weighted MO route with one available HTTP connector (`hook_v1`) and one missing (`hook_v2`)
        //    dynamically computes live effective_percent = 100.0% for hook_v1 and 0.0% for hook_v2.
        let mo_resp = app
            .clone()
            .oneshot(
                Request::post("/admin/routes/mo")
                    .header(header::AUTHORIZATION, auth)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"order":25,"filters":[],"kind":{"Weighted":[{"connector":{"Http":"hook_v1"},"weight":60},{"connector":{"Http":"hook_v2"},"weight":40}]}}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(mo_resp.status(), StatusCode::OK);

        let mo_test = app
            .clone()
            .oneshot(
                Request::post("/admin/routes/test")
                    .header(header::AUTHORIZATION, auth)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"direction":"mo","destination_addr":"9988"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(mo_test.status(), StatusCode::OK);
        let mo_json: serde_json::Value = serde_json::from_str(&body_str(mo_test).await).unwrap();
        assert_eq!(mo_json["kind"], "Weighted");
        assert_eq!(mo_json["connector"], "http:hook_v1");
        assert_eq!(mo_json["weights"][0]["available"], true);
        assert_eq!(mo_json["weights"][0]["configured_percent"], 60.0);
        assert_eq!(mo_json["weights"][0]["effective_percent"], 100.0);
        assert_eq!(mo_json["weights"][1]["available"], false);
        assert_eq!(mo_json["weights"][1]["configured_percent"], 40.0);
        assert_eq!(mo_json["weights"][1]["effective_percent"], 0.0);

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn admin_detailed_stats_users_connectors_and_smpps() {
        use smsg_core::BindMode;
        use std::sync::atomic::Ordering;

        let (_dir, engine, smsc_h) = setup_engine(false, true).await;
        let app = admin_router(engine.clone(), Some("stats-secret".into()), false);
        let auth = "Bearer stats-secret";

        // Seed per-user SMPP activity and global SMPP server timestamps.
        let alice_stats = engine.smpp_registry.user_stats("alice");
        alice_stats.inc_bound(BindMode::Transmitter);
        alice_stats.inc_bound(BindMode::Transceiver);
        alice_stats
            .submit_sm_request_count
            .store(15, Ordering::Relaxed);
        alice_stats.submit_sm_count.store(14, Ordering::Relaxed);
        alice_stats
            .submit_sm_error_count
            .store(1, Ordering::Relaxed);
        alice_stats
            .deliver_sm_request_count
            .store(6, Ordering::Relaxed);
        alice_stats.deliver_sm_count.store(5, Ordering::Relaxed);
        alice_stats
            .deliver_sm_error_count
            .store(1, Ordering::Relaxed);
        alice_stats
            .throttled_error_count
            .store(2, Ordering::Relaxed);
        alice_stats.touch();

        engine.smpp_stats.touch_received();
        engine.smpp_stats.touch_sent();
        engine
            .smpp_stats
            .last_received_elink_at_unix
            .store(1_700_000_011, Ordering::Relaxed);
        engine
            .smpp_stats
            .last_sent_elink_at_unix
            .store(1_700_000_022, Ordering::Relaxed);

        // 1. GET /admin/stats includes enriched smpp_connectors fields & smpps timestamps.
        let r = app
            .clone()
            .oneshot(
                Request::get("/admin/stats")
                    .header(header::AUTHORIZATION, auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let stats: serde_json::Value = serde_json::from_str(&body_str(r).await).unwrap();
        assert!(
            stats["smpps"]["last_received_pdu_at_unix"]
                .as_u64()
                .unwrap()
                > 0
        );
        assert!(stats["smpps"]["last_sent_pdu_at_unix"].as_u64().unwrap() > 0);
        assert_eq!(stats["smpps"]["last_received_elink_at_unix"], 1_700_000_011);
        assert_eq!(stats["smpps"]["last_sent_elink_at_unix"], 1_700_000_022);

        let conn_stats = &stats["smpp_connectors"]["smsc1"];
        assert_eq!(conn_stats["is_bound"], true);
        assert_eq!(conn_stats["throttled_error_count"], 0);
        assert_eq!(conn_stats["timeout_count"], 0);
        assert!(conn_stats["elink_count"].is_u64());
        assert_eq!(conn_stats["data_sm_count"], 0);
        assert!(conn_stats["effective_window"].as_u64().unwrap() > 0);
        assert!(conn_stats["last_activity_unix"].as_u64().unwrap() > 0);
        assert!(conn_stats["created_at_unix"].as_u64().unwrap() > 0);

        // 2. GET /admin/stats/users merges config users + UserSmppStatsSnapshot + live quotas.
        let r = app
            .clone()
            .oneshot(
                Request::get("/admin/stats/users")
                    .header(header::AUTHORIZATION, auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let users_stats: Vec<serde_json::Value> = serde_json::from_str(&body_str(r).await).unwrap();
        assert_eq!(users_stats.len(), 1);
        assert_eq!(users_stats[0]["uid"], "u1");
        assert_eq!(users_stats[0]["system_id"], "alice");
        assert_eq!(users_stats[0]["bound_tx"], 1);
        assert_eq!(users_stats[0]["bound_rx"], 0);
        assert_eq!(users_stats[0]["bound_trx"], 1);
        assert_eq!(users_stats[0]["bound_total"], 2);
        assert_eq!(users_stats[0]["submit_sm_request_count"], 15);
        assert_eq!(users_stats[0]["submit_sm_count"], 14);
        assert_eq!(users_stats[0]["submit_sm_error_count"], 1);
        assert_eq!(users_stats[0]["deliver_sm_count"], 5);
        assert_eq!(users_stats[0]["throttled_error_count"], 2);
        assert!(users_stats[0]["last_activity_unix"].as_u64().unwrap() > 0);
        assert_eq!(users_stats[0]["quotas"]["balance"], 10_000_000);
        assert_eq!(users_stats[0]["quotas"]["submit_sm_count"], 100);

        // 3. GET /admin/stats/users/{uid} (200 + 404).
        let r = app
            .clone()
            .oneshot(
                Request::get("/admin/stats/users/u1")
                    .header(header::AUTHORIZATION, auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let one_user: serde_json::Value = serde_json::from_str(&body_str(r).await).unwrap();
        assert_eq!(one_user["uid"], "u1");
        assert_eq!(one_user["bound_total"], 2);

        let r = app
            .clone()
            .oneshot(
                Request::get("/admin/stats/users/missing_u")
                    .header(header::AUTHORIZATION, auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND);

        // 4. GET /admin/stats/connectors/{cid} (200 + 404).
        let r = app
            .clone()
            .oneshot(
                Request::get("/admin/stats/connectors/smsc1")
                    .header(header::AUTHORIZATION, auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let one_conn: serde_json::Value = serde_json::from_str(&body_str(r).await).unwrap();
        assert_eq!(one_conn["cid"], "smsc1");
        assert_eq!(one_conn["enabled"], true);
        assert_eq!(one_conn["is_bound"], true);
        assert!(one_conn["effective_window"].as_u64().unwrap() > 0);
        assert_eq!(one_conn["sessions"].as_array().unwrap().len(), 1);

        let r = app
            .clone()
            .oneshot(
                Request::get("/admin/stats/connectors/no_such_cid")
                    .header(header::AUTHORIZATION, auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND);

        // 5. GET /admin/stats/smpps.
        let r = app
            .oneshot(
                Request::get("/admin/stats/smpps")
                    .header(header::AUTHORIZATION, auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let smpps: serde_json::Value = serde_json::from_str(&body_str(r).await).unwrap();
        assert_eq!(smpps["last_received_elink_at_unix"], 1_700_000_011);
        assert_eq!(smpps["last_sent_elink_at_unix"], 1_700_000_022);

        if let Some(h) = smsc_h {
            h.abort();
        }
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn admin_gid_filter_partial_patch_single_gets_and_route_flush() {
        use smsg_core::{HttpConnector, HttpMethod};
        use smsg_engine::AuditEvent;

        let (_dir, engine, _h) = setup_engine(false, false).await;

        // Seed second group and second user for ?gid= filtering.
        let g2 = Gid::new("g2").unwrap();
        engine
            .config_store
            .upsert_group(&Group::new(g2.clone()))
            .await
            .unwrap();
        let u2 = User::new(
            Uid::new("u2").unwrap(),
            g2,
            "bob",
            PasswordHash::from_legacy_md5_plain("bobpw"),
        );
        engine.config_store.upsert_user(&u2).await.unwrap();
        engine
            .config_store
            .upsert_http_connector(&HttpConnector {
                cid: Cid::new("hook1").unwrap(),
                base_url: "http://127.0.0.1:18080/mo".into(),
                method: HttpMethod::Post,
            })
            .await
            .unwrap();
        engine.reload_snapshot().await.unwrap();

        let app = admin_router(engine.clone(), Some("crud-secret".into()), false);
        let auth = "Bearer crud-secret";

        // 1. GET /admin/users?gid=g1 returns only u1; ?gid=g2 returns only u2.
        let r = app
            .clone()
            .oneshot(
                Request::get("/admin/users?gid=g1")
                    .header(header::AUTHORIZATION, auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let g1_body = body_str(r).await;
        assert!(!g1_body.contains("\"password\""));
        let g1_users: Vec<RedactedUser> = serde_json::from_str(&g1_body).unwrap();
        assert_eq!(g1_users.len(), 1);
        assert_eq!(g1_users[0].uid.as_str(), "u1");

        let r = app
            .clone()
            .oneshot(
                Request::get("/admin/users?gid=g2")
                    .header(header::AUTHORIZATION, auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let g2_users: Vec<RedactedUser> = serde_json::from_str(&body_str(r).await).unwrap();
        assert_eq!(g2_users.len(), 1);
        assert_eq!(g2_users[0].uid.as_str(), "u2");

        // 2. PATCH /admin/users/{uid} partial update WITHOUT resending password.
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PATCH)
                    .uri("/admin/users/u1")
                    .header(header::AUTHORIZATION, auth)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "enabled": false,
                            "mt": {
                                "defaults": { "source_address": "ACME" },
                                "value_filters": { "source_address": "^ACME$" },
                                "authorizations": { "http_bulk": true },
                                "quotas": { "balance": 25_000_000 }
                            },
                            "smpps": { "max_bindings": 4 }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let patched_raw = body_str(r).await;
        assert!(!patched_raw.contains("\"password\""));
        let patched: RedactedUser = serde_json::from_str(&patched_raw).unwrap();
        assert!(!patched.enabled);
        // Unspecified fields preserved:
        assert_eq!(patched.gid.as_str(), "g1");
        assert_eq!(patched.username.as_str(), "alice");
        let stored_u1 = engine
            .config_store
            .get_user(&Uid::new("u1").unwrap())
            .await
            .unwrap()
            .unwrap();
        assert!(stored_u1.password.verify("secret"), "password preserved");
        assert!(patched.mt.authorizations.http_send);
        assert!(patched.mt.authorizations.http_bulk);
        assert_eq!(patched.mt.defaults.source_address.as_deref(), Some("ACME"));
        assert_eq!(patched.mt.value_filters.source_address, "^ACME$");
        assert_eq!(patched.mt.value_filters.destination_address, ".*");
        assert_eq!(
            patched.mt.quotas.balance,
            Some(Money::from_micros(25_000_000))
        );
        assert_eq!(patched.mt.quotas.submit_sm_count, Some(100));
        assert_eq!(patched.smpps.max_bindings, Some(4));
        assert!(patched.smpps.bind);

        // Live ledger was updated too.
        assert_eq!(
            engine
                .ledger
                .get_quotas(&Uid::new("u1").unwrap())
                .unwrap()
                .balance,
            Some(Money::from_micros(25_000_000))
        );

        // PATCH password + clear nullable fields; audit must never leak password!
        let new_pw = "NewUltraSecretPw!99";
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PATCH)
                    .uri("/admin/users/u1")
                    .header(header::AUTHORIZATION, auth)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "password": new_pw,
                            "mt": { "defaults": { "source_address": null } },
                            "smpps": { "max_bindings": null }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let patched2_raw = body_str(r).await;
        assert!(!patched2_raw.contains(new_pw));
        assert!(!patched2_raw.contains("\"password\""));
        let patched2: RedactedUser = serde_json::from_str(&patched2_raw).unwrap();
        let stored_u1_after = engine
            .config_store
            .get_user(&Uid::new("u1").unwrap())
            .await
            .unwrap()
            .unwrap();
        assert!(stored_u1_after.password.verify(new_pw));
        assert!(patched2.mt.defaults.source_address.is_none());
        assert!(patched2.smpps.max_bindings.is_none());
        // Previously set value_filter still untouched:
        assert_eq!(patched2.mt.value_filters.source_address, "^ACME$");

        // Invalid regex in PATCH -> 400.
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PATCH)
                    .uri("/admin/users/u1")
                    .header(header::AUTHORIZATION, auth)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"mt":{"value_filters":{"destination_address":"[unclosed"}}}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);

        // 3. GET /admin/connectors/smpp/{cid} and PATCH /admin/connectors/smpp/{cid}.
        let r = app
            .clone()
            .oneshot(
                Request::get("/admin/connectors/smpp/smsc1")
                    .header(header::AUTHORIZATION, auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let c_raw = body_str(r).await;
        assert!(!c_raw.contains("\"password\""));
        let c: RedactedSmppClientConfig = serde_json::from_str(&c_raw).unwrap();
        assert_eq!(c.cid.as_str(), "smsc1");

        let conn_pw = "CarrierSecretPass!77";
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PATCH)
                    .uri("/admin/connectors/smpp/smsc1")
                    .header(header::AUTHORIZATION, auth)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "port": 2777,
                            "binds": 3,
                            "submit_throughput": 50.5,
                            "source_addr": "BRAND",
                            "auto_detect_ton_npi": true,
                            "password": conn_pw
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let c_patched_raw = body_str(r).await;
        assert!(!c_patched_raw.contains(conn_pw));
        assert!(!c_patched_raw.contains("\"password\""));
        let c_patched: RedactedSmppClientConfig = serde_json::from_str(&c_patched_raw).unwrap();
        assert_eq!(c_patched.host, "127.0.0.1"); // untouched
        assert_eq!(c_patched.port, 2777);
        assert_eq!(c_patched.binds, 3);
        assert_eq!(c_patched.submit_throughput, 50.5);
        assert_eq!(c_patched.source_addr.as_deref(), Some("BRAND"));
        assert!(c_patched.auto_detect_ton_npi);
        assert!(c_patched.password_set);
        let stored_smsc1 = engine
            .config_store
            .get_smpp_connector(&Cid::new("smsc1").unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored_smsc1.password.as_str(), conn_pw);

        // Invalid binds = 0 -> 400.
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PATCH)
                    .uri("/admin/connectors/smpp/smsc1")
                    .header(header::AUTHORIZATION, auth)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"binds":0}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);

        // 4. GET /admin/connectors/http/{cid} (200 + 404).
        let r = app
            .clone()
            .oneshot(
                Request::get("/admin/connectors/http/hook1")
                    .header(header::AUTHORIZATION, auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let hc: HttpConnector = serde_json::from_str(&body_str(r).await).unwrap();
        assert_eq!(hc.cid.as_str(), "hook1");

        let r = app
            .clone()
            .oneshot(
                Request::get("/admin/connectors/http/nope")
                    .header(header::AUTHORIZATION, auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND);

        // 5. POST + GET /admin/filters/{fid} (200 + 404).
        let r = app
            .clone()
            .oneshot(
                Request::post("/admin/filters")
                    .header(header::AUTHORIZATION, auth)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"fid":"f_otp","filter":{"Tag":"otp"}}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);

        let r = app
            .clone()
            .oneshot(
                Request::get("/admin/filters/f_otp")
                    .header(header::AUTHORIZATION, auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let f_rec: serde_json::Value = serde_json::from_str(&body_str(r).await).unwrap();
        assert_eq!(f_rec["fid"], "f_otp");

        let r = app
            .clone()
            .oneshot(
                Request::get("/admin/filters/f_missing")
                    .header(header::AUTHORIZATION, auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND);

        // 6. GET /admin/routes/mt/{order} & DELETE /admin/routes/mt (flush).
        let r = app
            .clone()
            .oneshot(
                Request::post("/admin/routes/mt")
                    .header(header::AUTHORIZATION, auth)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"order":10,"filters":[{"Tag":"otp"}],"kind":{"Static":"smsc1"},"rate":10000}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);

        let r = app
            .clone()
            .oneshot(
                Request::get("/admin/routes/mt/10")
                    .header(header::AUTHORIZATION, auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let mt_one: MtRoute = serde_json::from_str(&body_str(r).await).unwrap();
        assert_eq!(mt_one.order, 10);

        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri("/admin/routes/mt")
                    .header(header::AUTHORIZATION, auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let mt_flush: serde_json::Value = serde_json::from_str(&body_str(r).await).unwrap();
        assert_eq!(mt_flush["flushed"], 2); // order 0 + order 10

        let r = app
            .clone()
            .oneshot(
                Request::get("/admin/routes/mt/10")
                    .header(header::AUTHORIZATION, auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND);

        // 7. GET /admin/routes/mo/{order} & DELETE /admin/routes/mo (flush).
        for order in [0u32, 15u32] {
            let body = if order == 0 {
                r#"{"order":0,"filters":[],"kind":{"Default":{"Http":"hook1"}}}"#
            } else {
                r#"{"order":15,"filters":[],"kind":{"Static":{"Http":"hook1"}}}"#
            };
            let r = app
                .clone()
                .oneshot(
                    Request::post("/admin/routes/mo")
                        .header(header::AUTHORIZATION, auth)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
        }

        let r = app
            .clone()
            .oneshot(
                Request::get("/admin/routes/mo/15")
                    .header(header::AUTHORIZATION, auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);

        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri("/admin/routes/mo")
                    .header(header::AUTHORIZATION, auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let mo_flush: serde_json::Value = serde_json::from_str(&body_str(r).await).unwrap();
        assert_eq!(mo_flush["flushed"], 2);

        let r = app
            .clone()
            .oneshot(
                Request::get("/admin/routes/mo/15")
                    .header(header::AUTHORIZATION, auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND);

        // 8. Verify audit log recorded patch & flush events without leaking secrets.
        let r = app
            .oneshot(
                Request::get("/admin/audit?limit=50")
                    .header(header::AUTHORIZATION, auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let raw_audit = body_str(r).await;
        assert!(!raw_audit.contains(new_pw));
        assert!(!raw_audit.contains(conn_pw));
        assert!(!raw_audit.contains("$argon2"));
        let events: Vec<AuditEvent> = serde_json::from_str(&raw_audit).unwrap();
        let names: Vec<&str> = events.iter().map(|e| e.event.as_str()).collect();
        assert!(names.contains(&"user.patch"));
        assert!(names.contains(&"connector.smpp.patch"));
        assert!(names.contains(&"route.mt.flush"));
        assert!(names.contains(&"route.mo.flush"));

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn admin_cors_preflight_allowed_disallowed_and_disabled() {
        let (_dir, engine, _h) = setup_engine(false, false).await;
        let auth = "Bearer cors-token";

        // 1. Default router (CORS disabled) emits no Access-Control-Allow-Origin.
        let app_no_cors = admin_router(engine.clone(), Some("cors-token".into()), false);
        let r = app_no_cors
            .oneshot(
                Request::get("/admin/stats")
                    .header(header::AUTHORIZATION, auth)
                    .header(header::ORIGIN, "https://admin.example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert!(
            r.headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .is_none()
        );

        // 2. Router with explicit allowed origin.
        let origins = vec!["https://admin.example.com".to_owned()];
        let app =
            admin_router_with_cors(engine.clone(), Some("cors-token".into()), false, &origins);

        // Preflight OPTIONS with allowed Origin succeeds (204) WITHOUT Authorization header!
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::OPTIONS)
                    .uri("/admin/users")
                    .header(header::ORIGIN, "https://admin.example.com")
                    .header(header::ACCESS_CONTROL_REQUEST_METHOD, "PATCH")
                    .header(
                        header::ACCESS_CONTROL_REQUEST_HEADERS,
                        "Authorization, Content-Type",
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            r.headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .unwrap(),
            "https://admin.example.com"
        );
        assert_eq!(
            r.headers()
                .get(header::ACCESS_CONTROL_ALLOW_HEADERS)
                .unwrap(),
            "Authorization, Content-Type"
        );
        assert!(
            r.headers()
                .get(header::ACCESS_CONTROL_ALLOW_METHODS)
                .unwrap()
                .to_str()
                .unwrap()
                .contains("PATCH")
        );
        assert_eq!(r.headers().get(header::VARY).unwrap(), "Origin");
        assert!(
            r.headers()
                .get(header::ACCESS_CONTROL_ALLOW_CREDENTIALS)
                .is_none()
        );

        // Preflight OPTIONS with disallowed Origin is rejected (403) and omits ACAO.
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::OPTIONS)
                    .uri("/admin/users")
                    .header(header::ORIGIN, "https://evil.example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        assert!(
            r.headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .is_none()
        );
        assert_eq!(r.headers().get(header::VARY).unwrap(), "Origin");

        // GET with allowed Origin + valid token -> 200 + ACAO.
        let r = app
            .clone()
            .oneshot(
                Request::get("/admin/stats")
                    .header(header::AUTHORIZATION, auth)
                    .header(header::ORIGIN, "https://admin.example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(
            r.headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .unwrap(),
            "https://admin.example.com"
        );
        assert_eq!(r.headers().get(header::VARY).unwrap(), "Origin");

        // GET with allowed Origin + NO token -> 401 (Bearer auth still enforced) + ACAO.
        let r = app
            .clone()
            .oneshot(
                Request::get("/admin/stats")
                    .header(header::ORIGIN, "https://admin.example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            r.headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .unwrap(),
            "https://admin.example.com"
        );

        // GET with disallowed Origin + valid token -> 200 without ACAO.
        let r = app
            .oneshot(
                Request::get("/admin/stats")
                    .header(header::AUTHORIZATION, auth)
                    .header(header::ORIGIN, "https://evil.example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert!(
            r.headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .is_none()
        );
        assert_eq!(r.headers().get(header::VARY).unwrap(), "Origin");

        // 3. Wildcard "*" origin emits "*" (never with credentials).
        let wildcard = vec!["*".to_owned()];
        let app_wild =
            admin_router_with_cors(engine.clone(), Some("cors-token".into()), false, &wildcard);
        let r = app_wild
            .oneshot(
                Request::builder()
                    .method(Method::OPTIONS)
                    .uri("/admin/stats")
                    .header(header::ORIGIN, "https://any-host.example.org")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            r.headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .unwrap(),
            "*"
        );
        assert!(
            r.headers()
                .get(header::ACCESS_CONTROL_ALLOW_CREDENTIALS)
                .is_none()
        );

        engine.shutdown().await;
    }

    #[tokio::test]
    async fn admin_dlq_replay_recharges_by_default_returns_402_and_supports_complimentary() {
        use bytes::Bytes;
        use chrono::Utc;
        use compact_str::CompactString;
        use smsg_core::{Money, Uid};
        use smsg_store::{
            ChargeToken, EgressDisposition, EgressOutcome, IngressEnvelope, MessageLog, MtPart,
            PartitionKey,
        };
        use uuid::Uuid;

        let dir = tempfile::tempdir().unwrap();
        let engine = GatewayEngine::open(dir.path(), EngineConfig::default())
            .await
            .unwrap();
        let cid = Cid::new("smsc1").unwrap();
        let key = PartitionKey::new(cid.clone(), 0);

        engine
            .config_store
            .upsert_group(&Group::new(Gid::new("g1").unwrap()))
            .await
            .unwrap();
        let mut u = User::new(
            Uid::new("u_dlq_http").unwrap(),
            Gid::new("g1").unwrap(),
            "dlq_http_user",
            PasswordHash::from_legacy_md5_plain("pw"),
        );
        u.mt.quotas.balance = Some(Money::from_f64_rounded(1.0));
        u.mt.quotas.submit_sm_count = Some(5);
        engine.config_store.upsert_user(&u).await.unwrap();
        engine.reload_snapshot().await.unwrap();

        // Seed two dead-lettered messages with ChargeToken (early=0.40, late=0.60, parts=1).
        let uid = Uid::new_unchecked("u_dlq_http");
        for dst in ["6281110001", "6281110002"] {
            let parent = Uuid::now_v7();
            let part = MtPart {
                parent_msg_id: parent,
                part_no: 1,
                total_parts: 1,
                cid: cid.clone(),
                priority: 0,
                source_addr: CompactString::new("ACME"),
                destination_addr: CompactString::new(dst),
                short_message: Bytes::from_static(b"hello"),
                data_coding: 0,
                esm_class: 0x03,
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
                custom_tlvs: Default::default(),
                sar_ref: None,
                created_at: Utc::now(),
                expires_at: None,
                traceparent: None,
                client_ref: None,
                uid: Some(CompactString::new("u_dlq_http")),
                gid: Some(CompactString::new("g1")),
                source_connector: None,
                unit_rate_micros: 1_000_000,
                total_charge_micros: 1_000_000,
                tags: Default::default(),
            };
            engine
                .message_log
                .append_ingress(IngressEnvelope {
                    parent_msg_id: parent,
                    parts: [part].into_iter().collect(),
                    charge: Some(ChargeToken {
                        uid: uid.clone(),
                        lease_id: Uuid::now_v7(),
                        lease_seq: 1,
                        early: Money::from_f64_rounded(0.4),
                        late: Money::from_f64_rounded(0.6),
                        parts: 1,
                    }),
                    dlr_origin: None,
                })
                .await
                .unwrap();
        }
        let leased = engine
            .message_log
            .lease(&key, 10, std::time::Duration::from_secs(30))
            .await
            .unwrap();
        assert_eq!(leased.len(), 2);
        for item in leased {
            engine
                .message_log
                .settle_egress(EgressDisposition {
                    record_id: item.record_id,
                    parent_msg_id: item.part.parent_msg_id,
                    part_no: item.part.part_no,
                    outcome: EgressOutcome::DeadLetter {
                        reason: CompactString::new("ESME_RINVDSTADR"),
                    },
                    settle_late_bill: None,
                    lease_generation: 0,
                })
                .await
                .unwrap();
        }

        let dlq_entries = engine.list_dlq(Some(&cid), 10).await.unwrap();
        assert_eq!(dlq_entries.len(), 2);
        let id1 = dlq_entries[0].id.clone();
        let id2 = dlq_entries[1].id.clone();

        let app = admin_router(engine.clone(), Some("admin-secret".into()), false);
        let auth = "Bearer admin-secret";

        // 1. Default billed replay succeeds, returns complimentary=false, and deducts 1.00 + 1 SMS.
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/admin/dlq/{id1}/replay"))
                    .header(header::AUTHORIZATION, auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let body: serde_json::Value = serde_json::from_str(&body_str(r).await).unwrap();
        assert_eq!(body["replayed"], true);
        assert_eq!(body["id"], id1);
        assert_eq!(body["complimentary"], false);
        let q = engine.ledger.get_quotas(&uid).unwrap();
        assert_eq!(q.balance, Some(Money::from_f64_rounded(0.6)));
        assert_eq!(q.submit_sm_count, Some(4));

        // 2. Remaining balance (0.60 - 0.60 escrowed = 0.00 available) is insufficient for id2 -> 402!
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/admin/dlq/{id2}/replay"))
                    .header(header::AUTHORIZATION, auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::PAYMENT_REQUIRED);
        assert_eq!(engine.list_dlq(Some(&cid), 10).await.unwrap().len(), 1);

        // 3. ?complimentary=true succeeds without charging and returns complimentary=true.
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/admin/dlq/{id2}/replay?complimentary=true"))
                    .header(header::AUTHORIZATION, auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let body: serde_json::Value = serde_json::from_str(&body_str(r).await).unwrap();
        assert_eq!(body["replayed"], true);
        assert_eq!(body["id"], id2);
        assert_eq!(body["complimentary"], true);
        assert!(engine.list_dlq(Some(&cid), 10).await.unwrap().is_empty());

        // Settle id2 from active queue and verify it has charge == None (cannot settle or refund).
        let replayed_parts = engine
            .message_log
            .lease(&key, 10, std::time::Duration::from_secs(30))
            .await
            .unwrap();
        let free_part = replayed_parts
            .iter()
            .find(|p| p.part.destination_addr == "6281110002")
            .expect("complimentary part re-enqueued");
        assert!(
            free_part.charge.is_none(),
            "complimentary replay must strip ChargeToken"
        );

        // 4. Verify embedded admin UI includes the confirmed "Replay (free)" control.
        let r = app
            .clone()
            .oneshot(Request::get("/ui").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let ui_html = body_str(r).await;
        assert!(ui_html.contains("Replay (free)"));
        assert!(ui_html.contains("?complimentary=true"));

        engine.shutdown().await;
    }
}
