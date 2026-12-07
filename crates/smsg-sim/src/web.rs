use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Json, Response};
use axum::routing::{get, post};
use futures_util::stream::Stream;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::net::{TcpListener, lookup_host};
use tokio::sync::{broadcast, mpsc};
use tokio_stream::StreamExt as _;
use tokio_stream::wrappers::BroadcastStream;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use uuid::Uuid;

use crate::esme::{
    EsmeBindMode, EsmeLoadConfig, EsmeLoadReport, EsmeStreamEvent, EsmeTickSnapshot,
    MessageEncodingInfo, inspect_message_encoding, run_esme_load_with_observer,
};

const LOADTEST_HTML: &str = include_str!("../assets/loadtest.html");
const MAX_HISTORY_TICKS: usize = 600;
const MAX_LOG_ENTRIES: usize = 200;
const MAX_BINDS: usize = 512;
const MAX_WINDOW: usize = 8192;
const MAX_DURATION_SECS: u64 = 3600;

/// Configuration for the embedded browser-based SMPP Load Test UI (`smsg sim web`).
#[derive(Debug, Clone)]
pub struct LoadTestWebConfig {
    pub bind: SocketAddr,
    pub default_host: String,
    pub default_port: u16,
    pub default_system_id: String,
    pub default_password: String,
}

impl Default for LoadTestWebConfig {
    fn default() -> Self {
        Self {
            bind: SocketAddr::from(([127, 0, 0, 1], 8999)),
            default_host: "127.0.0.1".to_owned(),
            default_port: 2775,
            default_system_id: "bench".to_owned(),
            default_password: "benchpw".to_owned(),
        }
    }
}

/// Request payload for `POST /api/start`.
#[derive(Debug, Clone, Deserialize)]
pub struct StartLoadTestRequest {
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default)]
    pub system_id: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub system_type: String,
    /// SMPP interface version (`0x34` = 52 for v3.4, `0x50` = 80 for v5.0).
    #[serde(default = "default_version")]
    pub version: u8,
    #[serde(default)]
    pub bind_mode: EsmeBindMode,
    #[serde(default)]
    pub tls: bool,
    #[serde(default)]
    pub tls_server_name: Option<String>,
    #[serde(default)]
    pub tls_insecure_skip_verify: bool,
    #[serde(default = "default_binds")]
    pub binds: usize,
    #[serde(default = "default_window")]
    pub window: usize,
    /// Target TPS across all binds (`0` = uncapped).
    #[serde(default)]
    pub tps: u64,
    /// Total messages to send across all binds (`None` or `Some(0)` = unlimited).
    #[serde(default)]
    pub max_messages: Option<u64>,
    /// Maximum duration in seconds (`0` = unlimited when `max_messages > 0`).
    #[serde(default = "default_duration_secs")]
    pub duration_secs: u64,
    #[serde(default = "default_source_addr")]
    pub source_addr: String,
    #[serde(default)]
    pub source_ton: u8,
    #[serde(default)]
    pub source_npi: u8,
    #[serde(default = "default_range")]
    pub source_range: u64,
    #[serde(default = "default_dest_addr")]
    pub dest_addr: String,
    #[serde(default)]
    pub dest_ton: u8,
    #[serde(default)]
    pub dest_npi: u8,
    #[serde(default = "default_range")]
    pub dest_range: u64,
    #[serde(default)]
    pub registered_delivery: u8,
    #[serde(default)]
    pub service_type: String,
    #[serde(default)]
    pub esm_class: u8,
    #[serde(default)]
    pub protocol_id: u8,
    #[serde(default)]
    pub priority_flag: u8,
    #[serde(default)]
    pub data_coding: Option<u8>,
    #[serde(default)]
    pub schedule_delivery_time: String,
    #[serde(default)]
    pub validity_period: String,
    #[serde(default = "default_message")]
    pub message: String,
    /// Post-submit grace window (seconds) to wait for trailing DLRs before unbinding (`0` = skip).
    #[serde(default = "default_dlr_drain_secs")]
    pub dlr_drain_secs: u64,
}

fn default_dlr_drain_secs() -> u64 {
    3
}

fn default_port() -> u16 {
    2775
}
fn default_version() -> u8 {
    0x34
}
fn default_binds() -> usize {
    4
}
fn default_window() -> usize {
    64
}
fn default_duration_secs() -> u64 {
    30
}
fn default_source_addr() -> String {
    "SMSG".to_owned()
}
fn default_dest_addr() -> String {
    "628123456789".to_owned()
}
fn default_range() -> u64 {
    1
}
fn default_message() -> String {
    "Hello from smsg-rs SMPP load test".to_owned()
}

#[derive(Debug, Clone, Serialize)]
struct RunConfigSummary {
    target: String,
    system_id: String,
    binds: usize,
    window: usize,
    target_tps: u64,
    max_messages: Option<u64>,
    duration_secs: u64,
    bind_mode: EsmeBindMode,
    version: u8,
    tls: bool,
}

#[derive(Debug, Clone, Serialize)]
struct LogEntry {
    ts_ms: u64,
    level: String,
    message: String,
}

#[derive(Debug, Clone, Serialize)]
struct WebDefaultsResponse {
    host: String,
    port: u16,
    system_id: String,
    password: String,
}

#[derive(Debug, Clone, Serialize)]
struct WebStateSnapshot {
    running: bool,
    run_id: Option<String>,
    started_at_ms: Option<u64>,
    config: Option<RunConfigSummary>,
    latest_tick: Option<EsmeTickSnapshot>,
    history: Vec<EsmeTickSnapshot>,
    logs: Vec<LogEntry>,
    last_report: Option<EsmeLoadReport>,
    last_error: Option<String>,
}

struct ActiveRun {
    run_id: String,
    cancel: CancellationToken,
}

struct RunnerState {
    active: Option<ActiveRun>,
    started_at_ms: Option<u64>,
    config: Option<RunConfigSummary>,
    history: Vec<EsmeTickSnapshot>,
    logs: Vec<LogEntry>,
    last_report: Option<EsmeLoadReport>,
    last_error: Option<String>,
}

struct WebAppState {
    defaults: WebDefaultsResponse,
    runner: Mutex<RunnerState>,
    events_tx: broadcast::Sender<EsmeStreamEvent>,
}

/// Running handle for the SMPP load test web UI server.
pub struct LoadTestWebServer {
    local_addr: SocketAddr,
    cancel: CancellationToken,
    handle: tokio::task::JoinHandle<()>,
}

impl LoadTestWebServer {
    /// Starts the embedded SMPP load test web server on `config.bind`.
    pub async fn start(config: LoadTestWebConfig) -> io::Result<Self> {
        let listener = TcpListener::bind(config.bind).await?;
        let local_addr = listener.local_addr()?;

        if !local_addr.ip().is_loopback() {
            warn!(
                addr = %local_addr,
                "smsg sim web is bound to a non-loopback interface; restrict network access so unauthorized users cannot initiate SMPP load tests"
            );
        }

        let (events_tx, _) = broadcast::channel::<EsmeStreamEvent>(512);
        let state = Arc::new(WebAppState {
            defaults: WebDefaultsResponse {
                host: config.default_host,
                port: config.default_port,
                system_id: config.default_system_id,
                password: config.default_password,
            },
            runner: Mutex::new(RunnerState {
                active: None,
                started_at_ms: None,
                config: None,
                history: Vec::new(),
                logs: Vec::new(),
                last_report: None,
                last_error: None,
            }),
            events_tx,
        });

        let app = build_router(state);
        let cancel = CancellationToken::new();
        let shutdown_token = cancel.clone();

        let handle = tokio::spawn(async move {
            let server = axum::serve(listener, app).with_graceful_shutdown(async move {
                shutdown_token.cancelled().await;
            });
            if let Err(err) = server.await {
                warn!(error = %err, "smsg sim web server exited with error");
            }
        });

        info!(addr = %local_addr, "SMPP load test web UI listening");
        Ok(Self {
            local_addr,
            cancel,
            handle,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn base_url(&self) -> String {
        format!("http://{}", self.local_addr)
    }

    pub async fn shutdown(self) {
        self.cancel.cancel();
        let _ = self.handle.await;
    }
}

fn build_router(state: Arc<WebAppState>) -> Router {
    Router::new()
        .route("/", get(serve_index))
        .route("/api/health", get(api_health))
        .route("/api/defaults", get(api_defaults))
        .route("/api/state", get(api_state))
        .route("/api/inspect-message", post(api_inspect_message))
        .route("/api/start", post(api_start))
        .route("/api/abort", post(api_abort))
        .route("/api/events", get(api_events))
        .with_state(state)
}

async fn serve_index() -> Response {
    let mut resp = Html(LOADTEST_HTML).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

async fn api_health() -> Json<serde_json::Value> {
    Json(serde_json::json!({ "status": "ok" }))
}

async fn api_defaults(State(state): State<Arc<WebAppState>>) -> Json<WebDefaultsResponse> {
    Json(state.defaults.clone())
}

async fn api_state(State(state): State<Arc<WebAppState>>) -> Json<WebStateSnapshot> {
    let guard = state.runner.lock();
    let latest_tick = guard.history.last().cloned();
    Json(WebStateSnapshot {
        running: guard.active.is_some(),
        run_id: guard.active.as_ref().map(|a| a.run_id.clone()),
        started_at_ms: guard.started_at_ms,
        config: guard.config.clone(),
        latest_tick,
        history: guard.history.clone(),
        logs: guard.logs.clone(),
        last_report: guard.last_report.clone(),
        last_error: guard.last_error.clone(),
    })
}

#[derive(Deserialize)]
struct InspectMessageRequest {
    message: String,
    #[serde(default)]
    data_coding: Option<u8>,
}

async fn api_inspect_message(Json(req): Json<InspectMessageRequest>) -> Json<MessageEncodingInfo> {
    Json(inspect_message_encoding(&req.message, req.data_coding))
}

async fn api_start(
    State(state): State<Arc<WebAppState>>,
    Json(req): Json<StartLoadTestRequest>,
) -> Response {
    let host = req.host.trim();
    if host.is_empty() {
        return json_error(StatusCode::BAD_REQUEST, "host is required");
    }
    if req.port == 0 {
        return json_error(StatusCode::BAD_REQUEST, "port must be between 1 and 65535");
    }
    if req.binds == 0 || req.binds > MAX_BINDS {
        return json_error(
            StatusCode::BAD_REQUEST,
            format!("binds must be between 1 and {MAX_BINDS}"),
        );
    }
    if req.window == 0 || req.window > MAX_WINDOW {
        return json_error(
            StatusCode::BAD_REQUEST,
            format!("window must be between 1 and {MAX_WINDOW}"),
        );
    }
    let max_messages = req.max_messages.filter(|&n| n > 0);
    if req.duration_secs == 0 && max_messages.is_none() {
        return json_error(
            StatusCode::BAD_REQUEST,
            "either duration_secs > 0 or max_messages > 0 is required",
        );
    }
    if req.duration_secs > MAX_DURATION_SECS {
        return json_error(
            StatusCode::BAD_REQUEST,
            format!("duration_secs must be <= {MAX_DURATION_SECS}"),
        );
    }

    let resolved = match lookup_host((host, req.port)).await {
        Ok(mut addrs) => match addrs.next() {
            Some(addr) => addr,
            None => {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    format!("could not resolve host '{host}:{}'", req.port),
                );
            }
        },
        Err(err) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                format!("DNS resolution failed for '{host}:{}': {err}", req.port),
            );
        }
    };

    let run_id = Uuid::now_v7().to_string();
    let cancel = CancellationToken::new();
    let started_at_ms = now_unix_ms();

    let summary = RunConfigSummary {
        target: format!("{host}:{} ({resolved})", req.port),
        system_id: req.system_id.clone(),
        binds: req.binds,
        window: req.window,
        target_tps: req.tps,
        max_messages,
        duration_secs: req.duration_secs,
        bind_mode: req.bind_mode,
        version: req.version,
        tls: req.tls,
    };

    {
        let mut guard = state.runner.lock();
        if guard.active.is_some() {
            return json_error(
                StatusCode::CONFLICT,
                "a load test is already running; abort it first",
            );
        }
        guard.active = Some(ActiveRun {
            run_id: run_id.clone(),
            cancel: cancel.clone(),
        });
        guard.started_at_ms = Some(started_at_ms);
        guard.config = Some(summary.clone());
        guard.history.clear();
        guard.logs.clear();
        guard.last_report = None;
        guard.last_error = None;
    }

    let tls_server_name = req
        .tls_server_name
        .filter(|s| !s.trim().is_empty())
        .or_else(|| Some(host.to_owned()));

    let load_cfg = EsmeLoadConfig {
        target: resolved,
        system_id: req.system_id,
        password: req.password,
        system_type: req.system_type,
        interface_version: req.version,
        bind_mode: req.bind_mode,
        binds: req.binds,
        window: req.window,
        rate: req.tps,
        duration: Duration::from_secs(req.duration_secs),
        max_messages,
        request_dlr: req.registered_delivery != 0,
        registered_delivery: Some(req.registered_delivery),
        source_addr: req.source_addr,
        source_addr_ton: req.source_ton,
        source_addr_npi: req.source_npi,
        source_addr_range: req.source_range.max(1),
        dest_addr: req.dest_addr,
        dest_addr_ton: req.dest_ton,
        dest_addr_npi: req.dest_npi,
        dest_addr_range: req.dest_range.max(1),
        service_type: req.service_type,
        esm_class: req.esm_class,
        protocol_id: req.protocol_id,
        priority_flag: req.priority_flag,
        data_coding: req.data_coding,
        schedule_delivery_time: req.schedule_delivery_time,
        validity_period: req.validity_period,
        message: req.message,
        tls: req.tls,
        tls_server_name,
        tls_ca_path: None,
        tls_insecure_skip_verify: req.tls_insecure_skip_verify,
        tick_interval: Duration::from_secs(1),
        dlr_drain_timeout: Duration::from_secs(req.dlr_drain_secs.min(60)),
    };

    let (obs_tx, mut obs_rx) = mpsc::channel::<EsmeStreamEvent>(256);

    // Event pump: persists snapshots/logs for browser reconnects and broadcasts over SSE.
    let pump_state = Arc::clone(&state);
    tokio::spawn(async move {
        while let Some(ev) = obs_rx.recv().await {
            {
                let mut guard = pump_state.runner.lock();
                match &ev {
                    EsmeStreamEvent::Tick(snap) => {
                        if guard.history.len() >= MAX_HISTORY_TICKS {
                            guard.history.remove(0);
                        }
                        guard.history.push(snap.clone());
                    }
                    EsmeStreamEvent::Log {
                        ts_ms,
                        level,
                        message,
                    } => {
                        if guard.logs.len() >= MAX_LOG_ENTRIES {
                            guard.logs.remove(0);
                        }
                        guard.logs.push(LogEntry {
                            ts_ms: *ts_ms,
                            level: level.clone(),
                            message: message.clone(),
                        });
                    }
                    EsmeStreamEvent::Completed(report) => {
                        guard.last_report = Some(report.clone());
                    }
                    EsmeStreamEvent::Failed { error, .. } => {
                        guard.last_error = Some(error.clone());
                    }
                }
            }
            let _ = pump_state.events_tx.send(ev);
        }
    });

    // Worker task executing the SMPP load test.
    let run_state = Arc::clone(&state);
    let run_id_clone = run_id.clone();
    tokio::spawn(async move {
        let res = run_esme_load_with_observer(load_cfg, cancel, Some(obs_tx)).await;
        let mut guard = run_state.runner.lock();
        if guard
            .active
            .as_ref()
            .is_some_and(|a| a.run_id == run_id_clone)
        {
            guard.active = None;
        }
        match res {
            Ok(report) => {
                guard.last_report = Some(report);
            }
            Err(err) => {
                guard.last_error = Some(err.to_string());
            }
        }
    });

    Json(serde_json::json!({
        "run_id": run_id,
        "target": resolved.to_string(),
        "config": summary,
    }))
    .into_response()
}

async fn api_abort(State(state): State<Arc<WebAppState>>) -> Response {
    let guard = state.runner.lock();
    if let Some(active) = &guard.active {
        active.cancel.cancel();
        let run_id = active.run_id.clone();
        drop(guard);
        let _ = state.events_tx.send(EsmeStreamEvent::Log {
            ts_ms: now_unix_ms(),
            level: "warn".to_owned(),
            message: "Abort requested by user; draining in-flight PDUs and unbinding...".to_owned(),
        });
        Json(serde_json::json!({ "aborted": true, "run_id": run_id })).into_response()
    } else {
        json_error(StatusCode::NOT_FOUND, "no load test is currently running")
    }
}

async fn api_events(
    State(state): State<Arc<WebAppState>>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = state.events_tx.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(|item| match item {
        Ok(ev) => serde_json::to_string(&ev)
            .ok()
            .map(|json| Ok(Event::default().data(json))),
        Err(_) => None,
    });
    Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(10))
            .text("keep-alive"),
    )
}

fn json_error(status: StatusCode, message: impl Into<String>) -> Response {
    (status, Json(serde_json::json!({ "error": message.into() }))).into_response()
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
