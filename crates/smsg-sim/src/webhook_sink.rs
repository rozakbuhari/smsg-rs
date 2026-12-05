use std::collections::{HashMap, HashSet};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Query, RawQuery, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

/// Snapshot of webhook deliveries captured by [`WebhookSink`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SinkStats {
    pub total_dlr: u64,
    pub unique_dlr_keys: u64,
    pub duplicate_dlr: u64,
    pub total_mo: u64,
    pub mo_payloads: Vec<String>,
}

#[derive(Default)]
struct SinkInner {
    total_dlr: u64,
    seen_dlr_keys: HashSet<String>,
    duplicate_dlr: u64,
    total_mo: u64,
    mo_payloads: Vec<String>,
}

struct SinkState {
    response_status: AtomicU16,
    inner: Mutex<SinkInner>,
}

/// Axum HTTP server accepting `GET` & `POST` on `/dlr`, `/mo`, and `/callback`,
/// replying `200 OK` with body `ACK/Jasmin` (or a configurable failure status
/// for retry testing) and tracking duplicate DLR deliveries and MO payloads.
pub struct WebhookSink {
    local_addr: SocketAddr,
    state: Arc<SinkState>,
    cancel: CancellationToken,
}

impl WebhookSink {
    /// Starts the webhook sink listening on `bind_addr` with default `200 OK` responses.
    pub async fn start(bind_addr: SocketAddr) -> io::Result<Self> {
        Self::start_with_status(bind_addr, StatusCode::OK).await
    }

    /// Starts the webhook sink listening on `bind_addr` with a custom initial HTTP status code.
    pub async fn start_with_status(bind_addr: SocketAddr, status: StatusCode) -> io::Result<Self> {
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;

        let state = Arc::new(SinkState {
            response_status: AtomicU16::new(status.as_u16()),
            inner: Mutex::new(SinkInner::default()),
        });

        let app = Router::new()
            .route("/dlr", get(handle_dlr).post(handle_dlr))
            .route("/callback", get(handle_dlr).post(handle_dlr))
            .route("/mo", get(handle_mo).post(handle_mo))
            .with_state(Arc::clone(&state));

        let cancel = CancellationToken::new();
        let shutdown_cancel = cancel.clone();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    shutdown_cancel.cancelled().await;
                })
                .await;
        });

        Ok(Self {
            local_addr,
            state,
            cancel,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn base_url(&self) -> String {
        format!("http://{}", self.local_addr)
    }

    /// Dynamically updates the HTTP status returned by `/dlr`, `/mo`, and `/callback`.
    pub fn set_response_status(&self, status: StatusCode) {
        self.state
            .response_status
            .store(status.as_u16(), Ordering::Relaxed);
    }

    /// Returns a snapshot of captured DLR/MO statistics.
    pub fn stats(&self) -> SinkStats {
        let guard = self.state.inner.lock();
        SinkStats {
            total_dlr: guard.total_dlr,
            unique_dlr_keys: guard.seen_dlr_keys.len() as u64,
            duplicate_dlr: guard.duplicate_dlr,
            total_mo: guard.total_mo,
            mo_payloads: guard.mo_payloads.clone(),
        }
    }

    /// Clears all captured counters, keys, and payloads.
    pub fn reset_stats(&self) {
        let mut guard = self.state.inner.lock();
        guard.total_dlr = 0;
        guard.seen_dlr_keys.clear();
        guard.duplicate_dlr = 0;
        guard.total_mo = 0;
        guard.mo_payloads.clear();
    }

    pub fn shutdown(&self) {
        self.cancel.cancel();
    }
}

impl Drop for WebhookSink {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

fn current_response(state: &SinkState) -> (StatusCode, &'static str) {
    let code = state.response_status.load(Ordering::Relaxed);
    let status = StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    if status.is_success() {
        (status, "ACK/Jasmin")
    } else {
        (status, "ERR")
    }
}

fn extract_dlr_key(
    query: &HashMap<String, String>,
    raw_query: Option<&str>,
    body: &Bytes,
) -> String {
    // 1. Try structured query parameters first.
    if let Some(key) = key_from_map(query) {
        return key;
    }

    // 2. Try parsing POST body as JSON object or form-urlencoded.
    if !body.is_empty() {
        if let Ok(json_val) = serde_json::from_slice::<serde_json::Value>(body)
            && let Some(obj) = json_val.as_object()
        {
            let mut map = HashMap::new();
            for (k, v) in obj {
                if let Some(s) = v.as_str() {
                    map.insert(k.clone(), s.to_owned());
                } else {
                    map.insert(k.clone(), v.to_string());
                }
            }
            if let Some(key) = key_from_map(&map) {
                return key;
            }
        }
        let body_str = String::from_utf8_lossy(body);
        let form_map: HashMap<String, String> = body_str
            .split('&')
            .filter_map(|pair| {
                let (k, v) = pair.split_once('=')?;
                Some((k.to_owned(), v.to_owned()))
            })
            .collect();
        if let Some(key) = key_from_map(&form_map) {
            return key;
        }
        return body_str.into_owned();
    }

    // 3. Fall back to raw query string.
    raw_query.unwrap_or_default().to_owned()
}

fn key_from_map(map: &HashMap<String, String>) -> Option<String> {
    let id = map
        .get("id")
        .or_else(|| map.get("message_id"))
        .or_else(|| map.get("smsc_id"))
        .or_else(|| map.get("batch_id"))?;
    let stat = map
        .get("message_status")
        .or_else(|| map.get("stat"))
        .or_else(|| map.get("status"));
    Some(match stat {
        Some(s) => format!("{id}:{s}"),
        None => id.clone(),
    })
}

async fn handle_dlr(
    State(state): State<Arc<SinkState>>,
    Query(query): Query<HashMap<String, String>>,
    RawQuery(raw_query): RawQuery,
    body: Bytes,
) -> impl IntoResponse {
    let key = extract_dlr_key(&query, raw_query.as_deref(), &body);
    {
        let mut guard = state.inner.lock();
        guard.total_dlr += 1;
        if !guard.seen_dlr_keys.insert(key) {
            guard.duplicate_dlr += 1;
        }
    }
    current_response(&state)
}

async fn handle_mo(
    State(state): State<Arc<SinkState>>,
    RawQuery(raw_query): RawQuery,
    body: Bytes,
) -> impl IntoResponse {
    let payload = if !body.is_empty() {
        String::from_utf8_lossy(&body).into_owned()
    } else {
        raw_query.unwrap_or_default()
    };
    {
        let mut guard = state.inner.lock();
        guard.total_mo += 1;
        guard.mo_payloads.push(payload);
    }
    current_response(&state)
}
