use arc_swap::ArcSwap;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::serve::{Listener, ListenerExt};
use axum::{Extension, Router};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as AutoBuilder;
use hyper_util::server::graceful::GracefulShutdown;
use hyper_util::service::TowerToHyperService;
use rustls::ServerConfig;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls_pki_types::pem::{self, PemObject};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs::File;
use std::future::Future;
use std::io::{self, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tokio_util::sync::CancellationToken;
use tower::{Layer, ServiceExt};
use tracing::{debug, info, warn};

const DEFAULT_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONCURRENT_TLS_HANDSHAKES: usize = 256;
const TLS_READY_QUEUE_CAPACITY: usize = 256;

/// Default periodic polling interval for automatic TLS certificate hot-reload (e.g., Kubernetes
/// `cert-manager` Secret rotations).
pub const DEFAULT_TLS_WATCH_INTERVAL: Duration = Duration::from_secs(30);

/// Default HTTP/1.1 header-read timeout protecting against Slowloris peers (10 seconds).
pub const DEFAULT_HTTP_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
/// Default HTTP/2 keep-alive PING interval (30 seconds).
pub const DEFAULT_HTTP2_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(30);
/// Default HTTP/2 keep-alive PING acknowledgement timeout (15 seconds).
pub const DEFAULT_HTTP2_KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(15);
/// Default maximum concurrent open HTTP connections per listener (4,096).
pub const DEFAULT_HTTP_MAX_CONNECTIONS: usize = 4096;
/// Default bounded graceful shutdown drain timeout for active HTTP connections (10 seconds).
pub const DEFAULT_HTTP_SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

/// Transport-layer hardening limits for HTTP listeners (Slowloris header-read timeout,
/// HTTP/2 keep-alives, concurrent connection cap, and bounded graceful shutdown drain).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpTransportLimits {
    /// Maximum duration allowed for an HTTP/1 client to finish sending request headers.
    pub header_read_timeout: Duration,
    /// Interval between HTTP/2 keep-alive PING frames (`None` disables keep-alive).
    pub http2_keep_alive_interval: Option<Duration>,
    /// Timeout waiting for an HTTP/2 keep-alive PING acknowledgement.
    pub http2_keep_alive_timeout: Duration,
    /// Maximum concurrent active HTTP connections accepted by a single listener.
    pub max_connections: usize,
    /// Maximum time to wait for in-flight HTTP connections to drain on shutdown.
    pub shutdown_drain_timeout: Duration,
}

impl Default for HttpTransportLimits {
    fn default() -> Self {
        Self {
            header_read_timeout: DEFAULT_HTTP_HEADER_READ_TIMEOUT,
            http2_keep_alive_interval: Some(DEFAULT_HTTP2_KEEP_ALIVE_INTERVAL),
            http2_keep_alive_timeout: DEFAULT_HTTP2_KEEP_ALIVE_TIMEOUT,
            max_connections: DEFAULT_HTTP_MAX_CONNECTIONS,
            shutdown_drain_timeout: DEFAULT_HTTP_SHUTDOWN_DRAIN_TIMEOUT,
        }
    }
}

/// Native `rustls` TLS certificate and private key paths for HTTP/REST/v2/Admin listeners.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpTlsConfig {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
}

impl HttpTlsConfig {
    pub fn new(cert_path: impl Into<PathBuf>, key_path: impl Into<PathBuf>) -> Self {
        Self {
            cert_path: cert_path.into(),
            key_path: key_path.into(),
        }
    }
}

#[allow(deprecated)]
fn ring_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn pem_error_to_io(path: &Path, kind: &str, err: pem::Error) -> io::Error {
    match err {
        pem::Error::Io(io_err) => io::Error::new(
            io_err.kind(),
            format!(
                "failed to read PEM {kind} from '{}': {io_err}",
                path.display()
            ),
        ),
        other => io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "failed to parse PEM {kind} from '{}': {other}",
                path.display()
            ),
        ),
    }
}

/// Loads a `rustls::ServerConfig` from PEM certificate chain and private key files,
/// advertising HTTP/2 (`h2`) and HTTP/1.1 (`http/1.1`) via ALPN.
pub fn load_tls_server_config_from_files(
    cert_path: &Path,
    key_path: &Path,
) -> io::Result<Arc<ServerConfig>> {
    let cert_file = File::open(cert_path).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!(
                "failed to open TLS certificate '{}': {e}",
                cert_path.display()
            ),
        )
    })?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_reader_iter(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| pem_error_to_io(cert_path, "certificates", e))?;
    if certs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("no PEM certificates found in '{}'", cert_path.display()),
        ));
    }

    let key_file = File::open(key_path).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!(
                "failed to open TLS private key '{}': {e}",
                key_path.display()
            ),
        )
    })?;
    let mut key_reader = BufReader::new(key_file);
    let key = match PrivateKeyDer::from_pem_reader(&mut key_reader) {
        Ok(key) => key,
        Err(pem::Error::NoItemsFound) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("no PEM private key found in '{}'", key_path.display()),
            ));
        }
        Err(err) => return Err(pem_error_to_io(key_path, "private key", err)),
    };

    let mut server_cfg = ServerConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("failed to configure TLS protocol versions: {e}"),
            )
        })?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid TLS certificate/key pair: {e}"),
            )
        })?;
    server_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(server_cfg))
}

/// Loads a `rustls::ServerConfig` from PEM certificate chain and private key files,
/// advertising HTTP/2 (`h2`) and HTTP/1.1 (`http/1.1`) via ALPN.
pub fn load_tls_server_config(cfg: &HttpTlsConfig) -> io::Result<Arc<ServerConfig>> {
    load_tls_server_config_from_files(&cfg.cert_path, &cfg.key_path)
}

/// Lock-free hot-reloadable TLS server configuration for HTTP/REST/v2/Admin listeners
/// backed by [`ArcSwap<ServerConfig>`].
///
/// Existing HTTP/1.1 and HTTP/2 connections continue using the certificate they shook hands with,
/// while every newly accepted connection immediately observes reloaded certificates.
#[derive(Clone)]
pub struct ReloadableHttpTls {
    inner: Arc<ArcSwap<ServerConfig>>,
}

impl fmt::Debug for ReloadableHttpTls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReloadableHttpTls").finish_non_exhaustive()
    }
}

impl ReloadableHttpTls {
    pub fn new(initial: Arc<ServerConfig>) -> Self {
        Self {
            inner: Arc::new(ArcSwap::from(initial)),
        }
    }

    pub fn from_config(cfg: &HttpTlsConfig) -> io::Result<Self> {
        Ok(Self::new(load_tls_server_config(cfg)?))
    }

    pub fn from_files(cert_path: &Path, key_path: &Path) -> io::Result<Self> {
        Ok(Self::new(load_tls_server_config_from_files(
            cert_path, key_path,
        )?))
    }

    pub fn reload(&self, cfg: &HttpTlsConfig) -> io::Result<()> {
        self.reload_from_files(&cfg.cert_path, &cfg.key_path)
    }

    pub fn reload_from_files(&self, cert_path: &Path, key_path: &Path) -> io::Result<()> {
        let next = load_tls_server_config_from_files(cert_path, key_path)?;
        self.inner.store(next);
        Ok(())
    }

    /// Returns a [`TlsAcceptor`] bound to the current active certificate configuration.
    pub fn acceptor(&self) -> TlsAcceptor {
        TlsAcceptor::from(self.inner.load_full())
    }
}

/// Per-listener outcome returned by [`TlsReloadRegistry::reload_all`] and `POST /admin/tls/reload`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsListenerReloadResult {
    pub listener: String,
    pub cert_path: String,
    pub key_path: String,
    pub reloaded: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// JSON summary returned by [`TlsReloadRegistry::reload_all`] and `POST /admin/tls/reload`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsReloadSummary {
    /// `"ok"` when `failed == 0`, `"partial_error"` when some listeners reloaded and others failed,
    /// or `"error"` when all attempted listeners failed.
    pub status: String,
    pub total: usize,
    pub reloaded: usize,
    pub failed: usize,
    pub listeners: Vec<TlsListenerReloadResult>,
}

impl TlsReloadSummary {
    pub fn from_results(listeners: Vec<TlsListenerReloadResult>) -> Self {
        let total = listeners.len();
        let reloaded = listeners.iter().filter(|r| r.reloaded).count();
        let failed = listeners.iter().filter(|r| r.error.is_some()).count();
        let status = if failed == 0 {
            "ok".to_owned()
        } else if reloaded > 0 {
            "partial_error".to_owned()
        } else {
            "error".to_owned()
        };
        Self {
            status,
            total,
            reloaded,
            failed,
            listeners,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FilePairFingerprint {
    cert_modified: Option<SystemTime>,
    cert_len: u64,
    cert_sha256: [u8; 32],
    key_modified: Option<SystemTime>,
    key_len: u64,
    key_sha256: [u8; 32],
}

fn hash_file_with_meta(path: &Path) -> io::Result<(Option<SystemTime>, u64, [u8; 32])> {
    let meta = std::fs::metadata(path)?;
    let bytes = std::fs::read(path)?;
    let digest = Sha256::digest(&bytes);
    let mut sha = [0u8; 32];
    sha.copy_from_slice(&digest);
    Ok((meta.modified().ok(), meta.len(), sha))
}

fn fingerprint_file_pair(cert_path: &Path, key_path: &Path) -> io::Result<FilePairFingerprint> {
    let (cert_modified, cert_len, cert_sha256) = hash_file_with_meta(cert_path)?;
    let (key_modified, key_len, key_sha256) = hash_file_with_meta(key_path)?;
    Ok(FilePairFingerprint {
        cert_modified,
        cert_len,
        cert_sha256,
        key_modified,
        key_len,
        key_sha256,
    })
}

type ReloadFn = Arc<dyn Fn(&Path, &Path) -> Result<(), String> + Send + Sync>;

struct RegisteredTlsListener {
    name: String,
    cert_path: PathBuf,
    key_path: PathBuf,
    reload_fn: ReloadFn,
    last_fingerprint: Mutex<Option<FilePairFingerprint>>,
}

/// Shared registry of all live TLS listeners (HTTP, REST, Admin, SMPP, gRPC) supporting
/// manual hot-reload (`POST /admin/tls/reload`), Unix `SIGHUP` reload, and automatic periodic
/// file-change watching (e.g. Kubernetes `cert-manager` Secret rotations).
///
/// Failed reloads always preserve the previously active certificates.
#[derive(Default)]
pub struct TlsReloadRegistry {
    listeners: RwLock<Vec<Arc<RegisteredTlsListener>>>,
}

impl fmt::Debug for TlsReloadRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<String> = self
            .listeners
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .map(|l| l.name.clone())
            .collect();
        f.debug_struct("TlsReloadRegistry")
            .field("listeners", &names)
            .finish()
    }
}

impl TlsReloadRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a reloadable TLS listener with its cert/key paths and reload callback.
    pub fn register<F>(
        &self,
        name: impl Into<String>,
        cert_path: impl Into<PathBuf>,
        key_path: impl Into<PathBuf>,
        reload_fn: F,
    ) where
        F: Fn(&Path, &Path) -> Result<(), String> + Send + Sync + 'static,
    {
        let cert_path = cert_path.into();
        let key_path = key_path.into();
        let initial_fp = fingerprint_file_pair(&cert_path, &key_path).ok();
        let entry = Arc::new(RegisteredTlsListener {
            name: name.into(),
            cert_path,
            key_path,
            reload_fn: Arc::new(reload_fn),
            last_fingerprint: Mutex::new(initial_fp),
        });
        self.listeners
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .push(entry);
    }

    /// Convenience helper to register a [`ReloadableHttpTls`] listener.
    pub fn register_http(
        &self,
        name: impl Into<String>,
        cfg: &HttpTlsConfig,
        tls: ReloadableHttpTls,
    ) {
        self.register(
            name,
            cfg.cert_path.clone(),
            cfg.key_path.clone(),
            move |cert, key| tls.reload_from_files(cert, key).map_err(|e| e.to_string()),
        );
    }

    pub fn is_empty(&self) -> bool {
        self.listeners
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .is_empty()
    }

    pub fn len(&self) -> usize {
        self.listeners
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .len()
    }

    fn snapshot_listeners(&self) -> Vec<Arc<RegisteredTlsListener>> {
        self.listeners
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Reloads all registered TLS listeners from disk. Any listener whose cert/key fails to load
    /// retains its previously active certificates and reports the error in the returned summary.
    pub fn reload_all(&self) -> TlsReloadSummary {
        let entries = self.snapshot_listeners();
        let mut results = Vec::with_capacity(entries.len());
        for entry in entries {
            let res = reload_single(&entry, None);
            results.push(res);
        }
        TlsReloadSummary::from_results(results)
    }

    /// Checks all registered TLS listeners for cert/key file changes (following symlinks, so
    /// Kubernetes `cert-manager` atomic `..data` Secret swaps are detected) and reloads only
    /// listeners whose files changed. Returns `None` when no files changed.
    pub fn reload_changed(&self) -> Option<TlsReloadSummary> {
        let entries = self.snapshot_listeners();
        let mut results = Vec::new();
        for entry in entries {
            let current_fp = match fingerprint_file_pair(&entry.cert_path, &entry.key_path) {
                Ok(fp) => fp,
                Err(err) => {
                    warn!(
                        listener = %entry.name,
                        cert = %entry.cert_path.display(),
                        key = %entry.key_path.display(),
                        error = %err,
                        "TLS watcher failed to stat/read certificate files; keeping existing certs"
                    );
                    continue;
                }
            };
            let unchanged = entry
                .last_fingerprint
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .as_ref()
                == Some(&current_fp);
            if unchanged {
                continue;
            }
            results.push(reload_single(&entry, Some(current_fp)));
        }
        if results.is_empty() {
            None
        } else {
            Some(TlsReloadSummary::from_results(results))
        }
    }

    /// Spawns a lightweight background task that polls registered TLS cert/key files every
    /// `interval` and hot-reloads changed certificates without restarting listeners.
    pub fn spawn_watcher(
        self: &Arc<Self>,
        interval: Duration,
        cancel: CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        let registry = Arc::clone(self);
        let period = interval.max(Duration::from_millis(50));
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(period);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            // Skip immediate first tick since certificates were just loaded at startup.
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        let reg = Arc::clone(&registry);
                        match tokio::task::spawn_blocking(move || reg.reload_changed()).await {
                            Ok(Some(summary)) => {
                                if summary.failed == 0 {
                                    info!(
                                        reloaded = summary.reloaded,
                                        "TLS watcher automatically hot-reloaded changed certificates"
                                    );
                                } else {
                                    warn!(
                                        reloaded = summary.reloaded,
                                        failed = summary.failed,
                                        listeners = ?summary.listeners,
                                        "TLS watcher encountered errors reloading certificates; previous certs kept active for failed listeners"
                                    );
                                }
                            }
                            Ok(None) => {}
                            Err(err) => {
                                warn!(error = %err, "TLS watcher task join error");
                            }
                        }
                    }
                }
            }
        })
    }
}

fn reload_single(
    entry: &RegisteredTlsListener,
    precomputed_fp: Option<FilePairFingerprint>,
) -> TlsListenerReloadResult {
    match (entry.reload_fn)(&entry.cert_path, &entry.key_path) {
        Ok(()) => {
            let fp = precomputed_fp
                .or_else(|| fingerprint_file_pair(&entry.cert_path, &entry.key_path).ok());
            if let Some(fp) = fp {
                *entry
                    .last_fingerprint
                    .lock()
                    .unwrap_or_else(|p| p.into_inner()) = Some(fp);
            }
            info!(
                listener = %entry.name,
                cert = %entry.cert_path.display(),
                "hot-reloaded TLS certificate"
            );
            TlsListenerReloadResult {
                listener: entry.name.clone(),
                cert_path: entry.cert_path.display().to_string(),
                key_path: entry.key_path.display().to_string(),
                reloaded: true,
                error: None,
            }
        }
        Err(err) => {
            warn!(
                listener = %entry.name,
                cert = %entry.cert_path.display(),
                key = %entry.key_path.display(),
                error = %err,
                "failed to hot-reload TLS certificate; keeping previous certificate active"
            );
            TlsListenerReloadResult {
                listener: entry.name.clone(),
                cert_path: entry.cert_path.display().to_string(),
                key_path: entry.key_path.display().to_string(),
                reloaded: false,
                error: Some(err),
            }
        }
    }
}

/// [`axum::serve::Listener`] wrapper that performs bounded, non-blocking concurrent
/// `tokio-rustls` TLS handshakes with per-handshake timeouts and lock-free certificate
/// hot-reload while preserving real peer [`SocketAddr`] for `ConnectInfo<SocketAddr>`.
pub struct TlsListener {
    tcp: TcpListener,
    tls: ReloadableHttpTls,
    ready_tx: mpsc::Sender<(TlsStream<TcpStream>, SocketAddr)>,
    ready_rx: mpsc::Receiver<(TlsStream<TcpStream>, SocketAddr)>,
    handshake_sem: Arc<Semaphore>,
    handshake_timeout: Duration,
}

impl TlsListener {
    pub fn new(tcp: TcpListener, server_config: Arc<ServerConfig>) -> Self {
        Self::with_reloadable(tcp, ReloadableHttpTls::new(server_config))
    }

    pub fn with_reloadable(tcp: TcpListener, tls: ReloadableHttpTls) -> Self {
        let (ready_tx, ready_rx) = mpsc::channel(TLS_READY_QUEUE_CAPACITY);
        Self {
            tcp,
            tls,
            ready_tx,
            ready_rx,
            handshake_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_TLS_HANDSHAKES)),
            handshake_timeout: DEFAULT_TLS_HANDSHAKE_TIMEOUT,
        }
    }
}

impl Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            tokio::select! {
                Some(ready) = self.ready_rx.recv() => {
                    return ready;
                }
                accept_res = self.tcp.accept() => {
                    match accept_res {
                        Ok((stream, addr)) => {
                            let _ = stream.set_nodelay(true);
                            let Ok(permit) = self.handshake_sem.clone().try_acquire_owned() else {
                                warn!(%addr, "dropping HTTP TLS connection: concurrent handshake limit reached");
                                continue;
                            };
                            let acceptor = self.tls.acceptor();
                            let tx = self.ready_tx.clone();
                            let timeout = self.handshake_timeout;
                            tokio::spawn(async move {
                                let _permit = permit;
                                match tokio::time::timeout(timeout, acceptor.accept(stream)).await {
                                    Ok(Ok(tls_stream)) => {
                                        let _ = tx.send((tls_stream, addr)).await;
                                    }
                                    Ok(Err(err)) => {
                                        debug!(%addr, error = %err, "HTTP TLS handshake failed");
                                    }
                                    Err(_) => {
                                        debug!(%addr, "HTTP TLS handshake timed out");
                                    }
                                }
                            });
                        }
                        Err(err) => {
                            warn!(error = %err, "TCP accept error on HTTP TLS listener");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.tcp.local_addr()
    }
}

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Wraps a newly accepted stream so silent TCP peers (0 bytes) or partial HTTP/2 prefaces cannot
/// park inside `hyper_util::server::conn::auto`'s protocol-detection read indefinitely.
/// Once HTTP/1 is detected (any byte diverging from [`H2_PREFACE`]) or the full 24-byte HTTP/2
/// preface is read, the timer is disarmed and Hyper's native HTTP/1 `header_read_timeout` /
/// HTTP/2 keep-alive controls govern the connection with zero overhead.
struct PrefaceTimeoutIo<I> {
    inner: I,
    preface_pos: usize,
    deadline: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<I> PrefaceTimeoutIo<I> {
    fn new(inner: I, timeout: Duration) -> Self {
        Self {
            inner,
            preface_pos: 0,
            deadline: Some(Box::pin(tokio::time::sleep(timeout))),
        }
    }
}

impl<I: AsyncRead + Unpin> AsyncRead for PrefaceTimeoutIo<I> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let read_bytes = &buf.filled()[before..];
                if self.deadline.is_some() && !read_bytes.is_empty() {
                    for &byte in read_bytes {
                        if self.preface_pos < H2_PREFACE.len()
                            && byte == H2_PREFACE[self.preface_pos]
                        {
                            self.preface_pos += 1;
                            if self.preface_pos == H2_PREFACE.len() {
                                self.deadline = None;
                                break;
                            }
                        } else {
                            self.deadline = None;
                            break;
                        }
                    }
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => {
                if let Some(sleep) = self.deadline.as_mut()
                    && sleep.as_mut().poll(cx).is_ready()
                {
                    self.deadline = None;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "HTTP connection timed out before completing protocol preface",
                    )));
                }
                Poll::Pending
            }
        }
    }
}

impl<I: AsyncWrite + Unpin> AsyncWrite for PrefaceTimeoutIo<I> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Serves an Axum [`Router`] on any [`axum::serve::Listener`] whose peer address is
/// [`SocketAddr`] using a hardened Hyper HTTP/1 + HTTP/2 server loop:
///
/// - HTTP/1 header-read timeout via `TokioTimer` (Slowloris protection)
/// - HTTP/2 keep-alive PING interval & timeout via `TokioTimer`
/// - Concurrent active connection cap via `Arc<Semaphore>`
/// - Real peer [`ConnectInfo<SocketAddr>`] propagation
/// - Graceful shutdown via [`GracefulShutdown`] bounded by [`HttpTransportLimits::shutdown_drain_timeout`]
///   with forced abort of straggler connections on deadline expiry
pub async fn serve_listener_hardened<L, F>(
    mut listener: L,
    router: Router,
    limits: HttpTransportLimits,
    shutdown: F,
) -> io::Result<()>
where
    L: Listener<Addr = SocketAddr>,
    F: Future<Output = ()> + Send + 'static,
{
    let mut http_builder = AutoBuilder::new(TokioExecutor::new());
    http_builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(limits.header_read_timeout);
    http_builder
        .http2()
        .timer(TokioTimer::new())
        .keep_alive_interval(limits.http2_keep_alive_interval)
        .keep_alive_timeout(limits.http2_keep_alive_timeout)
        .enable_connect_protocol();

    let max_connections = limits.max_connections.max(1);
    let conn_sem = Arc::new(Semaphore::new(max_connections));
    let graceful = GracefulShutdown::new();
    let force_abort = CancellationToken::new();
    let mut shutdown = std::pin::pin!(shutdown);

    loop {
        let (io, remote_addr) = tokio::select! {
            biased;
            _ = &mut shutdown => {
                break;
            }
            accepted = listener.accept() => accepted,
        };

        let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
            warn!(
                %remote_addr,
                max_connections,
                "dropping HTTP connection: max concurrent connections reached"
            );
            drop(io);
            continue;
        };

        let tower_service = Extension(ConnectInfo(remote_addr))
            .layer(router.clone())
            .map_request(|req: http::Request<Incoming>| req.map(Body::new));
        let hyper_service = TowerToHyperService::new(tower_service);
        let io = TokioIo::new(PrefaceTimeoutIo::new(io, limits.header_read_timeout));
        let conn = http_builder
            .serve_connection_with_upgrades(io, hyper_service)
            .into_owned();
        let watched = graceful.watch(conn);
        let conn_abort = force_abort.clone();

        tokio::spawn(async move {
            let _permit = permit;
            tokio::select! {
                biased;
                _ = conn_abort.cancelled() => {
                    debug!(%remote_addr, "aborting HTTP connection after shutdown drain timeout");
                }
                res = watched => {
                    if let Err(err) = res {
                        debug!(%remote_addr, error = %err, "HTTP connection closed with error");
                    }
                }
            }
        });
    }

    drop(listener);

    let in_flight = graceful.count();
    if in_flight > 0 {
        debug!(
            in_flight,
            drain_timeout_ms = limits.shutdown_drain_timeout.as_millis(),
            "draining active HTTP connections"
        );
    }

    if tokio::time::timeout(limits.shutdown_drain_timeout, graceful.shutdown())
        .await
        .is_err()
    {
        warn!(
            drain_timeout_ms = limits.shutdown_drain_timeout.as_millis(),
            "HTTP graceful shutdown drain timed out; aborting remaining connections"
        );
        force_abort.cancel();
    }

    Ok(())
}

/// Serves an Axum [`Router`] over either hot-reloadable native `rustls` TLS (when `tls` is `Some`)
/// or plaintext TCP (when `tls` is `None`), applying explicit [`HttpTransportLimits`],
/// propagating [`ConnectInfo<SocketAddr>`], and honoring bounded graceful shutdown.
pub async fn serve_http_reloadable_with_limits<F>(
    listener: TcpListener,
    router: Router,
    tls: Option<ReloadableHttpTls>,
    limits: HttpTransportLimits,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    match tls {
        Some(reloadable) => {
            let tls_listener = TlsListener::with_reloadable(listener, reloadable);
            serve_listener_hardened(tls_listener, router, limits, shutdown).await
        }
        None => {
            let tcp_listener = listener.tap_io(|stream| {
                let _ = stream.set_nodelay(true);
            });
            serve_listener_hardened(tcp_listener, router, limits, shutdown).await
        }
    }
}

/// Serves an Axum [`Router`] over a hot-reloadable native `rustls` TLS configuration with real
/// [`ConnectInfo<SocketAddr>`] propagation and bounded graceful shutdown.
pub async fn serve_http_with_reloadable_tls<F>(
    listener: TcpListener,
    router: Router,
    tls: ReloadableHttpTls,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    serve_http_reloadable_with_limits(
        listener,
        router,
        Some(tls),
        HttpTransportLimits::default(),
        shutdown,
    )
    .await
}

/// Serves an Axum [`Router`] over either hot-reloadable native `rustls` TLS (when `tls` is `Some`)
/// or plaintext TCP (when `tls` is `None`), always propagating [`ConnectInfo<SocketAddr>`] and
/// honoring bounded graceful shutdown.
pub async fn serve_http_reloadable<F>(
    listener: TcpListener,
    router: Router,
    tls: Option<ReloadableHttpTls>,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    serve_http_reloadable_with_limits(
        listener,
        router,
        tls,
        HttpTransportLimits::default(),
        shutdown,
    )
    .await
}

/// Serves an Axum [`Router`] over native `rustls` TLS with real [`ConnectInfo<SocketAddr>`]
/// propagation and bounded graceful shutdown.
pub async fn serve_http_with_tls<F>(
    listener: TcpListener,
    router: Router,
    tls_cfg: &HttpTlsConfig,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let tls = ReloadableHttpTls::from_config(tls_cfg)?;
    serve_http_with_reloadable_tls(listener, router, tls, shutdown).await
}

/// Serves an Axum [`Router`] over either native `rustls` TLS (when `tls_cfg` is `Some`) or
/// plaintext TCP (when `tls_cfg` is `None`), always propagating [`ConnectInfo<SocketAddr>`]
/// and honoring bounded graceful shutdown.
pub async fn serve_http<F>(
    listener: TcpListener,
    router: Router,
    tls_cfg: Option<&HttpTlsConfig>,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    match tls_cfg {
        Some(cfg) => serve_http_with_tls(listener, router, cfg, shutdown).await,
        None => serve_http_reloadable(listener, router, None, shutdown).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::get;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::{Notify, oneshot};

    #[test]
    fn default_http_transport_limits_match_spec() {
        let limits = HttpTransportLimits::default();
        assert_eq!(limits.header_read_timeout, Duration::from_secs(10));
        assert_eq!(
            limits.http2_keep_alive_interval,
            Some(Duration::from_secs(30))
        );
        assert_eq!(limits.http2_keep_alive_timeout, Duration::from_secs(15));
        assert_eq!(limits.max_connections, 4096);
        assert_eq!(limits.shutdown_drain_timeout, Duration::from_secs(10));
    }

    #[tokio::test]
    async fn slowloris_incomplete_http1_headers_disconnected_on_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = Router::new().route("/ping", get(|| async { "pong" }));
        let limits = HttpTransportLimits {
            header_read_timeout: Duration::from_millis(150),
            shutdown_drain_timeout: Duration::from_millis(300),
            ..HttpTransportLimits::default()
        };

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            serve_http_reloadable_with_limits(listener, router, None, limits, async move {
                let _ = shutdown_rx.await;
            })
            .await
        });

        let mut stream = TcpStream::connect(addr).await.unwrap();
        // Send incomplete HTTP/1 headers without terminating `\r\n\r\n`.
        stream.write_all(b"GET /ping HTTP/1.1\r\n").await.unwrap();
        stream.flush().await.unwrap();

        let started = tokio::time::Instant::now();
        let mut buf = [0u8; 256];
        let disconnected = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => return true,
                    Ok(_) => continue,
                }
            }
        })
        .await;

        assert!(
            matches!(disconnected, Ok(true)),
            "Slowloris peer sending incomplete HTTP/1 headers must be disconnected when header_read_timeout expires"
        );
        assert!(
            started.elapsed() >= Duration::from_millis(100),
            "peer should not be disconnected before header_read_timeout"
        );

        let _ = shutdown_tx.send(());
        let res = tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .expect("server should shut down")
            .expect("server task should not panic");
        assert!(res.is_ok());
    }

    #[tokio::test]
    async fn stalled_http_connection_does_not_hang_shutdown_past_drain_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let entered = Arc::new(Notify::new());
        let entered_route = Arc::clone(&entered);

        let router = Router::new().route(
            "/stall",
            get(move || {
                let entered = Arc::clone(&entered_route);
                async move {
                    entered.notify_one();
                    std::future::pending::<&'static str>().await
                }
            }),
        );
        let limits = HttpTransportLimits {
            header_read_timeout: Duration::from_secs(10),
            shutdown_drain_timeout: Duration::from_millis(200),
            ..HttpTransportLimits::default()
        };

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            serve_http_reloadable_with_limits(listener, router, None, limits, async move {
                let _ = shutdown_rx.await;
            })
            .await
        });

        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET /stall HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        stream.flush().await.unwrap();

        tokio::time::timeout(Duration::from_secs(2), entered.notified())
            .await
            .expect("stalled handler should start");

        let shutdown_started = tokio::time::Instant::now();
        let _ = shutdown_tx.send(());

        let serve_res = tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .expect("serve_http* shutdown must complete within shutdown_drain_timeout even with a stalled open connection")
            .expect("server task should not panic");
        assert!(serve_res.is_ok());
        assert!(
            shutdown_started.elapsed() < Duration::from_secs(1),
            "shutdown should finish promptly near drain_timeout"
        );

        // Stalled client socket must also be closed once drain_timeout aborts straggler tasks.
        let mut buf = [0u8; 64];
        let closed = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut buf)).await;
        assert!(
            matches!(closed, Ok(Ok(0)) | Ok(Err(_))),
            "stalled client connection should be closed after drain timeout"
        );
    }

    #[tokio::test]
    async fn connection_cap_drops_excess_connections_and_releases_permits() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let in_flight = Arc::new(AtomicUsize::new(0));
        let all_in = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());

        let in_flight_r = Arc::clone(&in_flight);
        let all_in_r = Arc::clone(&all_in);
        let release_r = Arc::clone(&release);

        let router = Router::new()
            .route("/ping", get(|| async { "pong" }))
            .route(
                "/hold",
                get(move || {
                    let in_flight = Arc::clone(&in_flight_r);
                    let all_in = Arc::clone(&all_in_r);
                    let release = Arc::clone(&release_r);
                    async move {
                        if in_flight.fetch_add(1, Ordering::SeqCst) + 1 == 2 {
                            all_in.notify_waiters();
                        }
                        release.notified().await;
                        "released"
                    }
                }),
            );

        let limits = HttpTransportLimits {
            max_connections: 2,
            header_read_timeout: Duration::from_secs(5),
            shutdown_drain_timeout: Duration::from_millis(300),
            ..HttpTransportLimits::default()
        };

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            serve_http_reloadable_with_limits(listener, router, None, limits, async move {
                let _ = shutdown_rx.await;
            })
            .await
        });

        let mut c1 = TcpStream::connect(addr).await.unwrap();
        let mut c2 = TcpStream::connect(addr).await.unwrap();
        c1.write_all(b"GET /hold HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        c2.write_all(b"GET /hold HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();

        tokio::time::timeout(Duration::from_secs(2), all_in.notified())
            .await
            .expect("both held requests should be active");

        // 3rd concurrent connection exceeds max_connections=2 and must be dropped without 200 OK.
        let mut c3 = TcpStream::connect(addr).await.unwrap();
        let _ = c3
            .write_all(b"GET /ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await;
        let mut c3_buf = Vec::new();
        let c3_res =
            tokio::time::timeout(Duration::from_secs(1), c3.read_to_end(&mut c3_buf)).await;
        assert!(
            matches!(c3_res, Ok(Ok(0)) | Ok(Err(_))),
            "excess 3rd connection must be dropped when max_connections=2 is saturated, got: {:?}",
            String::from_utf8_lossy(&c3_buf)
        );
        drop(c3);

        // Release both held requests and read their responses so permits are freed.
        release.notify_waiters();
        let mut r1 = Vec::new();
        let mut r2 = Vec::new();
        c1.read_to_end(&mut r1).await.unwrap();
        c2.read_to_end(&mut r2).await.unwrap();
        assert!(String::from_utf8_lossy(&r1).contains("released"));
        assert!(String::from_utf8_lossy(&r2).contains("released"));
        drop(c1);
        drop(c2);

        // Subsequent connection succeeds once permits are released.
        let mut ok_after = false;
        for _ in 0..20 {
            let mut c4 = TcpStream::connect(addr).await.unwrap();
            if c4
                .write_all(b"GET /ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await
                .is_ok()
            {
                let mut r4 = Vec::new();
                if c4.read_to_end(&mut r4).await.is_ok()
                    && String::from_utf8_lossy(&r4).contains("pong")
                {
                    ok_after = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            ok_after,
            "new connection must succeed after permits are released"
        );

        let _ = shutdown_tx.send(());
        let serve_res = tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .expect("server should shut down")
            .expect("server task panicked");
        assert!(serve_res.is_ok());
    }

    #[tokio::test]
    async fn plaintext_and_tls_hardened_serve_preserve_connect_info() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = Router::new().route(
            "/whoami",
            get(|ConnectInfo(peer): ConnectInfo<SocketAddr>| async move { peer.ip().to_string() }),
        );

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            serve_http(listener, router, None, async move {
                let _ = shutdown_rx.await;
            })
            .await
        });

        let resp = reqwest::Client::new()
            .get(format!("http://127.0.0.1:{}/whoami", addr.port()))
            .send()
            .await
            .expect("GET /whoami");
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        assert_eq!(resp.text().await.unwrap(), "127.0.0.1");

        let _ = shutdown_tx.send(());
        let serve_res = tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .expect("plaintext server should shut down cleanly")
            .expect("server task panicked");
        assert!(serve_res.is_ok());
    }

    #[tokio::test]
    async fn slowloris_silent_zero_byte_peer_disconnected_on_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = Router::new().route("/ping", get(|| async { "pong" }));
        let limits = HttpTransportLimits {
            header_read_timeout: Duration::from_millis(150),
            shutdown_drain_timeout: Duration::from_millis(300),
            ..HttpTransportLimits::default()
        };

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            serve_http_reloadable_with_limits(listener, router, None, limits, async move {
                let _ = shutdown_rx.await;
            })
            .await
        });

        // Connect and send zero bytes (silent Slowloris).
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let started = tokio::time::Instant::now();
        let mut buf = [0u8; 64];
        let disconnected =
            tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf)).await;
        assert!(
            matches!(disconnected, Ok(Ok(0)) | Ok(Err(_))),
            "silent TCP peer sending zero bytes must be disconnected after header_read_timeout"
        );
        assert!(started.elapsed() >= Duration::from_millis(100));

        let _ = shutdown_tx.send(());
        let res = tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .expect("server should shut down")
            .expect("server task should not panic");
        assert!(res.is_ok());
    }

    #[tokio::test]
    async fn graceful_shutdown_drains_in_flight_request_before_drain_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let entered = Arc::new(Notify::new());
        let entered_route = Arc::clone(&entered);

        let router = Router::new().route(
            "/slow-ok",
            get(move || {
                let entered = Arc::clone(&entered_route);
                async move {
                    entered.notify_one();
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    "drained-ok"
                }
            }),
        );
        let limits = HttpTransportLimits {
            shutdown_drain_timeout: Duration::from_secs(3),
            ..HttpTransportLimits::default()
        };

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            serve_http_reloadable_with_limits(listener, router, None, limits, async move {
                let _ = shutdown_rx.await;
            })
            .await
        });

        let client_task = tokio::spawn(async move {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            stream
                .write_all(b"GET /slow-ok HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut body = Vec::new();
            stream.read_to_end(&mut body).await.unwrap();
            String::from_utf8_lossy(&body).into_owned()
        });

        tokio::time::timeout(Duration::from_secs(2), entered.notified())
            .await
            .expect("handler should start");
        let shutdown_started = tokio::time::Instant::now();
        let _ = shutdown_tx.send(());

        let resp_text = tokio::time::timeout(Duration::from_secs(2), client_task)
            .await
            .expect("in-flight client should complete")
            .expect("client task panicked");
        assert!(
            resp_text.contains("drained-ok"),
            "in-flight request must finish cleanly during graceful drain, got: {resp_text}"
        );

        let serve_res = tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .expect("server should finish draining promptly")
            .expect("server task panicked");
        assert!(serve_res.is_ok());
        assert!(
            shutdown_started.elapsed() < Duration::from_secs(1),
            "clean drain should finish as soon as in-flight request completes, not wait full drain_timeout"
        );
    }

    #[tokio::test]
    async fn tls_hardened_serve_supports_http2_and_connect_info() {
        let cert_dir = tempfile::TempDir::new().unwrap();
        let certified = rcgen::generate_simple_self_signed(vec![
            "localhost".to_owned(),
            "127.0.0.1".to_owned(),
        ])
        .expect("generate self-signed cert");
        let cert_pem = certified.cert.pem();
        let key_pem = certified.key_pair.serialize_pem();
        let cert_path = cert_dir.path().join("h2.crt");
        let key_path = cert_dir.path().join("h2.key");
        std::fs::write(&cert_path, &cert_pem).unwrap();
        std::fs::write(&key_path, &key_pem).unwrap();

        let reloadable = ReloadableHttpTls::from_files(&cert_path, &key_path).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = Router::new().route(
            "/whoami",
            get(|ConnectInfo(peer): ConnectInfo<SocketAddr>| async move { peer.ip().to_string() }),
        );

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            serve_http_reloadable_with_limits(
                listener,
                router,
                Some(reloadable),
                HttpTransportLimits::default(),
                async move {
                    let _ = shutdown_rx.await;
                },
            )
            .await
        });

        let ca = reqwest::Certificate::from_pem(cert_pem.as_bytes()).unwrap();
        let client = reqwest::Client::builder()
            .add_root_certificate(ca)
            .tls_built_in_root_certs(false)
            .http2_adaptive_window(true)
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();

        let resp = client
            .get(format!("https://127.0.0.1:{}/whoami", addr.port()))
            .send()
            .await
            .expect("HTTPS /whoami");
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        assert_eq!(resp.version(), reqwest::Version::HTTP_2);
        assert_eq!(resp.text().await.unwrap(), "127.0.0.1");

        let _ = shutdown_tx.send(());
        let serve_res = tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .expect("TLS server should shut down cleanly")
            .expect("TLS server task panicked");
        assert!(serve_res.is_ok());
    }
}
