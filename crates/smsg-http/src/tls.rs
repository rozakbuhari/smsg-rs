use arc_swap::ArcSwap;
use axum::extract::ConnectInfo;
use axum::middleware::AddExtension;
use axum::serve::{IncomingStream, Listener};
use axum::{Extension, Router};
use rustls::ServerConfig;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls_pki_types::pem::{self, PemObject};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::convert::Infallible;
use std::fmt;
use std::fs::File;
use std::future::{Future, Ready, ready};
use std::io::{self, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tokio_util::sync::CancellationToken;
use tower::{Layer, Service};
use tracing::{debug, info, warn};

const DEFAULT_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONCURRENT_TLS_HANDSHAKES: usize = 256;
const TLS_READY_QUEUE_CAPACITY: usize = 256;

/// Default periodic polling interval for automatic TLS certificate hot-reload (e.g., Kubernetes
/// `cert-manager` Secret rotations).
pub const DEFAULT_TLS_WATCH_INTERVAL: Duration = Duration::from_secs(30);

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

/// `MakeService` adapter injecting `ConnectInfo<SocketAddr>` from [`TlsListener`] into each
/// request's [`axum::http::Extensions`], identical to `into_make_service_with_connect_info`.
#[derive(Clone)]
struct TlsConnectInfoMakeService {
    router: Router,
}

impl<'a> Service<IncomingStream<'a, TlsListener>> for TlsConnectInfoMakeService {
    type Response = AddExtension<Router, ConnectInfo<SocketAddr>>;
    type Error = Infallible;
    type Future = Ready<Result<Self::Response, Self::Error>>;

    #[inline]
    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, incoming: IncomingStream<'a, TlsListener>) -> Self::Future {
        let remote_addr = *incoming.remote_addr();
        let svc = Extension(ConnectInfo(remote_addr)).layer(self.router.clone());
        ready(Ok(svc))
    }
}

/// Serves an Axum [`Router`] over a hot-reloadable native `rustls` TLS configuration with real
/// [`ConnectInfo<SocketAddr>`] propagation and graceful shutdown.
pub async fn serve_http_with_reloadable_tls<F>(
    listener: TcpListener,
    router: Router,
    tls: ReloadableHttpTls,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let tls_listener = TlsListener::with_reloadable(listener, tls);
    axum::serve(tls_listener, TlsConnectInfoMakeService { router })
        .with_graceful_shutdown(shutdown)
        .await
}

/// Serves an Axum [`Router`] over either hot-reloadable native `rustls` TLS (when `tls` is `Some`)
/// or plaintext TCP (when `tls` is `None`), always propagating [`ConnectInfo<SocketAddr>`] and
/// honoring graceful shutdown.
pub async fn serve_http_reloadable<F>(
    listener: TcpListener,
    router: Router,
    tls: Option<ReloadableHttpTls>,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    match tls {
        Some(reloadable) => {
            serve_http_with_reloadable_tls(listener, router, reloadable, shutdown).await
        }
        None => {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(shutdown)
            .await
        }
    }
}

/// Serves an Axum [`Router`] over native `rustls` TLS with real [`ConnectInfo<SocketAddr>`]
/// propagation and graceful shutdown.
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
/// and honoring graceful shutdown.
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
        None => {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(shutdown)
            .await
        }
    }
}
