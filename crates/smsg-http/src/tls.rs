use axum::extract::ConnectInfo;
use axum::middleware::AddExtension;
use axum::serve::{IncomingStream, Listener};
use axum::{Extension, Router};
use rustls::ServerConfig;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::CertificateDer;
use std::convert::Infallible;
use std::fs::File;
use std::future::{Future, Ready, ready};
use std::io::{self, BufReader};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tower::{Layer, Service};
use tracing::{debug, warn};

const DEFAULT_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONCURRENT_TLS_HANDSHAKES: usize = 256;
const TLS_READY_QUEUE_CAPACITY: usize = 256;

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

/// Loads a `rustls::ServerConfig` from PEM certificate chain and private key files,
/// advertising HTTP/2 (`h2`) and HTTP/1.1 (`http/1.1`) via ALPN.
pub fn load_tls_server_config(cfg: &HttpTlsConfig) -> io::Result<Arc<ServerConfig>> {
    let cert_file = File::open(&cfg.cert_path).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!(
                "failed to open TLS certificate '{}': {e}",
                cfg.cert_path.display()
            ),
        )
    })?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "failed to parse PEM certificates from '{}': {e}",
                    cfg.cert_path.display()
                ),
            )
        })?;
    if certs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("no PEM certificates found in '{}'", cfg.cert_path.display()),
        ));
    }

    let key_file = File::open(&cfg.key_path).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!(
                "failed to open TLS private key '{}': {e}",
                cfg.key_path.display()
            ),
        )
    })?;
    let mut key_reader = BufReader::new(key_file);
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "failed to parse PEM private key from '{}': {e}",
                    cfg.key_path.display()
                ),
            )
        })?
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("no PEM private key found in '{}'", cfg.key_path.display()),
            )
        })?;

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

/// [`axum::serve::Listener`] wrapper that performs bounded, non-blocking concurrent
/// `tokio-rustls` TLS handshakes with per-handshake timeouts while preserving real
/// peer [`SocketAddr`] for `ConnectInfo<SocketAddr>`.
pub struct TlsListener {
    tcp: TcpListener,
    acceptor: TlsAcceptor,
    ready_tx: mpsc::Sender<(TlsStream<TcpStream>, SocketAddr)>,
    ready_rx: mpsc::Receiver<(TlsStream<TcpStream>, SocketAddr)>,
    handshake_sem: Arc<Semaphore>,
    handshake_timeout: Duration,
}

impl TlsListener {
    pub fn new(tcp: TcpListener, server_config: Arc<ServerConfig>) -> Self {
        let (ready_tx, ready_rx) = mpsc::channel(TLS_READY_QUEUE_CAPACITY);
        Self {
            tcp,
            acceptor: TlsAcceptor::from(server_config),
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
                            let acceptor = self.acceptor.clone();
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
    let server_config = load_tls_server_config(tls_cfg)?;
    let tls_listener = TlsListener::new(listener, server_config);
    axum::serve(tls_listener, TlsConnectInfoMakeService { router })
        .with_graceful_shutdown(shutdown)
        .await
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
