//! gRPC v2 streaming & batch API for `smsg-rs`.

pub mod proto {
    tonic::include_proto!("smsg.v2");

    /// Compiled binary `FileDescriptorSet` for `smsg.v2`, served via `grpc.reflection.v1`.
    pub const FILE_DESCRIPTOR_SET: &[u8] =
        tonic::include_file_descriptor_set!("smsg_v2_descriptor");
}

pub mod service;

pub use proto::FILE_DESCRIPTOR_SET;
pub use service::{
    ActiveAckStream, DEFAULT_BATCH_CONCURRENCY, DEFAULT_GRPC_MAX_CONCURRENT_STREAMS,
    DEFAULT_STREAM_IDLE_TIMEOUT, DEFAULT_STREAM_MAX_IN_FLIGHT, MAX_GRPC_BATCH_SIZE,
    SmsgGatewayService, SmsgGatewayServiceConfig, extract_client_ip, gateway_error_to_status,
};

use std::fmt;
use std::fs::File;
use std::io::{self, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use arc_swap::ArcSwap;
use ipnet::IpNet;
use proto::smsg_gateway_server::SmsgGatewayServer;
use rustls::ServerConfig;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls_pki_types::pem::{self, PemObject};
use smsg_engine::GatewayEngine;
use socket2::{Domain, Protocol, SockRef, Socket, TcpKeepalive, Type};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tokio_util::sync::CancellationToken;
use tonic::transport::server::{Connected, TcpConnectInfo};
use tracing::{debug, warn};

/// Default maximum concurrent RPCs per HTTP/2 connection.
pub const DEFAULT_CONCURRENCY_LIMIT_PER_CONNECTION: usize = 256;
/// Default per-RPC timeout for unary requests and stream establishment.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Default TCP keepalive interval for accepted gRPC connections.
pub const DEFAULT_TCP_KEEPALIVE: Duration = Duration::from_secs(60);
/// Default maximum decoded inbound gRPC message size (16 MiB).
pub const DEFAULT_MAX_DECODING_MESSAGE_SIZE: usize = 16 * 1024 * 1024;
/// HTTP/2 PING interval used to detect dead or stalled gRPC peers.
pub const DEFAULT_HTTP2_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
/// Time to wait for an HTTP/2 PING ack before closing the connection.
pub const DEFAULT_HTTP2_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(15);

const DEFAULT_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONCURRENT_TLS_HANDSHAKES: usize = 256;
const TLS_READY_QUEUE_CAPACITY: usize = 256;

/// Native `rustls` TLS configuration for the gRPC server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcTlsConfig {
    /// Path to the PEM-encoded server certificate chain.
    pub cert_pem_path: PathBuf,
    /// Path to the PEM-encoded server private key.
    pub key_pem_path: PathBuf,
}

#[allow(deprecated)]
fn ring_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn pem_error_to_io(path: &Path, kind: &str, err: pem::Error) -> io::Error {
    match err {
        pem::Error::Io(io_err) => io_err,
        other => io::Error::new(
            io_err_kind_invalid_data(),
            format!(
                "failed to parse gRPC TLS PEM {kind} from '{}': {other}",
                path.display()
            ),
        ),
    }
}

fn io_err_kind_invalid_data() -> io::ErrorKind {
    io::ErrorKind::InvalidData
}

/// Loads a `rustls::ServerConfig` for gRPC (advertising HTTP/2 `h2` via ALPN) from PEM files.
pub fn load_grpc_tls_server_config(
    cert_path: &Path,
    key_path: &Path,
) -> io::Result<Arc<ServerConfig>> {
    let cert_file = File::open(cert_path).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!(
                "failed to read gRPC TLS certificate '{}': {e}",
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
                "failed to read gRPC TLS private key '{}': {e}",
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
                format!("failed to configure gRPC TLS protocol versions: {e}"),
            )
        })?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid gRPC TLS certificate/key pair: {e}"),
            )
        })?;
    server_cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(Arc::new(server_cfg))
}

/// Lock-free hot-reloadable TLS server configuration for the gRPC v2 listener
/// backed by [`ArcSwap<ServerConfig>`].
///
/// Existing HTTP/2 connections continue using the certificate they shook hands with, while every
/// newly accepted TLS connection immediately observes reloaded certificates.
#[derive(Clone)]
pub struct ReloadableGrpcTls {
    inner: Arc<ArcSwap<ServerConfig>>,
}

impl fmt::Debug for ReloadableGrpcTls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReloadableGrpcTls").finish_non_exhaustive()
    }
}

impl ReloadableGrpcTls {
    pub fn new(initial: Arc<ServerConfig>) -> Self {
        Self {
            inner: Arc::new(ArcSwap::from(initial)),
        }
    }

    pub fn from_config(cfg: &GrpcTlsConfig) -> io::Result<Self> {
        Self::from_files(&cfg.cert_pem_path, &cfg.key_pem_path)
    }

    pub fn from_files(cert_path: &Path, key_path: &Path) -> io::Result<Self> {
        Ok(Self::new(load_grpc_tls_server_config(cert_path, key_path)?))
    }

    pub fn reload_from_files(&self, cert_path: &Path, key_path: &Path) -> io::Result<()> {
        let next = load_grpc_tls_server_config(cert_path, key_path)?;
        self.inner.store(next);
        Ok(())
    }

    pub fn acceptor(&self) -> TlsAcceptor {
        TlsAcceptor::from(self.inner.load_full())
    }
}

/// Wrapper around `tokio_rustls::server::TlsStream<TcpStream>` that implements tonic's
/// [`Connected`] trait by forwarding the underlying TCP peer/local addresses (`TcpConnectInfo`).
struct GrpcTlsStream {
    inner: TlsStream<TcpStream>,
}

impl Connected for GrpcTlsStream {
    type ConnectInfo = TcpConnectInfo;

    fn connect_info(&self) -> Self::ConnectInfo {
        self.inner.get_ref().0.connect_info()
    }
}

impl AsyncRead for GrpcTlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for GrpcTlsStream {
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

fn spawn_grpc_tls_incoming(
    listener: TcpListener,
    tls: ReloadableGrpcTls,
    tcp_keepalive: Option<Duration>,
    cancel: CancellationToken,
) -> (
    ReceiverStream<io::Result<GrpcTlsStream>>,
    tokio::task::JoinHandle<()>,
) {
    let (tx, rx) = mpsc::channel(TLS_READY_QUEUE_CAPACITY);
    let handshake_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_TLS_HANDSHAKES));
    let accept_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, addr)) => {
                            let _ = stream.set_nodelay(true);
                            if let Some(keepalive) = tcp_keepalive {
                                let _ = SockRef::from(&stream).set_tcp_keepalive(
                                    &TcpKeepalive::new().with_time(keepalive),
                                );
                            }
                            let Ok(permit) = handshake_sem.clone().try_acquire_owned() else {
                                warn!(%addr, "dropping gRPC TLS connection: concurrent handshake limit reached");
                                continue;
                            };
                            let acceptor = tls.acceptor();
                            let ready_tx = tx.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                match tokio::time::timeout(
                                    DEFAULT_TLS_HANDSHAKE_TIMEOUT,
                                    acceptor.accept(stream),
                                )
                                .await
                                {
                                    Ok(Ok(tls_stream)) => {
                                        let _ = ready_tx
                                            .send(Ok(GrpcTlsStream { inner: tls_stream }))
                                            .await;
                                    }
                                    Ok(Err(err)) => {
                                        debug!(%addr, error = %err, "gRPC TLS handshake failed");
                                    }
                                    Err(_) => {
                                        debug!(%addr, "gRPC TLS handshake timed out");
                                    }
                                }
                            });
                        }
                        Err(err) => {
                            warn!(error = %err, "TCP accept error on gRPC TLS listener");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            }
        }
    });
    (ReceiverStream::new(rx), accept_task)
}

/// Configuration for serving the gRPC v2 API.
#[derive(Debug, Clone)]
pub struct GrpcServerConfig {
    /// Optional native TLS configuration (`rustls`).
    pub tls: Option<GrpcTlsConfig>,
    /// Optional pre-loaded hot-reloadable native TLS configuration (`rustls` + `ArcSwap`).
    /// Takes precedence over `tls` when present.
    pub reloadable_tls: Option<ReloadableGrpcTls>,
    /// CIDRs of trusted reverse proxies whose `x-forwarded-for` / `x-real-ip`
    /// metadata headers may be honored for client IP extraction.
    pub trusted_proxies: Vec<IpNet>,
    /// Maximum number of messages accepted in a single `SubmitBatch` request.
    pub max_batch_size: usize,
    /// Maximum concurrent RPCs allowed per HTTP/2 connection.
    pub concurrency_limit_per_connection: usize,
    /// Per-RPC timeout applied to incoming requests.
    pub request_timeout: Option<Duration>,
    /// TCP keepalive interval for accepted connections.
    pub tcp_keepalive: Option<Duration>,
    /// Maximum decoded inbound gRPC message size in bytes.
    pub max_decoding_message_size: usize,
    /// Maximum concurrent in-flight submissions per `StreamSubmit` stream.
    pub stream_max_in_flight: usize,
    /// Maximum number of concurrently open `StreamSubmit` streams (server-wide).
    pub max_concurrent_streams: usize,
    /// Maximum time a `StreamSubmit` stream may wait for its next inbound item.
    pub stream_idle_timeout: Duration,
}

impl Default for GrpcServerConfig {
    fn default() -> Self {
        Self {
            tls: None,
            reloadable_tls: None,
            trusted_proxies: Vec::new(),
            max_batch_size: MAX_GRPC_BATCH_SIZE,
            concurrency_limit_per_connection: DEFAULT_CONCURRENCY_LIMIT_PER_CONNECTION,
            request_timeout: Some(DEFAULT_REQUEST_TIMEOUT),
            tcp_keepalive: Some(DEFAULT_TCP_KEEPALIVE),
            max_decoding_message_size: DEFAULT_MAX_DECODING_MESSAGE_SIZE,
            stream_max_in_flight: DEFAULT_STREAM_MAX_IN_FLIGHT,
            max_concurrent_streams: DEFAULT_GRPC_MAX_CONCURRENT_STREAMS,
            stream_idle_timeout: DEFAULT_STREAM_IDLE_TIMEOUT,
        }
    }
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

/// Serves the gRPC v2 [`SmsgGatewayServer`] on a pre-bound [`TcpListener`] with explicit
/// [`GrpcServerConfig`] (hot-reloadable TLS, trusted proxies, batch/concurrency limits, timeouts)
/// until `cancel` triggers.
pub async fn serve_grpc_listener_with_config(
    listener: TcpListener,
    engine: Arc<GatewayEngine>,
    cfg: GrpcServerConfig,
    cancel: CancellationToken,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let reloadable_tls = match (cfg.reloadable_tls, cfg.tls) {
        (Some(tls), _) => Some(tls),
        (None, Some(ref tls_cfg)) => Some(ReloadableGrpcTls::from_config(tls_cfg)?),
        (None, None) => None,
    };

    let mut builder = tonic::transport::Server::builder()
        .tcp_nodelay(true)
        .tcp_keepalive(cfg.tcp_keepalive)
        .http2_adaptive_window(Some(true))
        .http2_keepalive_interval(Some(DEFAULT_HTTP2_KEEPALIVE_INTERVAL))
        .http2_keepalive_timeout(Some(DEFAULT_HTTP2_KEEPALIVE_TIMEOUT))
        .concurrency_limit_per_connection(cfg.concurrency_limit_per_connection.max(1));

    if let Some(timeout) = cfg.request_timeout {
        builder = builder.timeout(timeout);
    }

    let service = SmsgGatewayService::with_config(
        engine,
        SmsgGatewayServiceConfig {
            trusted_proxies: cfg.trusted_proxies,
            max_batch_size: cfg.max_batch_size,
            stream_max_in_flight: cfg.stream_max_in_flight,
            max_concurrent_streams: cfg.max_concurrent_streams,
            stream_idle_timeout: cfg.stream_idle_timeout,
        },
    )
    .with_shutdown_token(cancel.clone());

    let grpc_service =
        SmsgGatewayServer::new(service).max_decoding_message_size(cfg.max_decoding_message_size);

    let (health_reporter, health_service) = tonic_health::server::health_reporter();
    health_reporter
        .set_service_status("", tonic_health::ServingStatus::Serving)
        .await;
    health_reporter
        .set_serving::<SmsgGatewayServer<SmsgGatewayService>>()
        .await;

    let reflection_service = tonic_reflection::server::Builder::configure()
        .register_encoded_file_descriptor_set(proto::FILE_DESCRIPTOR_SET)
        .register_encoded_file_descriptor_set(tonic_health::pb::FILE_DESCRIPTOR_SET)
        .build_v1()?;

    let router = builder
        .add_service(health_service)
        .add_service(reflection_service)
        .add_service(grpc_service);

    let shutdown_cancel = cancel.clone();
    let shutdown_health = health_reporter.clone();
    let shutdown_signal = async move {
        shutdown_cancel.cancelled().await;
        shutdown_health
            .set_service_status("", tonic_health::ServingStatus::NotServing)
            .await;
        shutdown_health
            .set_not_serving::<SmsgGatewayServer<SmsgGatewayService>>()
            .await;
    };

    if let Some(tls) = reloadable_tls {
        let accept_cancel = cancel.child_token();
        let (incoming, accept_task) =
            spawn_grpc_tls_incoming(listener, tls, cfg.tcp_keepalive, accept_cancel.clone());
        let serve_res = router
            .serve_with_incoming_shutdown(incoming, shutdown_signal)
            .await;
        accept_cancel.cancel();
        let _ = accept_task.await;
        serve_res?;
    } else {
        let incoming = TcpListenerStream::new(listener);
        router
            .serve_with_incoming_shutdown(incoming, shutdown_signal)
            .await?;
    }
    Ok(())
}

/// Serves the gRPC v2 [`SmsgGatewayServer`] on a pre-bound [`TcpListener`] with default
/// configuration until `cancel` triggers.
pub async fn serve_grpc_listener(
    listener: TcpListener,
    engine: Arc<GatewayEngine>,
    cancel: CancellationToken,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    serve_grpc_listener_with_config(listener, engine, GrpcServerConfig::default(), cancel).await
}

/// Binds `addr` with `SO_REUSEADDR`/`SO_REUSEPORT`/`TCP_NODELAY` and serves the gRPC v2 API
/// with explicit [`GrpcServerConfig`] until `cancel` is triggered.
pub async fn serve_grpc_with_config(
    addr: SocketAddr,
    engine: Arc<GatewayEngine>,
    cfg: GrpcServerConfig,
    cancel: CancellationToken,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let listener = bind_reuseport_listener(addr)?;
    serve_grpc_listener_with_config(listener, engine, cfg, cancel).await
}

/// Binds `addr` with `SO_REUSEADDR`/`SO_REUSEPORT`/`TCP_NODELAY` and serves the gRPC v2 API
/// with default configuration until `cancel` is triggered.
pub async fn serve_grpc(
    addr: SocketAddr,
    engine: Arc<GatewayEngine>,
    cancel: CancellationToken,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    serve_grpc_with_config(addr, engine, GrpcServerConfig::default(), cancel).await
}
