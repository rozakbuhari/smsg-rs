//! gRPC v2 streaming & batch API for `smsg-rs`.

pub mod proto {
    tonic::include_proto!("smsg.v2");
}

pub mod service;

pub use service::{
    DEFAULT_BATCH_CONCURRENCY, DEFAULT_STREAM_MAX_IN_FLIGHT, MAX_GRPC_BATCH_SIZE,
    SmsgGatewayService, SmsgGatewayServiceConfig, extract_client_ip, gateway_error_to_status,
};

use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use ipnet::IpNet;
use proto::smsg_gateway_server::SmsgGatewayServer;
use smsg_engine::GatewayEngine;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tokio_util::sync::CancellationToken;
use tonic::transport::{Identity, ServerTlsConfig};

/// Default maximum concurrent RPCs per HTTP/2 connection.
pub const DEFAULT_CONCURRENCY_LIMIT_PER_CONNECTION: usize = 256;
/// Default per-RPC timeout for unary requests and stream establishment.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Default TCP keepalive interval for accepted gRPC connections.
pub const DEFAULT_TCP_KEEPALIVE: Duration = Duration::from_secs(60);
/// Default maximum decoded inbound gRPC message size (16 MiB).
pub const DEFAULT_MAX_DECODING_MESSAGE_SIZE: usize = 16 * 1024 * 1024;

/// Native `rustls` TLS configuration for the gRPC server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcTlsConfig {
    /// Path to the PEM-encoded server certificate chain.
    pub cert_pem_path: PathBuf,
    /// Path to the PEM-encoded server private key.
    pub key_pem_path: PathBuf,
}

/// Configuration for serving the gRPC v2 API.
#[derive(Debug, Clone)]
pub struct GrpcServerConfig {
    /// Optional native TLS configuration (`rustls` via `tonic` `tls-ring`).
    pub tls: Option<GrpcTlsConfig>,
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
}

impl Default for GrpcServerConfig {
    fn default() -> Self {
        Self {
            tls: None,
            trusted_proxies: Vec::new(),
            max_batch_size: MAX_GRPC_BATCH_SIZE,
            concurrency_limit_per_connection: DEFAULT_CONCURRENCY_LIMIT_PER_CONNECTION,
            request_timeout: Some(DEFAULT_REQUEST_TIMEOUT),
            tcp_keepalive: Some(DEFAULT_TCP_KEEPALIVE),
            max_decoding_message_size: DEFAULT_MAX_DECODING_MESSAGE_SIZE,
            stream_max_in_flight: DEFAULT_STREAM_MAX_IN_FLIGHT,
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
/// [`GrpcServerConfig`] (TLS, trusted proxies, batch/concurrency limits, timeouts) until
/// `cancel` triggers.
pub async fn serve_grpc_listener_with_config(
    listener: TcpListener,
    engine: Arc<GatewayEngine>,
    cfg: GrpcServerConfig,
    cancel: CancellationToken,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let incoming = TcpListenerStream::new(listener);
    let mut builder = tonic::transport::Server::builder()
        .tcp_nodelay(true)
        .tcp_keepalive(cfg.tcp_keepalive)
        .http2_adaptive_window(Some(true))
        .concurrency_limit_per_connection(cfg.concurrency_limit_per_connection.max(1));

    if let Some(timeout) = cfg.request_timeout {
        builder = builder.timeout(timeout);
    }

    if let Some(ref tls_cfg) = cfg.tls {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let cert_pem = tokio::fs::read(&tls_cfg.cert_pem_path).await.map_err(|e| {
            io::Error::new(
                e.kind(),
                format!(
                    "failed to read gRPC TLS certificate '{}': {e}",
                    tls_cfg.cert_pem_path.display()
                ),
            )
        })?;
        let key_pem = tokio::fs::read(&tls_cfg.key_pem_path).await.map_err(|e| {
            io::Error::new(
                e.kind(),
                format!(
                    "failed to read gRPC TLS private key '{}': {e}",
                    tls_cfg.key_pem_path.display()
                ),
            )
        })?;
        let identity = Identity::from_pem(cert_pem, key_pem);
        let server_tls = ServerTlsConfig::new().identity(identity);
        builder = builder.tls_config(server_tls)?;
    }

    let service = SmsgGatewayService::with_config(
        engine,
        SmsgGatewayServiceConfig {
            trusted_proxies: cfg.trusted_proxies,
            max_batch_size: cfg.max_batch_size,
            stream_max_in_flight: cfg.stream_max_in_flight,
        },
    );

    let grpc_service =
        SmsgGatewayServer::new(service).max_decoding_message_size(cfg.max_decoding_message_size);

    builder
        .add_service(grpc_service)
        .serve_with_incoming_shutdown(incoming, cancel.cancelled())
        .await?;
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
