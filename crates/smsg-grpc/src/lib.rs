//! gRPC v2 streaming & batch API for `smsg-rs`.

pub mod proto {
    tonic::include_proto!("smsg.v2");
}

pub mod service;

pub use service::{SmsgGatewayService, gateway_error_to_status};

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use proto::smsg_gateway_server::SmsgGatewayServer;
use smsg_engine::GatewayEngine;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tokio_util::sync::CancellationToken;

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

/// Serves the gRPC v2 [`SmsgGatewayServer`] on a pre-bound [`TcpListener`] until `cancel` triggers.
pub async fn serve_grpc_listener(
    listener: TcpListener,
    engine: Arc<GatewayEngine>,
    cancel: CancellationToken,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let incoming = TcpListenerStream::new(listener);
    tonic::transport::Server::builder()
        .tcp_nodelay(true)
        .http2_adaptive_window(Some(true))
        .add_service(SmsgGatewayServer::new(SmsgGatewayService::new(engine)))
        .serve_with_incoming_shutdown(incoming, cancel.cancelled())
        .await?;
    Ok(())
}

/// Binds `addr` with `SO_REUSEADDR`/`SO_REUSEPORT`/`TCP_NODELAY` and serves the gRPC v2 API
/// until `cancel` is triggered.
pub async fn serve_grpc(
    addr: SocketAddr,
    engine: Arc<GatewayEngine>,
    cancel: CancellationToken,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let listener = bind_reuseport_listener(addr)?;
    serve_grpc_listener(listener, engine, cancel).await
}
