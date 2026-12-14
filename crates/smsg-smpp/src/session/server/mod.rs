pub mod registry;
pub mod session;
pub mod stats;

pub use registry::{BindReservation, DeliverError, SmppServerRegistry};
pub use session::{SessionState, serve_connection};
pub use stats::{SmppServerStats, SmppServerStatsSnapshot, UserSmppStats, UserSmppStatsSnapshot};

use crate::codec::DEFAULT_MAX_FRAME;
use crate::pdu::{BindRequest, DataSm, SubmitSm};
use crate::session::tls::ReloadableServerTls;
use crate::status::CommandStatus;
use crate::tlv::Tlv;
use compact_str::CompactString;
use smsg_core::BindMode;
use socket2::{Domain, Protocol, Socket, Type};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

/// Metadata for an authenticated SMPP server session.
#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub session_id: u64,
    pub uid: CompactString,
    pub system_id: CompactString,
    pub bind_mode: BindMode,
    pub peer_addr: SocketAddr,
}

/// Result returned by [`SmppServerHandler::authenticate_bind`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BindAuthResult {
    Ok {
        uid: CompactString,
        max_bindings: Option<u32>,
    },
    Rejected(CommandStatus),
}

/// Result returned by [`SmppServerHandler::on_submit_sm`] and [`SmppServerHandler::on_data_sm`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubmitSmOutcome {
    Accepted {
        message_id: CompactString,
        tlvs: Vec<Tlv>,
    },
    Rejected {
        status: CommandStatus,
        fatal_disconnect: bool,
    },
}

/// Application callback trait implemented by the SMS gateway engine.
pub trait SmppServerHandler: Send + Sync {
    fn authenticate_bind(
        &self,
        req: &BindRequest,
        mode: BindMode,
        peer_addr: SocketAddr,
    ) -> impl Future<Output = BindAuthResult> + Send;

    fn on_submit_sm(
        &self,
        session: &SessionInfo,
        pdu: SubmitSm,
    ) -> impl Future<Output = SubmitSmOutcome> + Send;

    fn on_data_sm(
        &self,
        session: &SessionInfo,
        pdu: DataSm,
    ) -> impl Future<Output = SubmitSmOutcome> + Send {
        let _ = (session, pdu);
        async {
            SubmitSmOutcome::Rejected {
                status: CommandStatus::EsmeRinvcmdid,
                fatal_disconnect: false,
            }
        }
    }

    fn on_session_closed(&self, session: &SessionInfo) -> impl Future<Output = ()> + Send {
        let _ = session;
        async {}
    }
}

/// Configuration for [`SmppServer`].
#[derive(Debug, Clone)]
pub struct SmppServerConfig {
    pub system_id: CompactString,
    pub max_frame: usize,
    pub max_unauthenticated_conns: usize,
    pub max_inbound_pipeline: usize,
    pub max_deliver_window: usize,
    pub bind_timeout: Duration,
    pub pdu_read_timeout: Duration,
    pub enquire_link_interval: Duration,
    pub response_timeout: Duration,
    pub inactivity_timeout: Duration,
    pub drain_timeout: Duration,
    /// Maximum duration an outbound write may stay stalled without forward progress before disconnecting.
    pub write_timeout: Duration,
}

impl Default for SmppServerConfig {
    fn default() -> Self {
        Self {
            system_id: CompactString::new("smsg"),
            max_frame: DEFAULT_MAX_FRAME,
            max_unauthenticated_conns: 256,
            max_inbound_pipeline: 512,
            max_deliver_window: 256,
            bind_timeout: Duration::from_secs(30),
            pdu_read_timeout: Duration::from_secs(10),
            enquire_link_interval: Duration::from_secs(30),
            response_timeout: Duration::from_secs(60),
            inactivity_timeout: Duration::from_secs(300),
            drain_timeout: Duration::from_secs(10),
            write_timeout: Duration::from_secs(15),
        }
    }
}

/// SMPP v3.4/v5.0 TCP/TLS server with `SO_REUSEPORT`, pre-bind unauthenticated cap,
/// hot-reloadable TLS, and graceful [`CancellationToken`] drain.
pub struct SmppServer<H> {
    config: Arc<SmppServerConfig>,
    handler: Arc<H>,
    registry: Arc<SmppServerRegistry>,
    stats: Arc<SmppServerStats>,
    tls: Option<ReloadableServerTls>,
}

impl<H: SmppServerHandler + 'static> SmppServer<H> {
    pub fn new(
        config: SmppServerConfig,
        handler: Arc<H>,
        registry: Arc<SmppServerRegistry>,
        stats: Arc<SmppServerStats>,
        tls: Option<ReloadableServerTls>,
    ) -> Self {
        Self {
            config: Arc::new(config),
            handler,
            registry,
            stats,
            tls,
        }
    }

    pub fn registry(&self) -> &Arc<SmppServerRegistry> {
        &self.registry
    }

    pub fn stats(&self) -> &Arc<SmppServerStats> {
        &self.stats
    }

    /// Binds a `socket2` TCP listener with `SO_REUSEADDR` and `SO_REUSEPORT` (on Unix).
    pub fn bind_listener(addr: SocketAddr) -> io::Result<TcpListener> {
        let domain = match addr {
            SocketAddr::V4(_) => Domain::IPV4,
            SocketAddr::V6(_) => Domain::IPV6,
        };
        let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
        socket.set_reuse_address(true)?;
        #[cfg(all(unix, not(target_os = "solaris"), not(target_os = "illumos")))]
        socket.set_reuse_port(true)?;
        if addr.is_ipv6() {
            let _ = socket.set_only_v6(false);
        }
        socket.set_nonblocking(true)?;
        socket.bind(&addr.into())?;
        socket.listen(1024)?;
        let std_listener: std::net::TcpListener = socket.into();
        TcpListener::from_std(std_listener)
    }

    /// Listens on `addr` and serves connections until `cancel` is triggered, then drains gracefully.
    pub async fn listen(self, addr: SocketAddr, cancel: CancellationToken) -> io::Result<()> {
        let listener = Self::bind_listener(addr)?;
        let local_addr = listener.local_addr()?;
        info!(%local_addr, tls = self.tls.is_some(), "SMPP server listening");
        self.serve_listener(listener, cancel).await
    }

    /// Serves an already-bound [`TcpListener`] until `cancel` is triggered, then drains gracefully.
    pub async fn serve_listener(
        self,
        listener: TcpListener,
        cancel: CancellationToken,
    ) -> io::Result<()> {
        let unauth_sem = Arc::new(Semaphore::new(self.config.max_unauthenticated_conns.max(1)));
        let mut sessions = JoinSet::new();

        loop {
            tokio::select! {
                _ = cancel.cancelled() => {
                    info!("SMPP server shutdown requested; draining active sessions");
                    break;
                }
                Some(_) = sessions.join_next(), if !sessions.is_empty() => {}
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, peer_addr)) => {
                            let _ = stream.set_nodelay(true);
                            let Ok(permit) = unauth_sem.clone().try_acquire_owned() else {
                                self.stats.unauthenticated_rejected_count.fetch_add(1, Ordering::Relaxed);
                                warn!(%peer_addr, "rejecting connection: max_unauthenticated_conns reached");
                                drop(stream);
                                continue;
                            };

                            let cfg = self.config.clone();
                            let handler = self.handler.clone();
                            let registry = self.registry.clone();
                            let stats = self.stats.clone();
                            let conn_cancel = cancel.clone();
                            let tls = self.tls.clone();

                            sessions.spawn(async move {
                                if let Some(tls_cfg) = tls {
                                    let acceptor = tls_cfg.acceptor();
                                    match tokio::time::timeout(cfg.bind_timeout, acceptor.accept(stream)).await {
                                        Ok(Ok(tls_stream)) => {
                                            serve_connection(
                                                tls_stream,
                                                peer_addr,
                                                cfg,
                                                handler,
                                                registry,
                                                stats,
                                                conn_cancel,
                                                Some(permit),
                                            )
                                            .await;
                                        }
                                        Ok(Err(err)) => {
                                            debug!(%peer_addr, error = %err, "SMPP server TLS handshake failed");
                                        }
                                        Err(_) => {
                                            debug!(%peer_addr, "SMPP server TLS handshake timed out");
                                        }
                                    }
                                } else {
                                    serve_connection(
                                        stream,
                                        peer_addr,
                                        cfg,
                                        handler,
                                        registry,
                                        stats,
                                        conn_cancel,
                                        Some(permit),
                                    )
                                    .await;
                                }
                            });
                        }
                        Err(err) => {
                            warn!(error = %err, "SMPP server accept error");
                            tokio::time::sleep(Duration::from_millis(25)).await;
                        }
                    }
                }
            }
        }

        // Stop accepting new connections immediately on shutdown.
        drop(listener);

        // Graceful drain up to `drain_timeout`.
        let drain_deadline = tokio::time::sleep(self.config.drain_timeout);
        tokio::pin!(drain_deadline);
        loop {
            if sessions.is_empty() {
                break;
            }
            tokio::select! {
                _ = &mut drain_deadline => {
                    warn!(remaining = sessions.len(), "SMPP server drain timeout reached; aborting remaining sessions");
                    sessions.abort_all();
                    break;
                }
                res = sessions.join_next() => {
                    if res.is_none() {
                        break;
                    }
                }
            }
        }

        Ok(())
    }
}
