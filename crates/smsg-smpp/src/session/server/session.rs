use crate::codec::{CodecError, SmppCodec};
use crate::pdu::{BindRequest, BindResp, DataSm, Pdu, PduBody, SubmitSm};
use crate::session::server::registry::{
    BindReservation, DeliverError, RegisteredSession, ServerSessionCmd, SmppServerRegistry,
};
use crate::session::server::stats::{SmppServerStats, UserSmppStats, saturating_dec, unix_now};
use crate::session::server::{
    BindAuthResult, SessionInfo, SmppServerConfig, SmppServerHandler, SubmitSmOutcome,
};
use crate::session::window::Window;
use crate::status::{CommandId, CommandStatus};
use crate::tlv::{Tlv, tlv_tag};
use bytes::{Buf as _, BytesMut};
use smsg_core::BindMode;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{OwnedSemaphorePermit, mpsc, oneshot};
use tokio::task::JoinSet;
use tokio_util::codec::{Decoder, Encoder};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

/// Maximum queued outbound bytes per SMPP server session before disconnecting a stalled peer.
const MAX_OUTBOUND_WRITE_BUF_BYTES: usize = 4 * 1024 * 1024;
/// Upper bound on final response flush during graceful/error disconnect.
const CLOSE_FLUSH_TIMEOUT: Duration = Duration::from_secs(2);
/// Maximum pre-bind `enquire_link` PDUs tolerated in `SessionState::Open` before closing.
const MAX_PRE_BIND_ENQUIRE_LINKS: u8 = 4;

enum OutboundStep {
    Wrote(usize),
    Flushed,
}

async fn drive_outbound_write<W: AsyncWrite + Unpin>(
    write_half: &mut W,
    write_buf: &[u8],
) -> std::io::Result<OutboundStep> {
    if !write_buf.is_empty() {
        let n = write_half.write(write_buf).await?;
        Ok(OutboundStep::Wrote(n))
    } else {
        write_half.flush().await?;
        Ok(OutboundStep::Flushed)
    }
}

async fn flush_remaining_bounded<W: AsyncWrite + Unpin>(
    write_half: &mut W,
    write_buf: &mut BytesMut,
    needs_flush: bool,
    stats: &SmppServerStats,
    timeout: Duration,
) {
    if write_buf.is_empty() && !needs_flush {
        return;
    }
    if !write_buf.is_empty() {
        stats.touch_sent();
    }
    let _ = tokio::time::timeout(timeout, async {
        if write_buf.is_empty() || write_half.write_all(write_buf).await.is_ok() {
            let _ = write_half.flush().await;
        }
    })
    .await;
    write_buf.clear();
}

/// Strict Jasmin-compatible SMPP server session state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    Open,
    BoundTx,
    BoundRx,
    BoundTrx,
    UnbindPending,
    UnbindReceived,
}

impl SessionState {
    pub fn is_bound(self) -> bool {
        matches!(self, Self::BoundTx | Self::BoundRx | Self::BoundTrx)
    }

    pub fn can_accept_submit(self) -> bool {
        matches!(self, Self::BoundTx | Self::BoundTrx)
    }

    pub fn can_send_deliver(self) -> bool {
        matches!(self, Self::BoundRx | Self::BoundTrx)
    }

    pub fn bind_mode(self) -> Option<BindMode> {
        match self {
            Self::BoundTx => Some(BindMode::Transmitter),
            Self::BoundRx => Some(BindMode::Receiver),
            Self::BoundTrx => Some(BindMode::Transceiver),
            _ => None,
        }
    }
}

enum OutboundPending {
    DeliverSm(oneshot::Sender<Result<CommandStatus, DeliverError>>),
    DataSm(oneshot::Sender<Result<CommandStatus, DeliverError>>),
    EnquireLink,
    Unbind,
}

struct ConnectionGuard {
    stats: Arc<SmppServerStats>,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        saturating_dec(&self.stats.connected_count);
    }
}

trait AsyncIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncIo for T {}

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

trait DynSmppServerHandler: Send + Sync {
    fn authenticate_bind<'a>(
        &'a self,
        req: &'a BindRequest,
        mode: BindMode,
        peer_addr: SocketAddr,
    ) -> BoxFuture<'a, BindAuthResult>;

    fn on_submit_sm<'a>(
        &'a self,
        session: &'a SessionInfo,
        pdu: SubmitSm,
    ) -> BoxFuture<'a, SubmitSmOutcome>;

    fn on_data_sm<'a>(
        &'a self,
        session: &'a SessionInfo,
        pdu: DataSm,
    ) -> BoxFuture<'a, SubmitSmOutcome>;

    fn on_session_closed<'a>(&'a self, session: &'a SessionInfo) -> BoxFuture<'a, ()>;
}

impl<H: SmppServerHandler> DynSmppServerHandler for H {
    fn authenticate_bind<'a>(
        &'a self,
        req: &'a BindRequest,
        mode: BindMode,
        peer_addr: SocketAddr,
    ) -> BoxFuture<'a, BindAuthResult> {
        Box::pin(SmppServerHandler::authenticate_bind(
            self, req, mode, peer_addr,
        ))
    }

    fn on_submit_sm<'a>(
        &'a self,
        session: &'a SessionInfo,
        pdu: SubmitSm,
    ) -> BoxFuture<'a, SubmitSmOutcome> {
        Box::pin(SmppServerHandler::on_submit_sm(self, session, pdu))
    }

    fn on_data_sm<'a>(
        &'a self,
        session: &'a SessionInfo,
        pdu: DataSm,
    ) -> BoxFuture<'a, SubmitSmOutcome> {
        Box::pin(SmppServerHandler::on_data_sm(self, session, pdu))
    }

    fn on_session_closed<'a>(&'a self, session: &'a SessionInfo) -> BoxFuture<'a, ()> {
        Box::pin(SmppServerHandler::on_session_closed(self, session))
    }
}

/// Transport-agnostic SMPP server connection driver.
///
/// Works identically over TCP, `tokio-rustls` TLS streams, and `tokio::io::duplex`
/// for deterministic protocol testing.
#[allow(clippy::too_many_arguments)]
pub async fn serve_connection<S, H>(
    stream: S,
    peer_addr: SocketAddr,
    config: Arc<SmppServerConfig>,
    handler: Arc<H>,
    registry: Arc<SmppServerRegistry>,
    stats: Arc<SmppServerStats>,
    cancel: CancellationToken,
    unauth_permit: Option<OwnedSemaphorePermit>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    H: SmppServerHandler + 'static,
{
    let dyn_handler: Arc<dyn DynSmppServerHandler> = handler;
    serve_connection_io(
        Box::new(stream),
        peer_addr,
        config,
        dyn_handler,
        registry,
        stats,
        cancel,
        unauth_permit,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn serve_connection_io(
    stream: Box<dyn AsyncIo>,
    peer_addr: SocketAddr,
    config: Arc<SmppServerConfig>,
    handler: Arc<dyn DynSmppServerHandler>,
    registry: Arc<SmppServerRegistry>,
    stats: Arc<SmppServerStats>,
    cancel: CancellationToken,
    mut unauth_permit: Option<OwnedSemaphorePermit>,
) {
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    stats.connected_count.fetch_add(1, Ordering::Relaxed);
    let _conn_guard = ConnectionGuard {
        stats: stats.clone(),
    };

    let session_id = registry.next_session_id();
    let mut codec = SmppCodec::new(config.max_frame);
    let mut read_buf = BytesMut::with_capacity(8192);
    let mut write_buf = BytesMut::with_capacity(8192);
    let mut read_scratch = [0u8; 8192];

    let mut state = SessionState::Open;
    let mut session_info: Option<SessionInfo> = None;
    let mut user_stats: Option<Arc<UserSmppStats>> = None;
    let mut bound_mode_recorded: Option<BindMode> = None;
    let mut _bind_reservation: Option<BindReservation> = None;

    let (cmd_tx, mut cmd_rx) = mpsc::channel::<ServerSessionCmd>(config.max_deliver_window.max(64));
    let mut outbound_window: Window<OutboundPending> =
        Window::new(config.max_deliver_window.max(16));
    let mut inbound_submits: JoinSet<(u32, CommandId, SubmitSmOutcome)> = JoinSet::new();

    let bind_deadline = tokio::time::sleep(config.bind_timeout);
    tokio::pin!(bind_deadline);

    let mut elink_interval = tokio::time::interval(config.enquire_link_interval);
    elink_interval.reset();

    let trx_sleep = tokio::time::sleep(config.inactivity_timeout);
    tokio::pin!(trx_sleep);

    let close_flush_timeout = config.write_timeout.min(CLOSE_FLUSH_TIMEOUT);
    let mut partial_read_deadline: Option<tokio::time::Instant> = None;
    let mut unbind_deadline: Option<tokio::time::Instant> = None;
    let mut write_deadline: Option<tokio::time::Instant> = None;
    let mut needs_flush = false;
    let mut pre_bind_enquire_links: u8 = 0;
    let mut unbind_seq: Option<u32> = None;
    let mut draining = false;
    let mut should_close = false;

    loop {
        // 1. Decode all complete PDUs currently buffered in `read_buf`.
        loop {
            match codec.decode(&mut read_buf) {
                Ok(Some(pdu)) => {
                    partial_read_deadline = None;
                    stats.touch_received();
                    if let Some(us) = &user_stats {
                        us.touch();
                    }
                    let seq = pdu.sequence_number();
                    let cmd_id = pdu.command_id();
                    if !matches!(cmd_id, CommandId::EnquireLink | CommandId::EnquireLinkResp) {
                        trx_sleep
                            .as_mut()
                            .reset(tokio::time::Instant::now() + config.inactivity_timeout);
                    }

                    match state {
                        SessionState::Open => {
                            match cmd_id {
                                CommandId::BindReceiver
                                | CommandId::BindTransmitter
                                | CommandId::BindTransceiver => {
                                    stats.bind_count.fetch_add(1, Ordering::Relaxed);
                                    let mode = match cmd_id {
                                        CommandId::BindTransmitter => BindMode::Transmitter,
                                        CommandId::BindReceiver => BindMode::Receiver,
                                        _ => BindMode::Transceiver,
                                    };
                                    let resp_cmd = cmd_id
                                        .response_id()
                                        .unwrap_or(CommandId::BindTransceiverResp);

                                    let PduBody::BindRequest(req) = pdu.body else {
                                        let _ = codec.encode(
                                            &Pdu::bind_resp(
                                                resp_cmd,
                                                CommandStatus::EsmeRbindfail,
                                                seq,
                                                "",
                                            ),
                                            &mut write_buf,
                                        );
                                        should_close = true;
                                        break;
                                    };

                                    if registry.is_banned(&req.system_id) {
                                        let _ = codec.encode(
                                            &Pdu::bind_resp(
                                                resp_cmd,
                                                CommandStatus::EsmeRbindfail,
                                                seq,
                                                "",
                                            ),
                                            &mut write_buf,
                                        );
                                        should_close = true;
                                        break;
                                    }

                                    let auth =
                                        handler.authenticate_bind(&req, mode, peer_addr).await;

                                    match auth {
                                        BindAuthResult::Rejected(status) => {
                                            let _ = codec.encode(
                                                &Pdu::bind_resp(resp_cmd, status, seq, ""),
                                                &mut write_buf,
                                            );
                                            should_close = true;
                                            break;
                                        }
                                        BindAuthResult::Ok { uid, max_bindings } => {
                                            if registry.is_banned(&uid) {
                                                let _ = codec.encode(
                                                    &Pdu::bind_resp(
                                                        resp_cmd,
                                                        CommandStatus::EsmeRbindfail,
                                                        seq,
                                                        "",
                                                    ),
                                                    &mut write_buf,
                                                );
                                                should_close = true;
                                                break;
                                            }

                                            let Some(reservation) = registry
                                                .try_reserve_bind(&req.system_id, max_bindings)
                                            else {
                                                let _ = codec.encode(
                                                    &Pdu::bind_resp(
                                                        resp_cmd,
                                                        CommandStatus::EsmeRbindfail,
                                                        seq,
                                                        "",
                                                    ),
                                                    &mut write_buf,
                                                );
                                                should_close = true;
                                                break;
                                            };

                                            // Release pre-bind unauthenticated permit now that we are authenticated.
                                            let _ = unauth_permit.take();
                                            _bind_reservation = Some(reservation);

                                            state = match mode {
                                                BindMode::Transmitter => SessionState::BoundTx,
                                                BindMode::Receiver => SessionState::BoundRx,
                                                BindMode::Transceiver => SessionState::BoundTrx,
                                            };

                                            let info = SessionInfo {
                                                session_id,
                                                uid: uid.clone(),
                                                system_id: req.system_id.clone(),
                                                bind_mode: mode,
                                                peer_addr,
                                            };

                                            let u_stats =
                                                registry.register_session(RegisteredSession {
                                                    session_id,
                                                    uid,
                                                    system_id: req.system_id.clone(),
                                                    bind_mode: mode,
                                                    cmd_tx: cmd_tx.clone(),
                                                });
                                            stats.inc_bound(mode);
                                            u_stats.inc_bound(mode);
                                            bound_mode_recorded = Some(mode);
                                            user_stats = Some(u_stats);
                                            session_info = Some(info);

                                            let negotiated_version =
                                                if req.interface_version >= 0x50 {
                                                    0x50
                                                } else {
                                                    0x34
                                                };
                                            let mut resp = Pdu::new(
                                                crate::pdu::PduHeader::new(
                                                    resp_cmd,
                                                    CommandStatus::EsmeRok,
                                                    seq,
                                                ),
                                                PduBody::BindResp(BindResp {
                                                    system_id: config.system_id.clone(),
                                                    tlvs: vec![Tlv::u8(
                                                        tlv_tag::SC_INTERFACE_VERSION,
                                                        negotiated_version,
                                                    )],
                                                }),
                                            );
                                            let _ = codec.encode(&resp, &mut write_buf);
                                            let _ = &mut resp;
                                            elink_interval.reset();
                                            info!(
                                                session_id,
                                                system_id = %req.system_id,
                                                ?mode,
                                                %peer_addr,
                                                "SMPP server session bound"
                                            );
                                        }
                                    }
                                }
                                CommandId::SubmitSm => {
                                    // Strict Jasmin rule: submit_sm in OPEN -> ESME_RINVBNDSTS + close.
                                    let _ = codec.encode(
                                        &Pdu::submit_sm_resp(
                                            CommandStatus::EsmeRinvbndsts,
                                            seq,
                                            "",
                                        ),
                                        &mut write_buf,
                                    );
                                    should_close = true;
                                    break;
                                }
                                CommandId::DataSm => {
                                    let _ = codec.encode(
                                        &Pdu::data_sm_resp(CommandStatus::EsmeRinvbndsts, seq, ""),
                                        &mut write_buf,
                                    );
                                    should_close = true;
                                    break;
                                }
                                CommandId::EnquireLink => {
                                    // Strict Jasmin rule: enquire_link in OPEN -> ESME_RINVBNDSTS (no close),
                                    // bounded to prevent unauthenticated pre-bind flood / Slowloris abuse.
                                    pre_bind_enquire_links =
                                        pre_bind_enquire_links.saturating_add(1);
                                    let _ = codec.encode(
                                        &Pdu::enquire_link_resp(CommandStatus::EsmeRinvbndsts, seq),
                                        &mut write_buf,
                                    );
                                    if pre_bind_enquire_links > MAX_PRE_BIND_ENQUIRE_LINKS {
                                        should_close = true;
                                        break;
                                    }
                                }
                                CommandId::Unbind => {
                                    let _ = codec.encode(
                                        &Pdu::unbind_resp(CommandStatus::EsmeRinvbndsts, seq),
                                        &mut write_buf,
                                    );
                                    should_close = true;
                                    break;
                                }
                                _ => {
                                    // Strict command whitelist: reject disallowed/unknown commands with ESME_RSYSERR + disconnect.
                                    let _ = codec.encode(
                                        &Pdu::generic_nack(CommandStatus::EsmeRsyserr, seq),
                                        &mut write_buf,
                                    );
                                    should_close = true;
                                    break;
                                }
                            }
                        }

                        SessionState::BoundTx | SessionState::BoundRx | SessionState::BoundTrx => {
                            match cmd_id {
                                CommandId::BindReceiver
                                | CommandId::BindTransmitter
                                | CommandId::BindTransceiver => {
                                    let resp_cmd = cmd_id
                                        .response_id()
                                        .unwrap_or(CommandId::BindTransceiverResp);
                                    let _ = codec.encode(
                                        &Pdu::bind_resp(
                                            resp_cmd,
                                            CommandStatus::EsmeRalybnd,
                                            seq,
                                            "",
                                        ),
                                        &mut write_buf,
                                    );
                                }
                                CommandId::SubmitSm => {
                                    if !state.can_accept_submit() {
                                        // Strict Jasmin rule: submit_sm in BOUND_RX -> ESME_RINVBNDSTS + close.
                                        let _ = codec.encode(
                                            &Pdu::submit_sm_resp(
                                                CommandStatus::EsmeRinvbndsts,
                                                seq,
                                                "",
                                            ),
                                            &mut write_buf,
                                        );
                                        should_close = true;
                                        break;
                                    }
                                    stats
                                        .submit_sm_request_count
                                        .fetch_add(1, Ordering::Relaxed);
                                    if let Some(us) = &user_stats {
                                        us.submit_sm_request_count.fetch_add(1, Ordering::Relaxed);
                                    }

                                    if draining
                                        || inbound_submits.len() >= config.max_inbound_pipeline
                                    {
                                        stats.submit_sm_error_count.fetch_add(1, Ordering::Relaxed);
                                        let status = if draining {
                                            CommandStatus::EsmeRsyserr
                                        } else {
                                            CommandStatus::EsmeRmsgqful
                                        };
                                        let _ = codec.encode(
                                            &Pdu::submit_sm_resp(status, seq, ""),
                                            &mut write_buf,
                                        );
                                    } else if let (PduBody::SubmitSm(body), Some(info)) =
                                        (pdu.body, session_info.clone())
                                    {
                                        let h = handler.clone();
                                        inbound_submits.spawn(async move {
                                            let outcome = h.on_submit_sm(&info, *body).await;
                                            (seq, CommandId::SubmitSmResp, outcome)
                                        });
                                    }
                                }
                                CommandId::DataSm => {
                                    if !state.can_accept_submit() {
                                        let _ = codec.encode(
                                            &Pdu::data_sm_resp(
                                                CommandStatus::EsmeRinvbndsts,
                                                seq,
                                                "",
                                            ),
                                            &mut write_buf,
                                        );
                                        should_close = true;
                                        break;
                                    }
                                    stats.data_sm_request_count.fetch_add(1, Ordering::Relaxed);
                                    if draining
                                        || inbound_submits.len() >= config.max_inbound_pipeline
                                    {
                                        let status = if draining {
                                            CommandStatus::EsmeRsyserr
                                        } else {
                                            CommandStatus::EsmeRmsgqful
                                        };
                                        let _ = codec.encode(
                                            &Pdu::data_sm_resp(status, seq, ""),
                                            &mut write_buf,
                                        );
                                    } else if let (PduBody::DataSm(body), Some(info)) =
                                        (pdu.body, session_info.clone())
                                    {
                                        let h = handler.clone();
                                        inbound_submits.spawn(async move {
                                            let outcome = h.on_data_sm(&info, *body).await;
                                            (seq, CommandId::DataSmResp, outcome)
                                        });
                                    }
                                }
                                CommandId::EnquireLink => {
                                    stats.elink_count.fetch_add(1, Ordering::Relaxed);
                                    stats
                                        .last_received_elink_at_unix
                                        .store(unix_now(), Ordering::Relaxed);
                                    let _ = codec.encode(
                                        &Pdu::enquire_link_resp(CommandStatus::EsmeRok, seq),
                                        &mut write_buf,
                                    );
                                }
                                CommandId::EnquireLinkResp => {
                                    let _ = outbound_window.complete_if(seq, |p| {
                                        matches!(p, OutboundPending::EnquireLink)
                                    });
                                }
                                CommandId::DeliverSmResp => {
                                    if let Some(OutboundPending::DeliverSm(tx)) = outbound_window
                                        .complete_if(seq, |p| {
                                            matches!(p, OutboundPending::DeliverSm(_))
                                        })
                                    {
                                        let status = pdu.command_status();
                                        if status.is_ok() {
                                            stats.deliver_sm_count.fetch_add(1, Ordering::Relaxed);
                                            if let Some(us) = &user_stats {
                                                us.deliver_sm_count.fetch_add(1, Ordering::Relaxed);
                                            }
                                        } else {
                                            stats
                                                .deliver_sm_error_count
                                                .fetch_add(1, Ordering::Relaxed);
                                            if let Some(us) = &user_stats {
                                                us.deliver_sm_error_count
                                                    .fetch_add(1, Ordering::Relaxed);
                                            }
                                        }
                                        let _ = tx.send(Ok(status));
                                    }
                                }
                                CommandId::DataSmResp => {
                                    if let Some(OutboundPending::DataSm(tx)) = outbound_window
                                        .complete_if(seq, |p| {
                                            matches!(p, OutboundPending::DataSm(_))
                                        })
                                    {
                                        let status = pdu.command_status();
                                        if status.is_ok() {
                                            stats.deliver_sm_count.fetch_add(1, Ordering::Relaxed);
                                            if let Some(us) = &user_stats {
                                                us.deliver_sm_count.fetch_add(1, Ordering::Relaxed);
                                            }
                                        } else {
                                            stats
                                                .deliver_sm_error_count
                                                .fetch_add(1, Ordering::Relaxed);
                                            if let Some(us) = &user_stats {
                                                us.deliver_sm_error_count
                                                    .fetch_add(1, Ordering::Relaxed);
                                            }
                                        }
                                        let _ = tx.send(Ok(status));
                                    }
                                }
                                CommandId::Unbind => {
                                    state = SessionState::UnbindReceived;
                                    stats.unbind_count.fetch_add(1, Ordering::Relaxed);
                                    let _ = codec.encode(
                                        &Pdu::unbind_resp(CommandStatus::EsmeRok, seq),
                                        &mut write_buf,
                                    );
                                    // Unregister and decrement bound counters AT MOST ONCE.
                                    if let Some(mode) = bound_mode_recorded.take() {
                                        stats.dec_bound(mode);
                                        if let Some(us) = &user_stats {
                                            us.dec_bound(mode);
                                        }
                                    }
                                    if let Some(info) = &session_info {
                                        registry.unregister_session(&info.system_id, session_id);
                                    }
                                    should_close = true;
                                    break;
                                }
                                CommandId::GenericNack => {
                                    if seq == 0 {
                                        warn!(
                                            session_id,
                                            "received generic_nack with seq=0; terminating corrupt session"
                                        );
                                        should_close = true;
                                        break;
                                    }
                                    if let Some(
                                        OutboundPending::DeliverSm(tx)
                                        | OutboundPending::DataSm(tx),
                                    ) = outbound_window.complete(seq)
                                    {
                                        let _ = tx.send(Ok(pdu.command_status()));
                                    }
                                }
                                CommandId::QuerySm
                                | CommandId::CancelSm
                                | CommandId::ReplaceSm
                                | CommandId::SubmitMulti => {
                                    // SMPP v3.4 §2.3/§4.1: unsupported bound-state commands return
                                    // generic_nack(ESME_RINVCMDID) without dropping the session.
                                    let _ = codec.encode(
                                        &Pdu::generic_nack(CommandStatus::EsmeRinvcmdid, seq),
                                        &mut write_buf,
                                    );
                                }
                                _ => {
                                    // Disallowed/unknown commands: reject with ESME_RSYSERR + disconnect.
                                    let _ = codec.encode(
                                        &Pdu::generic_nack(CommandStatus::EsmeRsyserr, seq),
                                        &mut write_buf,
                                    );
                                    should_close = true;
                                    break;
                                }
                            }
                        }

                        SessionState::UnbindPending => match cmd_id {
                            CommandId::UnbindResp => {
                                if unbind_seq == Some(seq) {
                                    let _ = outbound_window
                                        .complete_if(seq, |p| matches!(p, OutboundPending::Unbind));
                                    should_close = true;
                                    break;
                                }
                            }
                            CommandId::DeliverSmResp => {
                                if let Some(OutboundPending::DeliverSm(tx)) = outbound_window
                                    .complete_if(seq, |p| {
                                        matches!(p, OutboundPending::DeliverSm(_))
                                    })
                                {
                                    let _ = tx.send(Ok(pdu.command_status()));
                                }
                            }
                            CommandId::DataSmResp => {
                                if let Some(OutboundPending::DataSm(tx)) = outbound_window
                                    .complete_if(seq, |p| matches!(p, OutboundPending::DataSm(_)))
                                {
                                    let _ = tx.send(Ok(pdu.command_status()));
                                }
                            }
                            CommandId::Unbind => {
                                let _ = codec.encode(
                                    &Pdu::unbind_resp(CommandStatus::EsmeRok, seq),
                                    &mut write_buf,
                                );
                                should_close = true;
                                break;
                            }
                            _ => {
                                let _ = codec.encode(
                                    &Pdu::generic_nack(CommandStatus::EsmeRinvbndsts, seq),
                                    &mut write_buf,
                                );
                            }
                        },

                        SessionState::UnbindReceived => {
                            should_close = true;
                            break;
                        }
                    }
                }
                Ok(None) => {
                    if !read_buf.is_empty() && partial_read_deadline.is_none() {
                        partial_read_deadline =
                            Some(tokio::time::Instant::now() + config.pdu_read_timeout);
                    }
                    break;
                }
                Err(CodecError::InvalidCommandLength { length, max_frame }) => {
                    warn!(
                        session_id,
                        length, max_frame, "SMPP server invalid command_length"
                    );
                    let _ = codec.encode(
                        &Pdu::generic_nack(CommandStatus::EsmeRinvcmdlen, 0),
                        &mut write_buf,
                    );
                    should_close = true;
                    break;
                }
                Err(err) => {
                    warn!(session_id, error = %err, "SMPP server decode error");
                    let _ = codec.encode(
                        &Pdu::generic_nack(CommandStatus::EsmeRsyserr, 0),
                        &mut write_buf,
                    );
                    should_close = true;
                    break;
                }
            }
        }

        if write_buf.len() > MAX_OUTBOUND_WRITE_BUF_BYTES {
            warn!(
                session_id,
                %peer_addr,
                queued = write_buf.len(),
                "SMPP server outbound write buffer exceeded limit; closing"
            );
            break;
        }

        if should_close {
            flush_remaining_bounded(
                &mut write_half,
                &mut write_buf,
                needs_flush,
                &stats,
                close_flush_timeout,
            )
            .await;
            break;
        }

        if (!write_buf.is_empty() || needs_flush) && write_deadline.is_none() {
            write_deadline = Some(tokio::time::Instant::now() + config.write_timeout);
        }

        let partial_timeout_fut = async {
            match partial_read_deadline {
                Some(dl) => tokio::time::sleep_until(dl).await,
                None => std::future::pending().await,
            }
        };
        let unbind_timeout_fut = async {
            match unbind_deadline {
                Some(dl) => tokio::time::sleep_until(dl).await,
                None => std::future::pending().await,
            }
        };
        let write_timeout_fut = async {
            match write_deadline {
                Some(dl) => tokio::time::sleep_until(dl).await,
                None => std::future::pending().await,
            }
        };

        tokio::select! {
            biased;

            // Non-blocking outbound writes & flushes multiplexed with reads, timers, and cancellation.
            outbound_res = drive_outbound_write(&mut write_half, &write_buf), if !write_buf.is_empty() || needs_flush => {
                match outbound_res {
                    Ok(OutboundStep::Wrote(0)) | Err(_) => break,
                    Ok(OutboundStep::Wrote(n)) => {
                        write_buf.advance(n);
                        stats.touch_sent();
                        needs_flush = true;
                        write_deadline = Some(tokio::time::Instant::now() + config.write_timeout);
                    }
                    Ok(OutboundStep::Flushed) => {
                        needs_flush = false;
                        write_deadline = None;
                    }
                }
            }

            // Out-of-order async submit_sm / data_sm completions (preserving exact sequence_numbers).
            Some(join_res) = inbound_submits.join_next(), if !inbound_submits.is_empty() => {
                if let Ok((seq, resp_cmd, outcome)) = join_res {
                    match outcome {
                        SubmitSmOutcome::Accepted { message_id, tlvs } => {
                            if resp_cmd == CommandId::SubmitSmResp {
                                stats.submit_sm_count.fetch_add(1, Ordering::Relaxed);
                                if let Some(us) = &user_stats {
                                    us.submit_sm_count.fetch_add(1, Ordering::Relaxed);
                                }
                                let mut pdu = Pdu::submit_sm_resp(CommandStatus::EsmeRok, seq, message_id);
                                if let Some(dst_tlvs) = pdu.tlvs_mut() {
                                    dst_tlvs.extend(tlvs);
                                }
                                let _ = codec.encode(&pdu, &mut write_buf);
                            } else {
                                stats.data_sm_count.fetch_add(1, Ordering::Relaxed);
                                let mut pdu = Pdu::data_sm_resp(CommandStatus::EsmeRok, seq, message_id);
                                if let Some(dst_tlvs) = pdu.tlvs_mut() {
                                    dst_tlvs.extend(tlvs);
                                }
                                let _ = codec.encode(&pdu, &mut write_buf);
                            }
                        }
                        SubmitSmOutcome::Rejected { status, fatal_disconnect } => {
                            if resp_cmd == CommandId::SubmitSmResp {
                                stats.submit_sm_error_count.fetch_add(1, Ordering::Relaxed);
                                if let Some(us) = &user_stats {
                                    us.submit_sm_error_count.fetch_add(1, Ordering::Relaxed);
                                }
                                if status == CommandStatus::EsmeRthrottled {
                                    stats.throttled_error_count.fetch_add(1, Ordering::Relaxed);
                                    if let Some(us) = &user_stats {
                                        us.throttled_error_count.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                                let _ = codec.encode(&Pdu::submit_sm_resp(status, seq, ""), &mut write_buf);
                            } else {
                                let _ = codec.encode(&Pdu::data_sm_resp(status, seq, ""), &mut write_buf);
                            }
                            if fatal_disconnect {
                                should_close = true;
                            }
                        }
                    }
                    if should_close {
                        flush_remaining_bounded(
                            &mut write_half,
                            &mut write_buf,
                            needs_flush,
                            &stats,
                            close_flush_timeout,
                        )
                        .await;
                        break;
                    }
                    if draining && inbound_submits.is_empty() && state.is_bound() {
                        state = SessionState::UnbindPending;
                        let timeout = config.response_timeout.min(Duration::from_secs(5));
                        let seq = outbound_window.next_sequence();
                        unbind_seq = Some(seq);
                        let _ = outbound_window.insert(seq, OutboundPending::Unbind, timeout);
                        unbind_deadline = Some(tokio::time::Instant::now() + timeout);
                        let _ = codec.encode(&Pdu::unbind(seq), &mut write_buf);
                    }
                }
            }

            // Inbound network bytes.
            read_res = read_half.read(&mut read_scratch) => {
                match read_res {
                    Ok(0) => break,
                    Ok(n) => {
                        read_buf.extend_from_slice(&read_scratch[..n]);
                        if !read_buf.is_empty() && partial_read_deadline.is_none() {
                            partial_read_deadline = Some(tokio::time::Instant::now() + config.pdu_read_timeout);
                        }
                    }
                    Err(err) => {
                        debug!(session_id, error = %err, "SMPP server read error");
                        break;
                    }
                }
            }

            // Outbound server commands (deliver_sm, data_sm, or live unbind_user kick).
            Some(cmd) = cmd_rx.recv(), if state.is_bound() => {
                match cmd {
                    ServerSessionCmd::DeliverSm { pdu, timeout, reply } => {
                        if !state.can_send_deliver() {
                            let _ = reply.send(Err(DeliverError::SessionClosed));
                            continue;
                        }
                        if outbound_window.is_full() {
                            let _ = reply.send(Err(DeliverError::WindowFull));
                            continue;
                        }
                        let seq = outbound_window.next_sequence();
                        let wire = Pdu::deliver_sm(seq, *pdu);
                        let buf_start = write_buf.len();
                        if let Err(err) = codec.encode(&wire, &mut write_buf) {
                            warn!(session_id, error = %err, "SMPP server failed to encode deliver_sm");
                            let _ = reply.send(Err(DeliverError::EncodeFailed(err.to_string())));
                            continue;
                        }
                        match outbound_window.insert(seq, OutboundPending::DeliverSm(reply), timeout) {
                            Ok(()) => {
                                stats.deliver_sm_request_count.fetch_add(1, Ordering::Relaxed);
                                if let Some(us) = &user_stats {
                                    us.deliver_sm_request_count.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                            Err(OutboundPending::DeliverSm(reply)) => {
                                write_buf.truncate(buf_start);
                                let _ = reply.send(Err(DeliverError::WindowFull));
                            }
                            Err(_) => {
                                write_buf.truncate(buf_start);
                            }
                        }
                    }
                    ServerSessionCmd::DataSm { pdu, timeout, reply } => {
                        if !state.can_send_deliver() {
                            let _ = reply.send(Err(DeliverError::SessionClosed));
                            continue;
                        }
                        if outbound_window.is_full() {
                            let _ = reply.send(Err(DeliverError::WindowFull));
                            continue;
                        }
                        let seq = outbound_window.next_sequence();
                        let wire = Pdu::data_sm(seq, *pdu);
                        let buf_start = write_buf.len();
                        if let Err(err) = codec.encode(&wire, &mut write_buf) {
                            warn!(session_id, error = %err, "SMPP server failed to encode data_sm");
                            let _ = reply.send(Err(DeliverError::EncodeFailed(err.to_string())));
                            continue;
                        }
                        match outbound_window.insert(seq, OutboundPending::DataSm(reply), timeout) {
                            Ok(()) => {
                                stats.deliver_sm_request_count.fetch_add(1, Ordering::Relaxed);
                                if let Some(us) = &user_stats {
                                    us.deliver_sm_request_count.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                            Err(OutboundPending::DataSm(reply)) => {
                                write_buf.truncate(buf_start);
                                let _ = reply.send(Err(DeliverError::WindowFull));
                            }
                            Err(_) => {
                                write_buf.truncate(buf_start);
                            }
                        }
                    }
                    ServerSessionCmd::Unbind => {
                        if state.is_bound() {
                            state = SessionState::UnbindPending;
                            stats.unbind_count.fetch_add(1, Ordering::Relaxed);
                            if let Some(info) = &session_info {
                                registry.unregister_session(&info.system_id, session_id);
                            }
                            if let Some(mode) = bound_mode_recorded.take() {
                                stats.dec_bound(mode);
                                if let Some(us) = &user_stats {
                                    us.dec_bound(mode);
                                }
                            }
                            let seq = outbound_window.next_sequence();
                            unbind_seq = Some(seq);
                            let _ = outbound_window.insert(seq, OutboundPending::Unbind, config.response_timeout);
                            unbind_deadline = Some(tokio::time::Instant::now() + config.response_timeout);
                            let _ = codec.encode(&Pdu::unbind(seq), &mut write_buf);
                        }
                    }
                }
            }

            // Outbound window timeouts (deliver_sm, data_sm, enquire_link, unbind).
            Some((seq, pending)) = outbound_window.next_expired(), if !outbound_window.is_empty() => {
                match pending {
                    OutboundPending::DeliverSm(tx) | OutboundPending::DataSm(tx) => {
                        stats.deliver_sm_error_count.fetch_add(1, Ordering::Relaxed);
                        if let Some(us) = &user_stats {
                            us.deliver_sm_error_count.fetch_add(1, Ordering::Relaxed);
                        }
                        let _ = tx.send(Err(DeliverError::Timeout));
                    }
                    OutboundPending::EnquireLink => {
                        warn!(session_id, seq, "ESME failed to respond to enquire_link; closing");
                        break;
                    }
                    OutboundPending::Unbind => {
                        warn!(session_id, seq, "hanging ESME did not respond to Unbind; force-closing");
                        break;
                    }
                }
            }

            // Global server graceful shutdown drain.
            _ = cancel.cancelled(), if !draining && state != SessionState::UnbindPending => {
                if state.is_bound() {
                    draining = true;
                    if let Some(info) = &session_info {
                        registry.unregister_session(&info.system_id, session_id);
                    }
                    if inbound_submits.is_empty() {
                        state = SessionState::UnbindPending;
                        let timeout = config.response_timeout.min(Duration::from_secs(5));
                        let seq = outbound_window.next_sequence();
                        unbind_seq = Some(seq);
                        let _ = outbound_window.insert(seq, OutboundPending::Unbind, timeout);
                        unbind_deadline = Some(tokio::time::Instant::now() + timeout);
                        let _ = codec.encode(&Pdu::unbind(seq), &mut write_buf);
                    }
                } else {
                    break;
                }
            }

            // Pre-bind timeout (`bind_to`).
            _ = &mut bind_deadline, if state == SessionState::Open => {
                debug!(session_id, %peer_addr, "SMPP server pre-bind timeout");
                break;
            }

            // Partial PDU read timeout (`pdu_red_to`).
            _ = partial_timeout_fut => {
                debug!(session_id, %peer_addr, "SMPP server partial PDU read timeout");
                let _ = codec.encode(
                    &Pdu::generic_nack(CommandStatus::EsmeRinvcmdlen, 0),
                    &mut write_buf,
                );
                flush_remaining_bounded(
                    &mut write_half,
                    &mut write_buf,
                    needs_flush,
                    &stats,
                    close_flush_timeout,
                )
                .await;
                break;
            }

            // Hanging-ESME unbind force-close timeout.
            _ = unbind_timeout_fut => {
                debug!(session_id, %peer_addr, "SMPP server unbind response timeout; force-closing");
                break;
            }

            // Stalled outbound TCP/TLS write timeout.
            _ = write_timeout_fut => {
                warn!(session_id, %peer_addr, queued = write_buf.len(), "SMPP server outbound write timeout; closing");
                break;
            }

            // Periodic server `enquire_link` heartbeat.
            _ = elink_interval.tick(), if state.is_bound() => {
                if !outbound_window.is_full() {
                    let seq = outbound_window.next_sequence();
                    let buf_start = write_buf.len();
                    if codec.encode(&Pdu::enquire_link(seq), &mut write_buf).is_ok() {
                        if outbound_window.insert(seq, OutboundPending::EnquireLink, config.response_timeout).is_ok() {
                            stats.last_sent_elink_at_unix.store(unix_now(), Ordering::Relaxed);
                        } else {
                            write_buf.truncate(buf_start);
                        }
                    }
                }
            }

            // Inactivity timeout (`trx_to`).
            _ = &mut trx_sleep, if state.is_bound() => {
                debug!(session_id, %peer_addr, "SMPP server inactivity timeout; initiating Unbind");
                state = SessionState::UnbindPending;
                stats.unbind_count.fetch_add(1, Ordering::Relaxed);
                if let Some(info) = &session_info {
                    registry.unregister_session(&info.system_id, session_id);
                }
                if let Some(mode) = bound_mode_recorded.take() {
                    stats.dec_bound(mode);
                    if let Some(us) = &user_stats {
                        us.dec_bound(mode);
                    }
                }
                let seq = outbound_window.next_sequence();
                unbind_seq = Some(seq);
                let _ = outbound_window.insert(seq, OutboundPending::Unbind, config.bind_timeout);
                unbind_deadline = Some(tokio::time::Instant::now() + config.bind_timeout);
                let _ = codec.encode(&Pdu::unbind(seq), &mut write_buf);
            }
        }
    }

    // Cleanup: abort in-flight submit handlers, fail pending outbound deliver_sm/data_sm requests,
    // unregister from registry, and decrement bound counters AT MOST ONCE.
    inbound_submits.abort_all();
    for (_seq, pending) in outbound_window.drain_all() {
        if let OutboundPending::DeliverSm(tx) | OutboundPending::DataSm(tx) = pending {
            let _ = tx.send(Err(DeliverError::SessionClosed));
        }
    }
    if let Some(mode) = bound_mode_recorded.take() {
        stats.dec_bound(mode);
        if let Some(us) = &user_stats {
            us.dec_bound(mode);
        }
    }
    if let Some(info) = session_info {
        registry.unregister_session(&info.system_id, session_id);
        handler.on_session_closed(&info).await;
    }
}
