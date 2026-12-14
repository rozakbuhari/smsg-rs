use crate::codec::{CodecError, SmppCodec};
use crate::pdu::{BindRequest, DataSm, DeliverSm, Pdu, PduBody, SubmitSm};
use crate::session::tls::{build_client_tls_config, parse_server_name};
use crate::session::window::Window;
use crate::status::{CommandId, CommandStatus};
use bytes::{Buf as _, BytesMut};
use governor::clock::{Clock, DefaultClock};
use governor::state::{InMemoryState, NotKeyed};
use governor::{Quota, RateLimiter};
use rand::Rng;
use smsg_core::{BindMode, SmppClientConfig};
use std::collections::VecDeque;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Notify, mpsc, oneshot, watch};
use tokio::time::Instant;
use tokio_rustls::TlsConnector;
use tokio_util::codec::{Decoder, Encoder};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

type DirectRateLimiter = RateLimiter<NotKeyed, InMemoryState, DefaultClock>;

const WRITE_COALESCE_BATCH: usize = 128;
const MAX_RECONNECT_BACKOFF_SECS: u64 = 300;
const AUTH_ERROR_MIN_BACKOFF_SECS: u64 = 60;
const UNBIND_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_OUTBOUND_WRITE_BUF_BYTES: usize = 4 * 1024 * 1024;
const CLOSE_FLUSH_TIMEOUT: Duration = Duration::from_millis(500);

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

async fn flush_client_bounded<W: AsyncWrite + Unpin>(
    write_half: &mut W,
    write_buf: &mut BytesMut,
    needs_flush: bool,
    stats: &SmppClientStats,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SmppClientState {
    Disconnected = 0,
    Connecting = 1,
    Open = 2,
    BoundTx = 3,
    BoundRx = 4,
    BoundTrx = 5,
    Unbinding = 6,
    Stopped = 7,
}

impl SmppClientState {
    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Disconnected,
            1 => Self::Connecting,
            2 => Self::Open,
            3 => Self::BoundTx,
            4 => Self::BoundRx,
            5 => Self::BoundTrx,
            6 => Self::Unbinding,
            _ => Self::Stopped,
        }
    }

    pub fn is_bound(self) -> bool {
        matches!(self, Self::BoundTx | Self::BoundRx | Self::BoundTrx)
    }

    pub fn can_submit(self) -> bool {
        matches!(self, Self::BoundTx | Self::BoundTrx)
    }
}

#[derive(Debug, Error)]
pub enum SmppClientError {
    #[error("client session is not bound (state: {0:?})")]
    NotBound(SmppClientState),
    #[error("client session closed")]
    Closed,
    #[error("in-flight window full")]
    WindowFull,
    #[error("PDU response timed out (seq={0})")]
    ResponseTimeout(u32),
    #[error("remote rejected PDU with status {0}")]
    RemoteStatus(CommandStatus),
    #[error("bind failed with status {0}")]
    BindFailed(CommandStatus),
    #[error("bind timed out")]
    BindTimeout,
    #[error("codec error: {0}")]
    Codec(#[from] CodecError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("TLS error: {0}")]
    Tls(String),
}

/// Atomic counters matching Jasmin's `smppc_*` metrics.
#[derive(Debug)]
pub struct SmppClientStats {
    pub created_at_unix: u64,
    pub last_activity_unix: AtomicU64,
    pub last_received_pdu_at_unix: AtomicU64,
    pub last_sent_pdu_at_unix: AtomicU64,
    pub last_received_elink_at_unix: AtomicU64,
    pub last_sent_elink_at_unix: AtomicU64,
    pub state: AtomicU8,
    pub connected_count: AtomicU64,
    pub bound_count: AtomicU64,
    pub disconnected_count: AtomicU64,
    pub submit_sm_request_count: AtomicU64,
    pub submit_sm_count: AtomicU64,
    pub submit_sm_error_count: AtomicU64,
    pub deliver_sm_count: AtomicU64,
    pub data_sm_request_count: AtomicU64,
    pub data_sm_count: AtomicU64,
    pub elink_count: AtomicU64,
    pub throttled_error_count: AtomicU64,
    pub timeout_count: AtomicU64,
    pub in_flight: AtomicU64,
    pub effective_window: AtomicU64,
}

impl SmppClientStats {
    pub fn new(max_window: usize) -> Self {
        let now = unix_now();
        Self {
            created_at_unix: now,
            last_activity_unix: AtomicU64::new(now),
            last_received_pdu_at_unix: AtomicU64::new(0),
            last_sent_pdu_at_unix: AtomicU64::new(0),
            last_received_elink_at_unix: AtomicU64::new(0),
            last_sent_elink_at_unix: AtomicU64::new(0),
            state: AtomicU8::new(SmppClientState::Disconnected as u8),
            connected_count: AtomicU64::new(0),
            bound_count: AtomicU64::new(0),
            disconnected_count: AtomicU64::new(0),
            submit_sm_request_count: AtomicU64::new(0),
            submit_sm_count: AtomicU64::new(0),
            submit_sm_error_count: AtomicU64::new(0),
            deliver_sm_count: AtomicU64::new(0),
            data_sm_request_count: AtomicU64::new(0),
            data_sm_count: AtomicU64::new(0),
            elink_count: AtomicU64::new(0),
            throttled_error_count: AtomicU64::new(0),
            timeout_count: AtomicU64::new(0),
            in_flight: AtomicU64::new(0),
            effective_window: AtomicU64::new(max_window as u64),
        }
    }

    pub fn state(&self) -> SmppClientState {
        SmppClientState::from_u8(self.state.load(Ordering::Acquire))
    }

    fn set_state(&self, s: SmppClientState) {
        self.state.store(s as u8, Ordering::Release);
    }

    fn touch_received(&self) {
        let now = unix_now();
        self.last_received_pdu_at_unix.store(now, Ordering::Relaxed);
        self.last_activity_unix.store(now, Ordering::Relaxed);
    }

    fn touch_sent(&self) {
        let now = unix_now();
        self.last_sent_pdu_at_unix.store(now, Ordering::Relaxed);
        self.last_activity_unix.store(now, Ordering::Relaxed);
    }

    fn touch_received_elink(&self) {
        self.last_received_elink_at_unix
            .store(unix_now(), Ordering::Relaxed);
    }

    fn touch_sent_elink(&self) {
        self.last_sent_elink_at_unix
            .store(unix_now(), Ordering::Relaxed);
    }
}

/// Inbound `deliver_sm` or `data_sm` received from the upstream SMSC.
#[derive(Debug)]
pub enum InboundPdu {
    DeliverSm {
        sequence_number: u32,
        pdu: Box<DeliverSm>,
    },
    DataSm {
        sequence_number: u32,
        pdu: Box<DataSm>,
    },
}

enum ClientCmd {
    SubmitSm {
        pdu: Box<SubmitSm>,
        reply: oneshot::Sender<Result<Pdu, SmppClientError>>,
    },
    DataSm {
        pdu: Box<DataSm>,
        reply: oneshot::Sender<Result<Pdu, SmppClientError>>,
    },
    RawPdu {
        pdu: Pdu,
        reply: oneshot::Sender<Result<Pdu, SmppClientError>>,
    },
    Unbind,
}

struct PendingEntry {
    expected_resp: Option<CommandId>,
    kind: PendingKind,
}

impl PendingEntry {
    fn request(
        expected_resp: Option<CommandId>,
        reply: oneshot::Sender<Result<Pdu, SmppClientError>>,
    ) -> Self {
        Self {
            expected_resp,
            kind: PendingKind::Request(reply),
        }
    }

    fn enquire_link() -> Self {
        Self {
            expected_resp: Some(CommandId::EnquireLinkResp),
            kind: PendingKind::EnquireLink,
        }
    }

    fn unbind() -> Self {
        Self {
            expected_resp: Some(CommandId::UnbindResp),
            kind: PendingKind::Unbind,
        }
    }
}

enum PendingKind {
    Request(oneshot::Sender<Result<Pdu, SmppClientError>>),
    EnquireLink,
    Unbind,
}

/// Cloneable handle to an active [`SmppClientSession`] actor.
#[derive(Clone)]
pub struct SmppClientHandle {
    cmd_tx: mpsc::Sender<ClientCmd>,
    stats: Arc<SmppClientStats>,
    state_rx: watch::Receiver<SmppClientState>,
    cancel: CancellationToken,
    unbind_requested: Arc<AtomicBool>,
    unbind_notify: Arc<Notify>,
}

impl SmppClientHandle {
    pub fn stats(&self) -> &Arc<SmppClientStats> {
        &self.stats
    }

    pub fn state(&self) -> SmppClientState {
        *self.state_rx.borrow()
    }

    /// Waits until the session transitions to a bound state or is stopped.
    pub async fn wait_until_bound(&mut self) -> Result<SmppClientState, SmppClientError> {
        loop {
            let current = *self.state_rx.borrow();
            if current.is_bound() {
                return Ok(current);
            }
            if current == SmppClientState::Stopped {
                return Err(SmppClientError::Closed);
            }
            self.state_rx
                .changed()
                .await
                .map_err(|_| SmppClientError::Closed)?;
        }
    }

    pub async fn submit_sm(&self, pdu: SubmitSm) -> Result<Pdu, SmppClientError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(ClientCmd::SubmitSm {
                pdu: Box::new(pdu),
                reply: tx,
            })
            .await
            .map_err(|_| SmppClientError::Closed)?;
        rx.await.map_err(|_| SmppClientError::Closed)?
    }

    pub async fn data_sm(&self, pdu: DataSm) -> Result<Pdu, SmppClientError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(ClientCmd::DataSm {
                pdu: Box::new(pdu),
                reply: tx,
            })
            .await
            .map_err(|_| SmppClientError::Closed)?;
        rx.await.map_err(|_| SmppClientError::Closed)?
    }

    pub async fn send_pdu(&self, pdu: Pdu) -> Result<Pdu, SmppClientError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(ClientCmd::RawPdu { pdu, reply: tx })
            .await
            .map_err(|_| SmppClientError::Closed)?;
        rx.await.map_err(|_| SmppClientError::Closed)?
    }

    /// Requests a graceful SMPP `unbind` and stops the client actor.
    pub async fn unbind(&self) {
        self.unbind_requested.store(true, Ordering::Release);
        self.unbind_notify.notify_one();
        let _ = self.cmd_tx.send(ClientCmd::Unbind).await;
    }

    /// Immediately cancels the client actor (and reconnect loop).
    pub fn shutdown(&self) {
        self.cancel.cancel();
    }
}

/// AIMD congestion controller reacting to `ESME_RTHROTTLED` and `congestion_state >= 80`.
struct AimdController {
    max_window: usize,
    effective_window: usize,
    ok_streak: usize,
    backoff_until: Option<Instant>,
    backoff_ms: u64,
}

impl AimdController {
    fn new(max_window: usize) -> Self {
        let max_window = max_window.max(1);
        Self {
            max_window,
            effective_window: max_window,
            ok_streak: 0,
            backoff_until: None,
            backoff_ms: 0,
        }
    }

    fn on_ok(&mut self) {
        self.ok_streak += 1;
        if self.effective_window < self.max_window && self.ok_streak >= self.effective_window {
            self.effective_window = (self.effective_window + 1).min(self.max_window);
            self.ok_streak = 0;
        }
        if self.backoff_ms > 0 && self.ok_streak >= 8 {
            self.backoff_ms /= 2;
        }
    }

    fn on_throttle_or_congestion(&mut self) {
        self.ok_streak = 0;
        self.effective_window = (self.effective_window / 2).max(1);
        self.backoff_ms = if self.backoff_ms == 0 {
            50
        } else {
            (self.backoff_ms * 2).min(2_000)
        };
        self.backoff_until = Some(Instant::now() + Duration::from_millis(self.backoff_ms));
    }

    fn current_limit(&self) -> usize {
        self.effective_window
    }

    fn pending_backoff(&self) -> Option<Duration> {
        let until = self.backoff_until?;
        let now = Instant::now();
        (until > now).then(|| until - now)
    }
}

/// Single-owner Tokio SMPP client actor.
pub struct SmppClientSession {
    config: SmppClientConfig,
    cmd_rx: mpsc::Receiver<ClientCmd>,
    inbound_tx: mpsc::Sender<InboundPdu>,
    stats: Arc<SmppClientStats>,
    state_tx: watch::Sender<SmppClientState>,
    cancel: CancellationToken,
    unbind_requested: Arc<AtomicBool>,
    unbind_notify: Arc<Notify>,
    limiter: Option<DirectRateLimiter>,
    interface_version: u8,
    connect_timeout: Duration,
}

impl SmppClientSession {
    /// Creates a new client session actor, its [`SmppClientHandle`], and the inbound `deliver_sm`/`data_sm` receiver.
    pub fn new(
        config: SmppClientConfig,
        inbound_buffer: usize,
    ) -> (Self, SmppClientHandle, mpsc::Receiver<InboundPdu>) {
        let max_window = (config.max_window as usize).max(1);
        let (cmd_tx, cmd_rx) = mpsc::channel(max_window.max(256));
        let (inbound_tx, inbound_rx) = mpsc::channel(inbound_buffer.max(64));
        let stats = Arc::new(SmppClientStats::new(max_window));
        let (state_tx, state_rx) = watch::channel(SmppClientState::Disconnected);
        let cancel = CancellationToken::new();
        let unbind_requested = Arc::new(AtomicBool::new(false));
        let unbind_notify = Arc::new(Notify::new());

        let limiter = build_rate_limiter(config.submit_throughput);
        let connect_timeout = Duration::from_secs(config.bind_timeout_secs.max(1));

        let handle = SmppClientHandle {
            cmd_tx,
            stats: stats.clone(),
            state_rx,
            cancel: cancel.clone(),
            unbind_requested: unbind_requested.clone(),
            unbind_notify: unbind_notify.clone(),
        };

        let interface_version = config.effective_interface_version();
        let session = Self {
            config,
            cmd_rx,
            inbound_tx,
            stats,
            state_tx,
            cancel,
            unbind_requested,
            unbind_notify,
            limiter,
            interface_version,
            connect_timeout,
        };

        (session, handle, inbound_rx)
    }

    /// Configures the SMPP `interface_version` advertised in `bind_*` PDUs (default `0x34`; e.g. `0x50` for SMPP v5.0).
    pub fn with_interface_version(mut self, version: u8) -> Self {
        self.interface_version = version;
        self
    }

    /// Configures the TCP connect and TLS handshake timeout (defaults to `config.bind_timeout_secs`).
    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout.max(Duration::from_millis(1));
        self
    }

    /// Spawns the client actor on the current Tokio runtime with full TCP/TLS auto-reconnect.
    pub fn spawn(
        config: SmppClientConfig,
        inbound_buffer: usize,
    ) -> (
        SmppClientHandle,
        mpsc::Receiver<InboundPdu>,
        tokio::task::JoinHandle<()>,
    ) {
        let (session, handle, inbound_rx) = Self::new(config, inbound_buffer);
        let join = tokio::spawn(session.run_forever());
        (handle, inbound_rx, join)
    }

    fn set_state(&self, s: SmppClientState) {
        self.stats.set_state(s);
        let _ = self.state_tx.send(s);
    }

    /// Runs the connect -> bind -> active -> jittered-reconnect loop until cancelled or unbound.
    pub async fn run_forever(mut self) {
        let mut consecutive_failures: u32 = 0;
        loop {
            if self.cancel.is_cancelled() || self.unbind_requested.load(Ordering::Acquire) {
                break;
            }
            self.set_state(SmppClientState::Connecting);
            let addr = format!("{}:{}", self.config.host, self.config.port);

            let connect_res = tokio::select! {
                _ = self.cancel.cancelled() => break,
                _ = self.unbind_notify.notified() => break,
                res = tokio::time::timeout(self.connect_timeout, TcpStream::connect(&addr)) => {
                    match res {
                        Ok(r) => r,
                        Err(_) => Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "SMPP client TCP connect timed out",
                        )),
                    }
                }
            };

            let stream = match connect_res {
                Ok(s) => {
                    let _ = s.set_nodelay(true);
                    s
                }
                Err(err) => {
                    warn!(cid = %self.config.cid, %addr, error = %err, "SMPP client TCP connect failed");
                    self.set_state(SmppClientState::Disconnected);
                    if !self.config.reconnect_on_failure {
                        break;
                    }
                    consecutive_failures = consecutive_failures.saturating_add(1);
                    let delay_secs = compute_reconnect_delay_secs(
                        self.config.reconnect_on_failure_delay_secs,
                        consecutive_failures,
                        false,
                    );
                    if !self.sleep_jittered(delay_secs).await {
                        break;
                    }
                    continue;
                }
            };

            let session_outcome = if self.config.tls.enabled {
                match build_client_tls_config(&self.config.tls)
                    .and_then(|cfg| parse_server_name(&self.config.host).map(|sn| (cfg, sn)))
                {
                    Ok((tls_cfg, server_name)) => {
                        let connector = TlsConnector::from(tls_cfg);
                        let tls_res = tokio::select! {
                            _ = self.cancel.cancelled() => break,
                            _ = self.unbind_notify.notified() => break,
                            res = tokio::time::timeout(
                                self.connect_timeout,
                                connector.connect(server_name, stream),
                            ) => res,
                        };
                        match tls_res {
                            Ok(Ok(tls_stream)) => self.run_on_stream(tls_stream).await,
                            Ok(Err(err)) => {
                                warn!(cid = %self.config.cid, error = %err, "SMPP client TLS handshake failed");
                                Err(SmppClientError::Tls(err.to_string()))
                            }
                            Err(_) => {
                                warn!(cid = %self.config.cid, "SMPP client TLS handshake timed out");
                                Err(SmppClientError::Tls("TLS handshake timed out".into()))
                            }
                        }
                    }
                    Err(err) => {
                        warn!(cid = %self.config.cid, error = %err, "SMPP client TLS config invalid");
                        Err(SmppClientError::Tls(err.to_string()))
                    }
                }
            } else {
                self.run_on_stream(stream).await
            };

            let graceful_stop = matches!(session_outcome, Ok(true));
            let bound_this_time = session_outcome.is_ok();
            let is_auth_error = matches!(
                session_outcome,
                Err(SmppClientError::BindFailed(
                    CommandStatus::EsmeRinvpaswd | CommandStatus::EsmeRinvsysid
                ))
            );

            self.stats
                .disconnected_count
                .fetch_add(1, Ordering::Relaxed);
            self.set_state(SmppClientState::Disconnected);

            if graceful_stop
                || self.cancel.is_cancelled()
                || self.unbind_requested.load(Ordering::Acquire)
            {
                break;
            }

            let (should_reconnect, delay_secs) = if bound_this_time {
                consecutive_failures = 0;
                (
                    self.config.reconnect_on_loss,
                    self.config.reconnect_on_loss_delay_secs.max(1),
                )
            } else {
                consecutive_failures = consecutive_failures.saturating_add(1);
                let delay = compute_reconnect_delay_secs(
                    self.config.reconnect_on_failure_delay_secs,
                    consecutive_failures,
                    is_auth_error,
                );
                (self.config.reconnect_on_failure, delay)
            };

            if !should_reconnect {
                break;
            }
            if !self.sleep_jittered(delay_secs).await {
                break;
            }
        }

        self.set_state(SmppClientState::Stopped);
    }

    async fn sleep_jittered(&self, base_secs: u64) -> bool {
        let jitter: f64 = rand::rng().random_range(0.8_f64..=1.2_f64);
        let delay = Duration::from_secs_f64((base_secs.max(1) as f64) * jitter);
        tokio::select! {
            _ = self.cancel.cancelled() => false,
            _ = self.unbind_notify.notified() => false,
            _ = tokio::time::sleep(delay) => true,
        }
    }

    /// Runs a single SMPP client session over any `AsyncRead + AsyncWrite` stream
    /// (TCP, TLS, or `tokio::io::duplex` for deterministic tests).
    ///
    /// Returns `Ok(true)` on graceful unbind/cancel, `Ok(false)` on unexpected disconnect after bind,
    /// or `Err(_)` on bind/transport failure.
    pub async fn run_on_stream<S>(&mut self, mut stream: S) -> Result<bool, SmppClientError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.set_state(SmppClientState::Open);
        self.stats.connected_count.fetch_add(1, Ordering::Relaxed);
        let mut codec = SmppCodec::default();
        let mut read_buf = BytesMut::with_capacity(8192);
        let mut write_buf = BytesMut::with_capacity(8192);
        let max_window = (self.config.max_window as usize).max(1);
        let mut window: Window<PendingEntry> = Window::new(max_window);
        let mut aimd = AimdController::new(max_window);
        self.stats
            .effective_window
            .store(max_window as u64, Ordering::Relaxed);

        // Step 1: Send bind request.
        let bind_cmd_id = match self.config.bind_mode {
            BindMode::Transmitter => CommandId::BindTransmitter,
            BindMode::Receiver => CommandId::BindReceiver,
            BindMode::Transceiver => CommandId::BindTransceiver,
        };
        let expected_bind_resp = bind_cmd_id
            .response_id()
            .unwrap_or(CommandId::BindTransceiverResp);
        let bind_seq = window.next_sequence();
        let bind_pdu = Pdu::bind_request(
            bind_cmd_id,
            bind_seq,
            BindRequest {
                system_id: self.config.username.clone(),
                password: self.config.password.clone(),
                system_type: self.config.system_type.clone(),
                interface_version: self.interface_version,
                addr_ton: self.config.bind_ton,
                addr_npi: self.config.bind_npi,
                address_range: self.config.addr_range.clone().unwrap_or_default(),
            },
        );
        let bind_timeout = Duration::from_secs(self.config.bind_timeout_secs.max(1));
        let bind_deadline = tokio::time::sleep(bind_timeout);
        tokio::pin!(bind_deadline);

        codec.encode(&bind_pdu, &mut write_buf)?;
        tokio::select! {
            _ = self.cancel.cancelled() => return Ok(true),
            _ = self.unbind_notify.notified() => return Ok(true),
            _ = &mut bind_deadline => return Err(SmppClientError::BindTimeout),
            res = async {
                stream.write_all(&write_buf).await?;
                stream.flush().await
            } => res?,
        }
        self.stats.touch_sent();
        write_buf.clear();

        loop {
            let maybe_pdu = tokio::select! {
                _ = self.cancel.cancelled() => return Ok(true),
                _ = self.unbind_notify.notified() => return Ok(true),
                _ = &mut bind_deadline => return Err(SmppClientError::BindTimeout),
                res = read_next_pdu(&mut stream, &mut codec, &mut read_buf, Duration::from_secs(self.config.pdu_read_timeout_secs.max(1))) => res?,
            };

            let Some(pdu) = maybe_pdu else {
                return Err(SmppClientError::Closed);
            };
            self.stats.touch_received();

            match pdu.command_id() {
                CommandId::Outbind => {
                    // We already sent our bind request; do not transmit a duplicate bind.
                    debug!(
                        cid = %self.config.cid,
                        seq = pdu.sequence_number(),
                        "received outbind while bind already in flight; awaiting bind_resp"
                    );
                }
                CommandId::GenericNack => {
                    if pdu.sequence_number() == 0 || pdu.sequence_number() == bind_seq {
                        return Err(SmppClientError::BindFailed(pdu.command_status()));
                    }
                }
                cmd if cmd == expected_bind_resp => {
                    if pdu.sequence_number() != bind_seq {
                        warn!(
                            cid = %self.config.cid,
                            expected = bind_seq,
                            got = pdu.sequence_number(),
                            "ignoring bind_resp with mismatched sequence_number"
                        );
                        continue;
                    }
                    if !pdu.command_status().is_ok() {
                        return Err(SmppClientError::BindFailed(pdu.command_status()));
                    }
                    let bound_state = match self.config.bind_mode {
                        BindMode::Transmitter => SmppClientState::BoundTx,
                        BindMode::Receiver => SmppClientState::BoundRx,
                        BindMode::Transceiver => SmppClientState::BoundTrx,
                    };
                    self.set_state(bound_state);
                    self.stats.bound_count.fetch_add(1, Ordering::Relaxed);
                    info!(cid = %self.config.cid, state = ?bound_state, "SMPP client bound");
                    break;
                }
                cmd if cmd.is_bind_response() => {
                    if pdu.sequence_number() == bind_seq {
                        warn!(
                            cid = %self.config.cid,
                            expected = %expected_bind_resp,
                            got = %cmd,
                            "received wrong bind response command_id for bind_seq"
                        );
                        return Err(SmppClientError::BindFailed(CommandStatus::EsmeRinvcmdid));
                    }
                }
                other => {
                    debug!(cid = %self.config.cid, %other, "ignoring non-bind PDU during bind handshake");
                }
            }
        }

        // Step 2: Active bound event loop. Guaranteed cleanup of `window` and `pending_cmds` on ANY exit.
        let mut pending_cmds: VecDeque<ClientCmd> = VecDeque::with_capacity(WRITE_COALESCE_BATCH);
        let res = self
            .run_bound_loop(
                stream,
                &mut codec,
                &mut read_buf,
                &mut write_buf,
                &mut window,
                &mut aimd,
                &mut pending_cmds,
            )
            .await;
        fail_window(&mut window, &self.stats);
        fail_pending_cmds(&mut pending_cmds);
        res
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_bound_loop<S>(
        &mut self,
        stream: S,
        codec: &mut SmppCodec,
        read_buf: &mut BytesMut,
        write_buf: &mut BytesMut,
        window: &mut Window<PendingEntry>,
        aimd: &mut AimdController,
        pending_cmds: &mut VecDeque<ClientCmd>,
    ) -> Result<bool, SmppClientError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mut read_half, mut write_half) = tokio::io::split(stream);
        let elink_period = Duration::from_secs(self.config.enquire_link_interval_secs.max(1));
        let mut elink_interval = tokio::time::interval(elink_period);
        elink_interval.reset();

        let inactivity_dur = Duration::from_secs(self.config.inactivity_timeout_secs.max(1));
        let response_timeout = Duration::from_secs(self.config.response_timeout_secs.max(1));
        let pdu_read_timeout = Duration::from_secs(self.config.pdu_read_timeout_secs.max(1));
        let write_timeout = Duration::from_secs(self.config.response_timeout_secs.clamp(5, 15));
        let close_flush_timeout = write_timeout.min(CLOSE_FLUSH_TIMEOUT);

        let inactivity_sleep = tokio::time::sleep(inactivity_dur);
        tokio::pin!(inactivity_sleep);

        let mut batch: Vec<ClientCmd> = Vec::with_capacity(WRITE_COALESCE_BATCH);
        let mut unbind_sent = false;
        let mut unbind_seq: Option<u32> = None;
        let mut unbind_deadline: Option<Instant> = None;
        let mut write_deadline: Option<Instant> = None;
        let mut needs_flush = false;
        let mut graceful = false;
        let mut read_scratch = [0u8; 8192];
        let mut partial_read_deadline: Option<Instant> = None;
        let mut pacing_deadline: Option<Instant> = None;

        loop {
            // 1. Drain any complete PDUs already buffered in `read_buf`.
            while let Some(pdu) = codec.decode(read_buf)? {
                partial_read_deadline = None;
                self.stats.touch_received();
                inactivity_sleep
                    .as_mut()
                    .reset(Instant::now() + inactivity_dur);

                if handle_inbound_pdu(
                    pdu,
                    window,
                    aimd,
                    &self.stats,
                    &self.inbound_tx,
                    codec,
                    write_buf,
                    unbind_seq,
                )? {
                    flush_client_bounded(
                        &mut write_half,
                        write_buf,
                        needs_flush,
                        &self.stats,
                        close_flush_timeout,
                    )
                    .await;
                    graceful = unbind_sent;
                    return Ok(graceful);
                }
            }
            // Re-arm partial read deadline if trailing undecoded bytes remain after decoding a frame.
            if !read_buf.is_empty() && partial_read_deadline.is_none() {
                partial_read_deadline = Some(Instant::now() + pdu_read_timeout);
            }

            // 2. Honour immediate unbind requests even if paced or window-full.
            if !unbind_sent && self.unbind_requested.load(Ordering::Acquire) {
                initiate_unbind(
                    &self.stats,
                    &self.state_tx,
                    window,
                    codec,
                    write_buf,
                    pending_cmds,
                    &mut unbind_sent,
                    &mut unbind_seq,
                    &mut unbind_deadline,
                    &mut graceful,
                )?;
            }

            // 3. Dispatch ready commands from `pending_cmds` without ever blocking the event loop.
            if pacing_deadline.is_some_and(|dl| Instant::now() >= dl) {
                pacing_deadline = None;
            }
            if !unbind_sent {
                dispatch_pending_cmds(
                    pending_cmds,
                    window,
                    aimd,
                    self.limiter.as_ref(),
                    &self.stats,
                    &self.state_tx,
                    codec,
                    write_buf,
                    response_timeout,
                    &mut pacing_deadline,
                    &mut unbind_sent,
                    &mut unbind_seq,
                    &mut unbind_deadline,
                    &mut graceful,
                )?;
            }

            // 4. Enforce outbound write buffer cap and arm write stall deadline.
            if write_buf.len() > MAX_OUTBOUND_WRITE_BUF_BYTES {
                warn!(
                    cid = %self.config.cid,
                    queued = write_buf.len(),
                    "SMPP client outbound write buffer exceeded limit; dropping session"
                );
                return Ok(graceful);
            }
            if (!write_buf.is_empty() || needs_flush) && write_deadline.is_none() {
                write_deadline = Some(Instant::now() + write_timeout);
            }

            let avail = aimd.current_limit().saturating_sub(window.len());
            let max_batch = avail.min(WRITE_COALESCE_BATCH);
            let can_accept_cmds = !unbind_sent
                && pending_cmds.is_empty()
                && pacing_deadline.is_none()
                && max_batch > 0;

            let partial_timeout_fut = async {
                match partial_read_deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending().await,
                }
            };
            let pacing_fut = async {
                match pacing_deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending().await,
                }
            };
            let unbind_timeout_fut = async {
                match unbind_deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending().await,
                }
            };
            let write_timeout_fut = async {
                match write_deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending().await,
                }
            };

            tokio::select! {
                biased;

                _ = self.cancel.cancelled() => {
                    if !unbind_sent {
                        self.set_state(SmppClientState::Unbinding);
                        // Only attempt graceful unbind flush if the outbound socket is not already stalled.
                        if write_buf.is_empty() && !needs_flush {
                            let seq = window.next_sequence();
                            let _ = codec.encode(&Pdu::unbind(seq), write_buf);
                            flush_client_bounded(
                                &mut write_half,
                                write_buf,
                                false,
                                &self.stats,
                                close_flush_timeout,
                            )
                            .await;
                        } else {
                            write_buf.clear();
                        }
                    }
                    return Ok(true);
                }

                _ = self.unbind_notify.notified(), if !unbind_sent => {
                    initiate_unbind(
                        &self.stats,
                        &self.state_tx,
                        window,
                        codec,
                        write_buf,
                        pending_cmds,
                        &mut unbind_sent,
                        &mut unbind_seq,
                        &mut unbind_deadline,
                        &mut graceful,
                    )?;
                }

                // Non-blocking outbound writes & flushes multiplexed with reads, timers, and cancellation.
                outbound_res = drive_outbound_write(&mut write_half, write_buf), if !write_buf.is_empty() || needs_flush => {
                    match outbound_res {
                        Ok(OutboundStep::Wrote(0)) => return Err(SmppClientError::Closed),
                        Ok(OutboundStep::Wrote(n)) => {
                            write_buf.advance(n);
                            self.stats.touch_sent();
                            needs_flush = true;
                            write_deadline = Some(Instant::now() + write_timeout);
                        }
                        Ok(OutboundStep::Flushed) => {
                            needs_flush = false;
                            write_deadline = None;
                        }
                        Err(err) => return Err(SmppClientError::Io(err)),
                    }
                }

                read_res = read_half.read(&mut read_scratch) => {
                    match read_res {
                        Ok(0) => {
                            return Ok(graceful);
                        }
                        Ok(n) => {
                            read_buf.extend_from_slice(&read_scratch[..n]);
                            if !read_buf.is_empty() && partial_read_deadline.is_none() {
                                partial_read_deadline = Some(Instant::now() + pdu_read_timeout);
                            }
                        }
                        Err(err) => {
                            return Err(SmppClientError::Io(err));
                        }
                    }
                }

                _ = write_timeout_fut => {
                    warn!(
                        cid = %self.config.cid,
                        queued = write_buf.len(),
                        "SMPP client outbound write timeout; dropping session"
                    );
                    return Ok(graceful);
                }

                _ = partial_timeout_fut => {
                    warn!(cid = %self.config.cid, "SMPP client partial PDU read timeout");
                    return Ok(false);
                }

                _ = unbind_timeout_fut => {
                    debug!(cid = %self.config.cid, "SMPP client unbind response timed out; closing cleanly");
                    return Ok(true);
                }

                Some((seq, pending)) = window.next_expired(), if !window.is_empty() => {
                    self.stats.in_flight.store(window.len() as u64, Ordering::Relaxed);
                    self.stats.timeout_count.fetch_add(1, Ordering::Relaxed);
                    match pending.kind {
                        PendingKind::Request(tx) => {
                            let _ = tx.send(Err(SmppClientError::ResponseTimeout(seq)));
                        }
                        PendingKind::EnquireLink => {
                            warn!(cid = %self.config.cid, seq, "enquire_link timed out; dropping session");
                            return Ok(false);
                        }
                        PendingKind::Unbind => {
                            return Ok(true);
                        }
                    }
                }

                _ = pacing_fut => {
                    pacing_deadline = None;
                }

                count = self.cmd_rx.recv_many(&mut batch, max_batch), if can_accept_cmds => {
                    if count == 0 {
                        // All handles dropped -> graceful unbind.
                        if write_buf.is_empty() && !needs_flush {
                            let seq = window.next_sequence();
                            let _ = codec.encode(&Pdu::unbind(seq), write_buf);
                            flush_client_bounded(
                                &mut write_half,
                                write_buf,
                                false,
                                &self.stats,
                                close_flush_timeout,
                            )
                            .await;
                        } else {
                            write_buf.clear();
                        }
                        return Ok(true);
                    }
                    pending_cmds.extend(batch.drain(..));
                }

                _ = elink_interval.tick(), if !unbind_sent => {
                    if !window.is_full() {
                        let seq = window.next_sequence();
                        let buf_start = write_buf.len();
                        if codec.encode(&Pdu::enquire_link(seq), write_buf).is_ok() {
                            if window
                                .insert(seq, PendingEntry::enquire_link(), response_timeout)
                                .is_ok()
                            {
                                self.stats.elink_count.fetch_add(1, Ordering::Relaxed);
                                self.stats.touch_sent_elink();
                                self.stats.in_flight.store(window.len() as u64, Ordering::Relaxed);
                            } else {
                                write_buf.truncate(buf_start);
                            }
                        }
                    }
                }

                _ = &mut inactivity_sleep => {
                    warn!(cid = %self.config.cid, "SMPP client inactivity timeout");
                    return Ok(false);
                }
            }
        }
    }
}

fn compute_reconnect_delay_secs(
    base_secs: u64,
    consecutive_failures: u32,
    is_auth_error: bool,
) -> u64 {
    let base = base_secs.max(1);
    let exp = consecutive_failures.saturating_sub(1).min(8);
    let backed_off = base.saturating_mul(1u64 << exp);
    let floor = if is_auth_error {
        AUTH_ERROR_MIN_BACKOFF_SECS.max(base)
    } else {
        base
    };
    backed_off.max(floor).min(MAX_RECONNECT_BACKOFF_SECS)
}

fn is_submit_command(cmd: CommandId) -> bool {
    matches!(
        cmd,
        CommandId::SubmitSm | CommandId::DataSm | CommandId::SubmitMulti
    )
}

fn expected_response_id(cmd: CommandId) -> Option<CommandId> {
    cmd.response_id().or(match cmd {
        CommandId::Other(v) if (v & 0x8000_0000) == 0 => Some(CommandId::Other(v | 0x8000_0000)),
        _ => None,
    })
}

#[allow(clippy::too_many_arguments)]
fn initiate_unbind(
    stats: &SmppClientStats,
    state_tx: &watch::Sender<SmppClientState>,
    window: &mut Window<PendingEntry>,
    codec: &mut SmppCodec,
    write_buf: &mut BytesMut,
    pending_cmds: &mut VecDeque<ClientCmd>,
    unbind_sent: &mut bool,
    unbind_seq: &mut Option<u32>,
    unbind_deadline: &mut Option<Instant>,
    graceful: &mut bool,
) -> Result<(), CodecError> {
    if *unbind_sent {
        return Ok(());
    }
    *unbind_sent = true;
    *graceful = true;
    stats.set_state(SmppClientState::Unbinding);
    let _ = state_tx.send(SmppClientState::Unbinding);
    fail_pending_cmds(pending_cmds);
    let seq = window.next_sequence();
    *unbind_seq = Some(seq);
    *unbind_deadline = Some(Instant::now() + UNBIND_TIMEOUT);
    let _ = window.insert(seq, PendingEntry::unbind(), UNBIND_TIMEOUT);
    stats
        .in_flight
        .store(window.len() as u64, Ordering::Relaxed);
    codec.encode(&Pdu::unbind(seq), write_buf)
}

#[allow(clippy::too_many_arguments)]
fn dispatch_pending_cmds(
    pending_cmds: &mut VecDeque<ClientCmd>,
    window: &mut Window<PendingEntry>,
    aimd: &AimdController,
    limiter: Option<&DirectRateLimiter>,
    stats: &SmppClientStats,
    state_tx: &watch::Sender<SmppClientState>,
    codec: &mut SmppCodec,
    write_buf: &mut BytesMut,
    response_timeout: Duration,
    pacing_deadline: &mut Option<Instant>,
    unbind_sent: &mut bool,
    unbind_seq: &mut Option<u32>,
    unbind_deadline: &mut Option<Instant>,
    graceful: &mut bool,
) -> Result<(), CodecError> {
    while let Some(front) = pending_cmds.front() {
        if matches!(front, ClientCmd::Unbind) {
            let _ = pending_cmds.pop_front();
            initiate_unbind(
                stats,
                state_tx,
                window,
                codec,
                write_buf,
                pending_cmds,
                unbind_sent,
                unbind_seq,
                unbind_deadline,
                graceful,
            )?;
            break;
        }

        let needs_submit_pacing = match front {
            ClientCmd::SubmitSm { .. } | ClientCmd::DataSm { .. } => true,
            ClientCmd::RawPdu { pdu, .. } => is_submit_command(pdu.command_id()),
            ClientCmd::Unbind => false,
        };

        if needs_submit_pacing && !stats.state().can_submit() {
            if let Some(cmd) = pending_cmds.pop_front() {
                reply_cmd_err(cmd, SmppClientError::NotBound(stats.state()));
            }
            continue;
        }

        if window.len() >= aimd.current_limit() {
            break;
        }

        if needs_submit_pacing {
            if let Some(backoff) = aimd.pending_backoff() {
                *pacing_deadline = Some(Instant::now() + backoff);
                break;
            }
            if let Some(lim) = limiter
                && let Err(not_until) = lim.check()
            {
                let wait = not_until
                    .wait_time_from(DefaultClock::default().now())
                    .max(Duration::from_micros(100));
                *pacing_deadline = Some(Instant::now() + wait);
                break;
            }
        }

        let Some(cmd) = pending_cmds.pop_front() else {
            break;
        };

        match cmd {
            ClientCmd::SubmitSm { pdu, reply } => {
                let seq = window.next_sequence();
                let wire = Pdu::submit_sm(seq, *pdu);
                let buf_start = write_buf.len();
                match codec.encode(&wire, write_buf) {
                    Ok(()) => {
                        match window.insert(
                            seq,
                            PendingEntry::request(Some(CommandId::SubmitSmResp), reply),
                            response_timeout,
                        ) {
                            Ok(()) => {
                                stats
                                    .submit_sm_request_count
                                    .fetch_add(1, Ordering::Relaxed);
                                stats
                                    .in_flight
                                    .store(window.len() as u64, Ordering::Relaxed);
                            }
                            Err(entry) => {
                                write_buf.truncate(buf_start);
                                if let PendingKind::Request(reply) = entry.kind {
                                    let _ = reply.send(Err(SmppClientError::WindowFull));
                                }
                            }
                        }
                    }
                    Err(err) => {
                        let _ = reply.send(Err(SmppClientError::Codec(err)));
                    }
                }
            }
            ClientCmd::DataSm { pdu, reply } => {
                let seq = window.next_sequence();
                let wire = Pdu::data_sm(seq, *pdu);
                let buf_start = write_buf.len();
                match codec.encode(&wire, write_buf) {
                    Ok(()) => {
                        match window.insert(
                            seq,
                            PendingEntry::request(Some(CommandId::DataSmResp), reply),
                            response_timeout,
                        ) {
                            Ok(()) => {
                                stats.data_sm_request_count.fetch_add(1, Ordering::Relaxed);
                                stats
                                    .in_flight
                                    .store(window.len() as u64, Ordering::Relaxed);
                            }
                            Err(entry) => {
                                write_buf.truncate(buf_start);
                                if let PendingKind::Request(reply) = entry.kind {
                                    let _ = reply.send(Err(SmppClientError::WindowFull));
                                }
                            }
                        }
                    }
                    Err(err) => {
                        let _ = reply.send(Err(SmppClientError::Codec(err)));
                    }
                }
            }
            ClientCmd::RawPdu { mut pdu, reply } => {
                let seq = if pdu.header.sequence_number == 0 {
                    let s = window.next_sequence();
                    pdu.header.sequence_number = s;
                    s
                } else {
                    pdu.header.sequence_number
                };
                let expected = expected_response_id(pdu.command_id());
                let buf_start = write_buf.len();
                match codec.encode(&pdu, write_buf) {
                    Ok(()) => {
                        match window.insert(
                            seq,
                            PendingEntry::request(expected, reply),
                            response_timeout,
                        ) {
                            Ok(()) => {
                                stats
                                    .in_flight
                                    .store(window.len() as u64, Ordering::Relaxed);
                            }
                            Err(entry) => {
                                write_buf.truncate(buf_start);
                                if let PendingKind::Request(reply) = entry.kind {
                                    let _ = reply.send(Err(SmppClientError::WindowFull));
                                }
                            }
                        }
                    }
                    Err(err) => {
                        let _ = reply.send(Err(SmppClientError::Codec(err)));
                    }
                }
            }
            ClientCmd::Unbind => unreachable!(),
        }
    }
    Ok(())
}

fn reply_cmd_err(cmd: ClientCmd, err: SmppClientError) {
    match cmd {
        ClientCmd::SubmitSm { reply, .. }
        | ClientCmd::DataSm { reply, .. }
        | ClientCmd::RawPdu { reply, .. } => {
            let _ = reply.send(Err(err));
        }
        ClientCmd::Unbind => {}
    }
}

fn fail_pending_cmds(pending_cmds: &mut VecDeque<ClientCmd>) {
    while let Some(cmd) = pending_cmds.pop_front() {
        reply_cmd_err(cmd, SmppClientError::Closed);
    }
}

/// Handles a single decoded inbound PDU on the client session.
/// Returns `Ok(true)` if the session should terminate cleanly.
#[allow(clippy::too_many_arguments)]
fn handle_inbound_pdu(
    pdu: Pdu,
    window: &mut Window<PendingEntry>,
    aimd: &mut AimdController,
    stats: &SmppClientStats,
    inbound_tx: &mpsc::Sender<InboundPdu>,
    codec: &mut SmppCodec,
    write_buf: &mut BytesMut,
    unbind_seq: Option<u32>,
) -> Result<bool, CodecError> {
    let seq = pdu.sequence_number();
    match pdu.command_id() {
        CommandId::EnquireLink => {
            stats.elink_count.fetch_add(1, Ordering::Relaxed);
            stats.touch_received_elink();
            codec.encode(
                &Pdu::enquire_link_resp(CommandStatus::EsmeRok, seq),
                write_buf,
            )?;
            Ok(false)
        }
        CommandId::Unbind => {
            codec.encode(&Pdu::unbind_resp(CommandStatus::EsmeRok, seq), write_buf)?;
            Ok(true)
        }
        CommandId::UnbindResp => {
            if unbind_seq == Some(seq) {
                let _ = window.complete_if(seq, |e| matches!(e.kind, PendingKind::Unbind));
                stats
                    .in_flight
                    .store(window.len() as u64, Ordering::Relaxed);
                Ok(true)
            } else {
                warn!(
                    seq,
                    expected = ?unbind_seq,
                    "ignoring unexpected unbind_resp with mismatched sequence_number"
                );
                Ok(false)
            }
        }
        CommandId::AlertNotification => {
            // Per SMPP v3.4 §4.12, alert_notification is a one-way notification expecting NO response.
            debug!(seq, "received alert_notification from SMSC");
            Ok(false)
        }
        CommandId::DeliverSm => {
            if stats.state() == SmppClientState::BoundTx {
                warn!(seq, "rejecting inbound deliver_sm on BoundTx session");
                codec.encode(
                    &Pdu::deliver_sm_resp(CommandStatus::EsmeRinvbndsts, seq, ""),
                    write_buf,
                )?;
                return Ok(false);
            }
            stats.deliver_sm_count.fetch_add(1, Ordering::Relaxed);
            let status = if let PduBody::DeliverSm(body) = pdu.body {
                match inbound_tx.try_send(InboundPdu::DeliverSm {
                    sequence_number: seq,
                    pdu: body,
                }) {
                    Ok(()) => CommandStatus::EsmeRok,
                    Err(_) => CommandStatus::EsmeRmsgqful,
                }
            } else {
                CommandStatus::EsmeRsyserr
            };
            codec.encode(&Pdu::deliver_sm_resp(status, seq, ""), write_buf)?;
            Ok(false)
        }
        CommandId::DataSm => {
            if stats.state() == SmppClientState::BoundTx {
                warn!(seq, "rejecting inbound data_sm on BoundTx session");
                codec.encode(
                    &Pdu::data_sm_resp(CommandStatus::EsmeRinvbndsts, seq, ""),
                    write_buf,
                )?;
                return Ok(false);
            }
            stats.data_sm_count.fetch_add(1, Ordering::Relaxed);
            let status = if let PduBody::DataSm(body) = pdu.body {
                match inbound_tx.try_send(InboundPdu::DataSm {
                    sequence_number: seq,
                    pdu: body,
                }) {
                    Ok(()) => CommandStatus::EsmeRok,
                    Err(_) => CommandStatus::EsmeRmsgqful,
                }
            } else {
                CommandStatus::EsmeRsyserr
            };
            codec.encode(&Pdu::data_sm_resp(status, seq, ""), write_buf)?;
            Ok(false)
        }
        CommandId::GenericNack if pdu.is_session_level_nack() => {
            debug!(status = %pdu.command_status(), "received session-level generic_nack (seq=0)");
            Ok(false)
        }
        cmd if cmd.is_response() => {
            let is_nack = cmd == CommandId::GenericNack;
            let matched =
                window.complete_if(seq, |entry| is_nack || entry.expected_resp == Some(cmd));

            let Some(pending) = matched else {
                warn!(
                    %cmd,
                    seq,
                    "ignoring response PDU with unmatched sequence_number or command_id"
                );
                return Ok(false);
            };

            stats
                .in_flight
                .store(window.len() as u64, Ordering::Relaxed);

            // Update AIMD congestion state (including ESME_RMSGQFUL).
            let congested = matches!(
                pdu.command_status(),
                CommandStatus::EsmeRthrottled | CommandStatus::EsmeRmsgqful
            ) || pdu.congestion_state().is_some_and(|c| c >= 80);
            if congested {
                stats.throttled_error_count.fetch_add(1, Ordering::Relaxed);
                aimd.on_throttle_or_congestion();
            } else if pdu.command_status().is_ok() {
                aimd.on_ok();
            }
            stats
                .effective_window
                .store(aimd.current_limit() as u64, Ordering::Relaxed);

            if cmd == CommandId::SubmitSmResp {
                if pdu.command_status().is_ok() {
                    stats.submit_sm_count.fetch_add(1, Ordering::Relaxed);
                } else {
                    stats.submit_sm_error_count.fetch_add(1, Ordering::Relaxed);
                }
            } else if cmd == CommandId::DataSmResp && pdu.command_status().is_ok() {
                stats.data_sm_count.fetch_add(1, Ordering::Relaxed);
            }

            match pending.kind {
                PendingKind::Request(tx) => {
                    let _ = tx.send(Ok(pdu));
                }
                PendingKind::Unbind => {
                    return Ok(true);
                }
                PendingKind::EnquireLink => {}
            }
            Ok(false)
        }
        other => {
            debug!(%other, seq, "unexpected inbound request on SMPP client; replying generic_nack");
            codec.encode(
                &Pdu::generic_nack(CommandStatus::EsmeRinvcmdid, seq),
                write_buf,
            )?;
            Ok(false)
        }
    }
}

async fn read_next_pdu<S: AsyncRead + Unpin>(
    stream: &mut S,
    codec: &mut SmppCodec,
    read_buf: &mut BytesMut,
    pdu_read_timeout: Duration,
) -> Result<Option<Pdu>, SmppClientError> {
    let mut scratch = [0u8; 4096];
    let mut started_partial = false;
    loop {
        if let Some(pdu) = codec.decode(read_buf)? {
            return Ok(Some(pdu));
        }
        let n = if started_partial {
            tokio::time::timeout(pdu_read_timeout, stream.read(&mut scratch))
                .await
                .map_err(|_| SmppClientError::BindTimeout)??
        } else {
            stream.read(&mut scratch).await?
        };
        if n == 0 {
            return Ok(None);
        }
        read_buf.extend_from_slice(&scratch[..n]);
        started_partial = true;
    }
}

fn fail_window(window: &mut Window<PendingEntry>, stats: &SmppClientStats) {
    for (_seq, pending) in window.drain_all() {
        if let PendingKind::Request(tx) = pending.kind {
            let _ = tx.send(Err(SmppClientError::Closed));
        }
    }
    stats.in_flight.store(0, Ordering::Relaxed);
}

fn build_rate_limiter(tps: f64) -> Option<DirectRateLimiter> {
    if tps <= 0.0 || !tps.is_finite() {
        return None;
    }
    if tps >= 1.0 {
        let per_sec = NonZeroU32::new(tps.round().clamp(1.0, u32::MAX as f64) as u32)?;
        Some(RateLimiter::direct(Quota::per_second(per_sec)))
    } else {
        let period = Duration::from_secs_f64(1.0 / tps);
        let quota = Quota::with_period(period)?;
        Some(RateLimiter::direct(quota))
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconnect_backoff_is_exponential_capped_and_longer_on_auth_errors() {
        assert_eq!(compute_reconnect_delay_secs(5, 1, false), 5);
        assert_eq!(compute_reconnect_delay_secs(5, 2, false), 10);
        assert_eq!(compute_reconnect_delay_secs(5, 3, false), 20);
        assert_eq!(compute_reconnect_delay_secs(5, 4, false), 40);
        assert_eq!(
            compute_reconnect_delay_secs(5, 10, false),
            MAX_RECONNECT_BACKOFF_SECS
        );

        // Auth errors enforce at least AUTH_ERROR_MIN_BACKOFF_SECS on the very first failure.
        assert_eq!(
            compute_reconnect_delay_secs(5, 1, true),
            AUTH_ERROR_MIN_BACKOFF_SECS
        );
        assert_eq!(
            compute_reconnect_delay_secs(5, 10, true),
            MAX_RECONNECT_BACKOFF_SECS
        );
    }

    #[tokio::test]
    async fn client_stats_track_connected_vs_bound_and_distinct_timestamps() {
        use smsg_core::Cid;

        let make_cfg = || SmppClientConfig::new(Cid::new("smsc1").unwrap(), "127.0.0.1", 2775);

        // 1. Failed bind increments connected_count without incrementing bound_count,
        //    and leaves enquire_link timestamps at 0.
        let (mut session, handle, _inbound_rx) = SmppClientSession::new(make_cfg(), 16);
        let (client_stream, mut server_stream) = tokio::io::duplex(4096);

        let server_task = tokio::spawn(async move {
            let mut codec = SmppCodec::default();
            let mut rbuf = BytesMut::new();
            let mut wbuf = BytesMut::new();
            let pdu = read_next_pdu(
                &mut server_stream,
                &mut codec,
                &mut rbuf,
                Duration::from_secs(2),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(pdu.command_id(), CommandId::BindTransceiver);
            let resp = Pdu::bind_resp(
                CommandId::BindTransceiverResp,
                CommandStatus::EsmeRinvpaswd,
                pdu.sequence_number(),
                "smsc",
            );
            codec.encode(&resp, &mut wbuf).unwrap();
            server_stream.write_all(&wbuf).await.unwrap();
            server_stream.flush().await.unwrap();
        });

        let outcome = session.run_on_stream(client_stream).await;
        server_task.await.unwrap();
        assert!(matches!(
            outcome,
            Err(SmppClientError::BindFailed(CommandStatus::EsmeRinvpaswd))
        ));

        let st = handle.stats();
        assert_eq!(st.connected_count.load(Ordering::Relaxed), 1);
        assert_eq!(st.bound_count.load(Ordering::Relaxed), 0);
        assert!(st.last_sent_pdu_at_unix.load(Ordering::Relaxed) > 0);
        assert!(st.last_received_pdu_at_unix.load(Ordering::Relaxed) > 0);
        assert_eq!(st.last_received_elink_at_unix.load(Ordering::Relaxed), 0);
        assert_eq!(st.last_sent_elink_at_unix.load(Ordering::Relaxed), 0);

        // 2. Successful bind + inbound enquire_link updates bound_count and
        //    last_received_elink_at_unix independently of last_sent_elink_at_unix.
        let mut cfg2 = make_cfg();
        cfg2.enquire_link_interval_secs = 600;
        let (mut session2, handle2, _inbound_rx2) = SmppClientSession::new(cfg2, 16);
        let (client_stream2, mut server_stream2) = tokio::io::duplex(4096);

        let server_task2 = tokio::spawn(async move {
            let mut codec = SmppCodec::default();
            let mut rbuf = BytesMut::new();
            let mut wbuf = BytesMut::new();
            let bind = read_next_pdu(
                &mut server_stream2,
                &mut codec,
                &mut rbuf,
                Duration::from_secs(2),
            )
            .await
            .unwrap()
            .unwrap();
            let bind_resp = Pdu::bind_resp(
                CommandId::BindTransceiverResp,
                CommandStatus::EsmeRok,
                bind.sequence_number(),
                "smsc",
            );
            codec.encode(&bind_resp, &mut wbuf).unwrap();
            // Send an inbound enquire_link from SMSC.
            codec.encode(&Pdu::enquire_link(77), &mut wbuf).unwrap();
            server_stream2.write_all(&wbuf).await.unwrap();
            server_stream2.flush().await.unwrap();
            wbuf.clear();

            // Expect enquire_link_resp from client, then send unbind.
            let resp = read_next_pdu(
                &mut server_stream2,
                &mut codec,
                &mut rbuf,
                Duration::from_secs(2),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(resp.command_id(), CommandId::EnquireLinkResp);
            assert_eq!(resp.sequence_number(), 77);

            codec.encode(&Pdu::unbind(78), &mut wbuf).unwrap();
            server_stream2.write_all(&wbuf).await.unwrap();
            server_stream2.flush().await.unwrap();
            let _ = read_next_pdu(
                &mut server_stream2,
                &mut codec,
                &mut rbuf,
                Duration::from_secs(2),
            )
            .await;
        });

        let outcome2 = session2.run_on_stream(client_stream2).await;
        server_task2.await.unwrap();
        assert!(outcome2.is_ok());

        let st2 = handle2.stats();
        assert_eq!(st2.connected_count.load(Ordering::Relaxed), 1);
        assert_eq!(st2.bound_count.load(Ordering::Relaxed), 1);
        assert!(st2.last_sent_pdu_at_unix.load(Ordering::Relaxed) > 0);
        assert!(st2.last_received_pdu_at_unix.load(Ordering::Relaxed) > 0);
        assert!(st2.last_received_elink_at_unix.load(Ordering::Relaxed) > 0);
        assert_eq!(st2.last_sent_elink_at_unix.load(Ordering::Relaxed), 0);
    }
}
