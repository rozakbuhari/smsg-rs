use crate::codec::{CodecError, SmppCodec};
use crate::pdu::{BindRequest, DataSm, DeliverSm, Pdu, PduBody, SubmitSm};
use crate::session::tls::{build_client_tls_config, parse_server_name};
use crate::session::window::Window;
use crate::status::{CommandId, CommandStatus};
use bytes::BytesMut;
use governor::clock::DefaultClock;
use governor::state::{InMemoryState, NotKeyed};
use governor::{Quota, RateLimiter};
use rand::Rng;
use smsg_core::{BindMode, SmppClientConfig};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, watch};
use tokio_rustls::TlsConnector;
use tokio_util::codec::{Decoder, Encoder};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

type DirectRateLimiter = RateLimiter<NotKeyed, InMemoryState, DefaultClock>;

const WRITE_COALESCE_BATCH: usize = 128;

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
    pub state: AtomicU8,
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
            state: AtomicU8::new(SmppClientState::Disconnected as u8),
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

    fn touch_activity(&self) {
        self.last_activity_unix.store(unix_now(), Ordering::Relaxed);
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
    limiter: Option<DirectRateLimiter>,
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

        let limiter = build_rate_limiter(config.submit_throughput);

        let handle = SmppClientHandle {
            cmd_tx,
            stats: stats.clone(),
            state_rx,
            cancel: cancel.clone(),
        };

        let session = Self {
            config,
            cmd_rx,
            inbound_tx,
            stats,
            state_tx,
            cancel,
            limiter,
        };

        (session, handle, inbound_rx)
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
        let mut was_ever_bound = false;
        loop {
            if self.cancel.is_cancelled() {
                break;
            }
            self.set_state(SmppClientState::Connecting);
            let addr = format!("{}:{}", self.config.host, self.config.port);

            let connect_res = tokio::select! {
                _ = self.cancel.cancelled() => break,
                res = TcpStream::connect(&addr) => res,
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
                    if !self
                        .sleep_jittered(self.config.reconnect_on_failure_delay_secs)
                        .await
                    {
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
                        match connector.connect(server_name, stream).await {
                            Ok(tls_stream) => self.run_on_stream(tls_stream).await,
                            Err(err) => {
                                warn!(cid = %self.config.cid, error = %err, "SMPP client TLS handshake failed");
                                Err(SmppClientError::Tls(err.to_string()))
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
            if bound_this_time {
                was_ever_bound = true;
            }

            self.stats
                .disconnected_count
                .fetch_add(1, Ordering::Relaxed);
            self.set_state(SmppClientState::Disconnected);

            if graceful_stop || self.cancel.is_cancelled() {
                break;
            }

            let (should_reconnect, base_delay) = if was_ever_bound {
                (
                    self.config.reconnect_on_loss,
                    self.config.reconnect_on_loss_delay_secs,
                )
            } else {
                (
                    self.config.reconnect_on_failure,
                    self.config.reconnect_on_failure_delay_secs,
                )
            };

            if !should_reconnect {
                break;
            }
            if !self.sleep_jittered(base_delay).await {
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
        let mut codec = SmppCodec::default();
        let mut read_buf = BytesMut::with_capacity(8192);
        let mut write_buf = BytesMut::with_capacity(8192);
        let max_window = (self.config.max_window as usize).max(1);
        let mut window: Window<PendingKind> = Window::new(max_window);
        let mut aimd = AimdController::new(max_window);
        self.stats
            .effective_window
            .store(max_window as u64, Ordering::Relaxed);

        // Step 1: Send bind request (supporting outbind if server initiates it first).
        let bind_cmd_id = match self.config.bind_mode {
            BindMode::Transmitter => CommandId::BindTransmitter,
            BindMode::Receiver => CommandId::BindReceiver,
            BindMode::Transceiver => CommandId::BindTransceiver,
        };
        let bind_seq = window.next_sequence();
        let bind_pdu = Pdu::bind_request(
            bind_cmd_id,
            bind_seq,
            BindRequest {
                system_id: self.config.username.clone(),
                password: self.config.password.clone(),
                system_type: self.config.system_type.clone(),
                interface_version: 0x34,
                addr_ton: self.config.bind_ton,
                addr_npi: self.config.bind_npi,
                address_range: self.config.addr_range.clone().unwrap_or_default(),
            },
        );
        codec.encode(&bind_pdu, &mut write_buf)?;
        stream.write_all(&write_buf).await?;
        stream.flush().await?;
        write_buf.clear();

        let bind_timeout = Duration::from_secs(self.config.bind_timeout_secs.max(1));
        let bind_deadline = tokio::time::sleep(bind_timeout);
        tokio::pin!(bind_deadline);

        loop {
            let maybe_pdu = tokio::select! {
                _ = self.cancel.cancelled() => return Ok(true),
                _ = &mut bind_deadline => return Err(SmppClientError::BindTimeout),
                res = read_next_pdu(&mut stream, &mut codec, &mut read_buf, Duration::from_secs(self.config.pdu_read_timeout_secs.max(1))) => res?,
            };

            let Some(pdu) = maybe_pdu else {
                return Err(SmppClientError::Closed);
            };
            self.stats.touch_activity();

            if pdu.command_id() == CommandId::Outbind {
                // Carrier initiated outbind; re-send bind_receiver/transceiver immediately.
                let seq = window.next_sequence();
                let req = Pdu::bind_request(
                    bind_cmd_id,
                    seq,
                    BindRequest {
                        system_id: self.config.username.clone(),
                        password: self.config.password.clone(),
                        system_type: self.config.system_type.clone(),
                        interface_version: 0x34,
                        addr_ton: self.config.bind_ton,
                        addr_npi: self.config.bind_npi,
                        address_range: self.config.addr_range.clone().unwrap_or_default(),
                    },
                );
                codec.encode(&req, &mut write_buf)?;
                stream.write_all(&write_buf).await?;
                stream.flush().await?;
                write_buf.clear();
                continue;
            }

            if pdu.command_id().is_bind_response() {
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
        }

        // Step 2: Active bound event loop.
        let elink_period = Duration::from_secs(self.config.enquire_link_interval_secs.max(1));
        let mut elink_interval = tokio::time::interval(elink_period);
        elink_interval.reset();

        let inactivity_dur = Duration::from_secs(self.config.inactivity_timeout_secs.max(1));
        let response_timeout = Duration::from_secs(self.config.response_timeout_secs.max(1));
        let pdu_read_timeout = Duration::from_secs(self.config.pdu_read_timeout_secs.max(1));

        let inactivity_sleep = tokio::time::sleep(inactivity_dur);
        tokio::pin!(inactivity_sleep);

        let mut batch: Vec<ClientCmd> = Vec::with_capacity(WRITE_COALESCE_BATCH);
        let mut unbind_sent = false;
        let mut graceful = false;
        let mut read_scratch = [0u8; 8192];
        let mut partial_read_deadline: Option<tokio::time::Instant> = None;

        loop {
            // Drain any complete PDUs already buffered in `read_buf`.
            while let Some(pdu) = codec.decode(&mut read_buf)? {
                partial_read_deadline = None;
                self.stats.touch_activity();
                inactivity_sleep
                    .as_mut()
                    .reset(tokio::time::Instant::now() + inactivity_dur);

                if handle_inbound_pdu(
                    pdu,
                    &mut window,
                    &mut aimd,
                    &self.stats,
                    &self.inbound_tx,
                    &mut codec,
                    &mut write_buf,
                )? {
                    // Server initiated unbind or responded to our unbind.
                    if !write_buf.is_empty() {
                        let _ = stream.write_all(&write_buf).await;
                        let _ = stream.flush().await;
                        write_buf.clear();
                    }
                    graceful = unbind_sent;
                    fail_window(&mut window, &self.stats);
                    return Ok(graceful);
                }
            }

            if !write_buf.is_empty() {
                stream.write_all(&write_buf).await?;
                stream.flush().await?;
                write_buf.clear();
            }

            let avail = aimd.current_limit().saturating_sub(window.len());
            let max_batch = avail.min(WRITE_COALESCE_BATCH);
            let can_accept_cmds = !unbind_sent && max_batch > 0;
            let partial_timeout_fut = async {
                match partial_read_deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending().await,
                }
            };

            tokio::select! {
                biased;

                _ = self.cancel.cancelled() => {
                    if !unbind_sent {
                        self.set_state(SmppClientState::Unbinding);
                        let seq = window.next_sequence();
                        let _ = codec.encode(&Pdu::unbind(seq), &mut write_buf);
                        let _ = stream.write_all(&write_buf).await;
                        let _ = stream.flush().await;
                        write_buf.clear();
                    }
                    fail_window(&mut window, &self.stats);
                    return Ok(true);
                }

                read_res = stream.read(&mut read_scratch) => {
                    match read_res {
                        Ok(0) => {
                            fail_window(&mut window, &self.stats);
                            return Ok(graceful);
                        }
                        Ok(n) => {
                            read_buf.extend_from_slice(&read_scratch[..n]);
                            if !read_buf.is_empty() && partial_read_deadline.is_none() {
                                partial_read_deadline = Some(tokio::time::Instant::now() + pdu_read_timeout);
                            }
                        }
                        Err(err) => {
                            fail_window(&mut window, &self.stats);
                            return Err(SmppClientError::Io(err));
                        }
                    }
                }

                _ = partial_timeout_fut => {
                    warn!(cid = %self.config.cid, "SMPP client partial PDU read timeout");
                    fail_window(&mut window, &self.stats);
                    return Ok(false);
                }

                Some((seq, pending)) = window.next_expired(), if !window.is_empty() => {
                    self.stats.in_flight.store(window.len() as u64, Ordering::Relaxed);
                    self.stats.timeout_count.fetch_add(1, Ordering::Relaxed);
                    match pending {
                        PendingKind::Request(tx) => {
                            let _ = tx.send(Err(SmppClientError::ResponseTimeout(seq)));
                        }
                        PendingKind::EnquireLink => {
                            warn!(cid = %self.config.cid, seq, "enquire_link timed out; dropping session");
                            fail_window(&mut window, &self.stats);
                            return Ok(false);
                        }
                        PendingKind::Unbind => {
                            fail_window(&mut window, &self.stats);
                            return Ok(true);
                        }
                    }
                }

                count = self.cmd_rx.recv_many(&mut batch, max_batch), if can_accept_cmds => {
                    if count == 0 {
                        // All handles dropped -> graceful unbind.
                        let seq = window.next_sequence();
                        let _ = codec.encode(&Pdu::unbind(seq), &mut write_buf);
                        let _ = stream.write_all(&write_buf).await;
                        let _ = stream.flush().await;
                        fail_window(&mut window, &self.stats);
                        return Ok(true);
                    }

                    for cmd in batch.drain(..) {
                        match cmd {
                            ClientCmd::Unbind => {
                                if !unbind_sent {
                                    unbind_sent = true;
                                    graceful = true;
                                    self.set_state(SmppClientState::Unbinding);
                                    let seq = window.next_sequence();
                                    let _ = window.insert(seq, PendingKind::Unbind, Duration::from_secs(5));
                                    codec.encode(&Pdu::unbind(seq), &mut write_buf)?;
                                }
                            }
                            ClientCmd::SubmitSm { pdu, reply } => {
                                if !self.stats.state().can_submit() {
                                    let _ = reply.send(Err(SmppClientError::NotBound(self.stats.state())));
                                    continue;
                                }
                                if window.len() >= aimd.current_limit() {
                                    let _ = reply.send(Err(SmppClientError::WindowFull));
                                    continue;
                                }
                                if let Some(backoff) = aimd.pending_backoff() {
                                    tokio::time::sleep(backoff).await;
                                }
                                if let Some(limiter) = &self.limiter {
                                    limiter.until_ready().await;
                                }
                                let seq = window.next_sequence();
                                let wire = Pdu::submit_sm(seq, *pdu);
                                match window.insert(seq, PendingKind::Request(reply), response_timeout) {
                                    Ok(()) => {
                                        self.stats.submit_sm_request_count.fetch_add(1, Ordering::Relaxed);
                                        self.stats.in_flight.store(window.len() as u64, Ordering::Relaxed);
                                        codec.encode(&wire, &mut write_buf)?;
                                    }
                                    Err(PendingKind::Request(reply)) => {
                                        let _ = reply.send(Err(SmppClientError::WindowFull));
                                    }
                                    Err(_) => {}
                                }
                            }
                            ClientCmd::DataSm { pdu, reply } => {
                                if !self.stats.state().can_submit() {
                                    let _ = reply.send(Err(SmppClientError::NotBound(self.stats.state())));
                                    continue;
                                }
                                if window.len() >= aimd.current_limit() {
                                    let _ = reply.send(Err(SmppClientError::WindowFull));
                                    continue;
                                }
                                if let Some(limiter) = &self.limiter {
                                    limiter.until_ready().await;
                                }
                                let seq = window.next_sequence();
                                let wire = Pdu::data_sm(seq, *pdu);
                                match window.insert(seq, PendingKind::Request(reply), response_timeout) {
                                    Ok(()) => {
                                        self.stats.data_sm_request_count.fetch_add(1, Ordering::Relaxed);
                                        self.stats.in_flight.store(window.len() as u64, Ordering::Relaxed);
                                        codec.encode(&wire, &mut write_buf)?;
                                    }
                                    Err(PendingKind::Request(reply)) => {
                                        let _ = reply.send(Err(SmppClientError::WindowFull));
                                    }
                                    Err(_) => {}
                                }
                            }
                            ClientCmd::RawPdu { mut pdu, reply } => {
                                if window.len() >= aimd.current_limit() {
                                    let _ = reply.send(Err(SmppClientError::WindowFull));
                                    continue;
                                }
                                let seq = if pdu.header.sequence_number == 0 {
                                    let s = window.next_sequence();
                                    pdu.header.sequence_number = s;
                                    s
                                } else {
                                    pdu.header.sequence_number
                                };
                                match window.insert(seq, PendingKind::Request(reply), response_timeout) {
                                    Ok(()) => {
                                        self.stats.in_flight.store(window.len() as u64, Ordering::Relaxed);
                                        codec.encode(&pdu, &mut write_buf)?;
                                    }
                                    Err(PendingKind::Request(reply)) => {
                                        let _ = reply.send(Err(SmppClientError::WindowFull));
                                    }
                                    Err(_) => {}
                                }
                            }
                        }
                    }

                    if !write_buf.is_empty() {
                        stream.write_all(&write_buf).await?;
                        stream.flush().await?;
                        write_buf.clear();
                    }
                }

                _ = elink_interval.tick(), if !unbind_sent => {
                    if !window.is_full() {
                        let seq = window.next_sequence();
                        if window.insert(seq, PendingKind::EnquireLink, response_timeout).is_ok() {
                            self.stats.elink_count.fetch_add(1, Ordering::Relaxed);
                            self.stats.in_flight.store(window.len() as u64, Ordering::Relaxed);
                            codec.encode(&Pdu::enquire_link(seq), &mut write_buf)?;
                            stream.write_all(&write_buf).await?;
                            stream.flush().await?;
                            write_buf.clear();
                        }
                    }
                }

                _ = &mut inactivity_sleep => {
                    warn!(cid = %self.config.cid, "SMPP client inactivity timeout");
                    fail_window(&mut window, &self.stats);
                    return Ok(false);
                }
            }
        }
    }
}

/// Handles a single decoded inbound PDU on the client session.
/// Returns `Ok(true)` if the session should terminate cleanly.
fn handle_inbound_pdu(
    pdu: Pdu,
    window: &mut Window<PendingKind>,
    aimd: &mut AimdController,
    stats: &SmppClientStats,
    inbound_tx: &mpsc::Sender<InboundPdu>,
    codec: &mut SmppCodec,
    write_buf: &mut BytesMut,
) -> Result<bool, CodecError> {
    let seq = pdu.sequence_number();
    match pdu.command_id() {
        CommandId::EnquireLink => {
            stats.elink_count.fetch_add(1, Ordering::Relaxed);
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
            let _ = window.complete(seq);
            stats
                .in_flight
                .store(window.len() as u64, Ordering::Relaxed);
            Ok(true)
        }
        CommandId::DeliverSm => {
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
            // Update AIMD congestion state
            let congested = pdu.command_status() == CommandStatus::EsmeRthrottled
                || pdu.congestion_state().is_some_and(|c| c >= 80);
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

            if let Some(pending) = window.complete(seq) {
                stats
                    .in_flight
                    .store(window.len() as u64, Ordering::Relaxed);
                if let PendingKind::Request(tx) = pending {
                    let _ = tx.send(Ok(pdu));
                }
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

fn fail_window(window: &mut Window<PendingKind>, stats: &SmppClientStats) {
    for (_seq, pending) in window.drain_all() {
        if let PendingKind::Request(tx) = pending {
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
