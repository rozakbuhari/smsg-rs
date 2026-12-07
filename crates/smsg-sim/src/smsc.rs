use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use chrono::Utc;
use compact_str::CompactString;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use smallvec::SmallVec;
use smsg_smpp::{
    BindResp, CommandId, CommandStatus, DeliverSm, Pdu, PduBody, PduHeader, SmppCodec,
    SubmitSmResp, Tlv, tlv_tag,
};
use smsg_sms::ESM_CLASS_DELIVERY_RECEIPT;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_util::codec::{Decoder, Encoder};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

const WRITE_COALESCE_BATCH: usize = 256;
const IO_BUF_CAPACITY: usize = 64 * 1024;

/// Controls how `submit_sm_resp.message_id` and DLR `id:` / `receipted_message_id`
/// are formatted so callers can test hex/decimal ID normalization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum DlrIdMode {
    /// Both `submit_sm_resp` and DLR use the same lowercase hex string.
    #[default]
    SameHex,
    /// `submit_sm_resp` uses hex, while the DLR uses decimal.
    RespHexDlrDec,
    /// `submit_sm_resp` uses decimal, while the DLR uses hex.
    RespDecDlrHex,
}

impl DlrIdMode {
    #[inline]
    fn format_pair(self, id: u64) -> (CompactString, CompactString) {
        match self {
            Self::SameHex => {
                let s = CompactString::from(format!("{id:x}"));
                (s.clone(), s)
            }
            Self::RespHexDlrDec => (
                CompactString::from(format!("{id:x}")),
                CompactString::from(format!("{id}")),
            ),
            Self::RespDecDlrHex => (
                CompactString::from(format!("{id}")),
                CompactString::from(format!("{id:x}")),
            ),
        }
    }
}

/// Configuration for [`SmscSimulator`].
#[derive(Debug, Clone)]
pub struct SmscSimConfig {
    pub bind_addr: SocketAddr,
    pub latency: Duration,
    pub window: usize,
    pub throttle_rate: f64,
    pub error_rate: f64,
    pub error_status: CommandStatus,
    pub dlr_enabled: bool,
    pub dlr_delay: Duration,
    pub dlr_before_resp_prob: f64,
    pub dlr_id_mode: DlrIdMode,
    pub max_submits: Option<u64>,
    pub max_binds: Option<usize>,
}

impl Default for SmscSimConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            latency: Duration::ZERO,
            window: 1024,
            throttle_rate: 0.0,
            error_rate: 0.0,
            error_status: CommandStatus::EsmeRsyserr,
            dlr_enabled: true,
            dlr_delay: Duration::ZERO,
            dlr_before_resp_prob: 0.0,
            dlr_id_mode: DlrIdMode::SameHex,
            max_submits: None,
            max_binds: None,
        }
    }
}

/// Atomic counters tracked by [`SmscSimulator`].
#[derive(Debug, Default)]
pub struct SmscStats {
    pub binds: AtomicU64,
    pub ralybnd_count: AtomicU64,
    pub submits_received: AtomicU64,
    pub submits_ok: AtomicU64,
    pub dlrs_sent: AtomicU64,
    pub mos_sent: AtomicU64,
}

/// Point-in-time snapshot of [`SmscStats`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmscStatsSnapshot {
    pub binds: u64,
    pub ralybnd_count: u64,
    pub submits_received: u64,
    pub submits_ok: u64,
    pub dlrs_sent: u64,
    pub mos_sent: u64,
}

impl SmscStats {
    pub fn snapshot(&self) -> SmscStatsSnapshot {
        SmscStatsSnapshot {
            binds: self.binds.load(Ordering::Relaxed),
            ralybnd_count: self.ralybnd_count.load(Ordering::Relaxed),
            submits_received: self.submits_received.load(Ordering::Relaxed),
            submits_ok: self.submits_ok.load(Ordering::Relaxed),
            dlrs_sent: self.dlrs_sent.load(Ordering::Relaxed),
            mos_sent: self.mos_sent.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Error)]
pub enum SmscSimError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("no bound receiver/transceiver session available for MO delivery")]
    NoReceiverBound,
    #[error("outbound session channel closed")]
    SessionClosed,
}

struct ReceiverHandle {
    id: u64,
    tx: mpsc::Sender<Pdu>,
    seq: Arc<AtomicU32>,
}

struct SimShared {
    config: SmscSimConfig,
    stats: Arc<SmscStats>,
    active_binds: AtomicUsize,
    next_msg_id: AtomicU64,
    next_session_id: AtomicU64,
    receivers: RwLock<Vec<ReceiverHandle>>,
    rr_cursor: AtomicUsize,
    dlr_date_cache: RwLock<(i64, CompactString)>,
}

impl SimShared {
    fn new(config: SmscSimConfig) -> Self {
        let now = Utc::now();
        let initial_ts = CompactString::from(now.format("%y%m%d%H%M").to_string());
        Self {
            config,
            stats: Arc::new(SmscStats::default()),
            active_binds: AtomicUsize::new(0),
            next_msg_id: AtomicU64::new(0x1000),
            next_session_id: AtomicU64::new(1),
            receivers: RwLock::new(Vec::new()),
            rr_cursor: AtomicUsize::new(0),
            dlr_date_cache: RwLock::new((now.timestamp(), initial_ts)),
        }
    }

    fn try_acquire_bind(&self) -> bool {
        match self.config.max_binds {
            None => {
                self.active_binds.fetch_add(1, Ordering::AcqRel);
                true
            }
            Some(max) => {
                let mut cur = self.active_binds.load(Ordering::Acquire);
                loop {
                    if cur >= max {
                        return false;
                    }
                    match self.active_binds.compare_exchange_weak(
                        cur,
                        cur + 1,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) => return true,
                        Err(actual) => cur = actual,
                    }
                }
            }
        }
    }

    fn release_bind(&self) {
        self.active_binds.fetch_sub(1, Ordering::AcqRel);
    }

    fn current_dlr_date(&self) -> CompactString {
        // Fast path: reuse cached YYMMDDHHMM string for the current minute.
        let now_secs = Utc::now().timestamp();
        {
            let guard = self.dlr_date_cache.read();
            if now_secs - guard.0 < 30 {
                return guard.1.clone();
            }
        }
        let formatted = CompactString::from(Utc::now().format("%y%m%d%H%M").to_string());
        let mut guard = self.dlr_date_cache.write();
        *guard = (now_secs, formatted.clone());
        formatted
    }

    fn register_receiver(&self, id: u64, tx: mpsc::Sender<Pdu>, seq: Arc<AtomicU32>) {
        self.receivers.write().push(ReceiverHandle { id, tx, seq });
    }

    fn unregister_receiver(&self, id: u64) {
        self.receivers.write().retain(|h| h.id != id);
    }

    fn pick_receiver(&self) -> Option<(mpsc::Sender<Pdu>, Arc<AtomicU32>)> {
        let guard = self.receivers.read();
        if guard.is_empty() {
            return None;
        }
        let idx = self.rr_cursor.fetch_add(1, Ordering::Relaxed) % guard.len();
        let handle = &guard[idx];
        Some((handle.tx.clone(), Arc::clone(&handle.seq)))
    }
}

/// Fast, non-cryptographic per-connection xorshift64* PRNG (zero TLS/lock overhead).
struct FastRng {
    state: u64,
}

impl FastRng {
    fn new() -> Self {
        let mut seed = rand::random::<u64>();
        if seed == 0 {
            seed = 0x9E37_79B9_7F4A_7C15;
        }
        Self { state: seed }
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    #[inline]
    fn next_f64(&mut self) -> f64 {
        // Upper 53 bits mapped to [0.0, 1.0)
        const SCALE: f64 = 1.0 / ((1u64 << 53) as f64);
        ((self.next_u64() >> 11) as f64) * SCALE
    }
}

/// High-throughput multi-bind SMPP v3.4 SMSC simulator.
pub struct SmscSimulator {
    local_addr: SocketAddr,
    shared: Arc<SimShared>,
    cancel: CancellationToken,
}

impl SmscSimulator {
    /// Binds to `config.bind_addr` and spawns the async accept loop.
    pub async fn start(config: SmscSimConfig) -> io::Result<Self> {
        let listener = TcpListener::bind(config.bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let shared = Arc::new(SimShared::new(config));
        let cancel = CancellationToken::new();

        let accept_shared = Arc::clone(&shared);
        let accept_cancel = cancel.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    () = accept_cancel.cancelled() => break,
                    res = listener.accept() => {
                        match res {
                            Ok((stream, peer)) => {
                                let _ = stream.set_nodelay(true);
                                let conn_shared = Arc::clone(&accept_shared);
                                let conn_cancel = accept_cancel.clone();
                                tokio::spawn(async move {
                                    if let Err(err) = handle_connection(stream, conn_shared, conn_cancel).await {
                                        debug!(%peer, %err, "smsc simulator connection ended");
                                    }
                                });
                            }
                            Err(err) => {
                                warn!(%err, "smsc simulator accept error");
                            }
                        }
                    }
                }
            }
        });

        Ok(Self {
            local_addr,
            shared,
            cancel,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn stats(&self) -> Arc<SmscStats> {
        Arc::clone(&self.shared.stats)
    }

    /// Injects one or more Mobile-Originated (`deliver_sm`) parts in the exact order
    /// supplied by `parts`, enabling out-of-order multipart MO reassembly testing.
    ///
    /// Each tuple in `parts` is `(short_message, esm_class, tlvs)`.
    pub async fn send_mo(
        &self,
        source: &str,
        dest: &str,
        parts: Vec<(Bytes, u8, SmallVec<[Tlv; 4]>)>,
    ) -> Result<usize, SmscSimError> {
        let (tx, seq) = self
            .shared
            .pick_receiver()
            .ok_or(SmscSimError::NoReceiverBound)?;

        let mut sent = 0usize;
        for (short_message, esm_class, tlvs) in parts {
            let seq_num = next_seq(&seq);
            let pdu = Pdu {
                header: PduHeader::new(CommandId::DeliverSm, CommandStatus::EsmeRok, seq_num),
                body: PduBody::DeliverSm(Box::new(DeliverSm {
                    source_addr: CompactString::from(source),
                    destination_addr: CompactString::from(dest),
                    esm_class,
                    short_message,
                    tlvs: tlvs.into_vec(),
                    ..Default::default()
                })),
            };
            tx.send(pdu)
                .await
                .map_err(|_| SmscSimError::SessionClosed)?;
            self.shared.stats.mos_sent.fetch_add(1, Ordering::Relaxed);
            sent += 1;
        }
        Ok(sent)
    }

    pub fn shutdown(&self) {
        self.cancel.cancel();
    }
}

impl Drop for SmscSimulator {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

#[inline]
fn next_seq(seq: &AtomicU32) -> u32 {
    loop {
        let current = seq.load(Ordering::Relaxed);
        let next = if current == 0 || current >= 0x7FFF_FFFF {
            1
        } else {
            current + 1
        };
        if seq
            .compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            return next;
        }
    }
}

fn build_dlr_pdu(
    seq_num: u32,
    source_addr: CompactString,
    source_ton: u8,
    source_npi: u8,
    dest_addr: CompactString,
    dest_ton: u8,
    dest_npi: u8,
    dlr_id: &str,
    dlr_date: &str,
) -> Pdu {
    let text = format!(
        "id:{dlr_id} sub:001 dlvrd:001 submit date:{dlr_date} done date:{dlr_date} stat:DELIVRD err:000 text:"
    );
    let tlvs = vec![
        Tlv::c_octet_string(tlv_tag::RECEIPTED_MESSAGE_ID, dlr_id.as_bytes()),
        Tlv::u8(tlv_tag::MESSAGE_STATE, 2),
    ];
    Pdu {
        header: PduHeader::new(CommandId::DeliverSm, CommandStatus::EsmeRok, seq_num),
        body: PduBody::DeliverSm(Box::new(DeliverSm {
            source_addr: dest_addr,
            source_addr_ton: dest_ton,
            source_addr_npi: dest_npi,
            destination_addr: source_addr,
            dest_addr_ton: source_ton,
            dest_addr_npi: source_npi,
            esm_class: ESM_CLASS_DELIVERY_RECEIPT,
            short_message: Bytes::from(text),
            tlvs,
            ..Default::default()
        })),
    }
}

async fn handle_connection(
    stream: TcpStream,
    shared: Arc<SimShared>,
    cancel: CancellationToken,
) -> io::Result<()> {
    let (mut read_half, mut write_half) = stream.into_split();
    let chan_cap = shared.config.window.saturating_mul(4).max(4096);
    let (out_tx, mut out_rx) = mpsc::channel::<Pdu>(chan_cap);
    let seq = Arc::new(AtomicU32::new(0));
    let session_id = shared.next_session_id.fetch_add(1, Ordering::Relaxed);

    // Coalescing writer task: drains up to 256 PDUs per syscall.
    let writer_cancel = cancel.clone();
    let writer_handle = tokio::spawn(async move {
        let mut batch = Vec::with_capacity(WRITE_COALESCE_BATCH);
        let mut out_buf = BytesMut::with_capacity(IO_BUF_CAPACITY);
        let mut codec = SmppCodec::default();
        loop {
            batch.clear();
            let count = tokio::select! {
                biased;
                () = writer_cancel.cancelled() => 0,
                n = out_rx.recv_many(&mut batch, WRITE_COALESCE_BATCH) => n,
            };
            if count == 0 {
                break;
            }
            out_buf.clear();
            for pdu in batch.drain(..) {
                if let Err(err) = codec.encode(&pdu, &mut out_buf) {
                    warn!(%err, "smsc simulator encode error");
                    return;
                }
            }
            if !out_buf.is_empty() && write_half.write_all(&out_buf).await.is_err() {
                break;
            }
        }
        let _ = write_half.flush().await;
        let _ = write_half.shutdown().await;
    });

    struct BindSlotGuard<'a> {
        shared: &'a SimShared,
        held: bool,
    }
    impl BindSlotGuard<'_> {
        fn release(&mut self) {
            if self.held {
                self.held = false;
                self.shared.release_bind();
            }
        }
    }
    impl Drop for BindSlotGuard<'_> {
        fn drop(&mut self) {
            self.release();
        }
    }

    let mut read_buf = BytesMut::with_capacity(IO_BUF_CAPACITY);
    let mut codec = SmppCodec::default();
    let mut rng = FastRng::new();
    let mut registered_receiver = false;
    let mut bound_cmd: Option<CommandId> = None;
    let mut bind_guard = BindSlotGuard {
        shared: &shared,
        held: false,
    };

    loop {
        let n = tokio::select! {
            biased;
            () = cancel.cancelled() => 0,
            res = read_half.read_buf(&mut read_buf) => res?,
        };
        if n == 0 {
            break;
        }

        loop {
            let pdu = match codec.decode(&mut read_buf) {
                Ok(Some(p)) => p,
                Ok(None) => break,
                Err(err) => {
                    warn!(%err, "smsc simulator decode error");
                    if registered_receiver {
                        shared.unregister_receiver(session_id);
                    }
                    drop(out_tx);
                    let _ = writer_handle.await;
                    return Ok(());
                }
            };

            let req_seq = pdu.header.sequence_number;
            match pdu.header.command_id {
                CommandId::BindTransmitter
                | CommandId::BindReceiver
                | CommandId::BindTransceiver => {
                    let resp_cmd = pdu
                        .header
                        .command_id
                        .response_id()
                        .unwrap_or(CommandId::BindTransceiverResp);
                    if !bind_guard.held {
                        if !shared.try_acquire_bind() {
                            shared.stats.ralybnd_count.fetch_add(1, Ordering::Relaxed);
                            let resp =
                                Pdu::bind_resp(resp_cmd, CommandStatus::EsmeRalybnd, req_seq, "");
                            let _ = out_tx.send(resp).await;
                            drop(out_tx);
                            let _ = writer_handle.await;
                            return Ok(());
                        }
                        bind_guard.held = true;
                        bound_cmd = Some(pdu.header.command_id);
                    }
                    shared.stats.binds.fetch_add(1, Ordering::Relaxed);
                    if matches!(
                        pdu.header.command_id,
                        CommandId::BindReceiver | CommandId::BindTransceiver
                    ) && !registered_receiver
                    {
                        shared.register_receiver(session_id, out_tx.clone(), Arc::clone(&seq));
                        registered_receiver = true;
                    }
                    let resp = Pdu {
                        header: PduHeader::new(resp_cmd, CommandStatus::EsmeRok, req_seq),
                        body: PduBody::BindResp(BindResp {
                            system_id: CompactString::const_new("smsg-sim"),
                            tlvs: Vec::new(),
                        }),
                    };
                    if out_tx.send(resp).await.is_err() {
                        break;
                    }
                }
                CommandId::EnquireLink => {
                    let resp = Pdu {
                        header: PduHeader::new(
                            CommandId::EnquireLinkResp,
                            CommandStatus::EsmeRok,
                            req_seq,
                        ),
                        body: PduBody::Empty,
                    };
                    if out_tx.send(resp).await.is_err() {
                        break;
                    }
                }
                CommandId::Unbind => {
                    if registered_receiver {
                        shared.unregister_receiver(session_id);
                    }
                    bind_guard.release();
                    let resp = Pdu {
                        header: PduHeader::new(
                            CommandId::UnbindResp,
                            CommandStatus::EsmeRok,
                            req_seq,
                        ),
                        body: PduBody::Empty,
                    };
                    let _ = out_tx.send(resp).await;
                    drop(out_tx);
                    let _ = writer_handle.await;
                    return Ok(());
                }
                CommandId::DeliverSmResp | CommandId::EnquireLinkResp => {
                    // Client acknowledgement; nothing to emit.
                }
                CommandId::SubmitSm => {
                    let can_submit = matches!(
                        bound_cmd,
                        Some(CommandId::BindTransmitter | CommandId::BindTransceiver)
                    );
                    if !bind_guard.held || !can_submit {
                        let resp = Pdu::submit_sm_resp(CommandStatus::EsmeRinvbndsts, req_seq, "");
                        if out_tx.send(resp).await.is_err() {
                            break;
                        }
                        continue;
                    }
                    let PduBody::SubmitSm(submit) = pdu.body else {
                        continue;
                    };
                    let prev_received = shared
                        .stats
                        .submits_received
                        .fetch_add(1, Ordering::Relaxed);

                    let cfg = &shared.config;
                    let status = if cfg.max_submits.is_some_and(|max| prev_received >= max)
                        || (cfg.throttle_rate > 0.0 && rng.next_f64() < cfg.throttle_rate)
                    {
                        CommandStatus::EsmeRthrottled
                    } else if cfg.error_rate > 0.0 && rng.next_f64() < cfg.error_rate {
                        cfg.error_status
                    } else {
                        CommandStatus::EsmeRok
                    };

                    if status != CommandStatus::EsmeRok {
                        let resp = Pdu {
                            header: PduHeader::new(CommandId::SubmitSmResp, status, req_seq),
                            body: PduBody::Empty,
                        };
                        if cfg.latency.is_zero() {
                            if out_tx.send(resp).await.is_err() {
                                break;
                            }
                        } else {
                            let tx = out_tx.clone();
                            let delay = cfg.latency;
                            tokio::spawn(async move {
                                tokio::time::sleep(delay).await;
                                let _ = tx.send(resp).await;
                            });
                        }
                        continue;
                    }

                    shared.stats.submits_ok.fetch_add(1, Ordering::Relaxed);
                    let msg_num = shared.next_msg_id.fetch_add(1, Ordering::Relaxed);
                    let (resp_id, dlr_id) = cfg.dlr_id_mode.format_pair(msg_num);

                    let submit_resp = Pdu {
                        header: PduHeader::new(
                            CommandId::SubmitSmResp,
                            CommandStatus::EsmeRok,
                            req_seq,
                        ),
                        body: PduBody::SubmitSmResp(SubmitSmResp {
                            message_id: resp_id,
                            tlvs: Vec::new(),
                        }),
                    };

                    let wants_dlr = cfg.dlr_enabled && (submit.registered_delivery & 0x03) != 0;
                    let dlr_target = if wants_dlr {
                        if registered_receiver {
                            Some((out_tx.clone(), Arc::clone(&seq)))
                        } else {
                            shared.pick_receiver()
                        }
                    } else {
                        None
                    };

                    let dlr_before_resp = dlr_target.is_some()
                        && cfg.dlr_before_resp_prob > 0.0
                        && rng.next_f64() < cfg.dlr_before_resp_prob;

                    let dlr_pdu = dlr_target.as_ref().map(|(_, dlr_seq)| {
                        let dlr_date = shared.current_dlr_date();
                        build_dlr_pdu(
                            next_seq(dlr_seq),
                            submit.source_addr,
                            submit.source_addr_ton,
                            submit.source_addr_npi,
                            submit.destination_addr,
                            submit.dest_addr_ton,
                            submit.dest_addr_npi,
                            &dlr_id,
                            &dlr_date,
                        )
                    });

                    // Fast zero-spawn path when no artificial delays are configured.
                    if cfg.latency.is_zero() && (dlr_pdu.is_none() || cfg.dlr_delay.is_zero()) {
                        if dlr_before_resp {
                            if let (Some((dlr_tx, _)), Some(dlr)) = (dlr_target, dlr_pdu) {
                                shared.stats.dlrs_sent.fetch_add(1, Ordering::Relaxed);
                                let _ = dlr_tx.send(dlr).await;
                            }
                            if out_tx.send(submit_resp).await.is_err() {
                                break;
                            }
                        } else {
                            if out_tx.send(submit_resp).await.is_err() {
                                break;
                            }
                            if let (Some((dlr_tx, _)), Some(dlr)) = (dlr_target, dlr_pdu) {
                                shared.stats.dlrs_sent.fetch_add(1, Ordering::Relaxed);
                                let _ = dlr_tx.send(dlr).await;
                            }
                        }
                    } else {
                        let resp_tx = out_tx.clone();
                        let latency = cfg.latency;
                        let dlr_delay = cfg.dlr_delay;
                        let stats = Arc::clone(&shared.stats);
                        tokio::spawn(async move {
                            if dlr_before_resp {
                                if !dlr_delay.is_zero() {
                                    tokio::time::sleep(dlr_delay).await;
                                }
                                if let (Some((dlr_tx, _)), Some(dlr)) = (dlr_target, dlr_pdu) {
                                    stats.dlrs_sent.fetch_add(1, Ordering::Relaxed);
                                    let _ = dlr_tx.send(dlr).await;
                                }
                                if !latency.is_zero() {
                                    tokio::time::sleep(latency).await;
                                }
                                let _ = resp_tx.send(submit_resp).await;
                            } else {
                                if !latency.is_zero() {
                                    tokio::time::sleep(latency).await;
                                }
                                let _ = resp_tx.send(submit_resp).await;
                                if let (Some((dlr_tx, _)), Some(dlr)) = (dlr_target, dlr_pdu) {
                                    if !dlr_delay.is_zero() {
                                        tokio::time::sleep(dlr_delay).await;
                                    }
                                    stats.dlrs_sent.fetch_add(1, Ordering::Relaxed);
                                    let _ = dlr_tx.send(dlr).await;
                                }
                            }
                        });
                    }
                }
                _ => {
                    if let Some(resp_cmd) = pdu.header.command_id.response_id() {
                        let status = if bind_guard.held {
                            CommandStatus::EsmeRok
                        } else {
                            CommandStatus::EsmeRinvbndsts
                        };
                        let resp = Pdu {
                            header: PduHeader::new(resp_cmd, status, req_seq),
                            body: PduBody::Empty,
                        };
                        let _ = out_tx.send(resp).await;
                    }
                }
            }
        }
    }

    if registered_receiver {
        shared.unregister_receiver(session_id);
    }
    drop(out_tx);
    let _ = writer_handle.await;
    Ok(())
}
