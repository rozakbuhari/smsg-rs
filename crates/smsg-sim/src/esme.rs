use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::{Bytes, BytesMut};
use compact_str::CompactString;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use smsg_core::{DlrMsgIdBase, SmppTlsConfig};
use smsg_smpp::{
    BindRequest, CommandId, CommandStatus, DeliverSmResp, Pdu, PduBody, PduHeader, SmppCodec,
    SubmitSm, build_client_tls_config, find_tlv, parse_server_name, tlv_tag,
};
use smsg_sms::{
    encode_gsm0338_unpacked, encode_text, normalize_inbound_data_coding, normalize_parsed_dlr_id,
    normalize_submit_resp_id, parse_dlr, segment_limits,
};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, mpsc};
use tokio_rustls::TlsConnector;
use tokio_util::codec::{Decoder, Encoder};
use tokio_util::sync::CancellationToken;
use tracing::warn;

const WRITE_COALESCE_BATCH: usize = 256;
const IO_BUF_CAPACITY: usize = 64 * 1024;
const MAX_SAMPLES_PER_BIND: usize = 65_536;
const MAX_INTERVAL_SAMPLES: usize = 16_384;
const INTERVAL_FLUSH_BATCH: usize = 64;
const MAX_DLR_TRACK_ENTRIES: usize = 200_000;

/// SMPP bind mode used by each simulated ESME connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EsmeBindMode {
    #[default]
    Transceiver,
    Transmitter,
}

impl EsmeBindMode {
    fn command_id(self) -> CommandId {
        match self {
            Self::Transceiver => CommandId::BindTransceiver,
            Self::Transmitter => CommandId::BindTransmitter,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Transceiver => "transceiver",
            Self::Transmitter => "transmitter",
        }
    }
}

/// Configuration for the pipelined multi-bind ESME SMPP load generator.
#[derive(Debug, Clone)]
pub struct EsmeLoadConfig {
    pub target: SocketAddr,
    pub system_id: String,
    pub password: String,
    pub system_type: String,
    /// SMPP interface version (`0x34` = v3.4, `0x50` = v5.0).
    pub interface_version: u8,
    pub bind_mode: EsmeBindMode,
    pub binds: usize,
    pub window: usize,
    /// Target submit_sm/sec across all binds (`0` = max speed).
    pub rate: u64,
    /// Maximum run duration (`Duration::ZERO` = unlimited when `max_messages` is set).
    pub duration: Duration,
    /// Optional total message cap across all binds (like Melrose Labs `sqty`).
    pub max_messages: Option<u64>,
    /// Legacy shorthand for `registered_delivery = 1` when `registered_delivery` is `None`.
    pub request_dlr: bool,
    /// Explicit SMPP `registered_delivery` byte (overrides `request_dlr` when `Some`).
    pub registered_delivery: Option<u8>,
    pub source_addr: String,
    pub source_addr_ton: u8,
    pub source_addr_npi: u8,
    /// Number of sequential addresses starting from `source_addr` (`1` = fixed address).
    pub source_addr_range: u64,
    pub dest_addr: String,
    pub dest_addr_ton: u8,
    pub dest_addr_npi: u8,
    /// Number of sequential addresses starting from `dest_addr` (`1` = fixed address).
    pub dest_addr_range: u64,
    pub service_type: String,
    pub esm_class: u8,
    pub protocol_id: u8,
    pub priority_flag: u8,
    /// Explicit SMPP `data_coding` byte (`None` = auto GSM-7 with UCS-2 fallback).
    pub data_coding: Option<u8>,
    pub schedule_delivery_time: String,
    pub validity_period: String,
    pub message: String,
    /// Optional TLS configuration for connecting to SMPP-over-TLS (`:2776`).
    pub tls: bool,
    pub tls_server_name: Option<String>,
    pub tls_ca_path: Option<String>,
    pub tls_insecure_skip_verify: bool,
    /// Interval between live telemetry ticks when an observer channel is attached.
    pub tick_interval: Duration,
    /// Post-submit grace window to keep TRX binds open while trailing `deliver_sm` DLRs arrive
    /// (`Duration::ZERO` disables waiting; exits early as soon as `dlrs_received >= total_ok`).
    pub dlr_drain_timeout: Duration,
}

impl Default for EsmeLoadConfig {
    fn default() -> Self {
        Self {
            target: SocketAddr::from(([127, 0, 0, 1], 2775)),
            system_id: "esme".to_owned(),
            password: "password".to_owned(),
            system_type: String::new(),
            interface_version: 0x34,
            bind_mode: EsmeBindMode::Transceiver,
            binds: 4,
            window: 512,
            rate: 0,
            duration: Duration::from_secs(5),
            max_messages: None,
            request_dlr: false,
            registered_delivery: None,
            source_addr: "SMSG".to_owned(),
            source_addr_ton: 0,
            source_addr_npi: 0,
            source_addr_range: 1,
            dest_addr: "628123456789".to_owned(),
            dest_addr_ton: 0,
            dest_addr_npi: 0,
            dest_addr_range: 1,
            service_type: String::new(),
            esm_class: 0,
            protocol_id: 0,
            priority_flag: 0,
            data_coding: None,
            schedule_delivery_time: String::new(),
            validity_period: String::new(),
            message: "Hello from smsg-sim".to_owned(),
            tls: false,
            tls_server_name: None,
            tls_ca_path: None,
            tls_insecure_skip_verify: false,
            tick_interval: Duration::from_secs(1),
            dlr_drain_timeout: Duration::from_secs(3),
        }
    }
}

impl EsmeLoadConfig {
    /// Effective SMPP `registered_delivery` byte.
    pub fn effective_registered_delivery(&self) -> u8 {
        self.registered_delivery
            .unwrap_or_else(|| u8::from(self.request_dlr))
    }
}

/// SMS character-set and segment estimation (mirrors Melrose Labs message counter).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageEncodingInfo {
    pub data_coding: u8,
    pub charset: String,
    pub chars: usize,
    pub encoded_bytes: usize,
    pub segments: usize,
    pub single_limit: usize,
    pub concat_limit: usize,
}

/// Estimates the effective SMPP `data_coding`, encoded size, and segment count for `text`.
pub fn inspect_message_encoding(text: &str, requested_coding: Option<u8>) -> MessageEncodingInfo {
    let (dc, charset, bytes) = match requested_coding {
        Some(dc) => {
            let encoded = encode_text(text, dc).unwrap_or_else(|_| Bytes::from(text.to_owned()));
            let label = match normalize_inbound_data_coding(dc) {
                0 => "GSM-7",
                1 => "ASCII",
                3 => "Latin-1",
                8 => "UCS-2",
                2 | 4 => "Binary",
                _ => "Custom",
            };
            (dc, label, encoded)
        }
        None => match encode_gsm0338_unpacked(text, false) {
            Ok(gsm7) => (0u8, "GSM-7", Bytes::from(gsm7)),
            Err(_) => {
                let ucs2 = encode_text(text, 8).unwrap_or_else(|_| Bytes::from(text.to_owned()));
                (8u8, "UCS-2", ucs2)
            }
        },
    };
    let (single_limit, concat_limit) = segment_limits(dc);
    let unit_len = bytes.len();
    let segments = if unit_len == 0 || unit_len <= single_limit {
        1
    } else {
        unit_len.div_ceil(concat_limit.max(1))
    };
    MessageEncodingInfo {
        data_coding: dc,
        charset: charset.to_owned(),
        chars: text.chars().count(),
        encoded_bytes: bytes.len(),
        segments,
        single_limit,
        concat_limit,
    }
}

/// Periodic live snapshot emitted during a running load test.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EsmeTickSnapshot {
    pub ts_ms: u64,
    pub elapsed_secs: f64,
    pub active_binds: usize,
    pub target_binds: usize,
    pub target_tps: u64,
    pub total_sent: u64,
    pub total_ok: u64,
    pub total_err: u64,
    pub dlrs_received: u64,
    pub in_flight: u64,
    pub submit_tps: f64,
    pub ok_tps: f64,
    pub err_tps: f64,
    pub dlr_tps: f64,
    pub latency_avg_ms: f64,
    pub latency_p50_ms: f64,
    pub latency_p95_ms: f64,
    pub latency_p99_ms: f64,
    pub latency_max_ms: f64,
    pub status_counts: BTreeMap<String, u64>,
}

/// Real-time events emitted by [`run_esme_load_with_observer`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EsmeStreamEvent {
    Log {
        ts_ms: u64,
        level: String,
        message: String,
    },
    Tick(EsmeTickSnapshot),
    Completed(EsmeLoadReport),
    Failed {
        ts_ms: u64,
        error: String,
    },
}

/// Summary metrics produced by [`run_esme_load`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EsmeLoadReport {
    pub total_sent: u64,
    pub total_ok: u64,
    pub total_err: u64,
    pub dlrs_received: u64,
    pub elapsed_secs: f64,
    pub throughput_mps: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub avg_ms: f64,
    pub min_ms: f64,
    pub max_ms: f64,
    pub status_counts: BTreeMap<String, u64>,
    pub dlr_p50_ms: Option<f64>,
    pub dlr_p95_ms: Option<f64>,
    pub dlr_p99_ms: Option<f64>,
    pub binds_connected: usize,
    pub binds_failed: usize,
    pub aborted: bool,
}

#[derive(Debug, Error)]
pub enum EsmeLoadError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("SMPP codec error: {0}")]
    Codec(#[from] smsg_smpp::CodecError),
    #[error("TLS error: {0}")]
    Tls(String),
    #[error("bind failed with status {0}")]
    BindFailed(CommandStatus),
    #[error("connection closed during bind handshake")]
    BindClosed,
    #[error("worker task failed: {0}")]
    Join(String),
}

/// Pre-parsed source/destination address generator supporting numeric ranges.
#[derive(Debug, Clone)]
enum AddressGenerator {
    Static(CompactString),
    NumericSuffix {
        prefix: CompactString,
        base: u64,
        width: usize,
        range: u64,
    },
    Appended {
        prefix: CompactString,
        range: u64,
    },
}

impl AddressGenerator {
    fn new(addr: &str, range: u64) -> Self {
        if range <= 1 {
            return Self::Static(CompactString::from(addr));
        }
        let bytes = addr.as_bytes();
        let mut digit_start = bytes.len();
        while digit_start > 0 && bytes[digit_start - 1].is_ascii_digit() {
            digit_start -= 1;
        }
        let digit_len = bytes.len() - digit_start;
        if digit_len > 0 {
            // Keep at most 18 trailing digits so u64 parsing + range addition never overflows.
            let take = digit_len.min(18);
            let split = bytes.len() - take;
            if let Ok(base) = addr[split..].parse::<u64>() {
                return Self::NumericSuffix {
                    prefix: CompactString::from(&addr[..split]),
                    base,
                    width: take,
                    range,
                };
            }
        }
        Self::Appended {
            prefix: CompactString::from(addr),
            range,
        }
    }

    fn next(&self, idx: u64) -> CompactString {
        match self {
            Self::Static(s) => s.clone(),
            Self::NumericSuffix {
                prefix,
                base,
                width,
                range,
            } => {
                let offset = idx % *range;
                let value = base.wrapping_add(offset);
                if prefix.is_empty() {
                    CompactString::from(format!("{value:0width$}"))
                } else {
                    CompactString::from(format!("{prefix}{value:0width$}"))
                }
            }
            Self::Appended { prefix, range } => {
                let offset = idx % *range;
                CompactString::from(format!("{prefix}{offset}"))
            }
        }
    }
}

struct SharedRunState {
    active_binds: AtomicUsize,
    submitting_binds: AtomicUsize,
    binds_connected: AtomicUsize,
    binds_failed: AtomicUsize,
    sent: AtomicU64,
    ok: AtomicU64,
    err: AtomicU64,
    dlrs: AtomicU64,
    in_flight: AtomicU64,
    addr_counter: AtomicU64,
    submit_done_elapsed_us: AtomicU64,
    dlr_drain_logged: AtomicBool,
    remaining_quota: Option<AtomicU64>,
    err_status_counts: Mutex<BTreeMap<u32, u64>>,
    interval_latencies_us: Mutex<Vec<u64>>,
    dlr_tracker: Option<Arc<scc::HashMap<CompactString, u64>>>,
    dlr_latencies_us: Mutex<Vec<u64>>,
    collect_interval_latencies: bool,
}

impl SharedRunState {
    fn new(
        binds: usize,
        max_messages: Option<u64>,
        track_dlr_latency: bool,
        collect_interval_latencies: bool,
    ) -> Self {
        Self {
            active_binds: AtomicUsize::new(0),
            submitting_binds: AtomicUsize::new(binds),
            binds_connected: AtomicUsize::new(0),
            binds_failed: AtomicUsize::new(0),
            sent: AtomicU64::new(0),
            ok: AtomicU64::new(0),
            err: AtomicU64::new(0),
            dlrs: AtomicU64::new(0),
            in_flight: AtomicU64::new(0),
            addr_counter: AtomicU64::new(0),
            submit_done_elapsed_us: AtomicU64::new(0),
            dlr_drain_logged: AtomicBool::new(false),
            remaining_quota: max_messages.map(AtomicU64::new),
            err_status_counts: Mutex::new(BTreeMap::new()),
            interval_latencies_us: Mutex::new(Vec::new()),
            dlr_tracker: track_dlr_latency.then(|| Arc::new(scc::HashMap::new())),
            dlr_latencies_us: Mutex::new(Vec::new()),
            collect_interval_latencies,
        }
    }

    fn finish_submitting_bind(&self, epoch: Instant) {
        if self.submitting_binds.fetch_sub(1, Ordering::AcqRel) == 1 {
            let elapsed_us = (epoch.elapsed().as_micros() as u64).max(1);
            self.submit_done_elapsed_us
                .store(elapsed_us, Ordering::Release);
        }
    }

    fn try_claim_quota(&self) -> bool {
        let Some(rem) = &self.remaining_quota else {
            return true;
        };
        rem.try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
            if cur == 0 { None } else { Some(cur - 1) }
        })
        .is_ok()
    }

    fn record_error_status(&self, status: CommandStatus) {
        let mut map = self.err_status_counts.lock();
        *map.entry(status.as_u32()).or_insert(0) += 1;
    }

    fn snapshot_status_counts(&self) -> BTreeMap<String, u64> {
        let mut out = BTreeMap::new();
        let ok = self.ok.load(Ordering::Relaxed);
        if ok > 0 {
            out.insert(CommandStatus::EsmeRok.to_string(), ok);
        }
        let errs = self.err_status_counts.lock();
        for (&code, &count) in errs.iter() {
            if count > 0 {
                out.insert(CommandStatus::from_u32(code).to_string(), count);
            }
        }
        out
    }

    fn push_interval_latencies(&self, batch: &[u64]) {
        if !self.collect_interval_latencies || batch.is_empty() {
            return;
        }
        let mut buf = self.interval_latencies_us.lock();
        let avail = MAX_INTERVAL_SAMPLES.saturating_sub(buf.len());
        if avail > 0 {
            let take = batch.len().min(avail);
            buf.extend_from_slice(&batch[..take]);
        }
    }

    fn record_dlr_latency(&self, lat_us: u64) {
        let mut buf = self.dlr_latencies_us.lock();
        if buf.len() < MAX_SAMPLES_PER_BIND {
            buf.push(lat_us);
        }
    }
}

struct SubmitPhaseGuard<'a> {
    shared: &'a SharedRunState,
    epoch: Instant,
    finished: bool,
}

impl<'a> SubmitPhaseGuard<'a> {
    fn new(shared: &'a SharedRunState, epoch: Instant) -> Self {
        Self {
            shared,
            epoch,
            finished: false,
        }
    }

    fn finish(&mut self) {
        if !self.finished {
            self.finished = true;
            self.shared.finish_submitting_bind(self.epoch);
        }
    }
}

impl Drop for SubmitPhaseGuard<'_> {
    fn drop(&mut self) {
        self.finish();
    }
}

struct BindStats {
    sent: u64,
    ok: u64,
    err: u64,
    dlrs: u64,
    latencies_us: Vec<u64>,
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn emit_log(tx: &Option<mpsc::Sender<EsmeStreamEvent>>, level: &str, message: impl Into<String>) {
    if let Some(tx) = tx {
        let _ = tx.try_send(EsmeStreamEvent::Log {
            ts_ms: now_unix_ms(),
            level: level.to_owned(),
            message: message.into(),
        });
    }
}

/// Runs a high-throughput pipelined multi-bind ESME SMPP load test against `config.target`.
pub async fn run_esme_load(config: EsmeLoadConfig) -> Result<EsmeLoadReport, EsmeLoadError> {
    run_esme_load_with_observer(config, CancellationToken::new(), None).await
}

/// Runs a pipelined multi-bind ESME SMPP load test with live cancellation and streaming telemetry.
pub async fn run_esme_load_with_observer(
    config: EsmeLoadConfig,
    cancel: CancellationToken,
    observer: Option<mpsc::Sender<EsmeStreamEvent>>,
) -> Result<EsmeLoadReport, EsmeLoadError> {
    let binds = config.binds.max(1);
    let start = Instant::now();
    let deadline = if config.duration.is_zero() && config.max_messages.is_some() {
        // Effectively unbounded duration when capped purely by message count.
        start + Duration::from_secs(86_400)
    } else {
        let dur = if config.duration.is_zero() {
            Duration::from_secs(5)
        } else {
            config.duration
        };
        start + dur
    };

    let tls_connector = if config.tls {
        let tls_cfg = SmppTlsConfig {
            enabled: true,
            ca_path: config.tls_ca_path.clone(),
            cert_path: None,
            key_path: None,
            danger_accept_invalid_certs: config.tls_insecure_skip_verify,
        };
        let client_cfg =
            build_client_tls_config(&tls_cfg).map_err(|e| EsmeLoadError::Tls(e.to_string()))?;
        let server_name_str = config
            .tls_server_name
            .clone()
            .unwrap_or_else(|| config.target.ip().to_string());
        let server_name =
            parse_server_name(&server_name_str).map_err(|e| EsmeLoadError::Tls(e.to_string()))?;
        Some((TlsConnector::from(client_cfg), server_name))
    } else {
        None
    };

    let registered_delivery = config.effective_registered_delivery();
    let shared = Arc::new(SharedRunState::new(
        binds,
        config.max_messages,
        registered_delivery != 0,
        observer.is_some(),
    ));

    emit_log(
        &observer,
        "info",
        format!(
            "Starting load test -> {} ({} bind(s), mode={}, window={}, target_tps={}, max_msgs={})",
            config.target,
            binds,
            config.bind_mode.as_str(),
            config.window.max(1),
            if config.rate == 0 {
                "uncapped".to_owned()
            } else {
                config.rate.to_string()
            },
            config
                .max_messages
                .map(|m| m.to_string())
                .unwrap_or_else(|| "unlimited".to_owned()),
        ),
    );

    // Spawn periodic 1-second telemetry ticker when an observer is attached.
    let ticker_cancel = CancellationToken::new();
    let ticker_handle = observer.as_ref().map(|obs| {
        let obs = obs.clone();
        let shared = Arc::clone(&shared);
        let stop = ticker_cancel.clone();
        let tick_interval = config.tick_interval.max(Duration::from_millis(200));
        let target_tps = config.rate;
        tokio::spawn(async move {
            let mut prev_sent = 0u64;
            let mut prev_ok = 0u64;
            let mut prev_err = 0u64;
            let mut prev_dlrs = 0u64;
            let mut prev_at = start;
            let mut ticker = tokio::time::interval(tick_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // Skip immediate t=0 tick.
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = stop.cancelled() => break,
                    _ = ticker.tick() => {
                        let now = Instant::now();
                        let dt = now.duration_since(prev_at).as_secs_f64().max(1e-6);
                        prev_at = now;

                        let cur_sent = shared.sent.load(Ordering::Relaxed);
                        let cur_ok = shared.ok.load(Ordering::Relaxed);
                        let cur_err = shared.err.load(Ordering::Relaxed);
                        let cur_dlrs = shared.dlrs.load(Ordering::Relaxed);

                        let d_sent = cur_sent.saturating_sub(prev_sent);
                        let d_ok = cur_ok.saturating_sub(prev_ok);
                        let d_err = cur_err.saturating_sub(prev_err);
                        let d_dlrs = cur_dlrs.saturating_sub(prev_dlrs);
                        prev_sent = cur_sent;
                        prev_ok = cur_ok;
                        prev_err = cur_err;
                        prev_dlrs = cur_dlrs;

                        let mut samples = {
                            let mut guard = shared.interval_latencies_us.lock();
                            std::mem::take(&mut *guard)
                        };
                        let stats = compute_latency_stats_ms(&mut samples);

                        let snap = EsmeTickSnapshot {
                            ts_ms: now_unix_ms(),
                            elapsed_secs: now.duration_since(start).as_secs_f64(),
                            active_binds: shared.active_binds.load(Ordering::Relaxed),
                            target_binds: binds,
                            target_tps,
                            total_sent: cur_sent,
                            total_ok: cur_ok,
                            total_err: cur_err,
                            dlrs_received: cur_dlrs,
                            in_flight: shared.in_flight.load(Ordering::Relaxed),
                            submit_tps: (d_sent as f64) / dt,
                            ok_tps: (d_ok as f64) / dt,
                            err_tps: (d_err as f64) / dt,
                            dlr_tps: (d_dlrs as f64) / dt,
                            latency_avg_ms: stats.avg,
                            latency_p50_ms: stats.p50,
                            latency_p95_ms: stats.p95,
                            latency_p99_ms: stats.p99,
                            latency_max_ms: stats.max,
                            status_counts: shared.snapshot_status_counts(),
                        };
                        let _ = obs.try_send(EsmeStreamEvent::Tick(snap));
                    }
                }
            }
        })
    });

    let base_rate = config.rate / (binds as u64);
    let rem_rate = config.rate % (binds as u64);

    let mut handles = Vec::with_capacity(binds);
    for idx in 0..binds {
        let bind_rate = if config.rate == 0 {
            0
        } else {
            base_rate + u64::from((idx as u64) < rem_rate)
        };
        let cfg = config.clone();
        let shared = Arc::clone(&shared);
        let cancel = cancel.clone();
        let observer = observer.clone();
        let tls = tls_connector.clone();
        handles.push(tokio::spawn(async move {
            run_single_bind(
                idx, cfg, bind_rate, start, deadline, shared, cancel, observer, tls,
            )
            .await
        }));
    }

    let mut total_sent = 0u64;
    let mut total_ok = 0u64;
    let mut total_err = 0u64;
    let mut dlrs_received = 0u64;
    let mut all_latencies_us = Vec::new();
    let mut first_error: Option<EsmeLoadError> = None;

    for handle in handles {
        match handle.await {
            Ok(Ok(bind_stats)) => {
                total_sent += bind_stats.sent;
                total_ok += bind_stats.ok;
                total_err += bind_stats.err;
                dlrs_received += bind_stats.dlrs;
                all_latencies_us.extend_from_slice(&bind_stats.latencies_us);
            }
            Ok(Err(err)) => {
                if first_error.is_none() {
                    first_error = Some(err);
                }
            }
            Err(join_err) => {
                if first_error.is_none() {
                    first_error = Some(EsmeLoadError::Join(join_err.to_string()));
                }
            }
        }
    }

    ticker_cancel.cancel();
    if let Some(th) = ticker_handle {
        let _ = th.await;
    }

    let binds_connected = shared.binds_connected.load(Ordering::Relaxed);
    let binds_failed = shared.binds_failed.load(Ordering::Relaxed);

    if binds_connected == 0
        && let Some(err) = first_error
    {
        if let Some(obs) = &observer {
            let _ = obs
                .send(EsmeStreamEvent::Failed {
                    ts_ms: now_unix_ms(),
                    error: err.to_string(),
                })
                .await;
        }
        return Err(err);
    }

    let submit_done_us = shared.submit_done_elapsed_us.load(Ordering::Acquire);
    let elapsed_secs = if submit_done_us > 0 {
        (submit_done_us as f64) / 1_000_000.0
    } else {
        start.elapsed().as_secs_f64().max(1e-9)
    };
    let throughput_mps = (total_ok as f64) / elapsed_secs;
    let lat = compute_latency_stats_ms(&mut all_latencies_us);

    let (dlr_p50_ms, dlr_p95_ms, dlr_p99_ms) = {
        let mut dlr_samples = std::mem::take(&mut *shared.dlr_latencies_us.lock());
        if dlr_samples.is_empty() {
            (None, None, None)
        } else {
            let d = compute_latency_stats_ms(&mut dlr_samples);
            (Some(d.p50), Some(d.p95), Some(d.p99))
        }
    };

    let report = EsmeLoadReport {
        total_sent,
        total_ok,
        total_err,
        dlrs_received,
        elapsed_secs,
        throughput_mps,
        p50_ms: lat.p50,
        p95_ms: lat.p95,
        p99_ms: lat.p99,
        avg_ms: lat.avg,
        min_ms: lat.min,
        max_ms: lat.max,
        status_counts: shared.snapshot_status_counts(),
        dlr_p50_ms,
        dlr_p95_ms,
        dlr_p99_ms,
        binds_connected,
        binds_failed,
        aborted: cancel.is_cancelled(),
    };

    emit_log(
        &observer,
        if report.aborted { "warn" } else { "info" },
        format!(
            "Test {}: sent={}, ok={}, err={}, dlrs={}, throughput={:.1} msg/s, p50={:.2}ms p95={:.2}ms p99={:.2}ms",
            if report.aborted {
                "aborted"
            } else {
                "completed"
            },
            report.total_sent,
            report.total_ok,
            report.total_err,
            report.dlrs_received,
            report.throughput_mps,
            report.p50_ms,
            report.p95_ms,
            report.p99_ms,
        ),
    );

    if let Some(obs) = &observer {
        let _ = obs.send(EsmeStreamEvent::Completed(report.clone())).await;
    }

    Ok(report)
}

#[allow(clippy::too_many_arguments)]
async fn run_single_bind(
    bind_idx: usize,
    config: EsmeLoadConfig,
    bind_rate: u64,
    epoch: Instant,
    deadline: Instant,
    shared: Arc<SharedRunState>,
    cancel: CancellationToken,
    observer: Option<mpsc::Sender<EsmeStreamEvent>>,
    tls: Option<(
        TlsConnector,
        tokio_rustls::rustls::pki_types::ServerName<'static>,
    )>,
) -> Result<BindStats, EsmeLoadError> {
    let mut submit_guard = SubmitPhaseGuard::new(&shared, epoch);
    let tcp = match TcpStream::connect(config.target).await {
        Ok(s) => s,
        Err(err) => {
            shared.binds_failed.fetch_add(1, Ordering::Relaxed);
            emit_log(
                &observer,
                "error",
                format!("Bind #{bind_idx}: TCP connect failed: {err}"),
            );
            return Err(EsmeLoadError::Io(err));
        }
    };
    let _ = tcp.set_nodelay(true);

    if let Some((connector, server_name)) = tls {
        let tls_stream = match connector.connect(server_name, tcp).await {
            Ok(s) => s,
            Err(err) => {
                shared.binds_failed.fetch_add(1, Ordering::Relaxed);
                emit_log(
                    &observer,
                    "error",
                    format!("Bind #{bind_idx}: TLS handshake failed: {err}"),
                );
                return Err(EsmeLoadError::Tls(err.to_string()));
            }
        };
        let (read_half, write_half) = tokio::io::split(tls_stream);
        run_bind_session(
            bind_idx,
            read_half,
            write_half,
            config,
            bind_rate,
            epoch,
            deadline,
            shared.clone(),
            &mut submit_guard,
            cancel,
            observer,
        )
        .await
    } else {
        let (read_half, write_half) = tcp.into_split();
        run_bind_session(
            bind_idx,
            read_half,
            write_half,
            config,
            bind_rate,
            epoch,
            deadline,
            shared.clone(),
            &mut submit_guard,
            cancel,
            observer,
        )
        .await
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_bind_session<R, W>(
    bind_idx: usize,
    mut read_half: R,
    mut write_half: W,
    config: EsmeLoadConfig,
    bind_rate: u64,
    epoch: Instant,
    deadline: Instant,
    shared: Arc<SharedRunState>,
    submit_guard: &mut SubmitPhaseGuard<'_>,
    cancel: CancellationToken,
    observer: Option<mpsc::Sender<EsmeStreamEvent>>,
) -> Result<BindStats, EsmeLoadError>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    // Synchronous bind handshake on sequence 1.
    let mut codec = SmppCodec::default();
    let bind_pdu = Pdu {
        header: PduHeader::new(config.bind_mode.command_id(), CommandStatus::EsmeRok, 1),
        body: PduBody::BindRequest(BindRequest {
            system_id: CompactString::from(config.system_id.as_str()),
            password: CompactString::from(config.password.as_str()),
            system_type: CompactString::from(config.system_type.as_str()),
            interface_version: config.interface_version,
            ..Default::default()
        }),
    };
    let mut buf = BytesMut::with_capacity(256);
    codec.encode(&bind_pdu, &mut buf)?;
    if let Err(err) = write_half.write_all(&buf).await {
        shared.binds_failed.fetch_add(1, Ordering::Relaxed);
        emit_log(
            &observer,
            "error",
            format!("Bind #{bind_idx}: write bind failed: {err}"),
        );
        return Err(EsmeLoadError::Io(err));
    }

    let mut read_buf = BytesMut::with_capacity(IO_BUF_CAPACITY);
    let peer_system_id = loop {
        if let Some(pdu) = codec.decode(&mut read_buf)?
            && pdu.header.command_id.is_bind_response()
        {
            if pdu.header.command_status != CommandStatus::EsmeRok {
                shared.binds_failed.fetch_add(1, Ordering::Relaxed);
                emit_log(
                    &observer,
                    "error",
                    format!(
                        "Bind #{bind_idx}: bind rejected ({})",
                        pdu.header.command_status
                    ),
                );
                return Err(EsmeLoadError::BindFailed(pdu.header.command_status));
            }
            let sys = match pdu.body {
                PduBody::BindResp(br) => br.system_id,
                _ => CompactString::default(),
            };
            break sys;
        }
        let n = read_half.read_buf(&mut read_buf).await?;
        if n == 0 {
            shared.binds_failed.fetch_add(1, Ordering::Relaxed);
            emit_log(
                &observer,
                "error",
                format!("Bind #{bind_idx}: closed during bind handshake"),
            );
            return Err(EsmeLoadError::BindClosed);
        }
    };

    shared.binds_connected.fetch_add(1, Ordering::Relaxed);
    shared.active_binds.fetch_add(1, Ordering::Relaxed);
    emit_log(
        &observer,
        "info",
        format!(
            "Bind #{bind_idx}: bound {} to '{}' (v0x{:02x})",
            config.bind_mode.as_str(),
            if peer_system_id.is_empty() {
                "smsc"
            } else {
                peer_system_id.as_str()
            },
            config.interface_version
        ),
    );

    let window = config.window.max(1);
    let ring_size = (window * 4).max(64).next_power_of_two();
    let ring_mask = ring_size - 1;
    let send_ts_ring: Arc<Vec<AtomicU64>> =
        Arc::new((0..ring_size).map(|_| AtomicU64::new(0)).collect());

    let permits = Arc::new(Semaphore::new(window));
    let chan_cap = window.saturating_mul(4).max(4096);
    let (out_tx, mut out_rx) = mpsc::channel::<Pdu>(chan_cap);

    // Coalescing writer task.
    let writer_handle = tokio::spawn(async move {
        let mut batch = Vec::with_capacity(WRITE_COALESCE_BATCH);
        let mut out_buf = BytesMut::with_capacity(IO_BUF_CAPACITY);
        let mut wcodec = SmppCodec::default();
        while out_rx.recv_many(&mut batch, WRITE_COALESCE_BATCH).await > 0 {
            out_buf.clear();
            for pdu in batch.drain(..) {
                if wcodec.encode(&pdu, &mut out_buf).is_err() {
                    return;
                }
            }
            if !out_buf.is_empty() && write_half.write_all(&out_buf).await.is_err() {
                break;
            }
        }
    });

    // Reader task: processes submit_sm_resp, deliver_sm (DLRs), and enquire_link.
    let reader_permits = Arc::clone(&permits);
    let reader_ring = Arc::clone(&send_ts_ring);
    let reader_out_tx = out_tx.clone();
    let reader_shared = Arc::clone(&shared);
    let reader_handle = tokio::spawn(async move {
        let mut ok = 0u64;
        let mut err = 0u64;
        let mut dlrs = 0u64;
        let mut latencies_us = Vec::with_capacity(MAX_SAMPLES_PER_BIND.min(4096));
        let mut interval_batch = Vec::with_capacity(INTERVAL_FLUSH_BATCH);
        let mut sample_cursor = 0usize;
        let mut rcodec = SmppCodec::default();

        loop {
            loop {
                let pdu = match rcodec.decode(&mut read_buf) {
                    Ok(Some(pdu)) => pdu,
                    Ok(None) => break,
                    Err(codec_err) => {
                        warn!(error = %codec_err, "esme loadgen decode error; terminating bind reader");
                        reader_shared.push_interval_latencies(&interval_batch);
                        return (ok, err, dlrs, latencies_us);
                    }
                };
                match pdu.header.command_id {
                    CommandId::SubmitSmResp => {
                        let slot = (pdu.header.sequence_number as usize) & ring_mask;
                        let sent_us = reader_ring[slot].load(Ordering::Relaxed);
                        let now_us = epoch.elapsed().as_micros() as u64;
                        let lat_us = now_us.saturating_sub(sent_us);

                        if latencies_us.len() < MAX_SAMPLES_PER_BIND {
                            latencies_us.push(lat_us);
                        } else {
                            latencies_us[sample_cursor & (MAX_SAMPLES_PER_BIND - 1)] = lat_us;
                            sample_cursor = sample_cursor.wrapping_add(1);
                        }

                        if reader_shared.collect_interval_latencies {
                            interval_batch.push(lat_us);
                            if interval_batch.len() >= INTERVAL_FLUSH_BATCH {
                                reader_shared.push_interval_latencies(&interval_batch);
                                interval_batch.clear();
                            }
                        }

                        if pdu.header.command_status == CommandStatus::EsmeRok {
                            ok += 1;
                            reader_shared.ok.fetch_add(1, Ordering::Relaxed);
                            if let Some(tracker) = &reader_shared.dlr_tracker
                                && let PduBody::SubmitSmResp(resp) = &pdu.body
                                && !resp.message_id.is_empty()
                                && tracker.len() < MAX_DLR_TRACK_ENTRIES
                            {
                                let key =
                                    normalize_submit_resp_id(&resp.message_id, DlrMsgIdBase::Same);
                                tracker.upsert_async(key, sent_us).await;
                            }
                        } else {
                            err += 1;
                            reader_shared.err.fetch_add(1, Ordering::Relaxed);
                            reader_shared.record_error_status(pdu.header.command_status);
                        }
                        reader_shared
                            .in_flight
                            .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                                Some(v.saturating_sub(1))
                            })
                            .ok();
                        reader_permits.add_permits(1);
                    }
                    CommandId::DeliverSm => {
                        if let PduBody::DeliverSm(deliver) = &pdu.body
                            && deliver.is_delivery_receipt()
                        {
                            dlrs += 1;
                            reader_shared.dlrs.fetch_add(1, Ordering::Relaxed);
                            if let Some(tracker) = &reader_shared.dlr_tracker {
                                let msg_payload = find_tlv(&deliver.tlvs, tlv_tag::MESSAGE_PAYLOAD)
                                    .map(|t| t.value.as_ref());
                                let receipted_id =
                                    find_tlv(&deliver.tlvs, tlv_tag::RECEIPTED_MESSAGE_ID)
                                        .map(|t| t.as_c_str_lossy());
                                let msg_state = find_tlv(&deliver.tlvs, tlv_tag::MESSAGE_STATE)
                                    .and_then(|t| t.as_u8());
                                if let Some(parsed) = parse_dlr(
                                    &deliver.short_message,
                                    msg_payload,
                                    receipted_id.as_deref(),
                                    msg_state,
                                ) {
                                    let key = normalize_parsed_dlr_id(&parsed, DlrMsgIdBase::Same);
                                    if let Some((_, sent_us)) = tracker.remove_async(&key).await {
                                        let now_us = epoch.elapsed().as_micros() as u64;
                                        reader_shared
                                            .record_dlr_latency(now_us.saturating_sub(sent_us));
                                    }
                                }
                            }
                        }
                        let resp = Pdu {
                            header: PduHeader::new(
                                CommandId::DeliverSmResp,
                                CommandStatus::EsmeRok,
                                pdu.header.sequence_number,
                            ),
                            body: PduBody::DeliverSmResp(DeliverSmResp::default()),
                        };
                        let _ = reader_out_tx.try_send(resp);
                    }
                    CommandId::EnquireLink => {
                        let resp = Pdu {
                            header: PduHeader::new(
                                CommandId::EnquireLinkResp,
                                CommandStatus::EsmeRok,
                                pdu.header.sequence_number,
                            ),
                            body: PduBody::Empty,
                        };
                        let _ = reader_out_tx.try_send(resp);
                    }
                    CommandId::UnbindResp => {
                        reader_shared.push_interval_latencies(&interval_batch);
                        return (ok, err, dlrs, latencies_us);
                    }
                    _ => {}
                }
            }

            if !interval_batch.is_empty() {
                reader_shared.push_interval_latencies(&interval_batch);
                interval_batch.clear();
            }

            match read_half.read_buf(&mut read_buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
        reader_shared.push_interval_latencies(&interval_batch);
        (ok, err, dlrs, latencies_us)
    });

    // Sender loop.
    let src_gen = AddressGenerator::new(&config.source_addr, config.source_addr_range);
    let dst_gen = AddressGenerator::new(&config.dest_addr, config.dest_addr_range);
    let service_type = CompactString::from(config.service_type.as_str());
    let schedule_delivery_time = CompactString::from(config.schedule_delivery_time.as_str());
    let validity_period = CompactString::from(config.validity_period.as_str());
    let (data_coding, short_message) = match config.data_coding {
        Some(dc) => (
            dc,
            encode_text(&config.message, dc)
                .unwrap_or_else(|_| Bytes::from(config.message.clone())),
        ),
        None => match encode_gsm0338_unpacked(&config.message, false) {
            Ok(gsm7) => (0u8, Bytes::from(gsm7)),
            Err(_) => (
                8u8,
                encode_text(&config.message, 8)
                    .unwrap_or_else(|_| Bytes::from(config.message.clone())),
            ),
        },
    };
    let registered_delivery = config.effective_registered_delivery();

    let mut seq: u32 = 2;
    let mut sent = 0u64;
    let send_start = Instant::now();

    while !cancel.is_cancelled() && Instant::now() < deadline {
        if bind_rate > 0 {
            let expected_elapsed_ns = (sent as u128) * 1_000_000_000u128 / (bind_rate as u128);
            let actual_elapsed_ns = send_start.elapsed().as_nanos();
            if expected_elapsed_ns > actual_elapsed_ns {
                let wait = Duration::from_nanos((expected_elapsed_ns - actual_elapsed_ns) as u64);
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = tokio::time::sleep(wait.min(remaining)) => {}
                }
                if cancel.is_cancelled() || Instant::now() >= deadline {
                    break;
                }
            }
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let permit = tokio::select! {
            _ = cancel.cancelled() => break,
            res = tokio::time::timeout(remaining, permits.acquire()) => match res {
                Ok(Ok(p)) => p,
                _ => break,
            }
        };

        if !shared.try_claim_quota() {
            drop(permit);
            break;
        }
        permit.forget();

        let cur_seq = seq;
        seq = if seq >= 0x7FFF_FFFF { 2 } else { seq + 1 };

        let slot = (cur_seq as usize) & ring_mask;
        send_ts_ring[slot].store(epoch.elapsed().as_micros() as u64, Ordering::Relaxed);

        let idx = shared.addr_counter.fetch_add(1, Ordering::Relaxed);
        let pdu = Pdu {
            header: PduHeader::new(CommandId::SubmitSm, CommandStatus::EsmeRok, cur_seq),
            body: PduBody::SubmitSm(Box::new(SubmitSm {
                service_type: service_type.clone(),
                source_addr_ton: config.source_addr_ton,
                source_addr_npi: config.source_addr_npi,
                source_addr: src_gen.next(idx),
                dest_addr_ton: config.dest_addr_ton,
                dest_addr_npi: config.dest_addr_npi,
                destination_addr: dst_gen.next(idx),
                esm_class: config.esm_class,
                protocol_id: config.protocol_id,
                priority_flag: config.priority_flag,
                schedule_delivery_time: schedule_delivery_time.clone(),
                validity_period: validity_period.clone(),
                registered_delivery,
                data_coding,
                short_message: short_message.clone(),
                ..Default::default()
            })),
        };

        if out_tx.send(pdu).await.is_err() {
            break;
        }
        sent += 1;
        shared.sent.fetch_add(1, Ordering::Relaxed);
        shared.in_flight.fetch_add(1, Ordering::Relaxed);
    }

    // Drain in-flight responses for up to 2s (1s if aborted) so ok + err matches sent cleanly.
    let drain_window = if cancel.is_cancelled() {
        Duration::from_secs(1)
    } else {
        Duration::from_secs(2)
    };
    let drain_deadline = Instant::now() + drain_window;
    while permits.available_permits() < window && Instant::now() < drain_deadline {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    // Signal that this bind finished submitting & draining submit_sm_resp.
    submit_guard.finish();

    // Keep TRX binds open briefly so trailing deliver_sm DLRs from the SMSC can arrive
    // before we send Unbind (eliminates spurious "no bound RX/TRX session" server warnings).
    if registered_delivery != 0
        && config.bind_mode == EsmeBindMode::Transceiver
        && !config.dlr_drain_timeout.is_zero()
        && !cancel.is_cancelled()
    {
        let dlr_deadline = Instant::now() + config.dlr_drain_timeout;
        loop {
            if cancel.is_cancelled() || Instant::now() >= dlr_deadline {
                break;
            }
            if shared.submitting_binds.load(Ordering::Acquire) == 0 {
                let ok_now = shared.ok.load(Ordering::Relaxed);
                let dlrs_now = shared.dlrs.load(Ordering::Relaxed);
                if dlrs_now >= ok_now {
                    break;
                }
                if !shared.dlr_drain_logged.swap(true, Ordering::Relaxed) {
                    let pending = ok_now.saturating_sub(dlrs_now);
                    emit_log(
                        &observer,
                        "info",
                        format!(
                            "Submits complete; waiting up to {:.1}s for {pending} trailing DLR(s)...",
                            config.dlr_drain_timeout.as_secs_f64()
                        ),
                    );
                }
            }
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = tokio::time::sleep(Duration::from_millis(10)) => {}
            }
        }
    }

    // Graceful unbind so reader terminates cleanly.
    let unbind = Pdu {
        header: PduHeader::new(CommandId::Unbind, CommandStatus::EsmeRok, seq),
        body: PduBody::Empty,
    };
    let _ = out_tx.send(unbind).await;
    drop(out_tx);

    let (ok, err, dlrs, latencies_us) =
        match tokio::time::timeout(Duration::from_secs(2), reader_handle).await {
            Ok(Ok(res)) => res,
            _ => (0, 0, 0, Vec::new()),
        };
    let _ = writer_handle.await;

    shared
        .active_binds
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
            Some(v.saturating_sub(1))
        })
        .ok();
    emit_log(&observer, "info", format!("Bind #{bind_idx}: unbound"));

    Ok(BindStats {
        sent,
        ok,
        err,
        dlrs,
        latencies_us,
    })
}

struct LatencyStatsMs {
    avg: f64,
    min: f64,
    p50: f64,
    p95: f64,
    p99: f64,
    max: f64,
}

fn compute_latency_stats_ms(samples_us: &mut [u64]) -> LatencyStatsMs {
    if samples_us.is_empty() {
        return LatencyStatsMs {
            avg: 0.0,
            min: 0.0,
            p50: 0.0,
            p95: 0.0,
            p99: 0.0,
            max: 0.0,
        };
    }
    samples_us.sort_unstable();
    let len = samples_us.len();
    let sum: u128 = samples_us.iter().map(|&v| v as u128).sum();
    let avg = ((sum as f64) / (len as f64)) / 1000.0;
    let pct = |p: f64| -> f64 {
        let idx = ((p * ((len - 1) as f64)).round() as usize).min(len - 1);
        (samples_us[idx] as f64) / 1000.0
    };
    LatencyStatsMs {
        avg,
        min: (samples_us[0] as f64) / 1000.0,
        p50: pct(0.50),
        p95: pct(0.95),
        p99: pct(0.99),
        max: (samples_us[len - 1] as f64) / 1000.0,
    }
}

pub(crate) fn compute_percentiles_ms(samples_us: &mut [u64]) -> (f64, f64, f64) {
    let s = compute_latency_stats_ms(samples_us);
    (s.p50, s.p95, s.p99)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_generator_cycles_numeric_and_prefixed_ranges() {
        let static_gen = AddressGenerator::new("SMSG", 1);
        assert_eq!(static_gen.next(0), "SMSG");
        assert_eq!(static_gen.next(42), "SMSG");

        let e164 = AddressGenerator::new("628120000000", 5);
        assert_eq!(e164.next(0), "628120000000");
        assert_eq!(e164.next(1), "628120000001");
        assert_eq!(e164.next(4), "628120000004");
        assert_eq!(e164.next(5), "628120000000");

        let zero_padded = AddressGenerator::new("TEST0098", 4);
        assert_eq!(zero_padded.next(0), "TEST0098");
        assert_eq!(zero_padded.next(1), "TEST0099");
        assert_eq!(zero_padded.next(2), "TEST0100");

        let alpha = AddressGenerator::new("ACME", 3);
        assert_eq!(alpha.next(0), "ACME0");
        assert_eq!(alpha.next(2), "ACME2");
        assert_eq!(alpha.next(3), "ACME0");
    }

    #[test]
    fn inspect_message_encoding_reports_gsm7_and_ucs2_segments() {
        let gsm = inspect_message_encoding("Hello world", None);
        assert_eq!(gsm.data_coding, 0);
        assert_eq!(gsm.charset, "GSM-7");
        assert_eq!(gsm.segments, 1);

        let long_gsm = inspect_message_encoding(&"A".repeat(161), None);
        assert_eq!(long_gsm.data_coding, 0);
        assert_eq!(long_gsm.segments, 2);

        let ucs2 = inspect_message_encoding("Halo 🚀", None);
        assert_eq!(ucs2.data_coding, 8);
        assert_eq!(ucs2.charset, "UCS-2");
        assert_eq!(ucs2.segments, 1);
    }
}
