use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use compact_str::CompactString;
use serde::{Deserialize, Serialize};
use smsg_smpp::{
    BindRequest, CommandId, CommandStatus, DeliverSmResp, Pdu, PduBody, PduHeader, SmppCodec,
    SubmitSm,
};
use smsg_sms::{encode_gsm0338_unpacked, encode_text};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, mpsc};
use tokio_util::codec::{Decoder, Encoder};
use tracing::warn;

const WRITE_COALESCE_BATCH: usize = 256;
const IO_BUF_CAPACITY: usize = 64 * 1024;
const MAX_SAMPLES_PER_BIND: usize = 65_536;

/// Configuration for the pipelined multi-bind ESME SMPP load generator.
#[derive(Debug, Clone)]
pub struct EsmeLoadConfig {
    pub target: SocketAddr,
    pub system_id: String,
    pub password: String,
    pub binds: usize,
    pub window: usize,
    /// Target submit_sm/sec across all binds (`0` = max speed).
    pub rate: u64,
    pub duration: Duration,
    pub request_dlr: bool,
    pub source_addr: String,
    pub dest_addr: String,
    pub message: String,
}

impl Default for EsmeLoadConfig {
    fn default() -> Self {
        Self {
            target: SocketAddr::from(([127, 0, 0, 1], 2775)),
            system_id: "esme".to_owned(),
            password: "password".to_owned(),
            binds: 4,
            window: 512,
            rate: 0,
            duration: Duration::from_secs(5),
            request_dlr: false,
            source_addr: "SMSG".to_owned(),
            dest_addr: "628123456789".to_owned(),
            message: "Hello from smsg-sim".to_owned(),
        }
    }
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
}

#[derive(Debug, Error)]
pub enum EsmeLoadError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("SMPP codec error: {0}")]
    Codec(#[from] smsg_smpp::CodecError),
    #[error("bind failed with status {0}")]
    BindFailed(CommandStatus),
    #[error("connection closed during bind handshake")]
    BindClosed,
    #[error("worker task failed: {0}")]
    Join(String),
}

struct BindStats {
    sent: u64,
    ok: u64,
    err: u64,
    dlrs: u64,
    latencies_us: Vec<u64>,
}

/// Runs a high-throughput pipelined multi-bind ESME SMPP load test against `config.target`.
pub async fn run_esme_load(config: EsmeLoadConfig) -> Result<EsmeLoadReport, EsmeLoadError> {
    let binds = config.binds.max(1);
    let start = Instant::now();
    let deadline = start + config.duration;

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
        handles.push(tokio::spawn(async move {
            run_single_bind(cfg, bind_rate, start, deadline).await
        }));
    }

    let mut total_sent = 0u64;
    let mut total_ok = 0u64;
    let mut total_err = 0u64;
    let mut dlrs_received = 0u64;
    let mut all_latencies_us = Vec::new();

    for handle in handles {
        let bind_stats = handle
            .await
            .map_err(|e| EsmeLoadError::Join(e.to_string()))??;
        total_sent += bind_stats.sent;
        total_ok += bind_stats.ok;
        total_err += bind_stats.err;
        dlrs_received += bind_stats.dlrs;
        all_latencies_us.extend_from_slice(&bind_stats.latencies_us);
    }

    let elapsed_secs = start.elapsed().as_secs_f64().max(1e-9);
    let throughput_mps = (total_ok as f64) / elapsed_secs;
    let (p50_ms, p95_ms, p99_ms) = compute_percentiles_ms(&mut all_latencies_us);

    Ok(EsmeLoadReport {
        total_sent,
        total_ok,
        total_err,
        dlrs_received,
        elapsed_secs,
        throughput_mps,
        p50_ms,
        p95_ms,
        p99_ms,
    })
}

async fn run_single_bind(
    config: EsmeLoadConfig,
    bind_rate: u64,
    epoch: Instant,
    deadline: Instant,
) -> Result<BindStats, EsmeLoadError> {
    let mut stream = TcpStream::connect(config.target).await?;
    let _ = stream.set_nodelay(true);

    // Synchronous bind_transceiver handshake on sequence 1.
    let mut codec = SmppCodec::default();
    let bind_pdu = Pdu {
        header: PduHeader::new(CommandId::BindTransceiver, CommandStatus::EsmeRok, 1),
        body: PduBody::BindRequest(BindRequest {
            system_id: CompactString::from(config.system_id.as_str()),
            password: CompactString::from(config.password.as_str()),
            interface_version: 0x34,
            ..Default::default()
        }),
    };
    let mut buf = BytesMut::with_capacity(256);
    codec.encode(&bind_pdu, &mut buf)?;
    stream.write_all(&buf).await?;

    let mut read_buf = BytesMut::with_capacity(IO_BUF_CAPACITY);
    loop {
        if let Some(pdu) = codec.decode(&mut read_buf)?
            && pdu.header.command_id.is_bind_response()
        {
            if pdu.header.command_status != CommandStatus::EsmeRok {
                return Err(EsmeLoadError::BindFailed(pdu.header.command_status));
            }
            break;
        }
        let n = stream.read_buf(&mut read_buf).await?;
        if n == 0 {
            return Err(EsmeLoadError::BindClosed);
        }
    }

    let (mut read_half, mut write_half) = stream.into_split();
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
    let reader_handle = tokio::spawn(async move {
        let mut ok = 0u64;
        let mut err = 0u64;
        let mut dlrs = 0u64;
        let mut latencies_us = Vec::with_capacity(MAX_SAMPLES_PER_BIND.min(4096));
        let mut sample_cursor = 0usize;
        let mut rcodec = SmppCodec::default();

        loop {
            loop {
                let pdu = match rcodec.decode(&mut read_buf) {
                    Ok(Some(pdu)) => pdu,
                    Ok(None) => break,
                    Err(codec_err) => {
                        warn!(error = %codec_err, "esme loadgen decode error; terminating bind reader");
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

                        if pdu.header.command_status == CommandStatus::EsmeRok {
                            ok += 1;
                        } else {
                            err += 1;
                        }
                        reader_permits.add_permits(1);
                    }
                    CommandId::DeliverSm => {
                        if let PduBody::DeliverSm(deliver) = &pdu.body
                            && deliver.is_delivery_receipt()
                        {
                            dlrs += 1;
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
                        return (ok, err, dlrs, latencies_us);
                    }
                    _ => {}
                }
            }

            match read_half.read_buf(&mut read_buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
        (ok, err, dlrs, latencies_us)
    });

    // Sender loop.
    let source_addr = CompactString::from(config.source_addr.as_str());
    let dest_addr = CompactString::from(config.dest_addr.as_str());
    let (data_coding, short_message) = match encode_gsm0338_unpacked(&config.message, false) {
        Ok(gsm7) => (0u8, Bytes::from(gsm7)),
        Err(_) => (
            8u8,
            encode_text(&config.message, 8).unwrap_or_else(|_| Bytes::from(config.message.clone())),
        ),
    };
    let registered_delivery = u8::from(config.request_dlr);

    let mut seq: u32 = 2;
    let mut sent = 0u64;
    let send_start = Instant::now();

    while Instant::now() < deadline {
        if bind_rate > 0 {
            let expected_elapsed_ns = (sent as u128) * 1_000_000_000u128 / (bind_rate as u128);
            let actual_elapsed_ns = send_start.elapsed().as_nanos();
            if expected_elapsed_ns > actual_elapsed_ns {
                let wait = Duration::from_nanos((expected_elapsed_ns - actual_elapsed_ns) as u64);
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                tokio::time::sleep(wait.min(remaining)).await;
                if Instant::now() >= deadline {
                    break;
                }
            }
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let permit = match tokio::time::timeout(remaining, permits.acquire()).await {
            Ok(Ok(p)) => p,
            _ => break,
        };
        permit.forget();

        let cur_seq = seq;
        seq = if seq >= 0x7FFF_FFFF { 2 } else { seq + 1 };

        let slot = (cur_seq as usize) & ring_mask;
        send_ts_ring[slot].store(epoch.elapsed().as_micros() as u64, Ordering::Relaxed);

        let pdu = Pdu {
            header: PduHeader::new(CommandId::SubmitSm, CommandStatus::EsmeRok, cur_seq),
            body: PduBody::SubmitSm(Box::new(SubmitSm {
                source_addr: source_addr.clone(),
                destination_addr: dest_addr.clone(),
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
    }

    // Drain in-flight responses for up to 2 seconds so ok + err matches sent cleanly.
    let drain_deadline = Instant::now() + Duration::from_secs(2);
    while permits.available_permits() < window && Instant::now() < drain_deadline {
        tokio::time::sleep(Duration::from_millis(5)).await;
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

    Ok(BindStats {
        sent,
        ok,
        err,
        dlrs,
        latencies_us,
    })
}

pub(crate) fn compute_percentiles_ms(samples_us: &mut [u64]) -> (f64, f64, f64) {
    if samples_us.is_empty() {
        return (0.0, 0.0, 0.0);
    }
    samples_us.sort_unstable();
    let len = samples_us.len();
    let pct = |p: f64| -> f64 {
        let idx = ((p * ((len - 1) as f64)).round() as usize).min(len - 1);
        (samples_us[idx] as f64) / 1000.0
    };
    (pct(0.50), pct(0.95), pct(0.99))
}
