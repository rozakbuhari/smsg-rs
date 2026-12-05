use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use smsg_grpc::proto::SubmitRequest;
use smsg_grpc::proto::smsg_gateway_client::SmsgGatewayClient;
use thiserror::Error;
use tokio::sync::{Semaphore, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use tonic::Request;
use tonic::metadata::MetadataValue;
use tonic::transport::Endpoint;

use crate::esme::compute_percentiles_ms;

const MAX_SAMPLES_PER_STREAM: usize = 65_536;

/// Configuration for the bidirectional gRPC v2 `StreamSubmit` load generator.
#[derive(Debug, Clone)]
pub struct GrpcLoadConfig {
    pub target: String,
    pub username: String,
    pub password: String,
    pub streams: usize,
    pub in_flight_per_stream: usize,
    pub duration: Duration,
    pub to: String,
    pub content: String,
}

impl Default for GrpcLoadConfig {
    fn default() -> Self {
        Self {
            target: "http://127.0.0.1:1403".to_owned(),
            username: "esme".to_owned(),
            password: "password".to_owned(),
            streams: 4,
            in_flight_per_stream: 256,
            duration: Duration::from_secs(5),
            to: "628123456789".to_owned(),
            content: "Hello from smsg-sim gRPC".to_owned(),
        }
    }
}

/// Summary metrics produced by [`run_grpc_load`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrpcLoadReport {
    pub total_sent: u64,
    pub total_ok: u64,
    pub total_err: u64,
    pub elapsed_secs: f64,
    pub rps: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
}

#[derive(Debug, Error)]
pub enum GrpcLoadError {
    #[error("gRPC transport error: {0}")]
    Transport(#[from] tonic::transport::Error),
    #[error("gRPC status error: {0}")]
    Status(#[from] tonic::Status),
    #[error("invalid metadata value: {0}")]
    Metadata(String),
    #[error("worker task failed: {0}")]
    Join(String),
}

struct StreamStats {
    sent: u64,
    ok: u64,
    err: u64,
    latencies_us: Vec<u64>,
}

/// Runs `cfg.streams` concurrent bidirectional gRPC `StreamSubmit` streams,
/// maintaining up to `cfg.in_flight_per_stream` pipelined messages per stream.
pub async fn run_grpc_load(cfg: GrpcLoadConfig) -> Result<GrpcLoadReport, GrpcLoadError> {
    let streams = cfg.streams.max(1);
    let in_flight = cfg.in_flight_per_stream.max(1);

    let user_meta = MetadataValue::try_from(cfg.username.as_str())
        .map_err(|e| GrpcLoadError::Metadata(e.to_string()))?;
    let pass_meta = MetadataValue::try_from(cfg.password.as_str())
        .map_err(|e| GrpcLoadError::Metadata(e.to_string()))?;

    let start = Instant::now();
    let deadline = start + cfg.duration;

    let mut handles = Vec::with_capacity(streams);
    for stream_idx in 0..streams {
        let target = cfg.target.clone();
        let to = cfg.to.clone();
        let content = cfg.content.clone();
        let user_meta = user_meta.clone();
        let pass_meta = pass_meta.clone();

        handles.push(tokio::spawn(async move {
            run_single_stream(
                stream_idx, target, user_meta, pass_meta, to, content, in_flight, deadline,
            )
            .await
        }));
    }

    let mut total_sent = 0u64;
    let mut total_ok = 0u64;
    let mut total_err = 0u64;
    let mut all_latencies_us = Vec::new();

    for handle in handles {
        let w = handle
            .await
            .map_err(|e| GrpcLoadError::Join(e.to_string()))??;
        total_sent += w.sent;
        total_ok += w.ok;
        total_err += w.err;
        all_latencies_us.extend_from_slice(&w.latencies_us);
    }

    let elapsed_secs = start.elapsed().as_secs_f64().max(1e-9);
    let rps = (total_ok as f64) / elapsed_secs;
    let (p50_ms, p95_ms, p99_ms) = compute_percentiles_ms(&mut all_latencies_us);

    Ok(GrpcLoadReport {
        total_sent,
        total_ok,
        total_err,
        elapsed_secs,
        rps,
        p50_ms,
        p95_ms,
        p99_ms,
    })
}

#[allow(clippy::too_many_arguments)]
async fn run_single_stream(
    stream_idx: usize,
    target: String,
    user_meta: MetadataValue<tonic::metadata::Ascii>,
    pass_meta: MetadataValue<tonic::metadata::Ascii>,
    to: String,
    content: String,
    in_flight: usize,
    deadline: Instant,
) -> Result<StreamStats, GrpcLoadError> {
    let channel = Endpoint::from_shared(target)?
        .tcp_nodelay(true)
        .http2_adaptive_window(true)
        .connect()
        .await?;
    let mut client = SmsgGatewayClient::new(channel);

    let (req_tx, req_rx) = mpsc::channel::<SubmitRequest>(in_flight.max(64));
    let mut request = Request::new(ReceiverStream::new(req_rx));
    request.metadata_mut().insert("x-username", user_meta);
    request.metadata_mut().insert("x-password", pass_meta);

    let mut ack_stream = client.stream_submit(request).await?.into_inner();

    let sem = Arc::new(Semaphore::new(in_flight));
    let inflight_map = Arc::new(Mutex::new(HashMap::<String, Instant>::with_capacity(
        in_flight.saturating_mul(2),
    )));

    let send_sem = Arc::clone(&sem);
    let send_map = Arc::clone(&inflight_map);
    let sender = tokio::spawn(async move {
        let mut sent = 0u64;
        while Instant::now() < deadline {
            let Ok(permit) = send_sem.acquire().await else {
                break;
            };
            permit.forget();

            let client_ref = format!("{stream_idx}-{sent}");
            send_map.lock().insert(client_ref.clone(), Instant::now());

            let req = SubmitRequest {
                client_ref,
                to: to.clone(),
                content: Some(content.clone()),
                ..Default::default()
            };
            if req_tx.send(req).await.is_err() {
                send_sem.add_permits(1);
                break;
            }
            sent += 1;
        }
        sent
    });

    let mut ok = 0u64;
    let mut err = 0u64;
    let mut latencies_us = Vec::with_capacity(MAX_SAMPLES_PER_STREAM.min(4096));
    let mut cursor = 0usize;

    while let Some(ack) = ack_stream.message().await? {
        sem.add_permits(1);
        if let Some(t0) = inflight_map.lock().remove(&ack.client_ref) {
            let lat_us = t0.elapsed().as_micros() as u64;
            if latencies_us.len() < MAX_SAMPLES_PER_STREAM {
                latencies_us.push(lat_us);
            } else {
                latencies_us[cursor & (MAX_SAMPLES_PER_STREAM - 1)] = lat_us;
                cursor = cursor.wrapping_add(1);
            }
        }
        if ack.ok {
            ok += 1;
        } else {
            err += 1;
        }
    }

    let sent = sender
        .await
        .map_err(|e| GrpcLoadError::Join(e.to_string()))?;

    Ok(StreamStats {
        sent,
        ok,
        err,
        latencies_us,
    })
}
