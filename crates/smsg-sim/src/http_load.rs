use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::esme::compute_percentiles_ms;

const MAX_SAMPLES_PER_WORKER: usize = 65_536;

/// Configuration for the HTTP/1.1 keep-alive pooled load generator.
#[derive(Debug, Clone)]
pub struct HttpLoadConfig {
    pub url: String,
    pub concurrency: usize,
    pub duration: Duration,
}

impl Default for HttpLoadConfig {
    fn default() -> Self {
        Self {
            url: "http://127.0.0.1:1401/send".to_owned(),
            concurrency: 32,
            duration: Duration::from_secs(5),
        }
    }
}

/// Summary metrics produced by [`run_http_load`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpLoadReport {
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
pub enum HttpLoadError {
    #[error("HTTP client error: {0}")]
    Client(#[from] reqwest::Error),
    #[error("worker task failed: {0}")]
    Join(String),
}

struct WorkerStats {
    sent: u64,
    ok: u64,
    err: u64,
    latencies_us: Vec<u64>,
}

/// Runs a high-RPS HTTP/1.1 keep-alive pooled load test against `config.url`.
pub async fn run_http_load(config: HttpLoadConfig) -> Result<HttpLoadReport, HttpLoadError> {
    let concurrency = config.concurrency.max(1);
    let client = reqwest::Client::builder()
        .http1_only()
        .pool_max_idle_per_host(concurrency.saturating_mul(2))
        .pool_idle_timeout(Duration::from_secs(60))
        .tcp_nodelay(true)
        .build()?;

    let start = Instant::now();
    let deadline = start + config.duration;

    let mut handles = Vec::with_capacity(concurrency);
    for _ in 0..concurrency {
        let client = client.clone();
        let url = config.url.clone();
        handles.push(tokio::spawn(async move {
            let mut sent = 0u64;
            let mut ok = 0u64;
            let mut err = 0u64;
            let mut latencies_us = Vec::with_capacity(MAX_SAMPLES_PER_WORKER.min(4096));
            let mut cursor = 0usize;

            while Instant::now() < deadline {
                let t0 = Instant::now();
                sent += 1;
                match client.get(&url).send().await {
                    Ok(resp) => {
                        let is_ok = resp.status().is_success();
                        // Drain body so HTTP/1.1 keep-alive connection returns to the pool.
                        let _ = resp.bytes().await;
                        if is_ok {
                            ok += 1;
                        } else {
                            err += 1;
                        }
                    }
                    Err(_) => {
                        err += 1;
                    }
                }
                let lat_us = t0.elapsed().as_micros() as u64;
                if latencies_us.len() < MAX_SAMPLES_PER_WORKER {
                    latencies_us.push(lat_us);
                } else {
                    latencies_us[cursor & (MAX_SAMPLES_PER_WORKER - 1)] = lat_us;
                    cursor = cursor.wrapping_add(1);
                }
            }

            WorkerStats {
                sent,
                ok,
                err,
                latencies_us,
            }
        }));
    }

    let mut total_sent = 0u64;
    let mut total_ok = 0u64;
    let mut total_err = 0u64;
    let mut all_latencies_us = Vec::new();

    for handle in handles {
        let w = handle
            .await
            .map_err(|e| HttpLoadError::Join(e.to_string()))?;
        total_sent += w.sent;
        total_ok += w.ok;
        total_err += w.err;
        all_latencies_us.extend_from_slice(&w.latencies_us);
    }

    let elapsed_secs = start.elapsed().as_secs_f64().max(1e-9);
    let rps = (total_ok as f64) / elapsed_secs;
    let (p50_ms, p95_ms, p99_ms) = compute_percentiles_ms(&mut all_latencies_us);

    Ok(HttpLoadReport {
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
