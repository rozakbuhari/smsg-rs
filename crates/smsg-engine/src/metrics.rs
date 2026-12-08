//! Lock-free Prometheus-compatible histograms and operational telemetry counters for [`crate::GatewayEngine`].

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Default latency buckets (in seconds) for HTTP, gRPC, SMPP submits, and outbound webhooks.
pub const RPC_LATENCY_BUCKETS: &[f64] = &[
    0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];

/// Latency buckets (in seconds) for durable WAL append/fsync operations.
pub const WAL_FSYNC_BUCKETS: &[f64] = &[
    0.0001, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.5, 1.0,
];

/// Latency buckets (in seconds) for end-to-end carrier DLR turnaround.
pub const DLR_TURNAROUND_BUCKETS: &[f64] =
    &[0.1, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 300.0, 900.0];

/// Point-in-time cumulative Prometheus histogram snapshot.
#[derive(Debug, Clone, PartialEq)]
pub struct HistogramSnapshot {
    /// Cumulative finite buckets as `(le_seconds, cumulative_count)`.
    pub buckets: Vec<(f64, u64)>,
    /// Total observation count (`+Inf` bucket and `_count` series).
    pub count: u64,
    /// Total observed duration in seconds (`_sum` series).
    pub sum_secs: f64,
}

impl HistogramSnapshot {
    /// Renders this snapshot in Prometheus text exposition format.
    pub fn render_prometheus(&self, out: &mut String, name: &str, help: &str) {
        let _ = writeln!(out, "# HELP {name} {help}");
        let _ = writeln!(out, "# TYPE {name} histogram");
        for (le, count) in &self.buckets {
            let _ = writeln!(out, "{name}_bucket{{le=\"{le}\"}} {count}");
        }
        let _ = writeln!(out, "{name}_bucket{{le=\"+Inf\"}} {}", self.count);
        let _ = writeln!(out, "{name}_sum {:.9}", self.sum_secs);
        let _ = writeln!(out, "{name}_count {}", self.count);
    }
}

/// Lock-free fixed-bucket histogram using `AtomicU64` per bucket plus nanosecond sum and count.
///
/// Each bucket stores the non-cumulative count for its interval and [`Self::snapshot`] computes
/// monotonically non-decreasing Prometheus cumulative `le` buckets without taking any locks.
#[derive(Debug)]
pub struct AtomicHistogram {
    bounds: &'static [f64],
    /// Length is `bounds.len() + 1`; the final slot stores observations strictly greater than the
    /// largest finite bound (i.e. `+Inf` overflow).
    buckets: Box<[AtomicU64]>,
    sum_nanos: AtomicU64,
    count: AtomicU64,
}

impl AtomicHistogram {
    /// Creates a new lock-free histogram with sorted ascending `bounds` (in seconds).
    pub fn new(bounds: &'static [f64]) -> Self {
        let mut buckets = Vec::with_capacity(bounds.len() + 1);
        for _ in 0..=bounds.len() {
            buckets.push(AtomicU64::new(0));
        }
        Self {
            bounds,
            buckets: buckets.into_boxed_slice(),
            sum_nanos: AtomicU64::new(0),
            count: AtomicU64::new(0),
        }
    }

    /// Returns the finite upper-bound thresholds (in seconds) configured on this histogram.
    #[inline]
    pub const fn bounds(&self) -> &'static [f64] {
        self.bounds
    }

    /// Records a single [`Duration`] observation in O(log B) time with zero locks or allocations.
    #[inline]
    pub fn observe(&self, dur: Duration) {
        let secs = dur.as_secs_f64();
        let idx = self.bounds.partition_point(|&b| secs > b);
        self.buckets[idx].fetch_add(1, Ordering::Relaxed);
        let nanos = u64::try_from(dur.as_nanos()).unwrap_or(u64::MAX);
        self.sum_nanos.fetch_add(nanos, Ordering::Relaxed);
        self.count.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a single non-negative duration given in seconds.
    #[inline]
    pub fn observe_secs(&self, secs: f64) {
        let clamped = if secs.is_finite() && secs >= 0.0 {
            secs
        } else {
            0.0
        };
        let dur = Duration::try_from_secs_f64(clamped).unwrap_or(Duration::MAX);
        self.observe(dur);
    }

    /// Captures a consistent cumulative [`HistogramSnapshot`] satisfying Prometheus monotonicity
    /// invariants (`bucket[i] <= bucket[i+1] <= count`).
    pub fn snapshot(&self) -> HistogramSnapshot {
        let mut out = Vec::with_capacity(self.bounds.len());
        let mut cumulative = 0u64;
        for (idx, &bound) in self.bounds.iter().enumerate() {
            cumulative = cumulative.saturating_add(self.buckets[idx].load(Ordering::Relaxed));
            out.push((bound, cumulative));
        }
        let overflow = self.buckets[self.bounds.len()].load(Ordering::Relaxed);
        let total = cumulative.saturating_add(overflow);
        let sum_secs = self.sum_nanos.load(Ordering::Relaxed) as f64 / 1_000_000_000.0;
        HistogramSnapshot {
            buckets: out,
            count: total,
            sum_secs,
        }
    }
}

/// Unified lock-free latency histograms and operational telemetry counters/gauges for
/// [`crate::GatewayEngine`], ready for Prometheus exposition on `/metrics`.
#[derive(Debug)]
pub struct GatewayTelemetry {
    // ── Latency histograms ──
    pub http_submit_latency: AtomicHistogram,
    pub grpc_submit_latency: AtomicHistogram,
    pub smpp_submit_latency: AtomicHistogram,
    pub wal_fsync_latency: AtomicHistogram,
    pub dlr_turnaround_latency: AtomicHistogram,
    pub webhook_rtt_latency: AtomicHistogram,

    // ── gRPC counters/gauges ──
    pub grpc_requests_total: AtomicU64,
    pub grpc_errors_total: AtomicU64,
    pub grpc_active_streams: AtomicU64,

    // ── DLQ counters ──
    pub dlq_enqueued_total: AtomicU64,
    pub dlq_replayed_total: AtomicU64,
    pub dlq_purged_total: AtomicU64,

    // ── DLR correlation counters ──
    pub dlr_matched_total: AtomicU64,
    pub dlr_early_total: AtomicU64,
    pub dlr_miss_total: AtomicU64,
    pub dlr_expired_total: AtomicU64,

    // ── Webhook counters ──
    pub webhook_success_total: AtomicU64,
    pub webhook_retry_total: AtomicU64,
    pub webhook_4xx_total: AtomicU64,
    pub webhook_5xx_total: AtomicU64,
    pub webhook_ssrf_blocked_total: AtomicU64,

    // ── Cluster HA counters ──
    pub ha_self_fence_total: AtomicU64,
    pub ha_lease_acquired_total: AtomicU64,
    pub ha_lease_released_total: AtomicU64,

    // ── Auth & idempotency counters ──
    pub auth_cache_hits_total: AtomicU64,
    pub auth_cache_misses_total: AtomicU64,
    pub auth_ip_lockouts_total: AtomicU64,
    pub idempotency_hits_total: AtomicU64,
}

impl GatewayTelemetry {
    pub fn new() -> Self {
        Self {
            http_submit_latency: AtomicHistogram::new(RPC_LATENCY_BUCKETS),
            grpc_submit_latency: AtomicHistogram::new(RPC_LATENCY_BUCKETS),
            smpp_submit_latency: AtomicHistogram::new(RPC_LATENCY_BUCKETS),
            wal_fsync_latency: AtomicHistogram::new(WAL_FSYNC_BUCKETS),
            dlr_turnaround_latency: AtomicHistogram::new(DLR_TURNAROUND_BUCKETS),
            webhook_rtt_latency: AtomicHistogram::new(RPC_LATENCY_BUCKETS),
            grpc_requests_total: AtomicU64::new(0),
            grpc_errors_total: AtomicU64::new(0),
            grpc_active_streams: AtomicU64::new(0),
            dlq_enqueued_total: AtomicU64::new(0),
            dlq_replayed_total: AtomicU64::new(0),
            dlq_purged_total: AtomicU64::new(0),
            dlr_matched_total: AtomicU64::new(0),
            dlr_early_total: AtomicU64::new(0),
            dlr_miss_total: AtomicU64::new(0),
            dlr_expired_total: AtomicU64::new(0),
            webhook_success_total: AtomicU64::new(0),
            webhook_retry_total: AtomicU64::new(0),
            webhook_4xx_total: AtomicU64::new(0),
            webhook_5xx_total: AtomicU64::new(0),
            webhook_ssrf_blocked_total: AtomicU64::new(0),
            ha_self_fence_total: AtomicU64::new(0),
            ha_lease_acquired_total: AtomicU64::new(0),
            ha_lease_released_total: AtomicU64::new(0),
            auth_cache_hits_total: AtomicU64::new(0),
            auth_cache_misses_total: AtomicU64::new(0),
            auth_ip_lockouts_total: AtomicU64::new(0),
            idempotency_hits_total: AtomicU64::new(0),
        }
    }
}

impl Default for GatewayTelemetry {
    fn default() -> Self {
        Self::new()
    }
}
