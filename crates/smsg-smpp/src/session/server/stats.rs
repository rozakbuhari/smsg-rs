use serde::{Deserialize, Serialize};
use smsg_core::BindMode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Global SMPP server statistics matching Jasmin's `smppsapi_*` counters.
#[derive(Debug)]
pub struct SmppServerStats {
    pub created_at_unix: u64,
    pub last_received_pdu_at_unix: AtomicU64,
    pub last_sent_pdu_at_unix: AtomicU64,
    pub last_received_elink_at_unix: AtomicU64,
    pub last_sent_elink_at_unix: AtomicU64,
    pub connected_count: AtomicU64,
    pub bind_count: AtomicU64,
    pub unbind_count: AtomicU64,
    pub bound_connections_count: AtomicU64,
    pub bound_tx_count: AtomicU64,
    pub bound_rx_count: AtomicU64,
    pub bound_trx_count: AtomicU64,
    pub submit_sm_request_count: AtomicU64,
    pub submit_sm_count: AtomicU64,
    pub submit_sm_error_count: AtomicU64,
    pub data_sm_request_count: AtomicU64,
    pub data_sm_count: AtomicU64,
    pub deliver_sm_request_count: AtomicU64,
    pub deliver_sm_count: AtomicU64,
    pub deliver_sm_error_count: AtomicU64,
    pub elink_count: AtomicU64,
    pub throttled_error_count: AtomicU64,
    pub interceptor_error_count: AtomicU64,
    pub unauthenticated_rejected_count: AtomicU64,
}

impl Default for SmppServerStats {
    fn default() -> Self {
        Self::new()
    }
}

impl SmppServerStats {
    pub fn new() -> Self {
        let now = unix_now();
        Self {
            created_at_unix: now,
            last_received_pdu_at_unix: AtomicU64::new(0),
            last_sent_pdu_at_unix: AtomicU64::new(0),
            last_received_elink_at_unix: AtomicU64::new(0),
            last_sent_elink_at_unix: AtomicU64::new(0),
            connected_count: AtomicU64::new(0),
            bind_count: AtomicU64::new(0),
            unbind_count: AtomicU64::new(0),
            bound_connections_count: AtomicU64::new(0),
            bound_tx_count: AtomicU64::new(0),
            bound_rx_count: AtomicU64::new(0),
            bound_trx_count: AtomicU64::new(0),
            submit_sm_request_count: AtomicU64::new(0),
            submit_sm_count: AtomicU64::new(0),
            submit_sm_error_count: AtomicU64::new(0),
            data_sm_request_count: AtomicU64::new(0),
            data_sm_count: AtomicU64::new(0),
            deliver_sm_request_count: AtomicU64::new(0),
            deliver_sm_count: AtomicU64::new(0),
            deliver_sm_error_count: AtomicU64::new(0),
            elink_count: AtomicU64::new(0),
            throttled_error_count: AtomicU64::new(0),
            interceptor_error_count: AtomicU64::new(0),
            unauthenticated_rejected_count: AtomicU64::new(0),
        }
    }

    pub fn inc_bound(&self, mode: BindMode) {
        let total = self.bound_connections_count.fetch_add(1, Ordering::Relaxed) + 1;
        metrics::gauge!("smppsapi_bound_connections").set(total as f64);
        match mode {
            BindMode::Transmitter => self.bound_tx_count.fetch_add(1, Ordering::Relaxed),
            BindMode::Receiver => self.bound_rx_count.fetch_add(1, Ordering::Relaxed),
            BindMode::Transceiver => self.bound_trx_count.fetch_add(1, Ordering::Relaxed),
        };
    }

    /// Decrements the bound counter for `mode` safely (saturating at 0).
    /// Callers MUST ensure this is invoked at most once per bound session.
    pub fn dec_bound(&self, mode: BindMode) {
        saturating_dec(&self.bound_connections_count);
        metrics::gauge!("smppsapi_bound_connections")
            .set(self.bound_connections_count.load(Ordering::Relaxed) as f64);
        match mode {
            BindMode::Transmitter => saturating_dec(&self.bound_tx_count),
            BindMode::Receiver => saturating_dec(&self.bound_rx_count),
            BindMode::Transceiver => saturating_dec(&self.bound_trx_count),
        }
    }

    pub fn touch_received(&self) {
        self.last_received_pdu_at_unix
            .store(unix_now(), Ordering::Relaxed);
    }

    pub fn touch_sent(&self) {
        self.last_sent_pdu_at_unix
            .store(unix_now(), Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> SmppServerStatsSnapshot {
        SmppServerStatsSnapshot {
            created_at_unix: self.created_at_unix,
            last_received_pdu_at_unix: self.last_received_pdu_at_unix.load(Ordering::Relaxed),
            last_sent_pdu_at_unix: self.last_sent_pdu_at_unix.load(Ordering::Relaxed),
            last_received_elink_at_unix: self.last_received_elink_at_unix.load(Ordering::Relaxed),
            last_sent_elink_at_unix: self.last_sent_elink_at_unix.load(Ordering::Relaxed),
            connected_count: self.connected_count.load(Ordering::Relaxed),
            bind_count: self.bind_count.load(Ordering::Relaxed),
            unbind_count: self.unbind_count.load(Ordering::Relaxed),
            bound_connections_count: self.bound_connections_count.load(Ordering::Relaxed),
            bound_tx_count: self.bound_tx_count.load(Ordering::Relaxed),
            bound_rx_count: self.bound_rx_count.load(Ordering::Relaxed),
            bound_trx_count: self.bound_trx_count.load(Ordering::Relaxed),
            submit_sm_request_count: self.submit_sm_request_count.load(Ordering::Relaxed),
            submit_sm_count: self.submit_sm_count.load(Ordering::Relaxed),
            submit_sm_error_count: self.submit_sm_error_count.load(Ordering::Relaxed),
            data_sm_request_count: self.data_sm_request_count.load(Ordering::Relaxed),
            data_sm_count: self.data_sm_count.load(Ordering::Relaxed),
            deliver_sm_request_count: self.deliver_sm_request_count.load(Ordering::Relaxed),
            deliver_sm_count: self.deliver_sm_count.load(Ordering::Relaxed),
            deliver_sm_error_count: self.deliver_sm_error_count.load(Ordering::Relaxed),
            elink_count: self.elink_count.load(Ordering::Relaxed),
            throttled_error_count: self.throttled_error_count.load(Ordering::Relaxed),
            interceptor_error_count: self.interceptor_error_count.load(Ordering::Relaxed),
            unauthenticated_rejected_count: self
                .unauthenticated_rejected_count
                .load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmppServerStatsSnapshot {
    pub created_at_unix: u64,
    pub last_received_pdu_at_unix: u64,
    pub last_sent_pdu_at_unix: u64,
    pub last_received_elink_at_unix: u64,
    pub last_sent_elink_at_unix: u64,
    pub connected_count: u64,
    pub bind_count: u64,
    pub unbind_count: u64,
    pub bound_connections_count: u64,
    pub bound_tx_count: u64,
    pub bound_rx_count: u64,
    pub bound_trx_count: u64,
    pub submit_sm_request_count: u64,
    pub submit_sm_count: u64,
    pub submit_sm_error_count: u64,
    pub data_sm_request_count: u64,
    pub data_sm_count: u64,
    pub deliver_sm_request_count: u64,
    pub deliver_sm_count: u64,
    pub deliver_sm_error_count: u64,
    pub elink_count: u64,
    pub throttled_error_count: u64,
    pub interceptor_error_count: u64,
    pub unauthenticated_rejected_count: u64,
}

/// Per-user SMPP statistics tracked by [`crate::session::server::SmppServerRegistry`].
#[derive(Debug, Default)]
pub struct UserSmppStats {
    pub bound_tx: AtomicU64,
    pub bound_rx: AtomicU64,
    pub bound_trx: AtomicU64,
    pub submit_sm_request_count: AtomicU64,
    pub submit_sm_count: AtomicU64,
    pub submit_sm_error_count: AtomicU64,
    pub deliver_sm_request_count: AtomicU64,
    pub deliver_sm_count: AtomicU64,
    pub deliver_sm_error_count: AtomicU64,
    pub throttled_error_count: AtomicU64,
    pub last_activity_unix: AtomicU64,
}

impl UserSmppStats {
    pub fn inc_bound(&self, mode: BindMode) {
        match mode {
            BindMode::Transmitter => self.bound_tx.fetch_add(1, Ordering::Relaxed),
            BindMode::Receiver => self.bound_rx.fetch_add(1, Ordering::Relaxed),
            BindMode::Transceiver => self.bound_trx.fetch_add(1, Ordering::Relaxed),
        };
    }

    pub fn dec_bound(&self, mode: BindMode) {
        match mode {
            BindMode::Transmitter => saturating_dec(&self.bound_tx),
            BindMode::Receiver => saturating_dec(&self.bound_rx),
            BindMode::Transceiver => saturating_dec(&self.bound_trx),
        }
    }

    pub fn total_bound(&self) -> u64 {
        self.bound_tx.load(Ordering::Relaxed)
            + self.bound_rx.load(Ordering::Relaxed)
            + self.bound_trx.load(Ordering::Relaxed)
    }

    pub fn touch(&self) {
        self.last_activity_unix.store(unix_now(), Ordering::Relaxed);
    }

    pub fn snapshot(&self, system_id: &str) -> UserSmppStatsSnapshot {
        let bound_tx = self.bound_tx.load(Ordering::Relaxed);
        let bound_rx = self.bound_rx.load(Ordering::Relaxed);
        let bound_trx = self.bound_trx.load(Ordering::Relaxed);
        UserSmppStatsSnapshot {
            system_id: system_id.to_owned(),
            bound_tx,
            bound_rx,
            bound_trx,
            bound_total: bound_tx + bound_rx + bound_trx,
            submit_sm_request_count: self.submit_sm_request_count.load(Ordering::Relaxed),
            submit_sm_count: self.submit_sm_count.load(Ordering::Relaxed),
            submit_sm_error_count: self.submit_sm_error_count.load(Ordering::Relaxed),
            deliver_sm_request_count: self.deliver_sm_request_count.load(Ordering::Relaxed),
            deliver_sm_count: self.deliver_sm_count.load(Ordering::Relaxed),
            deliver_sm_error_count: self.deliver_sm_error_count.load(Ordering::Relaxed),
            throttled_error_count: self.throttled_error_count.load(Ordering::Relaxed),
            last_activity_unix: self.last_activity_unix.load(Ordering::Relaxed),
        }
    }
}

/// Point-in-time snapshot of per-user SMPP server statistics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserSmppStatsSnapshot {
    pub system_id: String,
    pub bound_tx: u64,
    pub bound_rx: u64,
    pub bound_trx: u64,
    pub bound_total: u64,
    pub submit_sm_request_count: u64,
    pub submit_sm_count: u64,
    pub submit_sm_error_count: u64,
    pub deliver_sm_request_count: u64,
    pub deliver_sm_count: u64,
    pub deliver_sm_error_count: u64,
    pub throttled_error_count: u64,
    pub last_activity_unix: u64,
}

impl UserSmppStatsSnapshot {
    pub fn empty(system_id: impl Into<String>) -> Self {
        Self {
            system_id: system_id.into(),
            bound_tx: 0,
            bound_rx: 0,
            bound_trx: 0,
            bound_total: 0,
            submit_sm_request_count: 0,
            submit_sm_count: 0,
            submit_sm_error_count: 0,
            deliver_sm_request_count: 0,
            deliver_sm_count: 0,
            deliver_sm_error_count: 0,
            throttled_error_count: 0,
            last_activity_unix: 0,
        }
    }
}

pub(crate) fn saturating_dec(counter: &AtomicU64) {
    let mut cur = counter.load(Ordering::Relaxed);
    while let Some(next) = cur.checked_sub(1) {
        match counter.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(actual) => cur = actual,
        }
    }
}

pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_stats_snapshot_includes_pdu_and_elink_timestamps() {
        let stats = SmppServerStats::new();
        stats.touch_received();
        stats.touch_sent();
        stats
            .last_received_elink_at_unix
            .store(1_700_000_100, Ordering::Relaxed);
        stats
            .last_sent_elink_at_unix
            .store(1_700_000_200, Ordering::Relaxed);

        let snap = stats.snapshot();
        assert!(snap.last_received_pdu_at_unix > 0);
        assert!(snap.last_sent_pdu_at_unix > 0);
        assert_eq!(snap.last_received_elink_at_unix, 1_700_000_100);
        assert_eq!(snap.last_sent_elink_at_unix, 1_700_000_200);
    }

    #[test]
    fn user_smpp_stats_snapshot_captures_all_counters_and_total_binds() {
        let stats = UserSmppStats::default();
        stats.inc_bound(BindMode::Transmitter);
        stats.inc_bound(BindMode::Receiver);
        stats.inc_bound(BindMode::Transceiver);
        stats.inc_bound(BindMode::Transceiver);
        stats.submit_sm_request_count.store(12, Ordering::Relaxed);
        stats.submit_sm_count.store(10, Ordering::Relaxed);
        stats.submit_sm_error_count.store(2, Ordering::Relaxed);
        stats.deliver_sm_request_count.store(5, Ordering::Relaxed);
        stats.deliver_sm_count.store(4, Ordering::Relaxed);
        stats.deliver_sm_error_count.store(1, Ordering::Relaxed);
        stats.throttled_error_count.store(3, Ordering::Relaxed);
        stats.touch();

        let snap = stats.snapshot("alice");
        assert_eq!(snap.system_id, "alice");
        assert_eq!(snap.bound_tx, 1);
        assert_eq!(snap.bound_rx, 1);
        assert_eq!(snap.bound_trx, 2);
        assert_eq!(snap.bound_total, 4);
        assert_eq!(snap.submit_sm_request_count, 12);
        assert_eq!(snap.submit_sm_count, 10);
        assert_eq!(snap.submit_sm_error_count, 2);
        assert_eq!(snap.deliver_sm_request_count, 5);
        assert_eq!(snap.deliver_sm_count, 4);
        assert_eq!(snap.deliver_sm_error_count, 1);
        assert_eq!(snap.throttled_error_count, 3);
        assert!(snap.last_activity_unix > 0);

        stats.dec_bound(BindMode::Transceiver);
        let snap2 = stats.snapshot("alice");
        assert_eq!(snap2.bound_trx, 1);
        assert_eq!(snap2.bound_total, 3);
    }
}
