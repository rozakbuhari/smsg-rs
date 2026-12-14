use crate::pdu::{DataSm, DeliverSm};
use crate::session::server::stats::{UserSmppStats, UserSmppStatsSnapshot};
use crate::status::CommandStatus;
use compact_str::CompactString;
use parking_lot::RwLock;
use scc::HashMap as ConcurrentMap;
use smsg_core::BindMode;
use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;
use thiserror::Error;
use tokio::sync::{mpsc, oneshot};

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DeliverError {
    #[error("no bound RX/TRX session for user '{0}'")]
    NoBoundReceiver(String),
    #[error("session closed before deliver_sm_resp arrived")]
    SessionClosed,
    #[error("deliver_sm timed out waiting for deliver_sm_resp")]
    Timeout,
    #[error("session outbound deliver_sm window is full")]
    WindowFull,
    #[error("failed to encode outbound PDU: {0}")]
    EncodeFailed(String),
}

/// Commands sent from [`SmppServerRegistry`] to an active server session task.
pub(crate) enum ServerSessionCmd {
    DeliverSm {
        pdu: Box<DeliverSm>,
        timeout: Duration,
        reply: oneshot::Sender<Result<CommandStatus, DeliverError>>,
    },
    DataSm {
        pdu: Box<DataSm>,
        timeout: Duration,
        reply: oneshot::Sender<Result<CommandStatus, DeliverError>>,
    },
    Unbind,
}

#[derive(Clone)]
pub(crate) struct RegisteredSession {
    pub session_id: u64,
    pub uid: CompactString,
    pub system_id: CompactString,
    pub bind_mode: BindMode,
    pub cmd_tx: mpsc::Sender<ServerSessionCmd>,
}

impl RegisteredSession {
    fn can_receive_deliver(&self) -> bool {
        matches!(self.bind_mode, BindMode::Receiver | BindMode::Transceiver)
    }
}

struct UserBucket {
    reserved_binds: AtomicU32,
    rr_cursor: AtomicUsize,
    sessions: RwLock<Vec<RegisteredSession>>,
    stats: Arc<UserSmppStats>,
}

impl UserBucket {
    fn new() -> Self {
        Self {
            reserved_binds: AtomicU32::new(0),
            rr_cursor: AtomicUsize::new(0),
            sessions: RwLock::new(Vec::new()),
            stats: Arc::new(UserSmppStats::default()),
        }
    }
}

/// RAII guard for an atomically reserved bind slot under `max_bindings`.
///
/// Automatically releases the reservation when dropped (whether bind fails or the session closes).
pub struct BindReservation {
    bucket: Arc<UserBucket>,
}

impl Drop for BindReservation {
    fn drop(&mut self) {
        let mut cur = self.bucket.reserved_binds.load(Ordering::Acquire);
        while let Some(next) = cur.checked_sub(1) {
            match self.bucket.reserved_binds.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }
}

/// Concurrent registry of bound SMPP server sessions, atomic `max_bindings` slots,
/// round-robin RX/TRX delivery with failover, and live user unbind/ban controls.
pub struct SmppServerRegistry {
    next_session_id: AtomicU64,
    users: ConcurrentMap<CompactString, Arc<UserBucket>>,
    banned_uids: RwLock<HashSet<CompactString>>,
}

impl Default for SmppServerRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl SmppServerRegistry {
    pub fn new() -> Self {
        Self {
            next_session_id: AtomicU64::new(1),
            users: ConcurrentMap::new(),
            banned_uids: RwLock::new(HashSet::new()),
        }
    }

    pub fn next_session_id(&self) -> u64 {
        self.next_session_id.fetch_add(1, Ordering::Relaxed)
    }

    fn get_or_create_bucket(&self, system_id: &str) -> Arc<UserBucket> {
        if let Some(bucket) = self.users.read(system_id, |_, v| v.clone()) {
            return bucket;
        }
        self.users
            .entry(CompactString::new(system_id))
            .or_insert_with(|| Arc::new(UserBucket::new()))
            .get()
            .clone()
    }

    /// Atomically reserves a bind slot for `system_id` respecting `max_bindings`.
    ///
    /// Guarantees that under arbitrary concurrency (e.g. 32 simultaneous binds against
    /// `max_bindings = Some(4)`), strictly at most `max_bindings` reservations succeed.
    pub fn try_reserve_bind(
        &self,
        system_id: &str,
        max_bindings: Option<u32>,
    ) -> Option<BindReservation> {
        let bucket = self.get_or_create_bucket(system_id);
        let mut cur = bucket.reserved_binds.load(Ordering::Acquire);
        loop {
            if let Some(limit) = max_bindings
                && cur >= limit
            {
                return None;
            }
            let next = cur.checked_add(1)?;
            match bucket.reserved_binds.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(BindReservation { bucket }),
                Err(actual) => cur = actual,
            }
        }
    }

    pub fn is_banned(&self, uid: &str) -> bool {
        self.banned_uids.read().contains(uid)
    }

    pub fn unban_user(&self, uid: &str) {
        self.banned_uids.write().remove(uid);
    }

    pub fn user_stats(&self, system_id: &str) -> Arc<UserSmppStats> {
        self.get_or_create_bucket(system_id).stats.clone()
    }

    pub fn user_stats_snapshot(&self, system_id: &str) -> Option<UserSmppStatsSnapshot> {
        self.users
            .read(system_id, |k, b| b.stats.snapshot(k.as_str()))
    }

    pub fn all_user_stats_snapshots(&self) -> Vec<UserSmppStatsSnapshot> {
        let mut out = Vec::new();
        self.users.scan(|k, b| {
            out.push(b.stats.snapshot(k.as_str()));
        });
        out.sort_by(|a, b| a.system_id.cmp(&b.system_id));
        out
    }

    pub fn active_bind_count(&self, system_id: &str) -> usize {
        self.users
            .read(system_id, |_, b| b.sessions.read().len())
            .unwrap_or(0)
    }

    pub(crate) fn register_session(&self, session: RegisteredSession) -> Arc<UserSmppStats> {
        let bucket = self.get_or_create_bucket(&session.system_id);
        bucket.sessions.write().push(session);
        bucket.stats.clone()
    }

    pub(crate) fn unregister_session(&self, system_id: &str, session_id: u64) {
        if let Some(bucket) = self.users.read(system_id, |_, v| v.clone()) {
            bucket
                .sessions
                .write()
                .retain(|s| s.session_id != session_id);
        }
    }

    /// Delivers a `deliver_sm` PDU to `system_id` using round-robin across ONLY `BOUND_RX` and
    /// `BOUND_TRX` sessions, failing over automatically to surviving sibling binds if a session
    /// drops or times out.
    pub async fn deliver_to_user(
        &self,
        system_id: &str,
        pdu: DeliverSm,
        timeout: Duration,
    ) -> Result<CommandStatus, DeliverError> {
        self.deliver_with_failover(system_id, timeout, move |reply| {
            ServerSessionCmd::DeliverSm {
                pdu: Box::new(pdu.clone()),
                timeout,
                reply,
            }
        })
        .await
    }

    /// Delivers a `data_sm` PDU to `system_id` using round-robin across ONLY `BOUND_RX` and
    /// `BOUND_TRX` sessions, failing over automatically to surviving sibling binds if a session
    /// drops or times out.
    pub async fn deliver_data_sm(
        &self,
        system_id: &str,
        pdu: DataSm,
        timeout: Duration,
    ) -> Result<CommandStatus, DeliverError> {
        self.deliver_with_failover(system_id, timeout, move |reply| ServerSessionCmd::DataSm {
            pdu: Box::new(pdu.clone()),
            timeout,
            reply,
        })
        .await
    }

    async fn deliver_with_failover<F>(
        &self,
        system_id: &str,
        timeout: Duration,
        make_cmd: F,
    ) -> Result<CommandStatus, DeliverError>
    where
        F: Fn(oneshot::Sender<Result<CommandStatus, DeliverError>>) -> ServerSessionCmd,
    {
        let bucket = self
            .users
            .read(system_id, |_, v| v.clone())
            .ok_or_else(|| DeliverError::NoBoundReceiver(system_id.to_string()))?;

        let candidates: Vec<RegisteredSession> = {
            let guard = bucket.sessions.read();
            let rx_sessions: Vec<RegisteredSession> = guard
                .iter()
                .filter(|s| s.can_receive_deliver())
                .cloned()
                .collect();
            if rx_sessions.is_empty() {
                return Err(DeliverError::NoBoundReceiver(system_id.to_string()));
            }
            let start = bucket.rr_cursor.fetch_add(1, Ordering::Relaxed) % rx_sessions.len();
            let mut ordered = Vec::with_capacity(rx_sessions.len());
            ordered.extend_from_slice(&rx_sessions[start..]);
            ordered.extend_from_slice(&rx_sessions[..start]);
            ordered
        };

        let send_timeout = timeout.min(Duration::from_millis(500));
        let mut last_err = DeliverError::NoBoundReceiver(system_id.to_string());
        for candidate in candidates {
            let (tx, rx) = oneshot::channel();
            let cmd = make_cmd(tx);
            match tokio::time::timeout(send_timeout, candidate.cmd_tx.send(cmd)).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => {
                    last_err = DeliverError::SessionClosed;
                    continue;
                }
                Err(_) => {
                    last_err = DeliverError::Timeout;
                    continue;
                }
            }
            match tokio::time::timeout(timeout.saturating_add(Duration::from_millis(250)), rx).await
            {
                Ok(Ok(Ok(status))) => return Ok(status),
                Ok(Ok(Err(err @ DeliverError::EncodeFailed(_)))) => return Err(err),
                Ok(Ok(Err(err))) => {
                    last_err = err;
                    // Fail over to the next surviving RX/TRX sibling bind.
                    continue;
                }
                Ok(Err(_)) => {
                    last_err = DeliverError::SessionClosed;
                    continue;
                }
                Err(_) => {
                    last_err = DeliverError::Timeout;
                    continue;
                }
            }
        }

        Err(last_err)
    }

    /// Gracefully kicks all active sessions for `uid` (matching either `uid` or `system_id`)
    /// by sending a server-initiated `Unbind` PDU. If `ban` is `true`, future binds for `uid`
    /// are also marked banned.
    ///
    /// Returns the number of active sessions signalled.
    pub fn unbind_user(&self, uid: &str, ban: bool) -> usize {
        if ban {
            self.banned_uids.write().insert(CompactString::new(uid));
        }

        let mut buckets: Vec<Arc<UserBucket>> = Vec::new();
        self.users.scan(|_, v| {
            buckets.push(v.clone());
        });
        let mut kicked = 0;
        for bucket in buckets {
            let sessions: Vec<RegisteredSession> = bucket
                .sessions
                .read()
                .iter()
                .filter(|s| s.uid == uid || s.system_id == uid)
                .cloned()
                .collect();
            for session in sessions {
                if session.cmd_tx.try_send(ServerSessionCmd::Unbind).is_ok() {
                    kicked += 1;
                }
            }
        }
        kicked
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_user_stats_snapshots_and_missing_lookup() {
        let reg = SmppServerRegistry::new();
        assert!(reg.user_stats_snapshot("nobody").is_none());
        assert!(reg.all_user_stats_snapshots().is_empty());

        let bob = reg.user_stats("bob");
        bob.inc_bound(BindMode::Transceiver);
        bob.submit_sm_count.store(7, Ordering::Relaxed);

        let alice = reg.user_stats("alice");
        alice.inc_bound(BindMode::Transmitter);
        alice.throttled_error_count.store(2, Ordering::Relaxed);

        let alice_snap = reg
            .user_stats_snapshot("alice")
            .expect("alice snapshot present");
        assert_eq!(alice_snap.system_id, "alice");
        assert_eq!(alice_snap.bound_tx, 1);
        assert_eq!(alice_snap.bound_total, 1);
        assert_eq!(alice_snap.throttled_error_count, 2);

        let all = reg.all_user_stats_snapshots();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].system_id, "alice");
        assert_eq!(all[1].system_id, "bob");
        assert_eq!(all[1].bound_trx, 1);
        assert_eq!(all[1].submit_sm_count, 7);
    }

    #[tokio::test]
    async fn deliver_with_failover_skips_full_cmd_channel_without_deadlocking() {
        let reg = SmppServerRegistry::new();

        // Session 1: 1-slot channel pre-filled with no reader -> cmd_tx.send would block forever.
        let (stalled_tx, _stalled_rx) = mpsc::channel(1);
        stalled_tx
            .try_send(ServerSessionCmd::Unbind)
            .expect("fill 1-slot channel");
        reg.register_session(RegisteredSession {
            session_id: reg.next_session_id(),
            uid: CompactString::new("u1"),
            system_id: CompactString::new("sys_full"),
            bind_mode: BindMode::Receiver,
            cmd_tx: stalled_tx,
        });

        // Session 2: healthy sibling receiver that immediately responds ESME_ROK.
        let (healthy_tx, mut healthy_rx) = mpsc::channel(8);
        reg.register_session(RegisteredSession {
            session_id: reg.next_session_id(),
            uid: CompactString::new("u1"),
            system_id: CompactString::new("sys_full"),
            bind_mode: BindMode::Receiver,
            cmd_tx: healthy_tx,
        });

        let responder = tokio::spawn(async move {
            while let Some(cmd) = healthy_rx.recv().await {
                if let ServerSessionCmd::DeliverSm { reply, .. } = cmd {
                    let _ = reply.send(Ok(CommandStatus::EsmeRok));
                }
            }
        });

        for _ in 0..3 {
            let status = tokio::time::timeout(
                Duration::from_secs(1),
                reg.deliver_to_user("sys_full", DeliverSm::default(), Duration::from_millis(100)),
            )
            .await
            .expect("deliver_to_user must not deadlock on full cmd_tx")
            .expect("must fail over to healthy sibling");
            assert_eq!(status, CommandStatus::EsmeRok);
        }

        responder.abort();
    }
}
