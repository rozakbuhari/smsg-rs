use crate::ids::Uid;
use crate::user::User;
use compact_str::CompactString;
use governor::{DefaultKeyedRateLimiter, Quota};
use moka::sync::Cache;
use rand::RngCore;
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

/// Default base IP lockout duration after exceeding `max_failures_per_sec`.
pub const DEFAULT_LOCKOUT_DURATION: Duration = Duration::from_secs(30);

/// Maximum exponential backoff multiplier applied to repeated lockouts for the same IP
/// (`1x -> 2x -> 4x -> 8x -> 16x`).
pub const MAX_LOCKOUT_MULTIPLIER: u32 = 16;

/// Run `failure_limiter.retain_recent()` every N recorded failures to evict expired IPs.
const FAILURE_PRUNE_INTERVAL: u64 = 1024;

#[derive(Debug, Clone)]
struct CachedAuth {
    uid: Uid,
    auth_epoch: u64,
    needs_md5_upgrade: bool,
}

#[derive(Debug, Clone, Copy)]
struct BlockedIpEntry {
    blocked_until: Instant,
    strikes: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthSuccess {
    pub uid: Uid,
    pub needs_md5_upgrade: bool,
}

/// High-throughput, DoS-guarded credential verifier with 0ms revocation lag.
///
/// Cache keys are `(username, blake3::keyed_hash(proc_secret, password))`.
/// Every hit is validated against the caller's live `User` & `Group` snapshot
/// (`user.enabled && group_enabled && user.auth_epoch == cached.auth_epoch`).
pub struct AuthCache {
    process_key: [u8; 32],
    cache: Cache<(CompactString, [u8; 32]), CachedAuth>,
    argon_permits: Arc<Semaphore>,
    failure_limiter: DefaultKeyedRateLimiter<IpAddr>,
    blocked_ips: Cache<IpAddr, BlockedIpEntry>,
    base_lockout: Duration,
    failure_ops: AtomicU64,
    max_failure_entries: usize,
}

impl AuthCache {
    pub fn new(max_entries: u64, argon_concurrency: usize, max_failures_per_sec: u32) -> Self {
        Self::with_lockout(
            max_entries,
            argon_concurrency,
            max_failures_per_sec,
            DEFAULT_LOCKOUT_DURATION,
        )
    }

    /// Creates an `AuthCache` with an explicit base IP lockout duration.
    ///
    /// Repeated lockouts for the same IP escalate exponentially (`base_lockout * 2^(strikes-1)`)
    /// up to `base_lockout * MAX_LOCKOUT_MULTIPLIER`.
    pub fn with_lockout(
        max_entries: u64,
        argon_concurrency: usize,
        max_failures_per_sec: u32,
        base_lockout: Duration,
    ) -> Self {
        let mut process_key = [0u8; 32];
        rand::rng().fill_bytes(&mut process_key);
        let quota =
            Quota::per_second(NonZeroU32::new(max_failures_per_sec.max(1)).expect("non-zero"));
        // Keep strike history at least as long as the maximum backoff window so repeat
        // offenders escalate cleanly, while still bounding memory via `max_capacity`.
        let strike_ttl = base_lockout
            .saturating_mul(MAX_LOCKOUT_MULTIPLIER)
            .max(Duration::from_secs(300));
        let max_failure_entries = usize::try_from(max_entries).unwrap_or(usize::MAX).max(1024);
        Self {
            process_key,
            cache: Cache::builder()
                .max_capacity(max_entries)
                .time_to_live(Duration::from_secs(300))
                .build(),
            argon_permits: Arc::new(Semaphore::new(argon_concurrency.max(1))),
            failure_limiter: DefaultKeyedRateLimiter::keyed(quota),
            blocked_ips: Cache::builder()
                .max_capacity(max_entries)
                .time_to_live(strike_ttl)
                .build(),
            base_lockout,
            failure_ops: AtomicU64::new(0),
            max_failure_entries,
        }
    }

    /// Returns `true` if `ip` is currently within an active authentication lockout window.
    #[inline]
    pub fn is_ip_blocked(&self, ip: IpAddr) -> bool {
        self.blocked_ips
            .get(&ip)
            .is_some_and(|entry| Instant::now() < entry.blocked_until)
    }

    /// Records a failed authentication attempt from `ip` (including unknown usernames or
    /// unknown SMPP `system_id` probes to prevent unthrottled enumeration).
    ///
    /// Returns `true` if `ip` is now blocked.
    pub fn record_auth_failure(&self, ip: IpAddr) -> bool {
        let ops = self.failure_ops.fetch_add(1, Ordering::Relaxed) + 1;
        if ops.is_multiple_of(FAILURE_PRUNE_INTERVAL)
            || self.failure_limiter.len() > self.max_failure_entries
        {
            self.prune_failure_limiter();
        }

        if self.is_ip_blocked(ip) {
            return true;
        }

        if self.failure_limiter.check_key(&ip).is_err() {
            let prev_strikes = self.blocked_ips.get(&ip).map_or(0, |e| e.strikes);
            let strikes = prev_strikes.saturating_add(1);
            let mult = 1u32
                .checked_shl(strikes.saturating_sub(1).min(4))
                .unwrap_or(MAX_LOCKOUT_MULTIPLIER)
                .min(MAX_LOCKOUT_MULTIPLIER);
            let lockout = self.base_lockout.saturating_mul(mult);
            self.blocked_ips.insert(
                ip,
                BlockedIpEntry {
                    blocked_until: Instant::now() + lockout,
                    strikes,
                },
            );
            return true;
        }
        false
    }

    /// Evicts stale IP entries from `failure_limiter` to prevent unbounded memory growth.
    pub fn prune_failure_limiter(&self) {
        self.failure_limiter.retain_recent();
        self.failure_limiter.shrink_to_fit();
    }

    /// Current number of tracked IP keys in `failure_limiter`.
    #[inline]
    pub fn failure_limiter_len(&self) -> usize {
        self.failure_limiter.len()
    }

    /// Fast synchronous check against the in-memory keyed-BLAKE3 cache.
    #[inline]
    pub fn try_verify_cached(
        &self,
        user: &User,
        group_enabled: bool,
        password: &str,
    ) -> Option<AuthSuccess> {
        if !user.enabled || !group_enabled {
            return None;
        }
        let digest = blake3::keyed_hash(&self.process_key, password.as_bytes());
        let key = (user.username.clone(), *digest.as_bytes());
        let entry = self.cache.get(&key)?;
        if entry.uid == user.uid && entry.auth_epoch == user.auth_epoch {
            Some(AuthSuccess {
                uid: entry.uid,
                needs_md5_upgrade: entry.needs_md5_upgrade,
            })
        } else {
            self.cache.invalidate(&key);
            None
        }
    }

    /// Full verification (fast cache hit -> 0 allocations/no blocking; cache miss -> bounded Argon2id/MD5).
    pub async fn verify(
        &self,
        user: &User,
        group_enabled: bool,
        password: &str,
        peer_ip: Option<IpAddr>,
    ) -> Option<AuthSuccess> {
        if !user.enabled || !group_enabled {
            return None;
        }
        if let Some(hit) = self.try_verify_cached(user, group_enabled, password) {
            return Some(hit);
        }
        if let Some(ip) = peer_ip
            && self.is_ip_blocked(ip)
        {
            return None;
        }

        let pw_hash = user.password.clone();
        let pw_owned = password.to_owned();
        let ok = if pw_hash.is_legacy_md5() {
            pw_hash.verify(&pw_owned)
        } else {
            let _permit = self.argon_permits.acquire().await.ok()?;
            // Re-check cache after acquiring permit to collapse TTL-rollover stampedes.
            if let Some(hit) = self.try_verify_cached(user, group_enabled, password) {
                return Some(hit);
            }
            tokio::task::spawn_blocking(move || pw_hash.verify(&pw_owned))
                .await
                .unwrap_or(false)
        };

        if !ok {
            if let Some(ip) = peer_ip {
                self.record_auth_failure(ip);
            }
            return None;
        }

        let digest = blake3::keyed_hash(&self.process_key, password.as_bytes());
        let key = (user.username.clone(), *digest.as_bytes());
        let needs_md5_upgrade = user.password.is_legacy_md5();
        self.cache.insert(
            key,
            CachedAuth {
                uid: user.uid.clone(),
                auth_epoch: user.auth_epoch,
                needs_md5_upgrade,
            },
        );
        Some(AuthSuccess {
            uid: user.uid.clone(),
            needs_md5_upgrade,
        })
    }
}

impl Default for AuthCache {
    fn default() -> Self {
        Self::new(100_000, 4, 20)
    }
}
