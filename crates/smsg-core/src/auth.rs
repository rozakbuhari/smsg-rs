use crate::ids::Uid;
use crate::user::User;
use compact_str::CompactString;
use governor::clock::DefaultClock;
use governor::state::{InMemoryState, NotKeyed};
use governor::{Quota, RateLimiter};
use moka::sync::Cache;
use rand::RngCore;
use std::net::{IpAddr, Ipv6Addr};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

type DirectRateLimiter = RateLimiter<NotKeyed, InMemoryState, DefaultClock>;

/// Default base IP lockout duration after exceeding `max_failures_per_sec`.
pub const DEFAULT_LOCKOUT_DURATION: Duration = Duration::from_secs(30);

/// Maximum exponential backoff multiplier applied to repeated lockouts for the same IP
/// (`1x -> 2x -> 4x -> 8x -> 16x`).
pub const MAX_LOCKOUT_MULTIPLIER: u32 = 16;

/// Maximum password length accepted by [`AuthCache::verify`] before rejecting without hashing.
pub const MAX_AUTH_PASSWORD_BYTES: usize = 1024;

/// Maximum time an authentication attempt will wait for an Argon2id concurrency permit.
pub const DEFAULT_ARGON_WAIT_TIMEOUT: Duration = Duration::from_secs(5);

/// Normalizes an IP address into its authentication rate-limit / lockout bucket.
///
/// - IPv4-mapped IPv6 (`::ffff:a.b.c.d`) maps to `IpAddr::V4(a.b.c.d)` so dual-stack
///   listeners share one bucket with native IPv4 connections.
/// - Non-mapped IPv6 addresses are masked to their `/64` network prefix so a single
///   IPv6 allocation cannot rotate host bits to bypass lockouts or flood the tracker.
#[inline]
pub fn normalize_auth_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let segs = v6.segments();
                IpAddr::V6(Ipv6Addr::new(
                    segs[0], segs[1], segs[2], segs[3], 0, 0, 0, 0,
                ))
            }
        },
    }
}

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

struct FailureBucket {
    limiter: DirectRateLimiter,
    /// Monotonic nanoseconds since `AuthCache::started_at` when this bucket returns to full burst.
    tat_nanos: AtomicU64,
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
    argon_wait_timeout: Duration,
    failure_quota: Quota,
    failure_replenish_nanos: u64,
    failure_limiters: Cache<IpAddr, Arc<FailureBucket>>,
    blocked_ips: Cache<IpAddr, BlockedIpEntry>,
    base_lockout: Duration,
    started_at: Instant,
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
        let rate = max_failures_per_sec.max(1);
        let failure_quota = Quota::per_second(NonZeroU32::new(rate).expect("non-zero"));
        let failure_replenish_nanos = (1_000_000_000u64 / u64::from(rate)).max(1);
        // Keep strike history at least as long as the maximum backoff window so repeat
        // offenders escalate cleanly, while still bounding memory via `max_capacity`.
        let strike_ttl = base_lockout
            .saturating_mul(MAX_LOCKOUT_MULTIPLIER)
            .max(Duration::from_secs(300));
        let max_failure_entries = max_entries.max(1024);
        Self {
            process_key,
            cache: Cache::builder()
                .max_capacity(max_entries)
                .time_to_live(Duration::from_secs(300))
                .build(),
            argon_permits: Arc::new(Semaphore::new(argon_concurrency.max(1))),
            argon_wait_timeout: DEFAULT_ARGON_WAIT_TIMEOUT,
            failure_quota,
            failure_replenish_nanos,
            failure_limiters: Cache::builder()
                .max_capacity(max_failure_entries)
                .time_to_idle(Duration::from_secs(60))
                .support_invalidation_closures()
                .build(),
            blocked_ips: Cache::builder()
                .max_capacity(max_entries.max(1024))
                .time_to_live(strike_ttl)
                .build(),
            base_lockout,
            started_at: Instant::now(),
        }
    }

    /// Returns `true` if `ip` is currently within an active authentication lockout window.
    #[inline]
    pub fn is_ip_blocked(&self, ip: IpAddr) -> bool {
        let norm = normalize_auth_ip(ip);
        self.blocked_ips
            .get(&norm)
            .is_some_and(|entry| Instant::now() < entry.blocked_until)
    }

    /// Records a failed authentication attempt from `ip` (including unknown usernames or
    /// unknown SMPP `system_id` probes to prevent unthrottled enumeration).
    ///
    /// Returns `true` if `ip` is now blocked.
    pub fn record_auth_failure(&self, ip: IpAddr) -> bool {
        let norm = normalize_auth_ip(ip);
        if self.is_ip_blocked(norm) {
            return true;
        }

        let now_nanos = self.started_at.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        let max_tat = now_nanos.saturating_add(1_000_000_000);
        let replenish = self.failure_replenish_nanos;
        let init_tat = now_nanos.saturating_add(replenish).min(max_tat);
        let quota = self.failure_quota;
        let mut inserted = false;
        let bucket = self.failure_limiters.get_with(norm, || {
            inserted = true;
            Arc::new(FailureBucket {
                limiter: RateLimiter::direct(quota),
                tat_nanos: AtomicU64::new(init_tat),
            })
        });

        if !inserted {
            let _ = bucket
                .tat_nanos
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |prev| {
                    Some(prev.max(now_nanos).saturating_add(replenish).min(max_tat))
                });
        }

        if bucket.limiter.check().is_err() {
            let prev_strikes = self.blocked_ips.get(&norm).map_or(0, |e| e.strikes);
            let strikes = prev_strikes.saturating_add(1);
            let mult = 1u32
                .checked_shl(strikes.saturating_sub(1).min(4))
                .unwrap_or(MAX_LOCKOUT_MULTIPLIER)
                .min(MAX_LOCKOUT_MULTIPLIER);
            let lockout = self.base_lockout.saturating_mul(mult);
            self.blocked_ips.insert(
                norm,
                BlockedIpEntry {
                    blocked_until: Instant::now() + lockout,
                    strikes,
                },
            );
            return true;
        }
        false
    }

    /// Evicts replenished IP entries from `failure_limiters` and flushes pending `moka` tasks.
    pub fn prune_failure_limiter(&self) {
        let now_nanos = self.started_at.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        let _ = self
            .failure_limiters
            .invalidate_entries_if(move |_, bucket| {
                now_nanos >= bucket.tat_nanos.load(Ordering::Relaxed)
            });
        self.failure_limiters.run_pending_tasks();
    }

    /// Current number of tracked IP keys in `failure_limiters`.
    #[inline]
    pub fn failure_limiter_len(&self) -> usize {
        self.failure_limiters.run_pending_tasks();
        self.failure_limiters.entry_count() as usize
    }

    /// Fast synchronous check against the in-memory keyed-BLAKE3 cache.
    #[inline]
    pub fn try_verify_cached(
        &self,
        user: &User,
        group_enabled: bool,
        password: &str,
    ) -> Option<AuthSuccess> {
        if !user.enabled || !group_enabled || password.len() > MAX_AUTH_PASSWORD_BYTES {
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
        let norm_ip = peer_ip.map(normalize_auth_ip);
        if let Some(ip) = norm_ip
            && self.is_ip_blocked(ip)
        {
            return None;
        }
        if password.len() > MAX_AUTH_PASSWORD_BYTES {
            if let Some(ip) = norm_ip {
                self.record_auth_failure(ip);
            }
            return None;
        }
        if let Some(hit) = self.try_verify_cached(user, group_enabled, password) {
            return Some(hit);
        }

        let pw_hash = user.password.clone();
        let pw_owned = password.to_owned();
        let ok = if pw_hash.is_legacy_md5() {
            pw_hash.verify(&pw_owned)
        } else {
            let Ok(Ok(_permit)) =
                tokio::time::timeout(self.argon_wait_timeout, self.argon_permits.acquire()).await
            else {
                return None;
            };
            // Re-check lockout after acquiring permit to collapse queued bad-password stampedes.
            if let Some(ip) = norm_ip
                && self.is_ip_blocked(ip)
            {
                return None;
            }
            // Re-check cache after acquiring permit to collapse TTL-rollover stampedes.
            if let Some(hit) = self.try_verify_cached(user, group_enabled, password) {
                return Some(hit);
            }
            tokio::task::spawn_blocking(move || pw_hash.verify(&pw_owned))
                .await
                .unwrap_or(false)
        };

        if !ok {
            if let Some(ip) = norm_ip {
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
