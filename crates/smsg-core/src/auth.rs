use crate::ids::Uid;
use crate::user::User;
use compact_str::CompactString;
use governor::{DefaultKeyedRateLimiter, Quota};
use moka::sync::Cache;
use rand::RngCore;
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;

#[derive(Debug, Clone)]
struct CachedAuth {
    uid: Uid,
    auth_epoch: u64,
    needs_md5_upgrade: bool,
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
    blocked_ips: Cache<IpAddr, ()>,
}

impl AuthCache {
    pub fn new(max_entries: u64, argon_concurrency: usize, max_failures_per_sec: u32) -> Self {
        let mut process_key = [0u8; 32];
        rand::rng().fill_bytes(&mut process_key);
        let quota =
            Quota::per_second(NonZeroU32::new(max_failures_per_sec.max(1)).expect("non-zero"));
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
                .time_to_live(Duration::from_secs(1))
                .build(),
        }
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
            && self.blocked_ips.contains_key(&ip)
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
            if let Some(ip) = peer_ip
                && self.failure_limiter.check_key(&ip).is_err()
            {
                self.blocked_ips.insert(ip, ());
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
