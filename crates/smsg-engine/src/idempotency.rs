//! Bounded, single-flight idempotency deduplication cache for MT submissions.

use crate::config::EngineConfig;
use crate::ingress::MtSubmitResult;
use compact_str::CompactString;
use moka::future::Cache;
use smsg_core::{GatewayError, Money, Uid};
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use uuid::Uuid;

/// Maximum permitted length of a client-supplied `idempotency_key` (in printable ASCII bytes).
pub const MAX_IDEMPOTENCY_KEY_LEN: usize = 128;

/// Validates a client-supplied idempotency key: non-empty, non-blank, at most 128 bytes,
/// and strictly printable ASCII (`0x20..=0x7E`).
pub fn validate_idempotency_key(key: &str) -> Result<(), GatewayError> {
    if key.is_empty() || key.trim().is_empty() {
        return Err(GatewayError::Validation(
            "idempotency_key must not be empty".into(),
        ));
    }
    if key.len() > MAX_IDEMPOTENCY_KEY_LEN {
        return Err(GatewayError::Validation(format!(
            "idempotency_key exceeds maximum length of {MAX_IDEMPOTENCY_KEY_LEN} characters"
        )));
    }
    if !key.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
        return Err(GatewayError::Validation(
            "idempotency_key must contain only printable ASCII characters".into(),
        ));
    }
    Ok(())
}

/// Cached accepted outcome stored in [`IdempotencyCache`] per `(Uid, idempotency_key)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdempotencyEntry {
    pub msg_id: Uuid,
    pub custom_message_id: Option<CompactString>,
    pub parts: usize,
    pub unit_rate_micros: i64,
    pub short_circuit: bool,
    pub traceparent: Option<String>,
    /// Canonical BLAKE3 fingerprint of the normalized submission payload, used to detect
    /// accidental reuse of the same `idempotency_key` with different parameters (`409 Conflict`).
    pub request_fingerprint: [u8; 32],
}

impl IdempotencyEntry {
    /// Builds an [`IdempotencyEntry`] from an accepted [`MtSubmitResult`] and its canonical
    /// payload fingerprint.
    pub fn from_submit_result(res: &MtSubmitResult, request_fingerprint: [u8; 32]) -> Self {
        Self {
            msg_id: res.msg_id,
            custom_message_id: res.custom_message_id.clone(),
            parts: res.parts,
            unit_rate_micros: res.unit_rate_micros,
            short_circuit: res.short_circuit,
            traceparent: res.traceparent.clone(),
            request_fingerprint,
        }
    }

    /// Materializes an [`MtSubmitResult`] from this cached entry with `idempotency_replayed` set.
    pub fn into_submit_result(self, idempotency_replayed: bool) -> MtSubmitResult {
        MtSubmitResult {
            msg_id: self.msg_id,
            parts: self.parts,
            unit_rate: Money::from_micros(self.unit_rate_micros),
            unit_rate_micros: self.unit_rate_micros,
            short_circuit: self.short_circuit,
            custom_message_id: self.custom_message_id,
            traceparent: self.traceparent,
            idempotency_replayed,
        }
    }
}

/// Bounded TTL cache with single-flight in-flight request coalescing keyed by `(Uid, CompactString)`.
///
/// Concurrent identical submissions share one execution of the underlying submit future via
/// `moka::future::Cache::try_get_with`: only the leader bills and enqueues the SMS, while waiters
/// and subsequent retries receive the identical accepted [`IdempotencyEntry`] marked as replayed.
///
/// The leader lookup/execution runs inside a detached `tokio::spawn` task so a client disconnect
/// mid-flight cannot cancel an in-progress commit or leave the cache unpopulated for retries.
/// Failed submissions (`Err(_)`) are never cached. Reusing an `idempotency_key` with a different
/// `request_fingerprint` returns `GatewayError::Conflict`.
pub struct IdempotencyCache {
    enabled: bool,
    cache: Cache<(Uid, CompactString), IdempotencyEntry>,
}

impl IdempotencyCache {
    /// Creates an [`IdempotencyCache`] with explicit capacity and TTL.
    /// Passing `max_entries == 0` or a zero `ttl` disables caching cleanly.
    pub fn new(max_entries: u64, ttl: Duration) -> Self {
        let enabled = max_entries > 0 && !ttl.is_zero();
        let cache = Cache::builder()
            .max_capacity(max_entries)
            .time_to_live(ttl)
            .build();
        Self { enabled, cache }
    }

    /// Creates an [`IdempotencyCache`] sized from [`EngineConfig`].
    pub fn from_config(config: &EngineConfig) -> Self {
        Self::new(
            config.idempotency_max_entries,
            Duration::from_secs(config.idempotency_ttl_secs),
        )
    }

    /// Executes `f` at most once per `(uid, key)` within the TTL window, coalescing concurrent
    /// in-flight callers and shielding the leader from client-side cancellation.
    ///
    /// Returns `Ok((entry, replayed))` where `replayed == false` for the leader that executed `f`
    /// and `replayed == true` for cache hits or coalesced concurrent waiters.
    /// Returns `Err(GatewayError::Conflict(_))` if the cached entry's `request_fingerprint`
    /// differs from `request_fingerprint`.
    pub async fn get_or_try_execute<F, Fut>(
        &self,
        uid: Uid,
        key: CompactString,
        request_fingerprint: [u8; 32],
        f: F,
    ) -> Result<(IdempotencyEntry, bool), GatewayError>
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = Result<MtSubmitResult, GatewayError>> + Send + 'static,
    {
        if !self.enabled {
            let res = f().await?;
            return Ok((
                IdempotencyEntry::from_submit_result(&res, request_fingerprint),
                false,
            ));
        }

        let cache = self.cache.clone();
        let executed = Arc::new(AtomicBool::new(false));
        let executed_flag = Arc::clone(&executed);

        // Spawn so dropping the caller's future (e.g. HTTP/gRPC client timeout) cannot cancel
        // Moka's single-flight init mid-commit and cause retries to double-bill/double-send.
        let join_res = tokio::spawn(async move {
            let init = async move {
                executed_flag.store(true, Ordering::Release);
                let res = f().await?;
                Ok::<IdempotencyEntry, GatewayError>(IdempotencyEntry::from_submit_result(
                    &res,
                    request_fingerprint,
                ))
            };
            cache.try_get_with((uid, key), init).await
        })
        .await;

        let cache_res = join_res
            .map_err(|e| GatewayError::Internal(format!("idempotency leader task failed: {e}")))?;

        match cache_res {
            Ok(entry) => {
                let replayed = !executed.load(Ordering::Acquire);
                if entry.request_fingerprint != request_fingerprint {
                    return Err(GatewayError::Conflict(
                        "idempotency_key was already used with a different request payload".into(),
                    ));
                }
                Ok((entry, replayed))
            }
            Err(arc_err) => Err((*arc_err).clone()),
        }
    }

    /// Returns the cached entry for `(uid, key)` if present (without extending TTL).
    pub async fn get(&self, uid: &Uid, key: &str) -> Option<IdempotencyEntry> {
        if !self.enabled {
            return None;
        }
        self.cache
            .get(&(uid.clone(), CompactString::new(key)))
            .await
    }
}
