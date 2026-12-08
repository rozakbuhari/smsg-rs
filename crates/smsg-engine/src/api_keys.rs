//! Revocable Bearer API key generation, constant-time BLAKE3 verification, and debounced
//! `last_used_at` tracking.

use crate::metrics::GatewayTelemetry;
use chrono::Utc;
use moka::sync::Cache;
use rand::RngCore;
use smsg_core::{AuthCache, GatewayError, Uid, User};
use smsg_router::SnapshotStore;
use smsg_store::{AnyConfigStore, ApiKeyRecord, ConfigStore};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tracing::debug;
use uuid::Uuid;

/// Fixed prefix identifying revocable gateway Bearer API keys.
pub const API_KEY_PREFIX: &str = "smsg_live_";

/// Number of random bytes used for the lookup prefix (encoded as 12 hex characters).
const PREFIX_RANDOM_BYTES: usize = 6;
/// Number of random bytes used for the secret portion (encoded as 48 hex characters).
const SECRET_RANDOM_BYTES: usize = 24;
/// Expected hex character length of the lookup prefix segment.
pub const API_KEY_PREFIX_HEX_LEN: usize = PREFIX_RANDOM_BYTES * 2;
/// Expected hex character length of the secret segment.
pub const API_KEY_SECRET_HEX_LEN: usize = SECRET_RANDOM_BYTES * 2;
/// Maximum allowed API key display name length.
pub const MAX_API_KEY_NAME_LEN: usize = 128;

/// Returns `true` if `token` starts with the gateway API key prefix (`smsg_live_`).
#[inline]
pub fn is_api_key_token(token: &str) -> bool {
    token.starts_with(API_KEY_PREFIX)
}

/// Computes the canonical lowercase hex BLAKE3 digest of a full API key token.
#[inline]
pub fn hash_api_key(full_key: &str) -> String {
    blake3::hash(full_key.as_bytes()).to_hex().to_string()
}

/// Verifies `full_key` against a stored BLAKE3 hex digest in constant time.
#[inline]
pub fn verify_api_key_hash(full_key: &str, expected_hash: &str) -> bool {
    let actual = blake3::hash(full_key.as_bytes()).to_hex();
    bool::from(actual.as_bytes().ct_eq(expected_hash.as_bytes()))
}

/// Validates the strict `smsg_live_<12-hex>_<48-hex>` wire format and extracts the indexed
/// lookup prefix (`smsg_live_<12-hex>`).
pub fn parse_api_key_prefix(token: &str) -> Option<String> {
    let rest = token.strip_prefix(API_KEY_PREFIX)?;
    let (prefix_hex, secret_hex) = rest.split_once('_')?;
    if prefix_hex.len() != API_KEY_PREFIX_HEX_LEN
        || secret_hex.len() != API_KEY_SECRET_HEX_LEN
        || !prefix_hex.bytes().all(|b| b.is_ascii_hexdigit())
        || !secret_hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    Some(format!("{API_KEY_PREFIX}{prefix_hex}"))
}

/// Generates a new cryptographically random API key and its persistent [`ApiKeyRecord`].
///
/// Format: `smsg_live_<12-char-hex-prefix>_<48-char-hex-secret>`.
pub fn generate_api_key(
    uid: Uid,
    name: String,
    scopes: Vec<String>,
    expires_at: Option<i64>,
) -> Result<(ApiKeyRecord, String), GatewayError> {
    let trimmed_name = name.trim();
    if trimmed_name.is_empty() || trimmed_name.len() > MAX_API_KEY_NAME_LEN {
        return Err(GatewayError::Validation(format!(
            "API key name must be 1..={MAX_API_KEY_NAME_LEN} characters"
        )));
    }
    let now = Utc::now().timestamp();
    if let Some(exp) = expires_at
        && exp <= 0
    {
        return Err(GatewayError::Validation(
            "API key expires_at must be a positive Unix timestamp".into(),
        ));
    }

    let mut prefix_bytes = [0u8; PREFIX_RANDOM_BYTES];
    let mut secret_bytes = [0u8; SECRET_RANDOM_BYTES];
    let mut rng = rand::rng();
    rng.fill_bytes(&mut prefix_bytes);
    rng.fill_bytes(&mut secret_bytes);

    let prefix_hex = hex::encode(prefix_bytes);
    let secret_hex = hex::encode(secret_bytes);
    let key_prefix = format!("{API_KEY_PREFIX}{prefix_hex}");
    let full_key = format!("{key_prefix}_{secret_hex}");
    let key_hash = hash_api_key(&full_key);

    let mut normalized_scopes = Vec::with_capacity(scopes.len());
    for raw_scope in scopes {
        let trimmed = raw_scope.trim();
        if trimmed.is_empty() {
            return Err(GatewayError::Validation(
                "API key scope entries must not be empty or whitespace".into(),
            ));
        }
        normalized_scopes.push(trimmed.to_owned());
    }

    let record = ApiKeyRecord {
        key_id: Uuid::now_v7().to_string(),
        key_prefix,
        key_hash,
        uid,
        name: trimmed_name.to_owned(),
        scopes: normalized_scopes,
        created_at: now,
        expires_at,
        revoked_at: None,
        last_used_at: None,
    };

    Ok((record, full_key))
}

/// Bounded debouncer ensuring `touch_api_key_last_used` writes occur at most once per minute
/// per `key_id` so high-rate Bearer API key traffic does not hammer the config database.
#[derive(Clone)]
pub(crate) struct ApiKeyTouchDebouncer {
    recent: Cache<String, ()>,
}

impl ApiKeyTouchDebouncer {
    pub(crate) fn new() -> Self {
        Self {
            recent: Cache::builder()
                .max_capacity(100_000)
                .time_to_live(Duration::from_secs(60))
                .build(),
        }
    }

    /// Returns `true` if `key_id` has not been touched recently and marks it as touched.
    pub(crate) fn should_touch(&self, key_id: &str) -> bool {
        if self.recent.get(key_id).is_some() {
            return false;
        }
        self.recent.insert(key_id.to_owned(), ());
        true
    }
}

/// Shared Bearer API key authentication routine used by both
/// [`crate::GatewayEngine::authenticate_api_key`] and the MT ingress pipeline.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn authenticate_api_key_with_stores(
    config_store: &Arc<AnyConfigStore>,
    snapshots: &Arc<SnapshotStore>,
    auth_cache: &Arc<AuthCache>,
    debouncer: &ApiKeyTouchDebouncer,
    telemetry: &GatewayTelemetry,
    bearer_token: &str,
    required_scope: Option<&str>,
    peer_ip: Option<IpAddr>,
) -> Result<User, GatewayError> {
    if let Some(ip) = peer_ip
        && auth_cache.is_ip_blocked(ip)
    {
        telemetry
            .auth_ip_lockouts_total
            .fetch_add(1, Ordering::Relaxed);
        return Err(GatewayError::Authentication("api_key".into()));
    }

    let record_failure = |ip_opt: Option<IpAddr>| {
        if let Some(ip) = ip_opt
            && auth_cache.record_auth_failure(ip)
        {
            telemetry
                .auth_ip_lockouts_total
                .fetch_add(1, Ordering::Relaxed);
        }
    };

    let Some(key_prefix) = parse_api_key_prefix(bearer_token) else {
        record_failure(peer_ip);
        return Err(GatewayError::Authentication("api_key".into()));
    };

    let record = config_store
        .get_api_key_by_prefix(&key_prefix)
        .await
        .map_err(|e| GatewayError::Internal(format!("get_api_key_by_prefix failed: {e}")))?;

    let Some(record) = record else {
        record_failure(peer_ip);
        return Err(GatewayError::Authentication("api_key".into()));
    };

    if !verify_api_key_hash(bearer_token, &record.key_hash) {
        record_failure(peer_ip);
        return Err(GatewayError::Authentication("api_key".into()));
    }

    let now = Utc::now().timestamp();
    if record.revoked_at.is_some() || record.expires_at.is_some_and(|exp| now >= exp) {
        record_failure(peer_ip);
        return Err(GatewayError::Authentication("api_key".into()));
    }

    let snapshot = snapshots.load();
    let Some(user) = snapshot.users_by_uid.get(&record.uid) else {
        return Err(GatewayError::Authentication("api_key".into()));
    };
    if !user.enabled || !snapshot.is_group_enabled(&user.gid) {
        return Err(GatewayError::Authentication("api_key".into()));
    }

    if let Some(ip) = peer_ip
        && !user.smpps.is_ip_allowed(ip)
    {
        return Err(GatewayError::Authorization(
            "client IP not in user ip_allowlist".into(),
        ));
    }

    if let Some(scope) = required_scope
        && !record.scopes.is_empty()
        && !record.scopes.iter().any(|s| s == scope || s == "*")
    {
        return Err(GatewayError::Authorization(format!(
            "API key missing required scope '{scope}'"
        )));
    }

    if debouncer.should_touch(&record.key_id) {
        let store = Arc::clone(config_store);
        let key_id = record.key_id.clone();
        tokio::spawn(async move {
            if let Err(err) = store.touch_api_key_last_used(&key_id, now).await {
                debug!(key_id = %key_id, error = %err, "failed to update API key last_used_at");
            }
        });
    }

    Ok(user.clone())
}
