use crate::error::{StoreError, StoreResult};
use crate::traits::{DlrKey, DlrOrigin, DlrReceiptRecord, DlrRegistration, DlrStore};
use crate::wire::{
    WireDlrDispatched, WireDlrEntry, WireDlrEntryState, WireDlrReceiptRecord, WireDlrRegistration,
    WireEarlyReceipts, WireStoredDlrRegistration,
};
use chrono::{DateTime, Utc};
use fjall::config::{BloomConstructionPolicy, FilterPolicy, FilterPolicyEntry};
use fjall::{Database, Keyspace, KeyspaceCreateOptions};
use moka::sync::Cache;
use parking_lot::{Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard};
use smallvec::{SmallVec, smallvec};
use std::collections::BTreeMap;
use std::hash::{Hash, Hasher};
use std::path::Path;
use std::sync::atomic::{AtomicI64, Ordering};
use tracing::{debug, warn};
use uuid::Uuid;

const DLR_KS_PREFIX: &str = "dlr_";
const SHARD_COUNT: usize = 64;
const MAX_EARLY_RECEIPTS: usize = 8;
const DEFAULT_DLR_EXPIRY_SECS: u64 = 72 * 3600;

/// Configuration for the hourly Bloom-filtered `fjall` + `moka` DLR store.
#[derive(Debug, Clone)]
pub struct DlrConfig {
    /// Hard memory cap for fjall's block cache when opening a standalone DB (default: 128 MiB).
    pub cache_size_bytes: u64,
    /// Hot `moka` cache entry capacity (default: 1,500,000).
    pub moka_max_capacity: u64,
    /// Pending-message origin cache capacity (default: 500,000).
    pub pending_msg_capacity: u64,
    /// Number of hours to retain hourly `dlr_<epoch_hour>` keyspaces before O(1) eviction (default: 72).
    pub retention_hours: u64,
}

impl Default for DlrConfig {
    fn default() -> Self {
        Self {
            cache_size_bytes: 128 * 1024 * 1024,
            moka_max_capacity: 1_500_000,
            pending_msg_capacity: 500_000,
            retention_hours: 72,
        }
    }
}

#[derive(Debug, Clone)]
struct StoredRegistration {
    reg: DlrRegistration,
    expires_at_unix: Option<i64>,
}

impl StoredRegistration {
    fn new(reg: DlrRegistration, now_unix: i64, default_ttl_secs: u64) -> Self {
        let ttl = if reg.expiry_secs > 0 {
            reg.expiry_secs
        } else if default_ttl_secs > 0 {
            default_ttl_secs
        } else {
            DEFAULT_DLR_EXPIRY_SECS
        };
        let ttl_i64 = i64::try_from(ttl).unwrap_or(i64::MAX / 2);
        Self {
            reg,
            expires_at_unix: Some(now_unix.saturating_add(ttl_i64)),
        }
    }

    fn is_expired(&self, now_unix: i64) -> bool {
        self.expires_at_unix.is_some_and(|exp| now_unix >= exp)
    }
}

#[derive(Debug, Clone)]
enum DlrEntry {
    Registered(StoredRegistration),
    EarlyReceipts(SmallVec<[DlrReceiptRecord; 1]>),
    Dispatched,
}

impl DlrEntry {
    fn encode(&self) -> StoreResult<Vec<u8>> {
        let state = match self {
            Self::Dispatched => WireDlrEntryState::Dispatched(WireDlrDispatched {}),
            Self::Registered(stored) => {
                WireDlrEntryState::Registered(Box::new(WireStoredDlrRegistration {
                    reg: Some(WireDlrRegistration::from(&stored.reg)),
                    expires_at_unix: stored.expires_at_unix,
                }))
            }
            Self::EarlyReceipts(receipts) => WireDlrEntryState::EarlyReceipts(WireEarlyReceipts {
                receipts: receipts.iter().map(WireDlrReceiptRecord::from).collect(),
            }),
        };
        Ok(WireDlrEntry { state: Some(state) }.encode_dlr())
    }

    fn decode(bytes: &[u8]) -> StoreResult<Self> {
        let wire = WireDlrEntry::decode_dlr(bytes)?;
        match wire.state {
            Some(WireDlrEntryState::Dispatched(_)) => Ok(Self::Dispatched),
            Some(WireDlrEntryState::Registered(stored)) => {
                let reg = stored
                    .reg
                    .ok_or_else(|| StoreError::Codec("missing dlr.reg".into()))?
                    .try_into()?;
                Ok(Self::Registered(StoredRegistration {
                    reg,
                    expires_at_unix: stored.expires_at_unix,
                }))
            }
            Some(WireDlrEntryState::EarlyReceipts(early)) => {
                let receipts = early
                    .receipts
                    .into_iter()
                    .map(DlrReceiptRecord::from)
                    .collect();
                Ok(Self::EarlyReceipts(receipts))
            }
            None => Err(StoreError::Codec("missing WireDlrEntry state".into())),
        }
    }
}

#[derive(Debug, Clone)]
struct CachedDlrEntry {
    hour_bucket: i64,
    entry: DlrEntry,
}

#[derive(Debug, Clone)]
struct PendingOrigin {
    origin: DlrOrigin,
    expires_at: DateTime<Utc>,
}

struct LockedHourKeyspace<'a> {
    _guard: RwLockReadGuard<'a, BTreeMap<i64, Keyspace>>,
    target_hour: i64,
    ks: Keyspace,
}

/// Hourly Bloom-filtered `fjall` keyspace + `moka` cache DLR correlation store.
pub struct StandaloneDlrStore {
    db: Database,
    config: DlrConfig,
    cache: Cache<DlrKey, CachedDlrEntry>,
    pending_msgs: Cache<Uuid, PendingOrigin>,
    hour_keyspaces: RwLock<BTreeMap<i64, Keyspace>>,
    min_valid_hour: AtomicI64,
    shards: [Mutex<()>; SHARD_COUNT],
}

impl StandaloneDlrStore {
    /// Opens a standalone `fjall` database at `path` for DLR storage.
    pub fn open(path: impl AsRef<Path>, config: DlrConfig) -> StoreResult<Self> {
        let db = Database::builder(path)
            .cache_size(config.cache_size_bytes)
            .open()?;
        Self::open_with_db(db, config)
    }

    /// Opens the DLR store on an existing `fjall::Database`.
    pub fn open_with_db(db: Database, config: DlrConfig) -> StoreResult<Self> {
        let mut hour_keyspaces = BTreeMap::new();
        for name in db.list_keyspace_names() {
            let s: &str = name.as_ref();
            if let Some(suffix) = s.strip_prefix(DLR_KS_PREFIX)
                && let Ok(hour) = suffix.parse::<i64>()
            {
                let ks = db.keyspace(s, dlr_keyspace_options)?;
                hour_keyspaces.insert(hour, ks);
            }
        }

        let cache = Cache::builder()
            .max_capacity(config.moka_max_capacity)
            .support_invalidation_closures()
            .build();
        let pending_msgs = Cache::builder()
            .max_capacity(config.pending_msg_capacity)
            .build();
        let shards = std::array::from_fn(|_| Mutex::new(()));

        Ok(Self {
            db,
            config,
            cache,
            pending_msgs,
            hour_keyspaces: RwLock::new(hour_keyspaces),
            min_valid_hour: AtomicI64::new(i64::MIN),
            shards,
        })
    }

    /// Drops all `dlr_<epoch_hour>` keyspaces with `epoch_hour < cutoff_hour` in O(1) each
    /// and invalidates matching `moka` cache entries so dropped buckets cannot be resurrected.
    pub fn evict_hours_before(&self, cutoff_hour: i64) -> StoreResult<usize> {
        let mut evicted = 0;
        {
            // Hold `hour_keyspaces.write()` across `min_valid_hour` advancement, keyspace
            // deletion, and cache invalidation so concurrent readers/writers cannot access
            // deleted keyspaces, recreate evicted buckets, or re-insert stale cache entries.
            let mut map = self.hour_keyspaces.write();
            self.min_valid_hour.fetch_max(cutoff_hour, Ordering::AcqRel);

            let expired_hours: Vec<i64> = map
                .keys()
                .copied()
                .take_while(|&h| h < cutoff_hour)
                .collect();

            for hour in expired_hours {
                let Some(ks) = map.get(&hour).cloned() else {
                    continue;
                };
                match self.db.delete_keyspace(ks) {
                    Ok(()) => {
                        map.remove(&hour);
                        debug!(epoch_hour = hour, "evicted expired DLR hour keyspace");
                        evicted += 1;
                    }
                    Err(err) => {
                        warn!(epoch_hour = hour, error = %err, "failed to evict DLR hour keyspace");
                    }
                }
            }

            let _ = self
                .cache
                .invalidate_entries_if(move |_, v| v.hour_bucket < cutoff_hour);
            self.cache.run_pending_tasks();
        }

        if evicted > 0 && self.db.disk_space().unwrap_or(0) >= 72 * 1024 * 1024 {
            let active_ks = self.hour_keyspaces.read().values().next_back().cloned();
            if let Some(ks) = active_ks {
                let _ = ks.rotate_memtable();
            }
        }
        Ok(evicted)
    }

    /// Returns the number of currently active hourly DLR keyspaces.
    pub fn active_hour_keyspace_count(&self) -> usize {
        self.hour_keyspaces.read().len()
    }

    #[cfg(test)]
    pub(crate) fn min_cached_hour_bucket(&self) -> Option<i64> {
        self.cache.run_pending_tasks();
        self.cache.iter().map(|(_, v)| v.hour_bucket).min()
    }

    #[cfg(test)]
    pub(crate) fn clear_cache_for_test(&self) {
        self.cache.invalidate_all();
        self.cache.run_pending_tasks();
    }

    /// Inserts a DLR entry into a specific epoch hour bucket (useful for deterministic eviction tests).
    pub fn on_submit_resp_at_hour(
        &self,
        key: DlrKey,
        reg: DlrRegistration,
        hour_bucket: i64,
    ) -> StoreResult<SmallVec<[DlrReceiptRecord; 1]>> {
        self.on_submit_resp_inner(key, reg, hour_bucket, Utc::now().timestamp())
    }

    /// Deterministic clock helper for testing per-registration `expiry_secs` without sleeping.
    pub fn on_submit_resp_at_time(
        &self,
        key: DlrKey,
        reg: DlrRegistration,
        now_unix: i64,
    ) -> StoreResult<SmallVec<[DlrReceiptRecord; 1]>> {
        self.on_submit_resp_inner(key, reg, now_unix.div_euclid(3600), now_unix)
    }

    /// Deterministic clock helper for testing per-registration `expiry_secs` without sleeping.
    pub fn on_receipt_at_time(
        &self,
        key: DlrKey,
        receipt: DlrReceiptRecord,
        now_unix: i64,
    ) -> StoreResult<Option<DlrRegistration>> {
        self.on_receipt_inner(key, receipt, now_unix.div_euclid(3600), now_unix)
            .map(crate::traits::DlrReceiptOutcome::into_matched)
    }

    fn current_hour() -> i64 {
        Utc::now().timestamp().div_euclid(3600)
    }

    fn default_ttl_secs(&self) -> u64 {
        self.config
            .retention_hours
            .saturating_mul(3600)
            .max(DEFAULT_DLR_EXPIRY_SECS.min(self.config.retention_hours.saturating_mul(3600)))
    }

    fn shard_for(key: &DlrKey) -> usize {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        key.hash(&mut hasher);
        (hasher.finish() as usize) & (SHARD_COUNT - 1)
    }

    fn encode_key(key: &DlrKey) -> SmallVec<[u8; 64]> {
        let cid_bytes = key.cid.as_str().as_bytes();
        let id_bytes = key.canonical_smsc_id.as_bytes();
        let mut buf = SmallVec::with_capacity(cid_bytes.len() + 1 + id_bytes.len());
        buf.extend_from_slice(cid_bytes);
        buf.push(0);
        buf.extend_from_slice(id_bytes);
        buf
    }

    /// Acquires a read guard on `hour_keyspaces` together with the clamped
    /// `target_hour >= min_valid_hour` and its `Keyspace` handle.
    fn get_or_create_hour_ks(&self, hour_bucket: i64) -> StoreResult<LockedHourKeyspace<'_>> {
        {
            let map = self.hour_keyspaces.read();
            let min_valid = self.min_valid_hour.load(Ordering::Acquire);
            let target_hour = hour_bucket.max(min_valid);
            if let Some(ks) = map.get(&target_hour).cloned() {
                return Ok(LockedHourKeyspace {
                    _guard: map,
                    target_hour,
                    ks,
                });
            }
        }

        let mut map = self.hour_keyspaces.write();
        let min_valid = self.min_valid_hour.load(Ordering::Acquire);
        let target_hour = hour_bucket.max(min_valid);
        let ks = if let Some(ks) = map.get(&target_hour) {
            ks.clone()
        } else {
            let name = format!("{DLR_KS_PREFIX}{target_hour}");
            let ks = self.db.keyspace(&name, dlr_keyspace_options)?;
            map.insert(target_hour, ks.clone());
            ks
        };
        Ok(LockedHourKeyspace {
            _guard: RwLockWriteGuard::downgrade(map),
            target_hour,
            ks,
        })
    }

    fn load_entry(&self, key: &DlrKey, key_bytes: &[u8]) -> StoreResult<Option<CachedDlrEntry>> {
        let map = self.hour_keyspaces.read();
        let min_valid = self.min_valid_hour.load(Ordering::Acquire);
        if let Some(cached) = self.cache.get(key) {
            if cached.hour_bucket >= min_valid {
                return Ok(Some(cached));
            }
            self.cache.invalidate(key);
        }

        // Search hourly keyspaces newest-first; Bloom filters reject non-present hours in O(1).
        for (&hour, ks) in map.iter().rev().filter(|&(&h, _)| h >= min_valid) {
            if let Some(raw) = ks.get(key_bytes)? {
                let entry = DlrEntry::decode(&raw)?;
                let cached = CachedDlrEntry {
                    hour_bucket: hour,
                    entry,
                };
                self.cache.insert(key.clone(), cached.clone());
                return Ok(Some(cached));
            }
        }

        Ok(None)
    }

    fn write_entry(
        &self,
        key: DlrKey,
        key_bytes: &[u8],
        hour_bucket: i64,
        entry: DlrEntry,
    ) -> StoreResult<()> {
        let encoded = entry.encode()?;
        let locked = self.get_or_create_hour_ks(hour_bucket)?;
        locked.ks.insert(key_bytes, encoded)?;
        self.cache.insert(
            key,
            CachedDlrEntry {
                hour_bucket: locked.target_hour,
                entry,
            },
        );
        Ok(())
    }

    fn on_submit_resp_inner(
        &self,
        key: DlrKey,
        reg: DlrRegistration,
        now_hour: i64,
        now_unix: i64,
    ) -> StoreResult<SmallVec<[DlrReceiptRecord; 1]>> {
        let key_bytes = Self::encode_key(&key);
        let stored = StoredRegistration::new(reg, now_unix, self.default_ttl_secs());
        let _guard = self.shards[Self::shard_for(&key)].lock();

        match self.load_entry(&key, &key_bytes)? {
            None => {
                self.write_entry(key, &key_bytes, now_hour, DlrEntry::Registered(stored))?;
                Ok(SmallVec::new())
            }
            Some(CachedDlrEntry {
                hour_bucket,
                entry: DlrEntry::EarlyReceipts(receipts),
            }) => {
                let has_final = receipts.iter().any(|r| r.is_final);
                let next_entry = if has_final {
                    DlrEntry::Dispatched
                } else {
                    DlrEntry::Registered(stored)
                };
                let target_hour = hour_bucket.max(now_hour);
                self.write_entry(key, &key_bytes, target_hour, next_entry)?;
                Ok(receipts)
            }
            Some(CachedDlrEntry {
                entry: DlrEntry::Dispatched,
                ..
            }) => {
                // Carrier reused an SMSC message ID after a previous message completed:
                // overwrite `Dispatched` in `now_hour` so new DLRs correlate cleanly.
                self.write_entry(key, &key_bytes, now_hour, DlrEntry::Registered(stored))?;
                Ok(SmallVec::new())
            }
            Some(CachedDlrEntry {
                entry: DlrEntry::Registered(_),
                ..
            }) => {
                self.write_entry(key, &key_bytes, now_hour, DlrEntry::Registered(stored))?;
                Ok(SmallVec::new())
            }
        }
    }

    fn on_receipt_inner(
        &self,
        key: DlrKey,
        receipt: DlrReceiptRecord,
        now_hour: i64,
        now_unix: i64,
    ) -> StoreResult<crate::traits::DlrReceiptOutcome> {
        use crate::traits::DlrReceiptOutcome;
        let key_bytes = Self::encode_key(&key);
        let _guard = self.shards[Self::shard_for(&key)].lock();

        match self.load_entry(&key, &key_bytes)? {
            Some(CachedDlrEntry {
                entry: DlrEntry::Dispatched,
                ..
            }) => {
                // Duplicate carrier `deliver_sm` after terminal DLR: suppress without resurrecting.
                Ok(DlrReceiptOutcome::Duplicate)
            }
            Some(CachedDlrEntry {
                hour_bucket,
                entry: DlrEntry::Registered(stored),
            }) => {
                if stored.is_expired(now_unix) {
                    let target_hour = hour_bucket.max(now_hour);
                    self.write_entry(key, &key_bytes, target_hour, DlrEntry::Dispatched)?;
                    return Ok(DlrReceiptOutcome::Expired);
                }
                if receipt.is_final {
                    let target_hour = hour_bucket.max(now_hour);
                    self.write_entry(key, &key_bytes, target_hour, DlrEntry::Dispatched)?;
                }
                Ok(DlrReceiptOutcome::Matched(Box::new(stored.reg)))
            }
            Some(CachedDlrEntry {
                hour_bucket,
                entry: DlrEntry::EarlyReceipts(mut receipts),
            }) => {
                if receipts.len() < MAX_EARLY_RECEIPTS {
                    receipts.push(receipt);
                }
                let target_hour = hour_bucket.max(now_hour);
                self.write_entry(
                    key,
                    &key_bytes,
                    target_hour,
                    DlrEntry::EarlyReceipts(receipts),
                )?;
                Ok(DlrReceiptOutcome::StashedEarly)
            }
            None => {
                self.write_entry(
                    key,
                    &key_bytes,
                    now_hour,
                    DlrEntry::EarlyReceipts(smallvec![receipt]),
                )?;
                Ok(DlrReceiptOutcome::StashedEarly)
            }
        }
    }
}

fn dlr_keyspace_options() -> KeyspaceCreateOptions {
    KeyspaceCreateOptions::default().filter_policy(FilterPolicy::new([
        FilterPolicyEntry::Bloom(BloomConstructionPolicy::FalsePositiveRate(0.0001)),
        FilterPolicyEntry::Bloom(BloomConstructionPolicy::BitsPerKey(10.0)),
    ]))
}

impl DlrStore for StandaloneDlrStore {
    async fn on_submit_resp(
        &self,
        key: DlrKey,
        reg: DlrRegistration,
    ) -> StoreResult<SmallVec<[DlrReceiptRecord; 1]>> {
        let now = Utc::now().timestamp();
        self.on_submit_resp_inner(key, reg, now.div_euclid(3600), now)
    }

    async fn on_receipt_outcome(
        &self,
        key: DlrKey,
        receipt: DlrReceiptRecord,
    ) -> StoreResult<crate::traits::DlrReceiptOutcome> {
        let now = Utc::now().timestamp();
        self.on_receipt_inner(key, receipt, now.div_euclid(3600), now)
    }

    async fn register_pending_msg(
        &self,
        msg_id: Uuid,
        origin: DlrOrigin,
        expiry_secs: u64,
    ) -> StoreResult<()> {
        let expires_at =
            Utc::now() + chrono::Duration::seconds(i64::try_from(expiry_secs).unwrap_or(86_400));
        self.pending_msgs
            .insert(msg_id, PendingOrigin { origin, expires_at });
        Ok(())
    }

    async fn take_pending_msg(&self, msg_id: Uuid) -> StoreResult<Option<DlrOrigin>> {
        let Some(entry) = self.pending_msgs.remove(&msg_id) else {
            return Ok(None);
        };
        if entry.expires_at < Utc::now() {
            return Ok(None);
        }
        Ok(Some(entry.origin))
    }

    async fn evict_expired_hours(&self) -> StoreResult<usize> {
        let cutoff = Self::current_hour() - (self.config.retention_hours as i64);
        self.evict_hours_before(cutoff)
    }
}
