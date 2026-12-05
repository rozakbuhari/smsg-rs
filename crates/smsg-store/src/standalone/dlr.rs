use crate::error::{StoreError, StoreResult};
use crate::traits::{DlrKey, DlrOrigin, DlrReceiptRecord, DlrRegistration, DlrStore};
use chrono::{DateTime, Utc};
use fjall::config::{BloomConstructionPolicy, FilterPolicy, FilterPolicyEntry};
use fjall::{Database, Keyspace, KeyspaceCreateOptions};
use moka::sync::Cache;
use parking_lot::{Mutex, RwLock};
use smallvec::{SmallVec, smallvec};
use std::collections::BTreeMap;
use std::hash::{Hash, Hasher};
use std::path::Path;
use tracing::{debug, warn};
use uuid::Uuid;

const DLR_KS_PREFIX: &str = "dlr_";
const TAG_REGISTERED: u8 = 0x00;
const TAG_EARLY_RECEIPTS: u8 = 0x01;
const TAG_DISPATCHED: u8 = 0xFF;
const SHARD_COUNT: usize = 64;
const MAX_EARLY_RECEIPTS: usize = 8;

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
enum DlrEntry {
    Registered(DlrRegistration),
    EarlyReceipts(SmallVec<[DlrReceiptRecord; 1]>),
    Dispatched,
}

impl DlrEntry {
    fn encode(&self) -> StoreResult<Vec<u8>> {
        match self {
            Self::Dispatched => Ok(vec![TAG_DISPATCHED]),
            Self::Registered(reg) => {
                let mut out = Vec::with_capacity(96);
                out.push(TAG_REGISTERED);
                bincode::serialize_into(&mut out, reg)
                    .map_err(|e| StoreError::Codec(e.to_string()))?;
                Ok(out)
            }
            Self::EarlyReceipts(receipts) => {
                let mut out = Vec::with_capacity(128);
                out.push(TAG_EARLY_RECEIPTS);
                bincode::serialize_into(&mut out, receipts)
                    .map_err(|e| StoreError::Codec(e.to_string()))?;
                Ok(out)
            }
        }
    }

    fn decode(bytes: &[u8]) -> StoreResult<Self> {
        let Some((&tag, rest)) = bytes.split_first() else {
            return Err(StoreError::Codec("empty DLR entry".into()));
        };
        match tag {
            TAG_DISPATCHED => Ok(Self::Dispatched),
            TAG_REGISTERED => {
                let reg =
                    bincode::deserialize(rest).map_err(|e| StoreError::Codec(e.to_string()))?;
                Ok(Self::Registered(reg))
            }
            TAG_EARLY_RECEIPTS => {
                let receipts =
                    bincode::deserialize(rest).map_err(|e| StoreError::Codec(e.to_string()))?;
                Ok(Self::EarlyReceipts(receipts))
            }
            other => Err(StoreError::Codec(format!(
                "unknown DLR entry tag {other:#x}"
            ))),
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

/// Hourly Bloom-filtered `fjall` keyspace + `moka` cache DLR correlation store.
pub struct StandaloneDlrStore {
    db: Database,
    config: DlrConfig,
    cache: Cache<DlrKey, CachedDlrEntry>,
    pending_msgs: Cache<Uuid, PendingOrigin>,
    hour_keyspaces: RwLock<BTreeMap<i64, Keyspace>>,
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
            shards,
        })
    }

    /// Drops all `dlr_<epoch_hour>` keyspaces with `epoch_hour < cutoff_hour` in O(1) each.
    pub fn evict_hours_before(&self, cutoff_hour: i64) -> StoreResult<usize> {
        let expired: Vec<(i64, Keyspace)> = {
            let mut map = self.hour_keyspaces.write();
            let keys: Vec<i64> = map
                .keys()
                .copied()
                .take_while(|&h| h < cutoff_hour)
                .collect();
            keys.into_iter()
                .filter_map(|h| map.remove(&h).map(|ks| (h, ks)))
                .collect()
        };

        let mut evicted = 0;
        for (hour, ks) in expired {
            match self.db.delete_keyspace(ks) {
                Ok(()) => {
                    debug!(epoch_hour = hour, "evicted expired DLR hour keyspace");
                    evicted += 1;
                }
                Err(err) => {
                    warn!(epoch_hour = hour, error = %err, "failed to evict DLR hour keyspace");
                }
            }
        }
        Ok(evicted)
    }

    /// Returns the number of currently active hourly DLR keyspaces.
    pub fn active_hour_keyspace_count(&self) -> usize {
        self.hour_keyspaces.read().len()
    }

    /// Inserts a DLR entry into a specific epoch hour bucket (useful for deterministic eviction tests).
    pub fn on_submit_resp_at_hour(
        &self,
        key: DlrKey,
        reg: DlrRegistration,
        hour_bucket: i64,
    ) -> StoreResult<SmallVec<[DlrReceiptRecord; 1]>> {
        self.on_submit_resp_inner(key, reg, hour_bucket)
    }

    fn current_hour() -> i64 {
        Utc::now().timestamp().div_euclid(3600)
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

    fn get_or_create_hour_ks(&self, hour: i64) -> StoreResult<Keyspace> {
        if let Some(ks) = self.hour_keyspaces.read().get(&hour) {
            return Ok(ks.clone());
        }
        let mut map = self.hour_keyspaces.write();
        if let Some(ks) = map.get(&hour) {
            return Ok(ks.clone());
        }
        let name = format!("{DLR_KS_PREFIX}{hour}");
        let ks = self.db.keyspace(&name, dlr_keyspace_options)?;
        map.insert(hour, ks.clone());
        Ok(ks)
    }

    fn load_entry(&self, key: &DlrKey, key_bytes: &[u8]) -> StoreResult<Option<CachedDlrEntry>> {
        if let Some(cached) = self.cache.get(key) {
            return Ok(Some(cached));
        }

        // Search hourly keyspaces newest-first; Bloom filters reject non-present hours in O(1).
        let candidates: SmallVec<[(i64, Keyspace); 16]> = {
            let map = self.hour_keyspaces.read();
            map.iter().rev().map(|(&h, ks)| (h, ks.clone())).collect()
        };

        for (hour, ks) in candidates {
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
        let ks = self.get_or_create_hour_ks(hour_bucket)?;
        let encoded = entry.encode()?;
        ks.insert(key_bytes, encoded)?;
        self.cache
            .insert(key, CachedDlrEntry { hour_bucket, entry });
        Ok(())
    }

    fn on_submit_resp_inner(
        &self,
        key: DlrKey,
        reg: DlrRegistration,
        now_hour: i64,
    ) -> StoreResult<SmallVec<[DlrReceiptRecord; 1]>> {
        let key_bytes = Self::encode_key(&key);
        let _guard = self.shards[Self::shard_for(&key)].lock();

        match self.load_entry(&key, &key_bytes)? {
            None => {
                self.write_entry(key, &key_bytes, now_hour, DlrEntry::Registered(reg))?;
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
                    DlrEntry::Registered(reg)
                };
                self.write_entry(key, &key_bytes, hour_bucket, next_entry)?;
                Ok(receipts)
            }
            Some(CachedDlrEntry {
                entry: DlrEntry::Dispatched,
                ..
            }) => Ok(SmallVec::new()),
            Some(CachedDlrEntry {
                hour_bucket,
                entry: DlrEntry::Registered(_),
            }) => {
                self.write_entry(key, &key_bytes, hour_bucket, DlrEntry::Registered(reg))?;
                Ok(SmallVec::new())
            }
        }
    }

    fn on_receipt_inner(
        &self,
        key: DlrKey,
        receipt: DlrReceiptRecord,
        now_hour: i64,
    ) -> StoreResult<Option<DlrRegistration>> {
        let key_bytes = Self::encode_key(&key);
        let _guard = self.shards[Self::shard_for(&key)].lock();

        match self.load_entry(&key, &key_bytes)? {
            Some(CachedDlrEntry {
                entry: DlrEntry::Dispatched,
                ..
            }) => {
                // Duplicate carrier `deliver_sm` after terminal DLR: suppress without resurrecting.
                Ok(None)
            }
            Some(CachedDlrEntry {
                hour_bucket,
                entry: DlrEntry::Registered(reg),
            }) => {
                if receipt.is_final {
                    self.write_entry(key, &key_bytes, hour_bucket, DlrEntry::Dispatched)?;
                }
                Ok(Some(reg))
            }
            Some(CachedDlrEntry {
                hour_bucket,
                entry: DlrEntry::EarlyReceipts(mut receipts),
            }) => {
                if receipts.len() < MAX_EARLY_RECEIPTS {
                    receipts.push(receipt);
                }
                self.write_entry(
                    key,
                    &key_bytes,
                    hour_bucket,
                    DlrEntry::EarlyReceipts(receipts),
                )?;
                Ok(None)
            }
            None => {
                self.write_entry(
                    key,
                    &key_bytes,
                    now_hour,
                    DlrEntry::EarlyReceipts(smallvec![receipt]),
                )?;
                Ok(None)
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
        self.on_submit_resp_inner(key, reg, Self::current_hour())
    }

    async fn on_receipt(
        &self,
        key: DlrKey,
        receipt: DlrReceiptRecord,
    ) -> StoreResult<Option<DlrRegistration>> {
        self.on_receipt_inner(key, receipt, Self::current_hour())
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
