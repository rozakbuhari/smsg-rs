use crate::error::{StoreError, StoreResult};
use crate::traits::{DlrKey, DlrOrigin, DlrReceiptRecord, DlrRegistration, DlrStore};
use async_nats::jetstream::kv::{
    self, CreateErrorKind, Operation, Store as KvStore, UpdateErrorKind,
};
use async_nats::jetstream::stream::StorageType;
use async_nats::jetstream::{self};
use bytes::Bytes;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use smallvec::{SmallVec, smallvec};
use std::time::Duration;
use uuid::Uuid;

const DLR_BUCKET_NAME: &str = "SMSG_DLR";
const DLR_PENDING_BUCKET_NAME: &str = "SMSG_DLR_PENDING";
const DLR_MAX_AGE_SECS: u64 = 72 * 3600;
const DLR_MAX_AGE: Duration = Duration::from_secs(DLR_MAX_AGE_SECS);
const DLR_PENDING_MAX_AGE: Duration = Duration::from_secs(24 * 3600);

const TAG_REGISTERED: u8 = 0x00;
const TAG_EARLY_RECEIPTS: u8 = 0x01;
const TAG_REGISTERED_WITH_EXPIRY: u8 = 0x02;
const TAG_DISPATCHED: u8 = 0xFF;

const MAX_EARLY_RECEIPTS: usize = 8;
const MAX_CAS_RETRIES: usize = 32;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredRegistration {
    reg: DlrRegistration,
    expires_at_unix: Option<i64>,
}

impl StoredRegistration {
    fn new(reg: DlrRegistration, now_unix: i64) -> Self {
        let ttl = if reg.expiry_secs > 0 {
            reg.expiry_secs
        } else {
            DLR_MAX_AGE_SECS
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
    fn encode(&self) -> StoreResult<Bytes> {
        match self {
            Self::Dispatched => Ok(Bytes::from_static(&[TAG_DISPATCHED])),
            Self::Registered(stored) => {
                let mut out = Vec::with_capacity(104);
                out.push(TAG_REGISTERED_WITH_EXPIRY);
                bincode::serialize_into(&mut out, stored)
                    .map_err(|e| StoreError::Codec(e.to_string()))?;
                Ok(Bytes::from(out))
            }
            Self::EarlyReceipts(receipts) => {
                let mut out = Vec::with_capacity(128);
                out.push(TAG_EARLY_RECEIPTS);
                bincode::serialize_into(&mut out, receipts)
                    .map_err(|e| StoreError::Codec(e.to_string()))?;
                Ok(Bytes::from(out))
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
                let reg: DlrRegistration =
                    bincode::deserialize(rest).map_err(|e| StoreError::Codec(e.to_string()))?;
                Ok(Self::Registered(StoredRegistration {
                    reg,
                    expires_at_unix: None,
                }))
            }
            TAG_REGISTERED_WITH_EXPIRY => {
                let stored: StoredRegistration =
                    bincode::deserialize(rest).map_err(|e| StoreError::Codec(e.to_string()))?;
                Ok(Self::Registered(stored))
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

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PendingOrigin {
    origin: DlrOrigin,
    expires_at: DateTime<Utc>,
}

/// Distributed `DlrStore` backed by NATS JetStream KV buckets (`SMSG_DLR` and `SMSG_DLR_PENDING`)
/// using atomic compare-and-swap (CAS) transitions.
#[derive(Clone)]
pub struct ClusterDlrStore {
    dlr_kv: KvStore,
    pending_kv: KvStore,
}

impl ClusterDlrStore {
    /// Ensures the `SMSG_DLR` (72h TTL) and `SMSG_DLR_PENDING` (24h TTL) KV buckets exist.
    pub async fn new(jetstream: jetstream::Context, stream_replicas: usize) -> StoreResult<Self> {
        let replicas = stream_replicas.max(1);

        let dlr_kv = ensure_kv_bucket(
            &jetstream,
            kv::Config {
                bucket: DLR_BUCKET_NAME.to_string(),
                history: 1,
                max_age: DLR_MAX_AGE,
                storage: StorageType::File,
                num_replicas: replicas,
                ..Default::default()
            },
        )
        .await?;

        let pending_kv = ensure_kv_bucket(
            &jetstream,
            kv::Config {
                bucket: DLR_PENDING_BUCKET_NAME.to_string(),
                history: 1,
                max_age: DLR_PENDING_MAX_AGE,
                storage: StorageType::File,
                num_replicas: replicas,
                ..Default::default()
            },
        )
        .await?;

        Ok(Self { dlr_kv, pending_kv })
    }

    /// Computes a strictly lowercase hex NATS KV key from `(cid, canonical_smsc_id)`.
    pub fn encode_kv_key(key: &DlrKey) -> String {
        let input = format!("{}:{}", key.cid, key.canonical_smsc_id);
        blake3::hash(input.as_bytes()).to_hex().to_string()
    }

    async fn cas_write(
        &self,
        kv_key: &str,
        last_revision: Option<u64>,
        next_bytes: Bytes,
    ) -> StoreResult<bool> {
        match last_revision {
            None => match self.dlr_kv.create(kv_key, next_bytes).await {
                Ok(_) => Ok(true),
                Err(err) if err.kind() == CreateErrorKind::AlreadyExists => Ok(false),
                Err(err) => Err(StoreError::Nats(format!("kv create {kv_key}: {err}"))),
            },
            Some(rev) => match self.dlr_kv.update(kv_key, next_bytes, rev).await {
                Ok(_) => Ok(true),
                Err(err) if err.kind() == UpdateErrorKind::WrongLastRevision => Ok(false),
                Err(err) => Err(StoreError::Nats(format!("kv update {kv_key}: {err}"))),
            },
        }
    }
}

async fn ensure_kv_bucket(
    jetstream: &jetstream::Context,
    config: kv::Config,
) -> StoreResult<KvStore> {
    let bucket_name = config.bucket.clone();
    match jetstream.get_key_value(&bucket_name).await {
        Ok(store) => Ok(store),
        Err(_) => jetstream
            .create_or_update_key_value(config)
            .await
            .map_err(|e| StoreError::Nats(format!("ensure KV bucket {bucket_name}: {e}"))),
    }
}

impl DlrStore for ClusterDlrStore {
    async fn on_submit_resp(
        &self,
        key: DlrKey,
        reg: DlrRegistration,
    ) -> StoreResult<SmallVec<[DlrReceiptRecord; 1]>> {
        let kv_key = Self::encode_kv_key(&key);
        let stored = StoredRegistration::new(reg, Utc::now().timestamp());

        for _ in 0..MAX_CAS_RETRIES {
            let existing = self
                .dlr_kv
                .entry(&kv_key)
                .await
                .map_err(|e| StoreError::Nats(format!("kv entry {kv_key}: {e}")))?;

            let (last_rev, current_state) = match existing {
                None => (None, None),
                Some(entry) if entry.operation != Operation::Put => (Some(entry.revision), None),
                Some(entry) => (Some(entry.revision), Some(DlrEntry::decode(&entry.value)?)),
            };

            match current_state {
                None => {
                    let encoded = DlrEntry::Registered(stored.clone()).encode()?;
                    if self.cas_write(&kv_key, last_rev, encoded).await? {
                        return Ok(SmallVec::new());
                    }
                }
                Some(DlrEntry::EarlyReceipts(receipts)) => {
                    let has_final = receipts.iter().any(|r| r.is_final);
                    let next_entry = if has_final {
                        DlrEntry::Dispatched
                    } else {
                        DlrEntry::Registered(stored.clone())
                    };
                    let encoded = next_entry.encode()?;
                    if self.cas_write(&kv_key, last_rev, encoded).await? {
                        return Ok(receipts);
                    }
                }
                Some(DlrEntry::Dispatched) | Some(DlrEntry::Registered(_)) => {
                    // Allow overwriting `Dispatched` (carrier reused an SMSC message ID within 72h)
                    // as well as re-registering an existing entry.
                    let encoded = DlrEntry::Registered(stored.clone()).encode()?;
                    if self.cas_write(&kv_key, last_rev, encoded).await? {
                        return Ok(SmallVec::new());
                    }
                }
            }
        }

        Err(StoreError::Conflict(format!(
            "DLR CAS retry limit exceeded in on_submit_resp for {kv_key}"
        )))
    }

    async fn on_receipt(
        &self,
        key: DlrKey,
        receipt: DlrReceiptRecord,
    ) -> StoreResult<Option<DlrRegistration>> {
        let kv_key = Self::encode_kv_key(&key);
        let now_unix = Utc::now().timestamp();

        for _ in 0..MAX_CAS_RETRIES {
            let existing = self
                .dlr_kv
                .entry(&kv_key)
                .await
                .map_err(|e| StoreError::Nats(format!("kv entry {kv_key}: {e}")))?;

            let (last_rev, current_state) = match existing {
                None => (None, None),
                Some(entry) if entry.operation != Operation::Put => (Some(entry.revision), None),
                Some(entry) => (Some(entry.revision), Some(DlrEntry::decode(&entry.value)?)),
            };

            match current_state {
                Some(DlrEntry::Dispatched) => {
                    // Terminal DLR already processed: suppress duplicate/late receipt.
                    return Ok(None);
                }
                Some(DlrEntry::Registered(stored)) => {
                    if stored.is_expired(now_unix) {
                        let encoded = DlrEntry::Dispatched.encode()?;
                        if self.cas_write(&kv_key, last_rev, encoded).await? {
                            return Ok(None);
                        }
                        continue;
                    }
                    if receipt.is_final {
                        let encoded = DlrEntry::Dispatched.encode()?;
                        if self.cas_write(&kv_key, last_rev, encoded).await? {
                            return Ok(Some(stored.reg));
                        }
                    } else {
                        return Ok(Some(stored.reg));
                    }
                }
                Some(DlrEntry::EarlyReceipts(mut receipts)) => {
                    if receipts.len() < MAX_EARLY_RECEIPTS {
                        receipts.push(receipt.clone());
                    }
                    let encoded = DlrEntry::EarlyReceipts(receipts).encode()?;
                    if self.cas_write(&kv_key, last_rev, encoded).await? {
                        return Ok(None);
                    }
                }
                None => {
                    let encoded = DlrEntry::EarlyReceipts(smallvec![receipt.clone()]).encode()?;
                    if self.cas_write(&kv_key, last_rev, encoded).await? {
                        return Ok(None);
                    }
                }
            }
        }

        Err(StoreError::Conflict(format!(
            "DLR CAS retry limit exceeded in on_receipt for {kv_key}"
        )))
    }

    async fn register_pending_msg(
        &self,
        msg_id: Uuid,
        origin: DlrOrigin,
        expiry_secs: u64,
    ) -> StoreResult<()> {
        let expires_at =
            Utc::now() + chrono::Duration::seconds(i64::try_from(expiry_secs).unwrap_or(86_400));
        let payload = PendingOrigin { origin, expires_at };
        let encoded = bincode::serialize(&payload).map_err(|e| StoreError::Codec(e.to_string()))?;
        let key = msg_id.simple().to_string();
        self.pending_kv
            .put(&key, Bytes::from(encoded))
            .await
            .map_err(|e| StoreError::Nats(format!("kv put pending msg {key}: {e}")))?;
        Ok(())
    }

    async fn take_pending_msg(&self, msg_id: Uuid) -> StoreResult<Option<DlrOrigin>> {
        let key = msg_id.simple().to_string();
        let entry = self
            .pending_kv
            .entry(&key)
            .await
            .map_err(|e| StoreError::Nats(format!("kv entry pending msg {key}: {e}")))?;

        let Some(entry) = entry else {
            return Ok(None);
        };
        if entry.operation != Operation::Put {
            return Ok(None);
        }

        let _ = self.pending_kv.delete(&key).await;

        let pending: PendingOrigin =
            bincode::deserialize(&entry.value).map_err(|e| StoreError::Codec(e.to_string()))?;
        if pending.expires_at < Utc::now() {
            return Ok(None);
        }
        Ok(Some(pending.origin))
    }

    async fn evict_expired_hours(&self) -> StoreResult<usize> {
        // JetStream KV `max_age` handles TTL expiration natively.
        Ok(0)
    }
}
