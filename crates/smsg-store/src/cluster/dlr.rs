use crate::error::{StoreError, StoreResult};
use crate::traits::{DlrKey, DlrOrigin, DlrReceiptRecord, DlrRegistration, DlrStore};
use crate::wire::{
    WireDlrDispatched, WireDlrEntry, WireDlrEntryState, WireDlrOrigin, WireDlrReceiptRecord,
    WireDlrRegistration, WireEarlyReceipts, WirePendingOrigin, WireStoredDlrRegistration,
    WireTimestamp,
};
use async_nats::jetstream::kv::{
    self, CreateErrorKind, Operation, Store as KvStore, UpdateErrorKind,
};
use async_nats::jetstream::stream::StorageType;
use async_nats::jetstream::{self};
use bytes::Bytes;
use chrono::{DateTime, Utc};
use smallvec::{SmallVec, smallvec};
use std::time::Duration;
use tracing::warn;
use uuid::Uuid;

const DLR_BUCKET_NAME: &str = "SMSG_DLR";
const DLR_PENDING_BUCKET_NAME: &str = "SMSG_DLR_PENDING";
const DEFAULT_DLR_TTL_HOURS: u64 = 72;
const DEFAULT_DLR_PENDING_TTL_HOURS: u64 = 24;

const MAX_EARLY_RECEIPTS: usize = 8;
const MAX_CAS_RETRIES: usize = 32;

#[derive(Debug, Clone)]
struct StoredRegistration {
    reg: DlrRegistration,
    expires_at_unix: Option<i64>,
}

impl StoredRegistration {
    fn new(reg: DlrRegistration, now_unix: i64, default_ttl_secs: u64) -> Self {
        let ttl = if reg.expiry_secs > 0 {
            reg.expiry_secs
        } else {
            default_ttl_secs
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
        Ok(Bytes::from(
            WireDlrEntry { state: Some(state) }.encode_dlr(),
        ))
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
struct PendingOrigin {
    origin: DlrOrigin,
    expires_at: DateTime<Utc>,
}

impl PendingOrigin {
    fn encode(&self) -> Vec<u8> {
        WirePendingOrigin {
            origin: Some(WireDlrOrigin::from(&self.origin)),
            expires_at: Some(WireTimestamp::from(self.expires_at)),
        }
        .encode_pending()
    }

    fn decode(bytes: &[u8]) -> StoreResult<Self> {
        let wire = WirePendingOrigin::decode_pending(bytes)?;
        Ok(Self {
            origin: wire
                .origin
                .ok_or_else(|| StoreError::Codec("missing pending.origin".into()))?
                .try_into()?,
            expires_at: wire
                .expires_at
                .ok_or_else(|| StoreError::Codec("missing pending.expires_at".into()))?
                .try_into()?,
        })
    }
}

/// Distributed `DlrStore` backed by NATS JetStream KV buckets (`SMSG_DLR` and `SMSG_DLR_PENDING`)
/// using atomic compare-and-swap (CAS) transitions.
#[derive(Clone)]
pub struct ClusterDlrStore {
    dlr_kv: KvStore,
    pending_kv: KvStore,
    dlr_default_ttl_secs: u64,
}

impl ClusterDlrStore {
    /// Ensures the `SMSG_DLR` (72h TTL) and `SMSG_DLR_PENDING` (24h TTL) KV buckets exist.
    pub async fn new(jetstream: jetstream::Context, stream_replicas: usize) -> StoreResult<Self> {
        Self::new_with_ttls(
            jetstream,
            stream_replicas,
            DEFAULT_DLR_TTL_HOURS,
            DEFAULT_DLR_PENDING_TTL_HOURS,
        )
        .await
    }

    /// Ensures the `SMSG_DLR` and `SMSG_DLR_PENDING` KV buckets exist with explicit TTL hours,
    /// reconciling existing buckets if `max_age` or `num_replicas` differs.
    pub async fn new_with_ttls(
        jetstream: jetstream::Context,
        stream_replicas: usize,
        dlr_ttl_hours: u64,
        dlr_pending_ttl_hours: u64,
    ) -> StoreResult<Self> {
        let replicas = stream_replicas.max(1);
        let dlr_ttl_secs = dlr_ttl_hours.max(1).saturating_mul(3600);
        let pending_ttl_secs = dlr_pending_ttl_hours.max(1).saturating_mul(3600);

        let dlr_kv = ensure_kv_bucket(
            &jetstream,
            kv::Config {
                bucket: DLR_BUCKET_NAME.to_string(),
                history: 1,
                max_age: Duration::from_secs(dlr_ttl_secs),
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
                max_age: Duration::from_secs(pending_ttl_secs),
                storage: StorageType::File,
                num_replicas: replicas,
                ..Default::default()
            },
        )
        .await?;

        Ok(Self {
            dlr_kv,
            pending_kv,
            dlr_default_ttl_secs: dlr_ttl_secs,
        })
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
        Ok(store) => {
            if let Ok(status) = store.status().await {
                let cur_max_age = status.max_age();
                let cur_replicas = status.info.config.num_replicas;
                if cur_max_age != config.max_age || cur_replicas != config.num_replicas {
                    match jetstream.update_key_value(config).await {
                        Ok(updated) => return Ok(updated),
                        Err(err) => {
                            warn!(
                                bucket = %bucket_name,
                                cur_max_age_secs = cur_max_age.as_secs(),
                                cur_replicas,
                                error = %err,
                                "failed to reconcile NATS KV bucket config; continuing with existing bucket"
                            );
                        }
                    }
                }
            }
            Ok(store)
        }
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
        let stored =
            StoredRegistration::new(reg, Utc::now().timestamp(), self.dlr_default_ttl_secs);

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

    async fn on_receipt_outcome(
        &self,
        key: DlrKey,
        receipt: DlrReceiptRecord,
    ) -> StoreResult<crate::traits::DlrReceiptOutcome> {
        use crate::traits::DlrReceiptOutcome;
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
                    return Ok(DlrReceiptOutcome::Duplicate);
                }
                Some(DlrEntry::Registered(stored)) => {
                    if stored.is_expired(now_unix) {
                        let encoded = DlrEntry::Dispatched.encode()?;
                        if self.cas_write(&kv_key, last_rev, encoded).await? {
                            return Ok(DlrReceiptOutcome::Expired);
                        }
                        continue;
                    }
                    if receipt.is_final {
                        let encoded = DlrEntry::Dispatched.encode()?;
                        if self.cas_write(&kv_key, last_rev, encoded).await? {
                            return Ok(DlrReceiptOutcome::Matched(Box::new(stored.reg)));
                        }
                    } else {
                        return Ok(DlrReceiptOutcome::Matched(Box::new(stored.reg)));
                    }
                }
                Some(DlrEntry::EarlyReceipts(mut receipts)) => {
                    if receipts.len() < MAX_EARLY_RECEIPTS {
                        receipts.push(receipt.clone());
                    }
                    let encoded = DlrEntry::EarlyReceipts(receipts).encode()?;
                    if self.cas_write(&kv_key, last_rev, encoded).await? {
                        return Ok(DlrReceiptOutcome::StashedEarly);
                    }
                }
                None => {
                    let encoded = DlrEntry::EarlyReceipts(smallvec![receipt.clone()]).encode()?;
                    if self.cas_write(&kv_key, last_rev, encoded).await? {
                        return Ok(DlrReceiptOutcome::StashedEarly);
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
        let encoded = payload.encode();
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

        // Decode BEFORE deleting so an unsupported future wire schema version is never
        // destroyed by an older pod during a rolling upgrade, and delete with CAS revision
        // so concurrent nodes cannot double-take the same pending origin.
        let pending = PendingOrigin::decode(&entry.value)?;
        if self
            .pending_kv
            .delete_expect_revision(&key, Some(entry.revision))
            .await
            .is_err()
        {
            return Ok(None);
        }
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
