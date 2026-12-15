use crate::error::StoreResult;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use compact_str::CompactString;
use serde::{Deserialize, Serialize};
use smallvec::SmallVec;
use smsg_core::{
    Cid, CustomTlv, DlrLevel, Fid, GatewayError, Gid, Group, HttpConnector, HttpMethod, Money,
    MtQuotas, PasswordHash, SmppClientConfig, Uid, User,
};
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::Notify;
use uuid::Uuid;

/// Monotonic WAL sequence identifier assigned to each persisted MT part.
#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct RecordId(pub u64);

/// Queue partition key: one FIFO queue per `(connector_id, priority)`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PartitionKey {
    pub cid: Cid,
    pub priority: u8,
}

impl PartitionKey {
    pub fn new(cid: Cid, priority: u8) -> Self {
        Self { cid, priority }
    }
}

/// Reservation token tying an ingress early-charge to later settlement or rollback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChargeToken {
    pub uid: Uid,
    pub lease_id: Uuid,
    pub lease_seq: u32,
    pub early: Money,
    pub late: Money,
    pub parts: u8,
}

/// Where to deliver a correlated DLR receipt once it arrives from the carrier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DlrOrigin {
    Http {
        url: String,
        method: HttpMethod,
        level: DlrLevel,
        connector: Cid,
        #[serde(default)]
        traceparent: Option<String>,
    },
    Smpps {
        system_id: CompactString,
        source_addr: CompactString,
        destination_addr: CompactString,
        source_addr_ton: u8,
        source_addr_npi: u8,
        dest_addr_ton: u8,
        dest_addr_npi: u8,
        registered_delivery: u8,
        sub_date: DateTime<Utc>,
    },
}

/// Single SMS segment ready for egress transmission over an SMPP connector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MtPart {
    pub parent_msg_id: Uuid,
    pub part_no: u8,
    pub total_parts: u8,
    pub cid: Cid,
    pub priority: u8,
    pub source_addr: CompactString,
    pub destination_addr: CompactString,
    pub short_message: Bytes,
    pub data_coding: u8,
    pub esm_class: u8,
    pub registered_delivery: u8,
    pub validity_period: Option<CompactString>,
    pub schedule_delivery_time: Option<CompactString>,
    pub protocol_id: u8,
    pub replace_if_present_flag: u8,
    pub sm_default_msg_id: u8,
    pub service_type: CompactString,
    pub source_addr_ton: u8,
    pub source_addr_npi: u8,
    pub dest_addr_ton: u8,
    pub dest_addr_npi: u8,
    pub custom_tlvs: SmallVec<[CustomTlv; 4]>,
    pub sar_ref: Option<u16>,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    /// Optional W3C `traceparent` header propagated across ingress -> queue -> egress -> DLR.
    #[serde(default)]
    pub traceparent: Option<String>,
    /// Optional caller correlation ID (e.g., campaign_id or gRPC `client_ref`).
    #[serde(default)]
    pub client_ref: Option<CompactString>,
    /// Submitting user ID for CDR correlation across egress/DLQ.
    #[serde(default)]
    pub uid: Option<CompactString>,
    /// Submitting group ID for CDR correlation across egress/DLQ.
    #[serde(default)]
    pub gid: Option<CompactString>,
    /// Fine-grained ingress source connector (`http`|`rest`|`v2`|`grpc`|`smpps`).
    #[serde(default)]
    pub source_connector: Option<CompactString>,
    /// Unit rate in micro-units per part for CDR correlation.
    #[serde(default)]
    pub unit_rate_micros: i64,
    /// Total submission charge in micro-units for CDR correlation.
    #[serde(default)]
    pub total_charge_micros: i64,
    /// Message tags propagated to CDR events.
    #[serde(default)]
    pub tags: SmallVec<[CompactString; 4]>,
}

/// Atomic ingress submission envelope containing 1..N segments plus optional billing/DLR metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngressEnvelope {
    pub parent_msg_id: Uuid,
    pub parts: SmallVec<[MtPart; 2]>,
    pub charge: Option<ChargeToken>,
    pub dlr_origin: Option<DlrOrigin>,
}

/// A leased MT part handed to an egress worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeasedPart {
    pub record_id: RecordId,
    pub part: MtPart,
    pub charge: Option<ChargeToken>,
    pub dlr_origin: Option<DlrOrigin>,
    pub attempts: u32,
    #[serde(default)]
    pub lease_generation: u64,
}

/// Result of attempting to submit a leased MT part to an upstream carrier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EgressOutcome {
    Ack {
        smsc_msg_id: Option<CompactString>,
        status: u32,
    },
    RetryAt {
        due: DateTime<Utc>,
        reason: CompactString,
    },
    DeadLetter {
        reason: CompactString,
    },
}

/// Disposition written back to the message log after an egress attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressDisposition {
    pub record_id: RecordId,
    pub parent_msg_id: Uuid,
    pub part_no: u8,
    pub outcome: EgressOutcome,
    pub settle_late_bill: Option<(Uid, Money)>,
    #[serde(default)]
    pub lease_generation: u64,
}

/// Summary metadata for a dead-lettered MT part stored in the DLQ.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DlqEntry {
    pub id: String,
    pub cid: Cid,
    pub parent_msg_id: Uuid,
    pub part_no: u16,
    pub total_parts: u16,
    pub uid: Uid,
    pub source_addr: CompactString,
    pub destination_addr: CompactString,
    pub priority: u8,
    pub reason: String,
    pub dead_lettered_at: DateTime<Utc>,
}

/// Lightweight metadata extracted from a DLQ record before replay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DlqReplayMeta {
    pub cid: Cid,
    pub part_no: u8,
    pub charge: Option<ChargeToken>,
}

/// Options controlling how a dead-lettered MT part is re-enqueued on replay.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReplayDlqOptions {
    /// Optional replacement `parent_msg_id` so `settled_bills` deduplication does not suppress
    /// late settlement or future permanent-failure refunds on billed replay.
    pub new_parent_msg_id: Option<Uuid>,
    /// `Some(override_charge)` replaces the stored `ChargeToken`; `None` preserves legacy behavior
    /// (standalone zeros `early` and `parts`; cluster retains the stored charge).
    pub charge: Option<Option<ChargeToken>>,
    /// When `true`, standalone WAL marks the re-enqueued ingress record so crash recovery never
    /// re-applies early/escrow charges.
    pub skip_early_charge_recovery: bool,
}

impl ReplayDlqOptions {
    /// Legacy complimentary options used by [`MessageLog::replay_dlq`].
    pub fn legacy_complimentary() -> Self {
        Self {
            new_parent_msg_id: None,
            charge: None,
            skip_early_charge_recovery: true,
        }
    }
}

/// Canonical lookup key for correlating carrier `submit_sm_resp` and `deliver_sm` DLR receipts.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DlrKey {
    pub cid: Cid,
    pub canonical_smsc_id: CompactString,
}

impl DlrKey {
    pub fn new(cid: Cid, canonical_smsc_id: impl Into<CompactString>) -> Self {
        Self {
            cid,
            canonical_smsc_id: canonical_smsc_id.into(),
        }
    }
}

/// Optional CDR correlation metadata stored alongside a DLR registration when CDR is enabled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DlrCdrMeta {
    pub uid: Option<CompactString>,
    pub gid: Option<CompactString>,
    pub client_ref: Option<CompactString>,
    pub source_connector: Option<CompactString>,
    pub source_addr: CompactString,
    pub destination_addr: CompactString,
    pub parts: u8,
    pub unit_rate_micros: i64,
    pub total_charge_micros: i64,
    pub tags: SmallVec<[CompactString; 4]>,
}

/// DLR metadata registered when an upstream `submit_sm_resp` succeeds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DlrRegistration {
    pub parent_msg_id: Uuid,
    pub origin: DlrOrigin,
    pub expiry_secs: u64,
    #[serde(default)]
    pub cdr_meta: Option<DlrCdrMeta>,
}

/// Parsed carrier delivery receipt fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DlrReceiptRecord {
    pub id_smsc: CompactString,
    pub sub: CompactString,
    pub dlvrd: CompactString,
    pub submit_date: CompactString,
    pub done_date: CompactString,
    pub stat: CompactString,
    pub err: CompactString,
    pub text: CompactString,
    pub is_final: bool,
}

/// Typed outcome of [`DlrStore::on_receipt_outcome`] distinguishing genuine correlation matches
/// from early receipts stashed ahead of `submit_sm_resp`, duplicate terminal receipts, and expired
/// registrations so telemetry counters do not double-count early DLRs as misses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DlrReceiptOutcome {
    /// Receipt correlated to an active registration.
    Matched(Box<DlrRegistration>),
    /// Receipt arrived before `submit_sm_resp` and was stashed for replay on registration.
    StashedEarly,
    /// Duplicate receipt for an already-dispatched terminal DLR.
    Duplicate,
    /// Registration existed but had already expired.
    Expired,
}

impl DlrReceiptOutcome {
    /// Extracts the matched registration, if any.
    pub fn into_matched(self) -> Option<DlrRegistration> {
        match self {
            Self::Matched(reg) => Some(*reg),
            Self::StashedEarly | Self::Duplicate | Self::Expired => None,
        }
    }
}

/// Input specification for charging a user's balance and/or SMS count quota.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChargeSpec {
    pub required_balance: Money,
    pub early_charge: Money,
    pub late_charge: Money,
    pub sms_count: u64,
    pub parts: u8,
}

/// Successful charge reservation that can be rolled back via `abort_charge`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChargeReservation {
    pub token: ChargeToken,
    pub sms_count: u64,
}

/// Outcome of the lock-free hot-path charge attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FastCharge {
    Reserved(ChargeReservation),
    NeedsAsync,
    Denied(GatewayError),
}

/// Administrative mutation applied to a user's quotas.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum QuotaOp {
    SetBalance(Option<Money>),
    AdjustBalance(Money),
    SetSmsCount(Option<u64>),
    AdjustSmsCount(i64),
    SetEarlyPercent(Option<u8>),
    SetHttpThroughput(Option<f64>),
    SetSmppsThroughput(Option<f64>),
}

/// Idempotent late-billing settlement event keyed on `(parent_msg_id, part_no)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BillingEvent {
    pub parent_msg_id: Uuid,
    pub part_no: u8,
    pub uid: Uid,
    pub amount: Money,
}

/// Idempotent refund and/or late-escrow release event keyed on `(parent_msg_id, part_no)`,
/// used when a message permanently fails, expires, or is dead-lettered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefundEvent {
    pub parent_msg_id: Uuid,
    pub part_no: u8,
    pub uid: Uid,
    /// Upfront (early) balance to refund back to the user (`Money::ZERO` if only releasing escrow).
    pub early_refund: Money,
    /// Escrowed late-charge balance to release without charging (`Money::ZERO` if none).
    pub late_escrow_release: Money,
    /// SMS count quota to refund back to the user (`0` if none).
    pub sms_count: u64,
}

/// Generic JSON-serialized filter record stored in SQLite so `smsg-store` has no dependency on `smsg-router`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterRecord {
    pub fid: Fid,
    pub kind: CompactString,
    pub payload_json: String,
}

/// Generic JSON-serialized MT route record stored in SQLite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MtRouteRecord {
    pub order: u32,
    pub kind: CompactString,
    pub payload_json: String,
}

/// Generic JSON-serialized MO route record stored in SQLite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoRouteRecord {
    pub order: u32,
    pub kind: CompactString,
    pub payload_json: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InterceptorDirection {
    Mt,
    Mo,
}

/// Generic JSON-serialized interceptor record stored in SQLite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterceptorRecord {
    pub order: u32,
    pub direction: InterceptorDirection,
    pub kind: CompactString,
    pub payload_json: String,
}

/// Revocable Bearer API key record bound to a gateway user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiKeyRecord {
    pub key_id: String,
    pub key_prefix: String,
    pub key_hash: String,
    pub uid: Uid,
    pub name: String,
    #[serde(default)]
    pub scopes: Vec<String>,
    pub created_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<i64>,
}

/// Lock-free monotonic arrival counter paired with a Tokio [`Notify`] so egress workers
/// can wake immediately when background pull streams deliver new messages without lost wakeups.
#[derive(Debug, Clone, Default)]
pub struct ArrivalSignal {
    seq: Arc<AtomicU64>,
    notify: Arc<Notify>,
}

impl ArrivalSignal {
    pub fn new() -> Self {
        Self::default()
    }

    /// Signals that one or more new items are ready to be leased.
    pub fn notify(&self) {
        self.seq.fetch_add(1, Ordering::Release);
        self.notify.notify_waiters();
    }

    /// Snapshots the current arrival sequence prior to polling [`MessageLog::lease`].
    pub fn snapshot(&self) -> u64 {
        self.seq.load(Ordering::Acquire)
    }

    /// Waits until [`Self::notify`] advances the arrival sequence past `seen`.
    pub async fn wait_since(&self, seen: u64) {
        let notified = self.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.seq.load(Ordering::Acquire) != seen {
            return;
        }
        notified.await;
    }
}

/// Durable partitioned message log for MT submissions and egress leases.
pub trait MessageLog: Send + Sync + 'static {
    fn append_ingress(
        &self,
        env: IngressEnvelope,
    ) -> impl Future<Output = StoreResult<RecordId>> + Send;

    fn lease(
        &self,
        key: &PartitionKey,
        max: usize,
        lease_ttl: Duration,
    ) -> impl Future<Output = StoreResult<Vec<LeasedPart>>> + Send;

    fn extend_lease(
        &self,
        record_id: RecordId,
        ttl: Duration,
    ) -> impl Future<Output = StoreResult<bool>> + Send;

    fn settle_egress(
        &self,
        disp: EgressDisposition,
    ) -> impl Future<Output = StoreResult<()>> + Send;

    fn pending_count(&self, key: &PartitionKey) -> usize;

    /// Releases any connector-scoped background pull streams for `cid`, immediately
    /// returning prefetched-but-unleased messages so surviving cluster nodes can deliver
    /// them without waiting for `ack_wait`. Default no-op for local WAL logs.
    fn release_connector(&self, _cid: &Cid) -> impl Future<Output = ()> + Send {
        async {}
    }

    /// Optional wake-on-arrival signal for connector `cid`, fired when background
    /// pull streams deliver new messages ready for [`Self::lease`].
    fn arrival_signal(&self, _cid: &Cid) -> Option<ArrivalSignal> {
        None
    }

    /// Lists up to `limit` dead-lettered MT entries, optionally filtered by connector `cid`.
    fn list_dlq(
        &self,
        _cid: Option<&Cid>,
        _limit: usize,
    ) -> impl Future<Output = StoreResult<Vec<DlqEntry>>> + Send {
        async { Ok(Vec::new()) }
    }

    /// Peeks lightweight replay metadata (`cid`, `part_no`, `charge`) for the DLQ entry `id`.
    fn peek_dlq(
        &self,
        _id: &str,
    ) -> impl Future<Output = StoreResult<Option<DlqReplayMeta>>> + Send {
        async { Ok(None) }
    }

    /// Re-enqueues the dead-lettered MT entry identified by `id` back into the active log
    /// and removes it from the DLQ using `opts`. Returns `Ok(true)` if found and replayed,
    /// `Ok(false)` if missing or deduplicated.
    fn replay_dlq_with_options(
        &self,
        _id: &str,
        _opts: ReplayDlqOptions,
    ) -> impl Future<Output = StoreResult<bool>> + Send {
        async { Ok(false) }
    }

    /// Re-enqueues the dead-lettered MT entry identified by `id` back into the active log
    /// and removes it from the DLQ. Returns `Ok(true)` if found and replayed, `Ok(false)` if missing.
    fn replay_dlq(&self, id: &str) -> impl Future<Output = StoreResult<bool>> + Send {
        self.replay_dlq_with_options(id, ReplayDlqOptions::legacy_complimentary())
    }

    /// Purges dead-lettered MT entries (for `cid` if `Some`, or all entries if `None`),
    /// returning the count of deleted entries.
    fn purge_dlq(&self, _cid: Option<&Cid>) -> impl Future<Output = StoreResult<u64>> + Send {
        async { Ok(0) }
    }
}

/// Atomic DLR correlation store handling both in-order and out-of-order carrier receipts.
pub trait DlrStore: Send + Sync + 'static {
    fn on_submit_resp(
        &self,
        key: DlrKey,
        reg: DlrRegistration,
    ) -> impl Future<Output = StoreResult<SmallVec<[DlrReceiptRecord; 1]>>> + Send;

    fn on_receipt(
        &self,
        key: DlrKey,
        receipt: DlrReceiptRecord,
    ) -> impl Future<Output = StoreResult<Option<DlrRegistration>>> + Send {
        async move {
            self.on_receipt_outcome(key, receipt)
                .await
                .map(DlrReceiptOutcome::into_matched)
        }
    }

    fn on_receipt_outcome(
        &self,
        key: DlrKey,
        receipt: DlrReceiptRecord,
    ) -> impl Future<Output = StoreResult<DlrReceiptOutcome>> + Send;

    fn register_pending_msg(
        &self,
        msg_id: Uuid,
        origin: DlrOrigin,
        expiry_secs: u64,
    ) -> impl Future<Output = StoreResult<()>> + Send;

    fn take_pending_msg(
        &self,
        msg_id: Uuid,
    ) -> impl Future<Output = StoreResult<Option<DlrOrigin>>> + Send;

    fn evict_expired_hours(&self) -> impl Future<Output = StoreResult<usize>> + Send;
}

/// High-throughput user quota & billing ledger with lock-free hot path and durable checkpoints.
pub trait Ledger: Send + Sync + 'static {
    fn try_charge_fast(&self, uid: &Uid, spec: &ChargeSpec) -> FastCharge;

    fn charge_slow(
        &self,
        uid: &Uid,
        spec: &ChargeSpec,
    ) -> impl Future<Output = StoreResult<Result<ChargeReservation, GatewayError>>> + Send;

    fn abort_charge(
        &self,
        reservation: ChargeReservation,
    ) -> impl Future<Output = StoreResult<()>> + Send;

    /// Applies a late-billing settlement idempotently on `(parent_msg_id, part_no)`.
    /// Returns `Ok(true)` if applied, `Ok(false)` if already settled.
    fn settle(&self, event: BillingEvent) -> impl Future<Output = StoreResult<bool>> + Send;

    /// Idempotently refunds early charges and/or releases late-billing escrow on
    /// `(parent_msg_id, part_no)` (e.g., on permanent carrier failure or expiry).
    /// Returns `Ok(true)` if applied, `Ok(false)` if already settled or refunded.
    fn refund_charge(&self, _event: RefundEvent) -> impl Future<Output = StoreResult<bool>> + Send {
        async { Ok(false) }
    }

    fn apply_quota_change(
        &self,
        uid: &Uid,
        op: QuotaOp,
    ) -> impl Future<Output = StoreResult<MtQuotas>> + Send;

    fn get_quotas(&self, uid: &Uid) -> Option<MtQuotas>;
}

/// Persistent configuration store for gateway entities (SQLite in standalone, PostgreSQL in cluster).
pub trait ConfigStore: Send + Sync + 'static {
    fn upsert_group(&self, group: &Group) -> impl Future<Output = StoreResult<()>> + Send;
    fn get_group(&self, gid: &Gid) -> impl Future<Output = StoreResult<Option<Group>>> + Send;
    fn list_groups(&self) -> impl Future<Output = StoreResult<Vec<Group>>> + Send;
    fn delete_group(&self, gid: &Gid) -> impl Future<Output = StoreResult<bool>> + Send;

    fn upsert_user(&self, user: &User) -> impl Future<Output = StoreResult<()>> + Send;
    fn get_user(&self, uid: &Uid) -> impl Future<Output = StoreResult<Option<User>>> + Send;
    fn get_user_by_username(
        &self,
        username: &str,
    ) -> impl Future<Output = StoreResult<Option<User>>> + Send;
    fn list_users(&self) -> impl Future<Output = StoreResult<Vec<User>>> + Send;
    fn delete_user(&self, uid: &Uid) -> impl Future<Output = StoreResult<bool>> + Send;

    /// Atomically upgrades a user's legacy MD5 password hash to `new_hash` inside a
    /// row-locked transaction ONLY if the user is still enabled, still at `expected_epoch`,
    /// and still stores a legacy MD5 hash. Eliminates TOCTOU races against concurrent
    /// user revocation/disabling.
    fn upgrade_user_password_if_epoch(
        &self,
        uid: &Uid,
        expected_epoch: u64,
        new_hash: &PasswordHash,
    ) -> impl Future<Output = StoreResult<bool>> + Send;

    fn upsert_smpp_connector(
        &self,
        cfg: &SmppClientConfig,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    fn get_smpp_connector(
        &self,
        cid: &Cid,
    ) -> impl Future<Output = StoreResult<Option<SmppClientConfig>>> + Send;
    fn list_smpp_connectors(
        &self,
    ) -> impl Future<Output = StoreResult<Vec<SmppClientConfig>>> + Send;
    fn delete_smpp_connector(&self, cid: &Cid) -> impl Future<Output = StoreResult<bool>> + Send;

    fn upsert_http_connector(
        &self,
        cfg: &HttpConnector,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    fn get_http_connector(
        &self,
        cid: &Cid,
    ) -> impl Future<Output = StoreResult<Option<HttpConnector>>> + Send;
    fn list_http_connectors(&self) -> impl Future<Output = StoreResult<Vec<HttpConnector>>> + Send;
    fn delete_http_connector(&self, cid: &Cid) -> impl Future<Output = StoreResult<bool>> + Send;

    fn upsert_filter(&self, record: &FilterRecord) -> impl Future<Output = StoreResult<()>> + Send;
    fn list_filters(&self) -> impl Future<Output = StoreResult<Vec<FilterRecord>>> + Send;
    fn delete_filter(&self, fid: &Fid) -> impl Future<Output = StoreResult<bool>> + Send;

    fn upsert_mt_route(
        &self,
        record: &MtRouteRecord,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    fn list_mt_routes(&self) -> impl Future<Output = StoreResult<Vec<MtRouteRecord>>> + Send;
    fn delete_mt_route(&self, order: u32) -> impl Future<Output = StoreResult<bool>> + Send;

    fn upsert_mo_route(
        &self,
        record: &MoRouteRecord,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    fn list_mo_routes(&self) -> impl Future<Output = StoreResult<Vec<MoRouteRecord>>> + Send;
    fn delete_mo_route(&self, order: u32) -> impl Future<Output = StoreResult<bool>> + Send;

    fn upsert_interceptor(
        &self,
        record: &InterceptorRecord,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    fn list_interceptors(
        &self,
        direction: InterceptorDirection,
    ) -> impl Future<Output = StoreResult<Vec<InterceptorRecord>>> + Send;
    fn delete_interceptor(
        &self,
        direction: InterceptorDirection,
        order: u32,
    ) -> impl Future<Output = StoreResult<bool>> + Send;

    fn create_api_key(&self, record: &ApiKeyRecord)
    -> impl Future<Output = StoreResult<()>> + Send;
    fn get_api_key_by_prefix(
        &self,
        key_prefix: &str,
    ) -> impl Future<Output = StoreResult<Option<ApiKeyRecord>>> + Send;
    fn list_api_keys(
        &self,
        uid: Option<&Uid>,
    ) -> impl Future<Output = StoreResult<Vec<ApiKeyRecord>>> + Send;
    fn revoke_api_key(
        &self,
        key_id: &str,
        revoked_at: i64,
    ) -> impl Future<Output = StoreResult<bool>> + Send;
    fn touch_api_key_last_used(
        &self,
        key_id: &str,
        used_at: i64,
    ) -> impl Future<Output = StoreResult<bool>> + Send;
}

/// Persisted `submit_log` row tracking an MT message through its lifecycle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitLogEntry {
    pub msg_id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_msgid: Option<CompactString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_ref: Option<CompactString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<CompactString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gid: Option<CompactString>,
    pub source_connector: CompactString,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routed_cid: Option<CompactString>,
    pub source_addr: CompactString,
    pub destination_addr: CompactString,
    pub parts: u8,
    pub unit_rate_micros: i64,
    pub total_charge_micros: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short_message: Option<String>,
    pub status: CompactString,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<CompactString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dlr_err: Option<CompactString>,
    pub trials: u32,
    #[serde(default)]
    pub tags: Vec<CompactString>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Upsert payload for `Submitted` / `Acked` (or fallback `DeadLettered`) CDR lifecycle events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitLogUpsert {
    pub msg_id: Uuid,
    pub server_msgid: Option<CompactString>,
    pub client_ref: Option<CompactString>,
    pub uid: Option<CompactString>,
    pub gid: Option<CompactString>,
    pub source_connector: CompactString,
    pub routed_cid: Option<CompactString>,
    pub source_addr: CompactString,
    pub destination_addr: CompactString,
    pub parts: u8,
    pub unit_rate_micros: i64,
    pub total_charge_micros: i64,
    pub short_message: Option<String>,
    pub status: CompactString,
    pub status_code: Option<CompactString>,
    pub dlr_err: Option<CompactString>,
    pub trials: u32,
    pub increment_trials: bool,
    pub tags: Vec<CompactString>,
    pub ts: DateTime<Utc>,
}

/// Status update payload for `DlrUpdated` and `DeadLettered` CDR lifecycle events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitLogStatusUpdate {
    pub msg_id: Uuid,
    pub server_msgid: Option<CompactString>,
    pub status: CompactString,
    pub status_code: Option<CompactString>,
    pub dlr_err: Option<CompactString>,
    pub trials: Option<u32>,
    pub ts: DateTime<Utc>,
}

/// Filter and pagination criteria for querying `submit_log`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitLogQuery {
    pub uid: Option<String>,
    pub gid: Option<String>,
    pub cid: Option<String>,
    pub status: Option<String>,
    pub destination_addr: Option<String>,
    pub client_ref: Option<String>,
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
    pub limit: usize,
    pub offset: usize,
}

/// Paginated `submit_log` query result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitLogPage {
    pub total: u64,
    pub limit: usize,
    pub offset: usize,
    pub items: Vec<SubmitLogEntry>,
}

/// Filter criteria for `submit_log` analytics aggregations.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CdrAnalyticsFilter {
    pub gid: Option<String>,
    pub uid: Option<String>,
    pub client_ref: Option<String>,
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
}

/// Aggregated CDR summary counts and spend.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CdrAnalyticsSummary {
    pub total_messages: u64,
    pub delivered: u64,
    pub sent: u64,
    pub failed: u64,
    pub total_charge_micros: i64,
}

/// Per-day aggregated CDR counts and spend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DailyCdrStats {
    pub date: String,
    pub total_messages: u64,
    pub delivered: u64,
    pub sent: u64,
    pub failed: u64,
    pub total_charge_micros: i64,
}

/// Single persistence operation inside a batched [`CdrStore::apply_cdr_batch`] transaction.
#[derive(Debug, Clone)]
pub enum CdrBatchOp {
    Upsert(SubmitLogUpsert),
    UpdateStatus(SubmitLogStatusUpdate),
    UpdateOrUpsert {
        update: SubmitLogStatusUpdate,
        fallback: SubmitLogUpsert,
    },
}

/// Persistent CDR `submit_log` & analytics store (SQLite standalone / PostgreSQL cluster).
pub trait CdrStore: Send + Sync + 'static {
    fn upsert_submit_log(
        &self,
        entry: &SubmitLogUpsert,
    ) -> impl Future<Output = StoreResult<()>> + Send;

    fn update_submit_status(
        &self,
        update: &SubmitLogStatusUpdate,
    ) -> impl Future<Output = StoreResult<bool>> + Send;

    /// Applies a batch of CDR upserts/status updates inside a single database transaction.
    fn apply_cdr_batch(&self, ops: &[CdrBatchOp]) -> impl Future<Output = StoreResult<()>> + Send;

    fn get_submit_log(
        &self,
        msg_id: Uuid,
    ) -> impl Future<Output = StoreResult<Option<SubmitLogEntry>>> + Send;

    /// Convenience lookup by string message ID (returns `Ok(None)` if `msg_id` is not a valid UUID).
    fn get_by_msg_id(
        &self,
        msg_id: &str,
    ) -> impl Future<Output = StoreResult<Option<SubmitLogEntry>>> + Send {
        let parsed = Uuid::parse_str(msg_id).ok();
        async move {
            match parsed {
                Some(id) => self.get_submit_log(id).await,
                None => Ok(None),
            }
        }
    }

    fn query_submit_logs(
        &self,
        query: &SubmitLogQuery,
    ) -> impl Future<Output = StoreResult<SubmitLogPage>> + Send;

    fn analytics_summary(
        &self,
        filter: &CdrAnalyticsFilter,
    ) -> impl Future<Output = StoreResult<CdrAnalyticsSummary>> + Send;

    fn analytics_daily(
        &self,
        filter: &CdrAnalyticsFilter,
    ) -> impl Future<Output = StoreResult<Vec<DailyCdrStats>>> + Send;

    fn prune_before(&self, cutoff: DateTime<Utc>) -> impl Future<Output = StoreResult<u64>> + Send;
}
