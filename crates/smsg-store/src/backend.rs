use crate::cluster::{
    ClusterCdrStore, ClusterConfigStore, ClusterDlrStore, ClusterLedger, ClusterMessageLog,
};
use crate::error::StoreResult;
use crate::standalone::{
    StandaloneCdrStore, StandaloneConfigStore, StandaloneDlrStore, StandaloneLedger,
    StandaloneMessageLog,
};
use crate::traits::{
    ApiKeyRecord, ArrivalSignal, BillingEvent, CdrAnalyticsFilter, CdrAnalyticsSummary, CdrBatchOp,
    CdrStore, ChargeReservation, ChargeSpec, ChargeToken, ConfigStore, DailyCdrStats, DlqEntry,
    DlqReplayMeta, DlrKey, DlrOrigin, DlrReceiptRecord, DlrRegistration, DlrStore,
    EgressDisposition, FastCharge, FilterRecord, IngressEnvelope, InterceptorDirection,
    InterceptorRecord, LeasedPart, Ledger, MessageLog, MoRouteRecord, MtRouteRecord, PartitionKey,
    QuotaOp, RecordId, RefundEvent, ReplayDlqOptions, SubmitLogEntry, SubmitLogPage,
    SubmitLogQuery, SubmitLogStatusUpdate, SubmitLogUpsert,
};
use chrono::{DateTime, Utc};
use smallvec::SmallVec;
use smsg_core::{
    Cid, Fid, GatewayError, Gid, Group, HttpConnector, MtQuotas, PasswordHash, SmppClientConfig,
    Uid, User,
};
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

/// Zero-cost polymorphic message log supporting standalone (`fjall` WAL) and cluster (NATS JetStream).
pub enum AnyMessageLog {
    Standalone(Arc<StandaloneMessageLog>),
    Cluster(Arc<ClusterMessageLog>),
}

impl AnyMessageLog {
    pub fn standalone(log: Arc<StandaloneMessageLog>) -> Arc<Self> {
        Arc::new(Self::Standalone(log))
    }

    pub fn cluster(log: Arc<ClusterMessageLog>) -> Arc<Self> {
        Arc::new(Self::Cluster(log))
    }

    pub fn active_segment_count(&self) -> usize {
        match self {
            Self::Standalone(s) => s.active_segment_count(),
            Self::Cluster(_) => 0,
        }
    }

    pub fn last_wal_seq(&self) -> u64 {
        match self {
            Self::Standalone(s) => s.last_wal_seq(),
            Self::Cluster(c) => c.last_stream_seq(),
        }
    }

    /// Returns total pending backlog across the WAL or JetStream `SMSG_MT` stream.
    pub fn total_pending_backlog(&self) -> u64 {
        match self {
            Self::Standalone(s) => s.total_queued_count() as u64,
            Self::Cluster(c) => c.total_pending_backlog(),
        }
    }

    /// Refreshes and returns the total pending backlog (live JetStream query in cluster mode).
    pub async fn refresh_pending_stats(&self) -> StoreResult<u64> {
        match self {
            Self::Standalone(s) => Ok(s.total_queued_count() as u64),
            Self::Cluster(c) => c.refresh_pending_stats().await,
        }
    }

    pub fn advance_checkpoint(&self, seq: u64) -> usize {
        match self {
            Self::Standalone(s) => s.advance_checkpoint(seq),
            Self::Cluster(_) => 0,
        }
    }

    pub async fn shutdown(&self) -> StoreResult<()> {
        match self {
            Self::Standalone(s) => s.shutdown().await,
            Self::Cluster(c) => {
                c.shutdown().await;
                Ok(())
            }
        }
    }

    /// Synchronously cancels and aborts any background pull streams (used on abrupt `Drop`).
    pub fn abort_streams_sync(&self) {
        if let Self::Cluster(c) = self {
            c.abort_streams_sync();
        }
    }
}

impl MessageLog for AnyMessageLog {
    async fn append_ingress(&self, env: IngressEnvelope) -> StoreResult<RecordId> {
        match self {
            Self::Standalone(s) => s.append_ingress(env).await,
            Self::Cluster(c) => c.append_ingress(env).await,
        }
    }

    async fn lease(
        &self,
        key: &PartitionKey,
        max: usize,
        lease_ttl: Duration,
    ) -> StoreResult<Vec<LeasedPart>> {
        match self {
            Self::Standalone(s) => s.lease(key, max, lease_ttl).await,
            Self::Cluster(c) => c.lease(key, max, lease_ttl).await,
        }
    }

    async fn extend_lease(&self, record_id: RecordId, ttl: Duration) -> StoreResult<bool> {
        match self {
            Self::Standalone(s) => s.extend_lease(record_id, ttl).await,
            Self::Cluster(c) => c.extend_lease(record_id, ttl).await,
        }
    }

    async fn settle_egress(&self, disp: EgressDisposition) -> StoreResult<()> {
        match self {
            Self::Standalone(s) => s.settle_egress(disp).await,
            Self::Cluster(c) => c.settle_egress(disp).await,
        }
    }

    fn pending_count(&self, key: &PartitionKey) -> usize {
        match self {
            Self::Standalone(s) => s.pending_count(key),
            Self::Cluster(c) => c.pending_count(key),
        }
    }

    async fn release_connector(&self, cid: &Cid) {
        match self {
            Self::Standalone(s) => s.release_connector(cid).await,
            Self::Cluster(c) => c.release_connector(cid).await,
        }
    }

    fn arrival_signal(&self, cid: &Cid) -> Option<ArrivalSignal> {
        match self {
            Self::Standalone(s) => s.arrival_signal(cid),
            Self::Cluster(c) => c.arrival_signal(cid),
        }
    }

    async fn list_dlq(&self, cid: Option<&Cid>, limit: usize) -> StoreResult<Vec<DlqEntry>> {
        match self {
            Self::Standalone(s) => s.list_dlq(cid, limit).await,
            Self::Cluster(c) => c.list_dlq(cid, limit).await,
        }
    }

    async fn peek_dlq(&self, id: &str) -> StoreResult<Option<DlqReplayMeta>> {
        match self {
            Self::Standalone(s) => s.peek_dlq(id).await,
            Self::Cluster(c) => c.peek_dlq(id).await,
        }
    }

    async fn replay_dlq_with_options(&self, id: &str, opts: ReplayDlqOptions) -> StoreResult<bool> {
        match self {
            Self::Standalone(s) => s.replay_dlq_with_options(id, opts).await,
            Self::Cluster(c) => c.replay_dlq_with_options(id, opts).await,
        }
    }

    async fn replay_dlq(&self, id: &str) -> StoreResult<bool> {
        match self {
            Self::Standalone(s) => s.replay_dlq(id).await,
            Self::Cluster(c) => c.replay_dlq(id).await,
        }
    }

    async fn purge_dlq(&self, cid: Option<&Cid>) -> StoreResult<u64> {
        match self {
            Self::Standalone(s) => s.purge_dlq(cid).await,
            Self::Cluster(c) => c.purge_dlq(cid).await,
        }
    }
}

/// Zero-cost polymorphic DLR correlation store.
pub enum AnyDlrStore {
    Standalone(Arc<StandaloneDlrStore>),
    Cluster(Arc<ClusterDlrStore>),
}

impl AnyDlrStore {
    pub fn standalone(store: Arc<StandaloneDlrStore>) -> Arc<Self> {
        Arc::new(Self::Standalone(store))
    }

    pub fn cluster(store: Arc<ClusterDlrStore>) -> Arc<Self> {
        Arc::new(Self::Cluster(store))
    }

    pub fn active_hour_keyspace_count(&self) -> usize {
        match self {
            Self::Standalone(s) => s.active_hour_keyspace_count(),
            Self::Cluster(_) => 0,
        }
    }
}

impl DlrStore for AnyDlrStore {
    async fn on_submit_resp(
        &self,
        key: DlrKey,
        reg: DlrRegistration,
    ) -> StoreResult<SmallVec<[DlrReceiptRecord; 1]>> {
        match self {
            Self::Standalone(s) => s.on_submit_resp(key, reg).await,
            Self::Cluster(c) => c.on_submit_resp(key, reg).await,
        }
    }

    async fn on_receipt_outcome(
        &self,
        key: DlrKey,
        receipt: DlrReceiptRecord,
    ) -> StoreResult<crate::traits::DlrReceiptOutcome> {
        match self {
            Self::Standalone(s) => s.on_receipt_outcome(key, receipt).await,
            Self::Cluster(c) => c.on_receipt_outcome(key, receipt).await,
        }
    }

    async fn register_pending_msg(
        &self,
        msg_id: Uuid,
        origin: DlrOrigin,
        expiry_secs: u64,
    ) -> StoreResult<()> {
        match self {
            Self::Standalone(s) => s.register_pending_msg(msg_id, origin, expiry_secs).await,
            Self::Cluster(c) => c.register_pending_msg(msg_id, origin, expiry_secs).await,
        }
    }

    async fn take_pending_msg(&self, msg_id: Uuid) -> StoreResult<Option<DlrOrigin>> {
        match self {
            Self::Standalone(s) => s.take_pending_msg(msg_id).await,
            Self::Cluster(c) => c.take_pending_msg(msg_id).await,
        }
    }

    async fn evict_expired_hours(&self) -> StoreResult<usize> {
        match self {
            Self::Standalone(s) => s.evict_expired_hours().await,
            Self::Cluster(c) => c.evict_expired_hours().await,
        }
    }
}

/// Zero-cost polymorphic billing ledger.
pub enum AnyLedger {
    Standalone(Arc<StandaloneLedger>),
    Cluster(Arc<ClusterLedger>),
}

impl AnyLedger {
    pub fn standalone(ledger: Arc<StandaloneLedger>) -> Arc<Self> {
        Arc::new(Self::Standalone(ledger))
    }

    pub fn cluster(ledger: Arc<ClusterLedger>) -> Arc<Self> {
        Arc::new(Self::Cluster(ledger))
    }

    pub fn attach_wal_seq_provider(&self, provider: Arc<dyn Fn() -> u64 + Send + Sync>) {
        match self {
            Self::Standalone(s) => s.attach_wal_seq_provider(provider),
            Self::Cluster(_) => {}
        }
    }

    pub fn checkpoint_wal_seq(&self) -> u64 {
        match self {
            Self::Standalone(s) => s.checkpoint_wal_seq(),
            Self::Cluster(_) => 0,
        }
    }

    pub async fn ensure_user(&self, uid: &Uid, initial: &MtQuotas) -> StoreResult<()> {
        match self {
            Self::Standalone(s) => s.ensure_user(uid, initial).await,
            Self::Cluster(c) => c.ensure_user(uid, initial).await,
        }
    }

    pub async fn sync_user(&self, uid: &Uid, initial: &MtQuotas) -> StoreResult<()> {
        match self {
            Self::Standalone(s) => s.ensure_user(uid, initial).await,
            Self::Cluster(c) => c.sync_user(uid, initial).await,
        }
    }

    pub async fn replay_early_charges(&self, charges: &[(u64, ChargeToken)]) -> StoreResult<usize> {
        match self {
            Self::Standalone(s) => s.replay_early_charges(charges).await,
            Self::Cluster(_) => Ok(0),
        }
    }

    pub async fn checkpoint(&self, wal_seq: u64) -> StoreResult<()> {
        match self {
            Self::Standalone(s) => s.checkpoint_to_sqlite(wal_seq).await.map(|_| ()),
            Self::Cluster(c) => c.flush_and_renew_leases().await,
        }
    }

    pub async fn release_all_leases(&self) -> StoreResult<()> {
        match self {
            Self::Standalone(_) => Ok(()),
            Self::Cluster(c) => c.release_all_leases().await,
        }
    }

    pub async fn prune_settled_bills(&self) -> StoreResult<u64> {
        match self {
            Self::Standalone(_) => Ok(0),
            Self::Cluster(c) => c.prune_settled_bills().await,
        }
    }
}

impl Ledger for AnyLedger {
    fn try_charge_fast(&self, uid: &Uid, spec: &ChargeSpec) -> FastCharge {
        match self {
            Self::Standalone(s) => s.try_charge_fast(uid, spec),
            Self::Cluster(c) => c.try_charge_fast(uid, spec),
        }
    }

    async fn charge_slow(
        &self,
        uid: &Uid,
        spec: &ChargeSpec,
    ) -> StoreResult<Result<ChargeReservation, GatewayError>> {
        match self {
            Self::Standalone(s) => s.charge_slow(uid, spec).await,
            Self::Cluster(c) => c.charge_slow(uid, spec).await,
        }
    }

    async fn abort_charge(&self, reservation: ChargeReservation) -> StoreResult<()> {
        match self {
            Self::Standalone(s) => s.abort_charge(reservation).await,
            Self::Cluster(c) => c.abort_charge(reservation).await,
        }
    }

    async fn settle(&self, event: BillingEvent) -> StoreResult<bool> {
        match self {
            Self::Standalone(s) => s.settle(event).await,
            Self::Cluster(c) => c.settle(event).await,
        }
    }

    async fn refund_charge(&self, event: RefundEvent) -> StoreResult<bool> {
        match self {
            Self::Standalone(s) => s.refund_charge(event).await,
            Self::Cluster(c) => c.refund_charge(event).await,
        }
    }

    async fn apply_quota_change(&self, uid: &Uid, op: QuotaOp) -> StoreResult<MtQuotas> {
        match self {
            Self::Standalone(s) => s.apply_quota_change(uid, op).await,
            Self::Cluster(c) => c.apply_quota_change(uid, op).await,
        }
    }

    fn get_quotas(&self, uid: &Uid) -> Option<MtQuotas> {
        match self {
            Self::Standalone(s) => s.get_quotas(uid),
            Self::Cluster(c) => c.get_quotas(uid),
        }
    }
}

/// Zero-cost polymorphic configuration store.
pub enum AnyConfigStore {
    Standalone(Arc<StandaloneConfigStore>),
    Cluster(Arc<ClusterConfigStore>),
}

impl AnyConfigStore {
    pub fn standalone(store: Arc<StandaloneConfigStore>) -> Arc<Self> {
        Arc::new(Self::Standalone(store))
    }

    pub fn cluster(store: Arc<ClusterConfigStore>) -> Arc<Self> {
        Arc::new(Self::Cluster(store))
    }

    /// Returns the authoritative cluster configuration version from `cluster_meta.version`
    /// in cluster mode, or `None` in standalone mode.
    pub async fn config_version(&self) -> StoreResult<Option<u64>> {
        match self {
            Self::Standalone(_) => Ok(None),
            Self::Cluster(c) => {
                let v = c.current_version().await?;
                Ok(Some(u64::try_from(v.max(0)).unwrap_or(0)))
            }
        }
    }
}

impl ConfigStore for AnyConfigStore {
    async fn upsert_group(&self, group: &Group) -> StoreResult<()> {
        match self {
            Self::Standalone(s) => s.upsert_group(group).await,
            Self::Cluster(c) => c.upsert_group(group).await,
        }
    }

    async fn get_group(&self, gid: &Gid) -> StoreResult<Option<Group>> {
        match self {
            Self::Standalone(s) => s.get_group(gid).await,
            Self::Cluster(c) => c.get_group(gid).await,
        }
    }

    async fn list_groups(&self) -> StoreResult<Vec<Group>> {
        match self {
            Self::Standalone(s) => s.list_groups().await,
            Self::Cluster(c) => c.list_groups().await,
        }
    }

    async fn delete_group(&self, gid: &Gid) -> StoreResult<bool> {
        match self {
            Self::Standalone(s) => s.delete_group(gid).await,
            Self::Cluster(c) => c.delete_group(gid).await,
        }
    }

    async fn upsert_user(&self, user: &User) -> StoreResult<()> {
        match self {
            Self::Standalone(s) => s.upsert_user(user).await,
            Self::Cluster(c) => c.upsert_user(user).await,
        }
    }

    async fn get_user(&self, uid: &Uid) -> StoreResult<Option<User>> {
        match self {
            Self::Standalone(s) => s.get_user(uid).await,
            Self::Cluster(c) => c.get_user(uid).await,
        }
    }

    async fn get_user_by_username(&self, username: &str) -> StoreResult<Option<User>> {
        match self {
            Self::Standalone(s) => s.get_user_by_username(username).await,
            Self::Cluster(c) => c.get_user_by_username(username).await,
        }
    }

    async fn list_users(&self) -> StoreResult<Vec<User>> {
        match self {
            Self::Standalone(s) => s.list_users().await,
            Self::Cluster(c) => c.list_users().await,
        }
    }

    async fn delete_user(&self, uid: &Uid) -> StoreResult<bool> {
        match self {
            Self::Standalone(s) => s.delete_user(uid).await,
            Self::Cluster(c) => c.delete_user(uid).await,
        }
    }

    async fn upgrade_user_password_if_epoch(
        &self,
        uid: &Uid,
        expected_epoch: u64,
        new_hash: &PasswordHash,
    ) -> StoreResult<bool> {
        match self {
            Self::Standalone(s) => {
                s.upgrade_user_password_if_epoch(uid, expected_epoch, new_hash)
                    .await
            }
            Self::Cluster(c) => {
                c.upgrade_user_password_if_epoch(uid, expected_epoch, new_hash)
                    .await
            }
        }
    }

    async fn upsert_smpp_connector(&self, cfg: &SmppClientConfig) -> StoreResult<()> {
        match self {
            Self::Standalone(s) => s.upsert_smpp_connector(cfg).await,
            Self::Cluster(c) => c.upsert_smpp_connector(cfg).await,
        }
    }

    async fn get_smpp_connector(&self, cid: &Cid) -> StoreResult<Option<SmppClientConfig>> {
        match self {
            Self::Standalone(s) => s.get_smpp_connector(cid).await,
            Self::Cluster(c) => c.get_smpp_connector(cid).await,
        }
    }

    async fn list_smpp_connectors(&self) -> StoreResult<Vec<SmppClientConfig>> {
        match self {
            Self::Standalone(s) => s.list_smpp_connectors().await,
            Self::Cluster(c) => c.list_smpp_connectors().await,
        }
    }

    async fn delete_smpp_connector(&self, cid: &Cid) -> StoreResult<bool> {
        match self {
            Self::Standalone(s) => s.delete_smpp_connector(cid).await,
            Self::Cluster(c) => c.delete_smpp_connector(cid).await,
        }
    }

    async fn upsert_http_connector(&self, cfg: &HttpConnector) -> StoreResult<()> {
        match self {
            Self::Standalone(s) => s.upsert_http_connector(cfg).await,
            Self::Cluster(c) => c.upsert_http_connector(cfg).await,
        }
    }

    async fn get_http_connector(&self, cid: &Cid) -> StoreResult<Option<HttpConnector>> {
        match self {
            Self::Standalone(s) => s.get_http_connector(cid).await,
            Self::Cluster(c) => c.get_http_connector(cid).await,
        }
    }

    async fn list_http_connectors(&self) -> StoreResult<Vec<HttpConnector>> {
        match self {
            Self::Standalone(s) => s.list_http_connectors().await,
            Self::Cluster(c) => c.list_http_connectors().await,
        }
    }

    async fn delete_http_connector(&self, cid: &Cid) -> StoreResult<bool> {
        match self {
            Self::Standalone(s) => s.delete_http_connector(cid).await,
            Self::Cluster(c) => c.delete_http_connector(cid).await,
        }
    }

    async fn upsert_filter(&self, record: &FilterRecord) -> StoreResult<()> {
        match self {
            Self::Standalone(s) => s.upsert_filter(record).await,
            Self::Cluster(c) => c.upsert_filter(record).await,
        }
    }

    async fn list_filters(&self) -> StoreResult<Vec<FilterRecord>> {
        match self {
            Self::Standalone(s) => s.list_filters().await,
            Self::Cluster(c) => c.list_filters().await,
        }
    }

    async fn delete_filter(&self, fid: &Fid) -> StoreResult<bool> {
        match self {
            Self::Standalone(s) => s.delete_filter(fid).await,
            Self::Cluster(c) => c.delete_filter(fid).await,
        }
    }

    async fn upsert_mt_route(&self, record: &MtRouteRecord) -> StoreResult<()> {
        match self {
            Self::Standalone(s) => s.upsert_mt_route(record).await,
            Self::Cluster(c) => c.upsert_mt_route(record).await,
        }
    }

    async fn list_mt_routes(&self) -> StoreResult<Vec<MtRouteRecord>> {
        match self {
            Self::Standalone(s) => s.list_mt_routes().await,
            Self::Cluster(c) => c.list_mt_routes().await,
        }
    }

    async fn delete_mt_route(&self, order: u32) -> StoreResult<bool> {
        match self {
            Self::Standalone(s) => s.delete_mt_route(order).await,
            Self::Cluster(c) => c.delete_mt_route(order).await,
        }
    }

    async fn upsert_mo_route(&self, record: &MoRouteRecord) -> StoreResult<()> {
        match self {
            Self::Standalone(s) => s.upsert_mo_route(record).await,
            Self::Cluster(c) => c.upsert_mo_route(record).await,
        }
    }

    async fn list_mo_routes(&self) -> StoreResult<Vec<MoRouteRecord>> {
        match self {
            Self::Standalone(s) => s.list_mo_routes().await,
            Self::Cluster(c) => c.list_mo_routes().await,
        }
    }

    async fn delete_mo_route(&self, order: u32) -> StoreResult<bool> {
        match self {
            Self::Standalone(s) => s.delete_mo_route(order).await,
            Self::Cluster(c) => c.delete_mo_route(order).await,
        }
    }

    async fn upsert_interceptor(&self, record: &InterceptorRecord) -> StoreResult<()> {
        match self {
            Self::Standalone(s) => s.upsert_interceptor(record).await,
            Self::Cluster(c) => c.upsert_interceptor(record).await,
        }
    }

    async fn list_interceptors(
        &self,
        direction: InterceptorDirection,
    ) -> StoreResult<Vec<InterceptorRecord>> {
        match self {
            Self::Standalone(s) => s.list_interceptors(direction).await,
            Self::Cluster(c) => c.list_interceptors(direction).await,
        }
    }

    async fn delete_interceptor(
        &self,
        direction: InterceptorDirection,
        order: u32,
    ) -> StoreResult<bool> {
        match self {
            Self::Standalone(s) => s.delete_interceptor(direction, order).await,
            Self::Cluster(c) => c.delete_interceptor(direction, order).await,
        }
    }

    async fn create_api_key(&self, record: &ApiKeyRecord) -> StoreResult<()> {
        match self {
            Self::Standalone(s) => s.create_api_key(record).await,
            Self::Cluster(c) => c.create_api_key(record).await,
        }
    }

    async fn get_api_key_by_prefix(&self, key_prefix: &str) -> StoreResult<Option<ApiKeyRecord>> {
        match self {
            Self::Standalone(s) => s.get_api_key_by_prefix(key_prefix).await,
            Self::Cluster(c) => c.get_api_key_by_prefix(key_prefix).await,
        }
    }

    async fn list_api_keys(&self, uid: Option<&Uid>) -> StoreResult<Vec<ApiKeyRecord>> {
        match self {
            Self::Standalone(s) => s.list_api_keys(uid).await,
            Self::Cluster(c) => c.list_api_keys(uid).await,
        }
    }

    async fn revoke_api_key(&self, key_id: &str, revoked_at: i64) -> StoreResult<bool> {
        match self {
            Self::Standalone(s) => s.revoke_api_key(key_id, revoked_at).await,
            Self::Cluster(c) => c.revoke_api_key(key_id, revoked_at).await,
        }
    }

    async fn touch_api_key_last_used(&self, key_id: &str, used_at: i64) -> StoreResult<bool> {
        match self {
            Self::Standalone(s) => s.touch_api_key_last_used(key_id, used_at).await,
            Self::Cluster(c) => c.touch_api_key_last_used(key_id, used_at).await,
        }
    }
}

/// Zero-cost polymorphic CDR `submit_log` and analytics store.
pub enum AnyCdrStore {
    Standalone(Arc<StandaloneCdrStore>),
    Cluster(Arc<ClusterCdrStore>),
}

impl AnyCdrStore {
    pub fn standalone(store: Arc<StandaloneCdrStore>) -> Arc<Self> {
        Arc::new(Self::Standalone(store))
    }

    pub fn cluster(store: Arc<ClusterCdrStore>) -> Arc<Self> {
        Arc::new(Self::Cluster(store))
    }
}

impl CdrStore for AnyCdrStore {
    async fn upsert_submit_log(&self, entry: &SubmitLogUpsert) -> StoreResult<()> {
        match self {
            Self::Standalone(s) => s.upsert_submit_log(entry).await,
            Self::Cluster(c) => c.upsert_submit_log(entry).await,
        }
    }

    async fn update_submit_status(&self, update: &SubmitLogStatusUpdate) -> StoreResult<bool> {
        match self {
            Self::Standalone(s) => s.update_submit_status(update).await,
            Self::Cluster(c) => c.update_submit_status(update).await,
        }
    }

    async fn apply_cdr_batch(&self, ops: &[CdrBatchOp]) -> StoreResult<()> {
        match self {
            Self::Standalone(s) => s.apply_cdr_batch(ops).await,
            Self::Cluster(c) => c.apply_cdr_batch(ops).await,
        }
    }

    async fn get_submit_log(&self, msg_id: Uuid) -> StoreResult<Option<SubmitLogEntry>> {
        match self {
            Self::Standalone(s) => s.get_submit_log(msg_id).await,
            Self::Cluster(c) => c.get_submit_log(msg_id).await,
        }
    }

    async fn query_submit_logs(&self, query: &SubmitLogQuery) -> StoreResult<SubmitLogPage> {
        match self {
            Self::Standalone(s) => s.query_submit_logs(query).await,
            Self::Cluster(c) => c.query_submit_logs(query).await,
        }
    }

    async fn analytics_summary(
        &self,
        filter: &CdrAnalyticsFilter,
    ) -> StoreResult<CdrAnalyticsSummary> {
        match self {
            Self::Standalone(s) => s.analytics_summary(filter).await,
            Self::Cluster(c) => c.analytics_summary(filter).await,
        }
    }

    async fn analytics_daily(
        &self,
        filter: &CdrAnalyticsFilter,
    ) -> StoreResult<Vec<DailyCdrStats>> {
        match self {
            Self::Standalone(s) => s.analytics_daily(filter).await,
            Self::Cluster(c) => c.analytics_daily(filter).await,
        }
    }

    async fn prune_before(&self, cutoff: DateTime<Utc>) -> StoreResult<u64> {
        match self {
            Self::Standalone(s) => s.prune_before(cutoff).await,
            Self::Cluster(c) => c.prune_before(cutoff).await,
        }
    }
}
