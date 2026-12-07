use crate::egress::ConnectorManager;
use async_nats::HeaderMap;
use async_nats::jetstream::consumer::{AckPolicy, PullConsumer, pull};
use async_nats::jetstream::kv::{
    self, CreateErrorKind, Operation, Store as KvStore, UpdateErrorKind,
};
use async_nats::jetstream::stream::{self, RetentionPolicy, StorageType};
use async_nats::jetstream::{self, AckKind};
use bytes::{Bytes, BytesMut};
use compact_str::CompactString;
use futures_util::StreamExt;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use smsg_core::{Cid, GatewayError, SmppClientConfig};
use smsg_router::SnapshotStore;
use smsg_smpp::{DataSm, DeliverSm, SmppServerRegistry, Tlv, find_tlv, tlv_tag};
use smsg_sms::{MultipartHeader, NationalLanguageShift};
use smsg_store::ClusterStoreConfig;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{Mutex as AsyncMutex, Notify, RwLock as AsyncRwLock, Semaphore};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use uuid::Uuid;

pub const LEASES_BUCKET_NAME: &str = "SMSG_LEASES";
pub const NODES_BUCKET_NAME: &str = "SMSG_NODES";
pub const ESME_BINDS_BUCKET_NAME: &str = "SMSG_ESME_BINDS";
pub const MO_REASSEMBLY_BUCKET_NAME: &str = "SMSG_MO_REASSEMBLY";
pub const ESME_DELIVER_STREAM_NAME: &str = "SMSG_ESME_DELIVER";
const NATS_MSG_ID_HEADER: &str = "Nats-Msg-Id";
const ESME_FETCH_EXPIRY: Duration = Duration::from_millis(15);
const ESME_NAK_DELAY: Duration = Duration::from_millis(500);
const ESME_DELIVER_MAX_AGE: Duration = Duration::from_secs(72 * 3600);
const ESME_DELIVER_MAX_DELIVER: i64 = 10;
const ESME_CONCURRENT_WORKERS: usize = 256;
const MO_REASSEMBLY_KV_TTL: Duration = Duration::from_secs(300);
const WIRE_ESME_PDU_MAGIC: &[u8; 4] = b"SMDP";

/// Sanitizes an arbitrary identifier into a NATS-safe KV key / subject token.
pub fn safe_key(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        out.push('_');
    }
    out
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

async fn ensure_kv_bucket(
    jetstream: &jetstream::Context,
    config: kv::Config,
) -> Result<KvStore, GatewayError> {
    let bucket_name = config.bucket.clone();
    match jetstream.get_key_value(&bucket_name).await {
        Ok(store) => Ok(store),
        Err(_) => jetstream
            .create_or_update_key_value(config)
            .await
            .map_err(|e| GatewayError::Internal(format!("ensure KV bucket {bucket_name}: {e}"))),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LeasePayload {
    node_id: CompactString,
    cid: Cid,
    slot: u16,
    epoch_ms: u64,
    /// `true` iff the owning node's SMPP slot is actively bound in TX or TRX mode (`can_submit()`).
    #[serde(default)]
    can_submit: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct NodeHeartbeat {
    node_id: CompactString,
    epoch_ms: u64,
}

struct OwnedLease {
    key: String,
    revision: u64,
    last_renewed: Instant,
    config: SmppClientConfig,
    last_can_submit: bool,
}

/// Distributed active-active SMPP connector lease coordinator backed by NATS JetStream KV
/// (`SMSG_LEASES` and `SMSG_NODES`) with fair slot balancing, `< 50 ms` graceful failover,
/// live SMPP bind-state health propagation, and proactive self-fencing strictly before `lease_ttl_secs`.
pub struct ConnectorLeaseController {
    cfg: ClusterStoreConfig,
    leases_kv: KvStore,
    nodes_kv: KvStore,
    node_key: String,
    snapshots: Arc<SnapshotStore>,
    connectors: Arc<ConnectorManager>,
    owned: AsyncMutex<HashMap<(Cid, u16), OwnedLease>>,
    op_lock: AsyncMutex<()>,
    held_lease_keys: RwLock<HashMap<String, (Cid, bool)>>,
    cluster_held_cids: RwLock<HashSet<Cid>>,
    cluster_submittable_cids: RwLock<HashSet<Cid>>,
    reconcile_notify: Arc<Notify>,
    cancel: CancellationToken,
    shutting_down: AtomicBool,
}

impl ConnectorLeaseController {
    /// Ensures the `SMSG_LEASES` and `SMSG_NODES` JetStream KV buckets exist and writes
    /// an initial node heartbeat.
    pub async fn new(
        jetstream: jetstream::Context,
        cfg: ClusterStoreConfig,
        snapshots: Arc<SnapshotStore>,
        connectors: Arc<ConnectorManager>,
        parent_cancel: CancellationToken,
    ) -> Result<Arc<Self>, GatewayError> {
        let ttl = Duration::from_secs(cfg.lease_ttl_secs.max(1));
        let replicas = cfg.stream_replicas.max(1);

        let leases_kv = ensure_kv_bucket(
            &jetstream,
            kv::Config {
                bucket: LEASES_BUCKET_NAME.to_string(),
                history: 1,
                max_age: ttl,
                storage: StorageType::File,
                num_replicas: replicas,
                ..Default::default()
            },
        )
        .await?;

        let nodes_kv = ensure_kv_bucket(
            &jetstream,
            kv::Config {
                bucket: NODES_BUCKET_NAME.to_string(),
                history: 1,
                max_age: ttl,
                storage: StorageType::File,
                num_replicas: replicas,
                ..Default::default()
            },
        )
        .await?;

        let node_key = format!("node_{}", safe_key(cfg.node_id.as_str()));
        let ctrl = Arc::new(Self {
            cfg,
            leases_kv,
            nodes_kv,
            node_key,
            snapshots,
            connectors,
            owned: AsyncMutex::new(HashMap::new()),
            op_lock: AsyncMutex::new(()),
            held_lease_keys: RwLock::new(HashMap::new()),
            cluster_held_cids: RwLock::new(HashSet::new()),
            cluster_submittable_cids: RwLock::new(HashSet::new()),
            reconcile_notify: Arc::new(Notify::new()),
            cancel: parent_cancel.child_token(),
            shutting_down: AtomicBool::new(false),
        });

        ctrl.publish_node_heartbeat().await;
        ctrl.scan_leases_state().await;

        Ok(ctrl)
    }

    /// Spawns the `SMSG_LEASES` KV watcher, lease renewal/reconcile loop, and proactive
    /// self-fencing watchdog.
    pub fn start(self: &Arc<Self>) {
        // 1. KV watcher for instant (< 50 ms) failover on Delete/Purge events.
        let watcher_ctrl = Arc::clone(self);
        tokio::spawn(async move {
            watcher_ctrl.run_watch_loop().await;
        });

        // 2. Reconcile + renewal + periodic scan loop.
        let loop_ctrl = Arc::clone(self);
        tokio::spawn(async move {
            loop_ctrl.run_reconcile_and_renew_loop().await;
        });

        // 3. Fast proactive self-fence watchdog so a stalled NATS call never causes overlap.
        let fence_ctrl = Arc::clone(self);
        tokio::spawn(async move {
            fence_ctrl.run_self_fence_watchdog().await;
        });

        self.trigger_reconcile();
    }

    /// Wakes the lease controller to reconcile owned slots against the latest snapshot.
    pub fn trigger_reconcile(&self) {
        self.reconcile_notify.notify_one();
    }

    /// Returns `true` if any live node in the cluster currently holds a lease for `cid`.
    pub fn is_cid_held(&self, cid: &Cid) -> bool {
        self.cluster_held_cids.read().contains(cid)
    }

    /// Returns `true` if any live node in the cluster holds a lease for `cid` AND its
    /// SMPP bind is currently in a submittable (`BoundTx` / `BoundTrx`) state.
    pub fn is_cid_submittable(&self, cid: &Cid) -> bool {
        self.cluster_submittable_cids.read().contains(cid)
    }

    /// Returns the cluster node identifier configured for this controller.
    pub fn node_id(&self) -> &str {
        self.cfg.node_id.as_str()
    }

    /// Returns the `(cid, slot)` pairs currently owned by this node.
    pub async fn owned_slots(&self) -> Vec<(Cid, u16)> {
        self.owned.lock().await.keys().cloned().collect()
    }

    /// Gracefully stops ALL owned SMPP slots (completing `unbind` + TCP close) FIRST,
    /// then deletes each owned KV key and this node's `SMSG_NODES` heartbeat entry.
    pub async fn release_all_leases(&self) {
        self.shutting_down.store(true, Ordering::SeqCst);
        self.cancel.cancel();

        let _op_guard = self.op_lock.lock().await;
        let drained: Vec<((Cid, u16), OwnedLease)> = {
            let mut map = self.owned.lock().await;
            map.drain().collect()
        };

        // Step 1: Unbind and close every owned SMPP client session FIRST.
        for ((cid, slot), _) in &drained {
            self.connectors.stop_connector_slot(cid, *slot).await;
        }

        // Step 2: Delete each owned lease KV key so standbys claim immediately with zero ESME_RALYBND.
        for ((cid, slot), lease) in &drained {
            if let Err(err) = self
                .leases_kv
                .delete_expect_revision(&lease.key, Some(lease.revision))
                .await
            {
                warn!(
                    cid = %cid,
                    slot,
                    key = %lease.key,
                    error = %err,
                    "failed to delete connector lease on shutdown"
                );
            } else {
                self.remove_held_key(&lease.key);
                info!(cid = %cid, slot, key = %lease.key, "released connector lease");
            }
        }

        // Step 3: Delete our node heartbeat entry.
        if let Err(err) = self.nodes_kv.delete(&self.node_key).await {
            debug!(key = %self.node_key, error = %err, "failed to delete node heartbeat on shutdown");
        }
    }

    fn renew_interval(&self) -> Duration {
        let ttl_ms = self.cfg.lease_ttl_secs.max(1) * 1000;
        let renew_ms = (self.cfg.lease_renew_secs.max(1) * 1000)
            .min(ttl_ms / 3)
            .max(200);
        Duration::from_millis(renew_ms)
    }

    fn self_fence_duration(&self) -> Duration {
        let fence_secs = self.cfg.self_fence_secs.max(0.25);
        Duration::from_secs_f64(fence_secs)
    }

    async fn publish_node_heartbeat(&self) {
        let hb = NodeHeartbeat {
            node_id: self.cfg.node_id.clone(),
            epoch_ms: now_epoch_ms(),
        };
        let Ok(payload) = serde_json::to_vec(&hb) else {
            return;
        };
        if let Err(err) = self
            .nodes_kv
            .put(&self.node_key, Bytes::from(payload))
            .await
        {
            warn!(node_id = %self.cfg.node_id, error = %err, "failed to publish node heartbeat");
        }
    }

    async fn active_node_count(&self) -> usize {
        let Ok(mut keys) = self.nodes_kv.keys().await else {
            return 1;
        };
        let mut count = 0usize;
        while let Some(key_res) = keys.next().await {
            let Ok(key) = key_res else {
                continue;
            };
            if let Ok(Some(entry)) = self.nodes_kv.entry(&key).await
                && entry.operation == Operation::Put
            {
                count += 1;
            }
        }
        count.max(1)
    }

    fn rebuild_cid_sets(&self, map: &HashMap<String, (Cid, bool)>) {
        let mut held = self.cluster_held_cids.write();
        held.clear();
        let mut submittable = self.cluster_submittable_cids.write();
        submittable.clear();
        for (cid, can_submit) in map.values() {
            held.insert(cid.clone());
            if *can_submit {
                submittable.insert(cid.clone());
            }
        }
    }

    fn record_held_key(&self, key: String, cid: Cid, can_submit: bool) {
        let mut map = self.held_lease_keys.write();
        map.insert(key, (cid, can_submit));
        self.rebuild_cid_sets(&map);
    }

    fn remove_held_key(&self, key: &str) {
        let mut map = self.held_lease_keys.write();
        if map.remove(key).is_some() {
            self.rebuild_cid_sets(&map);
        }
    }

    async fn scan_leases_state(&self) {
        let Ok(mut keys) = self.leases_kv.keys().await else {
            return;
        };
        let mut fresh: HashMap<String, (Cid, bool)> = HashMap::new();
        while let Some(key_res) = keys.next().await {
            let Ok(key) = key_res else {
                continue;
            };
            if let Ok(Some(entry)) = self.leases_kv.entry(&key).await
                && entry.operation == Operation::Put
                && let Ok(payload) = serde_json::from_slice::<LeasePayload>(&entry.value)
            {
                fresh.insert(key, (payload.cid, payload.can_submit));
            }
        }
        let mut map = self.held_lease_keys.write();
        *map = fresh;
        self.rebuild_cid_sets(&map);
    }

    async fn run_watch_loop(self: Arc<Self>) {
        loop {
            if self.cancel.is_cancelled() {
                break;
            }

            let watch_res = tokio::select! {
                _ = self.cancel.cancelled() => break,
                res = self.leases_kv.watch_all() => res,
            };

            let mut watcher = match watch_res {
                Ok(w) => w,
                Err(err) => {
                    warn!(error = %err, "SMSG_LEASES watch_all failed; retrying");
                    tokio::select! {
                        _ = self.cancel.cancelled() => break,
                        _ = tokio::time::sleep(Duration::from_millis(250)) => continue,
                    }
                }
            };

            loop {
                tokio::select! {
                    _ = self.cancel.cancelled() => return,
                    item = watcher.next() => {
                        match item {
                            Some(Ok(entry)) => {
                                match entry.operation {
                                    Operation::Put => {
                                        if let Ok(payload) = serde_json::from_slice::<LeasePayload>(&entry.value) {
                                            self.record_held_key(entry.key, payload.cid, payload.can_submit);
                                        }
                                    }
                                    Operation::Delete | Operation::Purge => {
                                        debug!(key = %entry.key, op = ?entry.operation, "lease deleted/purged; triggering immediate reconcile");
                                        self.remove_held_key(&entry.key);
                                        self.trigger_reconcile();
                                    }
                                }
                            }
                            Some(Err(err)) => {
                                warn!(error = %err, "SMSG_LEASES watch stream error; reconnecting");
                                break;
                            }
                            None => break,
                        }
                    }
                }
            }
        }
    }

    async fn run_reconcile_and_renew_loop(self: Arc<Self>) {
        let mut interval = tokio::time::interval(self.renew_interval());
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut state_sync = tokio::time::interval(Duration::from_millis(200));
        state_sync.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = self.cancel.cancelled() => break,
                _ = self.reconcile_notify.notified() => {
                    self.reconcile_once().await;
                }
                _ = state_sync.tick() => {
                    self.sync_owned_bind_states().await;
                }
                _ = interval.tick() => {
                    self.publish_node_heartbeat().await;
                    self.renew_owned_leases().await;
                    self.scan_leases_state().await;
                    self.reconcile_once().await;
                }
            }
        }
    }

    /// Publishes changes in local SMPP slot `can_submit()` state into `SMSG_LEASES` quickly
    /// so peer nodes observe bind-up and bind-down transitions within ~200 ms for MT failover.
    async fn sync_owned_bind_states(&self) {
        if self.shutting_down.load(Ordering::Acquire) {
            return;
        }
        // Fast check without taking `op_lock` when no slot changed state.
        let any_changed = {
            let map = self.owned.lock().await;
            map.iter().any(|((cid, slot), lease)| {
                self.connectors.slot_can_submit(cid, *slot) != lease.last_can_submit
            })
        };
        if !any_changed {
            return;
        }

        let _op_guard = self.op_lock.lock().await;
        if self.shutting_down.load(Ordering::Acquire) {
            return;
        }

        let changes: Vec<(Cid, u16, String, u64, bool)> = {
            let map = self.owned.lock().await;
            map.iter()
                .filter_map(|((cid, slot), lease)| {
                    let live = self.connectors.slot_can_submit(cid, *slot);
                    (live != lease.last_can_submit)
                        .then(|| (cid.clone(), *slot, lease.key.clone(), lease.revision, live))
                })
                .collect()
        };

        for (cid, slot, key, rev, can_submit) in changes {
            let payload = LeasePayload {
                node_id: self.cfg.node_id.clone(),
                cid: cid.clone(),
                slot,
                epoch_ms: now_epoch_ms(),
                can_submit,
            };
            let Ok(encoded) = serde_json::to_vec(&payload) else {
                continue;
            };
            match tokio::time::timeout(
                Duration::from_secs(1),
                self.leases_kv.update(&key, Bytes::from(encoded), rev),
            )
            .await
            {
                Ok(Ok(new_rev)) => {
                    let mut map = self.owned.lock().await;
                    if let Some(entry) = map.get_mut(&(cid.clone(), slot)) {
                        entry.revision = new_rev;
                        entry.last_renewed = Instant::now();
                        entry.last_can_submit = can_submit;
                        self.record_held_key(key, cid, can_submit);
                    }
                }
                Ok(Err(err)) if err.kind() == UpdateErrorKind::WrongLastRevision => {
                    self.fence_single_slot(&cid, slot, &key).await;
                }
                Ok(Err(err)) => {
                    debug!(cid = %cid, slot, error = %err, "failed to sync slot bind state to SMSG_LEASES");
                }
                Err(_) => {
                    debug!(cid = %cid, slot, "timed out syncing slot bind state to SMSG_LEASES");
                }
            }
        }
    }

    async fn run_self_fence_watchdog(self: Arc<Self>) {
        let check_interval = Duration::from_millis(250);
        let mut interval = tokio::time::interval(check_interval);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = self.cancel.cancelled() => break,
                _ = interval.tick() => {
                    self.enforce_self_fence().await;
                }
            }
        }
    }

    async fn enforce_self_fence(&self) {
        let fence = self.self_fence_duration();
        let has_expired = {
            let now = Instant::now();
            let map = self.owned.lock().await;
            map.values()
                .any(|lease| now.duration_since(lease.last_renewed) >= fence)
        };
        if !has_expired {
            return;
        }

        // Acquire `op_lock` so self-fencing cannot race with an in-flight `renew_owned_leases`
        // NATS KV update and leave a stopped slot locked in NATS until lease TTL expiry.
        let _op_guard = self.op_lock.lock().await;
        let now = Instant::now();
        let expired: Vec<(Cid, u16, String)> = {
            let mut map = self.owned.lock().await;
            let mut out = Vec::new();
            let keys: Vec<(Cid, u16)> = map
                .iter()
                .filter(|(_, lease)| now.duration_since(lease.last_renewed) >= fence)
                .map(|(k, _)| k.clone())
                .collect();
            for k in keys {
                if let Some(lease) = map.remove(&k) {
                    out.push((k.0, k.1, lease.key));
                }
            }
            out
        };

        for (cid, slot, key) in expired {
            warn!(
                node_id = %self.cfg.node_id,
                cid = %cid,
                slot,
                key = %key,
                self_fence_secs = self.cfg.self_fence_secs,
                "proactive self-fencing triggered; stopping SMPP connector slot before lease TTL expiry"
            );
            self.connectors.stop_connector_slot(&cid, slot).await;
            self.remove_held_key(&key);
        }
    }

    async fn renew_owned_leases(&self) {
        if self.shutting_down.load(Ordering::Acquire) {
            return;
        }
        let _op_guard = self.op_lock.lock().await;
        if self.shutting_down.load(Ordering::Acquire) {
            return;
        }

        let fence = self.self_fence_duration();
        let update_timeout = Duration::from_secs(2)
            .min(fence / 2)
            .max(Duration::from_millis(200));

        let snapshot_owned: Vec<(Cid, u16, String, u64, Instant)> = {
            let map = self.owned.lock().await;
            map.iter()
                .map(|((cid, slot), l)| {
                    (
                        cid.clone(),
                        *slot,
                        l.key.clone(),
                        l.revision,
                        l.last_renewed,
                    )
                })
                .collect()
        };

        for (cid, slot, key, rev, last_renewed) in snapshot_owned {
            if Instant::now().duration_since(last_renewed) >= fence {
                self.fence_single_slot(&cid, slot, &key).await;
                continue;
            }

            let can_submit = self.connectors.slot_can_submit(&cid, slot);
            let payload = LeasePayload {
                node_id: self.cfg.node_id.clone(),
                cid: cid.clone(),
                slot,
                epoch_ms: now_epoch_ms(),
                can_submit,
            };
            let Ok(encoded) = serde_json::to_vec(&payload) else {
                continue;
            };

            let res = tokio::time::timeout(
                update_timeout,
                self.leases_kv.update(&key, Bytes::from(encoded), rev),
            )
            .await;

            match res {
                Ok(Ok(new_rev)) => {
                    let mut map = self.owned.lock().await;
                    if let Some(entry) = map.get_mut(&(cid.clone(), slot)) {
                        entry.revision = new_rev;
                        entry.last_renewed = Instant::now();
                        entry.last_can_submit = can_submit;
                        self.record_held_key(key, cid, can_submit);
                    }
                }
                Ok(Err(err)) if err.kind() == UpdateErrorKind::WrongLastRevision => {
                    warn!(
                        node_id = %self.cfg.node_id,
                        cid = %cid,
                        slot,
                        key = %key,
                        "lost connector lease (WrongLastRevision); stopping slot immediately"
                    );
                    self.fence_single_slot(&cid, slot, &key).await;
                }
                Ok(Err(err)) => {
                    warn!(
                        node_id = %self.cfg.node_id,
                        cid = %cid,
                        slot,
                        key = %key,
                        error = %err,
                        "connector lease renewal failed"
                    );
                    if Instant::now().duration_since(last_renewed) >= fence {
                        self.fence_single_slot(&cid, slot, &key).await;
                    }
                }
                Err(_) => {
                    warn!(
                        node_id = %self.cfg.node_id,
                        cid = %cid,
                        slot,
                        key = %key,
                        "connector lease renewal timed out"
                    );
                    if Instant::now().duration_since(last_renewed) >= fence {
                        self.fence_single_slot(&cid, slot, &key).await;
                    }
                }
            }
        }
    }

    async fn fence_single_slot(&self, cid: &Cid, slot: u16, key: &str) {
        self.owned.lock().await.remove(&(cid.clone(), slot));
        self.connectors.stop_connector_slot(cid, slot).await;
        self.remove_held_key(key);
    }

    async fn reconcile_once(&self) {
        if self.shutting_down.load(Ordering::Acquire) {
            return;
        }
        let _op_guard = self.op_lock.lock().await;
        if self.shutting_down.load(Ordering::Acquire) {
            return;
        }

        let snapshot = self.snapshots.load_full();
        let active_nodes = self.active_node_count().await;

        // 1. Release owned slots for deleted, disabled, or downsized connectors, and restart modified ones.
        let current_owned: Vec<((Cid, u16), SmppClientConfig, String, u64)> = {
            let map = self.owned.lock().await;
            map.iter()
                .map(|(k, v)| (k.clone(), v.config.clone(), v.key.clone(), v.revision))
                .collect()
        };

        for ((cid, slot), old_cfg, key, rev) in current_owned {
            match snapshot.smpp_connectors.get(&cid) {
                Some(new_cfg) if new_cfg.enabled && slot < new_cfg.binds.max(1) => {
                    if new_cfg != &old_cfg {
                        info!(cid = %cid, slot, "connector config changed; restarting leased slot");
                        self.connectors
                            .start_connector_slot(new_cfg.clone(), slot)
                            .await;
                        if let Some(entry) = self.owned.lock().await.get_mut(&(cid, slot)) {
                            entry.config = new_cfg.clone();
                        }
                    }
                }
                _ => {
                    info!(cid = %cid, slot, "connector disabled/deleted/downsized; releasing slot lease");
                    self.owned.lock().await.remove(&(cid.clone(), slot));
                    self.connectors.stop_connector_slot(&cid, slot).await;
                    let _ = self.leases_kv.delete_expect_revision(&key, Some(rev)).await;
                    self.remove_held_key(&key);
                }
            }
        }

        // 2. Attempt to claim unheld slots for enabled connectors respecting fair slot cap.
        for (cid, cfg) in &snapshot.smpp_connectors {
            if !cfg.enabled {
                continue;
            }
            let total_slots = cfg.binds.max(1);
            let target_cap = if total_slots > 1 {
                (total_slots as usize).div_ceil(active_nodes.max(1))
            } else {
                1
            };

            let mut owned_for_cid = {
                let map = self.owned.lock().await;
                map.keys().filter(|(c, _)| c == cid).count()
            };

            // 2a. Shed surplus slots when new peers join (multi-bind connectors only), so
            // bind slots rebalance across all live nodes. Highest slot numbers are released
            // first; each slot is unbound before its lease key is CAS-deleted so the peer
            // never double-binds. Peers claim the freed key via their watch-driven reconcile.
            if total_slots > 1 && owned_for_cid > target_cap {
                let mut surplus: Vec<(u16, String, u64)> = {
                    let map = self.owned.lock().await;
                    map.iter()
                        .filter(|((c, _), _)| c == cid)
                        .map(|((_, s), l)| (*s, l.key.clone(), l.revision))
                        .collect()
                };
                surplus.sort_by_key(|a| std::cmp::Reverse(a.0));
                surplus.truncate(owned_for_cid - target_cap);
                for (slot, key, rev) in surplus {
                    info!(
                        node_id = %self.cfg.node_id,
                        cid = %cid,
                        slot,
                        active_nodes,
                        target_cap,
                        "rebalancing: releasing surplus SMPP connector slot lease to peers"
                    );
                    self.owned.lock().await.remove(&(cid.clone(), slot));
                    self.connectors.stop_connector_slot(cid, slot).await;
                    let _ = self.leases_kv.delete_expect_revision(&key, Some(rev)).await;
                    self.remove_held_key(&key);
                    owned_for_cid -= 1;
                }
                continue;
            }

            for slot in 0..total_slots {
                if owned_for_cid >= target_cap {
                    break;
                }
                if self.owned.lock().await.contains_key(&(cid.clone(), slot)) {
                    continue;
                }
                let key = format!("smsc_{}_{}", safe_key(cid.as_str()), slot);
                if let Some(rev) = self.try_claim_lease(&key, cid, slot).await {
                    info!(
                        node_id = %self.cfg.node_id,
                        cid = %cid,
                        slot,
                        key = %key,
                        rev,
                        "acquired SMPP connector slot lease"
                    );
                    self.owned.lock().await.insert(
                        (cid.clone(), slot),
                        OwnedLease {
                            key: key.clone(),
                            revision: rev,
                            last_renewed: Instant::now(),
                            config: cfg.clone(),
                            last_can_submit: false,
                        },
                    );
                    self.record_held_key(key, cid.clone(), false);
                    self.connectors
                        .start_connector_slot(cfg.clone(), slot)
                        .await;
                    owned_for_cid += 1;
                }
            }
        }
    }

    /// Atomically attempts to claim `key` in `SMSG_LEASES` via `create` (when absent/expired)
    /// or CAS `update` (when a Delete/Purge tombstone is present).
    async fn try_claim_lease(&self, key: &str, cid: &Cid, slot: u16) -> Option<u64> {
        let payload = LeasePayload {
            node_id: self.cfg.node_id.clone(),
            cid: cid.clone(),
            slot,
            epoch_ms: now_epoch_ms(),
            can_submit: false,
        };
        let encoded = Bytes::from(serde_json::to_vec(&payload).ok()?);

        match self.leases_kv.entry(key).await {
            Ok(None) => match self.leases_kv.create(key, encoded).await {
                Ok(rev) => Some(rev),
                Err(err) if err.kind() == CreateErrorKind::AlreadyExists => None,
                Err(err) => {
                    debug!(key, error = %err, "lease create failed");
                    None
                }
            },
            Ok(Some(entry)) if entry.operation != Operation::Put => {
                match self.leases_kv.update(key, encoded, entry.revision).await {
                    Ok(rev) => Some(rev),
                    Err(err) if err.kind() == UpdateErrorKind::WrongLastRevision => None,
                    Err(err) => {
                        debug!(key, error = %err, "lease CAS claim after delete failed");
                        None
                    }
                }
            }
            Ok(Some(entry)) => {
                if let Ok(holder) = serde_json::from_slice::<LeasePayload>(&entry.value) {
                    self.record_held_key(key.to_string(), holder.cid, holder.can_submit);
                }
                None
            }
            Err(err) => {
                debug!(key, error = %err, "lease entry lookup failed");
                None
            }
        }
    }
}

/// Bincode-serializable representation of `smsg_smpp::DeliverSm` for cross-node ESME routing.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct WireDeliverSm {
    service_type: CompactString,
    source_addr_ton: u8,
    source_addr_npi: u8,
    source_addr: CompactString,
    dest_addr_ton: u8,
    dest_addr_npi: u8,
    destination_addr: CompactString,
    esm_class: u8,
    protocol_id: u8,
    priority_flag: u8,
    schedule_delivery_time: CompactString,
    validity_period: CompactString,
    registered_delivery: u8,
    replace_if_present_flag: u8,
    data_coding: u8,
    sm_default_msg_id: u8,
    short_message: Vec<u8>,
    tlvs: Vec<(u16, Vec<u8>)>,
}

impl From<&DeliverSm> for WireDeliverSm {
    fn from(pdu: &DeliverSm) -> Self {
        Self {
            service_type: pdu.service_type.clone(),
            source_addr_ton: pdu.source_addr_ton,
            source_addr_npi: pdu.source_addr_npi,
            source_addr: pdu.source_addr.clone(),
            dest_addr_ton: pdu.dest_addr_ton,
            dest_addr_npi: pdu.dest_addr_npi,
            destination_addr: pdu.destination_addr.clone(),
            esm_class: pdu.esm_class,
            protocol_id: pdu.protocol_id,
            priority_flag: pdu.priority_flag,
            schedule_delivery_time: pdu.schedule_delivery_time.clone(),
            validity_period: pdu.validity_period.clone(),
            registered_delivery: pdu.registered_delivery,
            replace_if_present_flag: pdu.replace_if_present_flag,
            data_coding: pdu.data_coding,
            sm_default_msg_id: pdu.sm_default_msg_id,
            short_message: pdu.short_message.to_vec(),
            tlvs: pdu.tlvs.iter().map(|t| (t.tag, t.value.to_vec())).collect(),
        }
    }
}

impl From<WireDeliverSm> for DeliverSm {
    fn from(w: WireDeliverSm) -> Self {
        Self {
            service_type: w.service_type,
            source_addr_ton: w.source_addr_ton,
            source_addr_npi: w.source_addr_npi,
            source_addr: w.source_addr,
            dest_addr_ton: w.dest_addr_ton,
            dest_addr_npi: w.dest_addr_npi,
            destination_addr: w.destination_addr,
            esm_class: w.esm_class,
            protocol_id: w.protocol_id,
            priority_flag: w.priority_flag,
            schedule_delivery_time: w.schedule_delivery_time,
            validity_period: w.validity_period,
            registered_delivery: w.registered_delivery,
            replace_if_present_flag: w.replace_if_present_flag,
            data_coding: w.data_coding,
            sm_default_msg_id: w.sm_default_msg_id,
            short_message: Bytes::from(w.short_message),
            tlvs: w
                .tlvs
                .into_iter()
                .map(|(tag, value)| Tlv::new(tag, Bytes::from(value)))
                .collect(),
        }
    }
}

/// Bincode-serializable representation of `smsg_smpp::DataSm` for cross-node ESME routing.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct WireDataSm {
    service_type: CompactString,
    source_addr_ton: u8,
    source_addr_npi: u8,
    source_addr: CompactString,
    dest_addr_ton: u8,
    dest_addr_npi: u8,
    destination_addr: CompactString,
    esm_class: u8,
    registered_delivery: u8,
    data_coding: u8,
    tlvs: Vec<(u16, Vec<u8>)>,
}

impl From<&DataSm> for WireDataSm {
    fn from(pdu: &DataSm) -> Self {
        Self {
            service_type: pdu.service_type.clone(),
            source_addr_ton: pdu.source_addr_ton,
            source_addr_npi: pdu.source_addr_npi,
            source_addr: pdu.source_addr.clone(),
            dest_addr_ton: pdu.dest_addr_ton,
            dest_addr_npi: pdu.dest_addr_npi,
            destination_addr: pdu.destination_addr.clone(),
            esm_class: pdu.esm_class,
            registered_delivery: pdu.registered_delivery,
            data_coding: pdu.data_coding,
            tlvs: pdu.tlvs.iter().map(|t| (t.tag, t.value.to_vec())).collect(),
        }
    }
}

impl From<WireDataSm> for DataSm {
    fn from(w: WireDataSm) -> Self {
        Self {
            service_type: w.service_type,
            source_addr_ton: w.source_addr_ton,
            source_addr_npi: w.source_addr_npi,
            source_addr: w.source_addr,
            dest_addr_ton: w.dest_addr_ton,
            dest_addr_npi: w.dest_addr_npi,
            destination_addr: w.destination_addr,
            esm_class: w.esm_class,
            registered_delivery: w.registered_delivery,
            data_coding: w.data_coding,
            tlvs: w
                .tlvs
                .into_iter()
                .map(|(tag, value)| Tlv::new(tag, Bytes::from(value)))
                .collect(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum WireEsmePdu {
    DeliverSm(WireDeliverSm),
    DataSm(WireDataSm),
}

fn encode_wire_esme_pdu(pdu: &WireEsmePdu) -> Result<Bytes, String> {
    let body = bincode::serialize(pdu).map_err(|e| format!("encode WireEsmePdu: {e}"))?;
    let mut out = Vec::with_capacity(WIRE_ESME_PDU_MAGIC.len() + body.len());
    out.extend_from_slice(WIRE_ESME_PDU_MAGIC);
    out.extend_from_slice(&body);
    Ok(Bytes::from(out))
}

fn decode_wire_esme_pdu(payload: &[u8]) -> Result<WireEsmePdu, bincode::Error> {
    if let Some(rest) = payload.strip_prefix(WIRE_ESME_PDU_MAGIC) {
        bincode::deserialize(rest)
    } else {
        bincode::deserialize::<WireDeliverSm>(payload).map(WireEsmePdu::DeliverSm)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EsmeBindPresence {
    node_id: CompactString,
    system_id: CompactString,
    binds: usize,
    epoch_ms: u64,
}

struct ActiveWorkerGuard {
    active: Arc<RwLock<HashSet<CompactString>>>,
    sys_id: CompactString,
}

impl Drop for ActiveWorkerGuard {
    fn drop(&mut self) {
        self.active.write().remove(&self.sys_id);
    }
}

/// Cross-node ESME delivery router backed by JetStream WorkQueue stream `SMSG_ESME_DELIVER`
/// and cluster-wide ESME presence KV `SMSG_ESME_BINDS`.
///
/// When an SMSC DLR or MO arrives on Node A but the target ESME `system_id` is bound on Node B,
/// Node A publishes the `DeliverSm`/`DataSm` to `smsg.esme.deliver.<safe_sys_id>` and Node B's
/// per-ESME concurrent pull consumer delivers it over the local `SmppServerRegistry` and ACKs JetStream.
pub struct ClusterEsmeRouter {
    node_id: CompactString,
    jetstream: jetstream::Context,
    stream: stream::Stream,
    binds_kv: KvStore,
    consumers: AsyncRwLock<HashMap<CompactString, PullConsumer>>,
    known_bound_users: RwLock<HashSet<CompactString>>,
    local_published_keys: RwLock<HashMap<CompactString, String>>,
    cluster_bind_keys: RwLock<HashMap<String, CompactString>>,
    cluster_bound_users: RwLock<HashSet<CompactString>>,
    active_workers: Arc<RwLock<HashSet<CompactString>>>,
    worker_sem: Arc<Semaphore>,
    snapshots: Arc<SnapshotStore>,
    smpp_registry: Arc<SmppServerRegistry>,
    wake_notify: Arc<Notify>,
    presence_notify: Arc<Notify>,
    presence_ttl: Duration,
    cancel: CancellationToken,
}

impl ClusterEsmeRouter {
    /// Ensures the `SMSG_ESME_DELIVER` WorkQueue stream and `SMSG_ESME_BINDS` KV bucket exist
    /// and returns a new router with an auto-generated node tag.
    pub async fn new(
        jetstream: jetstream::Context,
        stream_replicas: usize,
        snapshots: Arc<SnapshotStore>,
        smpp_registry: Arc<SmppServerRegistry>,
        parent_cancel: CancellationToken,
    ) -> Result<Arc<Self>, GatewayError> {
        let node_id = CompactString::from(format!("esme-{}", Uuid::now_v7()));
        Self::new_with_node_id(
            jetstream,
            node_id,
            stream_replicas,
            15,
            snapshots,
            smpp_registry,
            parent_cancel,
        )
        .await
    }

    /// Ensures `SMSG_ESME_DELIVER` and `SMSG_ESME_BINDS` exist using the cluster node's `node_id`.
    pub async fn new_with_node_id(
        jetstream: jetstream::Context,
        node_id: CompactString,
        stream_replicas: usize,
        lease_ttl_secs: u64,
        snapshots: Arc<SnapshotStore>,
        smpp_registry: Arc<SmppServerRegistry>,
        parent_cancel: CancellationToken,
    ) -> Result<Arc<Self>, GatewayError> {
        let replicas = stream_replicas.max(1);
        let presence_ttl = Duration::from_secs(lease_ttl_secs.max(10));
        let stream = jetstream
            .get_or_create_stream(stream::Config {
                name: ESME_DELIVER_STREAM_NAME.to_string(),
                subjects: vec!["smsg.esme.deliver.>".to_string()],
                retention: RetentionPolicy::WorkQueue,
                storage: StorageType::File,
                num_replicas: replicas,
                duplicate_window: Duration::from_secs(120),
                max_age: ESME_DELIVER_MAX_AGE,
                ..Default::default()
            })
            .await
            .map_err(|e| {
                GatewayError::Internal(format!("ensure {ESME_DELIVER_STREAM_NAME} stream: {e}"))
            })?;

        let binds_kv = ensure_kv_bucket(
            &jetstream,
            kv::Config {
                bucket: ESME_BINDS_BUCKET_NAME.to_string(),
                history: 1,
                max_age: presence_ttl,
                storage: StorageType::File,
                num_replicas: replicas,
                ..Default::default()
            },
        )
        .await?;

        let router = Arc::new(Self {
            node_id,
            jetstream,
            stream,
            binds_kv,
            consumers: AsyncRwLock::new(HashMap::new()),
            known_bound_users: RwLock::new(HashSet::new()),
            local_published_keys: RwLock::new(HashMap::new()),
            cluster_bind_keys: RwLock::new(HashMap::new()),
            cluster_bound_users: RwLock::new(HashSet::new()),
            active_workers: Arc::new(RwLock::new(HashSet::new())),
            worker_sem: Arc::new(Semaphore::new(ESME_CONCURRENT_WORKERS)),
            snapshots,
            smpp_registry,
            wake_notify: Arc::new(Notify::new()),
            presence_notify: Arc::new(Notify::new()),
            presence_ttl,
            cancel: parent_cancel.child_token(),
        });
        router.scan_presence_state().await;
        Ok(router)
    }

    /// Spawns the per-ESME concurrent delivery loop and the `SMSG_ESME_BINDS` presence watcher/syncer.
    pub fn start(self: &Arc<Self>) {
        let router = Arc::clone(self);
        tokio::spawn(async move {
            router.run_delivery_loop().await;
        });

        let watcher = Arc::clone(self);
        tokio::spawn(async move {
            watcher.run_presence_watch_loop().await;
        });

        let syncer = Arc::clone(self);
        tokio::spawn(async move {
            syncer.run_presence_sync_loop().await;
        });
    }

    /// Removes all local ESME presence entries from `SMSG_ESME_BINDS` on graceful shutdown.
    pub async fn shutdown(&self) {
        self.cancel.cancel();
        let keys: Vec<String> = self
            .local_published_keys
            .write()
            .drain()
            .map(|(_, k)| k)
            .collect();
        for key in keys {
            let _ = self.binds_kv.delete(&key).await;
            self.remove_presence_key(&key);
        }
    }

    /// Records a newly bound ESME `system_id` and immediately wakes both the delivery loop
    /// and the cluster ESME presence publisher.
    pub fn notify_bind(&self, system_id: &str) {
        self.known_bound_users
            .write()
            .insert(CompactString::new(system_id));
        self.wake_notify.notify_one();
        self.presence_notify.notify_one();
    }

    /// Notifies that an ESME session closed so `SMSG_ESME_BINDS` is promptly updated/deleted
    /// if the user has no remaining local binds.
    pub fn notify_unbind(&self, system_id: &str) {
        self.known_bound_users
            .write()
            .insert(CompactString::new(system_id));
        self.presence_notify.notify_one();
    }

    /// Returns `true` if `system_id` has an active SMPP bind either locally or on a peer
    /// cluster node (as tracked via `SMSG_ESME_BINDS`).
    pub fn is_esme_bound_in_cluster(&self, system_id: &str) -> bool {
        self.smpp_registry.active_bind_count(system_id) > 0
            || self.cluster_bound_users.read().contains(system_id)
    }

    /// Publishes a `bincode`-serialized `DeliverSm` to `smsg.esme.deliver.<safe_sys_id>`
    /// with a `Nats-Msg-Id` deduplication header.
    pub async fn publish_deliver_sm(&self, system_id: &str, pdu: &DeliverSm) -> Result<(), String> {
        let safe_sys_id = safe_key(system_id);
        let subject = format!("smsg.esme.deliver.{safe_sys_id}");

        let encoded = encode_wire_esme_pdu(&WireEsmePdu::DeliverSm(WireDeliverSm::from(pdu)))?;

        let dedup_id = build_dedup_msg_id(&safe_sys_id, pdu);
        let mut headers = HeaderMap::new();
        headers.insert(NATS_MSG_ID_HEADER, dedup_id);

        let ack_fut = self
            .jetstream
            .publish_with_headers(subject, headers, encoded)
            .await
            .map_err(|e| format!("publish DeliverSm to JetStream: {e}"))?;
        ack_fut
            .await
            .map_err(|e| format!("await DeliverSm publish ack: {e}"))?;
        Ok(())
    }

    /// Publishes a `bincode`-serialized `DataSm` to `smsg.esme.deliver.<safe_sys_id>`
    /// with a `Nats-Msg-Id` deduplication header.
    pub async fn publish_data_sm(&self, system_id: &str, pdu: &DataSm) -> Result<(), String> {
        let safe_sys_id = safe_key(system_id);
        let subject = format!("smsg.esme.deliver.{safe_sys_id}");

        let encoded = encode_wire_esme_pdu(&WireEsmePdu::DataSm(WireDataSm::from(pdu)))?;

        let dedup_id = build_data_sm_dedup_msg_id(&safe_sys_id, pdu);
        let mut headers = HeaderMap::new();
        headers.insert(NATS_MSG_ID_HEADER, dedup_id);

        let ack_fut = self
            .jetstream
            .publish_with_headers(subject, headers, encoded)
            .await
            .map_err(|e| format!("publish DataSm to JetStream: {e}"))?;
        ack_fut
            .await
            .map_err(|e| format!("await DataSm publish ack: {e}"))?;
        Ok(())
    }

    fn presence_key(&self, system_id: &str) -> String {
        format!(
            "esme_{}_{}",
            safe_key(self.node_id.as_str()),
            safe_key(system_id)
        )
    }

    fn record_presence_key(&self, key: String, sys_id: CompactString) {
        let mut map = self.cluster_bind_keys.write();
        map.insert(key, sys_id);
        let mut set = self.cluster_bound_users.write();
        set.clear();
        set.extend(map.values().cloned());
    }

    fn remove_presence_key(&self, key: &str) {
        let mut map = self.cluster_bind_keys.write();
        if map.remove(key).is_some() {
            let mut set = self.cluster_bound_users.write();
            set.clear();
            set.extend(map.values().cloned());
        }
    }

    async fn scan_presence_state(&self) {
        let Ok(mut keys) = self.binds_kv.keys().await else {
            return;
        };
        let mut fresh: HashMap<String, CompactString> = HashMap::new();
        while let Some(key_res) = keys.next().await {
            let Ok(key) = key_res else {
                continue;
            };
            if let Ok(Some(entry)) = self.binds_kv.entry(&key).await
                && entry.operation == Operation::Put
                && let Ok(presence) = serde_json::from_slice::<EsmeBindPresence>(&entry.value)
                && presence.binds > 0
            {
                fresh.insert(key, presence.system_id);
            }
        }
        let mut map = self.cluster_bind_keys.write();
        *map = fresh;
        let mut set = self.cluster_bound_users.write();
        set.clear();
        set.extend(map.values().cloned());
    }

    async fn sync_local_presence(&self) {
        let mut candidates: HashSet<CompactString> = self.known_bound_users.read().clone();
        candidates.extend(self.local_published_keys.read().keys().cloned());
        let snap = self.snapshots.load_full();
        for username in snap.users_by_username.keys() {
            candidates.insert(username.clone());
        }

        for sys_id in candidates {
            let binds = self.smpp_registry.active_bind_count(sys_id.as_str());
            let key = self.presence_key(sys_id.as_str());
            if binds > 0 {
                let payload = EsmeBindPresence {
                    node_id: self.node_id.clone(),
                    system_id: sys_id.clone(),
                    binds,
                    epoch_ms: now_epoch_ms(),
                };
                if let Ok(encoded) = serde_json::to_vec(&payload)
                    && self.binds_kv.put(&key, Bytes::from(encoded)).await.is_ok()
                {
                    self.local_published_keys
                        .write()
                        .insert(sys_id.clone(), key.clone());
                    self.record_presence_key(key, sys_id);
                }
            } else {
                let existing_key = self.local_published_keys.write().remove(&sys_id);
                if let Some(existing_key) = existing_key {
                    let _ = self.binds_kv.delete(&existing_key).await;
                    self.remove_presence_key(&existing_key);
                }
            }
        }
    }

    async fn run_presence_sync_loop(self: Arc<Self>) {
        let renew_every = (self.presence_ttl / 3).max(Duration::from_millis(500));
        let mut interval = tokio::time::interval(renew_every);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = self.cancel.cancelled() => break,
                _ = self.presence_notify.notified() => {
                    self.sync_local_presence().await;
                }
                _ = interval.tick() => {
                    self.sync_local_presence().await;
                    self.scan_presence_state().await;
                }
            }
        }
    }

    async fn run_presence_watch_loop(self: Arc<Self>) {
        loop {
            if self.cancel.is_cancelled() {
                break;
            }
            let watch_res = tokio::select! {
                _ = self.cancel.cancelled() => break,
                res = self.binds_kv.watch_all() => res,
            };
            let mut watcher = match watch_res {
                Ok(w) => w,
                Err(err) => {
                    debug!(error = %err, "SMSG_ESME_BINDS watch_all failed; retrying");
                    tokio::select! {
                        _ = self.cancel.cancelled() => break,
                        _ = tokio::time::sleep(Duration::from_millis(250)) => continue,
                    }
                }
            };
            loop {
                tokio::select! {
                    _ = self.cancel.cancelled() => return,
                    item = watcher.next() => {
                        match item {
                            Some(Ok(entry)) => match entry.operation {
                                Operation::Put => {
                                    if let Ok(presence) = serde_json::from_slice::<EsmeBindPresence>(&entry.value) {
                                        if presence.binds > 0 {
                                            self.record_presence_key(entry.key, presence.system_id);
                                        } else {
                                            self.remove_presence_key(&entry.key);
                                        }
                                    }
                                }
                                Operation::Delete | Operation::Purge => {
                                    self.remove_presence_key(&entry.key);
                                }
                            },
                            Some(Err(_)) | None => break,
                        }
                    }
                }
            }
        }
    }

    async fn get_or_create_consumer(&self, system_id: &str) -> Result<PullConsumer, String> {
        if let Some(existing) = self.consumers.read().await.get(system_id).cloned() {
            return Ok(existing);
        }

        let mut map = self.consumers.write().await;
        if let Some(existing) = map.get(system_id).cloned() {
            return Ok(existing);
        }

        let safe_sys_id = safe_key(system_id);
        let consumer_name = format!("esme_{safe_sys_id}");
        let filter_subject = format!("smsg.esme.deliver.{safe_sys_id}");

        let consumer = self
            .stream
            .get_or_create_consumer(
                &consumer_name,
                pull::Config {
                    durable_name: Some(consumer_name.clone()),
                    filter_subject,
                    ack_wait: Duration::from_secs(35),
                    ack_policy: AckPolicy::Explicit,
                    max_deliver: ESME_DELIVER_MAX_DELIVER,
                    ..Default::default()
                },
            )
            .await
            .map_err(|e| format!("ensure ESME consumer {consumer_name}: {e}"))?;

        map.insert(CompactString::new(system_id), consumer.clone());
        Ok(consumer)
    }

    async fn run_delivery_loop(self: Arc<Self>) {
        let mut interval = tokio::time::interval(Duration::from_millis(50));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = self.cancel.cancelled() => break,
                _ = self.wake_notify.notified() => {}
                _ = interval.tick() => {}
            }

            let active_sys_ids = self.collect_active_system_ids();
            for sys_id in active_sys_ids {
                if self.cancel.is_cancelled() {
                    break;
                }
                // Spawn one bounded concurrent worker per active ESME so a slow or stalled ESME
                // can never HOL-block delivery to other ESMEs on this node.
                {
                    let mut running = self.active_workers.write();
                    if !running.insert(sys_id.clone()) {
                        continue;
                    }
                }
                let Ok(permit) = self.worker_sem.clone().try_acquire_owned() else {
                    self.active_workers.write().remove(&sys_id);
                    continue;
                };
                let router = Arc::clone(&self);
                let active_ref = Arc::clone(&self.active_workers);
                tokio::spawn(async move {
                    let _permit = permit;
                    let _guard = ActiveWorkerGuard {
                        active: active_ref,
                        sys_id: sys_id.clone(),
                    };
                    router.drain_for_user(sys_id.as_str()).await;
                });
            }
        }
    }

    fn collect_active_system_ids(&self) -> Vec<CompactString> {
        let mut candidates: HashSet<CompactString> = self.known_bound_users.read().clone();
        let snap = self.snapshots.load_full();
        for username in snap.users_by_username.keys() {
            candidates.insert(username.clone());
        }
        candidates
            .into_iter()
            .filter(|sys_id| self.smpp_registry.active_bind_count(sys_id.as_str()) > 0)
            .collect()
    }

    async fn drain_for_user(&self, system_id: &str) {
        let consumer = match self.get_or_create_consumer(system_id).await {
            Ok(c) => c,
            Err(err) => {
                debug!(system_id, error = %err, "failed to get/create ESME pull consumer");
                return;
            }
        };

        let mut messages = match consumer
            .fetch()
            .max_messages(32)
            .expires(ESME_FETCH_EXPIRY)
            .messages()
            .await
        {
            Ok(m) => m,
            Err(err) => {
                debug!(system_id, error = %err, "failed to fetch ESME messages");
                return;
            }
        };

        while let Some(msg_res) = messages.next().await {
            let msg = match msg_res {
                Ok(m) => m,
                Err(err) => {
                    debug!(system_id, error = %err, "ESME fetch item error");
                    break;
                }
            };

            let wire = match decode_wire_esme_pdu(&msg.payload) {
                Ok(w) => w,
                Err(err) => {
                    warn!(system_id, error = %err, "corrupt ESME payload in JetStream; terminating");
                    let _ = msg.ack_with(AckKind::Term).await;
                    continue;
                }
            };

            let deliver_res = match wire {
                WireEsmePdu::DeliverSm(w) => {
                    self.smpp_registry
                        .deliver_to_user(system_id, DeliverSm::from(w), Duration::from_secs(30))
                        .await
                }
                WireEsmePdu::DataSm(w) => {
                    self.smpp_registry
                        .deliver_data_sm(system_id, DataSm::from(w), Duration::from_secs(30))
                        .await
                }
            };

            match deliver_res {
                Ok(status) if status.is_ok() => {
                    debug!(system_id, ?status, "delivered cross-node PDU to local ESME");
                    let _ = msg.ack().await;
                }
                Ok(status) => {
                    warn!(
                        system_id,
                        ?status,
                        "local ESME returned non-OK for cross-node PDU; NAKing"
                    );
                    let _ = msg.ack_with(AckKind::Nak(Some(ESME_NAK_DELAY))).await;
                }
                Err(err) => {
                    debug!(system_id, error = %err, "local ESME delivery failed; NAKing with 500ms delay");
                    let _ = msg.ack_with(AckKind::Nak(Some(ESME_NAK_DELAY))).await;
                }
            }
        }
    }
}

fn build_dedup_msg_id(safe_sys_id: &str, pdu: &DeliverSm) -> String {
    if pdu.is_delivery_receipt()
        && let Some(receipted_id) =
            find_tlv(&pdu.tlvs, tlv_tag::RECEIPTED_MESSAGE_ID).map(Tlv::as_c_str_lossy)
        && let Some(state) = find_tlv(&pdu.tlvs, tlv_tag::MESSAGE_STATE).and_then(Tlv::as_u8)
    {
        return format!("dlr:{safe_sys_id}:{}:{state}", safe_key(&receipted_id));
    }
    format!("deliver:{safe_sys_id}:{}", Uuid::now_v7())
}

fn build_data_sm_dedup_msg_id(safe_sys_id: &str, pdu: &DataSm) -> String {
    if pdu.is_delivery_receipt()
        && let Some(receipted_id) =
            find_tlv(&pdu.tlvs, tlv_tag::RECEIPTED_MESSAGE_ID).map(Tlv::as_c_str_lossy)
        && let Some(state) = find_tlv(&pdu.tlvs, tlv_tag::MESSAGE_STATE).and_then(Tlv::as_u8)
    {
        return format!("dlr_data:{safe_sys_id}:{}:{state}", safe_key(&receipted_id));
    }
    format!("data:{safe_sys_id}:{}", Uuid::now_v7())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ClusterMoSegments {
    total: u8,
    nli: NationalLanguageShift,
    parts: BTreeMap<u8, Vec<u8>>,
}

/// Distributed multipart MO reassembler backed by NATS JetStream KV (`SMSG_MO_REASSEMBLY`,
/// 300s TTL) so multi-bind MO segments arriving on different cluster nodes still reassemble
/// atomically with exactly-once completion.
pub struct ClusterMoReassembler {
    kv: KvStore,
}

impl ClusterMoReassembler {
    pub async fn new(
        jetstream: jetstream::Context,
        stream_replicas: usize,
    ) -> Result<Arc<Self>, GatewayError> {
        let replicas = stream_replicas.max(1);
        let kv = ensure_kv_bucket(
            &jetstream,
            kv::Config {
                bucket: MO_REASSEMBLY_BUCKET_NAME.to_string(),
                history: 1,
                max_age: MO_REASSEMBLY_KV_TTL,
                storage: StorageType::File,
                num_replicas: replicas,
                ..Default::default()
            },
        )
        .await?;
        Ok(Arc::new(Self { kv }))
    }

    fn key_for(cid: &Cid, src: &str, dst: &str, ref_num: u16, total: u8) -> String {
        let mut hasher = Sha256::new();
        hasher.update(cid.as_str().as_bytes());
        hasher.update([0u8]);
        hasher.update(src.as_bytes());
        hasher.update([0u8]);
        hasher.update(dst.as_bytes());
        hasher.update(ref_num.to_be_bytes());
        hasher.update([total]);
        let digest = hex::encode(hasher.finalize());
        format!("mo_{}", &digest[..32])
    }

    /// Inserts a segment into the shared KV bucket via CAS. Returns `Ok(Some((bytes, nli)))`
    /// on the single node that completes the final segment, `Ok(None)` while still incomplete,
    /// or `Err` on NATS KV failure (caller may fall back to local `MoReassembler`).
    pub async fn insert(
        &self,
        cid: &Cid,
        src: &str,
        dst: &str,
        hdr: MultipartHeader,
        nli: NationalLanguageShift,
        slice: Bytes,
    ) -> Result<Option<(Bytes, NationalLanguageShift)>, String> {
        if hdr.total <= 1 || hdr.seq == 0 || hdr.seq > hdr.total {
            return Ok(Some((slice, nli)));
        }

        let key = Self::key_for(cid, src, dst, hdr.ref_num, hdr.total);

        for _ in 0..16 {
            let existing = self
                .kv
                .entry(&key)
                .await
                .map_err(|e| format!("MO KV entry lookup failed: {e}"))?;

            let (mut state, prev_rev) = match existing {
                Some(entry) if entry.operation == Operation::Put => {
                    let parsed = bincode::deserialize::<ClusterMoSegments>(&entry.value).unwrap_or(
                        ClusterMoSegments {
                            total: hdr.total,
                            nli: NationalLanguageShift::DEFAULT,
                            parts: BTreeMap::new(),
                        },
                    );
                    (parsed, Some(entry.revision))
                }
                Some(entry) => (
                    ClusterMoSegments {
                        total: hdr.total,
                        nli: NationalLanguageShift::DEFAULT,
                        parts: BTreeMap::new(),
                    },
                    Some(entry.revision),
                ),
                None => (
                    ClusterMoSegments {
                        total: hdr.total,
                        nli: NationalLanguageShift::DEFAULT,
                        parts: BTreeMap::new(),
                    },
                    None,
                ),
            };

            if !nli.is_default() && state.nli.is_default() {
                state.nli = nli;
            }
            state.parts.insert(hdr.seq, slice.to_vec());

            if state.parts.len() >= hdr.total as usize {
                // Claim completion via CAS delete if an entry already existed in KV so only one
                // node emits the assembled MO even if final segments arrive concurrently.
                if let Some(rev) = prev_rev {
                    match self.kv.delete_expect_revision(&key, Some(rev)).await {
                        Ok(()) => {}
                        Err(_) => continue,
                    }
                }
                let total_len: usize = (1..=hdr.total)
                    .filter_map(|i| state.parts.get(&i))
                    .map(Vec::len)
                    .sum();
                let mut out = BytesMut::with_capacity(total_len);
                for i in 1..=hdr.total {
                    if let Some(seg) = state.parts.get(&i) {
                        out.extend_from_slice(seg);
                    }
                }
                return Ok(Some((out.freeze(), state.nli)));
            }

            let encoded =
                bincode::serialize(&state).map_err(|e| format!("encode ClusterMoSegments: {e}"))?;
            let write_ok = match prev_rev {
                None => self.kv.create(&key, Bytes::from(encoded)).await.is_ok(),
                Some(rev) => self
                    .kv
                    .update(&key, Bytes::from(encoded), rev)
                    .await
                    .is_ok(),
            };
            if write_ok {
                return Ok(None);
            }
        }

        Err("MO KV CAS retry limit exceeded".to_owned())
    }
}
