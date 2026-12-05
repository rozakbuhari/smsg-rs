use crate::egress::ConnectorManager;
use async_nats::HeaderMap;
use async_nats::jetstream::consumer::{AckPolicy, PullConsumer, pull};
use async_nats::jetstream::kv::{
    self, CreateErrorKind, Operation, Store as KvStore, UpdateErrorKind,
};
use async_nats::jetstream::stream::{self, RetentionPolicy, StorageType};
use async_nats::jetstream::{self, AckKind};
use bytes::Bytes;
use compact_str::CompactString;
use futures_util::StreamExt;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use smsg_core::{Cid, GatewayError, SmppClientConfig};
use smsg_router::SnapshotStore;
use smsg_smpp::{DeliverSm, SmppServerRegistry, Tlv, find_tlv, tlv_tag};
use smsg_store::ClusterStoreConfig;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{Mutex as AsyncMutex, Notify, RwLock as AsyncRwLock};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use uuid::Uuid;

pub const LEASES_BUCKET_NAME: &str = "SMSG_LEASES";
pub const NODES_BUCKET_NAME: &str = "SMSG_NODES";
pub const ESME_DELIVER_STREAM_NAME: &str = "SMSG_ESME_DELIVER";
const NATS_MSG_ID_HEADER: &str = "Nats-Msg-Id";
const ESME_FETCH_EXPIRY: Duration = Duration::from_millis(15);
const ESME_NAK_DELAY: Duration = Duration::from_millis(500);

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
}

/// Distributed active-active SMPP connector lease coordinator backed by NATS JetStream KV
/// (`SMSG_LEASES` and `SMSG_NODES`) with fair slot balancing, `< 50 ms` graceful failover,
/// and proactive self-fencing strictly before `lease_ttl_secs`.
pub struct ConnectorLeaseController {
    cfg: ClusterStoreConfig,
    leases_kv: KvStore,
    nodes_kv: KvStore,
    node_key: String,
    snapshots: Arc<SnapshotStore>,
    connectors: Arc<ConnectorManager>,
    owned: AsyncMutex<HashMap<(Cid, u16), OwnedLease>>,
    op_lock: AsyncMutex<()>,
    held_lease_keys: RwLock<HashMap<String, Cid>>,
    cluster_held_cids: RwLock<HashSet<Cid>>,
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

    fn record_held_key(&self, key: String, cid: Cid) {
        let mut map = self.held_lease_keys.write();
        map.insert(key, cid);
        let mut cids = self.cluster_held_cids.write();
        cids.clear();
        cids.extend(map.values().cloned());
    }

    fn remove_held_key(&self, key: &str) {
        let mut map = self.held_lease_keys.write();
        if map.remove(key).is_some() {
            let mut cids = self.cluster_held_cids.write();
            cids.clear();
            cids.extend(map.values().cloned());
        }
    }

    async fn scan_leases_state(&self) {
        let Ok(mut keys) = self.leases_kv.keys().await else {
            return;
        };
        let mut fresh: HashMap<String, Cid> = HashMap::new();
        while let Some(key_res) = keys.next().await {
            let Ok(key) = key_res else {
                continue;
            };
            if let Ok(Some(entry)) = self.leases_kv.entry(&key).await
                && entry.operation == Operation::Put
                && let Ok(payload) = serde_json::from_slice::<LeasePayload>(&entry.value)
            {
                fresh.insert(key, payload.cid);
            }
        }
        let mut map = self.held_lease_keys.write();
        *map = fresh;
        let mut cids = self.cluster_held_cids.write();
        cids.clear();
        cids.extend(map.values().cloned());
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
                                            self.record_held_key(entry.key, payload.cid);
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

        loop {
            tokio::select! {
                _ = self.cancel.cancelled() => break,
                _ = self.reconcile_notify.notified() => {
                    self.reconcile_once().await;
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

            let payload = LeasePayload {
                node_id: self.cfg.node_id.clone(),
                cid: cid.clone(),
                slot,
                epoch_ms: now_epoch_ms(),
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
                    }
                    self.record_held_key(key, cid);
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
                        },
                    );
                    self.record_held_key(key, cid.clone());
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
                    self.record_held_key(key.to_string(), holder.cid);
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

/// Cross-node ESME delivery router backed by JetStream WorkQueue stream `SMSG_ESME_DELIVER`.
///
/// When an SMSC DLR or MO arrives on Node A but the target ESME `system_id` is bound on Node B,
/// Node A publishes the `DeliverSm` to `smsg.esme.deliver.<safe_sys_id>` and Node B's pull
/// consumer delivers it over the local `SmppServerRegistry` and ACKs JetStream.
pub struct ClusterEsmeRouter {
    jetstream: jetstream::Context,
    stream: stream::Stream,
    consumers: AsyncRwLock<HashMap<CompactString, PullConsumer>>,
    known_bound_users: RwLock<HashSet<CompactString>>,
    snapshots: Arc<SnapshotStore>,
    smpp_registry: Arc<SmppServerRegistry>,
    wake_notify: Arc<Notify>,
    cancel: CancellationToken,
}

impl ClusterEsmeRouter {
    /// Ensures the `SMSG_ESME_DELIVER` WorkQueue stream exists and returns a new router.
    pub async fn new(
        jetstream: jetstream::Context,
        stream_replicas: usize,
        snapshots: Arc<SnapshotStore>,
        smpp_registry: Arc<SmppServerRegistry>,
        parent_cancel: CancellationToken,
    ) -> Result<Arc<Self>, GatewayError> {
        let replicas = stream_replicas.max(1);
        let stream = jetstream
            .get_or_create_stream(stream::Config {
                name: ESME_DELIVER_STREAM_NAME.to_string(),
                subjects: vec!["smsg.esme.deliver.>".to_string()],
                retention: RetentionPolicy::WorkQueue,
                storage: StorageType::File,
                num_replicas: replicas,
                duplicate_window: Duration::from_secs(120),
                ..Default::default()
            })
            .await
            .map_err(|e| {
                GatewayError::Internal(format!("ensure {ESME_DELIVER_STREAM_NAME} stream: {e}"))
            })?;

        Ok(Arc::new(Self {
            jetstream,
            stream,
            consumers: AsyncRwLock::new(HashMap::new()),
            known_bound_users: RwLock::new(HashSet::new()),
            snapshots,
            smpp_registry,
            wake_notify: Arc::new(Notify::new()),
            cancel: parent_cancel.child_token(),
        }))
    }

    /// Spawns the background pull-delivery loop for locally bound ESME `system_id`s.
    pub fn start(self: &Arc<Self>) {
        let router = Arc::clone(self);
        tokio::spawn(async move {
            router.run_delivery_loop().await;
        });
    }

    /// Records a newly bound ESME `system_id` and immediately wakes the delivery loop.
    pub fn notify_bind(&self, system_id: &str) {
        self.known_bound_users
            .write()
            .insert(CompactString::new(system_id));
        self.wake_notify.notify_one();
    }

    /// Publishes a `bincode`-serialized `DeliverSm` to `smsg.esme.deliver.<safe_sys_id>`
    /// with a `Nats-Msg-Id` deduplication header.
    pub async fn publish_deliver_sm(&self, system_id: &str, pdu: &DeliverSm) -> Result<(), String> {
        let safe_sys_id = safe_key(system_id);
        let subject = format!("smsg.esme.deliver.{safe_sys_id}");

        let wire = WireDeliverSm::from(pdu);
        let encoded = bincode::serialize(&wire).map_err(|e| format!("encode DeliverSm: {e}"))?;

        let dedup_id = build_dedup_msg_id(&safe_sys_id, pdu);
        let mut headers = HeaderMap::new();
        headers.insert(NATS_MSG_ID_HEADER, dedup_id);

        let ack_fut = self
            .jetstream
            .publish_with_headers(subject, headers, Bytes::from(encoded))
            .await
            .map_err(|e| format!("publish DeliverSm to JetStream: {e}"))?;
        ack_fut
            .await
            .map_err(|e| format!("await DeliverSm publish ack: {e}"))?;
        Ok(())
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
                self.drain_for_user(sys_id.as_str()).await;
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

            let wire: WireDeliverSm = match bincode::deserialize(&msg.payload) {
                Ok(w) => w,
                Err(err) => {
                    warn!(system_id, error = %err, "corrupt DeliverSm payload in JetStream; terminating");
                    let _ = msg.ack_with(AckKind::Term).await;
                    continue;
                }
            };
            let pdu = DeliverSm::from(wire);

            match self
                .smpp_registry
                .deliver_to_user(system_id, pdu, Duration::from_secs(30))
                .await
            {
                Ok(status) if status.is_ok() => {
                    debug!(
                        system_id,
                        ?status,
                        "delivered cross-node DeliverSm to local ESME"
                    );
                    let _ = msg.ack().await;
                }
                Ok(status) => {
                    warn!(
                        system_id,
                        ?status,
                        "local ESME returned non-OK for cross-node DeliverSm; NAKing"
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
