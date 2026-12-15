use crate::error::{StoreError, StoreResult};
use crate::standalone::log::refresh_replayed_part_timestamps;
use crate::traits::{
    ArrivalSignal, ChargeToken, DlqEntry, DlqReplayMeta, DlrOrigin, EgressDisposition,
    EgressOutcome, IngressEnvelope, LeasedPart, MessageLog, MtPart, PartitionKey, RecordId,
    ReplayDlqOptions,
};
use crate::wire::{
    SCHEMA_VERSION_HEADER, SCHEMA_VERSION_V1, WireChargeToken, WireClusterMultipartEnvelope,
    WireClusterQueuePayload, WireDlrOrigin, WireMtPart, check_schema_version_header,
};
use async_nats::HeaderMap;
use async_nats::jetstream::consumer::pull::MessagesErrorKind;
use async_nats::jetstream::consumer::{AckPolicy, PullConsumer, pull};
use async_nats::jetstream::stream::{self, RawMessageErrorKind, RetentionPolicy, StorageType};
use async_nats::jetstream::{self, AckKind};
use bytes::Bytes;
use chrono::{DateTime, Utc};
use futures_util::future::join_all;
use futures_util::{FutureExt, StreamExt, TryStreamExt};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use smsg_core::{Cid, TRACEPARENT_HEADER, Uid};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::{Mutex as AsyncMutex, RwLock as AsyncRwLock, mpsc};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};
use uuid::Uuid;

const MT_STREAM_NAME: &str = "SMSG_MT";
const DLQ_STREAM_NAME: &str = "SMSG_DLQ";
const DUPLICATE_WINDOW: Duration = Duration::from_secs(120);
const MAX_ACK_PENDING: i64 = 262_144;
const MAX_WAITING: i64 = 4096;
const STREAM_CHANNEL_CAPACITY: usize = 4096;
const PULL_BATCH_SIZE: usize = 2048;
const PULL_BURST_DRAIN_CAP: usize = 256;
const PULL_EXPIRES: Duration = Duration::from_secs(30);
const PULL_HEARTBEAT: Duration = Duration::from_secs(10);
const IN_FLIGHT_SHARDS: usize = 64;
const NATS_MSG_ID_HEADER: &str = "Nats-Msg-Id";
const FORMAT_HEADER: &str = "X-Smsg-Format";
const FORMAT_MULTIPART_V1: &str = "multipart-v1";
const ATTEMPTS_OFFSET_HEADER: &str = "X-Smsg-Attempts";
const NOT_BEFORE_HEADER: &str = "X-Smsg-Not-Before";
const STATS_REFRESH_INTERVAL: Duration = Duration::from_secs(2);
const DLQ_NEXT_MSG_TIMEOUT: Duration = Duration::from_secs(2);

/// Prost-framed JetStream message payload for each MT part.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterQueuePayload {
    pub part: MtPart,
    pub charge: Option<ChargeToken>,
    pub dlr_origin: Option<DlrOrigin>,
}

impl ClusterQueuePayload {
    pub fn encode_wire(&self) -> Vec<u8> {
        WireClusterQueuePayload::from(self).encode_mt()
    }

    pub fn decode_wire(bytes: &[u8]) -> StoreResult<Self> {
        WireClusterQueuePayload::decode_mt(bytes)?.try_into()
    }
}

impl From<&ClusterQueuePayload> for WireClusterQueuePayload {
    fn from(p: &ClusterQueuePayload) -> Self {
        Self {
            part: Some(WireMtPart::from(&p.part)),
            charge: p.charge.as_ref().map(WireChargeToken::from),
            dlr_origin: p.dlr_origin.as_ref().map(WireDlrOrigin::from),
        }
    }
}

impl TryFrom<WireClusterQueuePayload> for ClusterQueuePayload {
    type Error = StoreError;

    fn try_from(w: WireClusterQueuePayload) -> StoreResult<Self> {
        Ok(Self {
            part: w
                .part
                .ok_or_else(|| StoreError::Codec("missing cluster_queue_payload.part".into()))?
                .try_into()?,
            charge: w.charge.map(ChargeToken::try_from).transpose()?,
            dlr_origin: w.dlr_origin.map(DlrOrigin::try_from).transpose()?,
        })
    }
}

/// Atomic JetStream envelope grouping all segments of a multipart SMS into a single
/// JetStream publish so partial unbilled segments can never be committed on publish error.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ClusterMultipartEnvelope {
    parts: Vec<ClusterQueuePayload>,
}

impl ClusterMultipartEnvelope {
    fn encode_wire(&self) -> Vec<u8> {
        WireClusterMultipartEnvelope {
            parts: self
                .parts
                .iter()
                .map(WireClusterQueuePayload::from)
                .collect(),
        }
        .encode_multipart()
    }

    fn decode_wire(bytes: &[u8]) -> StoreResult<Self> {
        let wire = WireClusterMultipartEnvelope::decode_multipart(bytes)?;
        let mut parts = Vec::with_capacity(wire.parts.len());
        for item in wire.parts {
            parts.push(item.try_into()?);
        }
        Ok(Self { parts })
    }
}

struct MultipartTracker {
    msg: Arc<jetstream::Message>,
    remaining: AtomicUsize,
}

enum InFlightMessage {
    Single {
        msg: Arc<jetstream::Message>,
        partition: PartitionKey,
        cid: Cid,
    },
    Multipart {
        tracker: Arc<MultipartTracker>,
        payload: Box<ClusterQueuePayload>,
        attempts: u32,
        partition: PartitionKey,
        cid: Cid,
    },
}

impl InFlightMessage {
    fn partition(&self) -> &PartitionKey {
        match self {
            Self::Single { partition, .. } | Self::Multipart { partition, .. } => partition,
        }
    }

    fn jetstream_msg(&self) -> Arc<jetstream::Message> {
        match self {
            Self::Single { msg, .. } => Arc::clone(msg),
            Self::Multipart { tracker, .. } => Arc::clone(&tracker.msg),
        }
    }
}

#[repr(align(64))]
struct InFlightShard(Mutex<HashMap<u64, InFlightMessage>>);

impl InFlightShard {
    fn new() -> Self {
        Self(Mutex::new(HashMap::new()))
    }
}

struct PartitionStream {
    rx: Mutex<mpsc::Receiver<jetstream::Message>>,
    expanded: Mutex<VecDeque<LeasedPart>>,
    cancel: CancellationToken,
    worker: Mutex<Option<JoinHandle<()>>>,
}

struct CachedStreamStats {
    subject_pending: RwLock<HashMap<String, usize>>,
    total_messages: AtomicU64,
    last_sequence: AtomicU64,
}

impl CachedStreamStats {
    fn new() -> Self {
        Self {
            subject_pending: RwLock::new(HashMap::new()),
            total_messages: AtomicU64::new(0),
            last_sequence: AtomicU64::new(0),
        }
    }
}

/// Governance safety limits applied to the `SMSG_MT` and `SMSG_DLQ` JetStream streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClusterStreamLimits {
    pub mt_max_bytes: i64,
    pub mt_max_msgs: i64,
    pub mt_max_age: Duration,
    pub dlq_max_bytes: i64,
    pub dlq_max_msgs: i64,
    pub dlq_max_age: Duration,
}

impl Default for ClusterStreamLimits {
    fn default() -> Self {
        Self {
            mt_max_bytes: 4 * 1024 * 1024 * 1024,
            mt_max_msgs: 10_000_000,
            mt_max_age: Duration::from_secs(7 * 86_400),
            dlq_max_bytes: 2 * 1024 * 1024 * 1024,
            dlq_max_msgs: 5_000_000,
            dlq_max_age: Duration::from_secs(30 * 86_400),
        }
    }
}

/// Distributed `MessageLog` backed by NATS JetStream `WorkQueue` (`SMSG_MT`) and DLQ (`SMSG_DLQ`).
pub struct ClusterMessageLog {
    jetstream: jetstream::Context,
    mt_stream: stream::Stream,
    dlq_stream: stream::Stream,
    consumers: AsyncRwLock<HashMap<PartitionKey, PullConsumer>>,
    streams: RwLock<HashMap<PartitionKey, Arc<PartitionStream>>>,
    stream_init_lock: AsyncMutex<()>,
    arrival_signals: RwLock<HashMap<Cid, ArrivalSignal>>,
    in_flight: Box<[InFlightShard; IN_FLIGHT_SHARDS]>,
    next_record_id: AtomicU64,
    stats: Arc<CachedStreamStats>,
    stats_cancel: CancellationToken,
    stats_worker: Mutex<Option<JoinHandle<()>>>,
}

impl ClusterMessageLog {
    /// Ensures the `SMSG_MT` (WorkQueue) and `SMSG_DLQ` JetStream streams exist using default
    /// governance limits and a single JetStream context for both ingress and egress.
    pub async fn new(jetstream: jetstream::Context, stream_replicas: usize) -> StoreResult<Self> {
        Self::new_with_egress(jetstream.clone(), jetstream, stream_replicas).await
    }

    /// Ensures the `SMSG_MT` (WorkQueue) and `SMSG_DLQ` JetStream streams exist using default
    /// governance limits, with dedicated ingress and egress JetStream connections.
    pub async fn new_with_egress(
        ingress_jetstream: jetstream::Context,
        egress_jetstream: jetstream::Context,
        stream_replicas: usize,
    ) -> StoreResult<Self> {
        Self::new_with_egress_and_limits(
            ingress_jetstream,
            egress_jetstream,
            stream_replicas,
            ClusterStreamLimits::default(),
        )
        .await
    }

    /// Ensures the `SMSG_MT` (WorkQueue) and `SMSG_DLQ` JetStream streams exist with explicit
    /// governance caps (`max_bytes`, `max_messages`, `max_age`), reconciling existing streams
    /// via `update_stream` if their limits or replica counts changed.
    pub async fn new_with_egress_and_limits(
        ingress_jetstream: jetstream::Context,
        egress_jetstream: jetstream::Context,
        stream_replicas: usize,
        limits: ClusterStreamLimits,
    ) -> StoreResult<Self> {
        let replicas = stream_replicas.max(1);

        let mt_stream = ensure_and_reconcile_stream(
            &egress_jetstream,
            stream::Config {
                name: MT_STREAM_NAME.to_string(),
                subjects: vec!["smsg.mt.>".to_string()],
                retention: RetentionPolicy::WorkQueue,
                storage: StorageType::File,
                num_replicas: replicas,
                duplicate_window: DUPLICATE_WINDOW,
                max_bytes: limits.mt_max_bytes,
                max_messages: limits.mt_max_msgs,
                max_age: limits.mt_max_age,
                ..Default::default()
            },
        )
        .await?;

        let dlq_stream = ensure_and_reconcile_stream(
            &ingress_jetstream,
            stream::Config {
                name: DLQ_STREAM_NAME.to_string(),
                subjects: vec!["smsg.dlq.>".to_string()],
                storage: StorageType::File,
                num_replicas: replicas,
                max_bytes: limits.dlq_max_bytes,
                max_messages: limits.dlq_max_msgs,
                max_age: limits.dlq_max_age,
                ..Default::default()
            },
        )
        .await?;

        let in_flight = Box::new(std::array::from_fn(|_| InFlightShard::new()));
        let stats = Arc::new(CachedStreamStats::new());
        let stats_cancel = CancellationToken::new();

        let stats_stream = mt_stream.clone();
        let stats_ref = Arc::clone(&stats);
        let stats_cancel_clone = stats_cancel.clone();
        let stats_worker = tokio::spawn(async move {
            let mut interval = tokio::time::interval(STATS_REFRESH_INTERVAL);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    biased;
                    _ = stats_cancel_clone.cancelled() => break,
                    _ = interval.tick() => {
                        let _ = refresh_stream_stats_once(&stats_stream, &stats_ref).await;
                    }
                }
            }
        });

        Ok(Self {
            jetstream: ingress_jetstream,
            mt_stream,
            dlq_stream,
            consumers: AsyncRwLock::new(HashMap::new()),
            streams: RwLock::new(HashMap::new()),
            stream_init_lock: AsyncMutex::new(()),
            arrival_signals: RwLock::new(HashMap::new()),
            in_flight,
            next_record_id: AtomicU64::new(1),
            stats,
            stats_cancel,
            stats_worker: Mutex::new(Some(stats_worker)),
        })
    }

    /// Queries JetStream `SMSG_MT` stream metadata and per-subject counts on demand,
    /// updating the synchronous backlog cache used by [`MessageLog::pending_count`].
    pub async fn refresh_pending_stats(&self) -> StoreResult<u64> {
        refresh_stream_stats_once(&self.mt_stream, &self.stats).await
    }

    /// Returns the most recently observed total message backlog across `SMSG_MT`.
    pub fn total_pending_backlog(&self) -> u64 {
        self.stats.total_messages.load(Ordering::Acquire)
    }

    /// Returns the most recently observed JetStream `SMSG_MT` last sequence number.
    pub fn last_stream_seq(&self) -> u64 {
        self.stats.last_sequence.load(Ordering::Acquire)
    }

    #[inline]
    fn shard(&self, record_id: u64) -> &Mutex<HashMap<u64, InFlightMessage>> {
        &self.in_flight[(record_id as usize) & (IN_FLIGHT_SHARDS - 1)].0
    }

    fn get_or_create_arrival_signal(&self, cid: &Cid) -> ArrivalSignal {
        if let Some(sig) = self.arrival_signals.read().get(cid).cloned() {
            return sig;
        }
        let mut map = self.arrival_signals.write();
        map.entry(cid.clone()).or_default().clone()
    }

    async fn get_or_create_consumer(
        &self,
        key: &PartitionKey,
        lease_ttl: Duration,
    ) -> StoreResult<PullConsumer> {
        if let Some(existing) = self.consumers.read().await.get(key).cloned() {
            return Ok(existing);
        }

        let mut map = self.consumers.write().await;
        if let Some(existing) = map.get(key).cloned() {
            return Ok(existing);
        }

        let consumer = ensure_consumer(&self.mt_stream, key, lease_ttl).await?;
        map.insert(key.clone(), consumer.clone());
        Ok(consumer)
    }

    async fn get_or_create_stream(
        &self,
        key: &PartitionKey,
        lease_ttl: Duration,
    ) -> StoreResult<Arc<PartitionStream>> {
        if let Some(existing) = self.streams.read().get(key).cloned() {
            return Ok(existing);
        }

        let _init_guard = self.stream_init_lock.lock().await;
        if let Some(existing) = self.streams.read().get(key).cloned() {
            return Ok(existing);
        }

        let consumer = self.get_or_create_consumer(key, lease_ttl).await?;
        let arrival = self.get_or_create_arrival_signal(&key.cid);
        let (tx, rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
        let cancel = CancellationToken::new();

        let worker_key = key.clone();
        let worker_stream = self.mt_stream.clone();
        let worker_cancel = cancel.clone();
        let worker = tokio::spawn(run_partition_pull_stream(
            worker_key,
            worker_stream,
            consumer,
            lease_ttl,
            tx,
            arrival,
            worker_cancel,
        ));

        let ps = Arc::new(PartitionStream {
            rx: Mutex::new(rx),
            expanded: Mutex::new(VecDeque::new()),
            cancel,
            worker: Mutex::new(Some(worker)),
        });
        self.streams.write().insert(key.clone(), ps.clone());
        Ok(ps)
    }

    /// Cancels all active partition pull streams and immediately NAKs any prefetched-but-unleased
    /// messages still buffered locally so surviving nodes can take over without waiting for `ack_wait`.
    pub async fn shutdown(&self) {
        self.stats_cancel.cancel();
        let stats_handle = self.stats_worker.lock().take();
        if let Some(handle) = stats_handle {
            handle.abort();
            let _ = handle.await;
        }
        let removed: Vec<Arc<PartitionStream>> = {
            let _init_guard = self.stream_init_lock.lock().await;
            self.streams.write().drain().map(|(_, ps)| ps).collect()
        };
        stop_and_nak_streams(removed).await;
    }

    /// Synchronously cancels and aborts all active partition pull streams without awaiting NAKs.
    /// Used on abrupt `Drop` so no orphaned pull tasks keep draining the shared `WorkQueue` consumer.
    pub fn abort_streams_sync(&self) {
        self.stats_cancel.cancel();
        if let Some(handle) = self.stats_worker.lock().take() {
            handle.abort();
        }
        let removed: Vec<Arc<PartitionStream>> =
            self.streams.write().drain().map(|(_, ps)| ps).collect();
        for ps in removed {
            ps.cancel.cancel();
            if let Some(handle) = ps.worker.lock().take() {
                handle.abort();
            }
            ps.rx.lock().close();
            ps.expanded.lock().clear();
        }
    }

    async fn load_dlq_payload(
        &self,
        id: &str,
        op: &str,
    ) -> StoreResult<Option<(u64, ClusterQueuePayload)>> {
        let Ok(seq) = id.parse::<u64>() else {
            return Ok(None);
        };

        let raw = match self.dlq_stream.get_raw_message(seq).await {
            Ok(msg) => msg,
            Err(err) if err.kind() == RawMessageErrorKind::NoMessageFound => return Ok(None),
            Err(err) => {
                return Err(StoreError::Nats(format!(
                    "get DLQ message seq {seq} for {op}: {err}"
                )));
            }
        };

        check_schema_version_header(Some(&raw.headers), SCHEMA_VERSION_V1)?;
        let payload = ClusterQueuePayload::decode_wire(&raw.payload)?;
        Ok(Some((seq, payload)))
    }
}

impl Drop for ClusterMessageLog {
    fn drop(&mut self) {
        self.abort_streams_sync();
    }
}

async fn ensure_and_reconcile_stream(
    jetstream: &jetstream::Context,
    mut desired: stream::Config,
) -> StoreResult<stream::Stream> {
    let name = desired.name.clone();
    let stream = match jetstream.get_or_create_stream(desired.clone()).await {
        Ok(s) => s,
        Err(err) if desired.max_bytes > 0 && is_insufficient_storage_err(&err) => {
            warn!(
                stream = %name,
                requested_max_bytes = desired.max_bytes,
                error = %err,
                "NATS JetStream storage limit is smaller than requested max_bytes; retrying with server-bounded max_bytes (-1)"
            );
            desired.max_bytes = -1;
            jetstream
                .get_or_create_stream(desired.clone())
                .await
                .map_err(|e| StoreError::Nats(format!("ensure {name} stream: {e}")))?
        }
        Err(err) => {
            return Err(StoreError::Nats(format!("ensure {name} stream: {err}")));
        }
    };

    let cur = &stream.cached_info().config;
    if cur.max_bytes != desired.max_bytes
        || cur.max_messages != desired.max_messages
        || cur.max_age != desired.max_age
        || cur.num_replicas != desired.num_replicas
    {
        // Clone the live stream config and mutate only the reconciled fields so operator-managed
        // stream options (e.g. compression, placement, mirror/sources) are preserved.
        let mut updated = cur.clone();
        updated.max_bytes = desired.max_bytes;
        updated.max_messages = desired.max_messages;
        updated.max_age = desired.max_age;
        updated.num_replicas = desired.num_replicas;

        let update_res = match jetstream.update_stream(updated.clone()).await {
            Ok(info) => Ok(info),
            Err(err) if updated.max_bytes > 0 && is_insufficient_storage_err(&err) => {
                warn!(
                    stream = %name,
                    requested_max_bytes = updated.max_bytes,
                    error = %err,
                    "NATS JetStream storage limit is smaller than requested max_bytes during stream reconciliation; retrying with server-bounded max_bytes (-1)"
                );
                updated.max_bytes = -1;
                jetstream.update_stream(updated).await
            }
            Err(err) => Err(err),
        };

        match update_res {
            Ok(_) => {
                if let Ok(refreshed) = jetstream.get_stream(&name).await {
                    return Ok(refreshed);
                }
            }
            Err(err) => {
                warn!(
                    stream = %name,
                    error = %err,
                    "failed to reconcile JetStream stream config; continuing with existing stream"
                );
            }
        }
    }

    Ok(stream)
}

fn is_insufficient_storage_err(err: &impl std::fmt::Display) -> bool {
    let msg = err.to_string();
    msg.contains("10047") || msg.contains("insufficient storage resources")
}

async fn refresh_stream_stats_once(
    mt_stream: &stream::Stream,
    stats: &CachedStreamStats,
) -> StoreResult<u64> {
    let info = mt_stream
        .get_info()
        .await
        .map_err(|e| StoreError::Nats(format!("get {MT_STREAM_NAME} info: {e}")))?;
    stats
        .total_messages
        .store(info.state.messages, Ordering::Release);
    stats
        .last_sequence
        .fetch_max(info.state.last_sequence, Ordering::AcqRel);

    let mut per_subject = HashMap::new();
    if info.state.messages > 0 {
        let mut subjects_stream = mt_stream
            .info_with_subjects("smsg.mt.>")
            .await
            .map_err(|e| StoreError::Nats(format!("get {MT_STREAM_NAME} subject counts: {e}")))?;
        while let Some((subject, count)) = subjects_stream
            .try_next()
            .await
            .map_err(|e| StoreError::Nats(format!("iterate {MT_STREAM_NAME} subjects: {e}")))?
        {
            per_subject.insert(subject, count);
        }
    }
    *stats.subject_pending.write() = per_subject;
    Ok(info.state.messages)
}

async fn ensure_consumer(
    mt_stream: &stream::Stream,
    key: &PartitionKey,
    lease_ttl: Duration,
) -> StoreResult<PullConsumer> {
    let safe_cid = sanitize_nats_token(key.cid.as_str());
    let consumer_name = format!("mt_{safe_cid}_p{}", key.priority);
    let filter_subject = format!("smsg.mt.{safe_cid}.{}", key.priority);

    mt_stream
        .get_or_create_consumer(
            &consumer_name,
            pull::Config {
                durable_name: Some(consumer_name.clone()),
                filter_subject,
                ack_wait: lease_ttl,
                ack_policy: AckPolicy::Explicit,
                // JetStream defaults to 1,000 un-acked messages per consumer, which caps
                // cluster-wide egress in-flight far below `binds x max_window` across all
                // nodes. Egress window semaphores already bound in-flight per bind slot.
                max_ack_pending: MAX_ACK_PENDING,
                max_waiting: MAX_WAITING,
                ..Default::default()
            },
        )
        .await
        .map_err(|e| StoreError::Nats(format!("ensure consumer {consumer_name}: {e}")))
}

async fn wait_or_cancel(cancel: &CancellationToken, duration: Duration) -> bool {
    tokio::select! {
        biased;
        _ = cancel.cancelled() => true,
        _ = tokio::time::sleep(duration) => false,
    }
}

async fn run_partition_pull_stream(
    key: PartitionKey,
    mt_stream: stream::Stream,
    mut consumer: PullConsumer,
    lease_ttl: Duration,
    tx: mpsc::Sender<jetstream::Message>,
    arrival: ArrivalSignal,
    cancel: CancellationToken,
) {
    loop {
        if cancel.is_cancelled() || tx.is_closed() {
            break;
        }

        let messages_res = tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            res = consumer
                .stream()
                .max_messages_per_batch(PULL_BATCH_SIZE)
                .expires(PULL_EXPIRES)
                .heartbeat(PULL_HEARTBEAT)
                .messages() => res,
        };

        let mut messages = match messages_res {
            Ok(s) => s,
            Err(err) => {
                warn!(partition = ?key, error = %err, "failed to open JetStream pull stream; retrying");
                if wait_or_cancel(&cancel, Duration::from_millis(200)).await {
                    break;
                }
                if let Ok(recreated) = ensure_consumer(&mt_stream, &key, lease_ttl).await {
                    consumer = recreated;
                }
                continue;
            }
        };

        let mut consecutive_missed_hb: u32 = 0;
        let mut need_recreate_consumer = false;

        loop {
            let permit = tokio::select! {
                biased;
                _ = cancel.cancelled() => return,
                p = tx.reserve() => match p {
                    Ok(p) => p,
                    Err(_) => return,
                },
            };

            let first = tokio::select! {
                biased;
                _ = cancel.cancelled() => return,
                item = messages.next() => item,
            };

            match first {
                Some(Ok(msg)) => {
                    consecutive_missed_hb = 0;
                    permit.send(msg);

                    // Drain immediately-ready messages in a tight burst before notifying egress.
                    let mut burst = 1usize;
                    let mut reconnect = false;
                    while burst < PULL_BURST_DRAIN_CAP {
                        if cancel.is_cancelled() {
                            arrival.notify();
                            return;
                        }
                        let Ok(next_permit) = tx.try_reserve() else {
                            break;
                        };
                        match messages.next().now_or_never() {
                            Some(Some(Ok(m))) => {
                                next_permit.send(m);
                                burst += 1;
                            }
                            Some(Some(Err(err))) => {
                                match err.kind() {
                                    MessagesErrorKind::MissingHeartbeat => {
                                        consecutive_missed_hb =
                                            consecutive_missed_hb.saturating_add(1);
                                        if consecutive_missed_hb >= 2 {
                                            warn!(
                                                partition = ?key,
                                                "JetStream pull stream missed consecutive heartbeats; reconnecting"
                                            );
                                            reconnect = true;
                                        }
                                    }
                                    MessagesErrorKind::ConsumerDeleted
                                    | MessagesErrorKind::NoResponders
                                    | MessagesErrorKind::RequestLimitExceeded => {
                                        warn!(
                                            partition = ?key,
                                            error = %err,
                                            "JetStream pull stream terminated; recreating consumer"
                                        );
                                        need_recreate_consumer = true;
                                        reconnect = true;
                                    }
                                    _ => {
                                        warn!(
                                            partition = ?key,
                                            error = %err,
                                            "JetStream pull stream error; reconnecting"
                                        );
                                        reconnect = true;
                                    }
                                }
                                break;
                            }
                            Some(None) => {
                                reconnect = true;
                                break;
                            }
                            None => break,
                        }
                    }

                    arrival.notify();
                    if reconnect {
                        break;
                    }
                }
                Some(Err(err)) => match err.kind() {
                    MessagesErrorKind::MissingHeartbeat => {
                        consecutive_missed_hb = consecutive_missed_hb.saturating_add(1);
                        if consecutive_missed_hb >= 2 {
                            warn!(
                                partition = ?key,
                                "JetStream pull stream missed consecutive heartbeats; reconnecting"
                            );
                            break;
                        }
                    }
                    MessagesErrorKind::ConsumerDeleted
                    | MessagesErrorKind::NoResponders
                    | MessagesErrorKind::RequestLimitExceeded => {
                        warn!(
                            partition = ?key,
                            error = %err,
                            "JetStream pull stream terminated; recreating consumer"
                        );
                        need_recreate_consumer = true;
                        break;
                    }
                    _ => {
                        warn!(
                            partition = ?key,
                            error = %err,
                            "JetStream pull stream error; reconnecting"
                        );
                        break;
                    }
                },
                None => break,
            }
        }

        if wait_or_cancel(&cancel, Duration::from_millis(100)).await {
            break;
        }
        if need_recreate_consumer
            && let Ok(recreated) = ensure_consumer(&mt_stream, &key, lease_ttl).await
        {
            consumer = recreated;
        }
    }
}

async fn stop_and_nak_streams(removed: Vec<Arc<PartitionStream>>) {
    if removed.is_empty() {
        return;
    }

    for ps in &removed {
        ps.cancel.cancel();
    }

    for ps in &removed {
        let handle = ps.worker.lock().take();
        if let Some(mut handle) = handle
            && tokio::time::timeout(Duration::from_secs(2), &mut handle)
                .await
                .is_err()
        {
            handle.abort();
        }
    }

    let mut to_nak = Vec::new();
    for ps in &removed {
        let mut rx = ps.rx.lock();
        rx.close();
        while let Ok(msg) = rx.try_recv() {
            to_nak.push(msg);
        }
        ps.expanded.lock().clear();
    }

    if !to_nak.is_empty() {
        let count = to_nak.len();
        for msg in to_nak {
            if let Err(err) = msg.ack_with(AckKind::Nak(None)).await {
                warn!(
                    error = %err,
                    "failed to NAK prefetched JetStream MT message on stream release"
                );
            }
        }
        debug!(
            nacked = count,
            "NAKed prefetched JetStream MT messages on stream release"
        );
    }
}

pub(crate) fn sanitize_nats_token(raw: &str) -> String {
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

/// Computes `LeasedPart::attempts` from JetStream delivery count (`info.delivered` starts at 1)
/// plus any retry-offset header so first delivery is `0` (matching standalone).
pub(crate) fn compute_cluster_attempts(delivered: i64, offset: u32) -> u32 {
    let retries = u32::try_from(delivered.saturating_sub(1).max(0)).unwrap_or(u32::MAX);
    offset.saturating_add(retries)
}

impl MessageLog for ClusterMessageLog {
    async fn append_ingress(&self, env: IngressEnvelope) -> StoreResult<RecordId> {
        if env.parts.is_empty() {
            return Ok(RecordId(
                self.next_record_id.fetch_add(1, Ordering::Relaxed),
            ));
        }

        // Single-part SMS: single JetStream publish is inherently atomic.
        if env.parts.len() == 1 {
            let part = env.parts.into_iter().next().expect("len == 1");
            let safe_cid = sanitize_nats_token(part.cid.as_str());
            let subject = format!("smsg.mt.{safe_cid}.{}", part.priority);

            let mut headers = HeaderMap::new();
            headers.insert(
                NATS_MSG_ID_HEADER,
                format!("{}:{}", part.parent_msg_id, part.part_no),
            );
            headers.insert(SCHEMA_VERSION_HEADER, SCHEMA_VERSION_V1);
            if let Some(ref tp) = part.traceparent {
                headers.insert(TRACEPARENT_HEADER, tp.as_str());
            }

            let payload = ClusterQueuePayload {
                part,
                charge: env.charge,
                dlr_origin: env.dlr_origin,
            };
            let encoded = payload.encode_wire();

            let ack_fut = self
                .jetstream
                .publish_with_headers(subject, headers, Bytes::from(encoded))
                .await
                .map_err(|e| StoreError::Nats(format!("publish ingress MT part: {e}")))?;
            let ack = ack_fut
                .await
                .map_err(|e| StoreError::Nats(format!("await ingress publish ack: {e}")))?;
            self.stats
                .last_sequence
                .fetch_max(ack.sequence, Ordering::AcqRel);
            return Ok(RecordId(ack.sequence));
        }

        // Multipart SMS targeting a single `(cid, priority)` partition (the standard case):
        // publish all segments in ONE atomic JetStream message so partial unbilled SMS segments
        // can NEVER be delivered to handsets if NATS fails mid-submission.
        let first_cid = env.parts[0].cid.clone();
        let first_priority = env.parts[0].priority;
        let same_partition = env
            .parts
            .iter()
            .all(|p| p.cid == first_cid && p.priority == first_priority);

        if same_partition {
            let safe_cid = sanitize_nats_token(first_cid.as_str());
            let subject = format!("smsg.mt.{safe_cid}.{first_priority}");
            let mut headers = HeaderMap::new();
            headers.insert(NATS_MSG_ID_HEADER, format!("{}:all", env.parent_msg_id));
            headers.insert(FORMAT_HEADER, FORMAT_MULTIPART_V1);
            headers.insert(SCHEMA_VERSION_HEADER, SCHEMA_VERSION_V1);
            if let Some(ref tp) = env.parts[0].traceparent {
                headers.insert(TRACEPARENT_HEADER, tp.as_str());
            }

            let parts: Vec<ClusterQueuePayload> = env
                .parts
                .into_iter()
                .map(|part| ClusterQueuePayload {
                    part,
                    charge: env.charge.clone(),
                    dlr_origin: env.dlr_origin.clone(),
                })
                .collect();
            let envelope = ClusterMultipartEnvelope { parts };
            let encoded = envelope.encode_wire();

            let ack_fut = self
                .jetstream
                .publish_with_headers(subject, headers, Bytes::from(encoded))
                .await
                .map_err(|e| StoreError::Nats(format!("publish multipart MT envelope: {e}")))?;
            let ack = ack_fut
                .await
                .map_err(|e| StoreError::Nats(format!("await multipart MT publish ack: {e}")))?;
            self.stats
                .last_sequence
                .fetch_max(ack.sequence, Ordering::AcqRel);
            return Ok(RecordId(ack.sequence));
        }

        // Fallback for synthetic mixed-partition envelopes: pre-serialize all parts first,
        // publish all, await all acks without short-circuiting, and purge any already-committed
        // sequences on error so no partial envelope leaks.
        let mut prepared = Vec::with_capacity(env.parts.len());
        for part in env.parts {
            let safe_cid = sanitize_nats_token(part.cid.as_str());
            let subject = format!("smsg.mt.{safe_cid}.{}", part.priority);

            let mut headers = HeaderMap::new();
            headers.insert(
                NATS_MSG_ID_HEADER,
                format!("{}:{}", part.parent_msg_id, part.part_no),
            );
            headers.insert(SCHEMA_VERSION_HEADER, SCHEMA_VERSION_V1);
            if let Some(ref tp) = part.traceparent {
                headers.insert(TRACEPARENT_HEADER, tp.as_str());
            }

            let payload = ClusterQueuePayload {
                part,
                charge: env.charge.clone(),
                dlr_origin: env.dlr_origin.clone(),
            };
            let encoded = payload.encode_wire();
            prepared.push((subject, headers, Bytes::from(encoded)));
        }

        let mut ack_futs = Vec::with_capacity(prepared.len());
        let mut publish_err: Option<StoreError> = None;
        for (subject, headers, body) in prepared {
            match self
                .jetstream
                .publish_with_headers(subject, headers, body)
                .await
            {
                Ok(ack_fut) => ack_futs.push(ack_fut),
                Err(e) => {
                    publish_err = Some(StoreError::Nats(format!("publish ingress MT part: {e}")));
                    break;
                }
            }
        }

        let results = join_all(
            ack_futs
                .into_iter()
                .map(std::future::IntoFuture::into_future),
        )
        .await;

        let mut committed_seqs = Vec::with_capacity(results.len());
        for res in results {
            match res {
                Ok(ack) => committed_seqs.push(ack.sequence),
                Err(e) => {
                    if publish_err.is_none() {
                        publish_err =
                            Some(StoreError::Nats(format!("await ingress publish ack: {e}")));
                    }
                }
            }
        }

        if let Some(err) = publish_err {
            for seq in committed_seqs {
                if let Err(del_err) = self.mt_stream.delete_message(seq).await {
                    warn!(
                        seq,
                        error = %del_err,
                        "failed to rollback partially published multipart MT sequence"
                    );
                }
            }
            return Err(err);
        }

        let last_seq = committed_seqs
            .last()
            .copied()
            .unwrap_or_else(|| self.next_record_id.fetch_add(1, Ordering::Relaxed));
        self.stats
            .last_sequence
            .fetch_max(last_seq, Ordering::AcqRel);
        Ok(RecordId(last_seq))
    }

    async fn lease(
        &self,
        key: &PartitionKey,
        max: usize,
        lease_ttl: Duration,
    ) -> StoreResult<Vec<LeasedPart>> {
        if max == 0 {
            return Ok(Vec::new());
        }

        let stream = self.get_or_create_stream(key, lease_ttl).await?;
        let mut leased = Vec::with_capacity(max.min(64));

        // 1. Drain any overflow parts already expanded from an atomic multipart envelope.
        {
            let mut expanded = stream.expanded.lock();
            while leased.len() < max {
                match expanded.pop_front() {
                    Some(part) => leased.push(part),
                    None => break,
                }
            }
        }
        if leased.len() >= max {
            return Ok(leased);
        }

        let remaining_cap = max - leased.len();
        let raw_msgs = {
            let mut rx = stream.rx.lock();
            let mut buf = Vec::new();
            while buf.len() < remaining_cap {
                match rx.try_recv() {
                    Ok(msg) => {
                        if buf.is_empty() {
                            buf.reserve(remaining_cap.min(256));
                        }
                        buf.push(msg);
                    }
                    Err(mpsc::error::TryRecvError::Empty)
                    | Err(mpsc::error::TryRecvError::Disconnected) => break,
                }
            }
            buf
        };

        if raw_msgs.is_empty() {
            return Ok(leased);
        }

        let now = Utc::now();
        for msg in raw_msgs {
            // Honor delayed retry timestamp if this single-part retry arrived early.
            if let Some(not_before) = msg
                .headers
                .as_ref()
                .and_then(|h| h.get(NOT_BEFORE_HEADER))
                .and_then(|v| DateTime::parse_from_rfc3339(v.as_str()).ok())
                .map(|dt| dt.with_timezone(&Utc))
                && not_before > now
            {
                let delay = (not_before - now)
                    .to_std()
                    .unwrap_or(Duration::from_millis(100));
                let _ = msg.ack_with(AckKind::Nak(Some(delay))).await;
                continue;
            }

            let base_attempts = msg
                .headers
                .as_ref()
                .and_then(|h| h.get(ATTEMPTS_OFFSET_HEADER))
                .and_then(|v| v.as_str().parse::<u32>().ok())
                .unwrap_or(0);
            let delivered = msg.info().map(|info| info.delivered).unwrap_or(1);
            let attempts = compute_cluster_attempts(delivered, base_attempts);

            if let Err(e) = check_schema_version_header(msg.headers.as_ref(), SCHEMA_VERSION_V1) {
                warn!(partition = ?key, error = %e, "unsupported MT schema version in JetStream; NAKing with delay for newer pod");
                let _ = msg
                    .ack_with(AckKind::Nak(Some(Duration::from_secs(2))))
                    .await;
                continue;
            }

            let is_multipart = msg
                .headers
                .as_ref()
                .and_then(|h| h.get(FORMAT_HEADER))
                .is_some_and(|v| v.as_str() == FORMAT_MULTIPART_V1);

            if is_multipart {
                let mut envelope = match ClusterMultipartEnvelope::decode_wire(&msg.payload) {
                    Ok(env) => env,
                    Err(StoreError::UnsupportedSchemaVersion(e)) => {
                        warn!(partition = ?key, error = %e, "unsupported multipart MT wire version in JetStream; NAKing with delay for newer pod");
                        let _ = msg
                            .ack_with(AckKind::Nak(Some(Duration::from_secs(2))))
                            .await;
                        continue;
                    }
                    Err(e) => {
                        warn!(partition = ?key, error = %e, "corrupt multipart MT envelope in JetStream; terminating");
                        let _ = msg.ack_with(AckKind::Term).await;
                        continue;
                    }
                };
                if envelope.parts.is_empty() {
                    let _ = msg.ack().await;
                    continue;
                }
                let header_tp = msg
                    .headers
                    .as_ref()
                    .and_then(|h| h.get(TRACEPARENT_HEADER))
                    .map(|v| v.as_str().to_owned());
                let tracker = Arc::new(MultipartTracker {
                    msg: Arc::new(msg),
                    remaining: AtomicUsize::new(envelope.parts.len()),
                });

                let mut overflow = Vec::new();
                for mut payload in envelope.parts.drain(..) {
                    if payload.part.traceparent.is_none()
                        && let Some(ref tp) = header_tp
                    {
                        payload.part.traceparent = Some(tp.clone());
                    }
                    let record_id = RecordId(self.next_record_id.fetch_add(1, Ordering::Relaxed));
                    let cid = payload.part.cid.clone();
                    let leased_part = LeasedPart {
                        record_id,
                        part: payload.part.clone(),
                        charge: payload.charge.clone(),
                        dlr_origin: payload.dlr_origin.clone(),
                        attempts,
                        lease_generation: 0,
                    };
                    self.shard(record_id.0).lock().insert(
                        record_id.0,
                        InFlightMessage::Multipart {
                            tracker: Arc::clone(&tracker),
                            payload: Box::new(payload),
                            attempts,
                            partition: key.clone(),
                            cid,
                        },
                    );
                    if leased.len() < max {
                        leased.push(leased_part);
                    } else {
                        overflow.push(leased_part);
                    }
                }
                if !overflow.is_empty() {
                    let mut expanded = stream.expanded.lock();
                    for item in overflow {
                        expanded.push_back(item);
                    }
                }
                continue;
            }

            let mut payload = match ClusterQueuePayload::decode_wire(&msg.payload) {
                Ok(p) => p,
                Err(StoreError::UnsupportedSchemaVersion(e)) => {
                    warn!(partition = ?key, error = %e, "unsupported MT wire version in JetStream; NAKing with delay for newer pod");
                    let _ = msg
                        .ack_with(AckKind::Nak(Some(Duration::from_secs(2))))
                        .await;
                    continue;
                }
                Err(e) => {
                    warn!(partition = ?key, error = %e, "corrupt MT payload in JetStream; terminating");
                    let _ = msg.ack_with(AckKind::Term).await;
                    continue;
                }
            };
            if payload.part.traceparent.is_none()
                && let Some(tp) = msg
                    .headers
                    .as_ref()
                    .and_then(|h| h.get(TRACEPARENT_HEADER))
                    .map(|v| v.as_str().to_owned())
            {
                payload.part.traceparent = Some(tp);
            }

            let record_id = RecordId(self.next_record_id.fetch_add(1, Ordering::Relaxed));
            let cid = payload.part.cid.clone();
            self.shard(record_id.0).lock().insert(
                record_id.0,
                InFlightMessage::Single {
                    msg: Arc::new(msg),
                    partition: key.clone(),
                    cid,
                },
            );

            leased.push(LeasedPart {
                record_id,
                part: payload.part,
                charge: payload.charge,
                dlr_origin: payload.dlr_origin,
                attempts,
                lease_generation: 0,
            });
        }

        Ok(leased)
    }

    async fn extend_lease(&self, record_id: RecordId, _ttl: Duration) -> StoreResult<bool> {
        let msg = self
            .shard(record_id.0)
            .lock()
            .get(&record_id.0)
            .map(InFlightMessage::jetstream_msg);

        let Some(msg) = msg else {
            return Ok(false);
        };

        msg.ack_with(AckKind::Progress)
            .await
            .map_err(|e| StoreError::Nats(format!("extend lease (+WPI): {e}")))?;
        Ok(true)
    }

    async fn settle_egress(&self, disp: EgressDisposition) -> StoreResult<()> {
        let entry = self
            .shard(disp.record_id.0)
            .lock()
            .remove(&disp.record_id.0);
        let Some(entry) = entry else {
            return Ok(());
        };

        match entry {
            InFlightMessage::Single { msg, cid, .. } => match disp.outcome {
                EgressOutcome::Ack { .. } => {
                    msg.ack()
                        .await
                        .map_err(|e| StoreError::Nats(format!("ack MT message: {e}")))?;
                }
                EgressOutcome::RetryAt { due, .. } => {
                    let delay = (due - Utc::now())
                        .to_std()
                        .unwrap_or(Duration::from_millis(100));
                    msg.ack_with(AckKind::Nak(Some(delay)))
                        .await
                        .map_err(|e| StoreError::Nats(format!("nak MT message with delay: {e}")))?;
                }
                EgressOutcome::DeadLetter { reason } => {
                    let safe_cid = sanitize_nats_token(cid.as_str());
                    let dlq_subject = format!("smsg.dlq.{safe_cid}");
                    let mut headers = HeaderMap::new();
                    headers.insert(SCHEMA_VERSION_HEADER, SCHEMA_VERSION_V1);
                    headers.insert("X-Dlq-Reason", reason.as_str());
                    headers.insert("X-Parent-Msg-Id", disp.parent_msg_id.to_string());
                    headers.insert("X-Part-No", disp.part_no.to_string());
                    headers.insert("X-Dlq-At", Utc::now().to_rfc3339());

                    let ack_fut = self
                        .jetstream
                        .publish_with_headers(dlq_subject, headers, msg.payload.clone())
                        .await
                        .map_err(|e| StoreError::Nats(format!("publish DLQ message: {e}")))?;
                    ack_fut
                        .await
                        .map_err(|e| StoreError::Nats(format!("await DLQ publish ack: {e}")))?;

                    msg.ack_with(AckKind::Term).await.map_err(|e| {
                        StoreError::Nats(format!("term dead-lettered MT message: {e}"))
                    })?;
                }
            },
            InFlightMessage::Multipart {
                tracker,
                payload,
                attempts,
                cid,
                ..
            } => {
                match disp.outcome {
                    EgressOutcome::Ack { .. } => {}
                    EgressOutcome::RetryAt { due, .. } => {
                        let safe_cid = sanitize_nats_token(cid.as_str());
                        let subject = format!("smsg.mt.{safe_cid}.{}", payload.part.priority);
                        let mut headers = HeaderMap::new();
                        headers.insert(NATS_MSG_ID_HEADER, format!("retry:{}", Uuid::now_v7()));
                        headers.insert(SCHEMA_VERSION_HEADER, SCHEMA_VERSION_V1);
                        headers.insert(
                            ATTEMPTS_OFFSET_HEADER,
                            attempts.saturating_add(1).to_string(),
                        );
                        headers.insert(NOT_BEFORE_HEADER, due.to_rfc3339());
                        if let Some(ref tp) = payload.part.traceparent {
                            headers.insert(TRACEPARENT_HEADER, tp.as_str());
                        }
                        let encoded = payload.encode_wire();
                        let ack_fut = self
                            .jetstream
                            .publish_with_headers(subject, headers, Bytes::from(encoded))
                            .await
                            .map_err(|e| {
                                StoreError::Nats(format!("publish multipart retry part: {e}"))
                            })?;
                        ack_fut.await.map_err(|e| {
                            StoreError::Nats(format!("await multipart retry publish ack: {e}"))
                        })?;
                    }
                    EgressOutcome::DeadLetter { reason } => {
                        let safe_cid = sanitize_nats_token(cid.as_str());
                        let dlq_subject = format!("smsg.dlq.{safe_cid}");
                        let mut headers = HeaderMap::new();
                        headers.insert(SCHEMA_VERSION_HEADER, SCHEMA_VERSION_V1);
                        headers.insert("X-Dlq-Reason", reason.as_str());
                        headers.insert("X-Parent-Msg-Id", disp.parent_msg_id.to_string());
                        headers.insert("X-Part-No", disp.part_no.to_string());
                        headers.insert("X-Dlq-At", Utc::now().to_rfc3339());
                        let encoded = payload.encode_wire();
                        let ack_fut = self
                            .jetstream
                            .publish_with_headers(dlq_subject, headers, Bytes::from(encoded))
                            .await
                            .map_err(|e| {
                                StoreError::Nats(format!("publish multipart DLQ part: {e}"))
                            })?;
                        ack_fut.await.map_err(|e| {
                            StoreError::Nats(format!("await multipart DLQ publish ack: {e}"))
                        })?;
                    }
                }
                if tracker.remaining.fetch_sub(1, Ordering::AcqRel) == 1 {
                    tracker
                        .msg
                        .ack()
                        .await
                        .map_err(|e| StoreError::Nats(format!("ack multipart MT envelope: {e}")))?;
                }
            }
        }

        Ok(())
    }

    fn pending_count(&self, key: &PartitionKey) -> usize {
        let local_in_flight: usize = self
            .in_flight
            .iter()
            .map(|shard| {
                shard
                    .0
                    .lock()
                    .values()
                    .filter(|entry| entry.partition() == key)
                    .count()
            })
            .sum();

        let safe_cid = sanitize_nats_token(key.cid.as_str());
        let subject = format!("smsg.mt.{safe_cid}.{}", key.priority);
        let cached_js = self
            .stats
            .subject_pending
            .read()
            .get(&subject)
            .copied()
            .unwrap_or(0);

        local_in_flight.max(cached_js)
    }

    async fn release_connector(&self, cid: &Cid) {
        let removed: Vec<Arc<PartitionStream>> = {
            let _init_guard = self.stream_init_lock.lock().await;
            let mut map = self.streams.write();
            let keys: Vec<PartitionKey> = map.keys().filter(|k| &k.cid == cid).cloned().collect();
            keys.into_iter().filter_map(|k| map.remove(&k)).collect()
        };
        stop_and_nak_streams(removed).await;
    }

    fn arrival_signal(&self, cid: &Cid) -> Option<ArrivalSignal> {
        Some(self.get_or_create_arrival_signal(cid))
    }

    async fn list_dlq(&self, cid: Option<&Cid>, limit: usize) -> StoreResult<Vec<DlqEntry>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let info = self
            .dlq_stream
            .get_info()
            .await
            .map_err(|e| StoreError::Nats(format!("get {DLQ_STREAM_NAME} info: {e}")))?;
        if info.state.messages == 0 {
            return Ok(Vec::new());
        }

        let filter_subject = match cid {
            Some(c) => format!("smsg.dlq.{}", sanitize_nats_token(c.as_str())),
            None => "smsg.dlq.>".to_string(),
        };

        let consumer = self
            .dlq_stream
            .create_consumer(pull::OrderedConfig {
                filter_subject,
                ..Default::default()
            })
            .await
            .map_err(|e| StoreError::Nats(format!("create DLQ ordered consumer: {e}")))?;

        let c_info = consumer
            .get_info()
            .await
            .map_err(|e| StoreError::Nats(format!("get DLQ consumer info: {e}")))?;
        if c_info.num_pending == 0 {
            return Ok(Vec::new());
        }

        let mut messages = consumer
            .messages()
            .await
            .map_err(|e| StoreError::Nats(format!("open DLQ ordered stream: {e}")))?;

        let mut out = Vec::with_capacity(limit.min(c_info.num_pending as usize));
        while out.len() < limit {
            let item = match tokio::time::timeout(DLQ_NEXT_MSG_TIMEOUT, messages.next()).await {
                Ok(Some(item)) => item,
                Ok(None) | Err(_) => break,
            };
            let msg = item.map_err(|e| StoreError::Nats(format!("read DLQ message: {e}")))?;

            let msg_info = msg
                .info()
                .map_err(|e| StoreError::Nats(format!("parse DLQ message info: {e}")))?;
            let seq = msg_info.stream_sequence;
            let published = msg_info.published;
            let reached_end = msg_info.pending == 0;

            if let Err(e) = check_schema_version_header(msg.headers.as_ref(), SCHEMA_VERSION_V1) {
                warn!(seq, error = %e, "skipping DLQ payload with unsupported schema version");
                if reached_end {
                    break;
                }
                continue;
            }

            let payload = match ClusterQueuePayload::decode_wire(&msg.payload) {
                Ok(p) => p,
                Err(e) => {
                    warn!(seq, error = %e, "skipping corrupt DLQ payload in JetStream");
                    if reached_end {
                        break;
                    }
                    continue;
                }
            };
            if cid.is_some_and(|c| c != &payload.part.cid) {
                if reached_end {
                    break;
                }
                continue;
            }

            let reason = msg
                .headers
                .as_ref()
                .and_then(|h| h.get("X-Dlq-Reason"))
                .map(|v| v.as_str().to_owned())
                .unwrap_or_default();
            let dead_lettered_at = msg
                .headers
                .as_ref()
                .and_then(|h| h.get("X-Dlq-At"))
                .and_then(|v| DateTime::parse_from_rfc3339(v.as_str()).ok())
                .map(|dt| dt.with_timezone(&Utc))
                .or_else(|| {
                    DateTime::<Utc>::from_timestamp(
                        published.unix_timestamp(),
                        published.nanosecond(),
                    )
                })
                .unwrap_or_else(Utc::now);
            let uid = payload
                .charge
                .as_ref()
                .map(|c| c.uid.clone())
                .unwrap_or_else(|| Uid::new_unchecked("unknown"));

            out.push(DlqEntry {
                id: seq.to_string(),
                cid: payload.part.cid,
                parent_msg_id: payload.part.parent_msg_id,
                part_no: u16::from(payload.part.part_no),
                total_parts: u16::from(payload.part.total_parts),
                uid,
                source_addr: payload.part.source_addr,
                destination_addr: payload.part.destination_addr,
                priority: payload.part.priority,
                reason,
                dead_lettered_at,
            });

            if reached_end {
                break;
            }
        }

        Ok(out)
    }

    async fn peek_dlq(&self, id: &str) -> StoreResult<Option<DlqReplayMeta>> {
        Ok(self
            .load_dlq_payload(id, "peek")
            .await?
            .map(|(_seq, payload)| extract_dlq_replay_meta(&payload)))
    }

    async fn replay_dlq_with_options(&self, id: &str, opts: ReplayDlqOptions) -> StoreResult<bool> {
        let Some((seq, mut payload)) = self.load_dlq_payload(id, "replay").await? else {
            return Ok(false);
        };

        let (subject, headers, re_encoded) = prepare_cluster_dlq_replay(seq, &mut payload, opts);

        let ack_fut = self
            .jetstream
            .publish_with_headers(subject, headers, Bytes::from(re_encoded))
            .await
            .map_err(|e| StoreError::Nats(format!("publish replayed DLQ seq {seq}: {e}")))?;
        let ack = ack_fut
            .await
            .map_err(|e| StoreError::Nats(format!("await replay publish ack seq {seq}: {e}")))?;
        self.stats
            .last_sequence
            .fetch_max(ack.sequence, Ordering::AcqRel);

        if ack.duplicate {
            let _ = self.dlq_stream.delete_message(seq).await;
            return Ok(false);
        }

        map_dlq_delete_result(seq, self.dlq_stream.delete_message(seq).await)
    }

    async fn purge_dlq(&self, cid: Option<&Cid>) -> StoreResult<u64> {
        let res = match cid {
            Some(c) => {
                let filter = format!("smsg.dlq.{}", sanitize_nats_token(c.as_str()));
                self.dlq_stream
                    .purge()
                    .filter(filter)
                    .await
                    .map_err(|e| StoreError::Nats(format!("purge DLQ for {c}: {e}")))?
            }
            None => self
                .dlq_stream
                .purge()
                .await
                .map_err(|e| StoreError::Nats(format!("purge DLQ: {e}")))?,
        };
        Ok(res.purged)
    }
}

pub(crate) fn extract_dlq_replay_meta(payload: &ClusterQueuePayload) -> DlqReplayMeta {
    DlqReplayMeta {
        cid: payload.part.cid.clone(),
        part_no: payload.part.part_no,
        charge: payload.charge.clone(),
    }
}

pub(crate) fn prepare_cluster_dlq_replay(
    seq: u64,
    payload: &mut ClusterQueuePayload,
    opts: ReplayDlqOptions,
) -> (String, HeaderMap, Vec<u8>) {
    // Capture immutable parent_msg_id before overwriting so Nats-Msg-Id deduplicates concurrent
    // replays of the same DLQ entry even when each caller mints a fresh parent_msg_id.
    let orig_parent_msg_id = payload.part.parent_msg_id;

    // Refresh `created_at` and shift `expires_at` so age/validity-expired messages
    // do not immediately re-dead-letter when replayed.
    refresh_replayed_part_timestamps(&mut payload.part);

    if let Some(new_id) = opts.new_parent_msg_id {
        payload.part.parent_msg_id = new_id;
    }
    if let Some(override_charge) = opts.charge {
        payload.charge = override_charge;
    }

    let re_encoded = payload.encode_wire();

    let safe_cid = sanitize_nats_token(payload.part.cid.as_str());
    let subject = format!("smsg.mt.{safe_cid}.{}", payload.part.priority);
    let mut headers = HeaderMap::new();
    headers.insert(SCHEMA_VERSION_HEADER, SCHEMA_VERSION_V1);
    headers.insert(
        NATS_MSG_ID_HEADER,
        format!("replay:{seq}:{orig_parent_msg_id}:{}", payload.part.part_no),
    );
    if let Some(ref tp) = payload.part.traceparent {
        headers.insert(TRACEPARENT_HEADER, tp.as_str());
    }

    (subject, headers, re_encoded)
}

pub(crate) fn is_no_message_found_delete_error(err: &stream::DeleteMessageError) -> bool {
    matches!(
        err.kind(),
        stream::DeleteMessageErrorKind::JetStream(js_err)
            if js_err.error_code() == jetstream::ErrorCode::NO_MESSAGE_FOUND
    )
}

pub(crate) fn map_dlq_delete_result(
    seq: u64,
    res: Result<bool, stream::DeleteMessageError>,
) -> StoreResult<bool> {
    match res {
        Ok(_) => Ok(true),
        Err(err) if is_no_message_found_delete_error(&err) => Ok(true),
        Err(err) => Err(StoreError::Nats(format!(
            "delete replayed DLQ seq {seq}: {err}"
        ))),
    }
}
