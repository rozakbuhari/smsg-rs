use crate::error::{StoreError, StoreResult};
use crate::traits::{
    ArrivalSignal, ChargeToken, DlrOrigin, EgressDisposition, EgressOutcome, IngressEnvelope,
    LeasedPart, MessageLog, MtPart, PartitionKey, RecordId,
};
use async_nats::HeaderMap;
use async_nats::jetstream::consumer::pull::MessagesErrorKind;
use async_nats::jetstream::consumer::{AckPolicy, PullConsumer, pull};
use async_nats::jetstream::stream::{self, RetentionPolicy, StorageType};
use async_nats::jetstream::{self, AckKind};
use bytes::Bytes;
use chrono::Utc;
use futures_util::future::try_join_all;
use futures_util::{FutureExt, StreamExt};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use smsg_core::Cid;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::{Mutex as AsyncMutex, RwLock as AsyncRwLock, mpsc};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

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

/// Bincode-serialized JetStream message payload for each MT part.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterQueuePayload {
    pub part: MtPart,
    pub charge: Option<ChargeToken>,
    pub dlr_origin: Option<DlrOrigin>,
}

struct InFlightMessage {
    msg: Arc<jetstream::Message>,
    partition: PartitionKey,
    cid: Cid,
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
    cancel: CancellationToken,
    worker: Mutex<Option<JoinHandle<()>>>,
}

/// Distributed `MessageLog` backed by NATS JetStream `WorkQueue` (`SMSG_MT`) and DLQ (`SMSG_DLQ`).
pub struct ClusterMessageLog {
    jetstream: jetstream::Context,
    mt_stream: stream::Stream,
    consumers: AsyncRwLock<HashMap<PartitionKey, PullConsumer>>,
    streams: RwLock<HashMap<PartitionKey, Arc<PartitionStream>>>,
    stream_init_lock: AsyncMutex<()>,
    arrival_signals: RwLock<HashMap<Cid, ArrivalSignal>>,
    in_flight: Box<[InFlightShard; IN_FLIGHT_SHARDS]>,
    next_record_id: AtomicU64,
}

impl ClusterMessageLog {
    /// Ensures the `SMSG_MT` (WorkQueue) and `SMSG_DLQ` JetStream streams exist using a
    /// single JetStream context for both ingress publishes and egress pull streams.
    pub async fn new(jetstream: jetstream::Context, stream_replicas: usize) -> StoreResult<Self> {
        Self::new_with_egress(jetstream.clone(), jetstream, stream_replicas).await
    }

    /// Ensures the `SMSG_MT` (WorkQueue) and `SMSG_DLQ` JetStream streams exist, using
    /// `ingress_jetstream` for ingress/DLQ publishes and a dedicated `egress_jetstream`
    /// connection for pull streams and explicit ACKs to eliminate TCP head-of-line blocking
    /// under simultaneous high-rate ingress and egress.
    pub async fn new_with_egress(
        ingress_jetstream: jetstream::Context,
        egress_jetstream: jetstream::Context,
        stream_replicas: usize,
    ) -> StoreResult<Self> {
        let replicas = stream_replicas.max(1);

        let mt_stream = egress_jetstream
            .get_or_create_stream(stream::Config {
                name: MT_STREAM_NAME.to_string(),
                subjects: vec!["smsg.mt.>".to_string()],
                retention: RetentionPolicy::WorkQueue,
                storage: StorageType::File,
                num_replicas: replicas,
                duplicate_window: DUPLICATE_WINDOW,
                ..Default::default()
            })
            .await
            .map_err(|e| StoreError::Nats(format!("ensure {MT_STREAM_NAME} stream: {e}")))?;

        ingress_jetstream
            .get_or_create_stream(stream::Config {
                name: DLQ_STREAM_NAME.to_string(),
                subjects: vec!["smsg.dlq.>".to_string()],
                storage: StorageType::File,
                num_replicas: replicas,
                ..Default::default()
            })
            .await
            .map_err(|e| StoreError::Nats(format!("ensure {DLQ_STREAM_NAME} stream: {e}")))?;

        let in_flight = Box::new(std::array::from_fn(|_| InFlightShard::new()));

        Ok(Self {
            jetstream: ingress_jetstream,
            mt_stream,
            consumers: AsyncRwLock::new(HashMap::new()),
            streams: RwLock::new(HashMap::new()),
            stream_init_lock: AsyncMutex::new(()),
            arrival_signals: RwLock::new(HashMap::new()),
            in_flight,
            next_record_id: AtomicU64::new(1),
        })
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
            cancel,
            worker: Mutex::new(Some(worker)),
        });
        self.streams.write().insert(key.clone(), ps.clone());
        Ok(ps)
    }

    /// Cancels all active partition pull streams and immediately NAKs any prefetched-but-unleased
    /// messages still buffered locally so surviving nodes can take over without waiting for `ack_wait`.
    pub async fn shutdown(&self) {
        let removed: Vec<Arc<PartitionStream>> = {
            let _init_guard = self.stream_init_lock.lock().await;
            self.streams.write().drain().map(|(_, ps)| ps).collect()
        };
        stop_and_nak_streams(removed).await;
    }

    /// Synchronously cancels and aborts all active partition pull streams without awaiting NAKs.
    /// Used on abrupt `Drop` so no orphaned pull tasks keep draining the shared `WorkQueue` consumer.
    pub fn abort_streams_sync(&self) {
        let removed: Vec<Arc<PartitionStream>> =
            self.streams.write().drain().map(|(_, ps)| ps).collect();
        for ps in removed {
            ps.cancel.cancel();
            if let Some(handle) = ps.worker.lock().take() {
                handle.abort();
            }
            ps.rx.lock().close();
        }
    }
}

impl Drop for ClusterMessageLog {
    fn drop(&mut self) {
        self.abort_streams_sync();
    }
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

impl MessageLog for ClusterMessageLog {
    async fn append_ingress(&self, env: IngressEnvelope) -> StoreResult<RecordId> {
        if env.parts.is_empty() {
            return Ok(RecordId(
                self.next_record_id.fetch_add(1, Ordering::Relaxed),
            ));
        }

        let mut ack_futs = Vec::with_capacity(env.parts.len());
        for part in env.parts {
            let safe_cid = sanitize_nats_token(part.cid.as_str());
            let subject = format!("smsg.mt.{safe_cid}.{}", part.priority);

            let mut headers = HeaderMap::new();
            headers.insert(
                NATS_MSG_ID_HEADER,
                format!("{}:{}", part.parent_msg_id, part.part_no),
            );

            let payload = ClusterQueuePayload {
                part,
                charge: env.charge.clone(),
                dlr_origin: env.dlr_origin.clone(),
            };
            let encoded =
                bincode::serialize(&payload).map_err(|e| StoreError::Codec(e.to_string()))?;

            let ack_fut = self
                .jetstream
                .publish_with_headers(subject, headers, Bytes::from(encoded))
                .await
                .map_err(|e| StoreError::Nats(format!("publish ingress MT part: {e}")))?;
            ack_futs.push(ack_fut);
        }

        let acks = try_join_all(
            ack_futs
                .into_iter()
                .map(std::future::IntoFuture::into_future),
        )
        .await
        .map_err(|e| StoreError::Nats(format!("await ingress publish ack: {e}")))?;

        let last_seq = acks
            .last()
            .map(|ack| ack.sequence)
            .unwrap_or_else(|| self.next_record_id.fetch_add(1, Ordering::Relaxed));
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

        let raw_msgs = {
            let mut rx = stream.rx.lock();
            let mut buf = Vec::new();
            while buf.len() < max {
                match rx.try_recv() {
                    Ok(msg) => {
                        if buf.is_empty() {
                            buf.reserve(max.min(256));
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
            return Ok(Vec::new());
        }

        let mut leased = Vec::with_capacity(raw_msgs.len());
        for msg in raw_msgs {
            let payload: ClusterQueuePayload = match bincode::deserialize(&msg.payload) {
                Ok(p) => p,
                Err(e) => {
                    warn!(partition = ?key, error = %e, "corrupt MT payload in JetStream; terminating");
                    let _ = msg.ack_with(AckKind::Term).await;
                    continue;
                }
            };

            let attempts = msg
                .info()
                .map(|info| u32::try_from(info.delivered).unwrap_or(u32::MAX))
                .unwrap_or(1);

            let record_id = RecordId(self.next_record_id.fetch_add(1, Ordering::Relaxed));
            let cid = payload.part.cid.clone();
            self.shard(record_id.0).lock().insert(
                record_id.0,
                InFlightMessage {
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
            });
        }

        Ok(leased)
    }

    async fn extend_lease(&self, record_id: RecordId, _ttl: Duration) -> StoreResult<bool> {
        let msg = self
            .shard(record_id.0)
            .lock()
            .get(&record_id.0)
            .map(|entry| Arc::clone(&entry.msg));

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

        match disp.outcome {
            EgressOutcome::Ack { .. } => {
                entry
                    .msg
                    .ack()
                    .await
                    .map_err(|e| StoreError::Nats(format!("ack MT message: {e}")))?;
            }
            EgressOutcome::RetryAt { due, .. } => {
                let delay = (due - Utc::now())
                    .to_std()
                    .unwrap_or(Duration::from_millis(100));
                entry
                    .msg
                    .ack_with(AckKind::Nak(Some(delay)))
                    .await
                    .map_err(|e| StoreError::Nats(format!("nak MT message with delay: {e}")))?;
            }
            EgressOutcome::DeadLetter { reason } => {
                let safe_cid = sanitize_nats_token(entry.cid.as_str());
                let dlq_subject = format!("smsg.dlq.{safe_cid}");
                let mut headers = HeaderMap::new();
                headers.insert("X-Dlq-Reason", reason.as_str());
                headers.insert("X-Parent-Msg-Id", disp.parent_msg_id.to_string());
                headers.insert("X-Part-No", disp.part_no.to_string());

                let ack_fut = self
                    .jetstream
                    .publish_with_headers(dlq_subject, headers, entry.msg.payload.clone())
                    .await
                    .map_err(|e| StoreError::Nats(format!("publish DLQ message: {e}")))?;
                ack_fut
                    .await
                    .map_err(|e| StoreError::Nats(format!("await DLQ publish ack: {e}")))?;

                entry
                    .msg
                    .ack_with(AckKind::Term)
                    .await
                    .map_err(|e| StoreError::Nats(format!("term dead-lettered MT message: {e}")))?;
            }
        }

        Ok(())
    }

    fn pending_count(&self, key: &PartitionKey) -> usize {
        self.in_flight
            .iter()
            .map(|shard| {
                shard
                    .0
                    .lock()
                    .values()
                    .filter(|entry| &entry.partition == key)
                    .count()
            })
            .sum()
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
}
