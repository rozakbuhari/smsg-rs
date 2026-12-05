use crate::error::{StoreError, StoreResult};
use crate::traits::{
    ChargeToken, DlrOrigin, EgressDisposition, EgressOutcome, IngressEnvelope, LeasedPart,
    MessageLog, MtPart, PartitionKey, RecordId,
};
use async_nats::HeaderMap;
use async_nats::jetstream::consumer::{AckPolicy, PullConsumer, pull};
use async_nats::jetstream::stream::{self, RetentionPolicy, StorageType};
use async_nats::jetstream::{self, AckKind};
use bytes::Bytes;
use chrono::Utc;
use futures_util::StreamExt;
use futures_util::future::try_join_all;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use smsg_core::Cid;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::RwLock as AsyncRwLock;
use tracing::warn;

const MT_STREAM_NAME: &str = "SMSG_MT";
const DLQ_STREAM_NAME: &str = "SMSG_DLQ";
const DUPLICATE_WINDOW: Duration = Duration::from_secs(120);
const FETCH_EXPIRY: Duration = Duration::from_millis(20);
const MAX_ACK_PENDING: i64 = 262_144;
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

/// Distributed `MessageLog` backed by NATS JetStream `WorkQueue` (`SMSG_MT`) and DLQ (`SMSG_DLQ`).
pub struct ClusterMessageLog {
    jetstream: jetstream::Context,
    mt_stream: stream::Stream,
    consumers: AsyncRwLock<HashMap<PartitionKey, PullConsumer>>,
    in_flight: Mutex<HashMap<u64, InFlightMessage>>,
    next_record_id: AtomicU64,
}

impl ClusterMessageLog {
    /// Ensures the `SMSG_MT` (WorkQueue) and `SMSG_DLQ` JetStream streams exist.
    pub async fn new(jetstream: jetstream::Context, stream_replicas: usize) -> StoreResult<Self> {
        let replicas = stream_replicas.max(1);

        let mt_stream = jetstream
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

        jetstream
            .get_or_create_stream(stream::Config {
                name: DLQ_STREAM_NAME.to_string(),
                subjects: vec!["smsg.dlq.>".to_string()],
                storage: StorageType::File,
                num_replicas: replicas,
                ..Default::default()
            })
            .await
            .map_err(|e| StoreError::Nats(format!("ensure {DLQ_STREAM_NAME} stream: {e}")))?;

        Ok(Self {
            jetstream,
            mt_stream,
            consumers: AsyncRwLock::new(HashMap::new()),
            in_flight: Mutex::new(HashMap::new()),
            next_record_id: AtomicU64::new(1),
        })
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

        let safe_cid = sanitize_nats_token(key.cid.as_str());
        let consumer_name = format!("mt_{safe_cid}_p{}", key.priority);
        let filter_subject = format!("smsg.mt.{safe_cid}.{}", key.priority);

        let consumer = self
            .mt_stream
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
                    max_waiting: 4096,
                    ..Default::default()
                },
            )
            .await
            .map_err(|e| StoreError::Nats(format!("ensure consumer {consumer_name}: {e}")))?;

        map.insert(key.clone(), consumer.clone());
        Ok(consumer)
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

        let consumer = self.get_or_create_consumer(key, lease_ttl).await?;
        let mut messages = consumer
            .fetch()
            .max_messages(max)
            .expires(FETCH_EXPIRY)
            .messages()
            .await
            .map_err(|e| StoreError::Nats(format!("fetch partition {:?}: {e}", key)))?;

        let mut leased = Vec::with_capacity(max);
        while let Some(msg_res) = messages.next().await {
            let msg = match msg_res {
                Ok(m) => m,
                Err(e) => {
                    warn!(partition = ?key, error = %e, "jetstream fetch item error");
                    break;
                }
            };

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
            self.in_flight.lock().insert(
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
            .in_flight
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
        let entry = self.in_flight.lock().remove(&disp.record_id.0);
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
            .lock()
            .values()
            .filter(|entry| &entry.partition == key)
            .count()
    }
}
