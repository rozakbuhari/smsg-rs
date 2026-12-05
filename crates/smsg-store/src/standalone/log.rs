use crate::error::{StoreError, StoreResult};
use crate::traits::{
    BillingEvent, ChargeToken, DlqEntry, DlrOrigin, EgressDisposition, EgressOutcome,
    IngressEnvelope, LeasedPart, MessageLog, MtPart, PartitionKey, QuotaOp, RecordId,
};
use chrono::{DateTime, Utc};
use compact_str::CompactString;
use fjall::{Database, Keyspace, KeyspaceCreateOptions, PersistMode};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use smallvec::smallvec;
use smsg_core::{Cid, Money, Uid};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::future::poll_fn;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::{Mutex as AsyncMutex, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_util::time::DelayQueue;
use tracing::{debug, error, warn};
use uuid::Uuid;

const WAL_SEG_PREFIX: &str = "wal_seg_";
const DLQ_KEYSPACE: &str = "dlq";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredDlqRecord {
    entry: DlqEntry,
    part: MtPart,
    charge: Option<ChargeToken>,
    dlr_origin: Option<DlrOrigin>,
}

/// Configuration for the zero-tombstone rotating `fjall` WAL.
#[derive(Debug, Clone)]
pub struct WalConfig {
    /// Hard memory cap for fjall's block cache (default: 256 MiB).
    pub cache_size_bytes: u64,
    /// Rotate to a new `wal_seg_<n>` keyspace after this many bytes (default: 64 MiB).
    pub segment_max_bytes: u64,
    /// Rotate to a new `wal_seg_<n>` keyspace after this many WAL entries (default: 50,000).
    pub segment_max_entries: usize,
    /// Maximum commands drained into a single group-commit batch (default: 4096, 0 µs linger).
    pub group_commit_max_msgs: usize,
    /// Bounded MPSC channel capacity feeding the group-commit flusher (default: 16,384).
    pub channel_capacity: usize,
    /// Durability mode passed to `db.persist(...)` (default: `PersistMode::SyncData`).
    pub sync_mode: PersistMode,
}

impl Default for WalConfig {
    fn default() -> Self {
        Self {
            cache_size_bytes: 256 * 1024 * 1024,
            segment_max_bytes: 64 * 1024 * 1024,
            segment_max_entries: 50_000,
            group_commit_max_msgs: 4096,
            channel_capacity: 16_384,
            sync_mode: PersistMode::SyncData,
        }
    }
}

/// Summary of state recovered from active `wal_seg_*` keyspaces on startup.
#[derive(Debug, Default, Clone)]
pub struct RecoveryReport {
    pub recovered_pending: usize,
    pub recovered_retries: usize,
    pub dropped_empty_segments: usize,
    pub last_wal_seq: u64,
    pub uncheckpointed_billing: Vec<BillingEvent>,
    pub uncheckpointed_early_charges: Vec<(u64, ChargeToken)>,
    pub uncheckpointed_quota_ops: Vec<(u64, Uid, QuotaOp)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum TerminalOutcome {
    Ack {
        smsc_msg_id: Option<CompactString>,
        status: u32,
    },
    DeadLetter {
        reason: CompactString,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum WalEntry {
    Ingress {
        base_record_id: u64,
        env: Box<IngressEnvelope>,
    },
    Retry {
        record_id: u64,
        due: DateTime<Utc>,
        reason: CompactString,
        attempts: u32,
    },
    Terminal {
        record_id: u64,
        parent_msg_id: Uuid,
        part_no: u8,
        outcome: TerminalOutcome,
        settle_late_bill: Option<(Uid, Money)>,
    },
    QuotaOp {
        uid: Uid,
        op: QuotaOp,
    },
}

struct SegmentState {
    id: u64,
    keyspace: Keyspace,
    live_entries: AtomicUsize,
    entry_count: AtomicUsize,
    byte_count: AtomicU64,
    sealed: AtomicBool,
    max_billing_seq: AtomicU64,
}

impl SegmentState {
    fn new(id: u64, keyspace: Keyspace) -> Self {
        Self {
            id,
            keyspace,
            live_entries: AtomicUsize::new(0),
            entry_count: AtomicUsize::new(0),
            byte_count: AtomicU64::new(0),
            sealed: AtomicBool::new(false),
            max_billing_seq: AtomicU64::new(0),
        }
    }

    fn record_billing_seq(&self, seq: u64) {
        self.max_billing_seq.fetch_max(seq, Ordering::AcqRel);
    }
}

struct InFlightEntry {
    part: LeasedPart,
    generation: u64,
}

enum DelayedWork {
    Retry { part: Box<LeasedPart> },
    LeaseExpiry { record_id: u64, generation: u64 },
}

struct DelayScheduleMsg {
    delay: Duration,
    work: DelayedWork,
}

enum WalCommand {
    Ingress {
        env: Box<IngressEnvelope>,
        reply: oneshot::Sender<StoreResult<RecordId>>,
    },
    Settle {
        disp: EgressDisposition,
        retry_part: Option<Box<LeasedPart>>,
        dlq_part: Option<Box<LeasedPart>>,
        reply: oneshot::Sender<StoreResult<()>>,
    },
    QuotaOp {
        uid: Uid,
        op: QuotaOp,
        reply: oneshot::Sender<StoreResult<u64>>,
    },
    Flush {
        reply: oneshot::Sender<StoreResult<()>>,
    },
}

struct SharedState {
    db: Database,
    dlq: Keyspace,
    dlq_op_lock: AsyncMutex<()>,
    config: WalConfig,
    /// Next WAL sequence number (key in `wal_seg_*`).
    next_wal_seq: AtomicU64,
    /// Next monotonic `RecordId` assigned to MT parts.
    next_record_id: AtomicU64,
    /// Highest WAL sequence checkpointed to SQLite (segments with billing_seq > this are retained).
    checkpoint_seq: AtomicU64,
    /// Monotonic lease generation counter for O(1) lease extension invalidation.
    next_lease_gen: AtomicU64,
    /// All active (non-dropped) WAL segments keyed by segment ID.
    segments: Mutex<BTreeMap<u64, Arc<SegmentState>>>,
    /// Current writable segment ID.
    active_seg_id: AtomicU64,
    /// Maps each live `RecordId` to the segment ID that holds its `Ingress` record.
    record_to_segment: Mutex<HashMap<u64, u64>>,
    /// Ready-to-lease in-memory partition queues.
    queues: Mutex<HashMap<PartitionKey, VecDeque<LeasedPart>>>,
    /// Currently leased parts awaiting egress disposition or lease expiry.
    in_flight: Mutex<HashMap<u64, InFlightEntry>>,
    /// Channel to schedule delayed retries and lease expirations.
    delay_tx: mpsc::UnboundedSender<DelayScheduleMsg>,
}

impl SharedState {
    fn enqueue_ready(&self, part: LeasedPart) {
        let key = PartitionKey::new(part.part.cid.clone(), part.part.priority);
        self.queues.lock().entry(key).or_default().push_back(part);
    }

    fn enqueue_front(&self, part: LeasedPart) {
        let key = PartitionKey::new(part.part.cid.clone(), part.part.priority);
        self.queues.lock().entry(key).or_default().push_front(part);
    }

    fn try_reap_segments(&self) -> usize {
        let cp = self.checkpoint_seq.load(Ordering::Acquire);
        let to_drop: Vec<(u64, Arc<SegmentState>)> = {
            let mut segs = self.segments.lock();
            let active_id = self.active_seg_id.load(Ordering::Acquire);
            let eligible_ids: Vec<u64> = segs
                .iter()
                .filter(|&(&id, seg)| {
                    id != active_id
                        && seg.sealed.load(Ordering::Acquire)
                        && seg.live_entries.load(Ordering::Acquire) == 0
                        && seg.max_billing_seq.load(Ordering::Acquire) <= cp
                })
                .map(|(&id, _)| id)
                .collect();

            eligible_ids
                .into_iter()
                .filter_map(|id| segs.remove(&id).map(|seg| (id, seg)))
                .collect()
        };

        let mut dropped = 0;
        for (id, seg) in to_drop {
            match self.db.delete_keyspace(seg.keyspace.clone()) {
                Ok(()) => {
                    debug!(segment_id = id, "dropped completed WAL segment keyspace");
                    dropped += 1;
                }
                Err(err) => {
                    warn!(segment_id = id, error = %err, "failed to drop completed WAL segment");
                }
            }
        }
        dropped
    }

    fn rotate_if_needed(&self) -> StoreResult<Arc<SegmentState>> {
        let active_id = self.active_seg_id.load(Ordering::Acquire);
        let current = {
            let segs = self.segments.lock();
            segs.get(&active_id)
                .cloned()
                .ok_or_else(|| StoreError::Internal("active WAL segment missing".into()))?
        };

        let entries = current.entry_count.load(Ordering::Relaxed);
        let bytes = current.byte_count.load(Ordering::Relaxed);
        if entries < self.config.segment_max_entries && bytes < self.config.segment_max_bytes {
            return Ok(current);
        }

        let new_id = active_id + 1;
        let ks_name = format!("{WAL_SEG_PREFIX}{new_id:020}");
        let new_ks = self.db.keyspace(&ks_name, KeyspaceCreateOptions::default)?;
        let new_seg = Arc::new(SegmentState::new(new_id, new_ks));

        current.sealed.store(true, Ordering::Release);
        {
            let mut segs = self.segments.lock();
            segs.insert(new_id, new_seg.clone());
        }
        self.active_seg_id.store(new_id, Ordering::Release);

        // Immediately drop the newly sealed segment if it has zero live entries.
        self.try_reap_segments();

        Ok(new_seg)
    }
}

/// Zero-tombstone rotating `fjall` WAL with dual-buffer ping-pong group commit.
pub struct StandaloneMessageLog {
    shared: Arc<SharedState>,
    cmd_tx: Mutex<Option<mpsc::Sender<WalCommand>>>,
    flusher_handle: Mutex<Option<JoinHandle<()>>>,
    delay_handle: Mutex<Option<JoinHandle<()>>>,
}

impl StandaloneMessageLog {
    /// Opens a standalone `fjall` database at `path` and replays active `wal_seg_*` keyspaces.
    pub fn open(
        path: impl AsRef<Path>,
        config: WalConfig,
        checkpoint_wal_seq: u64,
    ) -> StoreResult<(Self, RecoveryReport)> {
        let db = Database::builder(path)
            .cache_size(config.cache_size_bytes)
            .manual_journal_persist(true)
            .open()?;
        Self::open_with_db(db, config, checkpoint_wal_seq)
    }

    /// Opens the rotating WAL on an existing `fjall::Database` instance.
    pub fn open_with_db(
        db: Database,
        config: WalConfig,
        checkpoint_wal_seq: u64,
    ) -> StoreResult<(Self, RecoveryReport)> {
        let mut seg_ids: Vec<(u64, String)> = db
            .list_keyspace_names()
            .into_iter()
            .filter_map(|name| {
                let s: &str = name.as_ref();
                let suffix = s.strip_prefix(WAL_SEG_PREFIX)?;
                let id = suffix.parse::<u64>().ok()?;
                Some((id, s.to_owned()))
            })
            .collect();
        seg_ids.sort_by_key(|(id, _)| *id);

        let mut report = RecoveryReport::default();
        let mut segments_map: BTreeMap<u64, Arc<SegmentState>> = BTreeMap::new();
        let mut pending: BTreeMap<u64, (u64, LeasedPart, Option<DateTime<Utc>>)> = BTreeMap::new();
        let mut max_wal_seq: u64 = 0;
        let mut max_record_id: u64 = 0;

        for (seg_id, ks_name) in &seg_ids {
            let ks = db.keyspace(ks_name, KeyspaceCreateOptions::default)?;
            let seg = Arc::new(SegmentState::new(*seg_id, ks.clone()));
            let mut entries_in_seg = 0usize;
            let mut bytes_in_seg = 0u64;

            for guard in ks.iter() {
                let (k, v) = guard.into_inner()?;
                entries_in_seg += 1;
                bytes_in_seg += (k.len() + v.len()) as u64;

                if k.len() != 8 {
                    continue;
                }
                let seq = u64::from_be_bytes(k[..8].try_into().expect("8-byte seq key"));
                max_wal_seq = max_wal_seq.max(seq);

                let entry: WalEntry =
                    bincode::deserialize(&v).map_err(|e| StoreError::Codec(e.to_string()))?;

                match entry {
                    WalEntry::Ingress {
                        base_record_id,
                        env,
                    } => {
                        if let Some(ref charge) = env.charge
                            && seq > checkpoint_wal_seq
                        {
                            seg.record_billing_seq(seq);
                            report
                                .uncheckpointed_early_charges
                                .push((seq, charge.clone()));
                        }

                        let part_count = env.parts.len().max(1) as u64;
                        max_record_id = max_record_id.max(base_record_id + part_count - 1);

                        for (idx, part) in env.parts.into_iter().enumerate() {
                            let rid = base_record_id + idx as u64;
                            let leased = LeasedPart {
                                record_id: RecordId(rid),
                                part,
                                charge: env.charge.clone(),
                                dlr_origin: env.dlr_origin.clone(),
                                attempts: 0,
                            };
                            seg.live_entries.fetch_add(1, Ordering::Relaxed);
                            pending.insert(rid, (*seg_id, leased, None));
                        }
                    }
                    WalEntry::Retry {
                        record_id,
                        due,
                        attempts,
                        ..
                    } => {
                        if let Some((_, leased, retry_due)) = pending.get_mut(&record_id) {
                            leased.attempts = attempts;
                            *retry_due = Some(due);
                        }
                    }
                    WalEntry::Terminal {
                        record_id,
                        parent_msg_id,
                        part_no,
                        settle_late_bill,
                        ..
                    } => {
                        if let Some((origin_seg_id, _, _)) = pending.remove(&record_id) {
                            if origin_seg_id == *seg_id {
                                seg.live_entries.fetch_sub(1, Ordering::Relaxed);
                            } else if let Some(origin_seg) = segments_map.get(&origin_seg_id) {
                                origin_seg.live_entries.fetch_sub(1, Ordering::Relaxed);
                            }
                        }
                        if let Some((uid, amount)) = settle_late_bill
                            && seq > checkpoint_wal_seq
                        {
                            seg.record_billing_seq(seq);
                            report.uncheckpointed_billing.push(BillingEvent {
                                parent_msg_id,
                                part_no,
                                uid,
                                amount,
                            });
                        }
                    }
                    WalEntry::QuotaOp { uid, op } => {
                        if seq > checkpoint_wal_seq {
                            seg.record_billing_seq(seq);
                            report.uncheckpointed_quota_ops.push((seq, uid, op));
                        }
                    }
                }
            }

            seg.entry_count.store(entries_in_seg, Ordering::Relaxed);
            seg.byte_count.store(bytes_in_seg, Ordering::Relaxed);
            segments_map.insert(*seg_id, seg);
        }

        // Ensure at least one active segment exists.
        let active_seg_id = if let Some(&last_id) = segments_map.keys().next_back() {
            for (&id, seg) in &segments_map {
                if id < last_id {
                    seg.sealed.store(true, Ordering::Release);
                }
            }
            last_id
        } else {
            let first_id = 1u64;
            let ks_name = format!("{WAL_SEG_PREFIX}{first_id:020}");
            let ks = db.keyspace(&ks_name, KeyspaceCreateOptions::default)?;
            segments_map.insert(first_id, Arc::new(SegmentState::new(first_id, ks)));
            first_id
        };

        let (delay_tx, delay_rx) = mpsc::unbounded_channel();
        let (cmd_tx, cmd_rx) = mpsc::channel(config.channel_capacity);

        let mut queues: HashMap<PartitionKey, VecDeque<LeasedPart>> = HashMap::new();
        let mut record_to_segment: HashMap<u64, u64> = HashMap::new();
        let now = Utc::now();

        for (rid, (seg_id, leased, retry_due)) in pending {
            record_to_segment.insert(rid, seg_id);
            match retry_due {
                Some(due) if due > now => {
                    report.recovered_retries += 1;
                    let delay = (due - now).to_std().unwrap_or(Duration::ZERO);
                    let _ = delay_tx.send(DelayScheduleMsg {
                        delay,
                        work: DelayedWork::Retry {
                            part: Box::new(leased),
                        },
                    });
                }
                _ => {
                    report.recovered_pending += 1;
                    let key = PartitionKey::new(leased.part.cid.clone(), leased.part.priority);
                    queues.entry(key).or_default().push_back(leased);
                }
            }
        }

        report.last_wal_seq = max_wal_seq;

        let dlq = db.keyspace(DLQ_KEYSPACE, KeyspaceCreateOptions::default)?;

        let shared = Arc::new(SharedState {
            db,
            dlq,
            dlq_op_lock: AsyncMutex::new(()),
            config,
            next_wal_seq: AtomicU64::new(max_wal_seq + 1),
            next_record_id: AtomicU64::new(max_record_id + 1),
            checkpoint_seq: AtomicU64::new(checkpoint_wal_seq),
            next_lease_gen: AtomicU64::new(1),
            segments: Mutex::new(segments_map),
            active_seg_id: AtomicU64::new(active_seg_id),
            record_to_segment: Mutex::new(record_to_segment),
            queues: Mutex::new(queues),
            in_flight: Mutex::new(HashMap::new()),
            delay_tx,
        });

        report.dropped_empty_segments = shared.try_reap_segments();

        let flusher_handle = tokio::spawn(run_flusher(shared.clone(), cmd_rx));
        let delay_handle = tokio::spawn(run_delay_promoter(shared.clone(), delay_rx));

        Ok((
            Self {
                shared,
                cmd_tx: Mutex::new(Some(cmd_tx)),
                flusher_handle: Mutex::new(Some(flusher_handle)),
                delay_handle: Mutex::new(Some(delay_handle)),
            },
            report,
        ))
    }

    /// Appends a quota mutation record to the WAL for crash-safe ledger replay.
    pub async fn append_quota_op(&self, uid: Uid, op: QuotaOp) -> StoreResult<u64> {
        let tx = self.sender()?;
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(WalCommand::QuotaOp {
            uid,
            op,
            reply: reply_tx,
        })
        .await
        .map_err(|_| StoreError::ChannelClosed)?;
        reply_rx.await.map_err(|_| StoreError::ChannelClosed)?
    }

    /// Advances the SQLite checkpoint watermark and drops any sealed segments now eligible.
    pub fn advance_checkpoint(&self, wal_seq: u64) -> usize {
        self.shared
            .checkpoint_seq
            .fetch_max(wal_seq, Ordering::AcqRel);
        self.shared.try_reap_segments()
    }

    /// Returns the latest assigned WAL sequence number (0 if no records written yet).
    pub fn last_wal_seq(&self) -> u64 {
        self.shared
            .next_wal_seq
            .load(Ordering::Acquire)
            .saturating_sub(1)
    }

    /// Returns the number of live (non-dropped) WAL segment keyspaces.
    pub fn active_segment_count(&self) -> usize {
        self.shared.segments.lock().len()
    }

    /// Flushes all pending commands through the group-commit pipeline.
    pub async fn flush(&self) -> StoreResult<()> {
        let tx = self.sender()?;
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(WalCommand::Flush { reply: reply_tx })
            .await
            .map_err(|_| StoreError::ChannelClosed)?;
        reply_rx.await.map_err(|_| StoreError::ChannelClosed)?
    }

    /// Cleanly flushes and stops background tasks so the underlying database can be closed/reopened.
    pub async fn shutdown(&self) -> StoreResult<()> {
        let _ = self.flush().await;
        self.cmd_tx.lock().take();
        let flusher = self.flusher_handle.lock().take();
        if let Some(handle) = flusher {
            let _ = handle.await;
        }
        let delay = self.delay_handle.lock().take();
        if let Some(handle) = delay {
            handle.abort();
            let _ = handle.await;
        }
        Ok(())
    }

    fn sender(&self) -> StoreResult<mpsc::Sender<WalCommand>> {
        self.cmd_tx
            .lock()
            .as_ref()
            .cloned()
            .ok_or(StoreError::ChannelClosed)
    }
}

impl Drop for StandaloneMessageLog {
    fn drop(&mut self) {
        self.cmd_tx.lock().take();
        if let Some(h) = self.delay_handle.lock().take() {
            h.abort();
        }
    }
}

impl MessageLog for StandaloneMessageLog {
    async fn append_ingress(&self, env: IngressEnvelope) -> StoreResult<RecordId> {
        let tx = self.sender()?;
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(WalCommand::Ingress {
            env: Box::new(env),
            reply: reply_tx,
        })
        .await
        .map_err(|_| StoreError::ChannelClosed)?;
        reply_rx.await.map_err(|_| StoreError::ChannelClosed)?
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
        let mut leased = Vec::with_capacity(max.min(64));
        {
            let mut queues = self.shared.queues.lock();
            if let Some(q) = queues.get_mut(key) {
                while leased.len() < max {
                    match q.pop_front() {
                        Some(item) => leased.push(item),
                        None => break,
                    }
                }
            }
        }

        if !leased.is_empty() {
            let mut in_flight = self.shared.in_flight.lock();
            for item in &leased {
                let lease_gen = self.shared.next_lease_gen.fetch_add(1, Ordering::Relaxed);
                in_flight.insert(
                    item.record_id.0,
                    InFlightEntry {
                        part: item.clone(),
                        generation: lease_gen,
                    },
                );
                let _ = self.shared.delay_tx.send(DelayScheduleMsg {
                    delay: lease_ttl,
                    work: DelayedWork::LeaseExpiry {
                        record_id: item.record_id.0,
                        generation: lease_gen,
                    },
                });
            }
        }

        Ok(leased)
    }

    async fn extend_lease(&self, record_id: RecordId, ttl: Duration) -> StoreResult<bool> {
        let new_gen = {
            let mut in_flight = self.shared.in_flight.lock();
            let Some(entry) = in_flight.get_mut(&record_id.0) else {
                return Ok(false);
            };
            let lease_gen = self.shared.next_lease_gen.fetch_add(1, Ordering::Relaxed);
            entry.generation = lease_gen;
            lease_gen
        };
        let _ = self.shared.delay_tx.send(DelayScheduleMsg {
            delay: ttl,
            work: DelayedWork::LeaseExpiry {
                record_id: record_id.0,
                generation: new_gen,
            },
        });
        Ok(true)
    }

    async fn settle_egress(&self, disp: EgressDisposition) -> StoreResult<()> {
        let (retry_part, dlq_part) = match &disp.outcome {
            EgressOutcome::RetryAt { .. } => {
                let mut part = self
                    .shared
                    .in_flight
                    .lock()
                    .remove(&disp.record_id.0)
                    .map(|e| Box::new(e.part));
                if let Some(ref mut p) = part {
                    p.attempts = p.attempts.saturating_add(1);
                }
                (part, None)
            }
            EgressOutcome::DeadLetter { .. } => {
                let part = self
                    .shared
                    .in_flight
                    .lock()
                    .remove(&disp.record_id.0)
                    .map(|e| Box::new(e.part));
                (None, part)
            }
            EgressOutcome::Ack { .. } => {
                self.shared.in_flight.lock().remove(&disp.record_id.0);
                (None, None)
            }
        };

        let tx = self.sender()?;
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(WalCommand::Settle {
            disp,
            retry_part,
            dlq_part,
            reply: reply_tx,
        })
        .await
        .map_err(|_| StoreError::ChannelClosed)?;
        reply_rx.await.map_err(|_| StoreError::ChannelClosed)?
    }

    fn pending_count(&self, key: &PartitionKey) -> usize {
        self.shared.queues.lock().get(key).map_or(0, VecDeque::len)
    }

    async fn list_dlq(&self, cid: Option<&Cid>, limit: usize) -> StoreResult<Vec<DlqEntry>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let shared = self.shared.clone();
        let filter_cid = cid.cloned();
        tokio::task::spawn_blocking(move || -> StoreResult<Vec<DlqEntry>> {
            let mut out = Vec::new();
            for guard in shared.dlq.iter() {
                if out.len() >= limit {
                    break;
                }
                let (_k, v) = guard.into_inner()?;
                match bincode::deserialize::<StoredDlqRecord>(&v) {
                    Ok(rec) => {
                        if filter_cid.as_ref().is_none_or(|c| &rec.entry.cid == c) {
                            out.push(rec.entry);
                        }
                    }
                    Err(e) => {
                        warn!(error = %e, "skipping corrupt DLQ record in fjall");
                    }
                }
            }
            Ok(out)
        })
        .await
        .map_err(|e| StoreError::Internal(format!("list_dlq join error: {e}")))?
    }

    async fn replay_dlq(&self, id: &str) -> StoreResult<bool> {
        let _guard = self.shared.dlq_op_lock.lock().await;
        let shared = self.shared.clone();
        let key_bytes = id.as_bytes().to_vec();
        let found: Option<StoredDlqRecord> =
            tokio::task::spawn_blocking(move || -> StoreResult<Option<StoredDlqRecord>> {
                match shared.dlq.get(&key_bytes)? {
                    Some(raw) => {
                        let rec: StoredDlqRecord = bincode::deserialize(&raw)
                            .map_err(|e| StoreError::Codec(e.to_string()))?;
                        Ok(Some(rec))
                    }
                    None => Ok(None),
                }
            })
            .await
            .map_err(|e| StoreError::Internal(format!("replay_dlq lookup join error: {e}")))??;

        let Some(rec) = found else {
            return Ok(false);
        };

        let env = IngressEnvelope {
            parent_msg_id: rec.part.parent_msg_id,
            parts: smallvec![rec.part],
            charge: rec.charge,
            dlr_origin: rec.dlr_origin,
        };
        self.append_ingress(env).await?;

        let shared = self.shared.clone();
        let key_bytes = id.as_bytes().to_vec();
        tokio::task::spawn_blocking(move || -> StoreResult<()> {
            shared.dlq.remove(&key_bytes)?;
            shared.db.persist(shared.config.sync_mode)?;
            Ok(())
        })
        .await
        .map_err(|e| StoreError::Internal(format!("replay_dlq remove join error: {e}")))??;

        Ok(true)
    }

    async fn purge_dlq(&self, cid: Option<&Cid>) -> StoreResult<u64> {
        let _guard = self.shared.dlq_op_lock.lock().await;
        let shared = self.shared.clone();
        let filter_cid = cid.cloned();
        tokio::task::spawn_blocking(move || -> StoreResult<u64> {
            let mut keys_to_remove: Vec<Vec<u8>> = Vec::new();
            for guard in shared.dlq.iter() {
                let (k, v) = guard.into_inner()?;
                let should_delete = match &filter_cid {
                    None => true,
                    Some(target) => match bincode::deserialize::<StoredDlqRecord>(&v) {
                        Ok(rec) => &rec.entry.cid == target,
                        Err(_) => false,
                    },
                };
                if should_delete {
                    keys_to_remove.push(k.to_vec());
                }
            }
            if keys_to_remove.is_empty() {
                return Ok(0);
            }
            let count = keys_to_remove.len() as u64;
            let mut wb = shared.db.batch().durability(None);
            for k in keys_to_remove {
                wb.remove(&shared.dlq, k);
            }
            wb.commit()?;
            shared.db.persist(shared.config.sync_mode)?;
            Ok(count)
        })
        .await
        .map_err(|e| StoreError::Internal(format!("purge_dlq join error: {e}")))?
    }
}

/// Dual-buffer ping-pong group-commit flusher task.
///
/// Drains up to `group_commit_max_msgs` with 0 µs linger into `buf_a`, swaps with `buf_b`,
/// and runs the `fjall` batch + `PersistMode::SyncData` inside `spawn_blocking` while new
/// submissions accumulate in the MPSC channel.
async fn run_flusher(shared: Arc<SharedState>, mut rx: mpsc::Receiver<WalCommand>) {
    let max_batch = shared.config.group_commit_max_msgs.max(1);
    let mut buf_a: Vec<WalCommand> = Vec::with_capacity(max_batch);
    let mut buf_b: Vec<WalCommand> = Vec::with_capacity(max_batch);

    while let Some(first) = rx.recv().await {
        buf_a.push(first);
        while buf_a.len() < max_batch {
            match rx.try_recv() {
                Ok(cmd) => buf_a.push(cmd),
                Err(_) => break,
            }
        }

        // Ping-pong swap so `buf_a` is ready for the next drain while `buf_b` is flushed.
        std::mem::swap(&mut buf_a, &mut buf_b);

        let shared_clone = shared.clone();
        let batch_to_flush = std::mem::take(&mut buf_b);

        match tokio::task::spawn_blocking(move || flush_batch(&shared_clone, batch_to_flush)).await
        {
            Ok(mut recycled) => {
                recycled.clear();
                buf_b = recycled;
            }
            Err(join_err) => {
                error!(error = %join_err, "WAL group-commit flusher task panicked");
                buf_b = Vec::with_capacity(max_batch);
            }
        }
    }
}

enum PendingReply {
    Ingress {
        reply: oneshot::Sender<StoreResult<RecordId>>,
        base_record_id: RecordId,
        parts: Vec<LeasedPart>,
    },
    Settle {
        reply: oneshot::Sender<StoreResult<()>>,
        retry_schedule: Option<(Box<LeasedPart>, DateTime<Utc>)>,
    },
    QuotaOp {
        reply: oneshot::Sender<StoreResult<u64>>,
        seq: u64,
    },
    Flush {
        reply: oneshot::Sender<StoreResult<()>>,
    },
}

fn flush_batch(shared: &SharedState, mut batch: Vec<WalCommand>) -> Vec<WalCommand> {
    let mut write_batch = shared.db.batch().durability(None);
    let mut replies: Vec<PendingReply> = Vec::with_capacity(batch.len());
    let mut write_err: Option<StoreError> = None;
    let mut touched_write = false;
    let mut decremented_segments = false;

    for cmd in batch.drain(..) {
        match cmd {
            WalCommand::Ingress { env, reply } => {
                let seg = match shared.rotate_if_needed() {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = reply.send(Err(e));
                        continue;
                    }
                };

                let seq = shared.next_wal_seq.fetch_add(1, Ordering::AcqRel);
                let part_count = env.parts.len().max(1) as u64;
                let base_rid = shared
                    .next_record_id
                    .fetch_add(part_count, Ordering::AcqRel);

                if env.charge.is_some() {
                    seg.record_billing_seq(seq);
                }

                let wal_entry = WalEntry::Ingress {
                    base_record_id: base_rid,
                    env: env.clone(),
                };
                let encoded = match bincode::serialize(&wal_entry) {
                    Ok(b) => b,
                    Err(e) => {
                        let _ = reply.send(Err(StoreError::Codec(e.to_string())));
                        continue;
                    }
                };

                let key_bytes = seq.to_be_bytes();
                seg.entry_count.fetch_add(1, Ordering::Relaxed);
                seg.byte_count
                    .fetch_add((key_bytes.len() + encoded.len()) as u64, Ordering::Relaxed);
                seg.live_entries
                    .fetch_add(env.parts.len(), Ordering::AcqRel);

                write_batch.insert(&seg.keyspace, key_bytes, encoded);
                touched_write = true;

                let mut leased_parts = Vec::with_capacity(env.parts.len());
                {
                    let mut r2s = shared.record_to_segment.lock();
                    for (idx, part) in env.parts.into_iter().enumerate() {
                        let rid = base_rid + idx as u64;
                        r2s.insert(rid, seg.id);
                        leased_parts.push(LeasedPart {
                            record_id: RecordId(rid),
                            part,
                            charge: env.charge.clone(),
                            dlr_origin: env.dlr_origin.clone(),
                            attempts: 0,
                        });
                    }
                }

                replies.push(PendingReply::Ingress {
                    reply,
                    base_record_id: RecordId(base_rid),
                    parts: leased_parts,
                });
            }
            WalCommand::Settle {
                disp,
                retry_part,
                dlq_part,
                reply,
            } => {
                let seg = match shared.rotate_if_needed() {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = reply.send(Err(e));
                        continue;
                    }
                };

                let seq = shared.next_wal_seq.fetch_add(1, Ordering::AcqRel);
                let mut retry_schedule = None;
                let wal_entry = match disp.outcome {
                    EgressOutcome::Ack {
                        smsc_msg_id,
                        status,
                    } => {
                        if disp.settle_late_bill.is_some() {
                            seg.record_billing_seq(seq);
                        }
                        if let Some(origin_seg_id) =
                            shared.record_to_segment.lock().remove(&disp.record_id.0)
                            && let Some(origin_seg) =
                                shared.segments.lock().get(&origin_seg_id).cloned()
                        {
                            origin_seg.live_entries.fetch_sub(1, Ordering::AcqRel);
                            decremented_segments = true;
                        }
                        WalEntry::Terminal {
                            record_id: disp.record_id.0,
                            parent_msg_id: disp.parent_msg_id,
                            part_no: disp.part_no,
                            outcome: TerminalOutcome::Ack {
                                smsc_msg_id,
                                status,
                            },
                            settle_late_bill: disp.settle_late_bill,
                        }
                    }
                    EgressOutcome::DeadLetter { reason } => {
                        if disp.settle_late_bill.is_some() {
                            seg.record_billing_seq(seq);
                        }
                        if let Some(origin_seg_id) =
                            shared.record_to_segment.lock().remove(&disp.record_id.0)
                            && let Some(origin_seg) =
                                shared.segments.lock().get(&origin_seg_id).cloned()
                        {
                            origin_seg.live_entries.fetch_sub(1, Ordering::AcqRel);
                            decremented_segments = true;
                        }
                        if let Some(leased) = dlq_part {
                            let dlq_id = Uuid::now_v7().to_string();
                            let uid = leased
                                .charge
                                .as_ref()
                                .map(|c| c.uid.clone())
                                .or_else(|| disp.settle_late_bill.as_ref().map(|(u, _)| u.clone()))
                                .unwrap_or_else(|| Uid::new_unchecked("unknown"));
                            let entry = DlqEntry {
                                id: dlq_id.clone(),
                                cid: leased.part.cid.clone(),
                                parent_msg_id: leased.part.parent_msg_id,
                                part_no: u16::from(leased.part.part_no),
                                total_parts: u16::from(leased.part.total_parts),
                                uid,
                                source_addr: leased.part.source_addr.clone(),
                                destination_addr: leased.part.destination_addr.clone(),
                                priority: leased.part.priority,
                                reason: reason.to_string(),
                                dead_lettered_at: Utc::now(),
                            };
                            let stored = StoredDlqRecord {
                                entry,
                                part: leased.part,
                                charge: leased.charge,
                                dlr_origin: leased.dlr_origin,
                            };
                            match bincode::serialize(&stored) {
                                Ok(dlq_encoded) => {
                                    write_batch.insert(&shared.dlq, dlq_id.as_bytes(), dlq_encoded);
                                }
                                Err(e) => {
                                    let _ = reply.send(Err(StoreError::Codec(e.to_string())));
                                    continue;
                                }
                            }
                        }
                        WalEntry::Terminal {
                            record_id: disp.record_id.0,
                            parent_msg_id: disp.parent_msg_id,
                            part_no: disp.part_no,
                            outcome: TerminalOutcome::DeadLetter { reason },
                            settle_late_bill: disp.settle_late_bill,
                        }
                    }
                    EgressOutcome::RetryAt { due, reason } => {
                        let attempts = retry_part.as_ref().map_or(1, |p| p.attempts);
                        if let Some(p) = retry_part {
                            retry_schedule = Some((p, due));
                        }
                        WalEntry::Retry {
                            record_id: disp.record_id.0,
                            due,
                            reason,
                            attempts,
                        }
                    }
                };

                let encoded = match bincode::serialize(&wal_entry) {
                    Ok(b) => b,
                    Err(e) => {
                        let _ = reply.send(Err(StoreError::Codec(e.to_string())));
                        continue;
                    }
                };

                let key_bytes = seq.to_be_bytes();
                seg.entry_count.fetch_add(1, Ordering::Relaxed);
                seg.byte_count
                    .fetch_add((key_bytes.len() + encoded.len()) as u64, Ordering::Relaxed);

                write_batch.insert(&seg.keyspace, key_bytes, encoded);
                touched_write = true;

                replies.push(PendingReply::Settle {
                    reply,
                    retry_schedule,
                });
            }
            WalCommand::QuotaOp { uid, op, reply } => {
                let seg = match shared.rotate_if_needed() {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = reply.send(Err(e));
                        continue;
                    }
                };

                let seq = shared.next_wal_seq.fetch_add(1, Ordering::AcqRel);
                seg.record_billing_seq(seq);

                let encoded = match bincode::serialize(&WalEntry::QuotaOp { uid, op }) {
                    Ok(b) => b,
                    Err(e) => {
                        let _ = reply.send(Err(StoreError::Codec(e.to_string())));
                        continue;
                    }
                };
                let key_bytes = seq.to_be_bytes();
                seg.entry_count.fetch_add(1, Ordering::Relaxed);
                seg.byte_count
                    .fetch_add((key_bytes.len() + encoded.len()) as u64, Ordering::Relaxed);

                write_batch.insert(&seg.keyspace, key_bytes, encoded);
                touched_write = true;

                replies.push(PendingReply::QuotaOp { reply, seq });
            }
            WalCommand::Flush { reply } => {
                replies.push(PendingReply::Flush { reply });
            }
        }
    }

    if touched_write {
        if let Err(e) = write_batch.commit() {
            write_err = Some(StoreError::Fjall(e));
        } else if let Err(e) = shared.db.persist(shared.config.sync_mode) {
            write_err = Some(StoreError::Fjall(e));
        }
    }

    if let Some(err) = write_err {
        let msg = err.to_string();
        for item in replies {
            let e = StoreError::Internal(msg.clone());
            match item {
                PendingReply::Ingress { reply, .. } => {
                    let _ = reply.send(Err(e));
                }
                PendingReply::Settle { reply, .. } => {
                    let _ = reply.send(Err(e));
                }
                PendingReply::QuotaOp { reply, .. } => {
                    let _ = reply.send(Err(e));
                }
                PendingReply::Flush { reply } => {
                    let _ = reply.send(Err(e));
                }
            }
        }
        return batch;
    }

    if decremented_segments {
        shared.try_reap_segments();
    }

    let now = Utc::now();
    for item in replies {
        match item {
            PendingReply::Ingress {
                reply,
                base_record_id,
                parts,
            } => {
                for part in parts {
                    shared.enqueue_ready(part);
                }
                let _ = reply.send(Ok(base_record_id));
            }
            PendingReply::Settle {
                reply,
                retry_schedule,
            } => {
                if let Some((part, due)) = retry_schedule {
                    if due <= now {
                        shared.enqueue_ready(*part);
                    } else {
                        let delay = (due - now).to_std().unwrap_or(Duration::ZERO);
                        let _ = shared.delay_tx.send(DelayScheduleMsg {
                            delay,
                            work: DelayedWork::Retry { part },
                        });
                    }
                }
                let _ = reply.send(Ok(()));
            }
            PendingReply::QuotaOp { reply, seq } => {
                let _ = reply.send(Ok(seq));
            }
            PendingReply::Flush { reply } => {
                let _ = reply.send(Ok(()));
            }
        }
    }

    batch
}

async fn run_delay_promoter(
    shared: Arc<SharedState>,
    mut delay_rx: mpsc::UnboundedReceiver<DelayScheduleMsg>,
) {
    let mut delay_queue: DelayQueue<DelayedWork> = DelayQueue::new();

    loop {
        tokio::select! {
            maybe_msg = delay_rx.recv() => {
                match maybe_msg {
                    Some(msg) => {
                        delay_queue.insert(msg.work, msg.delay);
                    }
                    None => break,
                }
            }
            Some(expired) = poll_fn(|cx| delay_queue.poll_expired(cx)), if !delay_queue.is_empty() => {
                match expired.into_inner() {
                    DelayedWork::Retry { part } => {
                        shared.enqueue_ready(*part);
                    }
                    DelayedWork::LeaseExpiry { record_id, generation } => {
                        let expired_part = {
                            let mut in_flight = shared.in_flight.lock();
                            if in_flight.get(&record_id).is_some_and(|e| e.generation == generation) {
                                in_flight.remove(&record_id).map(|e| e.part)
                            } else {
                                None
                            }
                        };
                        if let Some(part) = expired_part {
                            shared.enqueue_front(part);
                        }
                    }
                }
            }
        }
    }
}
