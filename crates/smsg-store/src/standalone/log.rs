use crate::error::{StoreError, StoreResult};
use crate::standalone::ledger::UserCheckpointWatermark;
use crate::traits::{
    BillingEvent, ChargeToken, DlqEntry, DlqReplayMeta, DlrOrigin, EgressDisposition,
    EgressOutcome, IngressEnvelope, LeasedPart, MessageLog, MtPart, PartitionKey, RecordId,
    ReplayDlqOptions,
};
use crate::wire::{
    WireDlqRecord, WireIngressEnvelope, WireLateBill, WireTerminalAck, WireTerminalDeadLetter,
    WireTerminalOutcomeKind, WireTimestamp, WireWalEntry, WireWalEntryKind, WireWalIngress,
    WireWalRetry, WireWalTerminal,
};
use chrono::{DateTime, Utc};
use compact_str::CompactString;
use fjall::{Database, Keyspace, KeyspaceCreateOptions, PersistMode};
use parking_lot::Mutex;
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
use tokio_util::time::{DelayQueue, delay_queue};
use tracing::{debug, error, warn};
use uuid::Uuid;

const WAL_SEG_PREFIX: &str = "wal_seg_";
const DLQ_KEYSPACE: &str = "dlq";
/// Once total `fjall` disk usage (including active journals) exceeds this threshold after
/// reaping deleted WAL segments, nudge `fjall`'s flush worker via `rotate_memtable()` so
/// stale journal files (`0.jnl`, ...) rotate and get evicted from disk.
const JOURNAL_ROTATE_THRESHOLD_BYTES: u64 = 72 * 1024 * 1024;
const QUEUE_SHRINK_THRESHOLD: usize = 4_096;
const QUEUE_SHRINK_TARGET: usize = 1_024;
const MAP_SHRINK_THRESHOLD: usize = 16_384;
const MAP_SHRINK_MIN_TARGET: usize = 2_048;

#[derive(Debug, Clone)]
struct StoredDlqRecord {
    entry: DlqEntry,
    part: MtPart,
    charge: Option<ChargeToken>,
    dlr_origin: Option<DlrOrigin>,
}

impl StoredDlqRecord {
    fn encode(&self) -> Vec<u8> {
        WireDlqRecord::from_parts(
            &self.entry,
            &self.part,
            self.charge.as_ref(),
            self.dlr_origin.as_ref(),
        )
        .encode_dlq()
    }

    fn decode(bytes: &[u8]) -> StoreResult<Self> {
        let (entry, part, charge, dlr_origin) = WireDlqRecord::decode_dlq(bytes)?.into_parts()?;
        Ok(Self {
            entry,
            part,
            charge,
            dlr_origin,
        })
    }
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
    /// Maximum total parts held in in-memory ready queues before rejecting new ingress with
    /// [`StoreError::QueueFull`] (default: 1,000,000; `0` disables the limit).
    pub max_queue_depth: usize,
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
            max_queue_depth: 1_000_000,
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
}

#[derive(Debug, Clone)]
enum TerminalOutcome {
    Ack {
        smsc_msg_id: Option<CompactString>,
        status: u32,
    },
    DeadLetter {
        reason: CompactString,
    },
}

#[derive(Debug, Clone)]
enum WalEntry {
    Ingress {
        base_record_id: u64,
        env: Box<IngressEnvelope>,
        skip_early_recovery: bool,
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
}

impl WalEntry {
    fn encode(&self) -> Vec<u8> {
        let kind = match self {
            Self::Ingress {
                base_record_id,
                env,
                skip_early_recovery,
            } => WireWalEntryKind::Ingress(WireWalIngress {
                base_record_id: *base_record_id,
                env: Some(WireIngressEnvelope::from(env.as_ref())),
                skip_early_recovery: *skip_early_recovery,
            }),
            Self::Retry {
                record_id,
                due,
                reason,
                attempts,
            } => WireWalEntryKind::Retry(WireWalRetry {
                record_id: *record_id,
                due: Some(WireTimestamp::from(*due)),
                reason: reason.to_string(),
                attempts: *attempts,
            }),
            Self::Terminal {
                record_id,
                parent_msg_id,
                part_no,
                outcome,
                settle_late_bill,
            } => WireWalEntryKind::Terminal(WireWalTerminal {
                record_id: *record_id,
                parent_msg_id: parent_msg_id.as_bytes().to_vec(),
                part_no: u32::from(*part_no),
                outcome: Some(match outcome {
                    TerminalOutcome::Ack {
                        smsc_msg_id,
                        status,
                    } => WireTerminalOutcomeKind::Ack(WireTerminalAck {
                        smsc_msg_id: smsc_msg_id.as_ref().map(|s| s.to_string()),
                        status: *status,
                    }),
                    TerminalOutcome::DeadLetter { reason } => {
                        WireTerminalOutcomeKind::DeadLetter(WireTerminalDeadLetter {
                            reason: reason.to_string(),
                        })
                    }
                }),
                settle_late_bill: settle_late_bill.as_ref().map(|(uid, amount)| WireLateBill {
                    uid: uid.as_str().to_owned(),
                    amount_micros: amount.micros(),
                }),
            }),
        };
        WireWalEntry { kind: Some(kind) }.encode_wal()
    }

    fn decode(bytes: &[u8]) -> StoreResult<Self> {
        let wire = WireWalEntry::decode_wal(bytes)?;
        match wire.kind {
            Some(WireWalEntryKind::Ingress(ing)) => {
                let env: IngressEnvelope = ing
                    .env
                    .ok_or_else(|| StoreError::Codec("missing wal.ingress.env".into()))?
                    .try_into()?;
                Ok(Self::Ingress {
                    base_record_id: ing.base_record_id,
                    env: Box::new(env),
                    skip_early_recovery: ing.skip_early_recovery,
                })
            }
            Some(WireWalEntryKind::Retry(r)) => Ok(Self::Retry {
                record_id: r.record_id,
                due: r
                    .due
                    .ok_or_else(|| StoreError::Codec("missing wal.retry.due".into()))?
                    .try_into()?,
                reason: CompactString::from(r.reason),
                attempts: r.attempts,
            }),
            Some(WireWalEntryKind::Terminal(t)) => {
                let arr: [u8; 16] = t.parent_msg_id.as_slice().try_into().map_err(|_| {
                    StoreError::Codec(format!(
                        "invalid wal.terminal.parent_msg_id length: {}",
                        t.parent_msg_id.len()
                    ))
                })?;
                let part_no = u8::try_from(t.part_no).map_err(|_| {
                    StoreError::Codec(format!(
                        "wal.terminal.part_no out of u8 range: {}",
                        t.part_no
                    ))
                })?;
                let outcome = match t.outcome {
                    Some(WireTerminalOutcomeKind::Ack(a)) => TerminalOutcome::Ack {
                        smsc_msg_id: a.smsc_msg_id.map(CompactString::from),
                        status: a.status,
                    },
                    Some(WireTerminalOutcomeKind::DeadLetter(d)) => TerminalOutcome::DeadLetter {
                        reason: CompactString::from(d.reason),
                    },
                    None => {
                        return Err(StoreError::Codec("missing wal.terminal.outcome".into()));
                    }
                };
                let settle_late_bill = t.settle_late_bill.map(|b| {
                    (
                        Uid::new_unchecked(b.uid),
                        Money::from_micros(b.amount_micros),
                    )
                });
                Ok(Self::Terminal {
                    record_id: t.record_id,
                    parent_msg_id: Uuid::from_bytes(arr),
                    part_no,
                    outcome,
                    settle_late_bill,
                })
            }
            None => Err(StoreError::Codec("missing WireWalEntry kind".into())),
        }
    }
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
    timer_generation: u64,
    settling: bool,
    lease_expired_while_settling: bool,
}

enum DelayedWork {
    Retry { part: Box<LeasedPart> },
    LeaseExpiry { record_id: u64, generation: u64 },
}

enum DelayCommand {
    ScheduleRetry {
        delay: Duration,
        part: Box<LeasedPart>,
    },
    ScheduleLease {
        record_id: u64,
        generation: u64,
        delay: Duration,
    },
    CancelLease {
        record_id: u64,
        generation: u64,
    },
    CancelRetry {
        record_id: u64,
    },
}

enum WalCommand {
    Ingress {
        env: Box<IngressEnvelope>,
        skip_early_recovery: bool,
        reply: oneshot::Sender<StoreResult<RecordId>>,
    },
    Settle {
        disp: EgressDisposition,
        expected_generation: Option<u64>,
        retry_part: Option<Box<LeasedPart>>,
        dlq_part: Option<Box<LeasedPart>>,
        reply: oneshot::Sender<StoreResult<()>>,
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
    /// Total parts currently queued across all in-memory partition queues.
    total_queued: AtomicUsize,
    /// Current number of active timers inside the delay promoter's `DelayQueue`.
    active_delay_timers: AtomicUsize,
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
    /// Channel to schedule/cancel delayed retries and lease expirations.
    delay_tx: mpsc::UnboundedSender<DelayCommand>,
}

impl SharedState {
    fn enqueue_ready(&self, part: LeasedPart) {
        let key = PartitionKey::new(part.part.cid.clone(), part.part.priority);
        self.queues.lock().entry(key).or_default().push_back(part);
        self.total_queued.fetch_add(1, Ordering::AcqRel);
    }

    fn enqueue_front(&self, part: LeasedPart) {
        let key = PartitionKey::new(part.part.cid.clone(), part.part.priority);
        self.queues.lock().entry(key).or_default().push_front(part);
        self.total_queued.fetch_add(1, Ordering::AcqRel);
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

        // `fjall` only rotates and garbage-collects journals inside its background flush
        // worker. Because `wal_seg_*` keyspaces rotate at 50k entries (< 64 MiB memtable
        // threshold) and are then deleted, a flush might otherwise never run and `0.jnl`
        // would grow unboundedly on disk. Nudging the active segment's memtable rotation
        // once journal disk usage crosses 72 MiB triggers journal rotation + eviction.
        if dropped > 0 && self.db.disk_space().unwrap_or(0) >= JOURNAL_ROTATE_THRESHOLD_BYTES {
            let active_seg = {
                let active_id = self.active_seg_id.load(Ordering::Acquire);
                self.segments.lock().get(&active_id).cloned()
            };
            let _ = self.dlq.rotate_memtable();
            if let Some(active) = active_seg
                && let Err(err) = active.keyspace.rotate_memtable()
            {
                warn!(
                    segment_id = active.id,
                    error = %err,
                    "failed to trigger WAL journal rotation via memtable flush"
                );
            }
        }
        dropped
    }

    /// Rotates to a fresh WAL segment if the current active segment (including any entries
    /// staged in the in-progress group-commit batch) has reached `segment_max_entries` or
    /// `segment_max_bytes`.
    ///
    /// Returns `(active_seg, rotated_out_seg)`. The rotated-out segment is intentionally NOT
    /// marked `sealed` yet — the caller MUST seal it and invoke `try_reap_segments()` only
    /// AFTER `write_batch.commit()` / `db.persist()` and all post-commit `live_entries` /
    /// `max_billing_seq` updates complete, so neither `flush_batch` nor a concurrent
    /// `advance_checkpoint()` can reap a segment that still has uncommitted staged writes.
    fn rotate_if_needed(
        &self,
        staged_entries: usize,
        staged_bytes: u64,
    ) -> StoreResult<(Arc<SegmentState>, Option<Arc<SegmentState>>)> {
        let active_id = self.active_seg_id.load(Ordering::Acquire);
        let current = {
            let segs = self.segments.lock();
            segs.get(&active_id)
                .cloned()
                .ok_or_else(|| StoreError::Internal("active WAL segment missing".into()))?
        };

        let entries = current
            .entry_count
            .load(Ordering::Relaxed)
            .saturating_add(staged_entries);
        let bytes = current
            .byte_count
            .load(Ordering::Relaxed)
            .saturating_add(staged_bytes);
        if entries < self.config.segment_max_entries && bytes < self.config.segment_max_bytes {
            return Ok((current, None));
        }

        let new_id = active_id + 1;
        let ks_name = format!("{WAL_SEG_PREFIX}{new_id:020}");
        let new_ks = self.db.keyspace(&ks_name, KeyspaceCreateOptions::default)?;
        let new_seg = Arc::new(SegmentState::new(new_id, new_ks));

        {
            let mut segs = self.segments.lock();
            segs.insert(new_id, new_seg.clone());
        }
        self.active_seg_id.store(new_id, Ordering::Release);

        Ok((new_seg, Some(current)))
    }
}

/// Refreshes `created_at` to `now` and preserves the original validity duration on `expires_at`
/// when replaying a dead-lettered message so age/validity-expired messages do not immediately
/// re-dead-letter on egress.
pub(crate) fn refresh_replayed_part_timestamps(part: &mut MtPart) {
    let now = Utc::now();
    if let Some(old_exp) = part.expires_at {
        let orig_ttl = old_exp.signed_duration_since(part.created_at);
        if orig_ttl > chrono::Duration::zero() {
            part.expires_at = Some(now + orig_ttl);
        } else {
            part.expires_at = None;
        }
    }
    part.created_at = now;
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
        Self::open_with_watermarks(path, config, checkpoint_wal_seq, &HashMap::new())
    }

    /// Opens a standalone `fjall` database at `path` using per-user `(wal_seq, lease_seq)`
    /// watermarks so crash recovery never skips or double-replays per-user charges.
    pub fn open_with_watermarks(
        path: impl AsRef<Path>,
        config: WalConfig,
        checkpoint_wal_seq: u64,
        user_watermarks: &HashMap<Uid, UserCheckpointWatermark>,
    ) -> StoreResult<(Self, RecoveryReport)> {
        let db = Database::builder(path)
            .cache_size(config.cache_size_bytes)
            .manual_journal_persist(true)
            .open()?;
        Self::open_with_db_and_watermarks(db, config, checkpoint_wal_seq, user_watermarks)
    }

    /// Opens the rotating WAL on an existing `fjall::Database` instance.
    pub fn open_with_db(
        db: Database,
        config: WalConfig,
        checkpoint_wal_seq: u64,
    ) -> StoreResult<(Self, RecoveryReport)> {
        Self::open_with_db_and_watermarks(db, config, checkpoint_wal_seq, &HashMap::new())
    }

    /// Opens the rotating WAL on an existing `fjall::Database` using per-user watermarks.
    pub fn open_with_db_and_watermarks(
        db: Database,
        config: WalConfig,
        checkpoint_wal_seq: u64,
        user_watermarks: &HashMap<Uid, UserCheckpointWatermark>,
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

                let entry = WalEntry::decode(&v)?;

                match entry {
                    WalEntry::Ingress {
                        base_record_id,
                        env,
                        skip_early_recovery,
                    } => {
                        if !skip_early_recovery
                            && let Some(ref charge) = env.charge
                            && (charge.early > Money::ZERO
                                || charge.late > Money::ZERO
                                || charge.parts > 0)
                        {
                            let needs_replay = match user_watermarks.get(&charge.uid) {
                                Some(wm) => !wm.covers_early_charge(seq, charge.lease_seq),
                                None => seq > checkpoint_wal_seq,
                            };
                            if needs_replay {
                                seg.record_billing_seq(seq);
                                report
                                    .uncheckpointed_early_charges
                                    .push((seq, charge.clone()));
                            }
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
                                lease_generation: 0,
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
                        if let Some((uid, amount)) = settle_late_bill {
                            let needs_replay = match user_watermarks.get(&uid) {
                                Some(wm) => seq > wm.wal_seq,
                                None => seq > checkpoint_wal_seq,
                            };
                            if needs_replay {
                                seg.record_billing_seq(seq);
                                report.uncheckpointed_billing.push(BillingEvent {
                                    parent_msg_id,
                                    part_no,
                                    uid,
                                    amount,
                                });
                            }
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
        let mut total_queued: usize = 0;
        let now = Utc::now();

        for (rid, (seg_id, leased, retry_due)) in pending {
            record_to_segment.insert(rid, seg_id);
            match retry_due {
                Some(due) if due > now => {
                    report.recovered_retries += 1;
                    let delay = (due - now).to_std().unwrap_or(Duration::ZERO);
                    let _ = delay_tx.send(DelayCommand::ScheduleRetry {
                        delay,
                        part: Box::new(leased),
                    });
                }
                _ => {
                    report.recovered_pending += 1;
                    total_queued += 1;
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
            total_queued: AtomicUsize::new(total_queued),
            active_delay_timers: AtomicUsize::new(0),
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

    /// Returns total parts currently queued across all in-memory partition queues.
    pub fn total_queued_count(&self) -> usize {
        self.shared.total_queued.load(Ordering::Acquire)
    }

    /// Returns the current number of active entries inside the background `DelayQueue`.
    pub fn active_delay_timer_count(&self) -> usize {
        self.shared.active_delay_timers.load(Ordering::Acquire)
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
    async fn append_ingress_with_options(
        &self,
        env: IngressEnvelope,
        skip_early_recovery: bool,
    ) -> StoreResult<RecordId> {
        let max_depth = self.shared.config.max_queue_depth;
        if max_depth > 0 {
            let current = self.shared.total_queued.load(Ordering::Acquire);
            if current.saturating_add(env.parts.len()) > max_depth {
                return Err(StoreError::QueueFull {
                    current,
                    max: max_depth,
                });
            }
        }

        let tx = self.sender()?;
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(WalCommand::Ingress {
            env: Box::new(env),
            skip_early_recovery,
            reply: reply_tx,
        })
        .await
        .map_err(|_| StoreError::ChannelClosed)?;
        reply_rx.await.map_err(|_| StoreError::ChannelClosed)?
    }

    async fn lookup_dlq_record(
        &self,
        id: &str,
        op: &'static str,
    ) -> StoreResult<Option<StoredDlqRecord>> {
        let shared = self.shared.clone();
        let key_bytes = id.as_bytes().to_vec();
        tokio::task::spawn_blocking(move || -> StoreResult<Option<StoredDlqRecord>> {
            shared
                .dlq
                .get(&key_bytes)?
                .map(|raw| StoredDlqRecord::decode(&raw))
                .transpose()
        })
        .await
        .map_err(|e| StoreError::Internal(format!("{op} lookup join error: {e}")))?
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
        self.append_ingress_with_options(env, false).await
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
                if q.is_empty() && q.capacity() > QUEUE_SHRINK_THRESHOLD {
                    q.shrink_to(QUEUE_SHRINK_TARGET);
                }
            }
        }

        if !leased.is_empty() {
            self.shared
                .total_queued
                .fetch_sub(leased.len(), Ordering::AcqRel);
            let mut in_flight = self.shared.in_flight.lock();
            for item in &mut leased {
                let lease_gen = self.shared.next_lease_gen.fetch_add(1, Ordering::Relaxed);
                item.lease_generation = lease_gen;
                in_flight.insert(
                    item.record_id.0,
                    InFlightEntry {
                        part: item.clone(),
                        generation: lease_gen,
                        timer_generation: lease_gen,
                        settling: false,
                        lease_expired_while_settling: false,
                    },
                );
                let _ = self.shared.delay_tx.send(DelayCommand::ScheduleLease {
                    record_id: item.record_id.0,
                    generation: lease_gen,
                    delay: lease_ttl,
                });
            }
        }

        Ok(leased)
    }

    async fn extend_lease(&self, record_id: RecordId, ttl: Duration) -> StoreResult<bool> {
        let mut in_flight = self.shared.in_flight.lock();
        let Some(entry) = in_flight.get_mut(&record_id.0) else {
            return Ok(false);
        };
        if entry.settling {
            return Ok(false);
        }
        let timer_gen = self.shared.next_lease_gen.fetch_add(1, Ordering::Relaxed);
        entry.timer_generation = timer_gen;
        entry.lease_expired_while_settling = false;
        let _ = self.shared.delay_tx.send(DelayCommand::ScheduleLease {
            record_id: record_id.0,
            generation: timer_gen,
            delay: ttl,
        });
        Ok(true)
    }

    async fn settle_egress(&self, disp: EgressDisposition) -> StoreResult<()> {
        // Inspect `in_flight` under lock without removing the entry until `fjall` commit + persist
        // succeed inside `flush_batch`, fencing stale lease generations immediately.
        let (expected_generation, retry_part, dlq_part) = {
            let in_flight = self.shared.in_flight.lock();
            let entry = in_flight.get(&disp.record_id.0);

            let expected_generation = if disp.lease_generation != 0 {
                match entry {
                    Some(e) if e.generation == disp.lease_generation => Some(e.generation),
                    other => {
                        warn!(
                            record_id = disp.record_id.0,
                            disp_gen = disp.lease_generation,
                            current_gen = ?other.map(|e| e.generation),
                            "fencing stale settle_egress disposition"
                        );
                        return Ok(());
                    }
                }
            } else {
                match entry {
                    Some(e) => Some(e.generation),
                    None => {
                        if matches!(
                            disp.outcome,
                            EgressOutcome::RetryAt { .. } | EgressOutcome::DeadLetter { .. }
                        ) {
                            warn!(
                                record_id = disp.record_id.0,
                                "ignoring legacy RetryAt/DeadLetter settle_egress for non-in-flight record"
                            );
                            return Ok(());
                        }
                        None
                    }
                }
            };

            match &disp.outcome {
                EgressOutcome::RetryAt { .. } => {
                    let part = entry.map(|e| {
                        let mut p = Box::new(e.part.clone());
                        p.attempts = p.attempts.saturating_add(1);
                        p.lease_generation = 0;
                        p
                    });
                    (expected_generation, part, None)
                }
                EgressOutcome::DeadLetter { .. } => {
                    let part = entry.map(|e| Box::new(e.part.clone()));
                    (expected_generation, None, part)
                }
                EgressOutcome::Ack { .. } => (expected_generation, None, None),
            }
        };

        let tx = self.sender()?;
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(WalCommand::Settle {
            disp,
            expected_generation,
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
                match StoredDlqRecord::decode(&v) {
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

    async fn peek_dlq(&self, id: &str) -> StoreResult<Option<DlqReplayMeta>> {
        let _guard = self.shared.dlq_op_lock.lock().await;
        Ok(self
            .lookup_dlq_record(id, "peek_dlq")
            .await?
            .map(|rec| DlqReplayMeta {
                cid: rec.entry.cid,
                part_no: rec.part.part_no,
                charge: rec.charge,
            }))
    }

    async fn replay_dlq_with_options(&self, id: &str, opts: ReplayDlqOptions) -> StoreResult<bool> {
        let _guard = self.shared.dlq_op_lock.lock().await;
        let Some(mut rec) = self.lookup_dlq_record(id, "replay_dlq").await? else {
            return Ok(false);
        };

        // Refresh timestamps so age/validity-expired messages do not immediately re-dead-letter.
        refresh_replayed_part_timestamps(&mut rec.part);

        if let Some(new_id) = opts.new_parent_msg_id {
            rec.part.parent_msg_id = new_id;
        }

        let replay_charge = match opts.charge {
            Some(override_charge) => override_charge,
            None => rec.charge.map(|mut c| {
                // Legacy complimentary behavior: zero upfront early balance & parts count so crash
                // recovery never double-charges early quota while preserving `uid` & `late`.
                c.early = Money::ZERO;
                c.parts = 0;
                c
            }),
        };

        let env = IngressEnvelope {
            parent_msg_id: rec.part.parent_msg_id,
            parts: smallvec![rec.part],
            charge: replay_charge,
            dlr_origin: rec.dlr_origin,
        };
        self.append_ingress_with_options(env, opts.skip_early_charge_recovery)
            .await?;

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
                    Some(target) => match StoredDlqRecord::decode(&v) {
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
        seg: Arc<SegmentState>,
        seq: u64,
        encoded_bytes: u64,
        has_billing: bool,
        parts: Vec<LeasedPart>,
    },
    Settle {
        reply: oneshot::Sender<StoreResult<()>>,
        record_id: u64,
        expected_generation: Option<u64>,
        timer_generation: Option<u64>,
        seg: Arc<SegmentState>,
        seq: u64,
        encoded_bytes: u64,
        is_terminal: bool,
        has_late_bill: bool,
        retry_schedule: Option<(Box<LeasedPart>, DateTime<Utc>)>,
    },
    Flush {
        reply: oneshot::Sender<StoreResult<()>>,
    },
}

enum CompletedReply {
    Ingress {
        reply: oneshot::Sender<StoreResult<RecordId>>,
        base_record_id: RecordId,
    },
    Unit {
        reply: oneshot::Sender<StoreResult<()>>,
    },
}

fn flush_batch(shared: &SharedState, mut batch: Vec<WalCommand>) -> Vec<WalCommand> {
    let mut write_batch = shared.db.batch().durability(None);
    let mut replies: Vec<PendingReply> = Vec::with_capacity(batch.len());
    let mut rotated_segments: Vec<Arc<SegmentState>> = Vec::new();
    let mut write_err: Option<StoreError> = None;
    let mut touched_write = false;
    let mut staged_seg_stats: HashMap<u64, (usize, u64)> = HashMap::new();
    let mut staged_queued: usize = 0;
    let max_depth = shared.config.max_queue_depth;

    for cmd in batch.drain(..) {
        match cmd {
            WalCommand::Ingress {
                env,
                skip_early_recovery,
                reply,
            } => {
                if max_depth > 0 {
                    let current = shared
                        .total_queued
                        .load(Ordering::Acquire)
                        .saturating_add(staged_queued);
                    if current.saturating_add(env.parts.len()) > max_depth {
                        let _ = reply.send(Err(StoreError::QueueFull {
                            current,
                            max: max_depth,
                        }));
                        continue;
                    }
                }

                let active_id = shared.active_seg_id.load(Ordering::Acquire);
                let (staged_e, staged_b) =
                    staged_seg_stats.get(&active_id).copied().unwrap_or((0, 0));
                let seg = match shared.rotate_if_needed(staged_e, staged_b) {
                    Ok((s, rotated)) => {
                        if let Some(old_seg) = rotated {
                            rotated_segments.push(old_seg);
                        }
                        s
                    }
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
                let has_billing = !skip_early_recovery
                    && env.charge.as_ref().is_some_and(|c| {
                        c.early > Money::ZERO || c.late > Money::ZERO || c.parts > 0
                    });

                let wal_entry = WalEntry::Ingress {
                    base_record_id: base_rid,
                    env: env.clone(),
                    skip_early_recovery,
                };
                let encoded = wal_entry.encode();

                let key_bytes = seq.to_be_bytes();
                let entry_bytes = (key_bytes.len() + encoded.len()) as u64;
                let entry_ref = staged_seg_stats.entry(seg.id).or_insert((0, 0));
                entry_ref.0 += 1;
                entry_ref.1 += entry_bytes;
                staged_queued = staged_queued.saturating_add(env.parts.len());

                write_batch.insert(&seg.keyspace, key_bytes, encoded);
                touched_write = true;

                let mut leased_parts = Vec::with_capacity(env.parts.len());
                for (idx, part) in env.parts.into_iter().enumerate() {
                    let rid = base_rid + idx as u64;
                    leased_parts.push(LeasedPart {
                        record_id: RecordId(rid),
                        part,
                        charge: env.charge.clone(),
                        dlr_origin: env.dlr_origin.clone(),
                        attempts: 0,
                        lease_generation: 0,
                    });
                }

                replies.push(PendingReply::Ingress {
                    reply,
                    base_record_id: RecordId(base_rid),
                    seg,
                    seq,
                    encoded_bytes: entry_bytes,
                    has_billing,
                    parts: leased_parts,
                });
            }
            WalCommand::Settle {
                disp,
                expected_generation,
                retry_part,
                dlq_part,
                reply,
            } => {
                let record_id = disp.record_id.0;
                let (settled_gen, settled_timer_gen) = match expected_generation {
                    Some(expected_gen) => {
                        let mut in_flight = shared.in_flight.lock();
                        let Some(entry) = in_flight.get_mut(&record_id) else {
                            warn!(
                                record_id,
                                expected_gen,
                                "fencing stale settle_egress in flusher: record no longer in flight"
                            );
                            let _ = reply.send(Ok(()));
                            continue;
                        };
                        if entry.generation != expected_gen || entry.settling {
                            warn!(
                                record_id,
                                expected_gen,
                                current_gen = entry.generation,
                                settling = entry.settling,
                                "fencing stale or duplicate settle_egress in flusher"
                            );
                            let _ = reply.send(Ok(()));
                            continue;
                        }
                        entry.settling = true;
                        (Some(expected_gen), Some(entry.timer_generation))
                    }
                    None => {
                        // Lock `record_to_segment` before `in_flight` to preserve the global
                        // `record_to_segment -> segments -> in_flight -> queues` lock order.
                        let r2s = shared.record_to_segment.lock();
                        let in_flight = shared.in_flight.lock();
                        if !r2s.contains_key(&record_id) || in_flight.contains_key(&record_id) {
                            warn!(
                                record_id,
                                "fencing duplicate or stale legacy settle_egress in flusher"
                            );
                            let _ = reply.send(Ok(()));
                            continue;
                        }
                        (None, None)
                    }
                };

                let active_id = shared.active_seg_id.load(Ordering::Acquire);
                let (staged_e, staged_b) =
                    staged_seg_stats.get(&active_id).copied().unwrap_or((0, 0));
                let seg = match shared.rotate_if_needed(staged_e, staged_b) {
                    Ok((s, rotated)) => {
                        if let Some(old_seg) = rotated {
                            rotated_segments.push(old_seg);
                        }
                        s
                    }
                    Err(e) => {
                        clear_settling_and_rearm(shared, record_id, settled_gen);
                        let _ = reply.send(Err(e));
                        continue;
                    }
                };

                let seq = shared.next_wal_seq.fetch_add(1, Ordering::AcqRel);
                let mut retry_schedule = None;
                let has_late_bill = disp.settle_late_bill.is_some();
                let is_terminal = !matches!(disp.outcome, EgressOutcome::RetryAt { .. });

                let wal_entry = match disp.outcome {
                    EgressOutcome::Ack {
                        smsc_msg_id,
                        status,
                    } => WalEntry::Terminal {
                        record_id,
                        parent_msg_id: disp.parent_msg_id,
                        part_no: disp.part_no,
                        outcome: TerminalOutcome::Ack {
                            smsc_msg_id,
                            status,
                        },
                        settle_late_bill: disp.settle_late_bill,
                    },
                    EgressOutcome::DeadLetter { reason } => {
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
                            let dlq_encoded = stored.encode();
                            write_batch.insert(&shared.dlq, dlq_id.as_bytes(), dlq_encoded);
                        }
                        WalEntry::Terminal {
                            record_id,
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
                            record_id,
                            due,
                            reason,
                            attempts,
                        }
                    }
                };

                let encoded = wal_entry.encode();

                let key_bytes = seq.to_be_bytes();
                let entry_bytes = (key_bytes.len() + encoded.len()) as u64;
                let entry_ref = staged_seg_stats.entry(seg.id).or_insert((0, 0));
                entry_ref.0 += 1;
                entry_ref.1 += entry_bytes;

                write_batch.insert(&seg.keyspace, key_bytes, encoded);
                touched_write = true;

                replies.push(PendingReply::Settle {
                    reply,
                    record_id,
                    expected_generation: settled_gen,
                    timer_generation: settled_timer_gen,
                    seg,
                    seq,
                    encoded_bytes: entry_bytes,
                    is_terminal,
                    has_late_bill,
                    retry_schedule,
                });
            }
            WalCommand::Flush { reply } => {
                replies.push(PendingReply::Flush { reply });
            }
        }
    }

    // Commit and persist to disk BEFORE mutating any in-memory tracking (`in_flight`,
    // `live_entries`, `record_to_segment`, `queues`).
    if touched_write {
        if let Err(e) = write_batch.commit() {
            write_err = Some(StoreError::Fjall(e));
        } else if let Err(e) = shared.db.persist(shared.config.sync_mode) {
            write_err = Some(StoreError::Fjall(e));
        }
    }

    if let Some(err) = write_err {
        if !rotated_segments.is_empty() {
            for seg in &rotated_segments {
                seg.sealed.store(true, Ordering::Release);
            }
            shared.try_reap_segments();
        }
        let msg = err.to_string();
        for item in replies {
            let e = StoreError::Internal(msg.clone());
            match item {
                PendingReply::Ingress { reply, .. } => {
                    let _ = reply.send(Err(e));
                }
                PendingReply::Settle {
                    reply,
                    record_id,
                    expected_generation,
                    ..
                } => {
                    clear_settling_and_rearm(shared, record_id, expected_generation);
                    let _ = reply.send(Err(e));
                }
                PendingReply::Flush { reply } => {
                    let _ = reply.send(Err(e));
                }
            }
        }
        return batch;
    }

    let now = Utc::now();
    let mut decremented_segments = false;
    let mut completed_replies: Vec<CompletedReply> = Vec::with_capacity(replies.len());

    for item in replies {
        match item {
            PendingReply::Ingress {
                reply,
                base_record_id,
                seg,
                seq,
                encoded_bytes,
                has_billing,
                parts,
            } => {
                if has_billing {
                    seg.record_billing_seq(seq);
                }
                seg.entry_count.fetch_add(1, Ordering::Relaxed);
                seg.byte_count.fetch_add(encoded_bytes, Ordering::Relaxed);
                seg.live_entries.fetch_add(parts.len(), Ordering::AcqRel);

                {
                    let mut r2s = shared.record_to_segment.lock();
                    for part in &parts {
                        r2s.insert(part.record_id.0, seg.id);
                    }
                }
                for part in parts {
                    shared.enqueue_ready(part);
                }
                completed_replies.push(CompletedReply::Ingress {
                    reply,
                    base_record_id,
                });
            }
            PendingReply::Settle {
                reply,
                record_id,
                expected_generation,
                timer_generation,
                seg,
                seq,
                encoded_bytes,
                is_terminal,
                has_late_bill,
                retry_schedule,
            } => {
                if has_late_bill {
                    seg.record_billing_seq(seq);
                }
                seg.entry_count.fetch_add(1, Ordering::Relaxed);
                seg.byte_count.fetch_add(encoded_bytes, Ordering::Relaxed);

                // Remove from `record_to_segment` BEFORE `in_flight` so `DelayedWork::Retry`
                // cannot observe `r2s.contains(id) && !in_flight.contains(id)` mid-settle, and
                // drop `in_flight` only if the generation still matches.
                if is_terminal {
                    let mut r2s = shared.record_to_segment.lock();
                    if let Some(origin_seg_id) = r2s.remove(&record_id)
                        && let Some(origin_seg) =
                            shared.segments.lock().get(&origin_seg_id).cloned()
                    {
                        origin_seg.live_entries.fetch_sub(1, Ordering::AcqRel);
                        decremented_segments = true;
                    }
                    if let Some(expected_gen) = expected_generation {
                        let mut inf = shared.in_flight.lock();
                        if inf
                            .get(&record_id)
                            .is_some_and(|e| e.generation == expected_gen)
                        {
                            inf.remove(&record_id);
                        }
                    }
                } else if let Some(expected_gen) = expected_generation {
                    let mut inf = shared.in_flight.lock();
                    if inf
                        .get(&record_id)
                        .is_some_and(|e| e.generation == expected_gen)
                    {
                        inf.remove(&record_id);
                    }
                }

                if let Some(timer_gen) = timer_generation {
                    let _ = shared.delay_tx.send(DelayCommand::CancelLease {
                        record_id,
                        generation: timer_gen,
                    });
                }
                if is_terminal {
                    let _ = shared
                        .delay_tx
                        .send(DelayCommand::CancelRetry { record_id });
                }

                if let Some((mut part, due)) = retry_schedule {
                    part.lease_generation = 0;
                    if due <= now {
                        shared.enqueue_ready(*part);
                    } else {
                        let delay = (due - now).to_std().unwrap_or(Duration::ZERO);
                        let _ = shared
                            .delay_tx
                            .send(DelayCommand::ScheduleRetry { delay, part });
                    }
                }
                completed_replies.push(CompletedReply::Unit { reply });
            }
            PendingReply::Flush { reply } => {
                completed_replies.push(CompletedReply::Unit { reply });
            }
        }
    }

    // Seal rotated-out segments only after post-commit `live_entries` / `max_billing_seq` updates
    // are visible, and reap completed segments BEFORE waking any awaiting callers so callers
    // immediately observe the post-reap segment count without racing the flusher task.
    for seg in &rotated_segments {
        seg.sealed.store(true, Ordering::Release);
    }
    if decremented_segments || !rotated_segments.is_empty() {
        shared.try_reap_segments();

        // Reclaim oversized HashMap capacity after large burst backlogs drain.
        let mut r2s = shared.record_to_segment.lock();
        if r2s.capacity() > MAP_SHRINK_THRESHOLD && r2s.len().saturating_mul(4) < r2s.capacity() {
            let target = r2s.len().max(MAP_SHRINK_MIN_TARGET).saturating_mul(2);
            r2s.shrink_to(target);
        }
        drop(r2s);

        let mut inf = shared.in_flight.lock();
        if inf.capacity() > MAP_SHRINK_THRESHOLD && inf.len().saturating_mul(4) < inf.capacity() {
            let target = inf.len().max(MAP_SHRINK_MIN_TARGET).saturating_mul(2);
            inf.shrink_to(target);
        }
    }

    for item in completed_replies {
        match item {
            CompletedReply::Ingress {
                reply,
                base_record_id,
            } => {
                let _ = reply.send(Ok(base_record_id));
            }
            CompletedReply::Unit { reply } => {
                let _ = reply.send(Ok(()));
            }
        }
    }

    batch
}

fn clear_settling_and_rearm(
    shared: &SharedState,
    record_id: u64,
    expected_generation: Option<u64>,
) {
    let Some(expected_gen) = expected_generation else {
        return;
    };
    let mut in_flight = shared.in_flight.lock();
    if let Some(entry) = in_flight.get_mut(&record_id)
        && entry.generation == expected_gen
    {
        entry.settling = false;
        if entry.lease_expired_while_settling {
            entry.lease_expired_while_settling = false;
            let _ = shared.delay_tx.send(DelayCommand::ScheduleLease {
                record_id,
                generation: entry.timer_generation,
                delay: Duration::ZERO,
            });
        }
    }
}

fn handle_delay_command(
    shared: &SharedState,
    delay_queue: &mut DelayQueue<DelayedWork>,
    lease_keys: &mut HashMap<u64, (delay_queue::Key, u64)>,
    retry_keys: &mut HashMap<u64, delay_queue::Key>,
    cmd: DelayCommand,
) {
    match cmd {
        DelayCommand::ScheduleRetry { delay, part } => {
            let rid = part.record_id.0;
            if let Some(old_key) = retry_keys.remove(&rid) {
                let _ = delay_queue.try_remove(&old_key);
            }
            let key = delay_queue.insert(DelayedWork::Retry { part }, delay);
            retry_keys.insert(rid, key);
        }
        DelayCommand::ScheduleLease {
            record_id,
            generation,
            delay,
        } => {
            if lease_keys
                .get(&record_id)
                .is_some_and(|&(_, stored_gen)| generation < stored_gen)
            {
                return;
            }
            if let Some((old_key, _)) = lease_keys.remove(&record_id) {
                let _ = delay_queue.try_remove(&old_key);
            }
            let key = delay_queue.insert(
                DelayedWork::LeaseExpiry {
                    record_id,
                    generation,
                },
                delay,
            );
            lease_keys.insert(record_id, (key, generation));
        }
        DelayCommand::CancelLease {
            record_id,
            generation,
        } => {
            if lease_keys
                .get(&record_id)
                .is_some_and(|&(_, stored_gen)| stored_gen == generation)
                && let Some((old_key, _)) = lease_keys.remove(&record_id)
            {
                let _ = delay_queue.try_remove(&old_key);
            }
        }
        DelayCommand::CancelRetry { record_id } => {
            if let Some(old_key) = retry_keys.remove(&record_id) {
                let _ = delay_queue.try_remove(&old_key);
            }
        }
    }
    shared
        .active_delay_timers
        .store(delay_queue.len(), Ordering::Release);
}

fn handle_expired_delay(
    shared: &SharedState,
    lease_keys: &mut HashMap<u64, (delay_queue::Key, u64)>,
    retry_keys: &mut HashMap<u64, delay_queue::Key>,
    expired_key: delay_queue::Key,
    work: DelayedWork,
) {
    match work {
        DelayedWork::Retry { part } => {
            let rid = part.record_id.0;
            if retry_keys.get(&rid).copied() == Some(expired_key) {
                retry_keys.remove(&rid);
            }
            let mut part = *part;
            part.lease_generation = 0;
            let r2s = shared.record_to_segment.lock();
            let inf = shared.in_flight.lock();
            if r2s.contains_key(&rid) && !inf.contains_key(&rid) {
                shared.enqueue_ready(part);
            } else {
                debug!(
                    record_id = rid,
                    "skipping stale DelayedWork::Retry promotion"
                );
            }
        }
        DelayedWork::LeaseExpiry {
            record_id,
            generation,
        } => {
            if lease_keys
                .get(&record_id)
                .is_some_and(|&(k, _)| k == expired_key)
            {
                lease_keys.remove(&record_id);
            }
            let expired_part = {
                let mut in_flight = shared.in_flight.lock();
                if let Some(entry) = in_flight.get_mut(&record_id)
                    && entry.timer_generation == generation
                {
                    if entry.settling {
                        entry.lease_expired_while_settling = true;
                        None
                    } else {
                        in_flight.remove(&record_id).map(|e| e.part)
                    }
                } else {
                    None
                }
            };
            if let Some(mut part) = expired_part {
                part.lease_generation = 0;
                shared.enqueue_front(part);
            }
        }
    }
}

async fn run_delay_promoter(
    shared: Arc<SharedState>,
    mut delay_rx: mpsc::UnboundedReceiver<DelayCommand>,
) {
    let mut delay_queue: DelayQueue<DelayedWork> = DelayQueue::new();
    let mut lease_keys: HashMap<u64, (delay_queue::Key, u64)> = HashMap::new();
    let mut retry_keys: HashMap<u64, delay_queue::Key> = HashMap::new();

    loop {
        tokio::select! {
            maybe_cmd = delay_rx.recv() => {
                match maybe_cmd {
                    Some(cmd) => handle_delay_command(
                        &shared,
                        &mut delay_queue,
                        &mut lease_keys,
                        &mut retry_keys,
                        cmd,
                    ),
                    None => break,
                }
            }
            Some(expired) = poll_fn(|cx| delay_queue.poll_expired(cx)), if !delay_queue.is_empty() => {
                let expired_key = expired.key();
                handle_expired_delay(
                    &shared,
                    &mut lease_keys,
                    &mut retry_keys,
                    expired_key,
                    expired.into_inner(),
                );
                shared.active_delay_timers.store(delay_queue.len(), Ordering::Release);
            }
        }
    }
}

#[cfg(test)]
mod h21_internal_tests {
    use super::*;
    use bytes::Bytes;
    use tempfile::tempdir;

    fn sample_part(cid: &str, parent_msg_id: Uuid) -> MtPart {
        MtPart {
            parent_msg_id,
            part_no: 1,
            total_parts: 1,
            cid: Cid::new_unchecked(cid),
            priority: 0,
            source_addr: CompactString::const_new("ACME"),
            destination_addr: CompactString::const_new("628123"),
            short_message: Bytes::from_static(b"hi"),
            data_coding: 0,
            esm_class: 0,
            registered_delivery: 0,
            validity_period: None,
            schedule_delivery_time: None,
            protocol_id: 0,
            replace_if_present_flag: 0,
            sm_default_msg_id: 0,
            service_type: CompactString::default(),
            source_addr_ton: 5,
            source_addr_npi: 0,
            dest_addr_ton: 1,
            dest_addr_npi: 1,
            custom_tlvs: smallvec![],
            sar_ref: None,
            created_at: Utc::now(),
            expires_at: None,
            traceparent: None,
            client_ref: None,
            uid: None,
            gid: None,
            source_connector: None,
            unit_rate_micros: 0,
            total_charge_micros: 0,
            tags: smallvec![],
        }
    }

    #[tokio::test]
    async fn h21_settling_guard_fences_expiry_extend_and_rearms_on_error() {
        let dir = tempdir().unwrap();
        let (log, _) = StandaloneMessageLog::open(dir.path(), WalConfig::default(), 0).unwrap();
        let key = PartitionKey::new(Cid::new("smpp_01").unwrap(), 0);
        let parent = Uuid::now_v7();
        let rid = log
            .append_ingress(IngressEnvelope {
                parent_msg_id: parent,
                parts: smallvec![sample_part("smpp_01", parent)],
                charge: None,
                dlr_origin: None,
            })
            .await
            .unwrap();

        let leased = log.lease(&key, 1, Duration::from_secs(30)).await.unwrap();
        let item = &leased[0];

        // Mark `settling = true` to simulate an active `flush_batch` commit.
        let timer_gen = {
            let mut inf = log.shared.in_flight.lock();
            let e = inf.get_mut(&rid.0).unwrap();
            e.settling = true;
            e.timer_generation
        };

        // `extend_lease` returns false while settling.
        assert!(
            !log.extend_lease(rid, Duration::from_secs(60))
                .await
                .unwrap()
        );

        // `LeaseExpiry` firing while `settling == true` marks `lease_expired_while_settling`
        // without dropping `in_flight` or re-enqueuing.
        let mut dq = DelayQueue::new();
        let mut lease_keys = HashMap::new();
        let mut retry_keys = HashMap::new();
        let dq_key = dq.insert(
            DelayedWork::LeaseExpiry {
                record_id: rid.0,
                generation: timer_gen,
            },
            Duration::from_secs(10),
        );
        lease_keys.insert(rid.0, (dq_key, timer_gen));

        handle_expired_delay(
            &log.shared,
            &mut lease_keys,
            &mut retry_keys,
            dq_key,
            DelayedWork::LeaseExpiry {
                record_id: rid.0,
                generation: timer_gen,
            },
        );
        assert!(log.shared.in_flight.lock().contains_key(&rid.0));
        assert!(
            log.shared
                .in_flight
                .lock()
                .get(&rid.0)
                .unwrap()
                .lease_expired_while_settling
        );
        assert_eq!(log.pending_count(&key), 0);

        // `CancelLease` with mismatched generation must NOT remove a newer timer.
        handle_delay_command(
            &log.shared,
            &mut dq,
            &mut lease_keys,
            &mut retry_keys,
            DelayCommand::ScheduleLease {
                record_id: rid.0,
                generation: timer_gen + 10,
                delay: Duration::from_secs(30),
            },
        );
        handle_delay_command(
            &log.shared,
            &mut dq,
            &mut lease_keys,
            &mut retry_keys,
            DelayCommand::CancelLease {
                record_id: rid.0,
                generation: timer_gen,
            },
        );
        assert!(lease_keys.contains_key(&rid.0));

        // Commit failure handler clears `settling`, resets `lease_expired_while_settling`,
        // and re-arms lease expiry.
        clear_settling_and_rearm(&log.shared, rid.0, Some(item.lease_generation));
        {
            let inf = log.shared.in_flight.lock();
            let e = inf.get(&rid.0).unwrap();
            assert!(!e.settling);
            assert!(!e.lease_expired_while_settling);
        }

        // Wait briefly for the re-armed zero-delay lease expiry to re-enqueue the part.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while log.pending_count(&key) == 0 {
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // Legacy `RetryAt` / `DeadLetter` with `lease_generation = 0` when not in `in_flight` is a no-op.
        log.settle_egress(EgressDisposition {
            record_id: rid,
            parent_msg_id: parent,
            part_no: 1,
            outcome: EgressOutcome::DeadLetter {
                reason: CompactString::new("legacy-not-in-flight"),
            },
            settle_late_bill: None,
            lease_generation: 0,
        })
        .await
        .unwrap();
        assert!(log.list_dlq(None, 10).await.unwrap().is_empty());

        log.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn h21_flusher_fences_stale_and_duplicate_settles_and_retry_promotion_guards() {
        let dir = tempdir().unwrap();
        let (log, _) = StandaloneMessageLog::open(dir.path(), WalConfig::default(), 0).unwrap();
        let key = PartitionKey::new(Cid::new("smpp_01").unwrap(), 0);
        let parent = Uuid::now_v7();
        let rid = log
            .append_ingress(IngressEnvelope {
                parent_msg_id: parent,
                parts: smallvec![sample_part("smpp_01", parent)],
                charge: None,
                dlr_origin: None,
            })
            .await
            .unwrap();

        let leased = log.lease(&key, 1, Duration::from_secs(30)).await.unwrap();
        let item = leased[0].clone();

        // Directly run `flush_batch` with:
        // 1) wrong expected_generation (stale worker queued before expiry)
        // 2) expected_generation = None while still in_flight
        // 3) duplicate valid settle in the same batch (second sees `settling == true`)
        let (tx1, rx1) = oneshot::channel();
        let (tx2, rx2) = oneshot::channel();
        let (tx3, rx3) = oneshot::channel();
        let (tx4, rx4) = oneshot::channel();
        let mk_ack = |gen_val| EgressDisposition {
            record_id: rid,
            parent_msg_id: parent,
            part_no: 1,
            outcome: EgressOutcome::Ack {
                smsc_msg_id: Some(CompactString::new("ok")),
                status: 0,
            },
            settle_late_bill: None,
            lease_generation: gen_val,
        };
        let batch = vec![
            WalCommand::Settle {
                disp: mk_ack(999),
                expected_generation: Some(999),
                retry_part: None,
                dlq_part: None,
                reply: tx1,
            },
            WalCommand::Settle {
                disp: mk_ack(0),
                expected_generation: None,
                retry_part: None,
                dlq_part: None,
                reply: tx2,
            },
            WalCommand::Settle {
                disp: mk_ack(item.lease_generation),
                expected_generation: Some(item.lease_generation),
                retry_part: None,
                dlq_part: None,
                reply: tx3,
            },
            WalCommand::Settle {
                disp: mk_ack(item.lease_generation),
                expected_generation: Some(item.lease_generation),
                retry_part: None,
                dlq_part: None,
                reply: tx4,
            },
        ];
        flush_batch(&log.shared, batch);
        rx1.await.unwrap().unwrap();
        rx2.await.unwrap().unwrap();
        rx3.await.unwrap().unwrap();
        rx4.await.unwrap().unwrap();

        // Also test `DelayedWork::Retry` skip guard when `record_to_segment` no longer contains rid.
        let mut dq = DelayQueue::new();
        let mut lease_keys = HashMap::new();
        let mut retry_keys = HashMap::new();
        let dq_key = dq.insert(
            DelayedWork::Retry {
                part: Box::new(item.clone()),
            },
            Duration::from_secs(10),
        );
        retry_keys.insert(rid.0, dq_key);
        handle_expired_delay(
            &log.shared,
            &mut lease_keys,
            &mut retry_keys,
            dq_key,
            DelayedWork::Retry {
                part: Box::new(item),
            },
        );
        assert_eq!(log.pending_count(&key), 0);

        log.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn h21_legacy_settle_flush_batch_respects_r2s_before_in_flight_lock_order() {
        let dir = tempdir().unwrap();
        let (log, _) = StandaloneMessageLog::open(dir.path(), WalConfig::default(), 0).unwrap();
        let parent = Uuid::now_v7();
        let rid = log
            .append_ingress(IngressEnvelope {
                parent_msg_id: parent,
                parts: smallvec![sample_part("smpp_01", parent)],
                charge: None,
                dlr_origin: None,
            })
            .await
            .unwrap();

        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (reply_tx, reply_rx) = oneshot::channel();
        let shared = log.shared.clone();
        let disp = EgressDisposition {
            record_id: rid,
            parent_msg_id: parent,
            part_no: 1,
            outcome: EgressOutcome::Ack {
                smsc_msg_id: Some(CompactString::new("ok")),
                status: 0,
            },
            settle_late_bill: None,
            lease_generation: 0,
        };

        // Hold `record_to_segment` on this thread to simulate `handle_expired_delay` (`Retry`),
        // then run `flush_batch` (`Settle` with `expected_generation: None`) on another thread.
        // If `flush_batch` obeys `record_to_segment -> in_flight`, it will block on `r2s`
        // without holding `in_flight`, so `try_lock_for` on `in_flight` will succeed.
        let r2s = log.shared.record_to_segment.lock();
        let handle = std::thread::spawn(move || {
            let _ = ready_tx.send(());
            flush_batch(
                &shared,
                vec![WalCommand::Settle {
                    disp,
                    expected_generation: None,
                    retry_part: None,
                    dlq_part: None,
                    reply: reply_tx,
                }],
            );
        });

        ready_rx.recv().unwrap();
        for _ in 0..25 {
            if log.shared.in_flight.is_locked() {
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }

        let got_in_flight = log
            .shared
            .in_flight
            .try_lock_for(Duration::from_millis(100))
            .is_some();
        drop(r2s);

        handle.join().unwrap();
        reply_rx.await.unwrap().unwrap();
        assert!(
            got_in_flight,
            "flush_batch(Settle, expected_generation=None) locked in_flight before record_to_segment"
        );

        log.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn h21_out_of_order_schedule_lease_does_not_cancel_newer_timer() {
        let dir = tempdir().unwrap();
        let (log, _) = StandaloneMessageLog::open(dir.path(), WalConfig::default(), 0).unwrap();
        let key = PartitionKey::new(Cid::new("smpp_01").unwrap(), 0);
        let parent = Uuid::now_v7();
        let rid = log
            .append_ingress(IngressEnvelope {
                parent_msg_id: parent,
                parts: smallvec![sample_part("smpp_01", parent)],
                charge: None,
                dlr_origin: None,
            })
            .await
            .unwrap();

        let leased = log.lease(&key, 1, Duration::from_secs(30)).await.unwrap();
        let item = leased[0].clone();
        let newer_gen = item.lease_generation + 5;
        {
            let mut inf = log.shared.in_flight.lock();
            inf.get_mut(&rid.0).unwrap().timer_generation = newer_gen;
        }

        let mut dq = DelayQueue::new();
        let mut lease_keys = HashMap::new();
        let mut retry_keys = HashMap::new();

        // Install newer timer generation first, then deliver a stale lower-generation command.
        handle_delay_command(
            &log.shared,
            &mut dq,
            &mut lease_keys,
            &mut retry_keys,
            DelayCommand::ScheduleLease {
                record_id: rid.0,
                generation: newer_gen,
                delay: Duration::from_secs(30),
            },
        );
        handle_delay_command(
            &log.shared,
            &mut dq,
            &mut lease_keys,
            &mut retry_keys,
            DelayCommand::ScheduleLease {
                record_id: rid.0,
                generation: item.lease_generation,
                delay: Duration::from_millis(5),
            },
        );

        assert_eq!(
            lease_keys.get(&rid.0).map(|&(_, g)| g),
            Some(newer_gen),
            "stale ScheduleLease must not overwrite newer lease timer"
        );
        assert_eq!(dq.len(), 1);

        // Equal generation (e.g. clear_settling_and_rearm) must still be accepted.
        handle_delay_command(
            &log.shared,
            &mut dq,
            &mut lease_keys,
            &mut retry_keys,
            DelayCommand::ScheduleLease {
                record_id: rid.0,
                generation: newer_gen,
                delay: Duration::ZERO,
            },
        );
        assert_eq!(lease_keys.get(&rid.0).map(|&(_, g)| g), Some(newer_gen));
        assert_eq!(dq.len(), 1);

        let active_key = lease_keys.get(&rid.0).unwrap().0;
        handle_expired_delay(
            &log.shared,
            &mut lease_keys,
            &mut retry_keys,
            active_key,
            DelayedWork::LeaseExpiry {
                record_id: rid.0,
                generation: newer_gen,
            },
        );
        assert!(!log.shared.in_flight.lock().contains_key(&rid.0));
        assert_eq!(log.pending_count(&key), 1);

        // Verify concurrent `extend_lease` calls emit strictly monotonic `ScheduleLease`
        // generations onto `delay_tx` (serialized by holding `in_flight` across send).
        let (delay_tx, mut delay_rx) = mpsc::unbounded_channel();
        let test_shared = Arc::new(SharedState {
            db: log.shared.db.clone(),
            dlq: log.shared.dlq.clone(),
            dlq_op_lock: AsyncMutex::new(()),
            config: log.shared.config.clone(),
            next_wal_seq: AtomicU64::new(1),
            next_record_id: AtomicU64::new(1),
            checkpoint_seq: AtomicU64::new(0),
            next_lease_gen: AtomicU64::new(100),
            total_queued: AtomicUsize::new(0),
            active_delay_timers: AtomicUsize::new(0),
            segments: Mutex::new(BTreeMap::new()),
            active_seg_id: AtomicU64::new(1),
            record_to_segment: Mutex::new(HashMap::new()),
            queues: Mutex::new(HashMap::new()),
            in_flight: Mutex::new(HashMap::new()),
            delay_tx,
        });
        test_shared.in_flight.lock().insert(
            rid.0,
            InFlightEntry {
                part: item,
                generation: 100,
                timer_generation: 100,
                settling: false,
                lease_expired_while_settling: false,
            },
        );
        let test_log = Arc::new(StandaloneMessageLog {
            shared: test_shared,
            cmd_tx: Mutex::new(None),
            flusher_handle: Mutex::new(None),
            delay_handle: Mutex::new(None),
        });

        let rt = tokio::runtime::Handle::current();
        let mut joins = Vec::new();
        for _ in 0..4 {
            let l = test_log.clone();
            let h = rt.clone();
            joins.push(std::thread::spawn(move || {
                for _ in 0..50 {
                    assert!(
                        h.block_on(l.extend_lease(rid, Duration::from_secs(30)))
                            .unwrap()
                    );
                    std::thread::yield_now();
                }
            }));
        }
        for j in joins {
            j.join().unwrap();
        }
        let mut prev_gen = 0;
        let mut seen = 0;
        while let Ok(cmd) = delay_rx.try_recv() {
            if let DelayCommand::ScheduleLease { generation, .. } = cmd {
                assert!(
                    generation > prev_gen,
                    "ScheduleLease arrived out of order: {generation} <= {prev_gen}"
                );
                prev_gen = generation;
                seen += 1;
            }
        }
        assert_eq!(seen, 200);

        // Also verify `clear_settling_and_rearm` sends `ScheduleLease` before releasing `in_flight`.
        {
            let mut inf = test_log.shared.in_flight.lock();
            let entry = inf.get_mut(&rid.0).unwrap();
            entry.settling = true;
            entry.lease_expired_while_settling = true;
        }
        clear_settling_and_rearm(&test_log.shared, rid.0, Some(100));
        match delay_rx.try_recv() {
            Ok(DelayCommand::ScheduleLease {
                record_id,
                generation,
                delay,
            }) => {
                assert_eq!(record_id, rid.0);
                assert_eq!(generation, prev_gen);
                assert_eq!(delay, Duration::ZERO);
            }
            other => panic!(
                "expected ScheduleLease from clear_settling_and_rearm, got {:?}",
                other.is_ok()
            ),
        }

        log.shutdown().await.unwrap();
    }
}
