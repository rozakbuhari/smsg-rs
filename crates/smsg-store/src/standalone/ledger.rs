use crate::error::StoreResult;
use crate::standalone::config::{init_schema, open_sqlite_pool};
use crate::traits::{
    BillingEvent, ChargeReservation, ChargeSpec, ChargeToken, FastCharge, Ledger, QuotaOp,
    RefundEvent,
};
use chrono::Utc;
use moka::sync::Cache;
use parking_lot::{Mutex, RwLock};
use smsg_core::{GatewayError, Money, MtQuotas, Uid};
use sqlx::{Row, SqlitePool};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::Mutex as AsyncMutex;
use uuid::Uuid;

const SETTLE_DEDUP_CAPACITY: u64 = 2_000_000;
const SETTLED_BILLS_RETENTION_SECS: i64 = 7 * 24 * 3600;

/// Per-user checkpoint watermark persisted in SQLite `user_quotas`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct UserCheckpointWatermark {
    pub wal_seq: u64,
    pub lease_seq: u32,
}

impl UserCheckpointWatermark {
    /// Returns `true` if a WAL early charge at `(wal_seq, lease_seq)` is already reflected in
    /// the persisted SQLite balance snapshot for this user.
    pub fn covers_early_charge(&self, seq: u64, lease_seq: u32) -> bool {
        if seq <= self.wal_seq {
            return true;
        }
        if lease_seq > 0 && self.lease_seq > 0 {
            let diff = lease_seq.wrapping_sub(self.lease_seq) as i32;
            if diff <= 0 {
                return true;
            }
        }
        false
    }
}

/// Computes the late-billing escrow amount for a `ChargeSpec`:
/// - For normal split-billed submissions (`required_balance > early_charge` and `late_charge > 0`),
///   escrows `min(late_charge * parts, required_balance - early_charge)` so concurrent submissions
///   cannot overdraft against un-escrowed balance.
/// - For full-upfront (`early_decrement_percent == 100`) or crash-recovery early-only replays
///   (`required_balance == early_charge`), returns `0`.
pub(crate) fn compute_escrow_micros(spec: &ChargeSpec) -> i64 {
    let early = spec.early_charge.micros();
    let req = spec.required_balance.micros();
    let late_per_part = spec.late_charge.micros();
    if req > early && late_per_part > 0 {
        let late_total = late_per_part.saturating_mul(i64::from(spec.parts.max(1)));
        late_total.min(req.saturating_sub(early)).max(0)
    } else {
        0
    }
}

struct UserQuotaState {
    balance_micros: Option<i64>,
    escrowed_micros: i64,
    sms_count: Option<i64>,
    early_percent: Option<u8>,
    http_throughput: Option<f64>,
    smpps_throughput: Option<f64>,
    next_lease_seq: u32,
    last_issued_lease_seq: u32,
    dirty_version: u64,
    checkpointed_version: u64,
    persisted_wal_seq: u64,
    persisted_lease_seq: u32,
    /// Settled/refunded dedup keys applied to this user since the last SQLite commit.
    /// Captured atomically alongside `balance_micros`/`escrowed_micros` under `self.state`.
    pending_settled: Vec<(Uuid, u8, i64)>,
}

struct UserQuotaAtomics {
    state: Mutex<UserQuotaState>,
}

struct UserSnapshot {
    quotas: MtQuotas,
    escrowed_micros: i64,
    dirty_version: u64,
    is_dirty: bool,
    lease_seq: u32,
    persisted_wal_seq: u64,
    pending_settled: Vec<(Uuid, u8, i64)>,
}

impl UserQuotaAtomics {
    fn from_quotas(
        q: &MtQuotas,
        escrowed_micros: i64,
        persisted_wal_seq: u64,
        persisted_lease_seq: u32,
    ) -> Self {
        let mut next_lease_seq = persisted_lease_seq.wrapping_add(1);
        if next_lease_seq == 0 {
            next_lease_seq = 1;
        }
        Self {
            state: Mutex::new(UserQuotaState {
                balance_micros: q.balance.map(Money::micros),
                escrowed_micros: if q.balance.is_some() {
                    escrowed_micros.max(0)
                } else {
                    0
                },
                sms_count: q
                    .submit_sm_count
                    .map(|c| i64::try_from(c).unwrap_or(i64::MAX)),
                early_percent: q.early_decrement_percent.map(|p| p.clamp(1, 100)),
                http_throughput: q.http_throughput,
                smpps_throughput: q.smpps_throughput,
                next_lease_seq,
                last_issued_lease_seq: persisted_lease_seq,
                dirty_version: 0,
                checkpointed_version: 0,
                persisted_wal_seq,
                persisted_lease_seq,
                pending_settled: Vec::new(),
            }),
        }
    }

    fn snapshot_quotas(st: &UserQuotaState) -> MtQuotas {
        MtQuotas {
            balance: st.balance_micros.map(Money::from_micros),
            early_decrement_percent: st.early_percent,
            submit_sm_count: st.sms_count.map(|c| u64::try_from(c.max(0)).unwrap_or(0)),
            http_throughput: st.http_throughput,
            smpps_throughput: st.smpps_throughput,
        }
    }

    fn snapshot(&self) -> MtQuotas {
        let st = self.state.lock();
        Self::snapshot_quotas(&st)
    }

    fn snapshot_for_checkpoint(&self) -> UserSnapshot {
        let mut st = self.state.lock();
        UserSnapshot {
            quotas: Self::snapshot_quotas(&st),
            escrowed_micros: st.escrowed_micros.max(0),
            dirty_version: st.dirty_version,
            is_dirty: st.dirty_version > st.checkpointed_version,
            lease_seq: st.last_issued_lease_seq,
            persisted_wal_seq: st.persisted_wal_seq,
            pending_settled: std::mem::take(&mut st.pending_settled),
        }
    }

    fn restore_pending_settled(&self, keys: Vec<(Uuid, u8, i64)>) {
        if keys.is_empty() {
            return;
        }
        let mut st = self.state.lock();
        st.pending_settled.extend(keys);
    }

    fn mark_checkpointed(&self, dirty_version: u64, wal_seq: u64, lease_seq: u32) {
        let mut st = self.state.lock();
        st.checkpointed_version = st.checkpointed_version.max(dirty_version);
        st.persisted_wal_seq = st.persisted_wal_seq.max(wal_seq);
        st.persisted_lease_seq = lease_seq;
    }

    fn watermark(&self) -> UserCheckpointWatermark {
        let st = self.state.lock();
        UserCheckpointWatermark {
            wal_seq: st.persisted_wal_seq,
            lease_seq: st.persisted_lease_seq,
        }
    }

    fn escrowed_balance(&self) -> Money {
        let st = self.state.lock();
        Money::from_micros(st.escrowed_micros)
    }

    fn try_reserve(&self, uid: &Uid, spec: &ChargeSpec) -> Result<ChargeReservation, GatewayError> {
        let early_micros = spec.early_charge.micros();
        let req_micros = spec.required_balance.micros().max(early_micros);
        let escrow_micros = compute_escrow_micros(spec);
        let req_sms = i64::try_from(spec.sms_count).unwrap_or(i64::MAX);

        let mut st = self.state.lock();

        // 1. Validate spendable balance = balance - escrowed_micros >= req_micros.
        if (req_micros > 0 || early_micros > 0)
            && let Some(cur_bal) = st.balance_micros
        {
            let available = cur_bal.saturating_sub(st.escrowed_micros);
            if available < req_micros {
                return Err(GatewayError::Charging("insufficient balance".into()));
            }
        }

        // 2. Validate SMS count quota before mutating any state.
        if req_sms > 0
            && let Some(cur_sms) = st.sms_count
            && cur_sms < req_sms
        {
            return Err(GatewayError::Charging(
                "insufficient submit_sm_count".into(),
            ));
        }

        // 3. Apply balance deduction + late escrow + SMS count deduction atomically.
        if let Some(ref mut cur_bal) = st.balance_micros {
            if early_micros > 0 {
                *cur_bal = cur_bal.saturating_sub(early_micros);
            }
            if escrow_micros > 0 {
                st.escrowed_micros = st.escrowed_micros.saturating_add(escrow_micros);
            }
        }
        if req_sms > 0
            && let Some(ref mut cur_sms) = st.sms_count
        {
            *cur_sms = cur_sms.saturating_sub(req_sms);
        }

        let lease_seq = if st.next_lease_seq == 0 {
            1
        } else {
            st.next_lease_seq
        };
        st.next_lease_seq = lease_seq.wrapping_add(1);
        if st.next_lease_seq == 0 {
            st.next_lease_seq = 1;
        }
        st.last_issued_lease_seq = lease_seq;
        st.dirty_version = st.dirty_version.saturating_add(1);

        Ok(ChargeReservation {
            token: ChargeToken {
                uid: uid.clone(),
                lease_id: Uuid::now_v7(),
                lease_seq,
                early: spec.early_charge,
                late: spec.late_charge,
                parts: spec.parts,
            },
            sms_count: spec.sms_count,
        })
    }

    fn abort_reservation(&self, reservation: &ChargeReservation) {
        let early_micros = reservation.token.early.micros();
        let late_total = reservation
            .token
            .late
            .micros()
            .saturating_mul(i64::from(reservation.token.parts.max(1)))
            .max(0);
        let sms = i64::try_from(reservation.sms_count).unwrap_or(i64::MAX);

        let mut st = self.state.lock();
        if let Some(ref mut bal) = st.balance_micros {
            if early_micros > 0 {
                *bal = bal.saturating_add(early_micros);
            }
            if late_total > 0 {
                st.escrowed_micros = st.escrowed_micros.saturating_sub(late_total).max(0);
            }
        }
        if sms > 0
            && let Some(ref mut cnt) = st.sms_count
        {
            *cnt = cnt.saturating_add(sms).max(0);
        }
        st.dirty_version = st.dirty_version.saturating_add(1);
    }

    fn apply_settle_and_record(&self, amount_micros: i64, settled_key: (Uuid, u8, i64)) {
        let mut st = self.state.lock();
        if amount_micros != 0 {
            if let Some(ref mut bal) = st.balance_micros {
                *bal = bal.saturating_sub(amount_micros);
                if amount_micros > 0 {
                    st.escrowed_micros = st.escrowed_micros.saturating_sub(amount_micros).max(0);
                }
            }
            st.dirty_version = st.dirty_version.saturating_add(1);
        }
        st.pending_settled.push(settled_key);
    }

    fn apply_refund_and_record(
        &self,
        early_refund: i64,
        late_escrow_release: i64,
        sms_refund: i64,
        settled_key: (Uuid, u8, i64),
    ) {
        let mut st = self.state.lock();
        if let Some(ref mut bal) = st.balance_micros {
            if early_refund > 0 {
                *bal = bal.saturating_add(early_refund);
            }
            if late_escrow_release > 0 {
                st.escrowed_micros = st
                    .escrowed_micros
                    .saturating_sub(late_escrow_release)
                    .max(0);
            }
        }
        if sms_refund > 0
            && let Some(ref mut cnt) = st.sms_count
        {
            *cnt = cnt.saturating_add(sms_refund).max(0);
        }
        st.dirty_version = st.dirty_version.saturating_add(1);
        st.pending_settled.push(settled_key);
    }

    fn replay_early_charge(&self, seq: u64, charge: &ChargeToken) -> bool {
        let mut st = self.state.lock();
        let wm = UserCheckpointWatermark {
            wal_seq: st.persisted_wal_seq,
            lease_seq: st.persisted_lease_seq,
        };
        if wm.covers_early_charge(seq, charge.lease_seq) {
            return false;
        }

        let early_micros = charge.early.micros();
        let late_total_micros = charge
            .late
            .micros()
            .saturating_mul(i64::from(charge.parts.max(1)))
            .max(0);
        if let Some(ref mut bal) = st.balance_micros {
            if early_micros > 0 {
                *bal = bal.saturating_sub(early_micros);
            }
            if late_total_micros > 0 {
                st.escrowed_micros = st.escrowed_micros.saturating_add(late_total_micros);
            }
        }
        let sms = i64::from(charge.parts);
        if sms > 0
            && let Some(ref mut cnt) = st.sms_count
        {
            *cnt = cnt.saturating_sub(sms).max(0);
        }
        if charge.lease_seq > 0 {
            let diff = charge.lease_seq.wrapping_sub(st.last_issued_lease_seq) as i32;
            if diff > 0 {
                st.last_issued_lease_seq = charge.lease_seq;
                let mut next = charge.lease_seq.wrapping_add(1);
                if next == 0 {
                    next = 1;
                }
                st.next_lease_seq = next;
            }
        }
        st.dirty_version = st.dirty_version.saturating_add(1);
        true
    }

    fn apply_op(&self, op: &QuotaOp) -> MtQuotas {
        let mut st = self.state.lock();
        match *op {
            QuotaOp::SetBalance(None) => {
                st.balance_micros = None;
                st.escrowed_micros = 0;
            }
            QuotaOp::SetBalance(Some(m)) => {
                st.balance_micros = Some(m.micros());
            }
            QuotaOp::AdjustBalance(delta) => {
                if let Some(ref mut bal) = st.balance_micros {
                    *bal = bal.saturating_add(delta.micros());
                }
            }
            QuotaOp::SetSmsCount(None) => {
                st.sms_count = None;
            }
            QuotaOp::SetSmsCount(Some(cnt)) => {
                st.sms_count = Some(i64::try_from(cnt).unwrap_or(i64::MAX));
            }
            QuotaOp::AdjustSmsCount(delta) => {
                if let Some(ref mut cnt) = st.sms_count {
                    *cnt = cnt.saturating_add(delta).max(0);
                }
            }
            QuotaOp::SetEarlyPercent(None) => {
                st.early_percent = None;
            }
            QuotaOp::SetEarlyPercent(Some(p)) => {
                st.early_percent = Some(p.clamp(1, 100));
            }
            QuotaOp::SetHttpThroughput(v) => {
                st.http_throughput = v;
            }
            QuotaOp::SetSmppsThroughput(v) => {
                st.smpps_throughput = v;
            }
        }
        st.dirty_version = st.dirty_version.saturating_add(1);
        Self::snapshot_quotas(&st)
    }
}

type WalSeqProvider = Arc<dyn Fn() -> u64 + Send + Sync>;

/// High-throughput billing ledger backed by SQLite `user_quotas` and `settled_bills`.
pub struct StandaloneLedger {
    pool: SqlitePool,
    users: RwLock<HashMap<Uid, Arc<UserQuotaAtomics>>>,
    settled_dedup: Cache<(Uuid, u8), ()>,
    /// Fallback queue only for settlements/refunds targeting an unknown `uid` (not in `users`).
    orphan_settled: Mutex<Vec<(Uuid, u8, i64)>>,
    checkpoint_wal_seq: AtomicU64,
    wal_seq_provider: RwLock<Option<WalSeqProvider>>,
    admin_lock: AsyncMutex<()>,
}

fn atomics_from_sqlite_row(
    row: &sqlx::sqlite::SqliteRow,
) -> StoreResult<(u64, Arc<UserQuotaAtomics>)> {
    let balance_micros: Option<i64> = row.try_get("balance_micros")?;
    let escrowed_micros: i64 = row.try_get("escrowed_micros")?;
    let sms_count: Option<i64> = row.try_get("sms_count")?;
    let early_percent: Option<i64> = row.try_get("early_percent")?;
    let http_throughput: Option<f64> = row.try_get("http_throughput")?;
    let smpps_throughput: Option<f64> = row.try_get("smpps_throughput")?;
    let wal_seq_raw: i64 = row.try_get("wal_seq")?;
    let lease_seq_raw: i64 = row.try_get("lease_seq")?;

    let user_wal_seq = u64::try_from(wal_seq_raw).unwrap_or(0);
    let user_lease_seq = u32::try_from(lease_seq_raw.max(0)).unwrap_or(0);

    let quotas = MtQuotas {
        balance: balance_micros.map(Money::from_micros),
        early_decrement_percent: early_percent.and_then(|v| u8::try_from(v).ok()),
        submit_sm_count: sms_count.and_then(|v| u64::try_from(v).ok()),
        http_throughput,
        smpps_throughput,
    };
    let atomics = Arc::new(UserQuotaAtomics::from_quotas(
        &quotas,
        escrowed_micros.max(0),
        user_wal_seq,
        user_lease_seq,
    ));
    Ok((user_wal_seq, atomics))
}

impl StandaloneLedger {
    pub async fn open(path: impl AsRef<Path>) -> StoreResult<Self> {
        let pool = open_sqlite_pool(path).await?;
        Self::from_pool(pool).await
    }

    pub async fn from_pool(pool: SqlitePool) -> StoreResult<Self> {
        init_schema(&pool).await?;

        let rows = sqlx::query(
            "SELECT uid, balance_micros, escrowed_micros, sms_count, early_percent, http_throughput, smpps_throughput, wal_seq, lease_seq
             FROM user_quotas",
        )
        .fetch_all(&pool)
        .await?;

        let mut map = HashMap::with_capacity(rows.len());
        let mut min_wal_seq: Option<u64> = None;

        for row in rows {
            let raw_uid: String = row.try_get("uid")?;
            let (user_wal_seq, atomics) = atomics_from_sqlite_row(&row)?;

            min_wal_seq = Some(match min_wal_seq {
                Some(cur) => cur.min(user_wal_seq),
                None => user_wal_seq,
            });

            map.insert(Uid::new_unchecked(raw_uid), atomics);
        }

        let settled_dedup = Cache::builder().max_capacity(SETTLE_DEDUP_CAPACITY).build();

        // Reload persisted settled/refunded dedup keys so crashes between settle() and WAL Ack
        // can never double-charge or double-refund after restart.
        let settled_rows = sqlx::query(
            "SELECT parent_msg_id, part_no FROM settled_bills
             ORDER BY settled_at DESC
             LIMIT ?1",
        )
        .bind(i64::try_from(SETTLE_DEDUP_CAPACITY).unwrap_or(i64::MAX))
        .fetch_all(&pool)
        .await?;
        for row in settled_rows {
            let msg_id_str: String = row.try_get(0)?;
            let part_no_raw: i64 = row.try_get(1)?;
            if let Ok(msg_id) = Uuid::parse_str(&msg_id_str)
                && let Ok(part_no) = u8::try_from(part_no_raw)
            {
                settled_dedup.insert((msg_id, part_no), ());
            }
        }

        Ok(Self {
            pool,
            users: RwLock::new(map),
            settled_dedup,
            orphan_settled: Mutex::new(Vec::new()),
            checkpoint_wal_seq: AtomicU64::new(min_wal_seq.unwrap_or(0)),
            wal_seq_provider: RwLock::new(None),
            admin_lock: AsyncMutex::new(()),
        })
    }

    /// Attaches a live WAL sequence provider so admin quota mutations and consistent
    /// checkpoints record a safe `wal_seq` lower bound reflected in the persisted snapshot.
    pub fn attach_wal_seq_provider(&self, provider: Arc<dyn Fn() -> u64 + Send + Sync>) {
        *self.wal_seq_provider.write() = Some(provider);
    }

    /// Safe global WAL sequence watermark persisted across all `user_quotas` rows (`MIN(wal_seq)`).
    pub fn checkpoint_wal_seq(&self) -> u64 {
        self.checkpoint_wal_seq.load(Ordering::Acquire)
    }

    /// Returns per-user persisted `(wal_seq, lease_seq)` watermarks for exact crash recovery.
    pub fn user_checkpoint_watermarks(&self) -> HashMap<Uid, UserCheckpointWatermark> {
        self.users
            .read()
            .iter()
            .map(|(uid, entry)| (uid.clone(), entry.watermark()))
            .collect()
    }

    /// Returns the currently escrowed (pending late-billing) balance for `uid`.
    pub fn escrowed_balance(&self, uid: &Uid) -> Option<Money> {
        self.users.read().get(uid).map(|a| a.escrowed_balance())
    }

    /// Registers or initializes a user's quota row in memory and SQLite if absent.
    pub async fn ensure_user(&self, uid: &Uid, initial: &MtQuotas) -> StoreResult<()> {
        let _guard = self.admin_lock.lock().await;
        if self.users.read().contains_key(uid) {
            return Ok(());
        }
        let cp = self.checkpoint_wal_seq.load(Ordering::Acquire);
        let atomics = Arc::new(UserQuotaAtomics::from_quotas(initial, 0, cp, 0));
        let mut tx = self.pool.begin().await?;
        upsert_quota_row(&mut tx, uid, initial, 0, cp, 0).await?;
        tx.commit().await?;
        self.users.write().insert(uid.clone(), atomics);
        Ok(())
    }

    /// Atomically checkpoints all dirty user quota rows, per-user `lease_seq` watermarks,
    /// and newly settled/refunded `settled_bills` keys to SQLite in one transaction.
    pub async fn checkpoint_to_sqlite(&self, wal_seq: u64) -> StoreResult<usize> {
        let _guard = self.admin_lock.lock().await;
        self.persist_all_dirty_locked(wal_seq, None).await
    }

    /// Atomically captures the WAL sequence lower bound BEFORE snapshotting in-memory user
    /// balances and commits a consistent checkpoint (eliminating the checkpoint-vs-WAL race).
    pub async fn checkpoint_consistent(
        &self,
        wal_seq_fn: impl FnOnce() -> u64,
    ) -> StoreResult<u64> {
        let _guard = self.admin_lock.lock().await;
        let target_seq = wal_seq_fn();
        self.persist_all_dirty_locked(target_seq, None).await?;
        Ok(target_seq.max(self.checkpoint_wal_seq.load(Ordering::Acquire)))
    }

    async fn resolve_user_atomics(&self, uid: &Uid) -> StoreResult<Option<Arc<UserQuotaAtomics>>> {
        if let Some(atomics) = self.users.read().get(uid).cloned() {
            return Ok(Some(atomics));
        }
        let _guard = self.admin_lock.lock().await;
        if let Some(atomics) = self.users.read().get(uid).cloned() {
            return Ok(Some(atomics));
        }
        self.load_user_from_sqlite(uid).await
    }

    async fn record_dedup_settlement(
        &self,
        parent_msg_id: Uuid,
        part_no: u8,
        uid: &Uid,
        apply: impl FnOnce(&UserQuotaAtomics, (Uuid, u8, i64)),
    ) -> StoreResult<(bool, Option<Arc<UserQuotaAtomics>>)> {
        let dedup_key = (parent_msg_id, part_no);
        if self.settled_dedup.get(&dedup_key).is_some() {
            return Ok((false, None));
        }

        // Resolve user BEFORE committing `settled_dedup` so transient SQLite read failures
        // never permanently suppress future retries of this settlement/refund.
        let atomics = self.resolve_user_atomics(uid).await?;

        let mut is_new = false;
        self.settled_dedup.get_with(dedup_key, || {
            is_new = true;
        });
        if !is_new {
            return Ok((false, None));
        }

        let settled_key = (parent_msg_id, part_no, Utc::now().timestamp());
        if let Some(atomics) = atomics {
            apply(&atomics, settled_key);
            Ok((true, Some(atomics)))
        } else {
            self.orphan_settled.lock().push(settled_key);
            Ok((true, None))
        }
    }

    /// Replays uncheckpointed early charges recovered from the WAL, skipping any charge
    /// already covered by the user's persisted `(wal_seq, lease_seq)` watermark.
    pub async fn replay_early_charges(&self, charges: &[(u64, ChargeToken)]) -> StoreResult<usize> {
        let mut applied = 0usize;
        for (seq, charge) in charges {
            if charge.early <= Money::ZERO && charge.late <= Money::ZERO && charge.parts == 0 {
                continue;
            }
            if let Some(atomics) = self.resolve_user_atomics(&charge.uid).await?
                && atomics.replay_early_charge(*seq, charge)
            {
                applied += 1;
            }
        }
        Ok(applied)
    }

    /// Replays uncheckpointed late-billing events recovered from the WAL idempotently.
    pub async fn replay_billing_events(&self, events: &[BillingEvent]) -> StoreResult<usize> {
        let mut applied = 0;
        for ev in events {
            if self.settle(ev.clone()).await? {
                applied += 1;
            }
        }
        Ok(applied)
    }

    async fn persist_all_dirty_locked(
        &self,
        wal_seq: u64,
        force_uid: Option<&Uid>,
    ) -> StoreResult<usize> {
        let target_wal_seq = wal_seq.max(self.checkpoint_wal_seq.load(Ordering::Acquire));

        let entries: Vec<(Uid, Arc<UserQuotaAtomics>)> = self
            .users
            .read()
            .iter()
            .map(|(uid, a)| (uid.clone(), a.clone()))
            .collect();

        // Snapshot all users atomically per-user AFTER `target_wal_seq` was sampled.
        let snapshots: Vec<(Uid, Arc<UserQuotaAtomics>, UserSnapshot)> = entries
            .into_iter()
            .map(|(uid, a)| {
                let snap = a.snapshot_for_checkpoint();
                (uid, a, snap)
            })
            .collect();

        let orphan_drained: Vec<(Uuid, u8, i64)> = {
            let mut orphan = self.orphan_settled.lock();
            std::mem::take(&mut *orphan)
        };

        let commit_res: StoreResult<usize> = async {
            let mut tx = self.pool.begin().await?;
            let mut written = 0usize;

            for (uid, _atomics, snap) in &snapshots {
                let must_write = snap.is_dirty
                    || force_uid.is_some_and(|f| f == uid)
                    || target_wal_seq > snap.persisted_wal_seq;
                if must_write {
                    upsert_quota_row(
                        &mut tx,
                        uid,
                        &snap.quotas,
                        snap.escrowed_micros,
                        target_wal_seq,
                        snap.lease_seq,
                    )
                    .await?;
                    written += 1;
                }
            }

            persist_settled_bills(
                &mut tx,
                snapshots
                    .iter()
                    .flat_map(|(_, _, s)| s.pending_settled.iter())
                    .chain(orphan_drained.iter()),
            )
            .await?;

            tx.commit().await?;
            Ok(written)
        }
        .await;

        match commit_res {
            Ok(written) => {
                for (uid, atomics, snap) in &snapshots {
                    let was_written = snap.is_dirty
                        || force_uid.is_some_and(|f| f == uid)
                        || target_wal_seq > snap.persisted_wal_seq;
                    if was_written {
                        atomics.mark_checkpointed(
                            snap.dirty_version,
                            target_wal_seq,
                            snap.lease_seq,
                        );
                    }
                }
                self.checkpoint_wal_seq
                    .fetch_max(target_wal_seq, Ordering::AcqRel);
                Ok(written)
            }
            Err(err) => {
                // Restore drained settled keys back to each user (and orphans) so they are
                // persisted on the next checkpoint.
                for (_, atomics, snap) in snapshots {
                    atomics.restore_pending_settled(snap.pending_settled);
                }
                if !orphan_drained.is_empty() {
                    self.orphan_settled.lock().extend(orphan_drained);
                }
                Err(err)
            }
        }
    }

    /// Persists a single user's quota row and pending `settled_bills` keys atomically under
    /// `admin_lock`, preserving `uid`'s existing `wal_seq` watermark without advancing global
    /// `checkpoint_wal_seq` or touching other users' rows.
    async fn persist_single_user_locked(
        &self,
        uid: &Uid,
        atomics: &Arc<UserQuotaAtomics>,
    ) -> StoreResult<()> {
        let snap = atomics.snapshot_for_checkpoint();

        let commit_res: StoreResult<()> = async {
            let mut tx = self.pool.begin().await?;
            upsert_quota_row(
                &mut tx,
                uid,
                &snap.quotas,
                snap.escrowed_micros,
                snap.persisted_wal_seq,
                snap.lease_seq,
            )
            .await?;
            persist_settled_bills(&mut tx, snap.pending_settled.iter()).await?;
            tx.commit().await?;
            Ok(())
        }
        .await;

        match commit_res {
            Ok(()) => {
                atomics.mark_checkpointed(
                    snap.dirty_version,
                    snap.persisted_wal_seq,
                    snap.lease_seq,
                );
                Ok(())
            }
            Err(err) => {
                atomics.restore_pending_settled(snap.pending_settled);
                Err(err)
            }
        }
    }

    async fn load_user_from_sqlite(&self, uid: &Uid) -> StoreResult<Option<Arc<UserQuotaAtomics>>> {
        let row = sqlx::query(
            "SELECT balance_micros, escrowed_micros, sms_count, early_percent, http_throughput, smpps_throughput, wal_seq, lease_seq
             FROM user_quotas WHERE uid = ?1",
        )
        .bind(uid.as_str())
        .fetch_optional(&self.pool)
        .await?;

        let Some(row) = row else {
            return Ok(None);
        };

        let (_, atomics) = atomics_from_sqlite_row(&row)?;
        self.users.write().insert(uid.clone(), atomics.clone());
        Ok(Some(atomics))
    }
}

async fn upsert_quota_row(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    uid: &Uid,
    q: &MtQuotas,
    escrowed_micros: i64,
    wal_seq: u64,
    lease_seq: u32,
) -> StoreResult<()> {
    sqlx::query(
        "INSERT INTO user_quotas
            (uid, balance_micros, escrowed_micros, sms_count, early_percent, http_throughput, smpps_throughput, wal_seq, lease_seq)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT(uid) DO UPDATE SET
            balance_micros = excluded.balance_micros,
            escrowed_micros = excluded.escrowed_micros,
            sms_count = excluded.sms_count,
            early_percent = excluded.early_percent,
            http_throughput = excluded.http_throughput,
            smpps_throughput = excluded.smpps_throughput,
            wal_seq = MAX(user_quotas.wal_seq, excluded.wal_seq),
            lease_seq = excluded.lease_seq",
    )
    .bind(uid.as_str())
    .bind(q.balance.map(Money::micros))
    .bind(if q.balance.is_some() {
        escrowed_micros.max(0)
    } else {
        0
    })
    .bind(q.submit_sm_count.map(|c| i64::try_from(c).unwrap_or(i64::MAX)))
    .bind(q.early_decrement_percent.map(i64::from))
    .bind(q.http_throughput)
    .bind(q.smpps_throughput)
    .bind(i64::try_from(wal_seq).unwrap_or(i64::MAX))
    .bind(i64::from(lease_seq))
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn persist_settled_bills<'a>(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    keys: impl Iterator<Item = &'a (Uuid, u8, i64)>,
) -> StoreResult<()> {
    let mut any = false;
    for &(msg_id, part_no, settled_at) in keys {
        any = true;
        sqlx::query(
            "INSERT OR IGNORE INTO settled_bills (parent_msg_id, part_no, settled_at)
             VALUES (?1, ?2, ?3)",
        )
        .bind(msg_id.to_string())
        .bind(i64::from(part_no))
        .bind(settled_at)
        .execute(&mut **tx)
        .await?;
    }
    if any {
        let prune_cutoff = Utc::now().timestamp() - SETTLED_BILLS_RETENTION_SECS;
        sqlx::query("DELETE FROM settled_bills WHERE settled_at < ?1")
            .bind(prune_cutoff)
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}

impl Ledger for StandaloneLedger {
    fn try_charge_fast(&self, uid: &Uid, spec: &ChargeSpec) -> FastCharge {
        let atomics = {
            let guard = self.users.read();
            match guard.get(uid) {
                Some(a) => a.clone(),
                None => return FastCharge::NeedsAsync,
            }
        };

        match atomics.try_reserve(uid, spec) {
            Ok(res) => FastCharge::Reserved(res),
            Err(err) => FastCharge::Denied(err),
        }
    }

    async fn charge_slow(
        &self,
        uid: &Uid,
        spec: &ChargeSpec,
    ) -> StoreResult<Result<ChargeReservation, GatewayError>> {
        match self.try_charge_fast(uid, spec) {
            FastCharge::Reserved(res) => return Ok(Ok(res)),
            FastCharge::Denied(err) => return Ok(Err(err)),
            FastCharge::NeedsAsync => {}
        }

        let _guard = self.admin_lock.lock().await;
        let atomics = if let Some(existing) = self.users.read().get(uid).cloned() {
            existing
        } else if let Some(loaded) = self.load_user_from_sqlite(uid).await? {
            loaded
        } else {
            return Ok(Err(GatewayError::Charging(format!(
                "no quota record for user {uid}"
            ))));
        };

        Ok(atomics.try_reserve(uid, spec))
    }

    async fn abort_charge(&self, reservation: ChargeReservation) -> StoreResult<()> {
        let Some(atomics) = self.resolve_user_atomics(&reservation.token.uid).await? else {
            return Ok(());
        };
        atomics.abort_reservation(&reservation);
        let _guard = self.admin_lock.lock().await;
        self.persist_single_user_locked(&reservation.token.uid, &atomics)
            .await
    }

    async fn settle(&self, event: BillingEvent) -> StoreResult<bool> {
        let (applied, _) = self
            .record_dedup_settlement(
                event.parent_msg_id,
                event.part_no,
                &event.uid,
                |atomics, settled_key| {
                    atomics.apply_settle_and_record(event.amount.micros(), settled_key);
                },
            )
            .await?;
        Ok(applied)
    }

    async fn refund_charge(&self, event: RefundEvent) -> StoreResult<bool> {
        let sms_refund = i64::try_from(event.sms_count).unwrap_or(i64::MAX);
        let (applied, atomics) = self
            .record_dedup_settlement(
                event.parent_msg_id,
                event.part_no,
                &event.uid,
                |atomics, settled_key| {
                    atomics.apply_refund_and_record(
                        event.early_refund.micros(),
                        event.late_escrow_release.micros(),
                        sms_refund,
                        settled_key,
                    );
                },
            )
            .await?;
        if applied && let Some(atomics) = atomics {
            let _guard = self.admin_lock.lock().await;
            self.persist_single_user_locked(&event.uid, &atomics)
                .await?;
        }
        Ok(applied)
    }

    async fn apply_quota_change(&self, uid: &Uid, op: QuotaOp) -> StoreResult<MtQuotas> {
        let _guard = self.admin_lock.lock().await;
        let cp = self.checkpoint_wal_seq.load(Ordering::Acquire);
        let atomics = if let Some(existing) = self.users.read().get(uid).cloned() {
            existing
        } else if let Some(loaded) = self.load_user_from_sqlite(uid).await? {
            loaded
        } else {
            let fresh = Arc::new(UserQuotaAtomics::from_quotas(
                &MtQuotas::default(),
                0,
                cp,
                0,
            ));
            self.users.write().insert(uid.clone(), fresh.clone());
            fresh
        };

        // Sample the live WAL sequence BEFORE snapshotting all dirty users, then flush
        // EVERY dirty user (not only `uid`) atomically in one SQLite transaction so advancing
        // `checkpoint_wal_seq` can NEVER skip another user's uncheckpointed WAL charges.
        let live_seq = self
            .wal_seq_provider
            .read()
            .as_ref()
            .map(|f| f())
            .unwrap_or(cp);
        let snapshot = atomics.apply_op(&op);
        self.persist_all_dirty_locked(live_seq, Some(uid)).await?;
        Ok(snapshot)
    }

    fn get_quotas(&self, uid: &Uid) -> Option<MtQuotas> {
        self.users.read().get(uid).map(|a| a.snapshot())
    }
}
