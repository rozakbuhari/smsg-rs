use crate::error::StoreResult;
use crate::standalone::config::{init_schema, open_sqlite_pool};
use crate::traits::{
    BillingEvent, ChargeReservation, ChargeSpec, ChargeToken, FastCharge, Ledger, QuotaOp,
};
use moka::sync::Cache;
use parking_lot::RwLock;
use smsg_core::{GatewayError, Money, MtQuotas, Uid};
use sqlx::{Row, SqlitePool};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU8, AtomicU32, AtomicU64, Ordering};
use tokio::sync::Mutex as AsyncMutex;
use uuid::Uuid;

const UNLIMITED_I64: i64 = i64::MIN;
const NO_EARLY_PERCENT: u8 = 0;
const NONE_F64_BITS: u64 = f64::NAN.to_bits();
const SETTLE_DEDUP_CAPACITY: u64 = 2_000_000;

struct UserQuotaAtomics {
    balance_micros: AtomicI64,
    sms_count: AtomicI64,
    early_percent: AtomicU8,
    http_throughput_bits: AtomicU64,
    smpps_throughput_bits: AtomicU64,
    lease_seq: AtomicU32,
    dirty: AtomicBool,
}

impl UserQuotaAtomics {
    fn from_quotas(q: &MtQuotas) -> Self {
        Self {
            balance_micros: AtomicI64::new(q.balance.map_or(UNLIMITED_I64, |m| {
                if m.micros() == UNLIMITED_I64 {
                    UNLIMITED_I64 + 1
                } else {
                    m.micros()
                }
            })),
            sms_count: AtomicI64::new(
                q.submit_sm_count
                    .map_or(UNLIMITED_I64, |c| i64::try_from(c).unwrap_or(i64::MAX)),
            ),
            early_percent: AtomicU8::new(
                q.early_decrement_percent
                    .map_or(NO_EARLY_PERCENT, |p| p.clamp(1, 100)),
            ),
            http_throughput_bits: AtomicU64::new(
                q.http_throughput.map_or(NONE_F64_BITS, f64::to_bits),
            ),
            smpps_throughput_bits: AtomicU64::new(
                q.smpps_throughput.map_or(NONE_F64_BITS, f64::to_bits),
            ),
            lease_seq: AtomicU32::new(1),
            dirty: AtomicBool::new(false),
        }
    }

    fn snapshot(&self) -> MtQuotas {
        let bal_raw = self.balance_micros.load(Ordering::Acquire);
        let balance = if bal_raw == UNLIMITED_I64 {
            None
        } else {
            Some(Money::from_micros(bal_raw))
        };

        let cnt_raw = self.sms_count.load(Ordering::Acquire);
        let submit_sm_count = if cnt_raw == UNLIMITED_I64 {
            None
        } else {
            Some(u64::try_from(cnt_raw.max(0)).unwrap_or(0))
        };

        let ep_raw = self.early_percent.load(Ordering::Acquire);
        let early_decrement_percent = if ep_raw == NO_EARLY_PERCENT {
            None
        } else {
            Some(ep_raw)
        };

        let http_f = f64::from_bits(self.http_throughput_bits.load(Ordering::Acquire));
        let http_throughput = if http_f.is_nan() { None } else { Some(http_f) };

        let smpps_f = f64::from_bits(self.smpps_throughput_bits.load(Ordering::Acquire));
        let smpps_throughput = if smpps_f.is_nan() {
            None
        } else {
            Some(smpps_f)
        };

        MtQuotas {
            balance,
            early_decrement_percent,
            submit_sm_count,
            http_throughput,
            smpps_throughput,
        }
    }

    fn try_reserve(&self, uid: &Uid, spec: &ChargeSpec) -> Result<ChargeReservation, GatewayError> {
        let early_micros = spec.early_charge.micros();
        let req_micros = spec.required_balance.micros().max(early_micros);
        let mut charged_balance = false;

        // 1. Lock-free CAS reserve on balance_micros (if bounded).
        if req_micros > 0 || early_micros > 0 {
            loop {
                let cur = self.balance_micros.load(Ordering::Acquire);
                if cur == UNLIMITED_I64 {
                    break;
                }
                if cur < req_micros {
                    return Err(GatewayError::Charging("insufficient balance".into()));
                }
                let next = cur.saturating_sub(early_micros);
                let next = if next == UNLIMITED_I64 {
                    UNLIMITED_I64 + 1
                } else {
                    next
                };
                if self
                    .balance_micros
                    .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    charged_balance = early_micros > 0;
                    break;
                }
            }
        }

        // 2. Lock-free CAS reserve on sms_count (if bounded), rolling back balance on failure.
        let req_sms = i64::try_from(spec.sms_count).unwrap_or(i64::MAX);
        if req_sms > 0 {
            loop {
                let cur = self.sms_count.load(Ordering::Acquire);
                if cur == UNLIMITED_I64 {
                    break;
                }
                if cur < req_sms {
                    if charged_balance {
                        self.add_balance_if_bounded(early_micros);
                    }
                    return Err(GatewayError::Charging(
                        "insufficient submit_sm_count".into(),
                    ));
                }
                let next = cur - req_sms;
                if self
                    .sms_count
                    .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    break;
                }
            }
        }

        self.dirty.store(true, Ordering::Release);
        let lease_seq = self.lease_seq.fetch_add(1, Ordering::Relaxed);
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

    fn add_balance_if_bounded(&self, delta_micros: i64) {
        if delta_micros == 0 {
            return;
        }
        loop {
            let cur = self.balance_micros.load(Ordering::Acquire);
            if cur == UNLIMITED_I64 {
                return;
            }
            let mut next = cur.saturating_add(delta_micros);
            if next == UNLIMITED_I64 {
                next = UNLIMITED_I64 + 1;
            }
            if self
                .balance_micros
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                self.dirty.store(true, Ordering::Release);
                return;
            }
        }
    }

    fn add_sms_count_if_bounded(&self, delta: i64) {
        if delta == 0 {
            return;
        }
        loop {
            let cur = self.sms_count.load(Ordering::Acquire);
            if cur == UNLIMITED_I64 {
                return;
            }
            let next = cur.saturating_add(delta).max(0);
            if self
                .sms_count
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                self.dirty.store(true, Ordering::Release);
                return;
            }
        }
    }

    fn apply_op(&self, op: &QuotaOp) {
        match *op {
            QuotaOp::SetBalance(None) => {
                self.balance_micros.store(UNLIMITED_I64, Ordering::Release);
            }
            QuotaOp::SetBalance(Some(m)) => {
                let v = if m.micros() == UNLIMITED_I64 {
                    UNLIMITED_I64 + 1
                } else {
                    m.micros()
                };
                self.balance_micros.store(v, Ordering::Release);
            }
            QuotaOp::AdjustBalance(delta) => {
                self.add_balance_if_bounded(delta.micros());
            }
            QuotaOp::SetSmsCount(None) => {
                self.sms_count.store(UNLIMITED_I64, Ordering::Release);
            }
            QuotaOp::SetSmsCount(Some(cnt)) => {
                let v = i64::try_from(cnt).unwrap_or(i64::MAX);
                self.sms_count.store(v, Ordering::Release);
            }
            QuotaOp::AdjustSmsCount(delta) => {
                self.add_sms_count_if_bounded(delta);
            }
            QuotaOp::SetEarlyPercent(None) => {
                self.early_percent
                    .store(NO_EARLY_PERCENT, Ordering::Release);
            }
            QuotaOp::SetEarlyPercent(Some(p)) => {
                self.early_percent.store(p.clamp(1, 100), Ordering::Release);
            }
            QuotaOp::SetHttpThroughput(None) => {
                self.http_throughput_bits
                    .store(NONE_F64_BITS, Ordering::Release);
            }
            QuotaOp::SetHttpThroughput(Some(v)) => {
                self.http_throughput_bits
                    .store(v.to_bits(), Ordering::Release);
            }
            QuotaOp::SetSmppsThroughput(None) => {
                self.smpps_throughput_bits
                    .store(NONE_F64_BITS, Ordering::Release);
            }
            QuotaOp::SetSmppsThroughput(Some(v)) => {
                self.smpps_throughput_bits
                    .store(v.to_bits(), Ordering::Release);
            }
        }
        self.dirty.store(true, Ordering::Release);
    }
}

type WalSeqProvider = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Lock-free hot-path billing ledger backed solely by the SQLite `user_quotas` table.
pub struct StandaloneLedger {
    pool: SqlitePool,
    users: RwLock<HashMap<Uid, Arc<UserQuotaAtomics>>>,
    settled_dedup: Cache<(Uuid, u8), ()>,
    checkpoint_wal_seq: AtomicU64,
    wal_seq_provider: RwLock<Option<WalSeqProvider>>,
    admin_lock: AsyncMutex<()>,
}

impl StandaloneLedger {
    pub async fn open(path: impl AsRef<Path>) -> StoreResult<Self> {
        let pool = open_sqlite_pool(path).await?;
        Self::from_pool(pool).await
    }

    pub async fn from_pool(pool: SqlitePool) -> StoreResult<Self> {
        init_schema(&pool).await?;

        let rows = sqlx::query(
            "SELECT uid, balance_micros, sms_count, early_percent, http_throughput, smpps_throughput, wal_seq
             FROM user_quotas",
        )
        .fetch_all(&pool)
        .await?;

        let mut map = HashMap::with_capacity(rows.len());
        let mut max_wal_seq: u64 = 0;

        for row in rows {
            let raw_uid: String = row.try_get(0)?;
            let balance_micros: Option<i64> = row.try_get(1)?;
            let sms_count: Option<i64> = row.try_get(2)?;
            let early_percent: Option<i64> = row.try_get(3)?;
            let http_throughput: Option<f64> = row.try_get(4)?;
            let smpps_throughput: Option<f64> = row.try_get(5)?;
            let wal_seq: i64 = row.try_get(6)?;

            max_wal_seq = max_wal_seq.max(u64::try_from(wal_seq).unwrap_or(0));

            let quotas = MtQuotas {
                balance: balance_micros.map(Money::from_micros),
                early_decrement_percent: early_percent.and_then(|v| u8::try_from(v).ok()),
                submit_sm_count: sms_count.and_then(|v| u64::try_from(v).ok()),
                http_throughput,
                smpps_throughput,
            };
            map.insert(
                Uid::new_unchecked(raw_uid),
                Arc::new(UserQuotaAtomics::from_quotas(&quotas)),
            );
        }

        let settled_dedup = Cache::builder().max_capacity(SETTLE_DEDUP_CAPACITY).build();

        Ok(Self {
            pool,
            users: RwLock::new(map),
            settled_dedup,
            checkpoint_wal_seq: AtomicU64::new(max_wal_seq),
            wal_seq_provider: RwLock::new(None),
            admin_lock: AsyncMutex::new(()),
        })
    }

    /// Attaches a live WAL sequence provider so admin quota mutations record the
    /// exact `wal_seq` already reflected in the in-memory balance snapshot.
    pub fn attach_wal_seq_provider(&self, provider: Arc<dyn Fn() -> u64 + Send + Sync>) {
        *self.wal_seq_provider.write() = Some(provider);
    }

    /// Highest WAL sequence number persisted in `user_quotas`.
    pub fn checkpoint_wal_seq(&self) -> u64 {
        self.checkpoint_wal_seq.load(Ordering::Acquire)
    }

    /// Registers or initializes a user's quota row in memory and SQLite if absent.
    pub async fn ensure_user(&self, uid: &Uid, initial: &MtQuotas) -> StoreResult<()> {
        let _guard = self.admin_lock.lock().await;
        if self.users.read().contains_key(uid) {
            return Ok(());
        }
        let atomics = Arc::new(UserQuotaAtomics::from_quotas(initial));
        let cp = self.checkpoint_wal_seq.load(Ordering::Acquire);
        self.persist_user_row(uid, initial, cp).await?;
        self.users.write().insert(uid.clone(), atomics);
        Ok(())
    }

    /// Checkpoints all dirty user quota rows (plus the `wal_seq` watermark) to SQLite in one transaction.
    pub async fn checkpoint_to_sqlite(&self, wal_seq: u64) -> StoreResult<usize> {
        let _guard = self.admin_lock.lock().await;

        let entries: Vec<(Uid, Arc<UserQuotaAtomics>)> = self
            .users
            .read()
            .iter()
            .map(|(uid, a)| (uid.clone(), a.clone()))
            .collect();

        let mut tx = self.pool.begin().await?;
        let mut written = 0usize;

        for (uid, atomics) in &entries {
            let was_dirty = atomics.dirty.swap(false, Ordering::AcqRel);
            if was_dirty || wal_seq > self.checkpoint_wal_seq.load(Ordering::Acquire) {
                let q = atomics.snapshot();
                upsert_quota_row(&mut tx, uid, &q, wal_seq).await?;
                written += 1;
            }
        }

        tx.commit().await?;
        self.checkpoint_wal_seq.fetch_max(wal_seq, Ordering::AcqRel);
        Ok(written)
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

    async fn load_user_from_sqlite(&self, uid: &Uid) -> StoreResult<Option<Arc<UserQuotaAtomics>>> {
        let row = sqlx::query(
            "SELECT balance_micros, sms_count, early_percent, http_throughput, smpps_throughput
             FROM user_quotas WHERE uid = ?1",
        )
        .bind(uid.as_str())
        .fetch_optional(&self.pool)
        .await?;

        let Some(row) = row else {
            return Ok(None);
        };

        let balance_micros: Option<i64> = row.try_get(0)?;
        let sms_count: Option<i64> = row.try_get(1)?;
        let early_percent: Option<i64> = row.try_get(2)?;
        let http_throughput: Option<f64> = row.try_get(3)?;
        let smpps_throughput: Option<f64> = row.try_get(4)?;

        let quotas = MtQuotas {
            balance: balance_micros.map(Money::from_micros),
            early_decrement_percent: early_percent.and_then(|v| u8::try_from(v).ok()),
            submit_sm_count: sms_count.and_then(|v| u64::try_from(v).ok()),
            http_throughput,
            smpps_throughput,
        };
        let atomics = Arc::new(UserQuotaAtomics::from_quotas(&quotas));
        self.users.write().insert(uid.clone(), atomics.clone());
        Ok(Some(atomics))
    }

    async fn persist_user_row(&self, uid: &Uid, q: &MtQuotas, wal_seq: u64) -> StoreResult<()> {
        let mut tx = self.pool.begin().await?;
        upsert_quota_row(&mut tx, uid, q, wal_seq).await?;
        tx.commit().await?;
        Ok(())
    }
}

async fn upsert_quota_row(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    uid: &Uid,
    q: &MtQuotas,
    wal_seq: u64,
) -> StoreResult<()> {
    sqlx::query(
        "INSERT INTO user_quotas
            (uid, balance_micros, sms_count, early_percent, http_throughput, smpps_throughput, wal_seq)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(uid) DO UPDATE SET
            balance_micros = excluded.balance_micros,
            sms_count = excluded.sms_count,
            early_percent = excluded.early_percent,
            http_throughput = excluded.http_throughput,
            smpps_throughput = excluded.smpps_throughput,
            wal_seq = MAX(user_quotas.wal_seq, excluded.wal_seq)",
    )
    .bind(uid.as_str())
    .bind(q.balance.map(Money::micros))
    .bind(q.submit_sm_count.map(|c| i64::try_from(c).unwrap_or(i64::MAX)))
    .bind(q.early_decrement_percent.map(i64::from))
    .bind(q.http_throughput)
    .bind(q.smpps_throughput)
    .bind(i64::try_from(wal_seq).unwrap_or(i64::MAX))
    .execute(&mut **tx)
    .await?;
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
        let atomics = self.users.read().get(&reservation.token.uid).cloned();
        if let Some(atomics) = atomics {
            atomics.add_balance_if_bounded(reservation.token.early.micros());
            atomics
                .add_sms_count_if_bounded(i64::try_from(reservation.sms_count).unwrap_or(i64::MAX));
        }
        Ok(())
    }

    async fn settle(&self, event: BillingEvent) -> StoreResult<bool> {
        let dedup_key = (event.parent_msg_id, event.part_no);
        let mut is_new = false;
        self.settled_dedup.get_with(dedup_key, || {
            is_new = true;
        });
        if !is_new {
            return Ok(false);
        }

        let atomics = {
            let guard = self.users.read();
            guard.get(&event.uid).cloned()
        };
        let atomics = match atomics {
            Some(a) => Some(a),
            None => {
                let _guard = self.admin_lock.lock().await;
                self.load_user_from_sqlite(&event.uid).await?
            }
        };

        if let Some(atomics) = atomics {
            atomics.add_balance_if_bounded(-event.amount.micros());
        }
        Ok(true)
    }

    async fn apply_quota_change(&self, uid: &Uid, op: QuotaOp) -> StoreResult<MtQuotas> {
        let _guard = self.admin_lock.lock().await;
        let atomics = if let Some(existing) = self.users.read().get(uid).cloned() {
            existing
        } else if let Some(loaded) = self.load_user_from_sqlite(uid).await? {
            loaded
        } else {
            let fresh = Arc::new(UserQuotaAtomics::from_quotas(&MtQuotas::default()));
            self.users.write().insert(uid.clone(), fresh.clone());
            fresh
        };

        atomics.apply_op(&op);
        let snapshot = atomics.snapshot();
        let live_seq = self
            .wal_seq_provider
            .read()
            .as_ref()
            .map(|f| f())
            .unwrap_or(0);
        let effective_seq = self
            .checkpoint_wal_seq
            .fetch_max(live_seq, Ordering::AcqRel)
            .max(live_seq);
        self.persist_user_row(uid, &snapshot, effective_seq).await?;
        Ok(snapshot)
    }

    fn get_quotas(&self, uid: &Uid) -> Option<MtQuotas> {
        self.users.read().get(uid).map(|a| a.snapshot())
    }
}
