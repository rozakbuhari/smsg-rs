use crate::error::StoreResult;
use crate::traits::{
    BillingEvent, ChargeReservation, ChargeSpec, ChargeToken, FastCharge, Ledger, QuotaOp,
};
use compact_str::CompactString;
use parking_lot::RwLock;
use smsg_core::{GatewayError, Money, MtQuotas, Uid};
use sqlx::{PgPool, Row};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, Ordering};
use std::time::Duration;
use tokio::sync::Mutex as AsyncMutex;
use uuid::Uuid;

const DEFAULT_SMS_LEASE_CHUNK: i64 = 1_000;

const PG_LEDGER_SCHEMA_STATEMENTS: &[&str] = &[
    r#"CREATE TABLE IF NOT EXISTS user_quotas (
        uid TEXT PRIMARY KEY NOT NULL,
        balance_micros BIGINT,
        sms_count BIGINT,
        early_percent SMALLINT,
        http_throughput DOUBLE PRECISION,
        smpps_throughput DOUBLE PRECISION
    )"#,
    r#"CREATE TABLE IF NOT EXISTS credit_leases (
        lease_id UUID PRIMARY KEY NOT NULL,
        node_id TEXT NOT NULL,
        uid TEXT NOT NULL,
        granted_balance BIGINT NOT NULL,
        spent_balance BIGINT NOT NULL DEFAULT 0,
        granted_sms BIGINT NOT NULL,
        spent_sms BIGINT NOT NULL DEFAULT 0,
        expires_at TIMESTAMPTZ NOT NULL
    )"#,
    r#"CREATE INDEX IF NOT EXISTS idx_credit_leases_node_uid ON credit_leases(node_id, uid)"#,
    r#"CREATE INDEX IF NOT EXISTS idx_credit_leases_expires_at ON credit_leases(expires_at)"#,
    r#"CREATE TABLE IF NOT EXISTS settled_bills (
        parent_msg_id UUID NOT NULL,
        part_no SMALLINT NOT NULL,
        uid TEXT NOT NULL,
        amount_micros BIGINT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
        PRIMARY KEY (parent_msg_id, part_no)
    )"#,
];

/// Ensures the PostgreSQL ledger tables (`user_quotas`, `credit_leases`, `settled_bills`) exist.
pub async fn init_pg_ledger_schema(pool: &PgPool) -> StoreResult<()> {
    for stmt in PG_LEDGER_SCHEMA_STATEMENTS {
        sqlx::query(stmt).execute(pool).await?;
    }
    Ok(())
}

struct LocalUserLease {
    lease_id: RwLock<Option<Uuid>>,
    balance_unlimited: AtomicBool,
    sms_unlimited: AtomicBool,
    remaining_balance: AtomicI64,
    spent_balance_unflushed: AtomicI64,
    remaining_sms: AtomicI64,
    spent_sms_unflushed: AtomicI64,
    lease_seq: AtomicU32,
    cached_quotas: RwLock<MtQuotas>,
}

impl LocalUserLease {
    fn new(quotas: MtQuotas) -> Self {
        Self {
            lease_id: RwLock::new(None),
            balance_unlimited: AtomicBool::new(quotas.balance.is_none()),
            sms_unlimited: AtomicBool::new(quotas.submit_sm_count.is_none()),
            remaining_balance: AtomicI64::new(0),
            spent_balance_unflushed: AtomicI64::new(0),
            remaining_sms: AtomicI64::new(0),
            spent_sms_unflushed: AtomicI64::new(0),
            lease_seq: AtomicU32::new(1),
            cached_quotas: RwLock::new(quotas),
        }
    }

    fn update_metadata(&self, quotas: MtQuotas) {
        self.balance_unlimited
            .store(quotas.balance.is_none(), Ordering::Release);
        self.sms_unlimited
            .store(quotas.submit_sm_count.is_none(), Ordering::Release);
        *self.cached_quotas.write() = quotas;
    }

    fn try_reserve_local(&self, uid: &Uid, spec: &ChargeSpec) -> FastCharge {
        let bal_unlimited = self.balance_unlimited.load(Ordering::Acquire);
        let sms_unlimited = self.sms_unlimited.load(Ordering::Acquire);

        let lease_id = match *self.lease_id.read() {
            Some(id) => id,
            None => {
                if bal_unlimited && sms_unlimited {
                    Uuid::nil()
                } else {
                    return FastCharge::NeedsAsync;
                }
            }
        };

        let early_micros = spec.early_charge.micros();
        let req_micros = spec.required_balance.micros().max(early_micros);
        let mut charged_bal = false;

        if !bal_unlimited && (req_micros > 0 || early_micros > 0) {
            loop {
                let cur = self.remaining_balance.load(Ordering::Acquire);
                if cur < req_micros {
                    return FastCharge::NeedsAsync;
                }
                let next = cur - early_micros;
                if self
                    .remaining_balance
                    .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    charged_bal = early_micros > 0;
                    break;
                }
            }
        }

        let req_sms = i64::try_from(spec.sms_count).unwrap_or(i64::MAX);
        let mut charged_sms = false;
        if !sms_unlimited && req_sms > 0 {
            loop {
                let cur = self.remaining_sms.load(Ordering::Acquire);
                if cur < req_sms {
                    if charged_bal {
                        self.remaining_balance
                            .fetch_add(early_micros, Ordering::AcqRel);
                    }
                    return FastCharge::NeedsAsync;
                }
                let next = cur - req_sms;
                if self
                    .remaining_sms
                    .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    charged_sms = true;
                    break;
                }
            }
        }

        if charged_bal {
            self.spent_balance_unflushed
                .fetch_add(early_micros, Ordering::AcqRel);
        }
        if charged_sms {
            self.spent_sms_unflushed
                .fetch_add(req_sms, Ordering::AcqRel);
        }

        let lease_seq = self.lease_seq.fetch_add(1, Ordering::Relaxed);
        FastCharge::Reserved(ChargeReservation {
            token: ChargeToken {
                uid: uid.clone(),
                lease_id,
                lease_seq,
                early: spec.early_charge,
                late: spec.late_charge,
                parts: spec.parts,
            },
            sms_count: spec.sms_count,
        })
    }

    fn next_seq(&self) -> u32 {
        self.lease_seq.fetch_add(1, Ordering::Relaxed)
    }
}

/// Distributed PostgreSQL-backed billing ledger with lock-free local credit leases
/// and a strict Near-Zero Guard for zero-overdraft multi-node charging.
pub struct ClusterLedger {
    pool: PgPool,
    node_id: CompactString,
    credit_lease_chunk: Money,
    credit_lease_ttl: Duration,
    users: RwLock<HashMap<Uid, Arc<LocalUserLease>>>,
    lease_lock: AsyncMutex<()>,
}

impl ClusterLedger {
    /// Initializes PostgreSQL ledger tables and returns a new `ClusterLedger`.
    pub async fn new(
        pool: PgPool,
        node_id: CompactString,
        credit_lease_chunk: Money,
        credit_lease_ttl: Duration,
    ) -> StoreResult<Self> {
        init_pg_ledger_schema(&pool).await?;
        Ok(Self {
            pool,
            node_id,
            credit_lease_chunk,
            credit_lease_ttl,
            users: RwLock::new(HashMap::new()),
            lease_lock: AsyncMutex::new(()),
        })
    }

    /// Registers a user's quota row in PostgreSQL if absent and caches it locally.
    pub async fn ensure_user(&self, uid: &Uid, initial: &MtQuotas) -> StoreResult<()> {
        let _guard = self.lease_lock.lock().await;
        sqlx::query(
            "INSERT INTO user_quotas
                (uid, balance_micros, sms_count, early_percent, http_throughput, smpps_throughput)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (uid) DO NOTHING",
        )
        .bind(uid.as_str())
        .bind(initial.balance.map(Money::micros))
        .bind(
            initial
                .submit_sm_count
                .map(|c| i64::try_from(c).unwrap_or(i64::MAX)),
        )
        .bind(initial.early_decrement_percent.map(i16::from))
        .bind(initial.http_throughput)
        .bind(initial.smpps_throughput)
        .execute(&self.pool)
        .await?;

        let mut map = self.users.write();
        map.entry(uid.clone())
            .or_insert_with(|| Arc::new(LocalUserLease::new(initial.clone())));
        Ok(())
    }

    /// Flushes local `spent_balance` / `spent_sms` deltas to `credit_leases` and extends
    /// `expires_at = now() + ttl`.
    pub async fn flush_and_renew_leases(&self) -> StoreResult<()> {
        let entries: Vec<(Uid, Arc<LocalUserLease>)> = self
            .users
            .read()
            .iter()
            .map(|(uid, lease)| (uid.clone(), Arc::clone(lease)))
            .collect();

        let ttl_secs = self.credit_lease_ttl.as_secs().max(1) as f64;

        for (_uid, entry) in entries {
            let Some(lease_id) = *entry.lease_id.read() else {
                continue;
            };
            let delta_bal = entry.spent_balance_unflushed.swap(0, Ordering::AcqRel);
            let delta_sms = entry.spent_sms_unflushed.swap(0, Ordering::AcqRel);

            let res = sqlx::query(
                "UPDATE credit_leases
                 SET spent_balance = spent_balance + $2,
                     spent_sms = spent_sms + $3,
                     expires_at = now() + ($4 * INTERVAL '1 second')
                 WHERE lease_id = $1",
            )
            .bind(lease_id)
            .bind(delta_bal)
            .bind(delta_sms)
            .bind(ttl_secs)
            .execute(&self.pool)
            .await;

            if let Err(err) = res {
                entry
                    .spent_balance_unflushed
                    .fetch_add(delta_bal, Ordering::AcqRel);
                entry
                    .spent_sms_unflushed
                    .fetch_add(delta_sms, Ordering::AcqRel);
                return Err(err.into());
            }
        }

        Ok(())
    }

    /// Atomically reaps expired `credit_leases` (`expires_at < now()`, `FOR UPDATE SKIP LOCKED`),
    /// returns `(granted - spent)` back to `user_quotas`, and deletes the expired lease rows.
    pub async fn reap_expired_leases(&self) -> StoreResult<usize> {
        let mut tx = self.pool.begin().await?;
        let rows = sqlx::query(
            "SELECT lease_id, uid, granted_balance, spent_balance, granted_sms, spent_sms
             FROM credit_leases
             WHERE expires_at < now()
             FOR UPDATE SKIP LOCKED",
        )
        .fetch_all(&mut *tx)
        .await?;

        let mut reaped = 0usize;
        for row in rows {
            let lease_id: Uuid = row.try_get(0)?;
            let uid: String = row.try_get(1)?;
            let granted_bal: i64 = row.try_get(2)?;
            let spent_bal: i64 = row.try_get(3)?;
            let granted_sms: i64 = row.try_get(4)?;
            let spent_sms: i64 = row.try_get(5)?;

            let refund_bal = (granted_bal - spent_bal).max(0);
            let refund_sms = (granted_sms - spent_sms).max(0);

            if refund_bal > 0 || refund_sms > 0 {
                refund_user_quotas_tx(&mut tx, &uid, refund_bal, refund_sms).await?;
            }

            sqlx::query("DELETE FROM credit_leases WHERE lease_id = $1")
                .bind(lease_id)
                .execute(&mut *tx)
                .await?;
            reaped += 1;
        }

        tx.commit().await?;
        Ok(reaped)
    }

    /// Flushes local `spent` deltas, returns all unspent `(granted - spent)` back to `user_quotas`,
    /// and deletes this node's `credit_leases` rows cleanly on graceful shutdown.
    pub async fn release_all_leases(&self) -> StoreResult<()> {
        let _guard = self.lease_lock.lock().await;

        let local_leases: Vec<(Uid, Uuid, i64, i64)> = {
            let map = self.users.read();
            let mut out = Vec::new();
            for (uid, entry) in map.iter() {
                let mut lid_guard = entry.lease_id.write();
                if let Some(lease_id) = lid_guard.take() {
                    entry.remaining_balance.store(0, Ordering::Release);
                    entry.remaining_sms.store(0, Ordering::Release);
                    let delta_bal = entry.spent_balance_unflushed.swap(0, Ordering::AcqRel);
                    let delta_sms = entry.spent_sms_unflushed.swap(0, Ordering::AcqRel);
                    out.push((uid.clone(), lease_id, delta_bal, delta_sms));
                }
            }
            out
        };

        let mut tx = self.pool.begin().await?;

        for (_uid, lease_id, delta_bal, delta_sms) in local_leases {
            let row = sqlx::query(
                "SELECT uid, granted_balance, spent_balance, granted_sms, spent_sms
                 FROM credit_leases
                 WHERE lease_id = $1
                 FOR UPDATE",
            )
            .bind(lease_id)
            .fetch_optional(&mut *tx)
            .await?;

            if let Some(row) = row {
                let uid: String = row.try_get(0)?;
                let granted_bal: i64 = row.try_get(1)?;
                let spent_bal: i64 = row.try_get(2)?;
                let granted_sms: i64 = row.try_get(3)?;
                let spent_sms: i64 = row.try_get(4)?;

                let refund_bal = (granted_bal - (spent_bal + delta_bal)).max(0);
                let refund_sms = (granted_sms - (spent_sms + delta_sms)).max(0);
                if refund_bal > 0 || refund_sms > 0 {
                    refund_user_quotas_tx(&mut tx, &uid, refund_bal, refund_sms).await?;
                }
                sqlx::query("DELETE FROM credit_leases WHERE lease_id = $1")
                    .bind(lease_id)
                    .execute(&mut *tx)
                    .await?;
            }
        }

        // Also clean up any remaining rows owned by this node_id.
        let orphan_rows = sqlx::query(
            "SELECT lease_id, uid, granted_balance, spent_balance, granted_sms, spent_sms
             FROM credit_leases
             WHERE node_id = $1
             FOR UPDATE",
        )
        .bind(self.node_id.as_str())
        .fetch_all(&mut *tx)
        .await?;

        for row in orphan_rows {
            let lease_id: Uuid = row.try_get(0)?;
            let uid: String = row.try_get(1)?;
            let granted_bal: i64 = row.try_get(2)?;
            let spent_bal: i64 = row.try_get(3)?;
            let granted_sms: i64 = row.try_get(4)?;
            let spent_sms: i64 = row.try_get(5)?;

            let refund_bal = (granted_bal - spent_bal).max(0);
            let refund_sms = (granted_sms - spent_sms).max(0);
            if refund_bal > 0 || refund_sms > 0 {
                refund_user_quotas_tx(&mut tx, &uid, refund_bal, refund_sms).await?;
            }
            sqlx::query("DELETE FROM credit_leases WHERE lease_id = $1")
                .bind(lease_id)
                .execute(&mut *tx)
                .await?;
        }

        tx.commit().await?;
        Ok(())
    }

    fn get_or_insert_local(&self, uid: &Uid, quotas: MtQuotas) -> Arc<LocalUserLease> {
        if let Some(existing) = self.users.read().get(uid).cloned() {
            existing.update_metadata(quotas);
            return existing;
        }
        let mut map = self.users.write();
        map.entry(uid.clone())
            .and_modify(|e| e.update_metadata(quotas.clone()))
            .or_insert_with(|| Arc::new(LocalUserLease::new(quotas)))
            .clone()
    }
}

async fn refund_user_quotas_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    uid: &str,
    refund_bal: i64,
    refund_sms: i64,
) -> StoreResult<()> {
    sqlx::query(
        "UPDATE user_quotas
         SET balance_micros = CASE
                WHEN balance_micros IS NULL THEN NULL
                ELSE balance_micros + $2
             END,
             sms_count = CASE
                WHEN sms_count IS NULL THEN NULL
                ELSE sms_count + $3
             END
         WHERE uid = $1",
    )
    .bind(uid)
    .bind(refund_bal)
    .bind(refund_sms)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn return_existing_local_lease_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    entry: &LocalUserLease,
    uid: &Uid,
) -> StoreResult<()> {
    let old_lease_id = entry.lease_id.write().take();
    let Some(lease_id) = old_lease_id else {
        return Ok(());
    };

    entry.remaining_balance.store(0, Ordering::Release);
    entry.remaining_sms.store(0, Ordering::Release);
    let delta_bal = entry.spent_balance_unflushed.swap(0, Ordering::AcqRel);
    let delta_sms = entry.spent_sms_unflushed.swap(0, Ordering::AcqRel);

    let row = sqlx::query(
        "SELECT granted_balance, spent_balance, granted_sms, spent_sms
         FROM credit_leases
         WHERE lease_id = $1
         FOR UPDATE",
    )
    .bind(lease_id)
    .fetch_optional(&mut **tx)
    .await?;

    if let Some(row) = row {
        let granted_bal: i64 = row.try_get(0)?;
        let spent_bal: i64 = row.try_get(1)?;
        let granted_sms: i64 = row.try_get(2)?;
        let spent_sms: i64 = row.try_get(3)?;

        let refund_bal = (granted_bal - (spent_bal + delta_bal)).max(0);
        let refund_sms = (granted_sms - (spent_sms + delta_sms)).max(0);
        if refund_bal > 0 || refund_sms > 0 {
            refund_user_quotas_tx(tx, uid.as_str(), refund_bal, refund_sms).await?;
        }
        sqlx::query("DELETE FROM credit_leases WHERE lease_id = $1")
            .bind(lease_id)
            .execute(&mut **tx)
            .await?;
    }

    Ok(())
}

fn quotas_from_pg_row(row: &sqlx::postgres::PgRow) -> StoreResult<MtQuotas> {
    let balance_micros: Option<i64> = row.try_get(0)?;
    let sms_count: Option<i64> = row.try_get(1)?;
    let early_percent: Option<i16> = row.try_get(2)?;
    let http_throughput: Option<f64> = row.try_get(3)?;
    let smpps_throughput: Option<f64> = row.try_get(4)?;

    Ok(MtQuotas {
        balance: balance_micros.map(Money::from_micros),
        early_decrement_percent: early_percent.and_then(|v| u8::try_from(v).ok()),
        submit_sm_count: sms_count.and_then(|v| u64::try_from(v).ok()),
        http_throughput,
        smpps_throughput,
    })
}

fn apply_quota_op(q: &mut MtQuotas, op: &QuotaOp) {
    match *op {
        QuotaOp::SetBalance(v) => q.balance = v,
        QuotaOp::AdjustBalance(delta) => {
            if let Some(cur) = q.balance {
                q.balance = Some(Money::from_micros(
                    cur.micros().saturating_add(delta.micros()),
                ));
            }
        }
        QuotaOp::SetSmsCount(v) => q.submit_sm_count = v,
        QuotaOp::AdjustSmsCount(delta) => {
            if let Some(cur) = q.submit_sm_count {
                let next = (i64::try_from(cur).unwrap_or(i64::MAX))
                    .saturating_add(delta)
                    .max(0);
                q.submit_sm_count = Some(u64::try_from(next).unwrap_or(0));
            }
        }
        QuotaOp::SetEarlyPercent(v) => q.early_decrement_percent = v.map(|p| p.clamp(1, 100)),
        QuotaOp::SetHttpThroughput(v) => q.http_throughput = v,
        QuotaOp::SetSmppsThroughput(v) => q.smpps_throughput = v,
    }
}

impl Ledger for ClusterLedger {
    fn try_charge_fast(&self, uid: &Uid, spec: &ChargeSpec) -> FastCharge {
        let entry = {
            let guard = self.users.read();
            match guard.get(uid) {
                Some(e) => Arc::clone(e),
                None => return FastCharge::NeedsAsync,
            }
        };
        entry.try_reserve_local(uid, spec)
    }

    async fn charge_slow(
        &self,
        uid: &Uid,
        spec: &ChargeSpec,
    ) -> StoreResult<Result<ChargeReservation, GatewayError>> {
        if let FastCharge::Reserved(res) = self.try_charge_fast(uid, spec) {
            return Ok(Ok(res));
        }

        let _guard = self.lease_lock.lock().await;
        if let FastCharge::Reserved(res) = self.try_charge_fast(uid, spec) {
            return Ok(Ok(res));
        }

        let mut tx = self.pool.begin().await?;

        // If we held a depleted/partial local lease, return its unspent remainder before evaluating.
        let existing_local = self.users.read().get(uid).cloned();
        if let Some(existing) = existing_local {
            return_existing_local_lease_tx(&mut tx, &existing, uid).await?;
        }

        let row = sqlx::query(
            "SELECT balance_micros, sms_count, early_percent, http_throughput, smpps_throughput
             FROM user_quotas
             WHERE uid = $1
             FOR UPDATE",
        )
        .bind(uid.as_str())
        .fetch_optional(&mut *tx)
        .await?;

        let Some(row) = row else {
            tx.commit().await?;
            return Ok(Err(GatewayError::Charging(format!(
                "no quota record for user {uid}"
            ))));
        };

        let quotas = quotas_from_pg_row(&row)?;
        let entry = self.get_or_insert_local(uid, quotas.clone());

        let bal_opt = quotas.balance.map(Money::micros);
        let sms_opt = quotas
            .submit_sm_count
            .map(|c| i64::try_from(c).unwrap_or(i64::MAX));

        // Unlimited user: cache unlimited locally and succeed immediately.
        if bal_opt.is_none() && sms_opt.is_none() {
            tx.commit().await?;
            let lease_seq = entry.next_seq();
            return Ok(Ok(ChargeReservation {
                token: ChargeToken {
                    uid: uid.clone(),
                    lease_id: Uuid::nil(),
                    lease_seq,
                    early: spec.early_charge,
                    late: spec.late_charge,
                    parts: spec.parts,
                },
                sms_count: spec.sms_count,
            }));
        }

        let early_micros = spec.early_charge.micros();
        let req_micros = spec.required_balance.micros().max(early_micros);
        let req_sms = i64::try_from(spec.sms_count).unwrap_or(i64::MAX);

        let chunk_bal = self.credit_lease_chunk.micros().max(1);
        let chunk_sms = DEFAULT_SMS_LEASE_CHUNK;

        let can_lease_bal =
            bal_opt.is_none_or(|b| b >= chunk_bal.saturating_mul(2).max(req_micros));
        let can_lease_sms = sms_opt.is_none_or(|s| s >= chunk_sms.saturating_mul(2).max(req_sms));

        if can_lease_bal && can_lease_sms {
            let grant_bal = if bal_opt.is_some() {
                chunk_bal.max(req_micros)
            } else {
                0
            };
            let grant_sms = if sms_opt.is_some() {
                chunk_sms.max(req_sms)
            } else {
                0
            };
            let spent_bal_init = if bal_opt.is_some() { early_micros } else { 0 };
            let spent_sms_init = if sms_opt.is_some() { req_sms } else { 0 };

            sqlx::query(
                "UPDATE user_quotas
                 SET balance_micros = CASE WHEN balance_micros IS NULL THEN NULL ELSE balance_micros - $2 END,
                     sms_count = CASE WHEN sms_count IS NULL THEN NULL ELSE sms_count - $3 END
                 WHERE uid = $1",
            )
            .bind(uid.as_str())
            .bind(grant_bal)
            .bind(grant_sms)
            .execute(&mut *tx)
            .await?;

            let lease_id = Uuid::now_v7();
            let ttl_secs = self.credit_lease_ttl.as_secs().max(1) as f64;
            sqlx::query(
                "INSERT INTO credit_leases
                    (lease_id, node_id, uid, granted_balance, spent_balance, granted_sms, spent_sms, expires_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, now() + ($8 * INTERVAL '1 second'))",
            )
            .bind(lease_id)
            .bind(self.node_id.as_str())
            .bind(uid.as_str())
            .bind(grant_bal)
            .bind(spent_bal_init)
            .bind(grant_sms)
            .bind(spent_sms_init)
            .bind(ttl_secs)
            .execute(&mut *tx)
            .await?;

            tx.commit().await?;

            entry
                .remaining_balance
                .store((grant_bal - spent_bal_init).max(0), Ordering::Release);
            entry
                .remaining_sms
                .store((grant_sms - spent_sms_init).max(0), Ordering::Release);
            entry.spent_balance_unflushed.store(0, Ordering::Release);
            entry.spent_sms_unflushed.store(0, Ordering::Release);
            *entry.lease_id.write() = Some(lease_id);

            let lease_seq = entry.next_seq();
            return Ok(Ok(ChargeReservation {
                token: ChargeToken {
                    uid: uid.clone(),
                    lease_id,
                    lease_seq,
                    early: spec.early_charge,
                    late: spec.late_charge,
                    parts: spec.parts,
                },
                sms_count: spec.sms_count,
            }));
        }

        // Strict Near-Zero Guard: direct atomic PostgreSQL deduction guarantees zero overdraft.
        let updated = sqlx::query(
            "UPDATE user_quotas
             SET balance_micros = CASE WHEN balance_micros IS NULL THEN NULL ELSE balance_micros - $2 END,
                 sms_count = CASE WHEN sms_count IS NULL THEN NULL ELSE sms_count - $3 END
             WHERE uid = $1
               AND (balance_micros IS NULL OR balance_micros >= $4)
               AND (sms_count IS NULL OR sms_count >= $5)
             RETURNING balance_micros, sms_count, early_percent, http_throughput, smpps_throughput",
        )
        .bind(uid.as_str())
        .bind(early_micros)
        .bind(req_sms)
        .bind(req_micros)
        .bind(req_sms)
        .fetch_optional(&mut *tx)
        .await?;

        tx.commit().await?;

        match updated {
            Some(updated_row) => {
                let new_quotas = quotas_from_pg_row(&updated_row)?;
                entry.update_metadata(new_quotas);
                let lease_seq = entry.next_seq();
                Ok(Ok(ChargeReservation {
                    token: ChargeToken {
                        uid: uid.clone(),
                        lease_id: Uuid::nil(),
                        lease_seq,
                        early: spec.early_charge,
                        late: spec.late_charge,
                        parts: spec.parts,
                    },
                    sms_count: spec.sms_count,
                }))
            }
            None => {
                if bal_opt.is_some_and(|b| b < req_micros) {
                    Ok(Err(GatewayError::Charging("insufficient balance".into())))
                } else {
                    Ok(Err(GatewayError::Charging(
                        "insufficient submit_sm_count".into(),
                    )))
                }
            }
        }
    }

    async fn abort_charge(&self, reservation: ChargeReservation) -> StoreResult<()> {
        let early_micros = reservation.token.early.micros();
        let sms = i64::try_from(reservation.sms_count).unwrap_or(i64::MAX);

        if !reservation.token.lease_id.is_nil() {
            let entry = self.users.read().get(&reservation.token.uid).cloned();
            if let Some(entry) = entry {
                let active_lid = *entry.lease_id.read();
                if active_lid == Some(reservation.token.lease_id) {
                    if !entry.balance_unlimited.load(Ordering::Acquire) && early_micros > 0 {
                        entry
                            .remaining_balance
                            .fetch_add(early_micros, Ordering::AcqRel);
                        entry
                            .spent_balance_unflushed
                            .fetch_sub(early_micros, Ordering::AcqRel);
                    }
                    if !entry.sms_unlimited.load(Ordering::Acquire) && sms > 0 {
                        entry.remaining_sms.fetch_add(sms, Ordering::AcqRel);
                        entry.spent_sms_unflushed.fetch_sub(sms, Ordering::AcqRel);
                    }
                    return Ok(());
                }
            }
        }

        // Direct PostgreSQL charge (or lease already released): credit back user_quotas directly.
        if early_micros > 0 || sms > 0 {
            let mut tx = self.pool.begin().await?;
            refund_user_quotas_tx(&mut tx, reservation.token.uid.as_str(), early_micros, sms)
                .await?;
            tx.commit().await?;
        }
        Ok(())
    }

    async fn settle(&self, event: BillingEvent) -> StoreResult<bool> {
        let mut tx = self.pool.begin().await?;

        let inserted = sqlx::query(
            "INSERT INTO settled_bills (parent_msg_id, part_no, uid, amount_micros)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (parent_msg_id, part_no) DO NOTHING
             RETURNING parent_msg_id",
        )
        .bind(event.parent_msg_id)
        .bind(i16::from(event.part_no))
        .bind(event.uid.as_str())
        .bind(event.amount.micros())
        .fetch_optional(&mut *tx)
        .await?;

        if inserted.is_none() {
            tx.commit().await?;
            return Ok(false);
        }

        sqlx::query(
            "UPDATE user_quotas
             SET balance_micros = CASE
                    WHEN balance_micros IS NULL THEN NULL
                    ELSE GREATEST(0, balance_micros - $2)
                 END
             WHERE uid = $1",
        )
        .bind(event.uid.as_str())
        .bind(event.amount.micros())
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(true)
    }

    async fn apply_quota_change(&self, uid: &Uid, op: QuotaOp) -> StoreResult<MtQuotas> {
        let _guard = self.lease_lock.lock().await;
        let mut tx = self.pool.begin().await?;

        let row = sqlx::query(
            "SELECT balance_micros, sms_count, early_percent, http_throughput, smpps_throughput
             FROM user_quotas
             WHERE uid = $1
             FOR UPDATE",
        )
        .bind(uid.as_str())
        .fetch_optional(&mut *tx)
        .await?;

        let mut quotas = match row {
            Some(r) => quotas_from_pg_row(&r)?,
            None => MtQuotas::default(),
        };

        apply_quota_op(&mut quotas, &op);

        sqlx::query(
            "INSERT INTO user_quotas
                (uid, balance_micros, sms_count, early_percent, http_throughput, smpps_throughput)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (uid) DO UPDATE SET
                balance_micros = EXCLUDED.balance_micros,
                sms_count = EXCLUDED.sms_count,
                early_percent = EXCLUDED.early_percent,
                http_throughput = EXCLUDED.http_throughput,
                smpps_throughput = EXCLUDED.smpps_throughput",
        )
        .bind(uid.as_str())
        .bind(quotas.balance.map(Money::micros))
        .bind(
            quotas
                .submit_sm_count
                .map(|c| i64::try_from(c).unwrap_or(i64::MAX)),
        )
        .bind(quotas.early_decrement_percent.map(i16::from))
        .bind(quotas.http_throughput)
        .bind(quotas.smpps_throughput)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;

        self.get_or_insert_local(uid, quotas.clone());
        Ok(quotas)
    }

    fn get_quotas(&self, uid: &Uid) -> Option<MtQuotas> {
        self.users
            .read()
            .get(uid)
            .map(|e| e.cached_quotas.read().clone())
    }
}
