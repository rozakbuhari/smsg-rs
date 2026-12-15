use crate::error::StoreResult;
use crate::migrations::run_postgres_migrations;
use crate::standalone::ledger::compute_escrow_micros;
use crate::traits::{
    BillingEvent, ChargeReservation, ChargeSpec, ChargeToken, FastCharge, Ledger, QuotaOp,
    RefundEvent,
};
use compact_str::CompactString;
use parking_lot::{Mutex, RwLock};
use smsg_core::{GatewayError, Money, MtQuotas, Uid};
use sqlx::{PgPool, Row};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex as AsyncMutex;
use tracing::warn;
use uuid::Uuid;

const DEFAULT_SMS_LEASE_CHUNK: i64 = 1_000;

/// Retention window for PostgreSQL `settled_bills` deduplication rows (7 days),
/// matching [`crate::StandaloneLedger`]'s SQLite retention.
pub const SETTLED_BILLS_RETENTION_DAYS: i64 = 7;

/// Default retention duration (7 days) for PostgreSQL `settled_bills` rows.
pub const SETTLED_BILLS_RETENTION: Duration =
    Duration::from_secs((SETTLED_BILLS_RETENTION_DAYS as u64) * 24 * 3600);

/// Maximum rows deleted per batch when pruning `settled_bills` to avoid long locks or WAL spikes.
pub const SETTLED_BILLS_PRUNE_BATCH_SIZE: i64 = 10_000;

/// Maximum batches executed in a single `prune_settled_bills*` call so a large backlog drains
/// smoothly across periodic housekeeping ticks without monopolizing PostgreSQL.
const SETTLED_BILLS_PRUNE_MAX_BATCHES_PER_RUN: usize = 50;

pub(crate) const PRUNE_SETTLED_BILLS_BATCH_SQL: &str = "DELETE FROM settled_bills
     WHERE ctid IN (
         SELECT ctid
         FROM settled_bills
         WHERE created_at < now() - ($1 * INTERVAL '1 second')
         LIMIT $2
     )";

/// Runs all numbered PostgreSQL migrations under a session advisory lock.
pub async fn init_pg_ledger_schema(pool: &PgPool) -> StoreResult<()> {
    run_postgres_migrations(pool).await
}

/// Computes a conservative local expiry deadline for a credit lease by subtracting a safety
/// margin (`min(ttl / 4, 5s)`) from `ttl` so nodes stop spending locally before another node's
/// reaper can reclaim the lease in PostgreSQL.
pub(crate) fn local_lease_deadline(ttl: Duration) -> Instant {
    let margin = (ttl / 4).min(Duration::from_secs(5));
    Instant::now() + ttl.saturating_sub(margin)
}

#[derive(Debug, Clone)]
pub(crate) struct LocalLeaseState {
    pub(crate) lease_id: Option<Uuid>,
    pub(crate) expires_at: Option<Instant>,
    pub(crate) fenced: bool,
    pub(crate) balance_unlimited: bool,
    pub(crate) sms_unlimited: bool,
    pub(crate) remaining_balance: i64,
    pub(crate) spent_balance_unflushed: i64,
    pub(crate) escrow_balance_unflushed: i64,
    pub(crate) remaining_sms: i64,
    pub(crate) spent_sms_unflushed: i64,
    pub(crate) lease_seq: u32,
    pub(crate) cached_quotas: MtQuotas,
}

pub(crate) struct LocalUserLease {
    pub(crate) state: Mutex<LocalLeaseState>,
}

impl LocalUserLease {
    pub(crate) fn new(quotas: MtQuotas) -> Self {
        Self {
            state: Mutex::new(LocalLeaseState {
                lease_id: None,
                expires_at: None,
                fenced: false,
                balance_unlimited: quotas.balance.is_none(),
                sms_unlimited: quotas.submit_sm_count.is_none(),
                remaining_balance: 0,
                spent_balance_unflushed: 0,
                escrow_balance_unflushed: 0,
                remaining_sms: 0,
                spent_sms_unflushed: 0,
                lease_seq: 1,
                cached_quotas: quotas,
            }),
        }
    }

    pub(crate) fn update_metadata(&self, quotas: MtQuotas) {
        let mut st = self.state.lock();
        st.balance_unlimited = quotas.balance.is_none();
        st.sms_unlimited = quotas.submit_sm_count.is_none();
        st.cached_quotas = quotas;
    }

    pub(crate) fn effective_quotas(&self) -> MtQuotas {
        let st = self.state.lock();
        let mut q = st.cached_quotas.clone();
        if let Some(bal) = q.balance {
            q.balance = Some(Money::from_micros(
                bal.micros().saturating_sub(st.spent_balance_unflushed),
            ));
        }
        if let Some(sms) = q.submit_sm_count {
            let rem = i64::try_from(sms)
                .unwrap_or(i64::MAX)
                .saturating_sub(st.spent_sms_unflushed)
                .max(0);
            q.submit_sm_count = Some(u64::try_from(rem).unwrap_or(0));
        }
        q
    }

    pub(crate) fn try_reserve_local(&self, uid: &Uid, spec: &ChargeSpec) -> FastCharge {
        self.try_reserve_local_at(uid, spec, Instant::now())
    }

    pub(crate) fn try_reserve_local_at(
        &self,
        uid: &Uid,
        spec: &ChargeSpec,
        now: Instant,
    ) -> FastCharge {
        let mut st = self.state.lock();
        if st.fenced {
            return FastCharge::NeedsAsync;
        }

        let lease_id = if st.balance_unlimited && st.sms_unlimited {
            st.lease_id.unwrap_or_else(Uuid::nil)
        } else {
            let Some(id) = st.lease_id else {
                return FastCharge::NeedsAsync;
            };
            let Some(exp) = st.expires_at else {
                return FastCharge::NeedsAsync;
            };
            if now >= exp {
                return FastCharge::NeedsAsync;
            }
            id
        };

        let early_micros = spec.early_charge.micros();
        let req_micros = spec.required_balance.micros().max(early_micros);
        let escrow_micros = compute_escrow_micros(spec);
        let reserve_total = early_micros.saturating_add(escrow_micros);

        if !st.balance_unlimited && (req_micros > 0 || reserve_total > 0) {
            let required_local = req_micros.max(reserve_total);
            if st.remaining_balance < required_local {
                return FastCharge::NeedsAsync;
            }
        }

        let req_sms = i64::try_from(spec.sms_count).unwrap_or(i64::MAX);
        if !st.sms_unlimited && req_sms > 0 && st.remaining_sms < req_sms {
            return FastCharge::NeedsAsync;
        }

        if !st.balance_unlimited {
            if reserve_total > 0 {
                st.remaining_balance = st.remaining_balance.saturating_sub(reserve_total);
            }
            if early_micros > 0 {
                st.spent_balance_unflushed =
                    st.spent_balance_unflushed.saturating_add(early_micros);
            }
            if escrow_micros > 0 {
                st.escrow_balance_unflushed =
                    st.escrow_balance_unflushed.saturating_add(escrow_micros);
            }
        }
        if !st.sms_unlimited && req_sms > 0 {
            st.remaining_sms = st.remaining_sms.saturating_sub(req_sms);
            st.spent_sms_unflushed = st.spent_sms_unflushed.saturating_add(req_sms);
        }

        let lease_seq = st.lease_seq;
        st.lease_seq = lease_seq.wrapping_add(1);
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
        let mut st = self.state.lock();
        let seq = st.lease_seq;
        st.lease_seq = seq.wrapping_add(1);
        seq
    }

    fn install_lease(
        &self,
        lease_id: Uuid,
        expires_at: Instant,
        remaining_balance: i64,
        remaining_sms: i64,
        synced_quotas: MtQuotas,
    ) {
        let mut st = self.state.lock();
        st.lease_id = Some(lease_id);
        st.expires_at = Some(expires_at);
        st.fenced = false;
        st.balance_unlimited = synced_quotas.balance.is_none();
        st.sms_unlimited = synced_quotas.submit_sm_count.is_none();
        st.remaining_balance = remaining_balance.max(0);
        st.remaining_sms = remaining_sms.max(0);
        st.spent_balance_unflushed = 0;
        st.escrow_balance_unflushed = 0;
        st.spent_sms_unflushed = 0;
        st.cached_quotas = synced_quotas;
    }
}

enum FlushLeaseOutcome {
    Renewed(MtQuotas),
    Missing {
        pending_clear: PendingLeaseClear,
        refreshed: Option<MtQuotas>,
    },
}

/// RAII guard holding a local lease fenced while a PostgreSQL transaction returns it.
/// - Calling [`Self::commit`] after `tx.commit()` succeeds clears the local lease and unflushed counters.
/// - Dropping without committing (e.g., on any PG error) unfences the lease while keeping
///   `lease_id`, `remaining_*`, and `*_unflushed` intact so unflushed spend is never lost.
struct PendingLeaseClear {
    entry: Arc<LocalUserLease>,
    committed: bool,
}

impl PendingLeaseClear {
    fn commit(mut self) {
        self.committed = true;
        let mut st = self.entry.state.lock();
        st.lease_id = None;
        st.expires_at = None;
        st.fenced = false;
        st.remaining_balance = 0;
        st.remaining_sms = 0;
        st.spent_balance_unflushed = 0;
        st.escrow_balance_unflushed = 0;
        st.spent_sms_unflushed = 0;
    }

    /// Consumes the guard when the same transaction immediately installs a replacement lease.
    fn replaced(mut self) {
        self.committed = true;
    }
}

impl Drop for PendingLeaseClear {
    fn drop(&mut self) {
        if !self.committed {
            self.entry.state.lock().fenced = false;
        }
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

    /// Registers a user's quota row in PostgreSQL if absent, returns any stale local lease
    /// held by this node, and refreshes local metadata/quotas from PostgreSQL so peer nodes
    /// reloading config immediately observe updated quotas, unlimited flags, throughput, and
    /// `early_decrement_percent`.
    pub async fn ensure_user(&self, uid: &Uid, initial: &MtQuotas) -> StoreResult<()> {
        self.sync_user(uid, initial).await
    }

    /// Synchronizes local user lease & quota metadata with authoritative PostgreSQL state,
    /// returning any active local lease so balance/quota reductions take effect immediately.
    pub async fn sync_user(&self, uid: &Uid, initial: &MtQuotas) -> StoreResult<()> {
        let _guard = self.lease_lock.lock().await;
        let mut tx = self.pool.begin().await?;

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
        .execute(&mut *tx)
        .await?;

        lock_user_quota_tx(&mut tx, uid.as_str()).await?;

        let existing_local = self.users.read().get(uid).cloned();
        let pending_clear = if let Some(ref existing) = existing_local {
            return_existing_local_lease_tx(&mut tx, existing, uid).await?
        } else {
            None
        };

        let authoritative = fetch_cluster_quotas_tx(&mut tx, uid.as_str())
            .await?
            .unwrap_or_else(|| initial.clone());

        tx.commit().await?;

        if let Some(clear) = pending_clear {
            clear.commit();
        }
        self.get_or_insert_local(uid, authoritative);
        Ok(())
    }

    /// Flushes local `spent_balance` / `escrow` / `spent_sms` deltas to `credit_leases` and
    /// extends `expires_at = now() + ttl`. Serialized under `self.lease_lock` so it can never
    /// race with `return_existing_local_lease_tx`. If a lease row was reaped remotely
    /// (`rows_affected == 0`), immediately clears the local zombie lease and reconciles
    /// any unflushed spend against `user_quotas`.
    pub async fn flush_and_renew_leases(&self) -> StoreResult<()> {
        let _guard = self.lease_lock.lock().await;
        let mut entries: Vec<(Uid, Arc<LocalUserLease>)> = self
            .users
            .read()
            .iter()
            .map(|(uid, lease)| (uid.clone(), Arc::clone(lease)))
            .collect();
        entries.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()));

        let ttl_secs = self.credit_lease_ttl.as_secs().max(1) as f64;

        for (uid, entry) in entries {
            let new_deadline = local_lease_deadline(self.credit_lease_ttl);
            let (lease_id, delta_bal, delta_escrow, delta_sms) = {
                let mut st = entry.state.lock();
                let Some(lid) = st.lease_id else {
                    continue;
                };
                let db = std::mem::take(&mut st.spent_balance_unflushed);
                let de = std::mem::take(&mut st.escrow_balance_unflushed);
                let ds = std::mem::take(&mut st.spent_sms_unflushed);
                (lid, db, de, ds)
            };

            let tx_res: StoreResult<FlushLeaseOutcome> = async {
                let mut tx = self.pool.begin().await?;
                lock_user_quota_tx(&mut tx, uid.as_str()).await?;
                let res = sqlx::query(
                    "UPDATE credit_leases
                     SET granted_balance = granted_balance - $5,
                         spent_balance = spent_balance + $2,
                         spent_sms = spent_sms + $3,
                         expires_at = now() + ($4 * INTERVAL '1 second')
                     WHERE lease_id = $1",
                )
                .bind(lease_id)
                .bind(delta_bal)
                .bind(delta_sms)
                .bind(ttl_secs)
                .bind(delta_escrow)
                .execute(&mut *tx)
                .await?;

                if res.rows_affected() == 0 {
                    // Lease row disappeared (reaped by another node or revoked by admin):
                    // fence the local lease and peek extra unflushed deltas without clearing
                    // `st.lease_id` until `tx.commit()` succeeds so PG errors never drop spend.
                    let (pending_clear, extra_bal, extra_escrow, extra_sms) = {
                        let mut st = entry.state.lock();
                        st.fenced = true;
                        (
                            PendingLeaseClear {
                                entry: Arc::clone(&entry),
                                committed: false,
                            },
                            st.spent_balance_unflushed,
                            st.escrow_balance_unflushed,
                            st.spent_sms_unflushed,
                        )
                    };
                    let lost_bal = delta_bal.saturating_add(extra_bal);
                    let lost_escrow = delta_escrow.saturating_add(extra_escrow);
                    let lost_sms = delta_sms.saturating_add(extra_sms);

                    warn!(
                        uid = %uid,
                        %lease_id,
                        lost_bal,
                        lost_escrow,
                        lost_sms,
                        "credit lease row missing on renewal (reaped or revoked); reconciling unflushed spend"
                    );

                    if lost_bal != 0 || lost_escrow != 0 || lost_sms != 0 {
                        refund_user_quotas_tx(
                            &mut tx,
                            uid.as_str(),
                            lost_bal.saturating_neg(),
                            lost_escrow,
                            lost_sms.saturating_neg(),
                        )
                        .await?;
                    }
                    let refreshed = fetch_cluster_quotas_tx(&mut tx, uid.as_str()).await?;
                    tx.commit().await?;
                    return Ok(FlushLeaseOutcome::Missing {
                        pending_clear,
                        refreshed,
                    });
                }

                if delta_escrow != 0 {
                    sqlx::query(
                        "UPDATE user_quotas
                         SET balance_micros = CASE WHEN balance_micros IS NULL THEN NULL ELSE balance_micros + $2 END,
                             escrowed_balance = CASE WHEN balance_micros IS NULL THEN 0 ELSE escrowed_balance + $2 END
                         WHERE uid = $1",
                    )
                    .bind(uid.as_str())
                    .bind(delta_escrow)
                    .execute(&mut *tx)
                    .await?;
                }

                let refreshed = fetch_cluster_quotas_tx(&mut tx, uid.as_str()).await?;
                tx.commit().await?;
                Ok(FlushLeaseOutcome::Renewed(refreshed.unwrap_or_default()))
            }
            .await;

            match tx_res {
                Ok(FlushLeaseOutcome::Renewed(refreshed_quotas)) => {
                    let mut st = entry.state.lock();
                    if st.lease_id == Some(lease_id) {
                        st.expires_at = Some(new_deadline);
                    }
                    st.balance_unlimited = refreshed_quotas.balance.is_none();
                    st.sms_unlimited = refreshed_quotas.submit_sm_count.is_none();
                    st.cached_quotas = refreshed_quotas;
                }
                Ok(FlushLeaseOutcome::Missing {
                    pending_clear,
                    refreshed,
                }) => {
                    pending_clear.commit();
                    if let Some(fresh) = refreshed {
                        entry.update_metadata(fresh);
                    }
                }
                Err(err) => {
                    let mut st = entry.state.lock();
                    st.spent_balance_unflushed =
                        st.spent_balance_unflushed.saturating_add(delta_bal);
                    st.escrow_balance_unflushed =
                        st.escrow_balance_unflushed.saturating_add(delta_escrow);
                    st.spent_sms_unflushed = st.spent_sms_unflushed.saturating_add(delta_sms);
                    return Err(err);
                }
            }
        }

        Ok(())
    }

    /// Atomically reaps expired `credit_leases` (`expires_at < now()`, `FOR UPDATE SKIP LOCKED`),
    /// processing each user in a short dedicated transaction in ascending `uid` order (`user_quotas`
    /// locked before `credit_leases` ordered by `lease_id ASC`), returning `(granted - spent)`
    /// back to `user_quotas`, and deleting the expired lease rows.
    pub async fn reap_expired_leases(&self) -> StoreResult<usize> {
        let expired_uids: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT uid
             FROM credit_leases
             WHERE expires_at < now()
             ORDER BY uid ASC",
        )
        .fetch_all(&self.pool)
        .await?;

        let mut reaped = 0usize;
        for uid in expired_uids {
            let mut tx = self.pool.begin().await?;
            lock_user_quota_tx(&mut tx, &uid).await?;
            let rows = sqlx::query(
                "SELECT lease_id, granted_balance, spent_balance, granted_sms, spent_sms
                 FROM credit_leases
                 WHERE uid = $1 AND expires_at < now()
                 ORDER BY lease_id ASC
                 FOR UPDATE SKIP LOCKED",
            )
            .bind(&uid)
            .fetch_all(&mut *tx)
            .await?;

            for row in rows {
                let lease_id: Uuid = row.try_get(0)?;
                let granted_bal: i64 = row.try_get(1)?;
                let spent_bal: i64 = row.try_get(2)?;
                let granted_sms: i64 = row.try_get(3)?;
                let spent_sms: i64 = row.try_get(4)?;

                let refund_bal = granted_bal.saturating_sub(spent_bal);
                let refund_sms = granted_sms.saturating_sub(spent_sms);

                if refund_bal != 0 || refund_sms != 0 {
                    refund_user_quotas_tx(&mut tx, &uid, refund_bal, 0, refund_sms).await?;
                }

                sqlx::query("DELETE FROM credit_leases WHERE lease_id = $1")
                    .bind(lease_id)
                    .execute(&mut *tx)
                    .await?;
                reaped += 1;
            }

            tx.commit().await?;
        }

        Ok(reaped)
    }

    /// Prunes `settled_bills` deduplication rows older than [`SETTLED_BILLS_RETENTION`] (7 days)
    /// in bounded batches using `idx_settled_bills_created_at` to prevent unbounded table growth.
    /// Returns the total number of rows deleted in this run.
    pub async fn prune_settled_bills(&self) -> StoreResult<u64> {
        self.prune_settled_bills_older_than(SETTLED_BILLS_RETENTION)
            .await
    }

    /// Prunes `settled_bills` deduplication rows older than `retention` in bounded batches of
    /// [`SETTLED_BILLS_PRUNE_BATCH_SIZE`]. Returns the total number of rows deleted in this run.
    pub async fn prune_settled_bills_older_than(&self, retention: Duration) -> StoreResult<u64> {
        let retention_secs = retention.as_secs_f64().max(0.0);
        let mut total_deleted: u64 = 0;

        for _ in 0..SETTLED_BILLS_PRUNE_MAX_BATCHES_PER_RUN {
            let res = sqlx::query(PRUNE_SETTLED_BILLS_BATCH_SQL)
                .bind(retention_secs)
                .bind(SETTLED_BILLS_PRUNE_BATCH_SIZE)
                .execute(&self.pool)
                .await?;
            let deleted = res.rows_affected();
            total_deleted = total_deleted.saturating_add(deleted);
            if deleted < SETTLED_BILLS_PRUNE_BATCH_SIZE as u64 {
                break;
            }
        }

        Ok(total_deleted)
    }

    /// Flushes local `spent` deltas, returns all unspent `(granted - spent)` back to `user_quotas`,
    /// and deletes this node's `credit_leases` rows cleanly on graceful shutdown in ascending `uid`
    /// order (`user_quotas` locked before `credit_leases`). Local lease state is only cleared AFTER
    /// its per-`uid` `tx.commit()` succeeds.
    pub async fn release_all_leases(&self) -> StoreResult<()> {
        let _guard = self.lease_lock.lock().await;

        let mut uid_map: BTreeMap<String, Option<(Uid, Arc<LocalUserLease>)>> = BTreeMap::new();
        {
            let users = self.users.read();
            for (uid, entry) in users.iter() {
                uid_map.insert(
                    uid.as_str().to_owned(),
                    Some((uid.clone(), Arc::clone(entry))),
                );
            }
        }

        let orphan_uids: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT uid
             FROM credit_leases
             WHERE node_id = $1
             ORDER BY uid ASC",
        )
        .bind(self.node_id.as_str())
        .fetch_all(&self.pool)
        .await?;

        for orphan_uid in orphan_uids {
            uid_map.entry(orphan_uid).or_insert(None);
        }

        for (uid_str, local_opt) in uid_map {
            let mut tx = self.pool.begin().await?;
            lock_user_quota_tx(&mut tx, &uid_str).await?;

            let pending_clear = if let Some((ref uid, ref entry)) = local_opt {
                return_existing_local_lease_tx(&mut tx, entry, uid).await?
            } else {
                None
            };

            // Also clean up any remaining orphan rows owned by this node_id for `uid_str`.
            let orphan_rows = sqlx::query(
                "SELECT lease_id, granted_balance, spent_balance, granted_sms, spent_sms
                 FROM credit_leases
                 WHERE node_id = $1 AND uid = $2
                 ORDER BY lease_id ASC
                 FOR UPDATE",
            )
            .bind(self.node_id.as_str())
            .bind(&uid_str)
            .fetch_all(&mut *tx)
            .await?;

            for row in orphan_rows {
                let lease_id: Uuid = row.try_get(0)?;
                let granted_bal: i64 = row.try_get(1)?;
                let spent_bal: i64 = row.try_get(2)?;
                let granted_sms: i64 = row.try_get(3)?;
                let spent_sms: i64 = row.try_get(4)?;

                let refund_bal = granted_bal.saturating_sub(spent_bal);
                let refund_sms = granted_sms.saturating_sub(spent_sms);
                if refund_bal != 0 || refund_sms != 0 {
                    refund_user_quotas_tx(&mut tx, &uid_str, refund_bal, 0, refund_sms).await?;
                }
                sqlx::query("DELETE FROM credit_leases WHERE lease_id = $1")
                    .bind(lease_id)
                    .execute(&mut *tx)
                    .await?;
            }

            tx.commit().await?;

            if let Some(clear) = pending_clear {
                clear.commit();
            }
        }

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

async fn lock_user_quota_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    uid: &str,
) -> StoreResult<()> {
    sqlx::query("SELECT 1 FROM user_quotas WHERE uid = $1 FOR UPDATE")
        .bind(uid)
        .fetch_optional(&mut **tx)
        .await?;
    Ok(())
}

async fn refund_user_quotas_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    uid: &str,
    refund_bal: i64,
    escrow_delta: i64,
    refund_sms: i64,
) -> StoreResult<()> {
    sqlx::query(
        "UPDATE user_quotas
         SET balance_micros = CASE
                WHEN balance_micros IS NULL THEN NULL
                ELSE balance_micros + $2
             END,
             escrowed_balance = CASE
                WHEN balance_micros IS NULL THEN 0
                ELSE escrowed_balance + $3
             END,
             sms_count = CASE
                WHEN sms_count IS NULL THEN NULL
                ELSE sms_count + $4
             END
         WHERE uid = $1",
    )
    .bind(uid)
    .bind(refund_bal)
    .bind(escrow_delta)
    .bind(refund_sms)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Returns any active local lease inside `tx` WITHOUT wiping local state before `tx.commit()`.
/// The caller MUST invoke [`PendingLeaseClear::commit`] (or [`PendingLeaseClear::replaced`])
/// ONLY after `tx.commit().await` succeeds.
async fn return_existing_local_lease_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    entry: &Arc<LocalUserLease>,
    uid: &Uid,
) -> StoreResult<Option<PendingLeaseClear>> {
    let (lease_id, delta_bal, delta_escrow, delta_sms) = {
        let mut st = entry.state.lock();
        let Some(lid) = st.lease_id else {
            return Ok(None);
        };
        st.fenced = true;
        (
            lid,
            st.spent_balance_unflushed,
            st.escrow_balance_unflushed,
            st.spent_sms_unflushed,
        )
    };

    let guard = PendingLeaseClear {
        entry: Arc::clone(entry),
        committed: false,
    };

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

        // Unclamped `(granted - spent)` reconciliation: overspent leases debit `user_quotas`
        // instead of forgiving debt, while `delta_escrow` shifts into `escrowed_balance`.
        let refund_bal = granted_bal.saturating_sub(spent_bal.saturating_add(delta_bal));
        let refund_sms = granted_sms.saturating_sub(spent_sms.saturating_add(delta_sms));
        if refund_bal != 0 || delta_escrow != 0 || refund_sms != 0 {
            refund_user_quotas_tx(tx, uid.as_str(), refund_bal, delta_escrow, refund_sms).await?;
        }
        sqlx::query("DELETE FROM credit_leases WHERE lease_id = $1")
            .bind(lease_id)
            .execute(&mut **tx)
            .await?;
    } else if delta_bal != 0 || delta_escrow != 0 || delta_sms != 0 {
        // Lease was reaped/revoked remotely before local return: reconcile unflushed deltas.
        warn!(
            uid = %uid,
            %lease_id,
            delta_bal,
            delta_escrow,
            delta_sms,
            "credit lease row missing on local return (reaped or revoked); reconciling unflushed deltas"
        );
        refund_user_quotas_tx(
            tx,
            uid.as_str(),
            delta_bal.saturating_neg(),
            delta_escrow,
            delta_sms.saturating_neg(),
        )
        .await?;
    }

    Ok(Some(guard))
}

async fn fetch_cluster_quotas_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    uid: &str,
) -> StoreResult<Option<MtQuotas>> {
    let row = sqlx::query(
        "SELECT
            CASE
                WHEN q.balance_micros IS NULL THEN NULL
                ELSE q.balance_micros + COALESCE((SELECT SUM(granted_balance - spent_balance)::BIGINT FROM credit_leases WHERE uid = q.uid), 0)
            END AS total_balance,
            CASE
                WHEN q.sms_count IS NULL THEN NULL
                ELSE q.sms_count + COALESCE((SELECT SUM(granted_sms - spent_sms)::BIGINT FROM credit_leases WHERE uid = q.uid), 0)
            END AS total_sms,
            q.early_percent,
            q.http_throughput,
            q.smpps_throughput
         FROM user_quotas q
         WHERE q.uid = $1",
    )
    .bind(uid)
    .fetch_optional(&mut **tx)
    .await?;

    match row {
        Some(r) => Ok(Some(quotas_from_pg_row(&r)?)),
        None => Ok(None),
    }
}

/// Decodes a PostgreSQL `sms_count` (`BIGINT`) into an API/cache `u64`, clamping any
/// temporary negative overdraft to `0` so it never decodes as `None` (unlimited).
pub(crate) fn decode_pg_sms_count(v: i64) -> u64 {
    u64::try_from(v.max(0)).unwrap_or(0)
}

/// Computes the next signed PostgreSQL `sms_count` for `apply_quota_change`, carrying
/// negative overdrafts forward on `AdjustSmsCount` top-ups and preserving raw `sms_count`
/// untouched across all non-SMS operations.
pub(crate) fn compute_next_pg_sms_count(raw_sms: Option<i64>, op: &QuotaOp) -> Option<i64> {
    match *op {
        QuotaOp::SetSmsCount(None) => None,
        QuotaOp::SetSmsCount(Some(n)) => Some(i64::try_from(n).unwrap_or(i64::MAX)),
        QuotaOp::AdjustSmsCount(delta) if delta >= 0 => raw_sms.map(|s| s.saturating_add(delta)),
        QuotaOp::AdjustSmsCount(delta) => raw_sms.map(|s| {
            if s < 0 {
                s
            } else {
                s.saturating_add(delta).max(0)
            }
        }),
        QuotaOp::SetBalance(_)
        | QuotaOp::AdjustBalance(_)
        | QuotaOp::SetEarlyPercent(_)
        | QuotaOp::SetHttpThroughput(_)
        | QuotaOp::SetSmppsThroughput(_) => raw_sms,
    }
}

/// Returns `true` when `apply_quota_change` must revoke peer `credit_leases` for `uid`
/// (absolute overrides and negative balance/SMS adjustments).
pub(crate) fn should_revoke_peer_leases(op: &QuotaOp) -> bool {
    match *op {
        QuotaOp::SetBalance(_) | QuotaOp::SetSmsCount(_) => true,
        QuotaOp::AdjustSmsCount(delta) => delta < 0,
        QuotaOp::AdjustBalance(delta) => delta.micros() < 0,
        QuotaOp::SetEarlyPercent(_)
        | QuotaOp::SetHttpThroughput(_)
        | QuotaOp::SetSmppsThroughput(_) => false,
    }
}

/// Computes `(refund_bal, refund_sms)` returned to `user_quotas` when revoking a peer
/// `credit_leases` row during `apply_quota_change`.
pub(crate) fn peer_lease_refund_amounts(
    op: &QuotaOp,
    granted_bal: i64,
    spent_bal: i64,
    granted_sms: i64,
    spent_sms: i64,
) -> (i64, i64) {
    let refund_bal = if matches!(op, QuotaOp::SetBalance(_)) {
        0
    } else {
        granted_bal.saturating_sub(spent_bal)
    };
    let refund_sms = if matches!(op, QuotaOp::SetSmsCount(_)) {
        0
    } else {
        granted_sms.saturating_sub(spent_sms)
    };
    (refund_bal, refund_sms)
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
        submit_sm_count: sms_count.map(decode_pg_sms_count),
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
        lock_user_quota_tx(&mut tx, uid.as_str()).await?;

        // If we held a depleted/expired local lease, return its unspent remainder in this tx.
        let existing_local = self.users.read().get(uid).cloned();
        let pending_clear = if let Some(ref existing) = existing_local {
            return_existing_local_lease_tx(&mut tx, existing, uid).await?
        } else {
            None
        };

        let row = sqlx::query(
            "SELECT balance_micros, sms_count, early_percent, http_throughput, smpps_throughput, escrowed_balance
             FROM user_quotas
             WHERE uid = $1
             FOR UPDATE",
        )
        .bind(uid.as_str())
        .fetch_optional(&mut *tx)
        .await?;

        let Some(row) = row else {
            tx.commit().await?;
            if let Some(clear) = pending_clear {
                clear.commit();
            }
            return Ok(Err(GatewayError::Charging(format!(
                "no quota record for user {uid}"
            ))));
        };

        let quotas = quotas_from_pg_row(&row)?;
        let pg_escrowed: i64 = row.try_get::<i64, _>(5)?.max(0);

        let bal_opt = quotas.balance.map(Money::micros);
        let sms_opt = quotas
            .submit_sm_count
            .map(|c| i64::try_from(c).unwrap_or(i64::MAX));

        // Unlimited user: cache unlimited locally and succeed immediately.
        if bal_opt.is_none() && sms_opt.is_none() {
            tx.commit().await?;
            if let Some(clear) = pending_clear {
                clear.commit();
            }
            let entry = self.get_or_insert_local(uid, quotas);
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
        let escrow_micros = compute_escrow_micros(spec);
        let req_sms = i64::try_from(spec.sms_count).unwrap_or(i64::MAX);

        let chunk_bal = self.credit_lease_chunk.micros().max(1);
        let chunk_sms = DEFAULT_SMS_LEASE_CHUNK;

        let available_bal = bal_opt.map(|b| b.saturating_sub(pg_escrowed));
        let can_lease_bal =
            available_bal.is_none_or(|b| b >= chunk_bal.saturating_mul(2).max(req_micros));
        let can_lease_sms = sms_opt.is_none_or(|s| s >= chunk_sms.saturating_mul(2).max(req_sms));

        if can_lease_bal && can_lease_sms {
            let grant_bal_total = if bal_opt.is_some() {
                chunk_bal.max(req_micros)
            } else {
                0
            };
            let spent_bal_init = if bal_opt.is_some() { early_micros } else { 0 };
            let escrow_init = if bal_opt.is_some() { escrow_micros } else { 0 };
            // Keep the initial late-billing escrow directly in `user_quotas.escrowed_balance`
            // so `credit_leases.granted_balance` only holds the early-spend + remaining chunk.
            let lease_granted_bal = (grant_bal_total - escrow_init).max(spent_bal_init);

            let grant_sms = if sms_opt.is_some() {
                chunk_sms.max(req_sms)
            } else {
                0
            };
            let spent_sms_init = if sms_opt.is_some() { req_sms } else { 0 };

            sqlx::query(
                "UPDATE user_quotas
                 SET balance_micros = CASE WHEN balance_micros IS NULL THEN NULL ELSE balance_micros - $2 END,
                     escrowed_balance = CASE WHEN balance_micros IS NULL THEN 0 ELSE escrowed_balance + $4 END,
                     sms_count = CASE WHEN sms_count IS NULL THEN NULL ELSE sms_count - $3 END
                 WHERE uid = $1",
            )
            .bind(uid.as_str())
            .bind(lease_granted_bal)
            .bind(grant_sms)
            .bind(escrow_init)
            .execute(&mut *tx)
            .await?;

            let lease_id = Uuid::now_v7();
            let ttl_secs = self.credit_lease_ttl.as_secs().max(1) as f64;
            let deadline = local_lease_deadline(self.credit_lease_ttl);
            sqlx::query(
                "INSERT INTO credit_leases
                    (lease_id, node_id, uid, granted_balance, spent_balance, granted_sms, spent_sms, expires_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, now() + ($8 * INTERVAL '1 second'))",
            )
            .bind(lease_id)
            .bind(self.node_id.as_str())
            .bind(uid.as_str())
            .bind(lease_granted_bal)
            .bind(spent_bal_init)
            .bind(grant_sms)
            .bind(spent_sms_init)
            .bind(ttl_secs)
            .execute(&mut *tx)
            .await?;

            let total_after = fetch_cluster_quotas_tx(&mut tx, uid.as_str())
                .await?
                .unwrap_or_else(|| quotas.clone());

            tx.commit().await?;

            if let Some(clear) = pending_clear {
                clear.replaced();
            }
            let entry = self.get_or_insert_local(uid, total_after.clone());
            entry.install_lease(
                lease_id,
                deadline,
                (lease_granted_bal - spent_bal_init).max(0),
                (grant_sms - spent_sms_init).max(0),
                total_after,
            );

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

        // Strict Near-Zero Guard: direct atomic PostgreSQL deduction with escrow check
        // guarantees zero concurrent overdraft across all cluster nodes.
        let updated = sqlx::query(
            "UPDATE user_quotas
             SET balance_micros = CASE WHEN balance_micros IS NULL THEN NULL ELSE balance_micros - $2 END,
                 escrowed_balance = CASE WHEN balance_micros IS NULL THEN 0 ELSE escrowed_balance + $6 END,
                 sms_count = CASE WHEN sms_count IS NULL THEN NULL ELSE sms_count - $3 END
             WHERE uid = $1
               AND (balance_micros IS NULL OR (balance_micros - GREATEST(0, escrowed_balance)) >= $4)
               AND (sms_count IS NULL OR sms_count >= $5)
             RETURNING balance_micros, sms_count, early_percent, http_throughput, smpps_throughput",
        )
        .bind(uid.as_str())
        .bind(early_micros)
        .bind(req_sms)
        .bind(req_micros)
        .bind(req_sms)
        .bind(escrow_micros)
        .fetch_optional(&mut *tx)
        .await?;

        let refreshed_total = fetch_cluster_quotas_tx(&mut tx, uid.as_str()).await?;
        tx.commit().await?;

        if let Some(clear) = pending_clear {
            clear.commit();
        }

        match updated {
            Some(updated_row) => {
                let new_quotas = match refreshed_total {
                    Some(q) => q,
                    None => quotas_from_pg_row(&updated_row)?,
                };
                let entry = self.get_or_insert_local(uid, new_quotas);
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
                if let Some(total) = refreshed_total {
                    self.get_or_insert_local(uid, total);
                }
                if available_bal.is_some_and(|b| b < req_micros) {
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
        let late_total = reservation
            .token
            .late
            .micros()
            .saturating_mul(i64::from(reservation.token.parts.max(1)))
            .max(0);
        let sms = i64::try_from(reservation.sms_count).unwrap_or(i64::MAX);

        if !reservation.token.lease_id.is_nil() {
            let entry = self.users.read().get(&reservation.token.uid).cloned();
            if let Some(entry) = entry {
                let mut st = entry.state.lock();
                if !st.fenced && st.lease_id == Some(reservation.token.lease_id) {
                    let reserve_total = early_micros.saturating_add(late_total);
                    if !st.balance_unlimited && reserve_total > 0 {
                        st.remaining_balance = st.remaining_balance.saturating_add(reserve_total);
                        st.spent_balance_unflushed =
                            st.spent_balance_unflushed.saturating_sub(early_micros);
                        st.escrow_balance_unflushed =
                            st.escrow_balance_unflushed.saturating_sub(late_total);
                    }
                    if !st.sms_unlimited && sms > 0 {
                        st.remaining_sms = st.remaining_sms.saturating_add(sms);
                        st.spent_sms_unflushed = st.spent_sms_unflushed.saturating_sub(sms);
                    }
                    return Ok(());
                }
            }
        }

        // Direct PostgreSQL charge (or lease already returned/fenced): credit back user_quotas directly.
        if early_micros > 0 || late_total > 0 || sms > 0 {
            let mut tx = self.pool.begin().await?;
            refund_user_quotas_tx(
                &mut tx,
                reservation.token.uid.as_str(),
                early_micros,
                -late_total,
                sms,
            )
            .await?;
            let refreshed =
                fetch_cluster_quotas_tx(&mut tx, reservation.token.uid.as_str()).await?;
            tx.commit().await?;
            if let Some(q) = refreshed {
                self.get_or_insert_local(&reservation.token.uid, q);
            }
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

        // Deduct late charge directly WITHOUT `GREATEST(0, ...)` clamping: when user balance is
        // currently leased out to nodes (`balance_micros == 0`), PG balance temporarily goes
        // negative by the late charge and reconciles to the exact net balance once leases flush/return.
        sqlx::query(
            "UPDATE user_quotas
             SET balance_micros = CASE
                    WHEN balance_micros IS NULL THEN NULL
                    ELSE balance_micros - $2
                 END,
                 escrowed_balance = CASE
                    WHEN balance_micros IS NULL THEN 0
                    ELSE escrowed_balance - $2
                 END
             WHERE uid = $1",
        )
        .bind(event.uid.as_str())
        .bind(event.amount.micros())
        .execute(&mut *tx)
        .await?;

        let refreshed = fetch_cluster_quotas_tx(&mut tx, event.uid.as_str()).await?;
        tx.commit().await?;

        if let Some(q) = refreshed
            && let Some(entry) = self.users.read().get(&event.uid).cloned()
        {
            entry.update_metadata(q);
        }
        Ok(true)
    }

    async fn refund_charge(&self, event: RefundEvent) -> StoreResult<bool> {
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
        .bind(-event.early_refund.micros())
        .fetch_optional(&mut *tx)
        .await?;

        if inserted.is_none() {
            tx.commit().await?;
            return Ok(false);
        }

        let sms_refund = i64::try_from(event.sms_count).unwrap_or(i64::MAX);
        refund_user_quotas_tx(
            &mut tx,
            event.uid.as_str(),
            event.early_refund.micros(),
            -event.late_escrow_release.micros(),
            sms_refund,
        )
        .await?;

        let refreshed = fetch_cluster_quotas_tx(&mut tx, event.uid.as_str()).await?;
        tx.commit().await?;

        if let Some(q) = refreshed
            && let Some(entry) = self.users.read().get(&event.uid).cloned()
        {
            entry.update_metadata(q);
        }
        Ok(true)
    }

    async fn apply_quota_change(&self, uid: &Uid, op: QuotaOp) -> StoreResult<MtQuotas> {
        let _guard = self.lease_lock.lock().await;
        let mut tx = self.pool.begin().await?;

        lock_user_quota_tx(&mut tx, uid.as_str()).await?;

        // 1. Immediately return this node's active local lease inside `tx` so balance/SMS
        //    reductions or zeroing take effect immediately without stale local credit remaining.
        let existing_local = self.users.read().get(uid).cloned();
        let pending_clear = if let Some(ref existing) = existing_local {
            return_existing_local_lease_tx(&mut tx, existing, uid).await?
        } else {
            None
        };

        // 2. For absolute quota overrides (`SetBalance` / `SetSmsCount`) and negative
        //    adjustments (`AdjustSmsCount(-d)` / `AdjustBalance(-d)`), revoke any peer
        //    nodes' active `credit_leases` rows for `uid` in `lease_id ASC` order so returning
        //    stale leases cannot resurrect zeroed/reduced credit or let `.max(0)` swallow drops.
        if should_revoke_peer_leases(&op) {
            let peer_leases = sqlx::query(
                "SELECT lease_id, granted_balance, spent_balance, granted_sms, spent_sms
                 FROM credit_leases
                 WHERE uid = $1
                 ORDER BY lease_id ASC
                 FOR UPDATE",
            )
            .bind(uid.as_str())
            .fetch_all(&mut *tx)
            .await?;

            for row in peer_leases {
                let lease_id: Uuid = row.try_get(0)?;
                let granted_bal: i64 = row.try_get(1)?;
                let spent_bal: i64 = row.try_get(2)?;
                let granted_sms: i64 = row.try_get(3)?;
                let spent_sms: i64 = row.try_get(4)?;

                let (refund_bal, refund_sms) =
                    peer_lease_refund_amounts(&op, granted_bal, spent_bal, granted_sms, spent_sms);
                if refund_bal != 0 || refund_sms != 0 {
                    refund_user_quotas_tx(&mut tx, uid.as_str(), refund_bal, 0, refund_sms).await?;
                }
                sqlx::query("DELETE FROM credit_leases WHERE lease_id = $1")
                    .bind(lease_id)
                    .execute(&mut *tx)
                    .await?;
            }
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

        let (raw_sms, mut quotas) = match row {
            Some(r) => {
                let raw_sms: Option<i64> = r.try_get(1)?;
                (raw_sms, quotas_from_pg_row(&r)?)
            }
            None => (None, MtQuotas::default()),
        };

        let next_sms_i64 = compute_next_pg_sms_count(raw_sms, &op);
        apply_quota_op(&mut quotas, &op);
        let reset_escrow = matches!(op, QuotaOp::SetBalance(None));

        sqlx::query(
            "INSERT INTO user_quotas
                (uid, balance_micros, sms_count, early_percent, http_throughput, smpps_throughput, escrowed_balance)
             VALUES ($1, $2, $3, $4, $5, $6, 0)
             ON CONFLICT (uid) DO UPDATE SET
                balance_micros = EXCLUDED.balance_micros,
                sms_count = EXCLUDED.sms_count,
                early_percent = EXCLUDED.early_percent,
                http_throughput = EXCLUDED.http_throughput,
                smpps_throughput = EXCLUDED.smpps_throughput,
                escrowed_balance = CASE WHEN $7 THEN 0 ELSE user_quotas.escrowed_balance END",
        )
        .bind(uid.as_str())
        .bind(quotas.balance.map(Money::micros))
        .bind(next_sms_i64)
        .bind(quotas.early_decrement_percent.map(i16::from))
        .bind(quotas.http_throughput)
        .bind(quotas.smpps_throughput)
        .bind(reset_escrow)
        .execute(&mut *tx)
        .await?;

        let total_quotas = fetch_cluster_quotas_tx(&mut tx, uid.as_str())
            .await?
            .unwrap_or_else(|| quotas.clone());

        tx.commit().await?;

        if let Some(clear) = pending_clear {
            clear.commit();
        }
        self.get_or_insert_local(uid, total_quotas.clone());
        Ok(total_quotas)
    }

    fn get_quotas(&self, uid: &Uid) -> Option<MtQuotas> {
        self.users.read().get(uid).map(|e| e.effective_quotas())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pg_ledger_schema_includes_settled_bills_created_at_index_after_table() {
        let initial_sql = include_str!("../../migrations/postgres/0001_initial.sql");
        let table_pos = initial_sql
            .find("CREATE TABLE IF NOT EXISTS settled_bills")
            .expect("settled_bills table DDL must exist");
        let idx_pos = initial_sql
            .find("CREATE INDEX IF NOT EXISTS idx_settled_bills_created_at ON settled_bills (created_at)")
            .expect("idx_settled_bills_created_at DDL must exist");
        assert!(
            idx_pos > table_pos,
            "idx_settled_bills_created_at must be created after settled_bills table"
        );
    }

    #[test]
    fn settled_bills_pruning_constants_and_batched_sql_are_valid() {
        assert_eq!(SETTLED_BILLS_RETENTION_DAYS, 7);
        assert_eq!(SETTLED_BILLS_RETENTION, Duration::from_secs(7 * 24 * 3600));
        const { assert!(SETTLED_BILLS_PRUNE_BATCH_SIZE > 0) };
        assert!(PRUNE_SETTLED_BILLS_BATCH_SQL.contains("DELETE FROM settled_bills"));
        assert!(
            PRUNE_SETTLED_BILLS_BATCH_SQL
                .contains("created_at < now() - ($1 * INTERVAL '1 second')")
        );
        assert!(PRUNE_SETTLED_BILLS_BATCH_SQL.contains("LIMIT $2"));
    }

    #[tokio::test]
    async fn pg_settled_bills_pruning_live_if_postgres_configured() {
        let Ok(pg_url) = std::env::var("SMSG_TEST_POSTGRES_URL") else {
            return;
        };
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(2)
            .connect(&pg_url)
            .await
            .expect("connect to SMSG_TEST_POSTGRES_URL");

        let ledger = ClusterLedger::new(
            pool.clone(),
            CompactString::from("test-prune-node"),
            Money::from_micros(10_000_000),
            Duration::from_secs(30),
        )
        .await
        .expect("init ClusterLedger");

        let old_id = Uuid::now_v7();
        let fresh_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO settled_bills (parent_msg_id, part_no, uid, amount_micros, created_at)
             VALUES ($1, 1, 'prune_u', 100, now() - INTERVAL '8 days'),
                    ($2, 1, 'prune_u', 100, now() - INTERVAL '1 hour')",
        )
        .bind(old_id)
        .bind(fresh_id)
        .execute(&pool)
        .await
        .expect("seed settled_bills rows");

        let deleted = ledger
            .prune_settled_bills()
            .await
            .expect("prune_settled_bills must succeed");
        assert!(deleted >= 1, "expected old settled_bills row to be pruned");

        let old_exists: Option<Uuid> =
            sqlx::query_scalar("SELECT parent_msg_id FROM settled_bills WHERE parent_msg_id = $1")
                .bind(old_id)
                .fetch_optional(&pool)
                .await
                .unwrap();
        let fresh_exists: Option<Uuid> =
            sqlx::query_scalar("SELECT parent_msg_id FROM settled_bills WHERE parent_msg_id = $1")
                .bind(fresh_id)
                .fetch_optional(&pool)
                .await
                .unwrap();
        assert!(old_exists.is_none(), "8-day-old row must be deleted");
        assert_eq!(fresh_exists, Some(fresh_id), "recent row must be retained");

        let _ = sqlx::query("DELETE FROM settled_bills WHERE parent_msg_id = $1")
            .bind(fresh_id)
            .execute(&pool)
            .await;
    }
}
