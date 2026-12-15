# Spec: `billing-and-cluster-ledger` — V1

- **Capability Map Module:** `billing-and-cluster-ledger` ([capability-map.md](capability-map.md))
- **Audit Findings Addressed:** `C3`, `H16`, `H23`
- **Target Patch Release:** `v0.6.4`
- **Status:** Approved (2026-12-15)

---

## Objective

Eliminate three critical/high financial accounting, cluster PostgreSQL concurrency, and DLQ replay billing defects across `smsg-store`, `smsg-engine`, `smsg-http`, and `smsg`:

1. **`ClusterLedger` unflushed-spend reconciliation & negative refund handling (`C3`):**
   - Never drop local unflushed spend (`spent_balance_unflushed`, `escrow_balance_unflushed`, `spent_sms_unflushed`) when a node's `credit_leases` row was already reaped or revoked before `return_existing_local_lease_tx` runs.
   - Reconcile both positive unflushed spend and negative post-flush `abort_charge` credits in `flush_and_renew_leases` (`rows_affected == 0`) and `return_existing_local_lease_tx` without `GREATEST(0, ...)` clamping (matching `settle()`), so temporary low `user_quotas` values caused by peer leases never forgive debt or drop refunds.
   - Remove `.max(0)` clamping on `(granted - spent)` lease reconciliation in `return_existing_local_lease_tx`, `reap_expired_leases`, `release_all_leases`, and `apply_quota_change` (non-overridden dimensions) so overspent leases properly debit `user_quotas`.
   - Fix `quotas_from_pg_row` so a temporarily negative `sms_count` in PostgreSQL maps to `Some(0)` instead of `None` (unlimited), while `apply_quota_change` applies `QuotaOp::AdjustSmsCount(delta)` on the raw signed PostgreSQL `sms_count` (`i64`) so negative overdrafts carry forward on top-ups (e.g. `-3 + 5 = 2`, matching signed `balance_micros`).
2. **PostgreSQL lock-order deadlock fixes, `credit_leases(uid)` index, and `AdjustSmsCount` peer-lease handling (`H23`):**
   - Enforce a strict global PostgreSQL row-lock order across every `ClusterLedger` transaction: `user_quotas` (ordered by `uid ASC`) → `credit_leases` (ordered by `lease_id ASC`), eliminating AB-BA deadlocks between `flush_and_renew_leases`, `reap_expired_leases`, `release_all_leases`, `charge_slow`, `sync_user`, and `apply_quota_change`.
   - Add numbered PostgreSQL migration `0004_credit_leases_uid_index.sql` creating `idx_credit_leases_uid ON credit_leases (uid)` so `fetch_cluster_quotas_tx` and `apply_quota_change` avoid sequential scans on `credit_leases`.
   - Revoke peer `credit_leases` (returning their unspent balance & SMS to `user_quotas` first) when `apply_quota_change` receives a negative `QuotaOp::AdjustSmsCount(delta)` (and negative `QuotaOp::AdjustBalance(delta)`), preventing `.max(0)` clamping from swallowing admin reductions while peer nodes still hold leased quota.
3. **DLQ replay re-charge by default + opt-in complimentary flag across standalone & cluster (`H16`):**
   - Re-charge the user's per-part quota (early balance, late escrow, and `submit_sm_count`) by default when replaying a dead-lettered MT entry via `Engine::replay_dlq`, minting a fresh `parent_msg_id` so `settled_bills` deduplication does not suppress late settlement or future permanent-failure refunds.
   - Support an explicit opt-in `complimentary` flag (`POST /admin/dlq/{id}/replay?complimentary=true`, `smsgctl dlq replay <id> --complimentary`, and a confirmed control in `crates/smsg-http/assets/admin.html`) that skips re-charging and strips `charge` (`None`) on the replayed message so complimentary replays can neither trigger late settlement nor be farmed for refunds on subsequent failure.
   - Preserve the DLQ entry untouched and return `402 Payment Required` if the user lacks balance/quota for a billed replay, and abort the charge reservation if re-enqueue fails or races with a concurrent replay/purge.

---

## Tech Stack

- **Language:** Rust `1.100+`, Edition 2024
- **Crates & files modified (zero new external dependencies):**
  - `smsg-store` (`sqlx` PostgreSQL + `fjall` + `async-nats` JetStream)
  - `smsg-engine` (DLQ replay billing orchestration in `lib.rs`)
  - `smsg-http` (`POST /admin/dlq/{id}/replay?complimentary=true`, `402` mapping, `assets/admin.html` complimentary replay control, `openapi.rs` + regenerated `openapi/v2.json` and `site/` synced specs)
  - `smsg` (`smsgctl dlq replay <id> [--complimentary]` in `ctl.rs`)

---

## Commands

```bash
# Fast edit feedback loop (< 15s)
node scripts/verify.mjs fast

# Focused TDD unit & integration tests
cargo nextest run -p smsg-store -p smsg-engine -p smsg-http -p smsg

# Regenerate checked-in OpenAPI v2.json from openapi.rs & sync Starlight API specs
UPDATE_OPENAPI_SNAPSHOT=1 cargo nextest run -p smsg-http openapi_spec_matches_checked_in_snapshot
node site/scripts/sync-api-specs.mjs

# Pre-commit task gate (<= 90s)
node scripts/verify.mjs task

# Full pre-PR verification gate
node scripts/verify.mjs pr
```

---

## Project Structure

```text
crates/smsg-store/migrations/postgres/
  0004_credit_leases_uid_index.sql    → Add `idx_credit_leases_uid ON credit_leases (uid)`
crates/smsg-store/src/
  traits.rs                           → Add `DlqReplayMeta`, `ReplayDlqOptions`, `MessageLog::peek_dlq`, `MessageLog::replay_dlq_with_options`
  backend.rs                          → Dispatch `peek_dlq` & `replay_dlq_with_options` on `AnyMessageLog`
  cluster/ledger.rs                   → Unflushed-spend reconciliation, unclamped negative refunds, `quotas_from_pg_row` fix, strict lock ordering, negative `AdjustSmsCount`/`AdjustBalance` peer-lease revocation
  standalone/log.rs                   → Implement `peek_dlq` & `replay_dlq_with_options` (fresh `parent_msg_id`, charge override, conditional `skip_early_charge_recovery`)
  cluster/log.rs                      → Implement `peek_dlq` & `replay_dlq_with_options` (fresh `parent_msg_id`, charge override, immutable `seq`-keyed NATS dedup ID + `ack.duplicate` handling)
  tests.rs                            → TDD unit & live PG (`SMSG_TEST_POSTGRES_URL` / ephemeral Docker `postgres:17-alpine`) tests for C3, H23, H16 store layer
crates/smsg-engine/src/
  ingress.rs                          → Expose `pub(crate) struct ChargeReservationGuard` for shared cancellation-safe charge rollback
  lib.rs                              → `Engine::replay_dlq` (default re-charge) & `Engine::replay_dlq_with_options(id, complimentary)` with `ChargeReservationGuard` & `notify_egress`
crates/smsg-engine/tests/             → TDD tests for H16 (standalone & cluster billing on DLQ replay) and C3/H23 (CI Docker PG tests in `cluster_ha_and_chaos.rs`)
crates/smsg-http/src/
  admin.rs                            → Optional `?complimentary=true` query param & `402 Payment Required` on `GatewayError::Charging`
  openapi.rs                          → Document `complimentary` query param, response field, and `402` response
crates/smsg-http/assets/admin.html    → Confirmed complimentary replay control alongside default billed Replay button
crates/smsg-http/openapi/v2.json      → Regenerated via `UPDATE_OPENAPI_SNAPSHOT=1 cargo nextest run -p smsg-http openapi_spec_matches_checked_in_snapshot`
site/public/openapi/v2.json           → Synced from `crates/smsg-http/openapi/v2.json` via `node site/scripts/sync-api-specs.mjs`
crates/smsg/src/ctl.rs                → Add `--complimentary` flag to `smsgctl dlq replay <id>`
```

---

## Code Style

Follow existing workspace Rust conventions (`rustfmt.toml`, `clippy.toml`, Edition 2024, zero `unwrap()` in production paths, zero `#[allow(...)]` suppressions per [CONSTRAINTS.md](../CONSTRAINTS.md)):

```rust
/// Reconciles an active local lease inside `tx`.
/// Caller MUST hold `SELECT ... FROM user_quotas WHERE uid = $1 FOR UPDATE` first
/// to preserve the strict global lock order (`user_quotas` -> `credit_leases`).
async fn return_existing_local_lease_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    entry: &Arc<LocalUserLease>,
    uid: &Uid,
) -> StoreResult<Option<PendingLeaseClear>> {
    // ...
    if let Some(row) = row {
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
        refund_user_quotas_tx(tx, uid.as_str(), -delta_bal, delta_escrow, -delta_sms).await?;
    }
    Ok(Some(guard))
}
```

---

## Detailed Design Requirements

### 1. `ClusterLedger` Unflushed-Spend Reconciliation & Negative Refund Handling (`C3`)

- **Reconciliation on missing/reaped lease in `return_existing_local_lease_tx`:**
  - When `SELECT ... FROM credit_leases WHERE lease_id = $1 FOR UPDATE` returns `None`, if `delta_bal != 0 || delta_escrow != 0 || delta_sms != 0`, reconcile against `user_quotas` via `refund_user_quotas_tx(tx, uid.as_str(), -delta_bal, delta_escrow, -delta_sms)` and emit a `warn!` log before returning `Ok(Some(guard))`.
- **Reconciliation on missing/reaped lease in `flush_and_renew_leases` (`rows_affected == 0`):**
  - Fence the local lease (`st.fenced = true`) under `entry.state.lock()`, construct a `PendingLeaseClear` guard, and *peek* `(extra_bal, extra_escrow, extra_sms)` **without** clearing `st.lease_id` or zeroing `st.*_unflushed` before `tx.commit().await` succeeds (so on any PG error, `PendingLeaseClear::drop` unfences the lease, `st.lease_id` remains `Some(lease_id)`, and `delta_*` restores cleanly onto `st.*_unflushed` alongside `extra_*` without dropping or orphaning spend).
  - Compute `lost_bal = delta_bal.saturating_add(extra_bal)`, `lost_escrow = delta_escrow.saturating_add(extra_escrow)`, `lost_sms = delta_sms.saturating_add(extra_sms)` and change the guard from `if lost_bal > 0 || lost_escrow != 0 || lost_sms > 0` to `if lost_bal != 0 || lost_escrow != 0 || lost_sms != 0`.
  - Apply via `refund_user_quotas_tx(&mut tx, uid.as_str(), -lost_bal, lost_escrow, -lost_sms)` (no `GREATEST(0, ...)` clamp and no `.max(0)` on `lost_bal` / `lost_sms`), handling both positive unflushed spend and negative post-flush `abort_charge` deltas accurately.
  - Perform the check-and-reconcile in the same transaction where `user_quotas` is already locked `FOR UPDATE`, and invoke `pending_clear.commit()` **only after** `tx.commit().await` succeeds.
- **Unclamped negative refund handling on lease return/reap/revoke:**
  - In `return_existing_local_lease_tx` (`Some(row)`): compute `refund_bal = granted_bal.saturating_sub(spent_bal.saturating_add(delta_bal))` and `refund_sms = granted_sms.saturating_sub(spent_sms.saturating_add(delta_sms))` without `.max(0)`, and call `refund_user_quotas_tx` whenever `refund_bal != 0 || delta_escrow != 0 || refund_sms != 0`.
  - In `reap_expired_leases`, `release_all_leases` (orphan rows), and `apply_quota_change` (peer-lease revocation for non-overridden dimensions): compute `refund_bal = granted_bal.saturating_sub(spent_bal)` and `refund_sms = granted_sms.saturating_sub(spent_sms)` without `.max(0)` and apply whenever `refund_bal != 0 || refund_sms != 0`.
- **Safe `sms_count` decoding & signed overdraft carry-forward:**
  - Change `sms_count.and_then(|v| u64::try_from(v).ok())` in `quotas_from_pg_row` to `sms_count.map(|v| u64::try_from(v.max(0)).unwrap_or(0))` so a temporarily negative `sms_count` (while peer leases hold credit) never decodes as `None` (unlimited).
  - In `ClusterLedger::apply_quota_change`, read the raw signed `Option<i64>` `sms_count` from PostgreSQL, compute `next_sms_i64: Option<i64>` directly on that signed `i64` (never round-tripping through `MtQuotas.submit_sm_count: Option<u64>`), and bind `next_sms_i64` directly to `$3` in `INSERT INTO user_quotas ... ON CONFLICT (uid) DO UPDATE`:
    - `QuotaOp::SetSmsCount(None)` → `None`.
    - `QuotaOp::SetSmsCount(Some(n))` → `Some(i64::try_from(n).unwrap_or(i64::MAX))` (overwrites `sms_count` directly to `n`).
    - `QuotaOp::AdjustSmsCount(delta)` when `delta >= 0` → `raw_sms.map(|s| s.saturating_add(delta))` (carries negative overdraft forward on top-ups, e.g. `-3 + 5 = 2`, `-3 + 2 = -1`, `10 + 5 = 15`).
    - `QuotaOp::AdjustSmsCount(delta)` when `delta < 0` → `raw_sms.map(|s| if s < 0 { s } else { s.saturating_add(delta).max(0) })` (after peer leases are revoked, an admin reduction on a non-negative balance floors at `0` without inventing negative debt, and never forgives an already-negative overdraft).
    - **All other `QuotaOp` variants** (`SetBalance`, `AdjustBalance`, `SetEarlyPercent`, `SetHttpThroughput`, `SetSmppsThroughput`) → preserve `raw_sms` unchanged so non-SMS quota mutations never silently overwrite a negative `sms_count` overdraft to `0`.

### 2. PostgreSQL Lock-Order Deadlock Fixes, `credit_leases(uid)` Index & `AdjustSmsCount` Peer-Lease Handling (`H23`)

- **Strict global lock order (`user_quotas` by `uid ASC` → `credit_leases` by `lease_id ASC`):**
  - Add a small helper `lock_user_quota_tx(tx, uid)` executing `SELECT 1 FROM user_quotas WHERE uid = $1 FOR UPDATE`.
  - **`flush_and_renew_leases`:** Sort local `(uid, entry)` by `uid`; inside each user's transaction, call `lock_user_quota_tx(&mut tx, uid.as_str())` *before* `UPDATE credit_leases WHERE lease_id = $1`. If `rows_affected == 0`, fence the local lease via `PendingLeaseClear`, reconcile `delta + extra` in the same transaction (holding the `user_quotas` lock already), and commit `PendingLeaseClear` only after `tx.commit().await` succeeds.
  - **`charge_slow`:** Call `lock_user_quota_tx(&mut tx, uid.as_str())` *before* `return_existing_local_lease_tx`, then `SELECT ... FROM user_quotas WHERE uid = $1` (already locked).
  - **`sync_user`:** Execute `INSERT INTO user_quotas ... ON CONFLICT (uid) DO NOTHING`, then `lock_user_quota_tx(&mut tx, uid.as_str())`, then `return_existing_local_lease_tx`, then `fetch_cluster_quotas_tx`.
  - **`reap_expired_leases`:** First query distinct expired `uid`s (`SELECT DISTINCT uid FROM credit_leases WHERE expires_at < now() ORDER BY uid ASC`) without locks; then for each `uid` in a dedicated short transaction:
    1. `lock_user_quota_tx(&mut tx, &uid)`
    2. `SELECT lease_id, granted_balance, spent_balance, granted_sms, spent_sms FROM credit_leases WHERE uid = $1 AND expires_at < now() ORDER BY lease_id ASC FOR UPDATE SKIP LOCKED`
    3. Reconcile `user_quotas` and delete each reaped lease row, then commit.
  - **`release_all_leases`:** Collect all local `uid`s and orphan `uid`s for `self.node_id`, deduplicate and sort ascending, and release each `uid` in a dedicated transaction following `lock_user_quota_tx` → `return_existing_local_lease_tx` → orphan `credit_leases WHERE node_id = $1 AND uid = $2 ORDER BY lease_id ASC FOR UPDATE`, committing each `PendingLeaseClear` immediately after its transaction commits.
  - **`apply_quota_change`:** Call `lock_user_quota_tx(&mut tx, uid.as_str())` *before* `return_existing_local_lease_tx` and *before* peer `SELECT ... FROM credit_leases WHERE uid = $1 ORDER BY lease_id ASC FOR UPDATE`.
- **PostgreSQL migration `0004_credit_leases_uid_index.sql`:**
  - `CREATE INDEX IF NOT EXISTS idx_credit_leases_uid ON credit_leases (uid);`
- **Peer-lease revocation on negative `AdjustSmsCount` (and negative `AdjustBalance`):**
  - In `apply_quota_change`, revoke peer `credit_leases` for `uid` when `op` is:
    - `QuotaOp::SetBalance(_)` (refunds only `sms`, discarding positive unspent `balance`),
    - `QuotaOp::SetSmsCount(_)` (refunds only `balance`, discarding positive unspent `sms`),
    - `QuotaOp::AdjustSmsCount(delta) if delta < 0` (refunds both `balance` and `sms` back to `user_quotas` before subtracting `|delta|`),
    - `QuotaOp::AdjustBalance(delta) if delta.micros() < 0` (refunds both `balance` and `sms` back to `user_quotas` before subtracting `|delta|`).

### 3. DLQ Replay Re-Charge Default + Opt-In Complimentary Flag (`H16`)

- **Store layer (`crates/smsg-store`):**
  - Define `DlqReplayMeta { pub cid: Cid, pub part_no: u8, pub charge: Option<ChargeToken> }` and `ReplayDlqOptions { pub new_parent_msg_id: Option<Uuid>, pub charge: Option<Option<ChargeToken>>, pub skip_early_charge_recovery: bool }`.
  - Add `MessageLog::peek_dlq(&self, id: &str) -> StoreResult<Option<DlqReplayMeta>>` and `MessageLog::replay_dlq_with_options(&self, id: &str, opts: ReplayDlqOptions) -> StoreResult<bool>` on `MessageLog`, `AnyMessageLog`, `StandaloneMessageLog`, and `ClusterMessageLog`.
  - Keep `MessageLog::replay_dlq(&self, id: &str)` delegating to `replay_dlq_with_options(id, ReplayDlqOptions::legacy_complimentary())` for backward compatibility with low-level store callers/tests.
  - In `StandaloneMessageLog::replay_dlq_with_options`:
    - If `opts.new_parent_msg_id` is `Some(new_id)`, set `rec.part.parent_msg_id = new_id`.
    - Apply `opts.charge` (`Some(override_charge)` replaces `rec.charge`; `None` uses the legacy zero-early-charge behavior).
    - Pass `opts.skip_early_charge_recovery` to `append_ingress_with_options(env, opts.skip_early_charge_recovery)` so newly reserved charges on billed replay ARE recovered on crash before the next checkpoint, while complimentary replays are not.
  - In `ClusterMessageLog::replay_dlq_with_options`:
    - Capture `orig_parent_msg_id = payload.part.parent_msg_id` *before* applying `opts.new_parent_msg_id`.
    - If `opts.new_parent_msg_id` is `Some(new_id)`, set `payload.part.parent_msg_id = new_id`.
    - Apply `opts.charge` (`Some(override_charge)` replaces `payload.charge`; `None` preserves legacy behavior).
    - Key `NATS_MSG_ID_HEADER` on the DLQ entry's immutable identity (`format!("replay:{seq}:{orig_parent_msg_id}:{}", payload.part.part_no)` — **never** `opts.new_parent_msg_id`), so concurrent replays of the same DLQ `seq` across threads or cluster nodes hit JetStream's 120s duplicate window instead of double-enqueuing.
    - Inspect `let ack = ack_fut.await?;`: if `ack.duplicate` is `true`, best-effort delete `seq` from `dlq_stream` (`let _ = self.dlq_stream.delete_message(seq).await;`) and return `Ok(false)` so the losing concurrent caller aborts its charge reservation without sending a duplicate MT part.
    - Once `ack.duplicate == false` (this caller won the publish to `SMSG_MT`), treat a racing "message not found" (`10037`) error from `dlq_stream.delete_message(seq)` as `Ok(true)` so an already-enqueued replay never returns `Err` and falsely triggers `abort_charge`.
- **Engine layer (`crates/smsg-engine/src/lib.rs`, `crates/smsg-engine/src/ingress.rs`):**
  - Expose `pub(crate) struct ChargeReservationGuard` in `ingress.rs` so `Engine::replay_dlq_with_options` gets the same async-cancellation drop rollback guarantee as `submit_mt`.
  - Add `pub async fn replay_dlq_with_options(&self, id: &str, complimentary: bool) -> Result<bool, GatewayError>`, and make `pub async fn replay_dlq(&self, id: &str)` call `self.replay_dlq_with_options(id, false).await` (**re-charge by default**).
  - Peek DLQ entry first via `self.message_log.peek_dlq(id).await?`; if `None`, return `Ok(false)`.
  - When `complimentary == false`:
    1. If `meta.charge` is `Some(orig)`:
       - Mirror `egress.rs::refund_or_release_on_failure` to compute the per-part `ChargeSpec`:
         - `total_parts = i64::from(orig.parts.max(1))`
         - `early_charge`: if `self.config.refund_on_permanent_failure && orig.early > Money::ZERO`, `Money::from_micros(orig.early.micros() / total_parts + if meta.part_no == 1 { orig.early.micros() % total_parts } else { 0 })`, else `Money::ZERO`.
         - `late_charge`: `orig.late`
         - `sms_count`: `1` if `self.config.refund_on_permanent_failure && orig.parts > 0` else `0`
         - `required_balance`: `Money::from_micros(early_charge.micros().saturating_add(late_charge.micros()))`
         - `parts`: `u8::try_from(sms_count).unwrap_or(1)` (`1` when `sms_count == 1`, `0` when `sms_count == 0` so standalone WAL crash recovery `replay_early_charge` never deducts an uncharged `submit_sm_count` when `refund_on_permanent_failure == false` or `orig.parts == 0`, while all late-escrow paths use `parts.max(1)`).
       - If `required_balance > Money::ZERO || sms_count > 0`, reserve via `self.ledger` (`try_charge_fast` → `charge_slow`) and wrap in `ChargeReservationGuard`. On `GatewayError::Charging`, return `Err(err)` immediately without removing the DLQ entry.
    2. Mint `fresh_parent_id = Uuid::now_v7()` and call `self.message_log.replay_dlq_with_options(id, ReplayDlqOptions { new_parent_msg_id: Some(fresh_parent_id), charge: Some(charge_guard.token()), skip_early_charge_recovery: false })`.
    3. If `replay_dlq_with_options` returns `Ok(true)`, disarm `charge_guard`, increment `dlq_replayed_total`, wake egress via `self.connectors.notify_egress(&meta.cid)`, and return `Ok(true)`. If it returns `Ok(false)` (raced with another replay/purge) or `Err(err)`, take the reservation from `charge_guard` and call `self.ledger.abort_charge(res).await` before returning.
  - When `complimentary == true`:
    - Skip ledger reservation and call `self.message_log.replay_dlq_with_options(id, ReplayDlqOptions { new_parent_msg_id: None, charge: Some(None), skip_early_charge_recovery: true })`; on `Ok(true)`, increment `dlq_replayed_total` and call `self.connectors.notify_egress(&meta.cid)`.
- **HTTP Admin API, Admin UI, OpenAPI & CLI (`crates/smsg-http`, `crates/smsg`):**
  - `POST /admin/dlq/{id}/replay`: accept optional query param `?complimentary=true` (default `false`).
  - Map `GatewayError::Charging(msg)` → `402 Payment Required` (`StatusCode::PAYMENT_REQUIRED`).
  - Response JSON: `{ "replayed": true, "id": id, "complimentary": bool }`; audit detail records `complimentary=true` when set.
  - Update `crates/smsg-http/assets/admin.html`: keep the primary "Replay" button calling default billed replay (`POST /admin/dlq/{id}/replay`), and add a secondary "Replay (free)" button with a `confirm(...)` prompt calling `POST /admin/dlq/{id}/replay?complimentary=true`.
  - Update `crates/smsg-http/src/openapi.rs`, regenerate `crates/smsg-http/openapi/v2.json` via `UPDATE_OPENAPI_SNAPSHOT=1 cargo nextest run -p smsg-http openapi_spec_matches_checked_in_snapshot`, and sync `site/public/openapi/v2.json` via `node site/scripts/sync-api-specs.mjs`.
  - Add `--complimentary` boolean flag to `smsgctl dlq replay <id> [--complimentary]` in `crates/smsg/src/ctl.rs`.

---

## Testing Strategy

Follow strict Red-Green-Refactor TDD (`test-driven-development`):

| Target | Test Level | Required Reproduction / Regression Cases |
|---|---|---|
| `C3` (Unflushed spend + negative refund + `sms_count` decoding) | Unit (`smsg-store/src/tests.rs`) + Live PG Integration (`smsg-store/src/tests.rs` / `smsg-engine`) | (1) Unit tests in `crates/smsg-store/src/tests.rs` verify negative `sms_count` decodes to `Some(0)` (never `None` unlimited), non-SMS `QuotaOp`s preserve negative `raw_sms` in PostgreSQL, and refund math handles negative `refund_bal`/`refund_sms` without `.max(0)` clamping; (2) Live PG test in `crates/smsg-store/src/tests.rs` (using `SMSG_TEST_POSTGRES_URL` or an auto-started ephemeral `postgres:17-alpine` Docker container so `verify.mjs task` covers async SQL paths) + cluster HA suite: lease reaped remotely while node has unflushed spend AND negative post-flush `abort_charge` delta reconciles exact `user_quotas` on both `return_existing_local_lease_tx` and `flush_and_renew_leases` (post-commit `PendingLeaseClear`, rollback-safe) without `GREATEST(0, ...)` forgiveness; (3) Overspent lease (`spent > granted`) debits `user_quotas` on reap/return. |
| `H23` (PG lock order + `credit_leases(uid)` index + `AdjustSmsCount` peer lease) | Unit (`smsg-store/src/tests.rs`) + Live PG Integration (`smsg-store/src/tests.rs` / `smsg-engine`) | (1) Migration `0004_credit_leases_uid_index.sql` defines `idx_credit_leases_uid ON credit_leases (uid)`; (2) Live PG concurrency test (`SMSG_TEST_POSTGRES_URL` / ephemeral Docker `postgres:17-alpine`) running concurrent `flush_and_renew_leases`, `reap_expired_leases`, `charge_slow`, `apply_quota_change`, and `release_all_leases` across multiple users completes with zero PG `40P01` deadlock errors; (3) Live PG test: Peer B holds 1000 leased SMS, `user_quotas.sms_count == 0`, Admin calls `AdjustSmsCount(-500)` → Peer B's lease is revoked and total SMS drops from 1000 to 500 (not swallowed by `.max(0)`). |
| `H16` (DLQ replay re-charge default + complimentary opt-in) | Unit & Integration (`smsg-store`, `smsg-engine`, `smsg-http`, `smsg`) | (1) Standalone end-to-end: split-billed message dead-letters (refunding early + SMS + releasing late escrow), default `engine.replay_dlq(id)` re-charges early + SMS + late escrow, mints fresh `parent_msg_id`, delivers, and settles late charge cleanly (total net charge = 1 full message); when `refund_on_permanent_failure = false`, billed replay sets `ChargeSpec.parts = 0` (`sms_count = 0`) so standalone WAL crash recovery does not deduct an extra `submit_sm_count`; (2) Standalone insufficient balance on default `replay_dlq` returns `GatewayError::Charging` (HTTP `402`) and leaves DLQ entry intact; (3) Standalone `complimentary = true` replays without charging, delivers without settling late charge, and if it dead-letters again, issues zero refund; (4) `ClusterMessageLog` unit/live test verifies `peek_dlq` & `replay_dlq_with_options` apply fresh `parent_msg_id` and `charge` override while keying `NATS_MSG_ID_HEADER` on immutable `(seq, orig_parent_msg_id, part_no)` and returning `Ok(false)` on `ack.duplicate == true`; (5) HTTP admin test for `POST /admin/dlq/{id}/replay` (default + `?complimentary=true` + `402`) and `smsgctl dlq replay --complimentary` CLI test. |

---

## Boundaries

- **Always:**
  - Write failing reproduction tests before changing production code.
  - Keep `node scripts/verify.mjs task` (`<= 90s`) and `node scripts/verify.mjs pr` green (including `>= 80.0%` changed-line coverage, `cargo fmt`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo check -p smsg-wasm --target wasm32-unknown-unknown`, `cargo deny check`, `node site/scripts/sync-api-specs.mjs`, and `npm --prefix site run build`).
  - Keep `POST /admin/dlq/{id}/replay` backward-compatible (optional `?complimentary=true` query param, additive `complimentary` response field).
- **Ask first:**
  - Adding any new external crate dependency (none needed).
  - Making any breaking change to `proto/smsg/v2/gateway.proto`, `crates/smsg-http/openapi/v2.json`, or `smsg.toml` schema v1 (none needed — only additive OpenAPI query param / response field / 402 response).
- **Never:**
  - Touch `cluster-ha-and-delivery` (`C6`, `C7`, `C8`, `H24`, `H25`) or Wave 3/4 items in this module.
  - Weaken `CONSTRAINTS.md`, add `#[allow(...)]` suppressions, or skip/delete existing tests.

---

## Success Criteria

1. All TDD reproduction tests for `C3`, `H16`, `H23` fail before implementation and pass after implementation.
2. `node scripts/verify.mjs pr` passes cleanly (0 floor/boundary violations, 0 clippy/fmt/deny/WASM/docs-drift errors, `>= 80.0%` changed-line coverage, workspace coverage ratchet green).
3. Live PostgreSQL tests for `C3` and `H23` pass in both `crates/smsg-store/src/tests.rs` (`SMSG_TEST_POSTGRES_URL` or ephemeral Docker `postgres:17-alpine`) and CI Docker-backed `crates/smsg-engine/tests/cluster_ha_and_chaos.rs`.
4. Fresh-context adversarial review of `origin/main..HEAD` completes with zero unresolved blocking issues.
5. Ready-for-review PR opened targeting `main` (human stop-gate: not auto-merged or tagged).

---

## Out of Scope (Deferred)

- `ConnectorLeaseController`, `ClusterMessageLog` bounded prefetch/multipart cleanup/retry counting, `ClusterEsmeRouter` durable delivery, and `ClusterConfigStore` atomic version bumps (`cluster-ha-and-delivery` — final Wave 1+2 module).
- Wave 3 & Wave 4 audit findings (`H4`, `H5`, `H9`–`H20`, `M*`, `L*`).

---

## Open Questions

None — all design decisions confirmed by owner (2026-12-15):
1. Peer leases are revoked on both negative `AdjustSmsCount(delta)` and negative `AdjustBalance(delta)` (`H23`).
2. Complimentary DLQ replay uses optional query parameter `POST /admin/dlq/{id}/replay?complimentary=true` (additive to `openapi/v2.json`), returns `402 Payment Required` on insufficient balance, is exposed via `smsgctl dlq replay <id> --complimentary`, and has a confirmed secondary control in `crates/smsg-http/assets/admin.html` (`H16`).
3. Billed DLQ replay mints a fresh `parent_msg_id`; when `refund_on_permanent_failure = false`, default replay re-escrows only the released `late` charge (`H16`).
4. `AdjustSmsCount` operates on raw signed PostgreSQL `sms_count` so negative overdrafts carry forward on top-ups (`-3 + 5 = 2`), while API/display clamps `< 0` to `Some(0)` (`C3`).
5. Live PostgreSQL tests for `C3` and `H23` live in both `crates/smsg-store/src/tests.rs` (`SMSG_TEST_POSTGRES_URL` with ephemeral Docker `postgres:17-alpine` fallback) and CI Docker-backed `crates/smsg-engine/tests/cluster_ha_and_chaos.rs`.
6. Targeting patch release `v0.6.4` on branch `fix/v0.6.4-billing-and-cluster-ledger`.
