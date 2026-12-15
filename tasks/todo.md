# Tasks: `billing-and-cluster-ledger`

Plan: [tasks/plan.md](plan.md) · Spec: [spec/SPEC-billing-and-cluster-ledger.md](../spec/SPEC-billing-and-cluster-ledger.md)

---

## Task 1: Reconcile unflushed spend, negative refunds, and negative `sms_count` decoding in `ClusterLedger` (`C3`)

**Description:** Fix `ClusterLedger` in `crates/smsg-store/src/cluster/ledger.rs` so unflushed spend (`spent_balance_unflushed`, `escrow_balance_unflushed`, `spent_sms_unflushed`) is reconciled against `user_quotas` when `return_existing_local_lease_tx` finds the `credit_leases` row missing (`row.is_none()`), reconcile both positive spend and negative post-flush `abort_charge` deltas in `flush_and_renew_leases` (`rows_affected == 0`) using `PendingLeaseClear` (fencing and peeking `extra_*` before commit, clearing `st.lease_id` only after `tx.commit()` succeeds so PG errors never drop or orphan unflushed deltas) via `refund_user_quotas_tx` without `GREATEST(0, ...)` or `.max(0)` clamping, remove `.max(0)` clamping on `(granted - spent)` lease reconciliation in `return_existing_local_lease_tx`, `reap_expired_leases`, `release_all_leases`, and `apply_quota_change` (non-overridden dimensions), and fix `quotas_from_pg_row` so a temporarily negative `sms_count` decodes to `Some(0)` instead of `None` (unlimited) while `apply_quota_change` computes and binds signed `next_sms_i64: Option<i64>` directly (carrying negative overdrafts forward on `AdjustSmsCount` and preserving negative `raw_sms` untouched across all non-SMS `QuotaOp`s). Put unit and live PG tests in `crates/smsg-store/src/tests.rs` (using `SMSG_TEST_POSTGRES_URL` with an ephemeral Docker `postgres:17-alpine --rm --tmpfs` fallback when Docker is available so `verify.mjs task` covers all changed async SQL lines).

**Acceptance criteria:**
- [x] `return_existing_local_lease_tx` reconciles non-zero `(delta_bal, delta_escrow, delta_sms)` against `user_quotas` via `refund_user_quotas_tx(tx, uid, -delta_bal, delta_escrow, -delta_sms)` when `credit_leases` row is missing (`row.is_none()`).
- [x] `flush_and_renew_leases` (`rows_affected == 0`) fences via `PendingLeaseClear`, reconciles whenever `lost_bal != 0 || lost_escrow != 0 || lost_sms != 0` without `GREATEST(0, ...)` or `.max(0)` clamping (preserving both positive spend and negative post-flush `abort_charge` deltas), and clears local lease state only after `tx.commit()` succeeds.
- [x] Lease return/reap/revoke refund math (`granted - spent`) is unclamped so overspent leases debit `user_quotas` instead of forgiving debt.
- [x] `quotas_from_pg_row` maps negative `sms_count` to `Some(0)` (never `None` unlimited), and `apply_quota_change` computes/binds signed `next_sms_i64: Option<i64>` directly so negative overdrafts carry forward on `AdjustSmsCount` top-ups (`-3 + 5 = 2`, `-3 + 2 = -1`) and are preserved untouched by non-SMS `QuotaOp`s, verified by unit and live PG tests in `crates/smsg-store/src/tests.rs`.

**Verification:**
- [x] Tests pass: `cargo nextest run -p smsg-store`
- [x] Lint clean: `cargo clippy -p smsg-store --all-targets -- -D warnings`
- [x] Task gate passes: `node scripts/verify.mjs task`

**Dependencies:** None

**Files likely touched:**
- `crates/smsg-store/src/cluster/ledger.rs`
- `crates/smsg-store/src/tests.rs`

**Estimated scope:** Small (2 files)

---

## Task 2: Enforce global PostgreSQL lock order, add `credit_leases(uid)` index, and revoke peer leases on negative `AdjustSmsCount` / `AdjustBalance` (`H23`)

**Description:** Add numbered PostgreSQL migration `crates/smsg-store/migrations/postgres/0004_credit_leases_uid_index.sql` creating `idx_credit_leases_uid ON credit_leases (uid)`. In `crates/smsg-store/src/cluster/ledger.rs`, add `lock_user_quota_tx` (`SELECT 1 FROM user_quotas WHERE uid = $1 FOR UPDATE`) and enforce the strict global lock order `user_quotas` (`uid ASC`) → `credit_leases` (`lease_id ASC`) across `flush_and_renew_leases` (preserving post-commit `PendingLeaseClear` on `rows_affected == 0`), `charge_slow`, `sync_user`, `reap_expired_leases` (per-`uid` transactions), `release_all_leases` (per-`uid` transactions in `uid ASC` order), and `apply_quota_change`. Extend `apply_quota_change` to revoke peer `credit_leases` (returning both unspent balance and unspent SMS to `user_quotas` first) when `op` is a negative `QuotaOp::AdjustSmsCount(delta)` or negative `QuotaOp::AdjustBalance(delta)`. Add unit tests for the `0004` migration and peer-lease revocation predicates plus live PG concurrency/deadlock and `AdjustSmsCount(-delta)` peer-lease tests in `crates/smsg-store/src/tests.rs` (`SMSG_TEST_POSTGRES_URL` / ephemeral Docker `postgres:17-alpine`) and `crates/smsg-engine/tests/cluster_ha_and_chaos.rs`.

**Acceptance criteria:**
- [x] `crates/smsg-store/migrations/postgres/0004_credit_leases_uid_index.sql` creates `idx_credit_leases_uid ON credit_leases (uid)` and is verified by a unit test.
- [x] Every `ClusterLedger` transaction that touches both `user_quotas` and `credit_leases` locks `user_quotas` (`uid ASC`) before `credit_leases` (`lease_id ASC`), with `reap_expired_leases` and `release_all_leases` running per-`uid` transactions in ascending `uid` order.
- [x] `apply_quota_change` revokes peer `credit_leases` and returns their unspent balance & SMS to `user_quotas` before applying negative `AdjustSmsCount(delta)` or negative `AdjustBalance(delta)`.
- [x] Live PG tests (both in `crates/smsg-store/src/tests.rs` via `SMSG_TEST_POSTGRES_URL` / ephemeral Docker `postgres:17-alpine` and CI Docker-backed in `crates/smsg-engine/tests/cluster_ha_and_chaos.rs`) verify zero deadlocks under concurrent lease operations, unflushed-spend/negative-refund reconciliation, and exact SMS/balance reduction when a peer holds a lease.

**Verification:**
- [x] Tests pass: `cargo nextest run -p smsg-store`
- [x] Lint clean: `cargo clippy -p smsg-store --all-targets -- -D warnings`
- [x] Task gate passes: `node scripts/verify.mjs task`

**Dependencies:** Task 1

**Files likely touched:**
- `crates/smsg-store/migrations/postgres/0004_credit_leases_uid_index.sql`
- `crates/smsg-store/src/cluster/ledger.rs`
- `crates/smsg-store/src/tests.rs`
- `crates/smsg-engine/tests/cluster_ha_and_chaos.rs`

**Estimated scope:** Medium (4 files)

---

## Checkpoint: After Tasks 1–2
- [ ] `cargo nextest run -p smsg-store` passes
- [ ] `cargo clippy -p smsg-store --all-targets -- -D warnings` passes

---

## Task 3: Add `peek_dlq` and `replay_dlq_with_options` to `MessageLog` across standalone and cluster (`H16`)

**Description:** Add `DlqReplayMeta { pub cid: Cid, pub part_no: u8, pub charge: Option<ChargeToken> }`, `ReplayDlqOptions`, `MessageLog::peek_dlq(&self, id: &str)`, and `MessageLog::replay_dlq_with_options(&self, id: &str, opts: ReplayDlqOptions)` to `crates/smsg-store/src/traits.rs` and `crates/smsg-store/src/backend.rs` (keeping `MessageLog::replay_dlq` delegating to legacy complimentary options for backward compatibility). Implement both methods on `StandaloneMessageLog` (`crates/smsg-store/src/standalone/log.rs`) and `ClusterMessageLog` (`crates/smsg-store/src/cluster/log.rs`) so callers can inspect the original `cid`, `part_no`, and `charge`, optionally replace `parent_msg_id` (fresh `settled_bills` dedup key), override `charge` (`Some(Some(new_token))` for billed replay, `Some(None)` for complimentary replay), and control `skip_early_charge_recovery` on standalone WAL. In `ClusterMessageLog::replay_dlq_with_options`, key `NATS_MSG_ID_HEADER` on immutable `(seq, orig_parent_msg_id, part_no)` (captured before overwriting `payload.part.parent_msg_id`), return `Ok(false)` when `ack.duplicate == true`, and treat a racing `10037` (`no message found`) on `dlq_stream.delete_message(seq)` after `ack.duplicate == false` as `Ok(true)`. Add TDD tests in `crates/smsg-store/src/tests.rs` (and cluster payload/dedup tests) verifying `peek_dlq`, billed vs complimentary replay options, fresh `parent_msg_id`, immutable NATS dedup ID, and standalone crash recovery behavior.

**Acceptance criteria:**
- [x] `MessageLog::peek_dlq` returns `Ok(Some(DlqReplayMeta { cid, part_no, charge }))` for existing DLQ entries and `Ok(None)` for missing entries in both standalone and cluster implementations.
- [x] `StandaloneMessageLog::replay_dlq_with_options` applies `new_parent_msg_id`, `charge` override, and `skip_early_charge_recovery` (so billed replays emit uncheckpointed early/escrow charges on crash recovery while complimentary replays emit none and carry `charge = None`).
- [x] `ClusterMessageLog::replay_dlq_with_options` applies `new_parent_msg_id` and `charge` override to the replayed payload while keying `NATS_MSG_ID_HEADER` on immutable `(seq, orig_parent_msg_id, part_no)`, returning `Ok(false)` on `ack.duplicate == true`, and treating post-publish `10037` (`no message found`) on `delete_message(seq)` as `Ok(true)`.
- [x] Existing `standalone_replay_dlq_zeros_early_charge_and_refreshes_timestamps` and all other store tests continue to pass untouched.

**Verification:**
- [x] Tests pass: `cargo nextest run -p smsg-store`
- [x] Lint clean: `cargo clippy -p smsg-store --all-targets -- -D warnings`
- [x] Task gate passes: `node scripts/verify.mjs task`

**Dependencies:** None

**Files likely touched:**
- `crates/smsg-store/src/traits.rs`
- `crates/smsg-store/src/backend.rs`
- `crates/smsg-store/src/standalone/log.rs`
- `crates/smsg-store/src/cluster/log.rs`
- `crates/smsg-store/src/tests.rs`

**Estimated scope:** Medium (5 files)

---

## Task 4: Re-charge by default on `Engine::replay_dlq` with opt-in `complimentary` flag across Engine, HTTP Admin API, OpenAPI, and `smsgctl` (`H16`)

**Description:** Expose `pub(crate) struct ChargeReservationGuard` in `crates/smsg-engine/src/ingress.rs`, add `Engine::replay_dlq_with_options(&self, id: &str, complimentary: bool)` in `crates/smsg-engine/src/lib.rs`, and make `Engine::replay_dlq(&self, id: &str)` default to `complimentary = false` (peeking the DLQ entry, re-charging per-part early/late/SMS mirroring `egress.rs::refund_or_release_on_failure` with `parts = u8::try_from(sms_count).unwrap_or(1)` so `sms_count == 0` never deducts an extra SMS on standalone crash recovery, wrapping the reservation in `ChargeReservationGuard`, minting a fresh `parent_msg_id = Uuid::now_v7()`, waking egress via `self.connectors.notify_egress(&meta.cid)` on `Ok(true)`, aborting the reservation if replay returns `Ok(false)` / `Err` or is cancelled, and leaving the DLQ entry untouched on `GatewayError::Charging`). For `complimentary = true`, skip charging and strip `charge` (`None`) so neither late settlement nor future failure refunds can fire (still waking egress on `Ok(true)`). Update `POST /admin/dlq/{id}/replay` in `crates/smsg-http/src/admin.rs` to accept optional `?complimentary=true` (default `false`), return `402 Payment Required` on `GatewayError::Charging`, and include `"complimentary": bool` in the JSON response and audit detail. Update `crates/smsg-http/src/openapi.rs`, regenerate `crates/smsg-http/openapi/v2.json` via `UPDATE_OPENAPI_SNAPSHOT=1 cargo nextest run -p smsg-http openapi_spec_matches_checked_in_snapshot`, and run `node site/scripts/sync-api-specs.mjs` to sync `site/public/openapi/v2.json`. Add `--complimentary` flag to `smsgctl dlq replay <id> [--complimentary]` in `crates/smsg/src/ctl.rs`. Add TDD integration tests across `smsg-engine`, `smsg-http`, and `smsg`.

**Acceptance criteria:**
- [ ] Default `Engine::replay_dlq(id)` re-charges per-part early/late/SMS quota (setting `ChargeSpec.parts = 0` when `sms_count == 0` so standalone crash recovery does not deduct an extra `submit_sm_count`), guards the reservation with `ChargeReservationGuard`, mints a fresh `parent_msg_id`, wakes connector egress, delivers and settles late billing cleanly (net total = 1 full message), and returns `GatewayError::Charging` (leaving the DLQ entry intact) when balance/quota is insufficient.
- [ ] `Engine::replay_dlq_with_options(id, true)` replays without charging, wakes connector egress, delivers without settling late billing, and issues zero refund if the replayed message dead-letters again.
- [ ] `POST /admin/dlq/{id}/replay` defaults to billed replay, returns `402 Payment Required` on insufficient balance, and supports `?complimentary=true`; `crates/smsg-http/assets/admin.html` adds a confirmed "Replay (free)" button alongside the default billed Replay button; `crates/smsg-http/openapi/v2.json` and `site/public/openapi/v2.json` have zero drift.
- [ ] `smsgctl dlq replay <id> --complimentary` sends `?complimentary=true` and is covered by CLI tests.

**Verification:**
- [ ] Tests pass: `cargo nextest run -p smsg-engine -p smsg-http -p smsg`
- [ ] Docs sync clean: `UPDATE_OPENAPI_SNAPSHOT=1 cargo nextest run -p smsg-http openapi_spec_matches_checked_in_snapshot && node site/scripts/sync-api-specs.mjs && git diff --exit-code crates/smsg-http/openapi/v2.json site/public/openapi/v2.json`
- [ ] Task gate passes: `node scripts/verify.mjs task`

**Dependencies:** Task 3

**Files likely touched:**
- `crates/smsg-engine/src/ingress.rs`
- `crates/smsg-engine/src/lib.rs`
- `crates/smsg-engine/tests/wave2_engine_fixes.rs`
- `crates/smsg-http/src/admin.rs`
- `crates/smsg-http/src/openapi.rs`
- `crates/smsg-http/assets/admin.html`
- `crates/smsg-http/openapi/v2.json`
- `site/public/openapi/v2.json`
- `crates/smsg/src/ctl.rs`

**Estimated scope:** Medium (9 files including synced OpenAPI specs)

---

## Checkpoint: Complete (`billing-and-cluster-ledger`)
- [ ] All Tasks 1–4 checked off with TDD regression tests
- [ ] `node scripts/verify.mjs pr` passes cleanly
- [ ] Live PostgreSQL tests pass against Docker PG (`SMSG_TEST_POSTGRES_URL`)
- [ ] Fresh-context adversarial review of `origin/main..HEAD` completes with zero blocking issues
- [ ] Ready-for-review PR opened targeting `main` for patch release **`v0.6.4`**
