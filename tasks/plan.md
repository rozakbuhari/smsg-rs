# Implementation Plan: `billing-and-cluster-ledger`

Source spec: [spec/SPEC-billing-and-cluster-ledger.md](../spec/SPEC-billing-and-cluster-ledger.md)

## Overview

Remediate three critical/high cluster billing, PostgreSQL concurrency, and DLQ replay accounting findings (`C3`, `H23`, `H16`) across `smsg-store`, `smsg-engine`, `smsg-http`, and `smsg`, targeting patch release **`v0.6.4`** on branch `fix/v0.6.4-billing-and-cluster-ledger` via fresh-context `workflows/task-loop.py` execution, full `verify.mjs pr`, live PostgreSQL verification, and adversarial code review.

## Architecture Decisions

1. **`ClusterLedger` unflushed-spend reconciliation, unclamped negative refunds & safe `sms_count` decoding (`C3`):**
   - In `return_existing_local_lease_tx`, when `SELECT ... FROM credit_leases WHERE lease_id = $1 FOR UPDATE` returns `None` (lease reaped/revoked remotely), reconcile `(delta_bal, delta_escrow, delta_sms)` directly against `user_quotas` via `refund_user_quotas_tx(tx, uid, -delta_bal, delta_escrow, -delta_sms)` instead of discarding them.
   - In `flush_and_renew_leases` (`rows_affected == 0`), fence the local lease via `PendingLeaseClear` and peek `extra_*` without clearing `st.lease_id` before `tx.commit()`, reconcile whenever `lost_bal != 0 || lost_escrow != 0 || lost_sms != 0` via `refund_user_quotas_tx(tx, uid, -lost_bal, lost_escrow, -lost_sms)` with no `GREATEST(0, ...)` or `.max(0)` clamping, and call `PendingLeaseClear::commit` only after `tx.commit()` succeeds so PG errors never drop or orphan unflushed spend.
   - Remove `.max(0)` clamping on `(granted - spent)` in `return_existing_local_lease_tx`, `reap_expired_leases`, `release_all_leases`, and `apply_quota_change` (non-overridden dimensions) so overspent leases debit `user_quotas`.
   - Fix `quotas_from_pg_row` to decode `sms_count` via `sms_count.map(|v| u64::try_from(v.max(0)).unwrap_or(0))` so a temporarily negative PostgreSQL `sms_count` never decodes as `None` (unlimited), and compute/bind signed `next_sms_i64: Option<i64>` directly in `apply_quota_change` so `QuotaOp::AdjustSmsCount(delta)` carries negative overdrafts forward on top-ups (`-3 + 5 = 2`, `-3 + 2 = -1`) and non-SMS `QuotaOp`s preserve negative `raw_sms` untouched.

2. **Strict PostgreSQL lock order, `credit_leases(uid)` index & negative `AdjustSmsCount` / `AdjustBalance` peer-lease revocation (`H23`):**
   - Enforce global lock order `user_quotas` (`uid ASC`) → `credit_leases` (`lease_id ASC`) across every `ClusterLedger` transaction using a shared `lock_user_quota_tx` helper (`SELECT 1 FROM user_quotas WHERE uid = $1 FOR UPDATE`).
   - Convert `reap_expired_leases` and `release_all_leases` to short per-`uid` transactions processed in deterministic `uid ASC` order, locking `user_quotas` before `credit_leases ... ORDER BY lease_id ASC FOR UPDATE [SKIP LOCKED]`.
   - Add migration `crates/smsg-store/migrations/postgres/0004_credit_leases_uid_index.sql` creating `idx_credit_leases_uid ON credit_leases (uid)`.
   - Extend `apply_quota_change` peer-lease revocation to include negative `QuotaOp::AdjustSmsCount(delta)` (`delta < 0`) and negative `QuotaOp::AdjustBalance(delta)` (`delta.micros() < 0`), returning both unspent balance and unspent SMS to `user_quotas` before applying the negative adjustment.

3. **DLQ replay re-charge default + opt-in complimentary flag across standalone & cluster (`H16`):**
   - Add `DlqReplayMeta { cid, part_no, charge }`, `ReplayDlqOptions`, `MessageLog::peek_dlq`, and `MessageLog::replay_dlq_with_options` on `MessageLog`, `AnyMessageLog`, `StandaloneMessageLog`, and `ClusterMessageLog` (keeping `replay_dlq` delegating to legacy complimentary options for low-level store backward compatibility). In `ClusterMessageLog::replay_dlq_with_options`, key `NATS_MSG_ID_HEADER` on immutable `(seq, orig_parent_msg_id, part_no)` (never `new_parent_msg_id`), return `Ok(false)` when `ack.duplicate == true`, and treat a racing `10037` (`no message found`) on `delete_message(seq)` after `ack.duplicate == false` as `Ok(true)`.
   - Update `Engine::replay_dlq(id)` to call `Engine::replay_dlq_with_options(id, false)` (re-charge by default): peek the DLQ record, compute per-part `ChargeSpec` mirroring `egress.rs::refund_or_release_on_failure` (with `parts = u8::try_from(sms_count).unwrap_or(1)` so `sms_count == 0` never deducts an extra SMS on standalone crash recovery), reserve via `Ledger` wrapped in `ChargeReservationGuard`, mint a fresh `parent_msg_id = Uuid::now_v7()` (fresh `settled_bills` key), re-enqueue with `skip_early_charge_recovery: false`, wake egress via `notify_egress(&meta.cid)`, and abort the reservation if replay fails, races (`Ok(false)` / `Err`), or is cancelled.
   - For `complimentary == true`, skip reservation and re-enqueue with `charge = Some(None)` and `skip_early_charge_recovery = true` (waking egress on `Ok(true)`) so complimentary replays never trigger late settlement or permanent-failure refunds.
   - Expose optional `?complimentary=true` on `POST /admin/dlq/{id}/replay`, map `GatewayError::Charging` to `402 Payment Required`, include `"complimentary": bool` in the JSON response, add a confirmed "Replay (free)" control in `crates/smsg-http/assets/admin.html`, update `openapi.rs` + run `UPDATE_OPENAPI_SNAPSHOT=1 cargo nextest run -p smsg-http openapi_spec_matches_checked_in_snapshot && node site/scripts/sync-api-specs.mjs`, and add `--complimentary` to `smsgctl dlq replay <id>`.

## Dependency Graph

```text
Task 1: ClusterLedger unflushed-spend reconciliation & negative refunds [C3]
    │
    ▼
Task 2: PG lock-order deadlock fixes, credit_leases(uid) index, Adjust* peer leases [H23]
    │
    ├── Checkpoint 1
    │
Task 3: MessageLog peek_dlq & replay_dlq_with_options (standalone + cluster) [H16 store]
    │
    ▼
Task 4: Engine default re-charge, HTTP ?complimentary=true / 402, OpenAPI & smsgctl [H16 API]
    │
    └── Checkpoint 2 (Complete)
```

## Task List

### Phase 1: Cluster Ledger Correctness & PostgreSQL Concurrency (`C3`, `H23`)
- [ ] Task 1: Reconcile unflushed spend, negative refunds, and negative `sms_count` decoding in `ClusterLedger` (`C3`)
- [ ] Task 2: Enforce global PostgreSQL lock order, add `credit_leases(uid)` index, and revoke peer leases on negative `AdjustSmsCount` / `AdjustBalance` (`H23`)

### Checkpoint: After Tasks 1–2
- [ ] `cargo nextest run -p smsg-store` passes
- [ ] `cargo clippy -p smsg-store --all-targets -- -D warnings` passes

### Phase 2: DLQ Replay Re-Charge & Opt-In Complimentary Flag (`H16`)
- [ ] Task 3: Add `peek_dlq` and `replay_dlq_with_options` to `MessageLog` across standalone and cluster (`H16`)
- [ ] Task 4: Re-charge by default on `Engine::replay_dlq` with opt-in `complimentary` flag across Engine, HTTP Admin API, OpenAPI, and `smsgctl` (`H16`)

### Checkpoint: Complete (`billing-and-cluster-ledger`)
- [ ] All TDD reproduction tests for `C3`, `H23`, `H16` pass (including both `crates/smsg-store/src/tests.rs` live PG tests via `SMSG_TEST_POSTGRES_URL` / ephemeral Docker `postgres:17-alpine` and CI Docker-backed `cluster_ha_and_chaos.rs` tests)
- [ ] `node scripts/verify.mjs pr` passes cleanly
- [ ] Fresh-context adversarial review of `origin/main..HEAD` completes with zero blocking findings
- [ ] Ready-for-review PR opened for **`v0.6.4`** (human stop-gate: not auto-merged or tagged)

## Risks and Mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| Existing `smsg-engine` or `smsg-http` tests that call `replay_dlq` could fail if the test user has zero balance after dead-lettering | Medium | With default `refund_on_permanent_failure = true`, dead-lettering refunds the user so they have balance to re-charge; inspect all existing `replay_dlq` tests in Task 4 and verify they pass without weakening assertions. |
| Changed-line coverage (`>= 80.0%`) on `crates/smsg-store/src/cluster/ledger.rs` when `SMSG_TEST_POSTGRES_URL` is unset during `verify.mjs task` / `workflows/task-loop.py` | High | Put all `smsg-store` `C3`/`H23` unit & live PG tests in `crates/smsg-store/src/tests.rs` (excluded from `diff-coverage.mjs` `isProdRustSource`, never inline in `cluster/ledger.rs`), and have the test PG helper fall back to an ephemeral `postgres:17-alpine` Docker container (`--rm --tmpfs`) when `SMSG_TEST_POSTGRES_URL` is unset and Docker is available so `verify.mjs task` executes the real SQL paths. |
| Changing `openapi.rs` without regenerating `crates/smsg-http/openapi/v2.json` and syncing `site/public/openapi/v2.json` causes snapshot test or `verify.mjs task`/`pr` docs drift failure | Low | Run `UPDATE_OPENAPI_SNAPSHOT=1 cargo nextest run -p smsg-http openapi_spec_matches_checked_in_snapshot && node site/scripts/sync-api-specs.mjs` inside Task 4 and stage both JSON files. |
| `reap_expired_leases` or `release_all_leases` per-`uid` transactions encountering a user whose `user_quotas` row was deleted | Low | `lock_user_quota_tx` uses `fetch_optional` (0 rows is a no-op, not an error), and `refund_user_quotas_tx` updates 0 rows cleanly while still deleting the orphaned `credit_leases` row. |

## Open Questions

None — all design decisions were approved on 2026-12-15.
