# Tasks: `standalone-storage-durability`

Plan: [tasks/plan.md](plan.md) · Spec: [spec/SPEC-standalone-storage-durability.md](../spec/SPEC-standalone-storage-durability.md)

---

## Task 1: Make `StandaloneLedger` checkpointing atomic per-user and persist/recover `escrowed_micros` (`C4`)

**Description:** Move `pending_settled` inside each user's `UserQuotaState` mutex (with a fallback `orphan_settled` for unknown users) so `settle`/`refund_charge` mutations + dedup-key recording and `snapshot_for_checkpoint()` are atomic per user (rolling back `settled_dedup` if `load_user_from_sqlite` errors, and restoring `pending_settled` on SQLite commit failure). Add SQLite migration `0003_standalone_ledger_escrow.sql` adding `escrowed_micros INTEGER NOT NULL DEFAULT 0` to `user_quotas`, persist/reload `escrowed_micros` in `StandaloneLedger`, and restore uncheckpointed late escrow during WAL `replay_early_charges` (including 0%-early / 100%-late charges in `StandaloneMessageLog`).

**Acceptance criteria:**
- [x] Concurrent `settle()` + `checkpoint_to_sqlite()` stress test never persists a `settled_bills` key without its corresponding balance deduction or vice versa.
- [x] Split-billed reservations (`50%` early / `50%` late) persist `escrowed_micros` across SQLite reopen and reject overdraft submissions after restart.
- [x] Uncheckpointed split-billed (and 0%-early / 100%-late) WAL `Ingress` entries restore `escrowed_micros` during `replay_early_charges`, and subsequent `replay_billing_events` deducts it cleanly.
- [x] Migration `0003_standalone_ledger_escrow.sql` upgrades a pre-existing `user_quotas` table cleanly with `escrowed_micros = 0`.

**Verification:**
- [x] Tests pass: `cargo nextest run -p smsg-store`
- [x] Lint clean: `cargo clippy -p smsg-store --all-targets -- -D warnings`
- [x] Task gate passes: `node scripts/verify.mjs task`

**Dependencies:** None

**Files likely touched:**
- `crates/smsg-store/migrations/sqlite/0003_standalone_ledger_escrow.sql`
- `crates/smsg-store/src/standalone/ledger.rs`
- `crates/smsg-store/src/standalone/log.rs`
- `crates/smsg-store/src/tests.rs`

**Estimated scope:** Medium (4 files)

---

## Task 2: Persist `refund_charge` and `abort_charge` durably per-user in `StandaloneLedger` (`C5`)

**Description:** Add `persist_single_user_locked(&self, uid, atomics)` under `admin_lock` in `crates/smsg-store/src/standalone/ledger.rs` to atomically upsert `uid`'s `user_quotas` row (with `wal_seq = snap.persisted_wal_seq`, never advancing global `checkpoint_wal_seq` or touching other users) and insert `uid`'s `pending_settled` into `settled_bills` in one SQLite transaction, restoring `pending_settled` on commit error. Invoke it before returning from `StandaloneLedger::refund_charge` and `StandaloneLedger::abort_charge`.

**Acceptance criteria:**
- [x] `refund_charge` followed by a simulated crash (drop without periodic checkpoint) + reopen preserves the refunded balance, released `escrowed_micros`, restored `sms_count`, and `settled_bills` dedup key (preventing double-refund on replay).
- [x] `abort_charge` after a mid-flight checkpoint followed by a simulated crash + reopen preserves the restored balance, `escrowed_micros`, and `sms_count`.
- [x] Persisting a single user via `refund_charge` or `abort_charge` does NOT advance global `checkpoint_wal_seq` or skip another user's uncheckpointed WAL early charges on recovery.

**Verification:**
- [x] Tests pass: `cargo nextest run -p smsg-store`
- [x] Lint clean: `cargo clippy -p smsg-store --all-targets -- -D warnings`
- [x] Task gate passes: `node scripts/verify.mjs task`

**Dependencies:** Task 1

**Files likely touched:**
- `crates/smsg-store/src/standalone/ledger.rs`
- `crates/smsg-store/src/tests.rs`

**Estimated scope:** Small (2 files)

---

## Checkpoint: After Tasks 1–2
- [ ] `cargo nextest run -p smsg-store` passes
- [ ] `cargo clippy -p smsg-store --all-targets -- -D warnings` passes

---

## Task 3: Add generation-fenced `settle_egress`, commit `settling` guard, and safe retry promotion in `StandaloneMessageLog` (`H21`)

**Description:** Add `#[serde(default)] pub lease_generation: u64` to `LeasedPart` and `EgressDisposition` in `crates/smsg-store/src/traits.rs` and propagate `leased.lease_generation` in `crates/smsg-engine/src/egress.rs` (updating test struct literals with `lease_generation: 0`). In `crates/smsg-store/src/standalone/log.rs`, assign `lease_generation >= 1` on `lease`, fence stale `settle_egress` calls (returning `Ok(())` no-op with `warn!`) both on entry and inside `flush_batch`, add an `InFlightEntry::settling` guard during `fjall` commit/persist (clearing and re-arming on error), fence `DelayCommand::CancelLease` by generation, and guard `DelayedWork::Retry` promotion with `retry_keys` + `record_to_segment` / `in_flight` liveness checks.

**Acceptance criteria:**
- [x] When Worker A's lease (`gen=1`) expires and Worker B leases the same part (`gen=2`), Worker A calling `settle_egress` (`Ack`, `RetryAt`, or `DeadLetter`) with `gen=1` returns `Ok(())` as a fenced no-op without removing Worker B's `in_flight` entry, cancelling Worker B's lease timer, or writing a duplicate/DLQ-less WAL entry.
- [x] Worker B (`gen=2`) subsequently settles cleanly and drops the record from `in_flight` and `record_to_segment`.
- [x] A stale `DelayedWork::Retry` timer firing after terminal `Ack`/`DeadLetter` does NOT resurrect the record into ready queues.

**Verification:**
- [x] Tests pass: `cargo nextest run -p smsg-store -p smsg-engine -p smsg-http`
- [x] Lint clean: `cargo clippy -p smsg-store -p smsg-engine -p smsg-http --all-targets -- -D warnings`
- [x] Task gate passes: `node scripts/verify.mjs task`

**Dependencies:** None

**Files likely touched:**
- `crates/smsg-store/src/traits.rs`
- `crates/smsg-store/src/standalone/log.rs`
- `crates/smsg-engine/src/egress.rs`
- `crates/smsg-store/src/tests.rs`
- `crates/smsg-http/src/lib.rs`
- `crates/smsg-http/tests/v2_api_and_metrics.rs`

**Estimated scope:** Medium (4–6 files; `smsg-http` changes are 2 test struct-literal lines)

---

## Task 4: Synchronize `evict_hours_before` against concurrent reads/writes in `StandaloneDlrStore` (`H22`)

**Description:** Synchronize `evict_hours_before` in `crates/smsg-store/src/standalone/dlr.rs` by holding `hour_keyspaces.write()` across `min_valid_hour` bump, `db.delete_keyspace(ks)` (removing from `hour_keyspaces` only on `Ok(())` so failed deletes retry cleanly), and `moka` cache invalidation + `run_pending_tasks()`. Hold `hour_keyspaces` (`read()` fast path, `write()` on bucket creation with re-check of `min_valid_hour`) across `ks.get` / `ks.insert` and `self.cache.insert` in `load_entry` and `write_entry` (preserving strict lock order `shards[i]` → `hour_keyspaces`).

**Acceptance criteria:**
- [x] Multi-threaded stress test running concurrent `on_submit_resp_at_hour`, `on_receipt_at_time`, and `evict_hours_before` across overlapping hour buckets completes with zero `fjall` deleted-keyspace errors and zero deadlocks.
- [x] Already-evicted hour keyspaces (`hour < min_valid_hour`) are never re-created by `get_or_create_hour_ks` / `write_entry`.
- [x] Post-eviction lookups never return stale cached entries with `hour_bucket < cutoff_hour`.

**Verification:**
- [x] Tests pass: `cargo nextest run -p smsg-store`
- [x] Lint clean: `cargo clippy -p smsg-store --all-targets -- -D warnings`
- [x] Task gate passes: `node scripts/verify.mjs task`

**Dependencies:** None

**Files likely touched:**
- `crates/smsg-store/src/standalone/dlr.rs`
- `crates/smsg-store/src/tests.rs`

**Estimated scope:** Small (2 files)

---

## Checkpoint: Complete (`standalone-storage-durability`)
- [ ] All Tasks 1–4 checked off with TDD regression tests
- [ ] `node scripts/verify.mjs pr` passes cleanly
- [ ] Fresh-context adversarial review of `origin/main..HEAD` completes with zero blocking issues
- [ ] Ready-for-review PR opened targeting `main` for patch release **`v0.6.3`**
