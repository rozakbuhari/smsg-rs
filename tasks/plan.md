# Implementation Plan: `standalone-storage-durability`

Source spec: [spec/SPEC-standalone-storage-durability.md](../spec/SPEC-standalone-storage-durability.md)

## Overview

Remediate four critical/high standalone storage durability, lease-fencing, and concurrency findings (`C4`, `C5`, `H21`, `H22`) across `smsg-store` and `smsg-engine` (plus test struct-literal compatibility in `smsg-http`), targeting patch release **`v0.6.3`** via fresh-context `workflows/task-loop.py` execution, full `verify.mjs pr`, and adversarial code review.

## Architecture Decisions

1. **Per-user atomic `pending_settled` + `escrowed_micros` persistence (`C4`):**
   - Move `pending_settled: Vec<(Uuid, u8, i64)>` inside `UserQuotaState` (protected by the same `Mutex<UserQuotaState>` as `balance_micros` and `escrowed_micros`). Keep a fallback `orphan_settled` mutex only for unknown-user settlements.
   - Resolve `atomics` before inserting into `settled_dedup` (or roll back the `settled_dedup` entry on transient SQLite read error), then mutate balance/escrow/SMS and push the dedup key in one lock acquisition.
   - Add SQLite migration `crates/smsg-store/migrations/sqlite/0003_standalone_ledger_escrow.sql` (`ALTER TABLE user_quotas ADD COLUMN escrowed_micros INTEGER NOT NULL DEFAULT 0`), persist/load `escrowed_micros` in `StandaloneLedger`, and restore uncheckpointed late escrow in `replay_early_charge` (and track `charge.late > Money::ZERO` in `StandaloneMessageLog` recovery/flush).

2. **Per-user durable SQLite persistence for `refund_charge` & `abort_charge` (`C5`):**
   - Add `persist_single_user_locked(&self, uid, atomics)` under `admin_lock`: snapshots only `uid` (balance, `escrowed_micros`, `sms_count`, `lease_seq`, `pending_settled`), writes `user_quotas` (keeping `wal_seq = snap.persisted_wal_seq`, never advancing global `checkpoint_wal_seq`) and `settled_bills` in one SQLite transaction, and restores `pending_settled` on commit error.
   - Call `persist_single_user_locked` before returning in both `refund_charge` and `abort_charge`.

3. **Generation-fenced `settle_egress`, `settling` guard, and safe retry promotion (`H21`):**
   - Add `#[serde(default)] pub lease_generation: u64` to `LeasedPart` and `EgressDisposition` (`0` = unspecified/legacy, `>= 1` assigned by `StandaloneMessageLog::lease`), propagating `leased.lease_generation` in `crates/smsg-engine/src/egress.rs`.
   - Fence stale `lease_generation` in `settle_egress` and `flush_batch` as an `Ok(())` no-op with `warn!`; set `entry.settling = true` while `flush_batch` commits/persists so `LeaseExpiry` cannot race mid-commit (clearing `settling = false` and re-arming on I/O error).
   - Store `(delay_queue::Key, u64)` in `lease_keys` so `DelayCommand::CancelLease { record_id, generation }` only cancels matching generations; track `retry_keys` and verify `record_to_segment.contains_key(&record_id) && !in_flight.contains_key(&record_id)` before promoting `DelayedWork::Retry`.

4. **Lock-synchronized `StandaloneDlrStore` eviction (`H22`):**
   - Enforce strict lock order `shards[i]` → `hour_keyspaces`.
   - Hold `hour_keyspaces.write()` across `min_valid_hour` bump, `db.delete_keyspace(ks)` (only removing from the map on `Ok(())`), and `moka` `invalidate_entries_if` + `run_pending_tasks`.
   - Hold `hour_keyspaces` lock (`read()` fast path, `write()` on bucket creation with re-check of `min_valid_hour`) across `ks.get` / `ks.insert` and `self.cache.insert`.

## Dependency Graph

```text
Task 1: StandaloneLedger atomic checkpoint + escrowed_micros [C4]
    │
    ▼
Task 2: StandaloneLedger durable refund_charge & abort_charge [C5] ──┐
                                                                     ├── Checkpoint 1
Task 3: StandaloneMessageLog generation-fenced settle & retry [H21] ─┤
Task 4: StandaloneDlrStore eviction/keyspace lock safety      [H22] ─┘── Checkpoint 2 (Complete)
```

## Task List

### Phase 1: Standalone Ledger Durability (`C4`, `C5`)
- [ ] Task 1: Make `StandaloneLedger` checkpointing atomic per-user and persist/recover `escrowed_micros` (`C4`)
- [ ] Task 2: Persist `refund_charge` and `abort_charge` durably per-user in `StandaloneLedger` (`C5`)

### Checkpoint: After Tasks 1–2
- [ ] `cargo nextest run -p smsg-store` passes
- [ ] `cargo clippy -p smsg-store --all-targets -- -D warnings` passes

### Phase 2: Standalone WAL Lease Fencing & DLR Eviction Safety (`H21`, `H22`)
- [ ] Task 3: Add generation-fenced `settle_egress`, commit `settling` guard, and safe retry promotion in `StandaloneMessageLog` (`H21`)
- [ ] Task 4: Synchronize `evict_hours_before` against concurrent reads/writes in `StandaloneDlrStore` (`H22`)

### Checkpoint: Complete (`standalone-storage-durability`)
- [ ] All TDD reproduction tests for `C4`, `C5`, `H21`, `H22` pass
- [ ] `node scripts/verify.mjs pr` passes cleanly
- [ ] Fresh-context adversarial review of `origin/main..HEAD` completes with zero blocking findings
- [ ] Ready-for-review PR opened for **`v0.6.3`** (human stop-gate: not auto-merged or tagged)

## Risks and Mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| Existing `EgressDisposition` / `LeasedPart` struct literals across `smsg-store`, `smsg-engine`, and `smsg-http` fail to compile when `lease_generation` is added | Low | Keep `#[serde(default)] pub lease_generation: u64` (`0` = legacy/unspecified), update all struct literals in Task 3, and run `cargo clippy --workspace --all-targets -- -D warnings`. |
| Holding `hour_keyspaces.write()` during `db.delete_keyspace(ks)` + `moka` invalidation could deadlock if `evict_hours_before` ever acquires a shard lock | High | Strictly enforce `shards[i]` → `hour_keyspaces` lock order; `evict_hours_before` never touches `self.shards`, and verify with a multi-threaded stress test under `nextest`. |
| `persist_single_user_locked` in `refund_charge` / `abort_charge` could accidentally advance `checkpoint_wal_seq` and skip another user's WAL entries | High | Explicitly pass `snap.persisted_wal_seq` (never `live_seq` or `fetch_max(checkpoint_wal_seq)`) and add a regression test verifying another user's uncheckpointed WAL charge still replays after crash. |
| SQLite `0003` migration could fail on pre-existing databases | Medium | Use standard SQLite `ALTER TABLE user_quotas ADD COLUMN escrowed_micros INTEGER NOT NULL DEFAULT 0;` and add a migration upgrade test from a pre-`0003` database. |

## Open Questions

None — all design decisions were approved on 2026-12-14.
