# Spec: `standalone-storage-durability` — V1

- **Capability Map Module:** `standalone-storage-durability` ([capability-map.md](capability-map.md))
- **Audit Findings Addressed:** `C4`, `C5`, `H21`, `H22`
- **Target Patch Release:** `v0.6.3`
- **Status:** Shipped (`v0.6.3`)

---

## Objective

Eliminate four critical/high financial durability, WAL lease-fencing, and DLR eviction concurrency defects in the standalone storage stack (`smsg-store` + `smsg-engine` lease-generation propagation):

1. **Atomic `user_quotas` + `settled_bills` checkpointing and `escrowed_micros` persistence/recovery in `StandaloneLedger` (`C4`):**
   - Eliminate the race between per-user balance snapshotting and `pending_settled` draining in `persist_all_dirty_locked`, which can persist a pre-settle balance alongside a `settled_bills` dedup key (permanently losing a charge/refund on crash) or a post-settle balance without its dedup key (double-charging on crash replay).
   - Persist `escrowed_micros` in SQLite `user_quotas` (via numbered migration `0003`) and restore it on startup and during WAL `replay_early_charges`, eliminating post-restart split-billing overdrafts.
2. **Durable journaled `refund_charge` and `abort_charge` in `StandaloneLedger` (`C5`):**
   - Persist `refund_charge` and `abort_charge` mutations (plus the user's `pending_settled` dedup keys and updated `escrowed_micros` / `lease_seq`) atomically to SQLite before returning, without advancing global `checkpoint_wal_seq` or touching other users' rows, so crashes before the next periodic checkpoint can never lose permanent-failure refunds or aborted ingress reservations.
3. **Generation-fenced `settle_egress` and safe retry promotion in `StandaloneMessageLog` (`H21`):**
   - Propagate monotonic `lease_generation` on `LeasedPart` and `EgressDisposition` so stale workers whose lease already expired and was re-leased cannot remove a newer worker's `in_flight` entry, cancel a newer worker's lease timer, or commit a duplicate/DLQ-less `DeadLetter` / ghost `Retry`.
   - Fence `LeaseExpiry` against an in-progress `flush_batch` commit (`settling` flag), fence `CancelLease` by generation, and guard `DelayedWork::Retry` promotion so already-settled or currently in-flight records can never be resurrected into ready queues.
4. **Eviction & keyspace lock safety in `StandaloneDlrStore` (`H22`):**
   - Synchronize `evict_hours_before` (`db.delete_keyspace` + `moka` cache invalidation) against concurrent `load_entry`, `write_entry`, and `get_or_create_hour_ks` via `hour_keyspaces` `RwLock` (strict lock order: `shards[i]` → `hour_keyspaces`), preventing reads/writes against deleted `fjall` keyspaces, keyspace resurrection of already-evicted hours, and stale post-eviction cache re-insertion.

---

## Tech Stack

- **Language:** Rust `1.100+`, Edition 2024
- **Crates & files modified (zero new external dependencies):**
  - `smsg-store` (`sqlx` SQLite + `fjall` + `moka` + `parking_lot` + `tokio-util`)
  - `smsg-engine` (propagate `leased.lease_generation` into `EgressDisposition` in `egress.rs`)
  - `smsg-http` (only if struct literals for `EgressDisposition` in tests need `lease_generation: 0`)

---

## Commands

```bash
# Fast edit feedback loop (< 15s)
node scripts/verify.mjs fast

# Focused TDD unit & integration tests
cargo nextest run -p smsg-store -p smsg-engine

# Pre-commit task gate (<= 90s)
node scripts/verify.mjs task

# Full pre-PR verification gate
node scripts/verify.mjs pr
```

---

## Project Structure

```text
crates/smsg-store/migrations/sqlite/
  0003_standalone_ledger_escrow.sql   → Add `escrowed_micros INTEGER NOT NULL DEFAULT 0` to `user_quotas`
crates/smsg-store/src/traits.rs       → Add `#[serde(default)] pub lease_generation: u64` to `LeasedPart` and `EgressDisposition`
crates/smsg-store/src/standalone/
  ledger.rs                           → Per-user atomic `pending_settled`, `escrowed_micros` persistence/recovery, durable `refund_charge` & `abort_charge`
  log.rs                              → Generation-fenced `settle_egress`, `settling` guard during commit, generation-fenced `CancelLease`, live-checked `Retry` promotion
  dlr.rs                              → Lock-synchronized `evict_hours_before` vs `load_entry` / `write_entry` / `get_or_create_hour_ks`
crates/smsg-store/src/tests.rs        → TDD regression tests for C4, C5, H21, H22
crates/smsg-engine/src/egress.rs      → Populate `lease_generation: leased.lease_generation` on all `EgressDisposition` constructions
```

---

## Code Style

Follow existing workspace Rust conventions (`rustfmt.toml`, `clippy.toml`, Edition 2024, zero `unwrap()` in production paths, zero `#[allow(...)]` suppressions per [CONSTRAINTS.md](../CONSTRAINTS.md)):

```rust
struct UserQuotaState {
    balance_micros: Option<i64>,
    escrowed_micros: i64,
    sms_count: Option<i64>,
    // ...
    /// Settled/refunded dedup keys applied to this user since the last SQLite commit.
    /// Captured atomically alongside `balance_micros`/`escrowed_micros` under `self.state`.
    pending_settled: Vec<(Uuid, u8, i64)>,
}

fn snapshot_for_checkpoint(&self) -> UserSnapshot {
    let mut st = self.state.lock();
    UserSnapshot {
        quotas: Self::snapshot_quotas(&st),
        escrowed_micros: st.escrowed_micros,
        dirty_version: st.dirty_version,
        is_dirty: st.dirty_version > st.checkpointed_version,
        lease_seq: st.last_issued_lease_seq,
        persisted_wal_seq: st.persisted_wal_seq,
        pending_settled: std::mem::take(&mut st.pending_settled),
    }
}
```

---

## Detailed Design Requirements

### 1. `StandaloneLedger` Atomic Checkpointing & `escrowed_micros` Recovery (`C4`)
- **Migration (`0003_standalone_ledger_escrow.sql`):**
  - Add `ALTER TABLE user_quotas ADD COLUMN escrowed_micros INTEGER NOT NULL DEFAULT 0;` so existing SQLite databases upgrade cleanly in-place.
- **Per-user atomic `pending_settled`:**
  - Move `pending_settled: Vec<(Uuid, u8, i64)>` inside `UserQuotaState` (protected by `UserQuotaAtomics::state: Mutex<UserQuotaState>`). Retain a small `orphan_settled: Mutex<Vec<(Uuid, u8, i64)>>` only for settlements targeting an unknown `uid`.
  - In `settle()` and `refund_charge()`:
    - Load/resolve `atomics` *before* committing the key into `settled_dedup` (or remove the key from `settled_dedup` if `load_user_from_sqlite` errors) so transient SQLite read failures cannot permanently suppress future retries.
    - Apply the balance/escrow/SMS mutation AND push `(parent_msg_id, part_no, settled_at)` into `st.pending_settled` under a **single** `st` lock acquisition.
  - In `UserQuotaAtomics::snapshot_for_checkpoint()`:
    - Capture `(quotas, escrowed_micros, dirty_version, lease_seq, persisted_wal_seq)` AND `std::mem::take(&mut st.pending_settled)` under a **single** `st` lock acquisition.
    - On SQLite transaction failure in `persist_all_dirty_locked`, restore each user's drained `pending_settled` back into `st.pending_settled` (and `orphan_settled`).
- **`escrowed_micros` persistence and WAL recovery:**
  - Read and write `escrowed_micros` (clamped `>= 0`) in `from_pool`, `load_user_from_sqlite`, and `upsert_quota_row`.
  - In `UserQuotaAtomics::replay_early_charge(seq, charge)`: when a charge is not covered by the user's `(wal_seq, lease_seq)` watermark and `st.balance_micros.is_some()`, restore `escrowed_micros` by adding `charge.late.micros().saturating_mul(i64::from(charge.parts.max(1))).max(0)` in addition to deducting `charge.early` and `charge.parts`.
  - In `StandaloneMessageLog` (`open_with_db_and_watermarks` and `flush_batch`) and `StandaloneLedger::replay_early_charges`: include `charge.late > Money::ZERO` in the condition for tracking/replaying uncheckpointed early charges so 0%-early / 100%-late charges also recover their escrow.

### 2. `StandaloneLedger` Durable `refund_charge` & `abort_charge` (`C5`)
- Add a helper `persist_single_user_locked(&self, uid: &Uid, atomics: &Arc<UserQuotaAtomics>) -> StoreResult<()>` (called under `self.admin_lock`):
  - Snapshots **only** `uid` via `atomics.snapshot_for_checkpoint()`.
  - In a single SQLite transaction, upserts `uid`'s `user_quotas` row with `wal_seq = snap.persisted_wal_seq` (preserving `uid`'s existing WAL watermark and **never** advancing global `checkpoint_wal_seq` or skipping other users' uncheckpointed WAL charges) and inserts `snap.pending_settled` into `settled_bills`.
  - On commit success, calls `atomics.mark_checkpointed(snap.dirty_version, snap.persisted_wal_seq, snap.lease_seq)`.
  - On commit failure, restores `snap.pending_settled` back into `atomics` and returns `Err(err)`.
- Call `persist_single_user_locked` before returning `Ok(...)` in both:
  - `StandaloneLedger::refund_charge(event)` (after applying refund + pushing dedup key atomically).
  - `StandaloneLedger::abort_charge(reservation)` (after reversing early charge, escrow, and `sms_count` atomically).

### 3. `StandaloneMessageLog` Generation-Fenced `settle_egress` & Safe Retry Promotion (`H21`)
- **Lease generation propagation:**
  - Add `#[serde(default)] pub lease_generation: u64` to `LeasedPart` and `EgressDisposition` in `crates/smsg-store/src/traits.rs` (`0` = unspecified/legacy for backward-compatible callers/tests; `StandaloneMessageLog::lease` always assigns `>= 1`).
  - Propagate `lease_generation: leased.lease_generation` in every `EgressDisposition` constructed in `crates/smsg-engine/src/egress.rs`.
- **Generation-fenced `settle_egress` & `settling` guard:**
  - Extend `InFlightEntry` with `settling: bool`.
  - In `StandaloneMessageLog::settle_egress(disp)`:
    - Inspect `in_flight.get(&disp.record_id.0)` under lock:
      - If `disp.lease_generation != 0`: if no entry exists or `entry.generation != disp.lease_generation`, log a warning and return `Ok(())` immediately (fenced stale-lease no-op — never writes WAL/DLQ or touches the current lease).
      - If `disp.lease_generation == 0`: if an entry exists, capture `entry.generation` as `expected_generation`; if no entry exists and outcome is `RetryAt` or `DeadLetter`, return `Ok(())` (cannot schedule retry or write DLQ without a live leased part).
    - Pass `expected_generation: Option<u64>` inside `WalCommand::Settle`.
  - In `flush_batch` (when handling `WalCommand::Settle`):
    - Under `shared.in_flight.lock()`:
      - If `expected_generation` is `Some(gen)`: verify `in_flight.get(&record_id)` exists with `entry.generation == gen` and `!entry.settling`; if not, skip staging to `write_batch` and reply `Ok(())` (fenced no-op). Otherwise set `entry.settling = true`.
      - If `expected_generation` is `None` (legacy `Ack` with `lease_generation == 0` when not in `in_flight`): verify `record_to_segment` still contains `record_id`; if already removed, skip staging duplicate terminal WAL entry and reply `Ok(())`.
    - On `write_batch.commit()` / `db.persist()` **error**: clear `entry.settling = false` for every staged `Settle` whose generation still matches, and re-schedule lease expiry if needed so the part is not stranded.
    - On commit **success**: remove `record_id` from `in_flight` **only if** `entry.generation == expected_generation`, and send `DelayCommand::CancelLease { record_id, generation }` (and `DelayCommand::CancelRetry { record_id }` on terminal settle).
- **Safe delay promoter (`run_delay_promoter`):**
  - Store `(delay_queue::Key, u64)` in `lease_keys` so `DelayCommand::CancelLease { record_id, generation }` removes the timer **only if** the stored generation matches `generation`.
  - On `DelayedWork::LeaseExpiry { record_id, generation }`: remove and re-enqueue **only if** `in_flight.get(&record_id)` has `entry.generation == generation && !entry.settling`.
  - Track pending retry timers in `retry_keys: HashMap<u64, delay_queue::Key>` (replacing any prior retry timer for the same `record_id` and cancelling on `DelayCommand::CancelRetry { record_id }`).
  - On `DelayedWork::Retry { part }`: before calling `shared.enqueue_ready(*part)`, verify `record_to_segment` still contains `part.record_id.0` AND `in_flight` does NOT contain `part.record_id.0`, preventing resurrection of terminally settled or already-leased records.

### 4. `StandaloneDlrStore` Eviction & Keyspace Lock Safety (`H22`)
- Enforce strict lock order `shards[i]` → `hour_keyspaces` (`evict_hours_before` acquires only `hour_keyspaces.write()`, never `shards[i]`):
  - **`evict_hours_before(cutoff_hour)`:**
    - Hold `let mut map = self.hour_keyspaces.write();` across:
      1. `self.min_valid_hour.fetch_max(cutoff_hour, Ordering::AcqRel);`
      2. Collecting all `hour < cutoff_hour` entries and calling `self.db.delete_keyspace(ks)` — only removing `hour` from `map` when `delete_keyspace` succeeds (if `delete_keyspace` fails, keep it in `map` so a future eviction retries cleanly instead of leaking an orphan keyspace).
      3. `self.cache.invalidate_entries_if(move |_, v| v.hour_bucket < cutoff_hour);` and `self.cache.run_pending_tasks();`
    - Release `map` before optional memtable rotation.
  - **`load_entry`:**
    - Hold `let map = self.hour_keyspaces.read();` across checking `min_valid_hour`, scanning candidate keyspaces (`ks.get(key_bytes)`), and inserting the loaded entry into `self.cache` — preventing concurrent `delete_keyspace` from dropping a keyspace mid-read or a stale entry from being inserted into `moka` after eviction invalidation.
  - **`write_entry` / `get_or_create_hour_ks`:**
    - Read `min_valid_hour` **inside** the `hour_keyspaces` lock (`read()` fast path; if missing, upgrade to `write()`, re-read `min_valid_hour`, compute `target_hour = hour_bucket.max(min_valid)`, and create/insert the keyspace if still absent).
    - Hold the `hour_keyspaces` guard (read or write) across `ks.insert(key_bytes, encoded)?` and `self.cache.insert(...)` so `evict_hours_before` can never delete the target keyspace mid-write or miss invalidating the newly cached entry, and `get_or_create_hour_ks` can never re-create an already-evicted hour keyspace.

---

## Testing Strategy

Follow strict Red-Green-Refactor TDD (`test-driven-development`):

| Target | Test Level | Required Reproduction / Regression Cases |
|---|---|---|
| `C4` (Atomic checkpoint + `escrowed_micros`) | Unit/Integration (`smsg-store`) | (1) Concurrent `settle()` + `checkpoint_to_sqlite()` stress test verifies SQLite never persists a `settled_bills` key without its balance deduction or vice versa; (2) Split-billed reservations (`50%` early / `50%` late) persist `escrowed_micros` across SQLite reopen AND recover uncheckpointed escrow from WAL `replay_early_charges`, rejecting overdraft submissions after restart; (3) SQLite migration `0003` upgrades a pre-existing `user_quotas` table cleanly with `escrowed_micros = 0`. |
| `C5` (Durable `refund_charge` & `abort_charge`) | Unit/Integration (`smsg-store`) | (1) `refund_charge` followed by simulated crash (drop without periodic checkpoint) + reopen preserves the refunded balance, released escrow, restored `sms_count`, and `settled_bills` dedup key (no double-refund on replay), without advancing another user's `wal_seq`; (2) `abort_charge` after a mid-flight checkpoint followed by simulated crash + reopen preserves the restored balance/escrow/SMS count. |
| `H21` (Generation-fenced `settle_egress` & retry promotion) | Unit/Integration (`smsg-store`, `smsg-engine`) | (1) Worker A leases part (`gen=1`), lease expires, Worker B leases same part (`gen=2`); stale Worker A calling `settle_egress(Ack / RetryAt / DeadLetter)` with `gen=1` is fenced as a no-op and does NOT remove Worker B's `in_flight` entry, cancel Worker B's lease, or corrupt DLQ/WAL; (2) Worker B (`gen=2`) subsequently settles cleanly; (3) Stale `Retry` timer firing after terminal `Ack`/`DeadLetter` does NOT resurrect the record into ready queues. |
| `H22` (`StandaloneDlrStore` eviction safety) | Concurrency Integration (`smsg-store`) | Multi-threaded stress test running concurrent `on_submit_resp_at_hour`, `on_receipt_at_time`, and `evict_hours_before` across overlapping hour buckets: zero `fjall` deleted-keyspace errors, zero resurrection of evicted hour keyspaces, and zero stale cache hits for `< cutoff_hour`. |

---

## Boundaries

- **Always:**
  - Write failing reproduction tests before changing production code.
  - Keep `node scripts/verify.mjs task` (`<= 90s`) and `node scripts/verify.mjs pr` green (including `>= 80.0%` changed-line coverage, `cargo fmt`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo check -p smsg-wasm --target wasm32-unknown-unknown`, `cargo deny check`).
  - Preserve backward compatibility for existing SQLite databases (`0003` migration adds column with `DEFAULT 0`) and `EgressDisposition` / `LeasedPart` serde deserialization (`#[serde(default)]`).
- **Ask first:**
  - Adding any new external crate dependency (none needed).
  - Changing any `proto/smsg/v2/gateway.proto`, `openapi/v2.json`, or `smsg.toml` schema (none needed).
- **Never:**
  - Touch cluster ledger/HA modules (`billing-and-cluster-ledger`, `cluster-ha-and-delivery`) or Wave 3/4 items in this module.
  - Weaken `CONSTRAINTS.md`, add `#[allow(...)]` suppressions, or skip/delete existing tests.

---

## Success Criteria

1. All TDD reproduction tests for `C4`, `C5`, `H21`, `H22` fail before implementation and pass after implementation.
2. `node scripts/verify.mjs pr` passes cleanly (0 floor/boundary violations, 0 clippy/fmt/deny/WASM errors, `>= 80.0%` changed-line coverage, workspace coverage ratchet green).
3. Fresh-context adversarial review of `origin/main..HEAD` completes with zero unresolved blocking issues.
4. Ready-for-review PR opened targeting `main` (human stop-gate: not auto-merged or tagged).

---

## Out of Scope (Deferred)

- `ClusterLedger` unflushed-spend reconciliation, PostgreSQL lock-order deadlock fixes, `credit_leases(uid)` index, and DLQ replay re-charge policy (`billing-and-cluster-ledger` — next module).
- `ConnectorLeaseController`, `ClusterMessageLog`, `ClusterEsmeRouter`, and `ClusterConfigStore` HA fixes (`cluster-ha-and-delivery` — subsequent module).
- Wave 3 & Wave 4 audit findings (`H4`, `H5`, `H9`–`H20`, `M*`, `L*`).

---

## Open Questions

None — all design decisions confirmed by owner (2026-12-14):
1. Per-user atomic SQLite persistence for `refund_charge` / `abort_charge` (`C5`) approved (no separate journal replay table).
2. Stale `lease_generation` in `StandaloneMessageLog::settle_egress` (`H21`) returns `Ok(())` no-op with a `warn!` log.
3. Targeting patch release `v0.6.3` on branch `fix/v0.6.3-standalone-storage-durability`.
