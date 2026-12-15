---
id: L-006
title: Preserve StandaloneMessageLog lock order and serialize ScheduleLease under in_flight
category: architecture
crates: [smsg-store]
tags: [concurrency, deadlock, locks, lease, wal]
severity: high
date: 2026-12-14
source: v0.6.3 standalone-storage-durability
---

## Symptom
Adversarial review of `crates/smsg-store/src/standalone/log.rs` surfaced two concurrency hazards in `StandaloneMessageLog`: (1) an AB-BA deadlock between `flush_batch` (legacy `expected_generation: None` branch acquiring `in_flight` before `record_to_segment`) and `run_delay_promoter` / post-commit `flush_batch` (acquiring `record_to_segment` before `in_flight`); and (2) out-of-order `DelayCommand::ScheduleLease` arrivals cancelling a newer lease timer and stranding a leased part in `in_flight` indefinitely. Earlier, bumping `InFlightEntry::generation` inside `extend_lease` also broke `settle_egress` fencing for active lease holders.

## Root Cause
`StandaloneMessageLog` enforces the global lock hierarchy `record_to_segment -> segments -> in_flight -> queues`, which `flush_batch` violated when it locked `in_flight` before branching on `expected_generation`. Separately, `extend_lease` and `clear_settling_and_rearm` dropped `in_flight.lock()` before sending `DelayCommand::ScheduleLease` on `delay_tx`, allowing concurrent calls to arrive out of generation order at `handle_delay_command`, which unconditionally replaced `lease_keys`—installing an older `timer_generation` that `handle_expired_delay` later ignored. Coupling holder fencing and timer fencing in one `generation` field also caused `extend_lease` to invalidate the holder's own `LeasedPart::lease_generation`.

## Rule / Prevention
Keep `InFlightEntry::generation` (exposed on `LeasedPart::lease_generation` for `settle_egress` fencing) separate from `InFlightEntry::timer_generation` (bumped by `extend_lease`). In `flush_batch`, match `expected_generation` before locking so the legacy `None` branch locks `record_to_segment` before `in_flight` (`record_to_segment -> segments -> in_flight -> queues`). Always send `DelayCommand::ScheduleLease` while still holding `in_flight.lock()` in `extend_lease` and `clear_settling_and_rearm`, and ignore lower-generation `ScheduleLease` commands in `handle_delay_command`.

## Verification
`cargo nextest run -p smsg-store` passes `h21_legacy_settle_flush_batch_respects_r2s_before_in_flight_lock_order`, `h21_out_of_order_schedule_lease_does_not_cancel_newer_timer`, and `h21_extend_lease_preserves_generation_for_settle` without deadlock or stranded entries.
