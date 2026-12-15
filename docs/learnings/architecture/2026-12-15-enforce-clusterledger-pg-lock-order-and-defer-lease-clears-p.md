---
id: L-009
title: Enforce ClusterLedger PG lock order and defer lease clears post-commit
category: architecture
crates: [smsg-store]
tags: [postgres, deadlock, locks, lease, billing]
severity: high
date: 2026-12-15
source: v0.6.4 billing-and-cluster-ledger
---

## Symptom
Under concurrent `ClusterLedger` operations in `crates/smsg-store/src/cluster/ledger.rs`, PostgreSQL transactions could deadlock across `user_quotas` and `credit_leases` row locks; clearing local lease state before `tx.commit()` dropped `spent_*_unflushed` deltas on PG errors; and temporarily negative `user_quotas.sms_count` rows decoded via `u64::try_from(v).ok()` into `None` (unlimited SMS).

## Root Cause
`flush_and_renew_leases` and `reap_expired_leases` locked `credit_leases` before `user_quotas` while `charge_slow` and `apply_quota_change` locked `user_quotas` first, `credit_leases(uid)` lacked an index, `LocalUserLease` state was cleared before PostgreSQL commit succeeded, and `.ok()` conflated negative `BIGINT` overdrafts with SQL `NULL` (unlimited).

## Rule / Prevention
In `ClusterLedger` transactions touching both tables, enforce the global PG lock order `user_quotas` (`uid ASC` via `lock_user_quota_tx`, running bulk reap/release per-`uid` in ascending order) before `credit_leases` (`lease_id ASC`, indexed by `idx_credit_leases_uid` in `0004_credit_leases_uid_index.sql`). Fence local leases with `PendingLeaseClear` so `st.lease_id` and `*_unflushed` are cleared only after `tx.commit()` succeeds (unfencing on `Drop`), and decode signed `sms_count` via `decode_pg_sms_count` (`v.max(0)` -> `Some(0)`) rather than `Option::ok()`.

## Verification
`cargo nextest run -p smsg-store` passes `c3_decode_and_compute_pg_sms_count_unit`, `h23_pg_migration_0004_defines_credit_leases_uid_index`, and `h23_peer_lease_revocation_predicates_unit` (plus live PG tests `c3_cluster_ledger_live_pg_reconciliation_and_negative_refunds`, `h23_pg_migration_0004_and_negative_adjust_revokes_peer_leases`, and `h23_cluster_ledger_concurrent_pg_ops_zero_deadlocks` when `SMSG_TEST_POSTGRES_URL` or Docker is available).
