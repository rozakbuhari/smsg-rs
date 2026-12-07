---
title: DLR Rendezvous & Fixed-Point Billing
description: How smsg-rs guarantees race-free delivery receipt correlation, exact fixed-point micro-unit billing, early/late split escrow, automatic permanent-failure refunds, and PostgreSQL credit leasing with crash reaping.
---

Billing drift and lost delivery receipts are two of the most painful failure modes in production SMS gateways. `smsg-rs` eliminates both at the storage and state-machine layer—covered by automated regression tests in `crates/smsg-engine/tests/jasmin_bug_regressions_and_crash.rs`.

---

## 1. Atomic Ingress Batching

At Step 9 of the MT pipeline (`MessageLog::append_ingress`), `smsg-rs` commits all `1..N` multipart segments together with their billing charge metadata and DLR origin **before** returning the UUIDv7 Message ID to the client:

- If WAL (`fjall` `SyncData`) or JetStream (`SMSG_MT`) persistence fails, `ingress` immediately invokes `ledger.abort_charge` so the user is never charged for an unpersisted message.
- On standalone crash recovery, uncommitted early charges are reconciled deterministically from the WAL.

---

## 2. Race-Free Out-of-Order DLR Rendezvous

Over multi-bind or high-throughput carrier links, an SMSC frequently pushes a `deliver_sm` delivery receipt on one TCP connection **before** `smsg-rs` finishes processing `submit_sm_resp` on another. In naive gateways, the receipt looks up an unregistered `message_id` and is dropped permanently.

Both `StandaloneDlrStore` (hourly-sharded `fjall` keyspaces) and `ClusterDlrStore` (NATS JetStream KV `SMSG_DLR` 72 h TTL + `SMSG_DLR_PENDING` 24 h TTL) implement an **atomic 3-state CAS rendezvous** keyed on `(cid, canonical_smsc_id)`:

```mermaid
stateDiagram-v2
    [*] --> EarlyReceipts: deliver_sm arrives FIRST<br/>(buffers up to 8 receipts)
    [*] --> Registered: submit_sm_resp arrives FIRST<br/>(stores DlrOrigin)
    EarlyReceipts --> Dispatched: submit_sm_resp registers DlrOrigin<br/>(replays buffered receipts immediately)
    Registered --> Dispatched: terminal deliver_sm arrives<br/>(atomic CAS prevents duplicate fan-out)
    Dispatched --> [*]: duplicate receipts ignored
```

Key guarantees:
- **Zero lost early receipts:** Verified with `dlr_before_resp_prob = 1.0` (100% out-of-order delivery) and 50% cross-node out-of-order cluster chaos tests.
- **Zero duplicate fan-out:** Only the single worker winning the atomic transition to `Dispatched` forwards the terminal DLR to the client's HTTP webhook or downstream ESME.
- **ID base normalization:** Applies `dlr_msgid_base` (`Same`, `RespHexDlrDec`, `RespDecDlrHex`) before keying `(cid, canonical_smsc_id)`, and supports text DLRs, TLV-only DLRs (`0x001E` + `0x0427`), and `message_payload` (`0x0424`) receipts.
- **Standalone eviction without GC pauses:** `StandaloneDlrStore` shards records into hourly `fjall` keyspaces and drops expired hourly keyspaces wholesale (`O(1)` eviction).

---

## 3. Fixed-Point `Money` (Micros) & Early/Late Split Billing

`smsg-rs` represents all monetary balances and route rates using exact fixed-point **`i64` micro-units (`Money`, 1 currency unit = `1,000,000` micros)**—eliminating IEEE-754 floating-point rounding drift across millions of fractional-cent SMS charges.

### Early / Late Billing Split (`early_percent`)

Matching Jasmin's billing model:
1. **At ingress (Step 8):** `try_charge_fast` atomically reserves the user's `early_percent` upfront share (default 100%, or e.g. 50% early / 50% late) plus decrements `submit_sm_count` by the exact number of parts (`1..N`), holding any late portion in escrow.
2. **At `submit_sm_resp` (`ESME_ROK`):** `Ledger::settle` commits the late portion idempotently keyed on `(parent_msg_id, part_no)` in `settled_bills`—guaranteeing a message part is never double-charged even if a worker crashes and JetStream redelivers it.
3. **Bounded `settled_bills` retention:** Both standalone SQLite and cluster PostgreSQL (indexed via `idx_settled_bills_created_at`, added in `v0.5.3`) run an automatic hourly batched 7-day pruner so `settled_bills` never grows unboundedly.

---

## 4. Automatic Permanent-Failure Refunds (`jookies/jasmin#603`)

When `[compat].refund_on_permanent_failure = true` (the default since `v0.5.0`), if an upstream carrier permanently rejects a message (such as `ESME_RINVDSTADR`, `ESME_RINVSRCADR`, `ESME_RSUBMITFAIL`), retries exhaust into the DLQ, or message validity expires before delivery:

- `refund_or_release_on_failure` automatically **refunds the upfront early charge**, releases any escrowed late charge, and **restores `submit_sm_count`**.
- Set `[compat].refund_on_permanent_failure = false` only if you specifically need legacy Jasmin no-refund parity.

See [SMPP Status Codes](/reference/smpp-status-codes/) for the exact list of transient-retryable vs. permanent `ESME_*` codes.

---

## 5. Cluster Credit Leasing & Crash Reaper (PostgreSQL)

Hitting PostgreSQL on every SMS would cap cluster throughput at a few thousand TPS. Instead, `ClusterLedger` keeps PostgreSQL completely **off the hot ingress path**:

1. Each `smsg` node leases a chunk of user credit (`[cluster].credit_lease_chunk`, e.g. `100.0` currency units) from PostgreSQL `user_quotas` into a `credit_leases` row and deducts locally using lock-free `AtomicI64` operations.
2. Nodes renew active leases every `lease_renew_secs` (5 s) and asynchronously replenish chunks before exhaustion.
3. **Graceful shutdown:** Unspent leased credit is returned immediately to `user_quotas` on `SIGTERM`.
4. **Hard crash (`SIGKILL`):** Peer nodes run `ClusterLedger::reap_expired_leases()` using PostgreSQL `FOR UPDATE SKIP LOCKED`, reclaiming unspent credit from expired `credit_leases` rows back into `user_quotas` after `credit_lease_ttl_secs` (60 s default)—verified to restore exact balances with zero drift in the Docker chaos suite.
