# Capability Map: `smsg-rs` Wave 1 + Wave 2 Hardening

- **Initiative:** Remediate Wave 1 (Immediate Availability & Security Blockers) and Wave 2 (Financial & Cluster HA Integrity) findings from the `v0.6.0` (`3bc027f`) bug bash audit.
- **Status:** Approved
- **Branch:** `fix/bug-bash-wave1-wave2`

## Modules

| Module id | Responsibility | Audit Findings | Depends on | Spec |
|---|---|---|---|---|
| `auth-and-codec-hardening` | Non-blocking/bounded SMPP server & client writes + registry failover timeout; O(N²) DoS bounds in SMPP TLV decoder & DLR base conversion (server + WASM); `AuthCache` lockout ordering, Argon2id stampede guard, bounded failure tracker, IPv6 `/64` + IPv4-mapped normalization, SMPP failure tracking | `C1`, `H1`, `H2`, `H3` | — | [SPEC-auth-and-codec-hardening.md](SPEC-auth-and-codec-hardening.md) *(done: `v0.6.1`)* |
| `ingress-lifecycle-and-ci` | `/secure/sendbatch` memory-amplification cap & tracked teardown; byte-safe trusted-proxy `X-Forwarded-For` parsing (`smsg-http`, `smsg-grpc`); HTTP/gRPC header/idle/connection/stream caps & bounded graceful shutdown drain; OTLP tracing reactor fix; GitHub Actions `release.yml` injection & permissions hardening | `C2`, `H6`, `H7`, `H8`, `H13` | `auth-and-codec-hardening` | [SPEC-ingress-lifecycle-and-ci.md](SPEC-ingress-lifecycle-and-ci.md) *(done: `v0.6.2`)* |
| `standalone-storage-durability` | `StandaloneLedger` atomic quota/settled checkpointing, journaled refunds/aborts, and `escrowed_micros` persistence/recovery; `StandaloneMessageLog` generation-fenced `settle_egress` & safe retry promotion; `StandaloneDlrStore` eviction/keyspace lock safety | `C4`, `C5`, `H21`, `H22` | — | [SPEC-standalone-storage-durability.md](SPEC-standalone-storage-durability.md) *(done: `v0.6.3`)* |
| `billing-and-cluster-ledger` | `ClusterLedger` unflushed-spend reconciliation on lease delete/reap & negative refund handling, PostgreSQL lock-order deadlock fixes, `credit_leases(uid)` index, `AdjustSmsCount` peer-lease handling; DLQ replay re-charge default + opt-in complimentary flag across standalone & cluster | `C3`, `H16`, `H23` | `standalone-storage-durability` | [SPEC-billing-and-cluster-ledger.md](SPEC-billing-and-cluster-ledger.md) *(done: `v0.6.4`)* |
| `cluster-ha-and-delivery` | `ConnectorLeaseController` lock-free parallel self-fencing, `WrongLastRevision` ownership check, and `self_fence_secs < lease_ttl_secs` validation; `ClusterMessageLog` bounded prefetch, multipart `expanded` cleanup, and accurate retry counting; `ClusterEsmeRouter` durable delivery (`max_deliver`, consumer eviction, post-register `notify_bind`); atomic `ClusterConfigStore` version bumps & safe reload tracking | `C6`, `C7`, `C8`, `H24`, `H25` | `auth-and-codec-hardening`, `billing-and-cluster-ledger` | `SPEC-cluster-ha-and-delivery.md` *(pending)* |

## Build Order

`auth-and-codec-hardening` → `ingress-lifecycle-and-ci` → `standalone-storage-durability` → `billing-and-cluster-ledger` → `cluster-ha-and-delivery`

## Out of Scope (Deferred Follow-Up)

- **Wave 3 (Control-Plane Safety, Routing & Protocol Correctness):** `H4`, `H5`, `H9`, `H10`, `H11`, `H12`, `H14`, `H15`, `H17`, `H18`, `H19`, `H20`, `H26`
- **Wave 4 (Medium/Low Hardening & Infra Polish):** `M1`–`M32`, `L1`–`L7` (including pre-confirmed future directions: `M7` gRPC omitted `coding` GSM-7/UCS-2 auto-detection, `M6` keeping `expose_metrics = true` for v0.6.x compat with startup warning + Helm/Docker hardening, and `M9` refusing `insecure_dev_admin` on non-loopback binds).
