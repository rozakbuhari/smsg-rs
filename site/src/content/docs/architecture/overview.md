---
title: Architecture Overview
description: High-level architecture of smsg-rs v0.5.3 covering system topology, the 10 workspace crates, the unified 9-step MT submission pipeline, and Standalone vs. Active-Active Cluster storage modes.
---

`smsg-rs` compiles into a **single static Rust binary** built on Tokio's work-stealing async runtime and lock-free per-bind actors—replacing multi-process Python/Twisted SMS gateways, RabbitMQ/Redis coordination races, and `pickle` state stores with strictly typed Rust schemas.

## System Topology

```mermaid
flowchart LR
    subgraph Clients["Client Ingress"]
        HTTP["Legacy HTTP :1401\n/send /rate /balance /ping /metrics"]
        REST["REST & v2 HTTP :1402\n/secure/* & /v2/messages"]
        GRPC["gRPC v2 :50051\nUnary / Batch / StreamSubmit"]
        SMPP["SMPP v3.4/v5.0 :2775\n(Optional TLS :2776)"]
    end

    subgraph Engine["smsg Node (Stateless Ingress + Fenced Egress)"]
        PIPE["9-Step MT Pipeline\nAuthCache -> Encode/Split -> GCRA -> Webhook -> Compiled Router -> Ledger"]
        HA["ConnectorLeaseController\nFenced KV Slot Leases & Auto-Rebalance"]
        DLR["DLR & MO Engine\nRace-Free Rendezvous + Any-Order MO Reassembly"]
    end

    subgraph Storage["Pluggable Storage Backbone"]
        SA["Standalone Mode\nfjall Rotating WAL + SQLite"]
        CL["Cluster Mode\nNATS JetStream + PostgreSQL"]
    end

    subgraph Upstream["Upstream & Callbacks"]
        SMSC["Multi-Bind SMPP SMSCs"]
        WH["HTTP DLR / MO Webhooks\n(SSRF-Guarded, HMAC-SHA256)"]
    end

    HTTP & REST & GRPC & SMPP --> PIPE
    PIPE --> SA & CL
    SA & CL --> HA --> SMSC --> DLR
    DLR --> WH & SMPP
```

---

## 10-Crate Workspace Layout

All workspace crates are internal to the repository (`smsg-rs` is distributed as static binaries, container images, and Helm charts rather than `crates.io` libraries):

| Crate | Responsibility |
|---|---|
| `smsg-core` | Domain types (`Group`, `User`, `SmppClientConfig`, `HttpConnector`), fixed-point `Money` (micros), `PasswordHash` (`Argon2id` + `LegacyMd5`), keyed-BLAKE3 `AuthCache`, error/status mapping |
| `smsg-sms` | Clean-room 3GPP TS 23.038 GSM-7 (incl. Turkish/Spanish/Portuguese NLI shift tables), UCS-2, and Latin-1 codecs, escape/surrogate-safe SAR & UDH8 splitting, MO reassembly, DLR parsing & ID base normalization |
| `smsg-smpp` | Zero-copy lenient SMPP v3.4/v5.0 codec (excl. cell `broadcast_sm*`), pipelined SMPP server (`:2775`, TLS `:2776`), ESME registry, multi-bind upstream client pool, hot-reloadable `rustls` TLS |
| `smsg-router` | All 10 Jasmin + 7 native filters (incl. `PrefixList`, `QuotaThreshold`, `Tlv`), compiled `CompiledTable` (E.164 radix trie + `RoaringBitmap` + `RegexSet`), immutable `GatewaySnapshot` in `ArcSwap` |
| `smsg-store` | Polymorphic `AnyMessageLog`, `AnyDlrStore`, `AnyLedger`, `AnyConfigStore`, and `AnyCdrStore` spanning Standalone (`fjall` + SQLite) and Cluster (NATS JetStream + PostgreSQL) |
| `smsg-engine` | Unified 9-step MT pipeline, egress workers, race-free DLR rendezvous, MO routing, SSRF-guarded webhook interceptors, opt-in CDR pipeline, fenced cluster HA (`ConnectorLeaseController`, `ClusterEsmeRouter`) |
| `smsg-http` | Legacy HTTP (`:1401` + `/ping`, `/readyz`, `/metrics`), Jasmin REST & Modern HTTP `/v2` (`:1402`), Admin REST API (`:8991`, constant-time Bearer auth, CORS), embedded `/ui` dashboard, hot-reloadable TLS |
| `smsg-grpc` | `tonic` gRPC v2 service (`:50051`) built from `proto/smsg/v2/gateway.proto` via `protox` (no external `protoc` required), optional hot-reloadable TLS |
| `smsg-sim` | High-speed in-tree SMPP SMSC simulator, ESME/HTTP/gRPC load generators, browser load-test UI, and DLR/MO webhook sink (`smsg sim ...`) |
| `smsg` | Unified CLI (`run`, `sim`, `config`, `migrate`, `user`, `ctl`) + standalone `smsgctl` binary |

---

## The Unified 9-Step MT Submission Pipeline

Every MT message—whether submitted via Legacy HTTP (`:1401`), REST/v2 (`:1402`), gRPC v2 (`:50051`), or SMPP Server (`:2775`/`:2776`)—traverses the exact same pipeline (`crates/smsg-engine/src/ingress.rs`):

1. **Authenticate & check status:** Lock-free keyed-BLAKE3 `AuthCache` hit (`< 1 µs`) with `0 ms` epoch-based revocation (`user.auth_epoch` + `user.enabled && group.enabled`). Legacy Jasmin MD5 hashes transparently upgrade to Argon2id on first valid login.
2. **Normalize & encode payload:** Encodes GSM-7 / Latin-1 / UCS-2 / raw hex, validates `data_coding`, and checks `dlr-url` against the SSRF policy.
3. **Initial multipart split:** Splits long content via SAR TLVs (`0x020C..0x020F`) or 8-bit UDH headers, bounded by `long_content_max_parts`, without splitting GSM-7 `0x1B` escape pairs or UTF-16 surrogate pairs.
4. **Enforce credentials & defaults:** Applies `MtCredential` authorizations (`http_send`, `http_bulk`, `http_long_content`, etc.), `CompiledValueFilters` (`re.match`), and default `source_addr`.
5. **Per-user GCRA rate limiter:** Lock-free nanosecond-resolution GCRA (`governor`) shared across all connections/binds, handling sub-1 msg/s fractional rates (e.g. `0.2 msg/s`) and configurable burst.
6. **Optional MT HTTP Webhook Interceptor:** SSRF-guarded JSON POST carrying live `user_quotas` and `parts_count`. Can mutate text/coding (triggering automatic re-split), add/remove tags, lock PDU parameters, or reject with custom HTTP/SMPP status codes.
7. **Compiled lock-free route resolution:** Evaluates `ArcSwap<GatewaySnapshot>` in descending `order` with live quotas (`QuotaThreshold`), selects a bound connector (`Default`, `Static`, `RandomRoundrobin`, `Failover`, `Weighted`), and applies connector defaults or `auto_detect_ton_npi`.
8. **Ledger charge reservation:** Lock-free fixed-point `Money` (micros) reservation (`try_charge_fast`) supporting early/late split billing and `submit_sm_count` quotas.
9. **Atomic durable persistence (`MessageLog::append_ingress`):** Commits all `1..N` parts atomically to the WAL or JetStream `SMSG_MT` before returning the UUIDv7 Message ID. Automatically calls `ledger.abort_charge` if persistence fails.

---

## Standalone Mode vs. Cluster Mode

All engine subsystems talk to four zero-cost polymorphic traits (`AnyMessageLog`, `AnyDlrStore`, `AnyLedger`, `AnyConfigStore`):

| Subsystem | Standalone (`mode = "standalone"`) | Cluster (`mode = "cluster"`) |
|---|---|---|
| **Message Queue / WAL** | Rotating `fjall` LSM WAL (`PersistMode::SyncData`) partitioned by `(cid, priority)` | NATS JetStream `WorkQueue` `SMSG_MT` + `SMSG_DLQ` |
| **DLR Correlation** | Hourly-sharded `fjall` keyspaces with automatic hourly drop eviction | JetStream KV `SMSG_DLR` (72 h TTL) + `SMSG_DLR_PENDING` (24 h TTL) |
| **Billing Ledger** | Lock-free in-memory atomics + SQLite checkpoints + WAL replay | PostgreSQL (`user_quotas`, `credit_leases`, `settled_bills`) with leased chunks & crash reaper |
| **Configuration Store** | Embedded SQLite WAL (`data_dir/config.db`) | PostgreSQL + NATS `smsg.cluster.config.changed` broadcast (`4–6 ms` propagation) |
| **SMSC Binds** | Local `ConnectorManager` per configured `binds` | `ConnectorLeaseController` over JetStream KV (`SMSG_LEASES`, `SMSG_NODES`) with self-fencing |
| **Cross-Node ESME Return** | Local `SmppServerRegistry` | `ClusterEsmeRouter` via JetStream `SMSG_ESME_DELIVER` |
| **Opt-In CDR (`[cdr]`)** | SQLite `submit_log` + optional JSONL | PostgreSQL `submit_log` + NATS `smsg.cdr.*` + optional JSONL |

## Deep Dives

- [Compiled Lock-Free Routing Engine](/architecture/routing-engine/)
- [Active-Active Cluster HA & Fenced Leasing](/architecture/active-active-ha/)
- [DLR Rendezvous & Fixed-Point Billing](/architecture/dlr-and-billing/)
