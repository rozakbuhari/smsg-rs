# smsg-rs Architecture

`smsg-rs` is a high-performance Rust SMS gateway designed as a drop-in replacement for Jasmin SMS Gateway (v0.10–v0.12), eliminating Python/Twisted single-threaded bottlenecks, RabbitMQ/Redis coordination races, and pickle-based configuration persistence.

---

## 1. Crate Topology

The workspace is structured as focused library crates assembled into the `smsg` binary:

| Crate | Responsibility |
|---|---|
| `smsg-core` | Domain types (`Group`, `User`, `SmppClientConfig`, `HttpConnector`), fixed-point `Money` (micros), `PasswordHash` (`Argon2id` + `LegacyMd5`), `AuthCache` (keyed-BLAKE3), error mapping |
| `smsg-sms` | GSM 03.38 / UCS-2 / Latin-1 encoding, SAR & UDH8 multipart splitting, MO multipart reassembly, SMPP delivery receipt parsing & ID base normalization |
| `smsg-smpp` | Zero-copy SMPP v3.4/v5.0 codec, pipelined SMPP server (`:2775`, TLS `:2776`), ESME session registry, upstream SMPP client pool |
| `smsg-router` | All 10 Jasmin filters + 6 modern native filters, compiled `CompiledTable` (radix-trie + roaring bitmap + Aho-Corasick + prefix-anchored regexes), immutable `GatewaySnapshot` in `ArcSwap` |
| `smsg-store` | Polymorphic `AnyMessageLog`, `AnyDlrStore`, `AnyLedger`, and `AnyConfigStore` spanning Standalone (`fjall` + SQLite) and Cluster (NATS JetStream + PostgreSQL) |
| `smsg-engine` | Unified 9-step MT ingress pipeline, egress workers, DLR rendezvous & HTTP/SMPP throwers, MO routing, SSRF-guarded webhook interceptors, active-active cluster HA (`ConnectorLeaseController`, `ClusterEsmeRouter`) |
| `smsg-http` | Legacy HTTP (`:1401` + `/metrics`), Jasmin REST & Modern HTTP `/v2` (`:1402`), Admin REST API (`:8991`, constant-time Bearer auth) |
| `smsg-grpc` | Tonic gRPC v2 service (`:50051`) including bidirectional `StreamSubmit` |
| `smsg-sim` | Built-in SMSC simulator, ESME/HTTP/gRPC load generators, and DLR/MO webhook sink (`smsg sim ...`) |
| `smsg` | Single-binary CLI (`run`, `sim`, `config check|export|apply`, `migrate jasmin`, `user hash-password`) |

---

## 2. The 9-Step MT Submission Pipeline

Every MT message — whether ingested via Legacy HTTP (`:1401`), REST/v2 (`:1402`), gRPC v2 (`:50051`), or SMPP Server (`:2775`) — traverses the exact same 9-step pipeline (`crates/smsg-engine/src/ingress.rs`):

```
Ingress (HTTP / REST / v2 / gRPC / SMPP)
  │
  ▼
1. Authenticate & verify `user.enabled && group.enabled`
   - Lock-free keyed-BLAKE3 `AuthCache` hit (<1 µs) with 0 ms revocation lag
     (`user.auth_epoch` + live `GatewaySnapshot` check)
   - Legacy Jasmin MD5 hashes auto-upgrade to Argon2id on first valid login
  │
  ▼
2. Normalize & encode payload (GSM 03.38 / Latin-1 / UCS-2 / raw hex)
   - Validates `dlr-url` against SSRF rules (private/loopback/link-local blocked by default)
  │
  ▼
3. Initial multipart split (SAR TLVs or UDH8, bounded by `long_content_max_parts`)
  │
  ▼
4. Enforce `MtCredential` authorizations, `CompiledValueFilters` (Jasmin `re.match`),
   and default `source_addr`
  │
  ▼
5. Per-user GCRA throughput rate limiter (`governor`), shared across all binds/requests
  │
  ▼
6. Optional MT HTTP Webhook Interceptor (`mt_interceptors` table)
   - SSRF-guarded JSON POST with configurable `timeout_ms` and `fail_open`
   - Can mutate body/coding (triggers automatic re-split), add/remove tags, lock PDU params,
     reject with custom HTTP/SMPP status, or short-circuit with `ESME_ROK`
  │
  ▼
7. Compiled route resolution (`ArcSwap<GatewaySnapshot>`)
   - Evaluates `mt_routes` in descending `order` (`0` = DefaultRoute)
   - Selects bound connector (`Default`, `Static`, `RandomRoundrobin`, `Failover`, `Weighted`)
   - Applies connector defaults & request overrides while respecting interceptor `lock_params`
  │
  ▼
8. Ledger charge reservation (`Money` fixed-point micros)
   - Lock-free hot path (`try_charge_fast`) supporting early/late split (`early_decrement_percent`)
     and `submit_sm_count` quotas
  │
  ▼
9. Durable `MessageLog::append_ingress`
   - Persists all 1..N parts atomically before returning Message ID (`UUIDv7`)
   - Automatically calls `ledger.abort_charge` if WAL/JetStream persistence fails
```

---

## 3. Compiled Lock-Free Routing (`ArcSwap`)

Configuration mutations (via Admin API, `smsg config apply`, or cluster NATS broadcasts) rebuild an immutable `GatewaySnapshot` off the hot path and swap it atomically via `ArcSwap`:

- **Zero reader locks** on the data plane; in-flight requests finish on their pinned snapshot while new requests immediately observe the new version (`smsg_snapshot_version`).
- **`CompiledTable`** compiles filter conjunctions into fast pre-indexed structures (prefix radix trie for E.164 prefixes, roaring bitmaps for `uid`/`gid`/`cid`/`tag`, and pre-compiled prefix-anchored regexes matching Jasmin's `re.match` semantics).
- **Verified lookup latency** (10,000 routes, Criterion release bench): **45.7 ns** E.164 prefix hit, **48.7 ns** user+tag hit, **82.7 ns** default fallback.
- Disabling or deleting a user or group immediately invalidates cached credentials (`auth_epoch += 1`) and actively unbinds their live SMPP Server sessions.

---

## 4. Storage Modes: Standalone vs Active-Active Cluster

All engine logic talks to four zero-cost polymorphic traits (`AnyMessageLog`, `AnyDlrStore`, `AnyLedger`, `AnyConfigStore`):

| Subsystem | Standalone Mode (`mode = "standalone"`) | Cluster Mode (`mode = "cluster"`) |
|---|---|---|
| **Message Queue / WAL** | Rotating `fjall` LSM WAL (`data_dir/wal`, `PersistMode::SyncData`) partitioned by `(cid, priority)` | NATS JetStream `WorkQueue` stream `SMSG_MT` (`smsg.mt.>`) + dead-letter stream `SMSG_DLQ` (`smsg.dlq.>`) |
| **DLR Correlation** | Hourly-sharded `fjall` keyspaces (`data_dir/dlr`) with automatic hourly drop eviction | NATS JetStream KV `SMSG_DLR` (72 h TTL) + `SMSG_DLR_PENDING` (24 h TTL) using atomic CAS transitions |
| **Billing Ledger** | Lock-free in-memory atomics + periodic SQLite checkpoints + WAL crash replay | PostgreSQL (`user_quotas`, `credit_leases`, `settled_bills`) with per-node leased credit chunks (`credit_lease_chunk`) and expired-lease reaper |
| **Configuration Store** | Embedded SQLite WAL (`data_dir/config.db`) | PostgreSQL (`groups`, `users`, `smpp_connectors`, `http_connectors`, `filters`, `mt_routes`, `mo_routes`, `mt_interceptors`, `mo_interceptors`, `cluster_meta`) + NATS broadcast on `smsg.cluster.config.changed` |
| **SMSC Binds** | Direct local `ConnectorManager` per configured `binds` | `ConnectorLeaseController` over NATS JetStream KV (`SMSG_LEASES`, `SMSG_NODES`) with fair slot balancing and proactive self-fencing |
| **Cross-Node ESME Delivery** | Local `SmppServerRegistry` | `ClusterEsmeRouter` via NATS JetStream stream `SMSG_ESME_DELIVER` so DLRs and MOs reach ESMEs bound to any gateway node |

---

## 5. DLR Rendezvous & Fenced HA Leasing

### Out-of-Order DLR Rendezvous
Carriers frequently deliver a `deliver_sm` receipt *before* returning `submit_sm_resp` (especially over multi-bind or high-throughput links). Both `StandaloneDlrStore` and `ClusterDlrStore` implement an atomic 3-state rendezvous (`EarlyReceipts` / `Registered` / `Dispatched`) keyed on `(cid, canonical_smsc_id)`:
- If `deliver_sm` arrives first, the receipt is buffered under `EarlyReceipts` (up to 8 receipts per key).
- When `submit_sm_resp` registers the `DlrOrigin`, any buffered early receipts are returned and dispatched immediately.
- Once a final receipt is matched, the key transitions atomically to `Dispatched`, preventing duplicate delivery.

### Fenced Active-Active Connector Leasing
Many carriers enforce strict bind limits (often `binds = 1`, returning `ESME_RALYBND` if two nodes bind simultaneously). `ConnectorLeaseController` coordinates bind slots via NATS JetStream KV (`SMSG_LEASES`, `SMSG_NODES`):
1. Each configured connector with `N` binds exposes slots `0..N-1`.
2. Active nodes heartbeat to `SMSG_NODES` and compute a deterministic fair share (`floor(N / active_nodes)` plus remainder).
3. On graceful scale-out or rolling deploy, surplus slots **unbind from the SMSC first**, then CAS-delete their lease key so a peer acquires the slot in **~80–120 ms** with **0 `ESME_RALYBND`**.
4. On network partition or NATS stall, every node tracks `last_renewed` and **self-fences** (unbinds locally) at `self_fence_secs` (default `10 s`), strictly before `lease_ttl_secs` (default `15 s`), guaranteeing single-owner binds even under split-brain.

---

## 6. Jasmin Bugs Eliminated by Design

Every regression below is covered by automated integration tests in `crates/smsg-engine/tests/jasmin_bug_regressions_and_crash.rs`:

1. **DLR arrives before `submit_sm_resp` (lost receipts)**: Solved by the atomic `EarlyReceipts` ↔ `Registered` rendezvous in `DlrStore` (tested with `dlr_before_resp_prob = 1.0`, 0 lost / 0 duplicate).
2. **Multipart MO corruption & sender cross-talk**: `MoReassembler` keys segments on `(cid, source_addr, destination_addr, ref_num)` with TTL eviction and out-of-order reassembly.
3. **Duplicate DLR delivery under multi-worker races**: Single-owner atomic CAS transition to `Dispatched` eliminates duplicate webhook/ESME DLRs.
4. **Quota drift / negative balances on crash**: Fixed-point `Money` (micros) + WAL early-charge replay (standalone) and PostgreSQL leased chunks with idempotent `settled_bills` + expired-lease reaping (cluster).
5. **>255 concurrent multipart MT reference collisions**: 16-bit SAR reference counter (`AtomicU16`) and per-segment correlation avoid 8-bit reference wrap collisions.
6. **Sub-1 msg/s throttling & multi-day validity/DLR retention**: Nanosecond-resolution GCRA (`governor`) handles fractional TPS (e.g. `0.2 msg/s`), and hourly keyspaces / 72 h KV TTL handle multi-day receipts cleanly.
7. **Failover MO routing, HTTP 404 non-retry, and DLR connector attribution**: Failover routes skip failed targets cleanly, permanent 4xx webhook errors stop retry loops, and HTTP DLR callbacks include the exact originating `connector` ID.
8. **Arbitrary code execution via pickle & `EvalPyFilter`**: `smsg-rs` never deserializes Python `pickle` files and replaces in-process `EvalPyFilter` / Python interceptors with SSRF-guarded HTTP webhook interceptors.
