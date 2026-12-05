# smsg-rs Verification & Benchmark Results (Milestones 1–2)

# Milestone 1 — Standalone Engine

**Date:** 2026-12-05
**Host:** `MSI-UBUNTU` — Intel Core i7-14700K (28 logical CPUs), Ubuntu 26.04.1 LTS (`Linux 7.0.0-44-generic x86_64`), NVMe SSD
**Toolchain:** `rustc 1.100.1 (20ddd0171 2026-11-25)`, Edition 2024, `--release` (`lto = "thin"`, `codegen-units = 1`, `opt-level = 3`)

---

## 1. Automated Quality, Policy & Test Suite

| Check | Command | Result |
|---|---|---|
| Formatting | `cargo fmt --all --check` | **PASS** (0 diffs) |
| Lints | `cargo clippy --workspace --all-targets -- -D warnings` | **PASS** (0 warnings) |
| License & Advisory Audit | `cargo deny check` | **PASS** (`advisories ok, bans ok, licenses ok, sources ok`; zero GPL/AGPL/MPL) |
| Full Workspace Test Suite | `cargo nextest run --workspace` | **PASS — 125/125 passed across 20 binaries, 0 skipped** (30.4 s) |

### SMPP Server Line Coverage Gate (`cargo llvm-cov` LCOV, Target `>= 92%`)

| File (`crates/smsg-smpp/src/`) | Lines Covered | Coverage |
|---|---:|---:|
| `session/server/mod.rs` | 146 / 149 | **97.99%** |
| `session/server/registry.rs` | 150 / 157 | **95.54%** |
| `session/server/stats.rs` | 115 / 116 | **99.14%** |
| `session/server/session.rs` | 634 / 697 | **90.96%** |
| **Total `session/server/*`** | **1,045 / 1,119** | **93.39%** (**PASS**) |

---

## 2. Nightly Fuzzing (`cargo +nightly fuzz`, 60s Each)

| Fuzz Target (`crates/smsg-smpp/fuzz`) | Executions | Exec/s | Peak RSS | Crashes / OOMs |
|---|---:|---:|---:|---:|
| `decode_pdu` | 7,707,695 | 126,355 | 332 MB | **0** |
| `decode_then_encode_roundtrip` | 4,678,920 | 76,703 | 378 MB | **0** |
| `fuzz_smpp_server_session` (stateful session) | 536,262 | 8,791 | 348 MB | **0** |
| **Total** | **12,922,877** | — | — | **0** |

---

## 3. Criterion Micro-Benchmarks

| Benchmark | Target Gate | Measured Result | Verdict |
|---|---|---|---|
| `smsg-router`: 10,000 routes (`resolve_e164_prefix_hit`) | `< 1.0 µs` | **45.7 ns** | **PASS (21.9× faster)** |
| `smsg-router`: 10,000 routes (`resolve_user_tag_hit`) | `< 1.0 µs` | **48.7 ns** | **PASS (20.5× faster)** |
| `smsg-router`: 10,000 routes (`resolve_default_fallback`) | `< 1.0 µs` | **82.7 ns** | **PASS (12.1× faster)** |
| `smsg-store`: `wal_append_ingress_syncdata/256` (`PersistMode::SyncData` ON) | `>= 150,000/s` | **658,610 envelopes/s** | **PASS (4.4× above gate)** |
| `smsg-store`: `dlr_sharded_out_of_order` (receipt before resp) | `>= 200,000/s` | **270,770 correlations/s** | **PASS (1.35× above gate)** |

---

## 4. Pinned 8-vCPU End-to-End Release Benchmarks (`SyncData` Fsync ON)

Gateway strictly pinned to 8 logical CPUs (`taskset -c 0-7 ./target/release/smsg run -c bench/smsg.bench.toml`); SMSC simulator (`--latency-ms 20 --window 512`) pinned to `8-15`; load generators pinned to `16-27`.

| Benchmark Gate | Target | Measured Result | Verdict |
|---|---|---|---|
| **Gate 1 — SMPP Steady-State Ingest → Durable WAL → 8-Bind SMSC Egress** (30s, 8 binds × 64 window) | `>= 100,000 msg/s`, `p99 < 5 ms`, `RSS < 1.0 GB` | **119,870 msg/s** (3,596,833 ingested / 3,596,798 egressed, 0 errors), **p50 0.51 ms / p95 0.95 ms / p99 3.35 ms**, **420 MiB RSS**, `pending=0`, `active_wal_segments=1` | **PASS** |
| **Gate 1B — SMPP Peak Uncapped Ingest Burst** (30s, 8 binds × 256 window, `--rate 0`) | Informational ceiling | **262,151 msg/s** (7,867,046 messages, 0 errors) | **INFO** |
| **Gate 2 — HTTP `/send` → Durable WAL → Egress** (30s, `oha -c 128`) | `>= 50,000 RPS`, `p99 < 10 ms` | **191,327 RPS** (5,740,592 requests), **p50 0.49 ms / p95 1.57 ms / p99 2.64 ms / p99.9 5.79 ms** | **PASS (3.8× above gate)** |


---
---

# smsg-rs Milestone 2 — Active-Active Cluster, gRPC v2 & HA Failover Results

**Date:** 2026-12-05 · same host and toolchain as Milestone 1 · Docker `29.10.1` (`nats:2.11-alpine -js`, `postgres:17-alpine`)

## 5. Automated Quality, Policy & Test Suite

| Check | Result |
|---|---|
| `cargo fmt --all --check` | **PASS** |
| `cargo clippy --workspace --all-targets -- -D warnings` | **PASS** (0 warnings) |
| `cargo deny check` | **PASS** (`advisories ok, bans ok, licenses ok, sources ok`; `async-nats` built with `ring` only, no `curve25519-dalek`) |
| `cargo nextest run --workspace` | **PASS — 134/134 across 23 binaries, 0 skipped**, run twice back-to-back (≈62 s each, including 10 real Docker NATS/Postgres containers started in parallel) |

## 6. Real Docker Multi-Node Cluster HA & Chaos Suite (`crates/smsg-engine/tests/cluster_ha_and_chaos.rs`)

Each test starts its own `nats:2.11-alpine -js` and `postgres:17-alpine` containers and two or more `GatewayEngine::open_cluster` nodes, then removes them all (0 leftover containers).

| Scenario | Measured |
|---|---|
| Config change on node-1 → compiled snapshot on node-2 (PostgreSQL + NATS `smsg.cluster.config.changed`) | **4–6 ms** |
| Disable a user (`auth_epoch += 1`) on node-1 → node-2 rejects it (keyed-BLAKE3 auth cache) | **18 ms** |
| Strict single-bind SMSC (`max_binds = 1`), graceful rolling deploy of the active node | standby takes over the bind in **13 ms** (post-M3 persistent pull stream; previously 78–115 ms), +20 MTs delivered in **97 ms**, **`ESME_RALYBND` = 0** |
| Hard crash (engine dropped, no unbind) | self-fence + lease TTL takeover in **≈4.0 s** (`lease_ttl_secs = 3`), PostgreSQL credit-lease reaper restores balance to exactly **15.0** in ≈4.4 s |
| Cross-node DLR rendezvous (50 % of receipts arrive *before* `submit_sm_resp`, on the other node) + MO return routing to an ESME bound on the other node | **30/30 `DELIVRD` + 1/1 MO** |
| 8-bind connector, node-2 joins then leaves | **8+0 → 4+4 in 936 ms** on join (surplus slots unbound before their lease key is CAS-deleted), **4+4 → 8+0 in 54 ms** on leave, `ESME_RALYBND` = 0, never more than 8 binds |

## 7. Release Benchmark A — gRPC v2 `StreamSubmit`, Standalone, Pinned 8 vCPU (`SyncData` fsync ON)

Gateway `taskset -c 0-7`, SMSC simulator `8-15` (`--latency-ms 20 --window 512`, 8 binds), `smsg sim grpc` load `16-27`, 30 s each.

| Profile | Accepted (durable) | Errors | Throughput | p50 / p95 / p99 | RSS at end |
|---|---:|---:|---:|---|---:|
| **Steady state** — 8 streams × 32 in flight | 7,617,696 | 15,355 (0.20 %) | **253,884 msg/s** | **0.82 / 2.15 / 3.57 ms** | 4,845 MiB |
| **Peak** — 16 streams × 128 in flight | 7,841,672 | 19,556 (0.25 %) | **261,331 msg/s** | 7.72 / 11.56 / 14.90 ms | 5,850 MiB |

Gate (`≥ 150,000 msg/s`, `p99 < 5 ms`): **PASS** on the steady-state profile.

> [!NOTE]
> gRPC ingress outruns the 8-bind SMSC egress, so the WAL backlog grows during these runs (`smsg_wal_pending_messages` 3.2–4.2 M at the end, 103–126 active segments). The RSS figures are that backlog's in-memory index and the `fjall` memtables. They are not steady-state memory; Milestone 1 Gate 1 (ingress ≈ egress) ran at 420 MiB. Errors are server-side admission rejections under overload, returned per message in the stream.

## 8. Release Benchmark B — 2-Node Active-Active Cluster (NATS JetStream R1 + PostgreSQL)

node-1 `taskset -c 0-3`, node-2 `4-7` (8 gateway vCPUs in total), SMSC simulator `8-15` (`--latency-ms 20`), one gRPC load generator per node (`16-21`, `22-27`, 8 streams × 64 in flight each), 30 s. NATS and Postgres ran as single Docker containers on the same host.

| Metric | node-1 | node-2 | **Cluster** |
|---|---:|---:|---:|
| SMSC bind slots leased (fair split) | 4 | 4 | **8** |
| gRPC accepted (durably published to JetStream `SMSG_MT`) | 3,518,191 | 3,560,544 | **7,078,735** |
| Ingress throughput | 117,263 msg/s | 118,674 msg/s | **235,937 msg/s** |
| Ingress latency p50 / p95 / p99 | 4.30 / 7.69 / 10.81 ms | 4.26 / 7.58 / 10.73 ms | — |
| Errors (admission rejections) | 5,588 | 5,568 | 0.16 % |
| RSS | 165 MiB | 165 MiB | — |
| Egress drain after load (10 s, no ingress) | 16,281 msg/s | 16,260 msg/s | **32,542 msg/s** |

Mid-load CPU: NATS container ≈250 %, each node ≈140 % (of 400 %), PostgreSQL ≈0 % (not on the hot path).

> [!TIP]
> **Milestone 3 Cluster Egress Optimization (Resolved):** Replacing per-call JetStream `fetch()` (which incurred 60 ms/iteration of empty-priority 408 timeouts across priorities 3, 2, 1) with persistent per-partition pull streams, non-blocking `try_recv()` draining, zero-lost-wakeup `ArrivalSignal`, a dedicated egress NATS connection, and 64-way cache-line-aligned in-flight sharding raised cluster egress by **4.5×–6.1×**:

### 8b. Post-Optimization Cluster Egress & Simultaneous Ingress/Egress (Milestone 3)

Same 2-node cluster (`node-1` CPUs `0-3`, `node-2` CPUs `4-7`, 8 SMSC binds split `4 + 4`, `8 × 64` gRPC streams/node, single Docker `nats:2.11-alpine` R1 + Postgres):

| Scenario | Combined Ingress | Active Egress During Load | Post-Load Egress Drain | Node CPU (Drain, of 400 %) | NATS CPU (Load / Drain) | RSS (n1 / n2) |
|---|---:|---:|---:|---:|---:|---:|
| **Before (M2 baseline, 20 ms SMSC)** | 235,937 msg/s | ~16,000 msg/s | 32,542 msg/s | idle | 250 % / 24 % | 165 / 165 MiB |
| **After — 1 ms SMSC (30 s)** | **150,746 msg/s** (p50 6.7 / p99 13.2 ms) | **69,707 msg/s** | **144,887 msg/s** avg (**149,543 peak**, **4.5×**) | 95 % / 93 % | 265 % / **195 %** | 150 / 147 MiB |
| **After — 20 ms SMSC (20 s)** | **133,129 msg/s** (p50 6.7 / p99 12.8 ms) | **98,795 msg/s** (**6.1×**) | **145,691 msg/s** steady (**155,731 peak**, **4.8×**; 2,663,565 / 2,663,565 = 100 % delivered) | 1 % once empty | 254 % / — | 148 / 165 MiB |
| **After — 0 ms SMSC (15 s)** | **121,033 msg/s** (p50 8.3 / p99 14.2 ms) | **120,954 msg/s** (**100.0 % real-time parity**, 1,816,253 / 1,816,253 delivered, 0 backlog) | 0 backlog | 0 % idle | 239 % / 0.3 % | 144 / 144 MiB |

`smsg` is no longer the cluster egress bottleneck: during **145k–155k msg/s** pure drain (~300k JetStream pull + ACK ops/s), each `smsg` node uses only ~24 % of its 4 vCPUs while the single Docker NATS FileStore container saturates at ~195–265 % CPU. On idle, both nodes drop to 0 % CPU with `num_ack_pending = 0` and `num_redelivered = 0`.

---

## 9. 3-Node NATS JetStream R3 Raft Cluster Benchmark & Live Broker Failover (v0.2.0)

Same 2 pinned `smsg` release nodes (`node-1` CPUs `0-3`, `node-2` CPUs `4-7`, 8 SMSC binds split `4 + 4`, `8 × 64` gRPC streams/node) backed by a **real 3-node NATS 2.11 JetStream Raft cluster (`stream_replicas = 3`, FileStore `/data` on all 3 brokers)** + PostgreSQL 17:

| Scenario | Combined R3 Ingress | Combined Active R3 Egress | Parity / Backlog | Ingress p50 / p99 | Node CPU (of 400 %) | RSS (n1 / n2) |
|---|---:|---:|---|---|---:|---:|
| **R3 Simultaneous (1 ms SMSC, 20 s)** | **53,985 msg/s** (`1,080,762` ok, **0 err**) | **53,957 msg/s** (`1,080,762` delivered) | **100.0 % parity**, `0` backlog (`0` ack_pending) | 18.7 / 24.1 ms | 118 % / 118 % (0 % idle) | 123 / 48 MiB |
| **R3 Simultaneous (0 ms SMSC, 15 s)** | **49,555 msg/s** (`744,398` ok, **0 err**) | **49,524 msg/s** (`744,398` delivered) | **100.0 % parity**, `0` backlog | 20.2 / 28.2 ms | 119 % / 117 % | 48 / 46 MiB |
| **Live Meta-Leader Kill (`docker stop -t 0 nats-r3-3` mid-load)** | **1,545,443 ok / 1,545,507 sent** (**99.996 %** success; `node-2` 0 err, `node-1` 64 transient in-flight err) | Raft re-elected `nats-r3-1` (`2/3` quorum), all 8 SMSC slot leases preserved in `KV_SMSG_LEASES` | Zero downtime across quorum failover | 0.75 / 2.89 ms (steady) | — | — |

Mid-load broker CPU on R3: NATS leader `397–462 %`, followers `172–251 %` (Raft quorum + FileStore fsyncs), PostgreSQL `0.08 %` (off the hot path), while each `smsg` node stays under 30 % of its 4 vCPUs and 46–123 MiB RSS.
