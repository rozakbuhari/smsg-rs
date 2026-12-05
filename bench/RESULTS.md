# smsg-rs Milestone 1 — Verification & Benchmark Results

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
