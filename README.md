# smsg-rs

[![CI](https://github.com/rozakbuhari/smsg-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/rozakbuhari/smsg-rs/actions/workflows/ci.yml)
[![Nightly Fuzz](https://github.com/rozakbuhari/smsg-rs/actions/workflows/fuzz.yml/badge.svg)](https://github.com/rozakbuhari/smsg-rs/actions/workflows/fuzz.yml)
[![Release](https://img.shields.io/github/v/tag/rozakbuhari/smsg-rs?label=release)](https://github.com/rozakbuhari/smsg-rs/tags)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![Rust](https://img.shields.io/badge/rust-1.100%2B%20(edition%202024)-orange.svg)](rust-toolchain.toml)

**High-throughput, carrier-grade SMS gateway in Rust** — built as a client-level drop-in replacement for [Jasmin SMS Gateway](https://github.com/jookies/jasmin) with modern multi-core performance, horizontal active-active scaling, fenced High Availability, an OpenAPI 3.1 REST `/v2` API, and a frozen gRPC v2 streaming API.

**Docs & Interactive Tools:** [smsg-rs.dev](https://smsg-rs.dev) · [WASM SMS & SMPP Tools](https://smsg-rs.dev/tools/) · [OpenAPI 3.1 Playground](https://smsg-rs.dev/reference/api-playground/) · [gRPC v2 Reference](https://smsg-rs.dev/reference/grpc-v2/) · [Benchmarks](https://smsg-rs.dev/benchmarks/)

> **Non-Affiliation Notice:** `smsg-rs` is an independent clean-room Rust implementation inspired by Jasmin SMS Gateway (Apache-2.0). It is not affiliated with or endorsed by Jookies LTD. See [NOTICE](NOTICE).

---

## Table of Contents

- [Why smsg-rs?](#why-smsg-rs)
- [Architecture](#architecture)
- [Features](#features)
- [Benchmarks](#benchmarks)
- [Quick Start](#quick-start)
  - [Prebuilt Binaries & Container Images](#prebuilt-binaries--container-images)
  - [Standalone Mode (Build from Source)](#standalone-mode-build-from-source)
  - [Active-Active Cluster (Docker Compose)](#active-active-cluster-docker-compose)
  - [Kubernetes (Helm)](#kubernetes-helm)
  - [Built-in Simulators & Load Generators](#built-in-simulators--load-generators)
- [API Examples](#api-examples)
- [Migrating from Jasmin](#migrating-from-jasmin)
- [Workspace Layout](#workspace-layout)
- [Documentation](#documentation)
- [Development & Testing](#development--testing)
- [Security](#security)
- [Contributing](#contributing)
- [License](#license)

---

## Why smsg-rs?

| Area | Jasmin (Python 0.12) | `smsg-rs` |
|---|---|---|
| **Runtime & Topology** | 7 processes (`jasmind`, `dlrlookupd`, `dlrd`, `deliversmd`, `interceptord`, `restapi`, `celery`) + RabbitMQ + Redis | **One static binary** (Tokio work-stealing + lock-free per-bind actors) |
| **Deployment Modes** | Always requires RabbitMQ + Redis | **Standalone**: zero external deps (`fjall` WAL + SQLite). **Cluster**: NATS JetStream + PostgreSQL |
| **Serialization & Safety** | `pickle` across queues, Redis, and config stores (RCE risk) | Versioned, evolvable `prost` wire framing (`SMGW\x01`, `SMMT\x01`, `X-Smsg-Schema-Version: 1`) + `sqlx::migrate!` (zero code-executing deserialization) |
| **Routing Engine** | Sequential `O(N)` Python `re` scanning | Lock-free compiled snapshot (`ArcSwap`): E.164 digit trie + `RegexSet` + `RoaringBitmap` (< 0.5 µs) |
| **Throughput** | ~1.5k–5k msg/s per node | **120k msg/s** sustained 0-backlog parity (up to **254k msg/s** durable WAL ingest burst) per 8-vCPU node |
| **High Availability** | Single-node state; SMPP client connector is a SPOF | Stateless active-active ingress, fenced KV leases, dynamic bind rebalancing, zero-`ESME_RALYBND` rolling deploys |
| **Rate Limiting** | Inter-arrival delta with zero burst | Lock-free GCRA (`governor`) with configurable burst + AIMD congestion backoff |

---

## Architecture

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
        WH["HTTP DLR / MO Webhooks\n(SSRF-Guarded, ACK/Jasmin)"]
    end

    HTTP --> PIPE
    REST --> PIPE
    GRPC --> PIPE
    SMPP --> PIPE
    PIPE --> SA
    PIPE --> CL
    SA --> HA
    CL --> HA
    HA --> SMSC
    SMSC --> DLR
    DLR --> WH
    DLR --> SMPP
```

---

## Features

### Drop-In Jasmin Compatibility & Modern APIs
- **Legacy HTTP API (`:1401`):** `/send`, `/rate`, `/balance`, `/ping` (`smsg-rs/PONG`), `/readyz`, and `/metrics` emitting **78 Prometheus metric families** (Jasmin-compatible `httpapi_*`, `smppsapi_*`, `smppc_*`, plus 6 lock-free latency histograms and 23 operational counters/gauges).
- **REST & Modern HTTP v2 API (`:1402`):** Jasmin `/ping` + `/secure/{balance,rate,send,sendbatch}` alongside complete `/v2/*` (`POST /v2/messages`, `POST /v2/messages:batch`, `GET /v2/messages/{id}`, `GET /v2/balance`, `POST /v2/rate`), `Idempotency-Key` deduplication, RFC 9457 `application/problem+json` errors, revocable scoped `smsg_live_...` Bearer API keys, and self-hosted OpenAPI 3.1.0 at `/openapi.json` ([Interactive Playground](https://smsg-rs.dev/reference/api-playground/)).
- **Frozen gRPC v2 API (`:50051`):** `tonic` service defined in [proto/smsg/v2/gateway.proto](proto/smsg/v2/gateway.proto) (guarded by [buf.yaml](buf.yaml) `buf lint` / `buf breaking` in CI) with fixed-point `int64 *_micros` billing, `Ping`, `GetBalance`, `CheckRate`, `Submit`, `SubmitBatch`, `StreamSubmit`, `GetMessageStatus`, revocable Bearer API keys, `grpc.health.v1.Health`, and `grpc.reflection.v1`.
- **SMPP v3.4 / v5.0 Server (`:2775`, TLS `:2776`) & Client Connectors *(excl. cell `broadcast_sm`)*:** Lenient zero-copy `Bytes`-backed codec tolerating real-world carrier quirks (v3.4 `0x34` default and configurable upstream/server v5.0 `0x50` bind negotiation & `0x0600..0x0613` TLVs, USSD `ussd_service_op` / `its_session_info`, Flash Class 0, WAP Push SI, TLV-only & `message_payload` DLRs, hex↔dec ID base conversion, opt-in per-connector `auto_detect_ton_npi`), TX/RX/TRX multi-bind routing, live TLS certificate hot-reload (`POST /admin/tls/reload`, `SIGHUP`, and file-mtime watching across SMPP/HTTP/Admin/gRPC, with Helm `smppTls` & `cert-manager` support), strict state/timer enforcement, and nightly `cargo-fuzz` CI.
- **Admin REST API (`:8991`), `smsgctl` CLI & Embedded Web UI (`/ui`):** Constant-time Bearer-authenticated CRUD + partial `PATCH` for groups, users, quotas, revocable `/admin/api-keys`, SMPP/HTTP connectors, filters, MT/MO routes (including route flush), webhook interceptors, live session unbind/ban, per-user/connector/SMPP server stats, opt-in CORS (`admin.cors_allowed_origins`), cluster slot visibility, dry-run route testing (`POST /admin/routes/test`), opt-in CDR `submit_log` & delivery analytics (`/admin/logs`, `/admin/analytics/{summary,daily}`), and persistent DLQ inspection/replay/purge — operable via `smsgctl` (including interactive `smsgctl shell`) or the zero-dependency full-CRUD embedded dashboard at `http://127.0.0.1:8991/ui`.
- **Frozen `smsg.toml` Schema v1 & `smsg db migrate`:** `schema_version = 1` with `deny_unknown_fields`, canonical `tls_cert_path`/`tls_key_path`, full `[storage]`/`[wal]`/`[dlr]`/`[engine]`/`[http]`/`[grpc]`/`[cluster]` tuning knobs, checksummed `sqlx::migrate!` SQL migrations with PostgreSQL startup advisory lock, and standalone `smsg db migrate` CLI.

### Carrier-Grade Core
- **Clean-Room 3GPP TS 23.038 Codecs:** GSM-7, UCS-2, and Latin-1 encoding with escape-pair (`0x1B`) and UTF-16 surrogate-safe segmentation (`SAR` / 8-bit `UDH` / `message_payload`) and any-order multipart MO reassembly.
- **Compiled Lock-Free Routing:** Atomic `ArcSwap` snapshots supporting all 10 Jasmin standard filters (`Transparent`, `Connector`, `User`, `Group`, `SourceAddr`, `DestinationAddr`, `ShortMessage`, `DateInterval`, `TimeInterval`, `Tag`) plus 7 native fast filters (`Not`, `Any`, `PrefixList`, `Length`, `DataCoding`, `Tlv`, `QuotaThreshold`) and quota-aware HTTP/JSON webhook interceptors.
- **Race-Free DLR, Billing & Opt-In CDR Pipeline:** Single atomic ingress batch commits message parts, fixed-point `i64` micro-unit billing reservation, and DLR registration — eliminating `deliver_sm`-before-`submit_sm_resp` races and duplicate receipt fan-out — with an optional zero-overhead-when-disabled CDR event stream (`[cdr]`: SQLite/PostgreSQL `submit_log`, JSONL, and NATS `smsg.cdr.*`).

### Active-Active Cluster & High Availability
- **Fenced SMSC Bind Leasing:** Each connector bind slot is backed by a CAS-renewed JetStream KV lease with proactive self-fencing before TTL expiry and unbind-before-release so single-bind SMSCs never see `ESME_RALYBND`.
- **Dynamic Bind Rebalancing:** Multi-bind connectors automatically split evenly across live nodes (e.g. `8+0 → 4+4` on join, `4+4 → 8+0` on leave).
- **Persistent JetStream Pull Egress:** Dedicated egress NATS connection, lazy per-partition pull streams with non-blocking draining, 64-way sharded in-flight tracking, and immediate unleased-message NAKs on slot release.
- **Cross-Node Return Routing & Credit Leasing:** Receipts and MOs are routed across `SMSG_ESME_DELIVER` to whichever node holds the target ESME bind; PostgreSQL credit-lease chunks keep billing lock-free on the hot path with a `FOR UPDATE SKIP LOCKED` crash reaper.

---

## Benchmarks

Measured on Intel Core i7-14700K (Linux, NVMe, pinned CPUs, `--release`, full `SyncData` / JetStream FileStore durability enabled). Full methodology and profiles are in [bench/RESULTS.md](bench/RESULTS.md).

| Workload | Configuration | Throughput | Latency |
|---|---|---:|---|
| **SMPP Server → WAL → 8-bind SMSC** | Standalone, 8 vCPU, `SyncData` ON | **119,870 msg/s** (262k burst) | p99 **3.35 ms** |
| **Legacy HTTP `/send`** | Standalone, 8 vCPU, `SyncData` ON | **191,327 RPS** | p99 **2.64 ms** |
| **gRPC v2 `StreamSubmit` (WAL ingest burst)\*** | Standalone, 8 vCPU, `SyncData` ON | **253,884 msg/s** (261k peak) | p50 **0.82 ms** / p99 **3.57 ms** |
| **2-Node Cluster gRPC Ingest (peak)** | 4 + 4 vCPU, NATS R1 + Postgres | **235,937 msg/s** | p99 **10.8 ms** (165 MiB RSS/node) |
| **2-Node Cluster Simultaneous In + Out** | 4 + 4 vCPU, 8 binds (4+4), 0 ms SMSC | **121,033 in / 120,954 out** | 100% real-time parity, 0 backlog |
| **2-Node Cluster Egress Drain (R1)** | 4 + 4 vCPU, JetStream R1 → 8-bind SMSC | **144,887 avg / 155,731 peak** | ~24% CPU/node (NATS-bound) |
| **3-Node NATS R3 Raft Cluster (1 ms SMSC)** | 4 + 4 vCPU, `stream_replicas = 3`, 8 binds | **53,985 in / 53,957 out** | 100% parity, `0` err, p99 **24.1 ms** (48–123 MiB RSS) |
| **3-Node NATS R3 Meta-Leader Kill** | Hard-stop leader mid-burst (`2/3` quorum) | **99.996% ok** (1.545M msgs) | Zero downtime, all 8 SMSC leases preserved |
| **Single-Bind SMSC Rolling Takeover** | Docker NATS + Postgres chaos suite | **13 ms** takeover | +20 MTs in **97 ms**, `0` `ESME_RALYBND` |
| **8-Bind Rebalance (Join / Leave)** | Docker NATS + Postgres chaos suite | `8+0 → 4+4` in **936 ms** | `4+4 → 8+0` in **54 ms**, `0` `ESME_RALYBND` |

> **\*Burst vs. Sustained Parity Context:** The **253,884 msg/s** gRPC `StreamSubmit` (and 262k SMPP peak) figures measure **durable WAL ingest burst** outpacing the 8-bind 20 ms SMSC simulator—accumulating a 3.2–4.2 M message WAL backlog (~4.8 GiB RSS during the burst and 0.20% server-side admission rejections). For **sustained, zero-backlog ingress + egress parity**, refer to **119,870 msg/s** standalone (420 MiB RSS, 0 errors), **121,033 in / 120,954 out** on the 2-node cluster (144 MiB RSS/node, 0 backlog), and **53,985 msg/s** on the 3-node NATS R3 Raft cluster (48–123 MiB RSS/node, 0 errors). See [bench/RESULTS.md](bench/RESULTS.md) for full caveats and exact reproduction commands.

---

## Quick Start

### Prerequisites

- **From source:** Rust `1.100+` (Edition 2024; see [rust-toolchain.toml](rust-toolchain.toml)). No external `protoc` or `cmake` required (`protox` and `ring` are compiled in Rust).
- **Cluster mode:** Docker + Docker Compose v2 (or NATS 2.11+ with JetStream and PostgreSQL 16+).

### Prebuilt Binaries & Container Images

Download a static Linux (`musl`/`gnu`) or macOS binary from [GitHub Releases](https://github.com/rozakbuhari/smsg-rs/releases):

```bash
# Example: Linux x86_64 static musl binary
curl -LO https://github.com/rozakbuhari/smsg-rs/releases/latest/download/SHA256SUMS.txt
# Or pull the multi-arch (linux/amd64 + linux/arm64) GHCR image:
docker pull ghcr.io/rozakbuhari/smsg-rs:latest
```

### Standalone Mode (Build from Source)

```bash
git clone https://github.com/rozakbuhari/smsg-rs.git
cd smsg-rs
cargo build --release -p smsg

# Validate configuration
./target/release/smsg config check -c config/smsg.example.toml

# Run standalone gateway (uses local fjall WAL + SQLite in data_dir)
SMSG_ADMIN_TOKEN="dev-secret-token" \
  ./target/release/smsg run -c config/smsg.example.toml
```

Verify the gateway is up:

```bash
curl -fsS http://127.0.0.1:1401/ping
# smsg-rs/PONG
```

### Active-Active Cluster (Docker Compose)

Boots 2 active-active `smsg` nodes, a token-authenticated 3-node NATS JetStream cluster, PostgreSQL 17, HAProxy (HTTP `:1401` with `/metrics` blocked and query-string-free logging, REST `:1402`, SMPP `:2775`, gRPC `:50051`), and Prometheus (`127.0.0.1:9090`):

```bash
export SMSG_ADMIN_TOKEN="$(openssl rand -hex 32)"
export POSTGRES_PASSWORD="$(openssl rand -hex 24)"
export NATS_TOKEN="$(openssl rand -hex 24)"
docker compose -f deploy/docker-compose.cluster.yml up -d --build

curl -fsS http://127.0.0.1:1401/ping
# smsg-rs/PONG
```

Import [deploy/grafana/smsg-overview.json](deploy/grafana/smsg-overview.json) into Grafana for pre-built gateway, connector, queue, and cluster HA dashboards.

### Kubernetes (Helm)

```bash
helm lint deploy/helm/smsg-rs --set secrets.allowInsecureDefaults=true
helm install smsg deploy/helm/smsg-rs \
  --namespace smsg --create-namespace \
  --set secrets.adminToken="$(openssl rand -hex 32)" \
  --set secrets.postgresUrl="postgres://smsg:replace-with-strong-password@postgres:5432/smsg"
```

> **Production note:** Prefer `--set secrets.existingSecret=<secret-name>` (with keys `admin-token`, `postgres-url`, and optionally `nats-token`) over `--set` values. Chart rendering intentionally fails if placeholder credentials are left unchanged. The Admin API/UI (`:8991`) is isolated on a dedicated `ClusterIP`-only `<release>-smsg-rs-admin` Service so exposing `service.type=LoadBalancer` never exposes Admin publicly.

### Built-in Simulators & Load Generators

`smsg` ships with carrier-grade simulators in the same binary for local testing and capacity planning:

```bash
# Start a mock upstream SMPP SMSC with DLR generation
./target/release/smsg sim smsc --bind 127.0.0.1:2776 --latency-ms 5 --dlr

# Drive pipelined gRPC v2 streaming load
./target/release/smsg sim grpc --target http://127.0.0.1:50051 \
  --username demo --password change-me --streams 8 --in-flight 64 --duration-secs 10

# Drive multi-bind SMPP ESME load
./target/release/smsg sim esme --target 127.0.0.1:2775 \
  --system-id demo --password change-me --binds 4 --window 512 --duration-secs 10

# Drive HTTP/1.1 keep-alive load or run an HTTP DLR/MO webhook sink
./target/release/smsg sim sink --bind 127.0.0.1:18080
```

---

## API Examples

### Legacy HTTP API (`:1401`)

```bash
# Send SMS
curl "http://127.0.0.1:1401/send?username=demo&password=change-me&to=628123456789&from=ACME&content=Hello+from+smsg-rs"
# Success "01960f3c-..."

# Check balance
curl "http://127.0.0.1:1401/balance?username=demo&password=change-me"
```

### REST & Modern HTTP v2 API (`:1402`)

```bash
# Modern HTTP v2 with revocable Bearer API key + Idempotency-Key
curl -s -X POST http://127.0.0.1:1402/v2/messages \
  -H "Authorization: Bearer smsg_live_0123456789ab_..." \
  -H "Idempotency-Key: otp-req-001" \
  -H "Content-Type: application/json" \
  -d '{"to":"628123456789","from":"ACME","content":"Hello v2"}'

# Jasmin drop-in REST API
curl -u demo:change-me \
  -H "Content-Type: application/json" \
  -d '{"to":"628123456789","from":"ACME","content":"Hello REST"}' \
  http://127.0.0.1:1402/secure/send
```

### Admin API (`:8991`), `smsgctl` CLI & Web UI (`/ui`)

```bash
# Live gateway stats via REST
curl -H "Authorization: Bearer dev-secret-token" \
  http://127.0.0.1:8991/admin/stats

# Ergonomic remote administration via smsgctl (or `smsg ctl`)
export SMSG_ADMIN_URL="http://127.0.0.1:8991"
export SMSG_ADMIN_TOKEN="dev-secret-token"
smsgctl stats
smsgctl stats users
smsgctl connectors list
smsgctl routes add-mt --order 20 --kind weighted --target carrier_a=70 --target carrier_b=30 --rate 0.01 --filter dst:^628
smsgctl routes test --direction mt --username demo --to 628123456789 --content "hello"
smsgctl routes flush-mt --yes
smsgctl dlq list --limit 50
smsgctl shell   # interactive jcli-style REPL

# Embedded zero-dependency Web Admin Dashboard:
# Open http://127.0.0.1:8991/ui in your browser
```

See [docs/api-reference.md](docs/api-reference.md) for complete Legacy HTTP, REST, HTTP `/v2`, gRPC v2, SMPP, and Admin API documentation.

---

## Migrating from Jasmin

`smsg-rs` **never executes Python `pickle` files** (preventing CWE-502 deserialization RCE). Export your Jasmin configuration safely as `jcli` text or structured JSON and convert it cleanly (use `--format json` to preserve fine-grained authorizations, value filters, and IP allowlists):

```bash
# Convert Jasmin jcli dump or JSON export into a full declarative smsg-rs snapshot
./target/release/smsg migrate jasmin --input jasmin-export.json --output smsg-snapshot.json --format json

# Declaratively export or apply live config snapshots (works on both SQLite & cluster PostgreSQL)
./target/release/smsg config export -c smsg.toml -o snapshot.json
./target/release/smsg config apply  -c smsg.toml -f snapshot.json --dry-run
```

> **Password migration note:** Upstream Jasmin's `jcli` intentionally hides passwords in `user -s <uid>`, so a `jcli`-only dump locks migrated users with random Argon2id placeholders until passwords are reset. For zero-reset migration, export user `password_md5` hashes from Jasmin's store on the Jasmin host into JSON; `smsg-rs` imports them as `LegacyMd5` and transparently upgrades each user to Argon2id on first login. See [docs/migrating-from-jasmin.md](docs/migrating-from-jasmin.md) for the full cutover playbook and `EvalPyFilter` webhook replacement guide.

---

## Workspace Layout

| Crate | Purpose |
|---|---|
| [`smsg-core`](crates/smsg-core) | Domain types, fixed-point `Money`, validated IDs, Argon2id + keyed-BLAKE3 `AuthCache`, error/status mapping |
| [`smsg-sms`](crates/smsg-sms) | Clean-room 3GPP TS 23.038 GSM-7 / UCS-2 / Latin-1 codecs, escape/surrogate-safe splitting, DLR parsing, MO reassembly |
| [`smsg-smpp`](crates/smsg-smpp) | Zero-copy lenient SMPP v3.4/v5.0 codec (excl. cell `broadcast_sm`), SMPP server & multi-bind client session engines, hot-reloadable TLS |
| [`smsg-router`](crates/smsg-router) | Lock-free compiled routing table (`ArcSwap` + E.164 digit trie + `RegexSet` + `RoaringBitmap`) and 17 filter types |
| [`smsg-store`](crates/smsg-store) | Pluggable storage backends: standalone (`fjall` rotating WAL + SQLite) and cluster (NATS JetStream + PostgreSQL) with versioned `prost` wire framing & `sqlx::migrate!` |
| [`smsg-engine`](crates/smsg-engine) | Core 9-step MT pipeline, idempotency cache, revocable API keys, lock-free Prometheus histograms/telemetry, egress manager, DLR/MO dispatchers, SSRF-safe webhooks, fenced cluster HA |
| [`smsg-http`](crates/smsg-http) | Legacy HTTP (`:1401`), Jasmin REST & complete `/v2` (`:1402`, RFC 9457, OpenAPI 3.1.0), Bearer Admin API (`:8991`), Prometheus `/metrics` (78 families) |
| [`smsg-grpc`](crates/smsg-grpc) | Frozen `tonic` gRPC v2 service (`:50051`) built from `proto/smsg/v2/gateway.proto` with `protox`, `grpc.health.v1`, and `grpc.reflection.v1` |
| [`smsg-sim`](crates/smsg-sim) | High-speed in-tree SMPP SMSC simulator, ESME/HTTP/gRPC load generators, and webhook sink |
| [`smsg-wasm`](crates/smsg-wasm) | WebAssembly (`wasm32`) codec bindings powering the client-side SMS Segment Inspector & SMPP PDU Decoder at [smsg-rs.dev/tools](https://smsg-rs.dev/tools/) |
| [`smsg`](crates/smsg) | Unified binary CLI (`run`, `sim`, `config`, `db`, `migrate`, `user`, `ctl`) + standalone `smsgctl` binary |

---

## Documentation

- [Documentation Site (`smsg-rs.dev`)](https://smsg-rs.dev) — Full guides, [OpenAPI 3.1 Playground](https://smsg-rs.dev/reference/api-playground/), [Browser WASM Tools](https://smsg-rs.dev/tools/), [gRPC v2 Reference](https://smsg-rs.dev/reference/grpc-v2/), and [`/llms.txt`](https://smsg-rs.dev/llms.txt)
- [Public Roadmap](ROADMAP.md) — Milestone plan from `v0.6.0` through `v1.0.0` LTS, Stability Contract preview, and explicit non-goals
- [Changelog](CHANGELOG.md) — Release history and unreleased changes
- [Architecture & Design](docs/architecture.md) — MT pipeline, storage engines, DLR rendezvous, and Jasmin bugs fixed by design
- [API Reference](docs/api-reference.md) — Legacy HTTP, REST, HTTP `/v2`, gRPC v2, SMPP, and Admin APIs
- [Migrating from Jasmin](docs/migrating-from-jasmin.md) — Safe pickle-free export, filter mapping, and rolling cutover
- [Cluster & HA Operations Runbook](docs/cluster-ha-runbook.md) — NATS R3 + PostgreSQL sizing, rolling deploys, alerting, and DR
- [Deploying on AWS EC2](docs/deploy-aws-ec2.md) — Step-by-step production deployment for both standalone EC2 and multi-AZ active-active clusters (NLB, 3-AZ NATS R3, RDS PostgreSQL, systemd)
- [Benchmark Methodology & Results](bench/RESULTS.md) — Standalone, cluster, and chaos verification numbers
- [Grafana Dashboard](deploy/grafana/smsg-overview.json) — Ready-to-import Prometheus dashboard JSON
- [Security Policy](SECURITY.md) — Supported versions, private vulnerability reporting, and security boundaries
- [Contributing Guide](CONTRIBUTING.md) — Local setup, CI gates, clean-room guidelines, and PR conventions

---

## Development & Testing

```bash
# Format, lint, and license/advisory audit
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo deny check

# Full workspace test suite (includes real Docker NATS + PostgreSQL cluster chaos tests)
cargo nextest run --workspace

# SMPP server line coverage gate (>= 92% enforced in CI; currently 93.41% LCOV)
cargo llvm-cov nextest -p smsg-smpp -p smsg-engine -E 'not binary(cluster_ha_and_chaos)' --lcov --output-path cov.lcov
```

---

## Security

- **Zero `pickle` execution:** `smsg-rs` refuses Python pickle payloads (CWE-502) at every boundary.
- **Credential hardening:** Argon2id hashing with bounded concurrency (`Semaphore`), keyed-BLAKE3 `auth_epoch` verification cache (`0 ms` revocation lag), and per-IP failure rate limiting.
- **SSRF-safe, HMAC-signed webhooks:** Outbound DLR, MO, and interceptor webhooks block private, loopback, link-local, CGNAT/Tailscale, and IPv4-mapped IPv6 targets with redirects disabled by default (`[security].allow_private_webhooks = false`), and support optional HMAC-SHA256 signing (`X-Smsg-Timestamp` + `X-Smsg-Signature`) via `[security].webhook_signing_secret` / `SMSG_WEBHOOK_SIGNING_SECRET`.
- **Structured audit trail & OpenTelemetry tracing:** Every Admin API mutation and auth denial is recorded under `target = "smsg_audit"`, queryable via `GET /admin/audit` / `smsgctl audit`, and optionally persisted to an append-only JSONL file (`[logging].audit_log_path`) without logging secrets. W3C `traceparent` headers propagate end-to-end across HTTP/REST/gRPC/SMPP → WAL/JetStream → SMSC → outbound webhooks, with optional OTLP HTTP/protobuf export (`[telemetry].otlp_endpoint` / `OTEL_EXPORTER_OTLP_ENDPOINT`).
- **Privacy by default:** `[logging].log_privacy = true` redacts SMS message bodies and credentials from structured logs.
- **Supply chain:** `cargo-deny` enforces `MIT OR Apache-2.0` licensing (blocking GPL/AGPL/MPL crates) and RustSec advisory checks on every commit.

To report a security issue, please follow [SECURITY.md](SECURITY.md) and open a private security advisory on GitHub rather than a public issue.

---

## Contributing

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) and check [ROADMAP.md](ROADMAP.md) before starting larger architectural changes, and ensure all CI checks (`cargo fmt`, `cargo clippy -D warnings`, `cargo deny check`, and `cargo nextest run --workspace`) pass.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in `smsg-rs` by you, as defined in the Apache-2.0 license, shall be dual-licensed as below, without any additional terms or conditions.

---

## License

Dual-licensed under either of:

- [MIT License](LICENSE-MIT)
- [Apache License, Version 2.0](LICENSE-APACHE)

at your option.
