---
title: Changelog
description: Release history for smsg-rs from v0.1.0 through v0.6.0 following Keep a Changelog and Semantic Versioning.
---

All notable changes to `smsg-rs` are documented here following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html) (pre-1.0 minor releases may introduce breaking changes until the `v1.0.0` stability freeze; see the [Public Roadmap](/project/roadmap/)).

---

## `v0.6.0` — 2026-12-08

### Added

- **Versioned evolvable `prost` wire framing (`smsg-store`):** Replaced legacy non-versioned serialization across standalone `fjall` (`SMGW\x01`, `SMDL\x01`, `SMDR\x01`) and NATS JetStream/KV (`SMMT\x01`, `SMMP\x01`, `SMDR\x01`, `SMPO\x01`, `SMDP\x02`, `SMMO\x01`, plus `X-Smsg-Schema-Version: 1` header) for forward/backward compatibility across rolling upgrades.
- **Checksummed `sqlx::migrate!` SQL migrations & `smsg db migrate` CLI:** Added numbered SQLite and PostgreSQL migrations (`0001_initial.sql`, `0002_v060_foundations.sql`) with a PostgreSQL startup session advisory lock (`7382910451234567`), in-place `v0.5.3` upgrade compatibility, reserved `tenant_id` / `buy_rate_micros` / `margin_micros` hooks, and standalone `smsg db migrate` command for Kubernetes init jobs.
- **JetStream & PostgreSQL governance limits:** Added configurable `mt_stream_max_{bytes,msgs,age_secs}`, `dlq_stream_max_{bytes,msgs,age_secs}`, `dlr_ttl_hours`, `dlr_pending_ttl_hours`, and `pg_max_connections` under `[cluster]`.
- **Complete HTTP `/v2` REST API & OpenAPI 3.1.0 (`smsg-http`):**
  - Added `GET /v2/messages/{id}` (unified live DLR + CDR status scoped to caller UID), `GET /v2/balance`, `POST /v2/rate`, `GET /openapi.json`, and `GET /v2/openapi.json`.
  - Added `Idempotency-Key` header & body deduplication (including `<key>:<index>` expansion on `/v2/messages:batch`) with `idempotency_replayed` indicators.
  - Added RFC 9457 `application/problem+json` structured error responses across `/v2/*` with stable error codes and `smpp_status`.
  - Added revocable scoped `smsg_live_...` Bearer API keys (`GET/POST /admin/api-keys`, `DELETE /admin/api-keys/{id}`) backed by BLAKE3 hash storage and strict Bearer validation.
- **Frozen gRPC v2 contract (`smsg-grpc`, `proto/smsg/v2/gateway.proto`):**
  - Standardized fixed-point `int64 *_micros` monetary fields, typed `DlrMethod` & `TlvValueType` enums, `idempotency_key` / `idempotency_replayed`, and `GetMessageStatus` RPC.
  - Added standard `grpc.health.v1.Health` (graceful `NOT_SERVING` on drain), `grpc.reflection.v1` server reflection, revocable `Bearer smsg_live_...` metadata auth, and `buf.yaml` (`buf lint` / `buf breaking`) CI checks.
- **Frozen `smsg.toml` schema v1 (`schema_version = 1`):** Enforced `#[serde(deny_unknown_fields)]`, canonicalized `tls_cert_path` / `tls_key_path` (with deprecation warnings for `cert_path` / `key_path`), and wired full `[storage]`, `[wal]`, `[dlr]`, `[engine]`, `[http]`, `[grpc]`, and `[cluster]` tuning knobs.
- **Expanded Prometheus Telemetry (78 families total):** Added 6 lock-free `AtomicHistogram` latency histograms (`smsg_{http,grpc,smpp}_submit_duration_seconds`, `smsg_wal_fsync_duration_seconds`, `smsg_dlr_turnaround_duration_seconds`, `smsg_webhook_rtt_duration_seconds`) and 23 operational counters/gauges across gRPC, DLQ, DLR, webhooks, CDR, cluster HA, auth cache/lockout, and idempotency.
- **WASM Tools, Scalar Playground & LLM Docs:** Added `crates/smsg-wasm` (`wasm32` bindings for `smsg-sms` & `smsg-smpp`), self-hosted [Scalar OpenAPI 3.1 Playground](/reference/api-playground/), auto-generated [gRPC v2 Reference](/reference/grpc-v2/), and `starlight-llms-txt` (`/llms.txt` & `/llms-full.txt`).

### Changed

- Removed unmaintained `bincode 1.3` (`RUSTSEC-2025-0141`) from the entire workspace and `deny.toml` ignore list.
- Strict `/v2/*` and gRPC Bearer authentication now requires revocable `smsg_live_...` API keys (use HTTP Basic auth for username/password).

---

## `v0.5.4` — 2026-12-08

### Added

- **Azure two-VM demo Terraform stack (`deploy/terraform/azure-demo/`):** Turnkey Terraform setup provisioning separate Gateway (`vm-smsg-gw`) and Simulator (`vm-smsg-sim`) Ubuntu 24.04 LTS VMs with automatic Caddy HTTPS, cloud-init hardening, optional Cloudflare DNS management, and an on-demand `demo.sh` start/stop/auto-shutdown controller ([#9](https://github.com/rozakbuhari/smsg-rs/pull/9)).
- **Bootstrap `http_bulk` authorization:** Support optional `http_bulk = true` on `[[bootstrap.users]]` (and `migrate jasmin` round-trip) so bootstrapped accounts can use gRPC `StreamSubmit` out of the box ([#9](https://github.com/rozakbuhari/smsg-rs/pull/9)).
- **Documentation site (`site/`):** Astro 5 + Starlight documentation site deployed to `https://smsg-rs.dev` via Cloudflare Pages ([#6](https://github.com/rozakbuhari/smsg-rs/pull/6), [#7](https://github.com/rozakbuhari/smsg-rs/pull/7)).

### Changed

- **Global `mimalloc` allocator:** Switched `smsg` to `mimalloc` (`0.1`, MIT), cutting post-burst RSS by 70–83% (eliminating glibc cross-thread arena bloat) while improving sustained SMPP+DLR throughput by +31% and halving p99 latency ([#9](https://github.com/rozakbuhari/smsg-rs/pull/9)).
- **Batched CDR persistence:** Coalesce up to 256 CDR events per batch into a single SQLite/PostgreSQL transaction (`CdrStore::apply_cdr_batch`), single JSONL flush, and single ring lock, with `32,768` channel capacity and 10-second rate-limited drop warnings (~4.6× higher SQLite CDR throughput, zero log storms) ([#9](https://github.com/rozakbuhari/smsg-rs/pull/9)).
- **Ping liveness response:** Replaced the legacy Jasmin `/ping` banner with `smsg-rs/PONG` across HTTP and gRPC endpoints.

### Fixed

- **Unbounded `fjall` WAL/DLR journal growth (`0.jnl` leak) & burst memory reclaim:** Trigger `rotate_memtable()` on the active keyspace after reaping deleted WAL/DLR segments once disk usage crosses 72 MiB so `fjall` rotates and deletes stale `.jnl` files instead of growing unboundedly, and shrink empty `VecDeque`/`HashMap` buffers after large backlogs drain ([#9](https://github.com/rozakbuhari/smsg-rs/pull/9)).
- **Backpressure SMPP/HTTP/gRPC error mapping:** Map `StoreError::QueueFull` to `GatewayError::QueueFull` → SMPP `ESME_RMSGQFUL` (`0x14`), HTTP `503 Service Unavailable`, and gRPC `RESOURCE_EXHAUSTED` instead of generic `ESME_RUNKNOWNERR` (`0xFF`) ([#9](https://github.com/rozakbuhari/smsg-rs/pull/9)).

---

## `v0.5.3` — 2026-12-07

### Added

- **Live TLS certificate hot-reload** across all native TLS listeners (`legacy_http`, `rest_http`, `admin_http`, `smpp_tls`, and `grpc`) via `POST /admin/tls/reload` (returning structured JSON `status`/`total`/`reloaded`/`failed`/`listeners`), Unix `SIGHUP`, and an automatic 30-second symlink-aware file watcher (retaining active certificates if a reload fails).
- **Upstream SMPP client `interface_version`** configuration (`0x34` / `52` / `"3.4"` for SMPP v3.4 [default], or `0x50` / `80` / `"5.0"` for SMPP v5.0) across `[bootstrap.smpp_connectors]` and Admin API `POST`/`PATCH /admin/connectors/smpp`.
- **NATS `.creds` NKey/JWT authentication** wired via `async-nats/nkeys` for `[cluster].nats_creds_path`.
- **PostgreSQL `settled_bills` retention:** Added `idx_settled_bills_created_at` index and automatic hourly batched 7-day pruning (matching standalone SQLite).
- **Community & project documentation:** Added `ROADMAP.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, structured `.github/ISSUE_TEMPLATE/` YAML forms (including a Carrier Interop Quirk template), and the Astro Starlight documentation site.

### Changed

- Migrated PEM certificate/key parsing from unmaintained `rustls-pemfile` (`RUSTSEC-2025-0134`) to `rustls-pki-types` and switched default SMPP client TLS root CA loading to `rustls-native-certs`.
- Removed unused `aho-corasick` crate dependency from `smsg-router` and the workspace.
- Clarified documentation accuracy across SMPP PROXY protocol v2 (`v0.7.0`), SMPP v5.0 scope (`excl. cell broadcast_sm`), `compat.long_content_split`, and benchmark burst vs. sustained 0-backlog parity context.

### Fixed

- **Prometheus `/metrics`:** Added compliant `# HELP` lines before every metric's `# TYPE` across all 49 families, switched `read_rss_bytes()` to parse Linux `/proc/self/status` `VmRSS:` (fixing hardcoded 4096-byte page assumptions on 16K/64K ARM64 kernels), and fixed placeholder/aliased `smppc_*` connector metrics (`smppc_connected_count`, `smppc_bound_count`, distinct PDU/enquire_link timestamps, and real `smppc_interceptor_error_count`).

---

## `v0.5.2` — 2026-12-07

### Fixed

- `smsg-sim`: Drain trailing delivery receipts (DLRs) on SMPP TRX binds before unbinding during load tests ([#4](https://github.com/rozakbuhari/smsg-rs/pull/4)).

---

## `v0.5.1` — 2026-12-07

### Fixed

- `smsgctl`: Decode redacted user and SMPP connector DTOs returned by the Admin API, and added a local Docker loadtest helper script ([#3](https://github.com/rozakbuhari/smsg-rs/pull/3)).

### Security

- Bumped `serde_json` to `1.0.157` addressing `RUSTSEC-2026-0649` and `RUSTSEC-2026-0650`.

---

## `v0.5.0` — 2026-12-07

### Added

- **SMPP Load Test Web UI (`smsg sim web`)** and extended multi-bind ESME load generator with live SSE TPS/latency telemetry, TLS support, and encoding inspection ([#2](https://github.com/rozakbuhari/smsg-rs/pull/2)).
- **Native `rustls` TLS** on Legacy HTTP (`:1401`), REST/v2 (`:1402`), Admin (`:8991`), and gRPC (`:50051`) listeners alongside SMPP-over-TLS (`:2776`) ([#1](https://github.com/rozakbuhari/smsg-rs/pull/1)).
- **Structured NATS auth & TLS** configuration (`nats_token`, `nats_username`/`nats_password`, `nats_tls_enabled`, `nats_tls_ca_cert`) with URL userinfo redaction in logs ([#1](https://github.com/rozakbuhari/smsg-rs/pull/1)).
- **Trusted reverse-proxy client IP propagation** (`[security].trusted_proxies`) across HTTP, REST, Admin, and gRPC listeners ([#1](https://github.com/rozakbuhari/smsg-rs/pull/1)).
- **Readiness probe (`GET :1401/readyz`)** checking store/PostgreSQL/NATS readiness ([#1](https://github.com/rozakbuhari/smsg-rs/pull/1)).
- **Redacted Admin DTOs** (`RedactedUser`, `RedactedSmppClientConfig`) omitting password hashes and carrier credentials from Admin GET responses and Web UI ([#1](https://github.com/rozakbuhari/smsg-rs/pull/1)).
- **Carrier interoperability & billing controls:** `send_more_messages_to_send` (`0x0426` toggle), `apply_ton_npi_on_unknown`, `[compat].refund_on_permanent_failure` (default `true`, fixing `jookies/jasmin#603`), midnight-wrapping `TimeInterval` filters, and decoded `ShortMessage` regex matching ([#1](https://github.com/rozakbuhari/smsg-rs/pull/1)).

### Fixed & Hardened

- Comprehensive architecture, protocol, security, and Jasmin parity audit fixes across all 10 crates ([#1](https://github.com/rozakbuhari/smsg-rs/pull/1)), including atomic WAL segment sealing/reaping, ledger split-billing escrow fixes, SSRF/billing/DLR/MO/SMPP codec hardening, upfront `http_bulk` authorization, per-IP exponential auth lockout, and hardened Docker/Compose/HAProxy/Helm/systemd configs.

---

## Earlier Releases (`v0.1.0` – `v0.4.0`)

- **`v0.4.0` (2026-12-07):** Opt-in CDR event pipeline (`[cdr]` SQLite/PostgreSQL `submit_log`, JSONL, NATS `smsg.cdr.*`), delivery analytics API (`/admin/logs`, `/admin/analytics/{summary,daily}`), `QuotaThreshold` filter, partial `PATCH` updates for users & SMPP connectors, opt-in Admin CORS, full-CRUD embedded `/ui`, and Helm `smppTls` / `cert-manager` support.
- **`v0.3.0` (2026-12-06):** Carrier interoperability enhancements (`auto_detect_ton_npi`, weighted route live effective shares, extended `smsgctl` commands).
- **`v0.2.1` (2026-12-06):** Native PostgreSQL TLS (`sslmode=require` / `verify-full` for Amazon RDS), MD5-to-Argon2id upgrade race fix, and AWS EC2 production deployment guide.
- **`v0.2.0` (2026-12-05):** Operator UX (`smsgctl` CLI + REPL, embedded Web Admin UI, DLQ replay, dry-run route tester), OpenTelemetry OTLP tracing, structured audit logging, HMAC-SHA256 webhook signing, SMPP v5.0 carrier interop, nightly `cargo-fuzz` CI, and 3-node NATS R3 Raft benchmarks & failover verification.
- **`v0.1.1` (2026-12-05):** Automated multi-arch static binary & GHCR container releases, MD5-to-Argon2id revocation race fix, Rust `1.100` MSRV.
- **`v0.1.0` (2026-12-05):** Initial release — standalone (`fjall` WAL + SQLite) and active-active cluster (NATS JetStream + PostgreSQL) SMS gateway with Jasmin Legacy HTTP/REST/SMPP compatibility, gRPC v2 `StreamSubmit`, lock-free `ArcSwap` routing, race-free DLR rendezvous, and fenced SMSC bind leasing.
