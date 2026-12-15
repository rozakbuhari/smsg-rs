# Changelog

All notable changes to `smsg-rs` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html) (pre-1.0 minor releases may introduce breaking changes until the `v1.0.0` stability freeze; see [ROADMAP.md](ROADMAP.md)).

---

## [Unreleased]

---

## [0.6.4] - 2026-12-15

### Fixed
- **Cluster ledger unflushed-spend reconciliation, unclamped negative refunds & negative `sms_count` decoding (`smsg-store`):** Reconciled unflushed spend/escrow/SMS deltas against `user_quotas` when `return_existing_local_lease_tx` finds a missing `credit_leases` row, fenced and reconciled positive/negative deltas in `flush_and_renew_leases` via post-commit `PendingLeaseClear`, removed `.max(0)`/`GREATEST(0, ...)` debt forgiveness on overspent leases, and fixed negative `sms_count` decoding (`Some(0)` instead of unlimited `None`) with signed overdraft carry-forward in `apply_quota_change` (`C3`).
- **Global PostgreSQL lock ordering, `credit_leases(uid)` index & peer-lease revocation (`smsg-store`, `smsg-engine`):** Added PostgreSQL migration `0004_credit_leases_uid_index.sql`, enforced strict `user_quotas (uid ASC) → credit_leases (lease_id ASC)` row-lock order across all `ClusterLedger` transactions (with per-`uid` transactions in `reap_expired_leases` and `release_all_leases`), and revoked peer leases before applying negative `AdjustSmsCount` / `AdjustBalance` adjustments (`H23`).
- **Re-charge by default on DLQ replay with opt-in `complimentary` flag (`smsg-store`, `smsg-engine`, `smsg-http`, `smsg`):** Added `MessageLog::peek_dlq` and `replay_dlq_with_options` across standalone and cluster (with immutable NATS dedup keys, `ack.duplicate` / `10037` handling, and fresh `parent_msg_id`), made `GatewayEngine::replay_dlq` re-charge per-part early/late/SMS quota by default under `ChargeReservationGuard` while keeping opt-in complimentary replay (stripping `ChargeToken`), exposed `?complimentary=true` and `402 Payment Required` on `POST /admin/dlq/{id}/replay` (plus Admin UI button, synced OpenAPI specs, and `smsgctl dlq replay --complimentary`) (`H16`).

---

## [0.6.3] - 2026-12-15

### Fixed
- **Atomic `StandaloneLedger` checkpointing & `escrowed_micros` persistence/recovery (`smsg-store`):** Moved `pending_settled` inside each user's `UserQuotaState` mutex so balance/escrow mutations and `settled_bills` dedup keys snapshot atomically per user, added SQLite migration `0003_standalone_ledger_escrow.sql` (`escrowed_micros`), and restored uncheckpointed late-billing escrow during WAL recovery (`C4`).
- **Durable per-user `refund_charge` & `abort_charge` persistence (`smsg-store`):** Persisted `StandaloneLedger::refund_charge` and `abort_charge` atomically per user to SQLite before returning (keeping `persisted_wal_seq` intact so other users' uncheckpointed WAL charges are never skipped), eliminating lost refunds and aborted reservations on crash (`C5`).
- **Generation-fenced `settle_egress` & safe retry promotion (`smsg-store`, `smsg-engine`):** Added monotonic `lease_generation` fencing to `LeasedPart` and `EgressDisposition`, guarded in-flight entries during `fjall` commit/persist, fenced `DelayCommand::CancelLease` by generation, preserved lock ordering (`record_to_segment` → `in_flight`), and checked liveness before promoting delayed retries (`H21`).
- **Concurrent eviction & keyspace lock safety (`smsg-store`):** Synchronized `StandaloneDlrStore::evict_hours_before` (`delete_keyspace` + `moka` cache invalidation) against concurrent reads/writes under `hour_keyspaces` `RwLock`, preventing deleted-keyspace errors, evicted-hour resurrection, and stale cache re-insertion (`H22`).

---

## [0.6.2] - 2026-12-14

### Security
- **Eliminate `/secure/sendbatch` memory-amplification OOM (`smsg-http`, `smsg-engine`):** Replaced per-recipient `MtSubmitRequest` pre-cloning with an `Arc`-shared lazy template and acquired the batch concurrency permit before parsing/expanding recipients, capping memory overhead and making active/sleeping batch workers cancel-aware on shutdown (`C2`).
- **Unified byte-safe trusted-proxy client IP extraction (`smsg-core`, `smsg-http`, `smsg-grpc`):** Replaced lossy UTF-8 header handling with a shared byte-level `X-Forwarded-For` / `X-Real-IP` parser that handles RFC 7230 `obs-text`, `[IPv6]` / `host:port` tokens, rightmost `X-Real-IP`, and stops unsafe fallback to `X-Real-IP` when `X-Forwarded-For` is present (`H6`).
- **HTTP/gRPC Slowloris & stream hardening with bounded shutdown drain (`smsg-http`, `smsg-grpc`, `smsg`):** Added a 10s HTTP/1 header-read timeout, HTTP/2 keep-alives, a 4,096 concurrent HTTP connection cap, gRPC `StreamSubmit` concurrency/idle/cancellation guards, and a concurrent bounded shutdown drain that cancels `engine.cancel` and `StreamSubmit` together so WAL flush, ledger checkpoint, and HA lease release always run before `SIGKILL` (`H7`).
- **GitHub Actions workflow hardening (`.github/workflows/release.yml`, `ci.yml`):** Eliminated shell interpolation of `${{ inputs.tag }}` / `${{ steps.tag.outputs.name }}`, added strict semver tag validation, and scoped `GITHUB_TOKEN` permissions minimally per job (`H8`).

### Fixed
- **OTLP distributed tracing Tokio-reactor panic (`smsg`):** Switched `opentelemetry-otlp` to `reqwest-blocking-client` and moved tracer provider shutdown off the Tokio worker thread, preventing `there is no reactor running` panics during span export and graceful shutdown (`H13`).

---

## [0.6.1] - 2026-12-14

### Security
- **Non-blocking, bounded SMPP server & client writes (`smsg-smpp`):** Multiplexed outbound writes and TLS flushes inside `tokio::select!` via `tokio::io::split` with a configurable `write_timeout` (`15s` default on server, `5–15s` on client), a `4 MiB` per-session outbound write buffer cap, bounded teardown flushes, and a cap of 4 pre-bind `enquire_link` PDUs in `SessionState::Open`. Eliminates unauthenticated pre-bind zero-window Slowloris slot exhaustion (`max_unauthenticated_conns`) and full-duplex TCP/TLS deadlocks.
- **O(N) SMPP TLV decoding & count cap (`smsg-smpp`, `smsg-wasm`):** Precomputed trailing-zero boundaries once per PDU (`O(1)` per TLV) and enforced `MAX_TLVS_PER_PDU = 256` (`CodecError::TooManyTlvs`), eliminating quadratic CPU DoS and >10× heap amplification on crafted 64 KiB frames while preserving carrier trailing-zero padding leniency.
- **Bounded DLR message-ID base conversion (`smsg-sms`, `smsg-wasm`):** Capped arbitrary-precision decimal↔hex conversion at `MAX_NUMERIC_ID_DIGITS = 256` with in-place long division, and enforced `MAX_DLR_INPUT_BYTES = 65_536` on `smsg-wasm::parse_dlr_text`, eliminating quadratic CPU/memory DoS on oversized `message_payload` DLRs.
- **Hardened `AuthCache` & SMPP bind failure tracking (`smsg-core`, `smsg-engine`):**
  - Enforced `is_ip_blocked` before credential cache lookups and re-checked lockout after acquiring Argon2id permits (with a `5s` permit wait timeout and `MAX_AUTH_PASSWORD_BYTES = 1024`), preventing locked-out cache hits and collapsing queued Argon2id stampedes.
  - Normalized IPv4-mapped IPv6 (`::ffff:a.b.c.d`) to IPv4 and non-mapped IPv6 addresses to `/64` prefixes for lockout/rate-limit bucketing.
  - Replaced the unbounded keyed failure limiter with a bounded `moka` cache of per-IP limiters to prevent quadratic prune storms and unbounded memory growth under unique-IP floods.
  - Recorded auth failures on SMPP bind rejections for disabled users/groups, banned users, `smpps.bind = false`, and `ip_allowlist` denials to throttle account enumeration.

### Fixed
- **SMPP multi-bind failover stall (`smsg-smpp`):** Bounded `SmppServerRegistry::deliver_with_failover` channel sends (`<= 500ms`) with saturating timeout arithmetic so a stalled RX/TRX session with a full command channel fails over promptly to healthy sibling binds.

---

## [0.6.0] - 2026-12-08

### Added
- **Versioned evolvable `prost` wire framing (`smsg-store`):** Replaced non-versioned binary serialization across standalone `fjall` (`SMGW\x01`, `SMDL\x01`, `SMDR\x01`) and NATS JetStream/KV (`SMMT\x01`, `SMMP\x01`, `SMDR\x01`, `SMPO\x01`, `SMDP\x02`, `SMMO\x01`, plus `X-Smsg-Schema-Version: 1` header) for forward/backward compatibility during mixed-version rolling upgrades.
- **Checksummed `sqlx::migrate!` SQL migrations & `smsg db migrate` CLI:** Added numbered SQLite and PostgreSQL migrations (`0001_initial.sql`, `0002_v060_foundations.sql`) with a PostgreSQL startup session advisory lock (`pg_advisory_lock(7382910451234567)`), seamless in-place `v0.5.3` database upgrade support, reserved nullable hooks (`tenant_id`, `buy_rate_micros`, `margin_micros`) for `v1.1+`, and a standalone `smsg db migrate` CLI subcommand (`-c`, `--sqlite-path`, `--postgres-url`).
- **JetStream & PostgreSQL governance limits (`[cluster]`):** Added configurable `mt_stream_max_{bytes,msgs,age_secs}`, `dlq_stream_max_{bytes,msgs,age_secs}`, `dlr_ttl_hours`, `dlr_pending_ttl_hours`, and `pg_max_connections` safety caps.
- **Complete HTTP `/v2` REST API & OpenAPI 3.1.0 (`smsg-http`):**
  - Added `GET /v2/messages/{id}` (unified live DLR + CDR status scoped to caller UID), `GET /v2/balance`, `POST /v2/rate`, `GET /openapi.json`, and `GET /v2/openapi.json` (with checked-in `crates/smsg-http/openapi/v2.json`).
  - Added `Idempotency-Key` header & body deduplication (with `<key>:<index>` prefix expansion on `/v2/messages:batch`) and `idempotency_replayed` indicators backed by a bounded TTL cache.
  - Added RFC 9457 `application/problem+json` structured error payloads across all `/v2/*` routes with canonical machine-readable `code` and `smpp_status` fields.
  - Added revocable scoped `smsg_live_<prefix>_<secret>` Bearer API keys (`GET/POST /admin/api-keys`, `DELETE /admin/api-keys/{id}`) with BLAKE3 hash persistence and instant revocation.
- **Frozen gRPC v2 contract (`smsg-grpc`, `proto/smsg/v2/gateway.proto`):**
  - Standardized fixed-point `int64 *_micros` monetary fields, typed `DlrMethod` & `TlvValueType` enums, `idempotency_key` / `idempotency_replayed`, and `GetMessageStatus` RPC.
  - Added `grpc.health.v1.Health` (transitioning to `NOT_SERVING` on graceful shutdown), `grpc.reflection.v1` server reflection, revocable `Bearer smsg_live_...` metadata auth, and `buf.yaml` (`buf lint` / `buf breaking`) CI checks.
- **Frozen `smsg.toml` schema v1 (`schema_version = 1`):** Enforced `#[serde(deny_unknown_fields)]`, canonicalized `tls_cert_path`/`tls_key_path` across all listeners (keeping `cert_path`/`key_path` aliases with deprecation warnings), and wired full `[storage]`, `[wal]`, `[dlr]`, `[engine]`, `[http]`, `[grpc]`, and `[cluster]` tuning knobs.
- **Expanded Prometheus Telemetry (78 families total):** Added 6 lock-free `AtomicHistogram` latency histograms (`smsg_{http,grpc,smpp}_submit_duration_seconds`, `smsg_wal_fsync_duration_seconds`, `smsg_dlr_turnaround_duration_seconds`, `smsg_webhook_rtt_duration_seconds`) and 23 operational counters/gauges across gRPC, DLQ, DLR, webhooks, CDR drops, cluster HA, auth cache/lockout, and idempotency.
- **WASM Tools, Scalar Playground & LLM Docs (`crates/smsg-wasm`, `site/`):** Feature-gated `smsg-core`/`smsg-sms`/`smsg-smpp` for `wasm32`, added `crates/smsg-wasm` powering browser-side SMS Segment/Cost/Trap Inspector & SMPP PDU Decoder on `https://smsg-rs.dev/tools/`, launched the self-hosted Scalar OpenAPI 3.1 Playground (`/reference/api-playground/`), auto-generated gRPC v2 docs (`/reference/grpc-v2/`), and enabled `starlight-llms-txt` (`/llms.txt` & `/llms-full.txt`).

### Changed
- **Removed `bincode 1.3` (`RUSTSEC-2025-0141`):** Eliminated `bincode` completely from workspace dependencies and `deny.toml` ignore rules.
- **Strict Bearer API Key auth:** `/v2/*` HTTP and gRPC v2 `Authorization: Bearer ...` headers now strictly require revocable `smsg_live_...` API keys (HTTP Basic auth remains supported for username/password credentials).

### Upgrading from v0.5.x
- **SQLite / PostgreSQL:** Upgrades in-place automatically via `sqlx::migrate!` (or explicitly via `smsg db migrate`) with zero config/CDR/ledger data loss.
- **Standalone `fjall` WAL/DLR & Cluster JetStream:** Because `bincode 1.3` (`RUSTSEC-2025-0141`) was removed in favor of versioned `prost` wire framing, drain active MT queues before upgrading and start `v0.6.0` with a clean `data_dir/{wal,dlr}` directory (standalone) or clean JetStream streams/KV buckets (cluster). Legacy `bincode` WAL/DLR records cannot be decoded by `v0.6.0`.

---

## [0.5.4] - 2026-12-08

### Added
- **Azure two-VM demo Terraform stack (`deploy/terraform/azure-demo/`):** Turnkey Terraform setup provisioning separate Gateway (`vm-smsg-gw`) and Simulator (`vm-smsg-sim`) Ubuntu 24.04 LTS VMs with automatic Caddy HTTPS, cloud-init hardening, optional Cloudflare DNS management, and an on-demand `demo.sh` start/stop/auto-shutdown controller ([#9](https://github.com/rozakbuhari/smsg-rs/pull/9)).
- **Bootstrap `http_bulk` authorization:** Support optional `http_bulk = true` on `[[bootstrap.users]]` (and `migrate jasmin` round-trip) so bootstrapped accounts can use gRPC `StreamSubmit` out of the box ([#9](https://github.com/rozakbuhari/smsg-rs/pull/9)).
- **Documentation site (`site/`):** Astro 5 + Starlight documentation site deployed to `https://smsg-rs.dev` via Cloudflare Pages ([#6](https://github.com/rozakbuhari/smsg-rs/pull/6), [#7](https://github.com/rozakbuhari/smsg-rs/pull/7)).

### Changed
- **Global `mimalloc` allocator:** Switched `smsg` to `mimalloc` (`0.1`, MIT), cutting post-burst RSS by 70–83% (eliminating glibc cross-thread arena bloat) while improving sustained SMPP+DLR throughput by +31% and halving p99 latency ([#9](https://github.com/rozakbuhari/smsg-rs/pull/9)).
- **Batched CDR persistence:** Coalesce up to 256 CDR events per batch into a single SQLite/PostgreSQL transaction (`CdrStore::apply_cdr_batch`), single JSONL flush, and single ring lock, with `32,768` channel capacity and 10-second rate-limited drop warnings (~4.6× higher SQLite CDR throughput, zero log storms) ([#9](https://github.com/rozakbuhari/smsg-rs/pull/9)).
- **Ping liveness response:** Updated Legacy HTTP (`:1401/ping`), REST (`:1402/ping`), and gRPC v2 (`Ping`) liveness responses to return `smsg-rs/PONG` instead of the legacy Jasmin pong string.

### Fixed
- **Unbounded `fjall` WAL/DLR journal growth (`0.jnl` leak) & burst memory reclaim:** Trigger `rotate_memtable()` on the active keyspace after reaping deleted WAL/DLR segments once disk usage crosses 72 MiB so `fjall` rotates and deletes stale `.jnl` files instead of growing unboundedly, and shrink empty `VecDeque`/`HashMap` buffers after large backlogs drain ([#9](https://github.com/rozakbuhari/smsg-rs/pull/9)).
- **Backpressure SMPP/HTTP/gRPC error mapping:** Map `StoreError::QueueFull` to `GatewayError::QueueFull` → SMPP `ESME_RMSGQFUL` (`0x14`), HTTP `503 Service Unavailable`, and gRPC `RESOURCE_EXHAUSTED` instead of generic `ESME_RUNKNOWNERR` (`0xFF`) ([#9](https://github.com/rozakbuhari/smsg-rs/pull/9)).

---

## [0.5.3] - 2026-12-07

### Added
- **Live TLS certificate hot-reload** across all native TLS listeners (`legacy_http`, `rest_http`, `admin_http`, `smpp_tls`, and `grpc`) via `POST /admin/tls/reload` (returning structured JSON `status`/`total`/`reloaded`/`failed`/`listeners`), Unix `SIGHUP`, and an automatic 30-second symlink-aware file watcher (keeping active certificates intact if reload fails).
- **Upstream SMPP client `interface_version`** configuration on SMPP connectors (`0x34` / `52` / `"3.4"` for SMPP v3.4 [default], or `0x50` / `80` / `"5.0"` for SMPP v5.0) across `[bootstrap.smpp_connectors]` and Admin API `POST`/`PATCH /admin/connectors/smpp`.
- **NATS `.creds` NKey/JWT authentication** wired via `async-nats` `nkeys` support for `[cluster].nats_creds_path`.
- **PostgreSQL `settled_bills` retention**: added `idx_settled_bills_created_at` index and automatic hourly batched 7-day pruning (matching standalone SQLite).
- **Community & project documentation**: added [ROADMAP.md](ROADMAP.md), [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md), `CHANGELOG.md`, and structured `.github/ISSUE_TEMPLATE/` YAML forms (including a Carrier Interop Quirk template).

### Changed
- Migrated PEM certificate/key parsing from unmaintained `rustls-pemfile` (`RUSTSEC-2025-0134`) to `rustls-pki-types` and switched default SMPP client TLS root CA loading to `rustls-native-certs`.
- Removed unused `aho-corasick` crate dependency from `smsg-router` and the workspace.
- Improved documentation accuracy across `README.md`, `config/smsg.example.toml`, and `docs/*.md` (clarifying SMPP PROXY protocol v2 as planned for `v0.7.0`, SMPP v5.0 scope excluding cell `broadcast_sm`, `compat.long_content_split` options, and benchmark burst vs. sustained 0-backlog parity context).

### Fixed
- **Prometheus `/metrics`:** Added compliant `# HELP` lines before every metric's `# TYPE` (all 49 families), switched `read_rss_bytes()` to parse Linux `/proc/self/status` `VmRSS:` (fixing hardcoded 4096-byte page assumptions on 16K/64K ARM64 kernels), and fixed placeholder/aliased `smppc_*` connector metrics (`smppc_connected_count`, `smppc_bound_count`, distinct PDU/enquire_link timestamps, and real `smppc_interceptor_error_count`).

---

## [0.5.2] - 2026-12-07

### Fixed
- `smsg-sim`: Drain trailing delivery receipts (DLRs) on SMPP TRX binds before unbinding during load tests ([#4](https://github.com/rozakbuhari/smsg-rs/pull/4)).

---

## [0.5.1] - 2026-12-07

### Fixed
- `smsgctl`: Decode redacted user and SMPP connector DTOs returned by the Admin API, and added a local Docker loadtest helper script ([#3](https://github.com/rozakbuhari/smsg-rs/pull/3)).

### Security
- Bumped `serde_json` to `1.0.157` addressing `RUSTSEC-2026-0649` and `RUSTSEC-2026-0650`.

---

## [0.5.0] - 2026-12-07

### Added
- **SMPP Load Test Web UI (`smsg sim web`)** and extended multi-bind ESME load generator with live SSE TPS/latency telemetry, TLS support, and encoding inspection ([#2](https://github.com/rozakbuhari/smsg-rs/pull/2)).
- **Native `rustls` TLS** on Legacy HTTP (`:1401`), REST/v2 (`:1402`), Admin (`:8991`), and gRPC (`:50051`) listeners alongside SMPP-over-TLS (`:2776`) ([#1](https://github.com/rozakbuhari/smsg-rs/pull/1)).
- **Structured NATS auth & TLS** configuration (`nats_token`, `nats_username`/`nats_password`, `nats_tls_enabled`, `nats_tls_ca_cert`) with URL userinfo redaction in logs ([#1](https://github.com/rozakbuhari/smsg-rs/pull/1)).
- **Trusted reverse-proxy client IP propagation** (`[security].trusted_proxies`) across HTTP, REST, Admin, and gRPC listeners ([#1](https://github.com/rozakbuhari/smsg-rs/pull/1)).
- **Readiness probe (`GET :1401/readyz`)** checking store/PostgreSQL/NATS readiness ([#1](https://github.com/rozakbuhari/smsg-rs/pull/1)).
- **Redacted Admin DTOs** (`RedactedUser`, `RedactedSmppClientConfig`) omitting password hashes and carrier credentials from Admin GET responses and Web UI ([#1](https://github.com/rozakbuhari/smsg-rs/pull/1)).
- **Carrier interoperability & billing controls:** `send_more_messages_to_send` (`0x0426` toggle), `apply_ton_npi_on_unknown`, `[compat].refund_on_permanent_failure` (default `true`, fixing `jookies/jasmin#603`), midnight-wrapping `TimeInterval` filters, and decoded `ShortMessage` regex matching ([#1](https://github.com/rozakbuhari/smsg-rs/pull/1)).

### Fixed & Hardened
- Comprehensive architecture, protocol, security, and Jasmin parity audit fixes across all 10 crates ([#1](https://github.com/rozakbuhari/smsg-rs/pull/1)):
  - **Storage & WAL:** Sealed and reaped WAL segments atomically after commit; fixed ledger split-billing escrow/corruption edge cases, cluster lease handling, and DLR reuse edge cases.
  - **Engine & Protocol:** Resolved audited SSRF, billing, ingress, routing, DLR, MO, webhook interceptor, SMPP codec/session, SMS encoding, and cluster HA bugs.
  - **HTTP & gRPC:** Enforced upfront `http_bulk` authorization, batch/stream/body size limits, request timeouts, and per-IP auth failure throttling with exponential lockout.
  - **Migration & Deploy:** Improved `smsg migrate jasmin` fidelity (preserving fine-grained authorizations, value filters, and mixed MO failover) and hardened Docker, Compose, HAProxy, Helm chart, systemd unit, and `deny.toml` configurations.

---

## Earlier Releases (`v0.1.0` – `v0.4.0`)

- **`v0.4.0` (2026-12-07):** Structured opt-in CDR event pipeline (`[cdr]` SQLite/PostgreSQL `submit_log`, JSONL, NATS `smsg.cdr.*`), delivery analytics API (`/admin/logs`, `/admin/analytics/{summary,daily}`), `QuotaThreshold` filter, partial `PATCH` updates for users & SMPP connectors, opt-in Admin CORS, full-CRUD embedded Web UI (`/ui`), and Helm `smppTls` / `cert-manager` support.
- **`v0.3.0` (2026-12-06):** Carrier interoperability enhancements (`auto_detect_ton_npi`, weighted route live effective shares, extended `smsgctl` commands).
- **`v0.2.1` (2026-12-06):** Native PostgreSQL TLS (`sslmode=require` / `verify-full` for Amazon RDS), fix for MD5-to-Argon2id upgrade race, and AWS EC2 production deployment guide.
- **`v0.2.0` (2026-12-05):** Operator UX (`smsgctl` CLI + REPL, embedded Web Admin UI, DLQ inspection/replay, dry-run route tester), OpenTelemetry OTLP tracing, structured audit logging, HMAC-SHA256 webhook signing, SMPP v5.0 carrier interop, nightly `cargo-fuzz` CI, and 3-node NATS JetStream R3 Raft benchmarks & failover verification.
- **`v0.1.1` (2026-12-05):** Automated multi-arch static binary & GHCR container releases, MD5-to-Argon2id revocation race fix, Rust `1.100` MSRV.
- **`v0.1.0` (2026-12-05):** Initial release — standalone (`fjall` WAL + SQLite) and active-active cluster (NATS JetStream + PostgreSQL) SMS gateway with Jasmin Legacy HTTP/REST/SMPP compatibility, gRPC v2 `StreamSubmit`, lock-free `ArcSwap` routing, race-free DLR rendezvous, and fenced SMSC bind leasing.

---

[Unreleased]: https://github.com/rozakbuhari/smsg-rs/compare/v0.6.0...HEAD
[0.6.0]: https://github.com/rozakbuhari/smsg-rs/compare/v0.5.4...v0.6.0
[0.5.4]: https://github.com/rozakbuhari/smsg-rs/compare/v0.5.3...v0.5.4
[0.5.3]: https://github.com/rozakbuhari/smsg-rs/compare/v0.5.2...v0.5.3
[0.5.2]: https://github.com/rozakbuhari/smsg-rs/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/rozakbuhari/smsg-rs/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/rozakbuhari/smsg-rs/compare/v0.4.0...v0.5.0
