# `smsg-rs` Public Roadmap

`smsg-rs` is a dual-licensed (`MIT OR Apache-2.0`) carrier-grade SMS gateway written in Rust. This roadmap outlines the path from `v0.6.0` to a stable, production-certified **`v1.0.0` LTS** release and beyond.

> **Licensing:** `smsg-rs` is open source under `MIT OR Apache-2.0`. The core SMS gateway, active-active HA clustering, APIs, CLI, official client SDKs, and essential production security and operations controls—including Admin RBAC, secret references, GDPR MSISDN controls, and signed SLSA/Cosign/SBOM releases—ship in the open-source distribution.

---

## Guiding Principles

1. **Primary Focus — Modern SMS Infrastructure & CPaaS Cost-Escape:** Beyond serving as a drop-in, pickle-free replacement for Jasmin SMS Gateway, `smsg-rs` targets fintech/OTP teams and messaging operators building resilient multi-provider BYOC routing (hybrid SMPP + HTTP egress, quality-based routing, hot-path Anti-AIT guardrails, and declarative regional compliance).
2. **One Static Binary, Workspace-Internal Crates:** Internal workspace crates remain internal to this repository rather than incurring premature `crates.io` library SemVer overhead. `smsg-rs` is distributed as signed static binaries, multi-arch Docker/GHCR images, Helm charts, and OS packages (with an internal `crates/smsg-wasm` target powering browser-side developer tools).
3. **Stability Before Freeze:** Storage wire formats, SQL migrations, and public HTTP/gRPC/config contracts are hardened and frozen *before* `v1.0.0`, so `v1.x` operators can perform zero-downtime rolling upgrades with confidence.
4. **Honesty in Documentation & Benchmarks:** Features are documented only as they actually behave in code; planned work is marked explicitly.

---

## Milestone Overview

```mermaid
flowchart LR
    V053["v0.5.3\nTruth-in-Docs & Repo Polish"] --> V060["v0.6.0\nFoundations Freeze & API v2"]
    V060 --> V070["v0.7.0\nHTTP MT Egress & QBR"]
    V070 --> V080["v0.8.0\nAnti-AIT & Compliance"]
    V080 --> V090["v0.9.0\nRBAC, Live Tap & SDKs"]
    V090 --> V100["v1.0.0\nLTS Freeze & Soak Cert"]
    V100 --> V110["v1.1+\nLCR, Multi-Tenant & Extensions"]

    V053 -.-> W1["Docs Site Soft Launch\n(Cloudflare Pages / Starlight)"]
    V060 -.-> W2["Browser WASM Tools 1 & 2\n+ Scalar OpenAPI Playground"]
    V070 -.-> W3["Public Launch\n+ Hybrid BYOC Guides"]
    V080 -.-> W4["Browser WASM Tools 3 & 4\n+ Compliance Guides"]
```

---

## Release Milestones

### `v0.5.3` — Truth-in-Docs & Community Readiness *(Completed)*

Closes every doc-vs-code discrepancy and establishes community repository health prior to the public docs site soft launch.

- **Core Fixes:**
  - Live TLS certificate hot-reload (`POST /admin/tls/reload`, Unix `SIGHUP`, and periodic file-mtime watching) across SMPP (`:2776`), HTTP/REST (`:1401`/`:1402`), Admin (`:8991`), and gRPC (`:50051`).
  - Upstream SMPP client `interface_version` (`0x34` v3.4 default / `0x50` v5.0) configuration and negotiation.
  - Wired NATS `.creds` NKey/JWT authentication (`async-nats/nkeys`).
  - PostgreSQL `settled_bills` `created_at` index and 7-day automatic pruning (matching standalone SQLite).
  - Prometheus `/metrics` `# HELP` exposition lines, OS-independent RSS page sizing (fixing 16K/64K ARM64 kernels), and accurate `smppc_*` connector metrics.
  - Replaced unmaintained `rustls-pemfile` (`RUSTSEC-2025-0134`) with `rustls-pki-types` and removed unused `aho-corasick`.
- **Community & Docs:**
  - Added `ROADMAP.md`, [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md), [CHANGELOG.md](CHANGELOG.md), and structured GitHub issue forms (including a dedicated Carrier Interop Quirk template).
  - Clarified SMPP PROXY protocol v2 (`v0.7.0`), SMPP v5.0 scope (`excl. cell broadcast_sm`), and benchmark burst vs. sustained parity context.
- **Web & Docs Track:**
  - Scaffold Astro 5 + Starlight documentation site on Cloudflare Pages (`site/`), split monolithic docs into Diátaxis sections, and auto-generate the SMPP Status Code & TLV Reference.

---

### `v0.6.0` — Foundations Freeze & API v2 *(Current — Completed)*

Replaces pre-1.0 binary/SQL internals and locks down the v1.0-bound wire, API, configuration, and telemetry contracts.

- **Versioned Storage & Wire Formats:**
  - [x] Migrated all durable `fjall` WAL/DLQ/DLR records and NATS JetStream/KV envelopes (`SMSG_MT`, `SMSG_DLQ`, `SMSG_DLR`, `SMSG_DLR_PENDING`, `SMSG_ESME_DELIVER`, `SMSG_MO_REASSEMBLY`) to versioned, evolvable `prost` wire framing (`SMGW\x01`, `SMDL\x01`, `SMDR\x01`, `SMPO\x01`, `SMMT\x01`, `SMMP\x01`, `SMDP\x02`, `SMMO\x01`) with `X-Smsg-Schema-Version: 1` headers (removing `RUSTSEC-2025-0141`).
  - [x] Introduced checksummed `sqlx::migrate!` SQL migrations for SQLite and PostgreSQL (with PostgreSQL startup advisory lock `7382910451234567` and `smsg db migrate`), reserving non-breaking nullable schema hooks (`tenant_id`, `buy_rate_micros`, `margin_micros`) for `v1.1+`.
  - [x] Added NATS JetStream `max_bytes` / `max_msgs` / `max_age` safety caps on `SMSG_MT` and `SMSG_DLQ`, plus configurable `pg_max_connections`.
- **Public API & Config Hardening:**
  - [x] **gRPC v2 (`proto/smsg/v2/gateway.proto`):** Switched monetary fields to fixed-point `int64 *_micros`, added typed proto enums (`DlrMethod`, `TlvValueType`), `idempotency_key` / `idempotency_replayed`, `GetMessageStatus`, `grpc.health.v1`, `grpc.reflection.v1`, revocable `Bearer smsg_live_...` auth, and `buf.yaml` (`buf lint` / `buf breaking`) CI enforcement.
  - [x] **HTTP `/v2`:** Completed resource model (`GET /v2/messages/{id}`, `GET /v2/balance`, `POST /v2/rate`), `Idempotency-Key` deduplication, RFC 9457 `application/problem+json` errors, dedicated scoped revocable `smsg_live_...` Bearer API keys (`/admin/api-keys`), and published OpenAPI 3.1.0 specification (`/openapi.json`, `crates/smsg-http/openapi/v2.json`).
  - [x] **Configuration (`smsg.toml`):** Added `schema_version = 1`, `deny_unknown_fields`, canonical `tls_cert_path`/`tls_key_path`, and exposed `[storage]`/`[wal]`/`[dlr]`/`[engine]`/`[http]`/`[grpc]`/`[cluster]` tuning knobs.
  - [x] **Observability:** Added 6 lock-free Prometheus latency histograms and 23 operational counters/gauges across gRPC, DLQ, DLR, CDR-drop, webhook, auth, idempotency, and HA (78 families total).
- **Web & WASM Track (`crates/smsg-wasm`):**
  - [x] Feature-gated internal crates (`smsg-core`, `smsg-sms`, `smsg-smpp`) for `wasm32-unknown-unknown` to power 100% client-side browser utilities at `https://smsg-rs.dev/tools/`:
    1. **SMS Segment, Cost & Trap Inspector** (GSM-7/UCS-2/NLI cost-bomb highlighter, 1-click GSM-7 sanitize, UDH8/SAR hex preview, TON/NPI inspector).
    2. **SMPP v3.4/v5.0 PDU Hex Decoder & DLR Parser** (byte-to-field inspector, TLV decoder, automatic `deliver_sm` receipt parsing).
  - [x] Launched the self-hosted **Scalar OpenAPI 3.1 Playground** (`/reference/api-playground/`), auto-generated gRPC v2 reference (`/reference/grpc-v2/`), and `/llms.txt` + `/llms-full.txt`.

---

### `v0.7.0` — Hybrid Protocol Reach & Resilient Routing

Unlocks modern multi-provider BYOC deployments by bridging SMPP and HTTP/REST carriers with real-time quality-aware routing.

- **HTTP MT Egress Connectors (`HttpMtConnector`):**
  - Generic templated HTTP/JSON/form outbound MT connectors with built-in vendor presets (Twilio, Vonage, Telnyx, Infobip, Sinch, Plivo).
  - Unified callback ingestion (`/callbacks/egress/{cid}`) feeding the existing race-free `DlrStore`—enabling seamless SMPP ↔ HTTP hybrid failover and CPaaS cost-escape.
- **Quality-Based Routing (QBR) & Circuit Breakers:**
  - Lock-free sliding-window ASR, DLR latency, and carrier error-rate scoring built on `submit_error_retrial_policy`.
  - Error-code-aware carrier circuit breakers with `SmartFailover` and `QualityWeighted` route kinds.
- **Carrier & Operational Parity:**
  - **SMPP PROXY protocol v2** on the SMPP server listener (preserving real ESME client IPs behind HAProxy/Envoy/NLB for `smpps.ip_allowlist` and per-IP auth lockout).
  - SMPP Server `QuerySm` and `SubmitMulti` support.
  - Modern JSON/2xx webhook mode alongside Jasmin `ACK/Jasmin` parity, plus a DLR/MO webhook Dead-Letter Queue.
  - Graceful `/readyz` draining state on `SIGTERM` before listener shutdown.
- **Web & Launch Track:**
  - Public launch with engineering deep-dives (lock-free `ArcSwap`/RoaringBitmap routing, fenced HA, reproducible benchmarks), **HTTP ↔ SMPP Hybrid & BYOC Failover Guide**, and **Routing Cookbook**.

---

### `v0.8.0` — Trust, Anti-AIT & Declarative Compliance

Protects OTP/transactional traffic against SMS pumping (AIT) and automates regional telecom compliance on the hot path.

- **Hot-Path Anti-AIT (SMS Pumping) Guardrails:**
  - Lock-free per-`(uid, dest)` and per-`(uid, prefix/N)` velocity caps, duplicate-burst suppression, and `POST /v2/conversions/{msg_id}` OTP conversion analytics.
- **Declarative Regional Compliance:**
  - Extend `SmppClientConfig.custom_tlvs` (`TlvRule`) with static and templated TLV injection (e.g., India TRAI DLT `0x1400–0x1403` + PE-TM SHA-256 chain helper, US 10DLC metadata).
  - Sender ID governance (allowlist, fallback, and rewrite rules).
  - Built-in MO `STOP` suppression list.
- **Durable Scheduling & Event Streaming:**
  - Storage-backed `schedule_at` (replacing ephemeral in-memory batch sleeps), `DELETE /v2/messages/{id}` cancellation, and opt-in recipient quiet-hours deferral.
  - CloudEvents 1.0 CDR envelope format and streaming CSV/JSONL log export (`GET /admin/logs/export`).
- **Web & WASM Track:**
  - Extract a pure `jcli` parser to power **WASM Tool 3 (Safe Jasmin `jcli` → `smsg-rs` Translator)** (refusing `.jasmin` pickle uploads with a CWE-502 explanation) and **Tool 4 (Interactive Benchmark & Cluster Sizing Explorer)**.
  - Publish Regional Compliance Guides (DLT, 10DLC, SSIR/MEF).

---

### `v0.9.0` — Security Hardening, Live Ops & Official SDKs *(RC Ramp)*

Completes operational ergonomics, security controls, client SDKs, and packaging ahead of the `v1.0.0` release candidate.

- **Security & Compliance:**
  - Multi-key **Admin RBAC** (`superadmin`, `operator`, `billing`, `readonly`) with actor audit attribution.
  - Async non-blocking DB-backed `AuditLogger` + `SIGHUP` log-file reopen for `logrotate`.
  - Secret indirection (`env:` / `file:` or envelope-encrypted secret references) so carrier passwords are never stored in plaintext DB JSON.
  - Optional server-side mTLS (SMPP, HTTP, Admin, gRPC) and NATS client mTLS.
  - GDPR MSISDN pseudonymization and erasure (`DELETE /admin/pii/msisdn/{addr}`).
- **Live Ops & Control-Plane Parity:**
  - Post-TLS **`smsgctl tap`** live PDU inspector (PII-redacted by default; audited `--include-body`).
  - Full `/ui` parity (Interceptors, Audit Logs, Daily Analytics charts, strict CSP without `'unsafe-inline'`).
  - Full `smsgctl` parity, `--password-stdin`, `--ca-cert`, and shell completions.
  - Auth-gate `smsg sim web` and restrict target dialing by default.
- **SDKs & Packaging:**
  - Official thin client SDKs (**Rust, Go, Python, TypeScript**) with HMAC webhook signature verifiers.
  - Full Helm chart `smsg.toml` parity, `ServiceMonitor`, and OCI chart publishing (`ghcr.io`).
  - Built-in `smsg healthcheck` subcommand and distroless container image.
- **Milestone Output:** Cut `v1.0.0-rc.1` for community soak testing.

---

### `v1.0.0` — LTS Freeze & Production Certification

**Zero new features.** Dedicated stabilization, endurance testing, and supply-chain verification:

- 72-hour continuous Standalone and 3-Node NATS R3 + PostgreSQL soak certification (verifying zero RSS/FD leaks, WAL reaping, DLR eviction, and PostgreSQL pruning).
- Automated mixed-version rolling upgrade suite (`v0.9.x ↔ v1.0.0`) across SQL, WAL, and JetStream.
- Expanded `cargo-fuzz` targets (`smsg-sms`, `smsg-http`, `smsg-store`) and broader CI LCOV gates (`smsg-store` ledger/WAL, `smsg-engine` billing/DLR).
- Clear remaining ignored `deny.toml` advisories (`scc 3.x`, `sqlx 0.9` / system SQLite, `chrono` replacement).
- Signed releases with SLSA Level 3 build provenance, Cosign signatures, CycloneDX/SPDX SBOMs, and `.deb` / `.rpm` / Homebrew / `cargo-binstall` packages.
- Snapshot versioned `v1.0` documentation and publish the final Stability Contract.

---

## `v1.0.0` Compatibility & Stability Contract *(Preview)*

Starting at `v1.0.0`, `smsg-rs` commits to the following Semantic Versioning boundaries across the `v1.x` lifecycle:

### SemVer-Protected Across `v1.x`

- **Rolling Upgrades & Storage:** Adjacent minor-version rolling upgrades (`v1.N ↔ v1.(N+1)`) across NATS JetStream wire envelopes, standalone `fjall` WAL recovery, and expand-then-contract `sqlx::migrate!` SQLite/PostgreSQL schemas.
- **Network APIs:** Additive-only evolution for Legacy HTTP (`:1401`), Jasmin REST (`:1402`), HTTP `/v2/*`, Admin `/admin/v1/*`, gRPC `smsg.v2` (enforced via `buf breaking` in CI), and CloudEvents 1.0 CDR schemas.
- **Configuration & Automation:** `smsg.toml` (`schema_version = 1`, validated with `deny_unknown_fields`, with a minimum 2-minor-release deprecation window before removing deprecated keys), `smsgctl --json` output keys and exit codes, documented Prometheus metric names/labels, and signed release artifacts.

### Explicitly Outside `v1.0` SemVer Guarantees

- All workspace-internal Rust crate APIs (`crates/smsg-*` remain internal to this workspace and are not published as stable `crates.io` libraries).
- Embedded `/ui` HTML/CSS/DOM structure.
- `smsg sim` testing and load-generation flags/UI.
- Human-readable non-`--json` CLI output and unstructured log text.
- Metrics prefixed with `smsg_experimental_*`.

---

## Post-1.0 (`v1.1+`) & Explicit Non-Goals

Deferring heavyweight aggregator extensions until `v1.1+` keeps `v1.0.0` focused and shippable while reserving non-breaking schema hooks (`tenant_id`, `buy_rate_micros`, `margin_micros`) in `v0.6.0`:

- **Post-1.0 Exploration (`v1.1+`, prioritized after `v1.0` adoption):**
  - Full A-Z Least-Cost Routing (LCR) buy/sell rate cards and negative-margin guard.
  - Full multi-tenant reseller hierarchy (`Tenant → Group → User`).
  - Native MNP/HLR lookup hooks with TTL cache (already achievable pre-1.1 via HTTP `mt_interceptors`).
  - OIDC/SAML SSO for Admin/UI (achievable pre-1.1 via `oauth2-proxy`).
  - Native Kafka CDR sink, declarative PostgreSQL `submit_log` partitioning, online `smsg backup` CLI, and Terraform Provider / Kubernetes Operator.
- **Longer-Term Exploration (`v1.2+`):**
  - Sandboxed WASM Component-Model in-process interceptors (`wasmtime` with deterministic fuel budgets).
  - SMPP transparent edge proxy / multiplexer mode.
  - SMPP v5.0 Cell Broadcast (`broadcast_sm`, `query_broadcast_sm`, `cancel_broadcast_sm`).
- **Permanent Non-Goals (Out of Core Scope):**
  - Marketing CRM, audience segmentation, or campaign management UIs.
  - Financial invoicing, tax calculation, or Stripe/ERP billing systems.
  - Monolithic WhatsApp Business or RCS rich-media state machines (keep `smsg-rs` as the SMS/SMPP core with a clean `HttpMtConnector` / webhook orchestration boundary).
  - Hardware GSM modems, SIM farms, or MMSC multimedia relays.
  - Core SS7 / SIGTRAN / MAP telecom signaling stacks.
  - Unsandboxed Python `pickle` or in-process arbitrary script execution (`EvalPyFilter`).

---

## Contributing to the Roadmap

Have a carrier interop requirement or want to help build a milestone item? See [CONTRIBUTING.md](CONTRIBUTING.md) and open an issue using our GitHub issue templates to discuss design details before writing code.
