---
title: Public Roadmap
description: Public roadmap for smsg-rs from v0.6.0 through v1.0.0 LTS, including the v1.x Stability Contract preview, licensing scope, and explicit non-goals.
---

`smsg-rs` is a dual-licensed (**`MIT OR Apache-2.0`**) carrier-grade SMS gateway written in Rust. This roadmap outlines the path from **`v0.6.0`** to a stable, production-certified **`v1.0.0` LTS** release and beyond.

:::tip[Licensing]
`smsg-rs` is open source under `MIT OR Apache-2.0`. The core SMS gateway, active-active HA clustering, APIs, CLI, official client SDKs, and essential production security and operations controls—including Admin RBAC, secret references, GDPR MSISDN controls, and signed SLSA/Cosign/SBOM releases—ship in the open-source distribution.
:::

---

## Guiding Principles

1. **Modern SMS Infrastructure & CPaaS Cost-Escape:** Beyond serving as a drop-in, pickle-free replacement for Jasmin SMS Gateway, `smsg-rs` targets fintech/OTP teams and messaging operators building resilient multi-provider BYOC routing (hybrid SMPP + HTTP egress, quality-based routing, hot-path Anti-AIT guardrails, and declarative regional compliance).
2. **One Static Binary, Workspace-Internal Crates:** Internal workspace crates remain internal to the repository rather than incurring premature `crates.io` library SemVer overhead. `smsg-rs` is distributed as signed static binaries, multi-arch Docker/GHCR images, Helm charts, and OS packages (with an internal `crates/smsg-wasm` target powering browser-side developer tools).
3. **Stability Before Freeze:** Storage wire formats, SQL migrations, and public HTTP/gRPC/config contracts are hardened and frozen *before* `v1.0.0`, so `v1.x` operators can perform zero-downtime rolling upgrades with confidence.
4. **Honesty in Documentation & Benchmarks:** Features are documented only as they actually behave in code; planned work is marked explicitly.

---

## Milestone Overview

```mermaid
flowchart TB
    subgraph P1["Phase 1 — Foundations & Hybrid Reach"]
        direction LR
        V053["v0.5.3<br/>Truth-in-Docs & Polish"] --> V060["v0.6.0 (Current)<br/>Foundations Freeze & API v2"]
        V060 --> V070["v0.7.0<br/>HTTP MT Egress & QBR"]
    end

    subgraph P2["Phase 2 — Compliance, Ops & LTS"]
        direction LR
        V080["v0.8.0<br/>Anti-AIT & Compliance"] --> V090["v0.9.0<br/>RBAC, Live Tap & SDKs"]
        V090 --> V100["v1.0.0 LTS<br/>Stability Freeze & Soak Cert"]
    end

    V070 --> V080
    V100 --> V110["v1.1+<br/>LCR, Multi-Tenant & Extensions"]
```

---

## Release Milestones

### `v0.5.3` — Truth-in-Docs & Community Readiness *(Completed)*

- Live TLS certificate hot-reload (`POST /admin/tls/reload`, `SIGHUP`, 30 s symlink-aware watcher), upstream SMPP `interface_version` (`3.4`/`5.0`), wired NATS `.creds`, PostgreSQL `settled_bills` retention, Prometheus `# HELP` & `/proc/self/status` `VmRSS:`, `rustls-pki-types`, and the Astro Starlight documentation site with auto-generated [SMPP Status Codes](/reference/smpp-status-codes/) & [TLV Reference](/reference/smpp-tlvs/).

### `v0.6.0` — Foundations Freeze & API v2 *(Current — Completed)*

- **Versioned Storage & Wire Formats:** Migrated all durable `fjall` WAL/DLQ/DLR records and NATS JetStream/KV envelopes to versioned, evolvable `prost` wire framing (`SMGW\x01`, `SMDL\x01`, `SMDR\x01`, `SMPO\x01`, `SMMT\x01`, `SMMP\x01`, `SMDP\x02`, `SMMO\x01`, `X-Smsg-Schema-Version: 1`); introduced checksummed `sqlx::migrate!` SQL migrations with PostgreSQL startup advisory lock (`7382910451234567`) and `smsg db migrate` CLI (reserving nullable `tenant_id`, `buy_rate_micros`, `margin_micros` hooks for `v1.1+`); added JetStream `max_bytes`/`max_msgs`/`max_age` safety caps on `SMSG_MT` and `SMSG_DLQ` plus configurable `pg_max_connections`.
- **Public API & Config Hardening:** Frozen `proto/smsg/v2/gateway.proto` (`int64 *_micros`, `DlrMethod`/`TlvValueType` enums, `idempotency_key`, `GetMessageStatus`, `grpc.health.v1`, `grpc.reflection.v1`, `buf.yaml` lint/breaking CI); completed HTTP `/v2` (`GET /v2/messages/{id}`, `GET /v2/balance`, `POST /v2/rate`, `Idempotency-Key`, RFC 9457 `application/problem+json`, revocable scoped `smsg_live_...` Bearer API keys via `/admin/api-keys`, OpenAPI 3.1.0 at `/openapi.json`); frozen `smsg.toml` `schema_version = 1` with `deny_unknown_fields`, canonical `tls_cert_path`/`tls_key_path`, and `[storage]`/`[wal]`/`[dlr]`/`[engine]`/`[http]`/`[grpc]`/`[cluster]` tuning knobs; shipped 6 lock-free Prometheus latency histograms + 23 operational counters/gauges (**78 families total**).
- **Interactive Browser Tools & Docs:** Added `crates/smsg-wasm` powering client-side SMS Segment/Encoding/Trap Inspector and SMPP v3.4/v5.0 PDU Decoder, self-hosted [Scalar OpenAPI 3.1 Playground](/reference/api-playground/), auto-generated [gRPC v2 Reference](/reference/grpc-v2/), and `starlight-llms-txt` (`/llms.txt` + `/llms-full.txt`).

### `v0.7.0` — Hybrid Protocol Reach & Resilient Routing

- **HTTP MT Egress Connectors (`HttpMtConnector`):** Generic templated HTTP/JSON/form outbound connectors + vendor presets (Twilio, Vonage, Telnyx, Infobip, Sinch, Plivo) + unified callback ingestion (`/callbacks/egress/{cid}`) into the race-free `DlrStore`.
- **Quality-Based Routing (QBR) & Circuit Breakers:** Lock-free sliding-window ASR, DLR latency, and carrier error-rate scoring; `SmartFailover` and `QualityWeighted` route kinds.
- **Carrier & Operational Parity:** **SMPP PROXY protocol v2** on the SMPP server listener; SMPP Server `QuerySm` and `SubmitMulti`; JSON/2xx webhook mode + webhook DLQ; graceful `/readyz` draining on `SIGTERM`.

### `v0.8.0` — Trust, Anti-AIT & Declarative Compliance

- **Hot-Path Anti-AIT (SMS Pumping) Guardrails:** Per-`(uid, dest)` and per-`(uid, prefix/N)` velocity caps, duplicate-burst suppression, and `POST /v2/conversions/{msg_id}` OTP conversion analytics.
- **Declarative Compliance:** Static and templated TLV injection (India TRAI DLT `0x1400–0x1403` + PE-TM SHA-256 chain helper, US 10DLC metadata), Sender ID governance, and built-in MO `STOP` suppression list.
- **Durable Scheduling & Events:** Storage-backed `schedule_at`, `DELETE /v2/messages/{id}` cancellation, recipient quiet-hours deferral, CloudEvents 1.0 CDR format, and streaming CSV/JSONL export (`GET /admin/logs/export`).

### `v0.9.0` — Security Hardening, Live Ops & Official SDKs *(RC Ramp)*

- Multi-key **Admin RBAC** (`superadmin`, `operator`, `billing`, `readonly`) with actor audit attribution; async DB-backed `AuditLogger` + `SIGHUP` log reopen; secret indirection (`env:` / `file:` / envelope encryption); optional server & NATS mTLS; GDPR MSISDN pseudonymization & erasure (`DELETE /admin/pii/msisdn/{addr}`).
- Post-TLS **`smsgctl tap`** live PDU inspector (PII-redacted by default); full `/ui` parity with strict CSP; official thin SDKs (**Rust, Go, Python, TypeScript**) with HMAC verifiers; full Helm parity + OCI publishing; `smsg healthcheck` + distroless Docker image; cut `v1.0.0-rc.1`.

### `v1.0.0` — LTS Freeze & Production Certification

- **Zero new features.** 72-hour continuous Standalone & 3-Node NATS R3 + PostgreSQL soak test; automated mixed-version rolling upgrade suite (`v0.9.x ↔ v1.0.0`); expanded `cargo-fuzz` & LCOV coverage gates; zero unmitigated RustSec advisories; SLSA Level 3 provenance, Cosign signing, SBOMs, and `.deb`/`.rpm`/Homebrew/`cargo-binstall` packaging.

---

## `v1.0.0` Compatibility & Stability Contract *(Preview)*

### SemVer-Protected Across `v1.x`

- Adjacent minor-version rolling upgrades (`v1.N ↔ v1.(N+1)`) across JetStream envelopes, standalone `fjall` WAL recovery, and expand-then-contract `sqlx::migrate!` schemas.
- Additive-only evolution for Legacy HTTP (`:1401`), Jasmin REST (`:1402`), HTTP `/v2/*`, Admin `/admin/v1/*`, gRPC `smsg.v2` (`buf breaking` enforced), and CloudEvents 1.0 CDR schemas.
- `smsg.toml` (`schema_version = 1`, `deny_unknown_fields`, 2-minor deprecation window), `smsgctl --json` keys/exit codes, documented Prometheus metric names/labels, and signed release artifacts.

### Explicitly Outside `v1.0` SemVer Guarantees

- Workspace-internal Rust crate APIs (`crates/smsg-*`), embedded `/ui` HTML/CSS/DOM, `smsg sim` testing flags/UI, human-readable non-`--json` CLI/log text, and `smsg_experimental_*` metrics.

---

## Post-1.0 (`v1.1+`) & Permanent Non-Goals

- **Post-1.0 Exploration (`v1.1+`, prioritized after `v1.0` adoption):** Full A-Z LCR buy/sell rate cards & negative-margin guard, full multi-tenant reseller hierarchy, native MNP/HLR hooks, OIDC/SAML SSO, native Kafka CDR sink, declarative PG `submit_log` partitioning, `smsg backup` CLI, and Terraform Provider / Kubernetes Operator.
- **Longer-Term Exploration (`v1.2+`):** Sandboxed WASM Component-Model in-process interceptors (`wasmtime` with fuel budgets), SMPP transparent edge proxy / multiplexer mode, and SMPP v5.0 Cell Broadcast (`broadcast_sm*`).
- **Permanent Non-Goals:** Marketing CRM / campaign UIs, financial invoicing / tax / Stripe ERP, monolithic WhatsApp/RCS rich-media state machines, hardware GSM modems / SIM farms / MMSC, core SS7/SIGTRAN/MAP signaling, and unsandboxed Python `pickle` or arbitrary in-process script execution (`EvalPyFilter`).
