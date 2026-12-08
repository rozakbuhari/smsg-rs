---
title: Security Policy
description: Supported versions, private vulnerability reporting guidelines, response SLAs, security design highlights, and deployment trust boundaries for smsg-rs.
---

## Supported Versions

`smsg-rs` is currently in pre-1.0 (`0.x`) development. Security fixes are released on the latest minor release line only:

| Version | Supported |
|---|---|
| `0.6.x` (latest: `v0.6.0`) | **Supported** |
| `< 0.6.0` | **Unsupported** — please upgrade to the latest `0.6.x` release |

Once `v1.0.0` is released, supported LTS release lines will be tracked here.

---

## Reporting a Vulnerability

:::danger[Private Disclosure Only]
**Please do NOT open a public GitHub issue, discussion, or pull request for suspected security vulnerabilities.**
:::

Report vulnerabilities privately through **GitHub Private Security Advisories**:

- **Direct link:** [Report a vulnerability on GitHub](https://github.com/rozakbuhari/smsg-rs/security/advisories/new)
- Or navigate to the **Security** tab of `rozakbuhari/smsg-rs` → **Advisories** → **Report a vulnerability**.

### What to Include

- `smsg --version` (or exact commit SHA) and deployment mode (`standalone` or `cluster`).
- Affected surface (Legacy HTTP `:1401`, REST/v2 `:1402`, gRPC `:50051`, SMPP `:2775`/`:2776`, Admin `:8991`, `smsgctl`, or storage/cluster layer).
- Step-by-step reproduction instructions, proof-of-concept request, or **sanitized** SMPP PDU hex dump (redact real phone numbers, credentials, and message content).
- Potential impact and any suggested remediation.

### Response Timelines

| Milestone | Target |
|---|---|
| **Initial acknowledgement** | Within **48 hours** |
| **Triage & severity assessment** | Within **5 business days** |
| **Fix & coordinated disclosure** | Targeted within **7–14 days** for Critical/High issues and **30 days** for Medium/Low issues, coordinated with the reporter before public disclosure |

---

## Security Design Highlights

- **Zero `pickle` execution (CWE-502):** `smsg-rs` refuses Python `pickle` files and never executes untrusted code during deserialization or routing. All wire and storage envelopes use strictly typed Rust schemas.
- **Credential & authentication hardening:** Passwords are hashed with **Argon2id** (bounded concurrency via semaphore) and verified through a keyed-BLAKE3 `AuthCache` with `0 ms` epoch-based revocation lag and per-IP exponential lockout on failed attempts. Admin API tokens use constant-time comparison (`subtle`) and Admin GET endpoints redact stored secrets.
- **SSRF-guarded, HMAC-signed webhooks:** Outbound DLR, MO, batch, and interceptor HTTP callbacks resolve DNS through an SSRF-safe pinned resolver blocking loopback, RFC1918 private, link-local, CGNAT/Tailscale, and IPv4-mapped IPv6 targets with HTTP redirects disabled by default (`[security].allow_private_webhooks = false`). Optional HMAC-SHA256 signing (`X-Smsg-Timestamp` + `X-Smsg-Signature`) authenticates callbacks.
- **Native `rustls` TLS with hot-reload:** SMPP (`:2776`), HTTP/REST (`:1401`/`:1402`), Admin (`:8991`), and gRPC (`:50051`) support native TLS 1.2/1.3 certificate loading and live reload (`POST /admin/tls/reload`, `SIGHUP`, and automatic 30-second file-mtime watching).
- **Privacy & auditability by default:** `[logging].log_privacy = true` redacts SMS bodies and credentials from structured logs. Control-plane mutations and authentication denials are recorded to the structured `smsg_audit` trail (`GET /admin/audit` and optional append-only JSONL).
- **Continuous verification & supply-chain checks:** Nightly `cargo-fuzz` jobs exercise the SMPP PDU decoder and stateful SMPP server session (`12.9M+` executions, `0` crashes); every PR runs `cargo-deny` enforcing permissive licensing (`MIT OR Apache-2.0`, zero GPL/AGPL/MPL) and RustSec advisory checks.

---

## Deployment Security Boundaries

Please observe these operational trust boundaries (see [Security Hardening Guide](/guides/security-hardening/) for step-by-step setup):

- **Admin API & Web UI (`:8991`):** Loopback or private management networks only (isolated on a `ClusterIP` Service in Helm). Never expose `:8991` publicly or enable `admin.insecure_dev_admin = true` outside local development.
- **Prometheus `/metrics` (`:1401/metrics`):** Block `/metrics` at edge load balancers or isolate it onto `[http].metrics_bind` with `[http].expose_metrics = false`.
- **Simulators (`smsg sim ...`):** Intended for local or isolated staging environments only, not public internet exposure.
- **Reverse-proxy client IPs:** Only list load balancers you control in `[security].trusted_proxies`, and never leave `allow_private_webhooks = true` in multi-tenant environments where untrusted clients supply `dlr-url`.
