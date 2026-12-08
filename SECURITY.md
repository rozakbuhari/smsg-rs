# Security Policy

## Supported Versions

`smsg-rs` is currently in pre-1.0 (`0.x`) development. Security fixes are released on the latest minor release line only:

| Version | Supported |
|---|---|
| `0.6.x` (latest) | :white_check_mark: Supported |
| `< 0.6.0` | :x: Unsupported — please upgrade to the latest `0.6.x` release |

Once `v1.0.0` is released, supported LTS release lines will be tracked in this table.

---

## Reporting a Vulnerability

**Please do NOT open a public GitHub issue, discussion, or pull request for suspected security vulnerabilities.**

Report vulnerabilities privately through **GitHub Private Security Advisories**:

- **Direct link:** <https://github.com/rozakbuhari/smsg-rs/security/advisories/new>
- Or navigate to the **Security** tab of `rozakbuhari/smsg-rs` → **Advisories** → **Report a vulnerability**.

### What to Include

To help us reproduce and triage quickly, please include:

- `smsg --version` (or exact commit SHA) and deployment mode (`standalone` or `cluster`).
- Affected surface (Legacy HTTP `:1401`, REST/v2 `:1402`, gRPC `:50051`, SMPP `:2775`/`:2776`, Admin `:8991`, `smsgctl`, or storage/cluster layer).
- Step-by-step reproduction instructions, proof-of-concept request, or **sanitized** SMPP PDU hex dump (redact real phone numbers, credentials, and message content).
- Potential impact and any suggested remediation.

### Response Timelines

We aim to follow these response targets for private vulnerability reports:

| Milestone | Target |
|---|---|
| **Initial acknowledgement** | Within **48 hours** |
| **Triage & severity assessment** | Within **5 business days** |
| **Fix & coordinated disclosure** | Targeted within **7–14 days** for Critical/High issues and **30 days** for Medium/Low issues, coordinated with the reporter before public disclosure |

---

## Security Design Highlights

`smsg-rs` is built with defense-in-depth for carrier-facing telecom infrastructure:

- **Zero `pickle` execution (CWE-502):** `smsg-rs` refuses Python `pickle` files and never executes untrusted code during deserialization or routing. All wire and storage envelopes use strictly typed Rust schemas.
- **Credential & authentication hardening:** Passwords are hashed with **Argon2id** (bounded concurrency via semaphore) and verified through a keyed-BLAKE3 `AuthCache` with `0 ms` epoch-based revocation lag and per-IP exponential lockout on failed attempts. Admin API tokens use constant-time comparison (`subtle`) and Admin GET endpoints redact stored secrets.
- **SSRF-guarded, HMAC-signed webhooks:** Outbound DLR, MO, batch, and interceptor HTTP callbacks resolve DNS through an SSRF-safe resolver that blocks loopback, RFC1918 private, link-local, CGNAT/Tailscale, and IPv4-mapped IPv6 targets with HTTP redirects disabled by default (`[security].allow_private_webhooks = false`). Optional HMAC-SHA256 signing (`X-Smsg-Timestamp` + `X-Smsg-Signature`) authenticates callbacks.
- **Native `rustls` TLS with hot-reload:** SMPP (`:2776`), HTTP/REST (`:1401`/`:1402`), Admin (`:8991`), and gRPC (`:50051`) support native TLS 1.2/1.3 certificate loading and live reload (`POST /admin/tls/reload`, `SIGHUP`, and automatic file-mtime watching).
- **Privacy & auditability by default:** `[logging].log_privacy = true` redacts SMS bodies and credentials from structured logs. Control-plane mutations and authentication denials are recorded to the structured `smsg_audit` trail (`GET /admin/audit` and optional append-only JSONL).
- **Continuous verification & supply-chain checks:** Nightly `cargo-fuzz` jobs exercise the SMPP PDU decoder and stateful SMPP server session; every PR runs `cargo-deny` to enforce permissive licensing (`MIT OR Apache-2.0`, zero GPL/AGPL/MPL) and track RustSec advisories.

---

## Deployment Security Boundaries (Out-of-Scope Misconfigurations)

Please note the intended trust boundaries when operating `smsg-rs`:

- **Admin API & Web UI (`:8991`):** Designed for loopback or private management networks only (protected by `ClusterIP` isolation in the Helm chart). Never expose `:8991` directly to the public internet or enable `admin.insecure_dev_admin = true` outside local development.
- **Prometheus `/metrics` (`:1401/metrics`):** Block `/metrics` at your edge load balancer/proxy (as configured in [deploy/haproxy/haproxy.cfg](deploy/haproxy/haproxy.cfg)) so internal counters are scraped only from trusted monitoring networks.
- **Simulators (`smsg sim ...`):** `smsg sim smsc`, `smsg sim esme`, `smsg sim grpc`, `smsg sim sink`, and `smsg sim web` are testing/load-generation utilities intended for local or isolated staging environments, not public internet exposure.
- **Reverse-proxy client IPs:** Only add load balancers you control to `[security].trusted_proxies`. Do not leave `allow_private_webhooks = true` in multi-tenant environments where untrusted clients supply `dlr-url` values.
