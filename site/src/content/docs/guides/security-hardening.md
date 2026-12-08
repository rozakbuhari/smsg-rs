---
title: Security Hardening Guide
description: Production security hardening for smsg-rs covering zero-pickle posture, Argon2id and IP lockouts, native TLS with live hot-reload, SSRF-pinned HMAC webhooks, NATS .creds and TLS, and Admin isolation.
---

`smsg-rs` is engineered with defense-in-depth for internet-facing telecom infrastructure. Follow this guide before exposing a gateway to live ESMEs, API clients, or upstream carriers.

---

## 1. Zero-Pickle Deserialization Posture (CWE-502)

`smsg-rs` **never executes Python `pickle` files** or in-process arbitrary script filters (`EvalPyFilter`). All storage records, cluster envelopes, and migration inputs use strictly typed Rust schemas. When migrating from Jasmin, always export via `jcli` text or structured JSON—see [Migrating from Jasmin](/getting-started/migrating-from-jasmin/).

---

## 2. Credential Hardening, AuthCache & Per-IP Lockout

- **Argon2id hashing:** User passwords are hashed with Argon2id (bounded concurrency via `Semaphore` to prevent CPU exhaustion under credential-stuffing floods).
- **Revocable scoped Bearer API keys (`v0.6.0`):** For HTTP `/v2/*` and gRPC v2 clients, mint dedicated `smsg_live_<prefix>_<secret>` API keys via `POST /admin/api-keys` with least-privilege scopes (`messages:write`, `messages:read`, `balance:read`, `rate:read`). Only BLAKE3 hashes are stored, non-`smsg_live_` Bearer tokens are strictly rejected, and `DELETE /admin/api-keys/{id}` revokes keys immediately.
- **Zero-lag revocation:** Verified logins are cached in a keyed-BLAKE3 `AuthCache` bound to `user.auth_epoch`. Disabling, banning, or changing a user's password increments `auth_epoch` and invalidates the cache in **0 ms** (18 ms across cluster nodes) while actively unbinding live SMPP server sessions.
- **Per-IP failure throttling:** Repeated failed authentications trigger exponential per-IP lockout across HTTP, REST, v2, gRPC, Admin, and SMPP.
- **Reverse-proxy client IPs:** If HTTP/REST/v2/Admin/gRPC sit behind HAProxy, Envoy, or an ALB, explicitly configure `[security].trusted_proxies`:

```toml
[security]
# Only list proxy CIDRs you control; empty = always use direct TCP peer IP.
trusted_proxies = ["10.0.0.0/8"]
```

:::note[SMPP Proxy Client IPs]
**SMPP PROXY protocol v2** is planned for `v0.7.0` (not yet implemented in `v0.6.0`). To preserve real ESME client IPs for `user.smpps.ip_allowlist` and SMPP per-IP lockout today, accept ESME connections directly or behind an L4 load balancer with client IP preservation enabled (e.g. AWS NLB).
:::

---

## 3. Native `rustls` TLS & Live Certificate Hot-Reload

Every network listener supports native TLS 1.2/1.3 via `rustls` (no external `stunnel` required):

```toml
[http]
legacy_bind = "0.0.0.0:1401"
rest_bind = "0.0.0.0:1402"
tls_cert_path = "/etc/smsg/tls/http.crt"      # or separate legacy_tls_cert_path / rest_tls_cert_path
tls_key_path = "/etc/smsg/tls/http.key"

[smpp_server]
bind = "0.0.0.0:2775"
tls_bind = "0.0.0.0:2776"
tls_cert_path = "/etc/smsg/tls/smpp.crt"
tls_key_path = "/etc/smsg/tls/smpp.key"

[grpc]
bind = "0.0.0.0:50051"
tls_cert_path = "/etc/smsg/tls/grpc.crt"
tls_key_path = "/etc/smsg/tls/grpc.key"

[admin]
bind = "127.0.0.1:8991"
tls_cert_path = "/etc/smsg/tls/admin.crt"
tls_key_path = "/etc/smsg/tls/admin.key"
```

### Zero-Downtime Certificate Reload (v0.5.3)

All configured native TLS listeners (`legacy_http`, `rest_http`, `admin_http`, `smpp_tls`, and `grpc`) reload certificates live without dropping existing sessions or restarting `smsg`:

1. **Admin API (`POST /admin/tls/reload`):**
   ```bash
   curl -s -X POST https://127.0.0.1:8991/admin/tls/reload \
     -H "Authorization: Bearer $SMSG_ADMIN_TOKEN"
   ```
   Returns `200 OK` with per-listener status (`status`, `total`, `reloaded`, `failed`, `listeners`), or `500` if any listener failed (healthy listeners still reload while failed listeners keep their previously active certificates). Audited as `tls.reload`.
2. **Unix `SIGHUP`:** Send `kill -HUP <pid>` or `systemctl reload smsg` from a `certbot` deploy hook.
3. **Automatic 30-second file watcher:** Follows symlinks (including Kubernetes `cert-manager` Secret mounts) with metadata + SHA-256 content fingerprinting and reloads changed certs automatically.

---

## 4. SSRF-Guarded & HMAC-Signed Webhooks

Outbound DLR, MO, batch, and interceptor HTTP callbacks resolve DNS through an SSRF-safe pinned resolver with redirects disabled by default:

```toml
[security]
allow_private_webhooks = false
# Explicitly allowlist ONLY internal interceptor/callback subnets you own:
allowed_webhook_cidrs = ["10.0.10.0/24"]
# Prefer SMSG_WEBHOOK_SIGNING_SECRET environment variable over inline TOML:
# webhook_signing_secret = "..."
```

- Blocked by default: loopback (`127.0.0.0/8`, `::1`), RFC1918 private ranges, link-local (`169.254.0.0/16` incl. cloud IMDS), CGNAT/Tailscale (`100.64.0.0/10`), and IPv4-mapped IPv6 addresses.
- **HMAC-SHA256 Signing:** When `SMSG_WEBHOOK_SIGNING_SECRET` (or `[security].webhook_signing_secret`) is set, every outbound DLR, MO, batch, and interceptor callback carries:
  - `X-Smsg-Timestamp`: Unix timestamp in seconds
  - `X-Smsg-Signature`: `sha256=<hex(HMAC-SHA256(secret, "{timestamp}.{raw_body_or_query}"))>`

Verify both timestamp freshness (e.g. ±300 s window) and constant-time HMAC equality on your webhook receiver.

---

## 5. Cluster NATS `.creds` Authentication & TLS

Never embed credentials inside `nats_urls`. Use structured `[cluster]` auth and TLS:

```toml
[cluster]
nats_urls = [
  "nats://nats-1.internal:4222",
  "nats://nats-2.internal:4222",
  "nats://nats-3.internal:4222",
]
# Choose ONE auth method:
# 1. NKey / JWT .creds file (wired via async-nats nkeys in v0.5.3):
nats_creds_path = "/etc/smsg/nats.creds"
# 2. Or token via SMSG_NATS_TOKEN env var (preferred over inline nats_token)
# 3. Or nats_username + nats_password

nats_tls_enabled = true
nats_tls_ca_cert = "/etc/smsg/tls/nats-ca.crt"
```

For PostgreSQL, enforce encrypted transport with `?sslmode=require` or full CA + hostname verification (`?sslmode=verify-full&sslrootcert=/etc/smsg/rds-global-bundle.pem`) via `SMSG_POSTGRES_URL`.

---

## 6. Admin Network Isolation, Privacy & Audit Logs

:::danger[Never Expose `:8991` or `/metrics` Publicly]
- Keep `[admin].bind = "127.0.0.1:8991"` (or a private management VPC/ClusterIP) and access `/ui` via SSH/SSM port forwarding or VPN.
- Always set `insecure_dev_admin = false` and inject a 32-byte random `SMSG_ADMIN_TOKEN` (`smsg` refuses known placeholder tokens in production mode).
- Block `/metrics` on `:1401` at your edge load balancer (or bind Prometheus metrics to a dedicated internal listener via `[http].metrics_bind = "127.0.0.1:9100"` and `[http].expose_metrics = false`).
:::

Enable privacy redaction and persistent audit trails:

```toml
[logging]
level = "info"
json = true
log_privacy = true
audit_log_path = "/var/log/smsg/audit.jsonl"   # or SMSG_AUDIT_LOG_PATH
```

- Every Admin mutation and auth denial is recorded to `target = "smsg_audit"` and queryable via `GET /admin/audit` or `smsgctl audit`.
- Admin `GET /admin/users` and `GET /admin/connectors/smpp` redact stored password hashes and carrier passwords (`password_set: true|false`).

See the [Security Policy](/project/security/) for private vulnerability reporting and supported versions.
