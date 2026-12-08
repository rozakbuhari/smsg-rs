---
title: REST & Modern HTTP v2 API (:1402)
description: Reference for smsg-rs port 1402 covering drop-in Jasmin REST (/secure/*) endpoints and the complete Modern HTTP v2 JSON API (/v2/messages, /v2/messages:batch, /v2/messages/{id}, /v2/balance, /v2/rate, Idempotency-Key, RFC 9457 Problem Details, revocable Bearer API keys, and OpenAPI 3.1).
---

Port `:1402` (`[http].rest_bind`, supporting HTTP/1.1, HTTP/2, and optional native `rustls` TLS with live hot-reload) mounts two APIs side by side:

1. **Jasmin REST API (`/ping`, `/secure/*`)** — Drop-in compatible with Jasmin's REST server.
2. **Modern HTTP v2 API (`/v2/*`, `/openapi.json`)** — Production JSON API with fixed-point micro-unit billing, `Idempotency-Key` deduplication, RFC 9457 `application/problem+json` errors, scoped revocable `smsg_live_...` Bearer API keys, and a live OpenAPI 3.1.0 specification.

:::tip[Try It Interactively]
Explore every `/v2/*` and `/admin/*` schema and run live requests against a local gateway in the [OpenAPI 3.1 Interactive Playground](/reference/api-playground/), or download the raw spec at `GET /openapi.json` (alias `GET /v2/openapi.json`).
:::

---

## 1. Jasmin REST API (`/secure/*`)

Uses **HTTP Basic Authentication** (`-u username:password`) and JSON (`Accept: application/json`). Underscore keys (`dlr_url`, `hex_content`, `dlr_level`, `dlr_method`) are normalized automatically, and `client_ref` (aliases `client-ref`, `campaign_id`, `campaign-id`) is accepted on both `/secure/send` and `/secure/sendbatch` (in `globals` or per message).

| Endpoint | Method | Description |
|---|---|---|
| `/ping` | `GET` | Returns `{"data": "smsg-rs/PONG"}` |
| `/secure/balance` | `GET` | Returns `{"data": {"balance": ..., "sms_count": ...}}` |
| `/secure/rate` | `GET` | Dry-run route & rate check: `{"data": {"unit_rate": ..., "submit_sm_count": ...}}` |
| `/secure/send` | `POST` | Submit a single MT SMS. Returns `{"data": "Success \"<uuid>"}` when `[compat].jasmin_rest_quirks = true` (preserving Jasmin's historical missing trailing quote), or `{"data": "<uuid>"}` when `false`. |
| `/secure/sendbatch` | `POST` | Async batch submit (requires user `http_bulk` authorization) supporting `batch_config` (`callback_url`, `errback_url`, `schedule_at`), `globals`, and `messages`. |

### Single Send Example

```bash
curl -s -X POST http://127.0.0.1:1402/secure/send \
  -u "demo:secret" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json" \
  -d '{
    "to": "628123456789",
    "from": "SMSG",
    "content": "OTP 482910",
    "dlr": "yes",
    "dlr_level": 2,
    "dlr_url": "https://hooks.example.com/dlr",
    "client_ref": "camp-2026-12"
  }'
```

---

## 2. Modern HTTP v2 API (`/v2/*`)

### Authentication & Scopes

- **Revocable Bearer API Keys (Recommended):** `Authorization: Bearer smsg_live_<12-hex-prefix>_<48-hex-secret>`, provisioned via `POST /admin/api-keys` (see [Admin REST API](/reference/api-admin/)). Optional scopes restrict access to `messages:write`, `messages:read`, `balance:read`, `rate:read`, or `*` (empty scopes allow all).
- **HTTP Basic Authentication:** `Authorization: Basic <base64(username:password)>` validated through the lock-free `AuthCache` (Argon2id).
- **Strict Bearer Validation:** Any `Authorization: Bearer ...` token that does **not** begin with `smsg_live_` is strictly rejected with `401 Unauthorized` (`application/problem+json`).
- **Trace Propagation:** Accepts standard W3C `traceparent` headers and propagates them end-to-end through WAL/JetStream → SMSC → outbound webhooks (see [Metrics & Tracing](/reference/metrics/)).

### Endpoint Catalog

| Endpoint | Method | Scope | Success Status | Response Summary |
|---|---|---|---|---|
| `/v2/messages` | `POST` | `messages:write` | `202 Accepted` | `{"id", "parts", "status", "unit_rate_micros", "client_ref", "idempotency_replayed"}` |
| `/v2/messages:batch` | `POST` | `messages:write` | `202 Accepted` | `{"accepted": N, "failed": M, "results": [...]}` |
| `/v2/messages/{id}` | `GET` | `messages:read` | `200 OK` | Unified message & carrier DLR state (`msg_id`, `status`, `dlr_status`, `dlr_err`, `unit_rate_micros`, `total_charge_micros`, ...) |
| `/v2/balance` | `GET` | `balance:read` | `200 OK` | `{"balance": ..., "balance_micros": ..., "sms_count": ...}` |
| `/v2/rate` | `POST` | `rate:read` | `200 OK` | `{"unit_rate": ..., "unit_rate_micros": ..., "parts": N}` |
| `/openapi.json` | `GET` | None | `200 OK` | Self-hosted OpenAPI `3.1.0` JSON specification (alias: `/v2/openapi.json`) |

### Idempotency Deduplication (`Idempotency-Key`)

Pass `Idempotency-Key: <1..=128 printable ASCII chars>` as an HTTP header (or `idempotency_key` in the JSON body) on `POST /v2/messages` and `POST /v2/messages:batch`:

- Retries carrying the same `(uid, idempotency_key)` and identical request payload within `[engine].idempotency_ttl_secs` (default `86400` s / 24 h) return the cached UUIDv7 `id`, `parts`, and `unit_rate_micros` with `"idempotency_replayed": true` — **never double-billing or dispatching duplicate SMS**.
- Reusing an `Idempotency-Key` with a different request payload (e.g. different destination, content, or DLR settings) returns `409 Conflict` (`"code": "CONFLICT"`).
- On `POST /v2/messages:batch`, a top-level `Idempotency-Key` header automatically expands per item as `<key>:<index>` for any item that does not specify its own `idempotency_key`.
- **Cluster Mode scope (`v0.6.0`):** `IdempotencyCache` is currently process-local (in-memory per gateway node). In active-active Cluster Mode, configure consistent routing / sticky sessions per client or key if cross-node retry deduplication is required; shared distributed idempotency storage is planned for `v0.7.0`.

### Single Message (`POST /v2/messages`)

```bash
curl -s -X POST http://127.0.0.1:1402/v2/messages \
  -H "Authorization: Bearer smsg_live_0123456789ab_..." \
  -H "Idempotency-Key: otp-req-9f4c2a1b" \
  -H "Content-Type: application/json" \
  -d '{
    "to": "628123456789",
    "from": "SMSG",
    "content": "Your verification code is 482910",
    "dlr": true,
    "dlr_level": 2,
    "dlr_url": "https://hooks.example.com/dlr",
    "tags": ["transactional", "otp"],
    "client_ref": "auth-otp"
  }'
```

### Batch Submit (`POST /v2/messages:batch`)

Accepts either a top-level JSON array `[...]` or `{"messages": [...]}` (up to `[http].max_v2_batch_items`, default `10000`):

```bash
curl -s -X POST http://127.0.0.1:1402/v2/messages:batch \
  -H "Authorization: Bearer smsg_live_0123456789ab_..." \
  -H "Idempotency-Key: batch-2026-12-08-001" \
  -H "Content-Type: application/json" \
  -d '{
    "messages": [
      { "to": "628111111111", "from": "SMSG", "content": "Order #101 shipped" },
      { "to": "628222222222", "from": "SMSG", "content": "Order #102 shipped" }
    ]
  }'
```

### Message Status Lookup (`GET /v2/messages/{id}`)

Returns unified delivery status merged across live DLR tracking and persistent CDR `submit_log` (strictly scoped to the authenticated user's UID; cross-user lookups return `404 Not Found`):

```bash
curl -s http://127.0.0.1:1402/v2/messages/01960f3e-8b2a-7c4d-91a0-4e2b8f7c1234 \
  -H "Authorization: Bearer smsg_live_0123456789ab_..."
```

### Balance & Dry-Run Rate Check (`GET /v2/balance`, `POST /v2/rate`)

```bash
# Live user balance in both fixed-point micros and decimal currency units
curl -s http://127.0.0.1:1402/v2/balance \
  -H "Authorization: Bearer smsg_live_0123456789ab_..."

# Dry-run MT route rate & segment count without charging
curl -s -X POST http://127.0.0.1:1402/v2/rate \
  -H "Authorization: Bearer smsg_live_0123456789ab_..." \
  -H "Content-Type: application/json" \
  -d '{"to": "628123456789", "from": "SMSG", "content": "Your OTP is 482910", "tags": ["otp"]}'
```

---

## 3. RFC 9457 Structured Error Payloads (`application/problem+json`)

All `/v2/*` error responses return `Content-Type: application/problem+json` conforming to [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457) with stable machine-readable `code` values and optional canonical `smpp_status`:

```json
{
  "type": "https://smsg-rs.dev/errors/insufficient-balance",
  "title": "Payment Required",
  "status": 402,
  "code": "INSUFFICIENT_BALANCE",
  "detail": "Insufficient user balance for 2 message segment(s)",
  "smpp_status": 69
}
```

Defined `code` values: `UNAUTHORIZED`, `FORBIDDEN`, `INVALID_REQUEST`, `INSUFFICIENT_BALANCE`, `RATE_LIMITED`, `NO_ROUTE`, `CONNECTOR_UNAVAILABLE`, `NOT_FOUND`, `INTERCEPTOR_REJECTED`, `INTERNAL_ERROR`, and `SERVICE_UNAVAILABLE`.

## Related References

- [OpenAPI 3.1 Interactive Playground](/reference/api-playground/)
- [Legacy HTTP API (:1401)](/reference/api-http-legacy/)
- [gRPC v2 Reference (:50051)](/reference/grpc-v2/)
- [Admin REST API (:8991)](/reference/api-admin/)
