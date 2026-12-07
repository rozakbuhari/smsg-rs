---
title: REST & Modern HTTP v2 API (:1402)
description: Reference for smsg-rs port 1402 covering drop-in Jasmin REST (/secure/*) endpoints and the modern HTTP/2 JSON API (/v2/messages and /v2/messages:batch).
---

Port `:1402` (`[http].rest_bind`, supporting HTTP/1.1, HTTP/2, and optional native `rustls` TLS with live hot-reload) mounts two APIs side by side:

1. **Jasmin REST API (`/ping`, `/secure/*`)** — Drop-in compatible with Jasmin's REST server.
2. **Modern HTTP v2 API (`/v2/messages`, `/v2/messages:batch`)** — Clean JSON semantics returning `202 Accepted`.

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

### Batch Send Example

```bash
curl -s -X POST http://127.0.0.1:1402/secure/sendbatch \
  -u "demo:secret" \
  -H "Content-Type: application/json" \
  -d '{
    "batch_config": {
      "callback_url": "https://hooks.example.com/batch-cb",
      "errback_url": "https://hooks.example.com/batch-err"
    },
    "globals": {
      "from": "SMSG",
      "dlr": "yes",
      "dlr_level": 2,
      "client_ref": "camp-2026-12"
    },
    "messages": [
      {
        "to": ["628111111111", "628222222222"],
        "content": "Campaign A"
      }
    ]
  }'
```

---

## 2. Modern HTTP v2 API (`/v2/*`)

The `/v2` surface provides clean HTTP/2 JSON submission without legacy Jasmin string quirks.

- **Authentication:** `Authorization: Basic <base64(user:pass)>` **or** `Authorization: Bearer <user:pass|base64(user:pass)>`.
- **Trace propagation:** Accepts standard W3C `traceparent` headers and propagates them through WAL/JetStream → SMSC → outbound webhooks (see [Metrics & Tracing](/reference/metrics/)).

| Endpoint | Method | Success Status | Response Body |
|---|---|---|---|
| `/v2/messages` | `POST` | `202 Accepted` | `{"id": "<uuid>", "parts": 1}` |
| `/v2/messages:batch` | `POST` | `202 Accepted` | `{"accepted": N, "failed": M, "results": [...]}` |

### Single Message (`/v2/messages`)

```bash
curl -s -X POST http://127.0.0.1:1402/v2/messages \
  -H "Authorization: Bearer demo:secret" \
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

### Batch Submit (`/v2/messages:batch`)

Accepts either a top-level JSON array `[...]` or `{"messages": [...]}`:

```bash
curl -s -X POST http://127.0.0.1:1402/v2/messages:batch \
  -H "Authorization: Bearer demo:secret" \
  -H "Content-Type: application/json" \
  -d '{
    "messages": [
      { "to": "628111111111", "from": "SMSG", "content": "Order #101 shipped" },
      { "to": "628222222222", "from": "SMSG", "content": "Order #102 shipped" }
    ]
  }'
```

:::note[Upcoming `v0.6.0` API v2 Expansion]
In `v0.5.3`, `/v2` covers message submission (`/v2/messages` and `/v2/messages:batch`). Planned for **`v0.6.0`**: `GET /v2/messages/{id}`, `GET /v2/balance`, `POST /v2/rate`, `Idempotency-Key` deduplication, RFC 9457 structured error payloads, dedicated scoped Bearer API keys, and published OpenAPI 3.1 specifications. See the [Roadmap](/project/roadmap/).
:::

## Related References

- [Legacy HTTP API (:1401)](/reference/api-http-legacy/)
- [gRPC v2 API (:50051)](/reference/api-grpc-v2/)
- [Admin REST API (:8991)](/reference/api-admin/)
