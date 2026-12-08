---
title: Legacy HTTP API (:1401)
description: Drop-in Jasmin-compatible HTTP API reference for smsg-rs (:1401), covering /send, /rate, /balance, /ping, /readyz, and /metrics.
---

The Legacy HTTP API listens on `0.0.0.0:1401` by default (configurable via `[http].legacy_bind`, with optional native `rustls` TLS and live certificate hot-reload). It is drop-in compatible with Jasmin SMS Gateway's HTTP API.

## Endpoints

| Endpoint | Method | Auth | Response |
|---|---|---|---|
| `/` | `GET` | None | `text/plain` crate version string |
| `/ping` | `GET` | None | `200 OK`, body `smsg-rs/PONG` (liveness probe) |
| `/readyz` | `GET` | None | `200 OK` when store/PostgreSQL/NATS backends are healthy; `503 Service Unavailable` when degraded (readiness probe) |
| `/metrics` | `GET` | None | Prometheus text exposition 0.0.4 (all 49 metric families; disable via `[http].expose_metrics = false` or move to `[http].metrics_bind`, and always block externally at edge proxies) |
| `/balance` | `GET` | `username` & `password` | JSON `{"balance": <float\|"ND">, "sms_count": <u64\|"ND">}` |
| `/rate` | `GET` | `username` & `password` | Dry-run route & rate check: JSON `{"unit_rate": <float>, "submit_sm_count": <int>}` |
| `/send` | `GET`, `POST` | `username` & `password` | `text/plain`: `Success "<uuid>"` or `Error "<reason>"` |

---

## `GET` / `POST /send` Parameters

Parameters can be passed as URL query parameters (`GET`), `application/x-www-form-urlencoded` form fields (`POST`), or JSON body (`POST`).

:::caution[Protect Credentials in Proxy Logs]
When using `GET /send`, `password` appears in the query string. Configure your reverse proxy (like `deploy/haproxy/haproxy.cfg`) to log `%HP` (path without query string), or prefer `POST` / [REST & HTTP v2 API](/reference/api-rest-v2/) over TLS.
:::

### Required Parameters

| Parameter | Type | Description |
|---|---|---|
| `username` | string | Gateway user username |
| `password` | string | Gateway user password |
| `to` | string | Destination MSISDN (e.g. `628123456789` or `+628123456789`) |
| `content` *or* `hex-content` | string | UTF-8 message text (`content`) or hex-encoded raw payload (`hex-content`) |

### Optional Parameters

| Parameter | Type | Description |
|---|---|---|
| `from` | string | Source address / Sender ID (falls back to user `mt.defaults.src_addr` or connector default) |
| `coding` | integer | SMPP `data_coding`: standard `0`–`10`, `13`, `14`, Flash/class `0x10`–`0x1B`, or `0xF0`–`0xF7` (e.g. `0` = GSM-7, `8` = UCS-2, `16` = Flash GSM-7, `24` = Flash UCS-2, `245` = WAP Push 8-bit) |
| `priority` | integer | SMPP `priority_flag` (`0`–`3`) |
| `validity-period` | integer | Validity period in minutes |
| `sdt` | string | Scheduled delivery time (SMPP time format) |
| `dlr` | `yes` \| `no` | Request delivery receipt |
| `dlr-url` | URL | Callback URL for DLR webhooks (validated against `[security]` SSRF policy) |
| `dlr-level` | `1` \| `2` \| `3` | `1` = SMSC `submit_sm_resp` ack, `2` = terminal carrier DLR, `3` = both |
| `dlr-method` | `GET` \| `POST` | HTTP method for DLR webhook delivery |
| `tags` | string | Comma-separated tags for `Tag` route/interceptor filtering |
| `custom_tlvs` | JSON | Object `{"0x1401:OctetString":"val"}` or tuple array `[[5121,"OctetString","val"]]` |
| `client_ref` | string | Caller/campaign correlation ID (aliases: `client-ref`, `campaign_id`, `campaign-id`); propagated into CDR `submit_log` & analytics |

---

## Examples

```bash
# Send SMS with terminal DLR callback
curl -G "http://127.0.0.1:1401/send" \
  --data-urlencode "username=demo" \
  --data-urlencode "password=secret" \
  --data-urlencode "to=628123456789" \
  --data-urlencode "from=SMSG" \
  --data-urlencode "content=Hello from smsg-rs" \
  --data-urlencode "dlr=yes" \
  --data-urlencode "dlr-level=2" \
  --data-urlencode "dlr-url=https://hooks.example.com/dlr" \
  --data-urlencode "client_ref=otp-login"
# -> Success "01960f3c-..."

# Check live user balance and remaining SMS count
curl -s "http://127.0.0.1:1401/balance?username=demo&password=secret"
# -> {"balance":99.99,"sms_count":"ND"}

# Dry-run route & rate check without charging
curl -s "http://127.0.0.1:1401/rate?username=demo&password=secret&to=628123456789&content=Hello"
# -> {"unit_rate":0.01,"submit_sm_count":1}
```

## Outbound DLR Webhook Semantics

- A callback is considered delivered when the receiver returns HTTP `2xx` with a body containing `ACK/Jasmin`.
- Permanent `4xx` responses (all `4xx` except retryable `408` and `429`) stop retries immediately.
- `5xx`, `408`, `429`, non-ACK `2xx`, and network/timeout failures retry up to `3` times (30 s interval).
- When `SMSG_WEBHOOK_SIGNING_SECRET` is configured, callbacks include `X-Smsg-Timestamp` and `X-Smsg-Signature` (HMAC-SHA256). See [Security Hardening](/guides/security-hardening/).

## Related References

- [REST & Modern HTTP v2 API (:1402)](/reference/api-rest-v2/)
- [gRPC v2 Reference (:50051)](/reference/grpc-v2/)
- [Prometheus Metrics Catalog](/reference/metrics/)
