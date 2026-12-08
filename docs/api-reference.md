# smsg-rs API Reference

`smsg-rs` exposes five network interfaces by default (all bind addresses are configurable in `smsg.toml`):

| Surface | Default Port | Protocol | Auth |
|---|---|---|---|
| **Legacy HTTP API** | `:1401` | HTTP/1.1 (optional native TLS) | `username` & `password` query/form/JSON fields |
| **REST & Modern v2 API** | `:1402` | HTTP/1.1 & HTTP/2 (optional native TLS) | HTTP Basic (REST) / Basic or Bearer (`v2`) |
| **gRPC v2 API** | `:50051` | gRPC / HTTP/2 (optional native TLS) | `authorization: Basic ...` or `x-username` + `x-password` metadata |
| **Admin REST API** | `127.0.0.1:8991` | HTTP/1.1 (optional native TLS) | `Authorization: Bearer <token>` (constant-time comparison) |
| **SMPP Server** | `:2775` (TLS `:2776`) | SMPP v3.4 / v5.0 | `bind_transceiver` / `bind_transmitter` / `bind_receiver` |

---

## 1. Legacy HTTP API (`:1401`)

Drop-in compatible with Jasmin's HTTP API.

| Endpoint | Method | Description |
|---|---|---|
| `/` | `GET` | Returns crate version string |
| `/ping` | `GET` | Liveness check (`200 OK`, body `smsg-rs/PONG`) |
| `/readyz` | `GET` | Readiness check (`200 OK` when store/PG/NATS backends are ready; `503 Service Unavailable` when degraded — used by Kubernetes `readinessProbe`) |
| `/metrics` | `GET` | Prometheus text exposition (Jasmin `httpapi_*`/`smppsapi_*`/`smppc_*` + `smsg_*` metrics; block externally on public proxies!) |
| `/balance` | `GET` | Returns `{"balance": <float\|"ND">, "sms_count": <u64\|"ND">}` |
| `/rate` | `GET` | Dry-run routing & pricing (`{"unit_rate": <float>, "submit_sm_count": <int>}`) |
| `/send` | `GET`, `POST` | Submit MT SMS (`text/plain`: `Success "<uuid>"` or `Error "<reason>"`) |

### Parameters for `/send`
- **Required**: `username`, `password`, `to`, and either `content` or `hex-content`.
- **Optional**: `from`, `coding` (`0`–`14`), `priority` (`0`–`3`), `validity-period`, `sdt` (schedule delivery time), `dlr` (`yes`/`no`), `dlr-url`, `dlr-level` (`1` = SMSC ack, `2` = terminal DLR, `3` = both), `dlr-method` (`GET`/`POST`), `tags` (comma-separated), `custom_tlvs` (JSON object `{"0x1401:OctetString":"v"}` or tuple array `[[5121,"OctetString","v"]]`), `client_ref` (caller/campaign correlation ID; aliases `client-ref`, `campaign_id`, `campaign-id` — recorded in CDR events and queryable via `/admin/logs` & `/admin/analytics/*`).

### Examples
```bash
# Send SMS via GET
curl -G "http://127.0.0.1:1401/send" \
  --data-urlencode "username=demo" \
  --data-urlencode "password=secret" \
  --data-urlencode "to=628123456789" \
  --data-urlencode "from=SMSG" \
  --data-urlencode "content=Hello from smsg-rs" \
  --data-urlencode "dlr=yes" \
  --data-urlencode "dlr-level=2" \
  --data-urlencode "dlr-url=https://hooks.example.com/dlr"
# -> Success "0193c8a1-..."

# Check balance
curl -s "http://127.0.0.1:1401/balance?username=demo&password=secret"

# Check route rate without charging
curl -s "http://127.0.0.1:1401/rate?username=demo&password=secret&to=628123456789&content=Hello"
```

---

## 2. Jasmin REST API (`:1402`)

Drop-in compatible with Jasmin's REST API. Uses HTTP Basic Auth and JSON (`Accept: application/json`). Underscore keys (`dlr_url`, `hex_content`) are normalized automatically. Both `/secure/send` and `/secure/sendbatch` (in `globals` or per-message) accept `client_ref` (aliases `client-ref`, `campaign_id`, `campaign-id`) for CDR & analytics correlation.

| Endpoint | Method | Description |
|---|---|---|
| `/ping` | `GET` | `{"data": "smsg-rs/PONG"}` |
| `/secure/balance` | `GET` | `{"data": {"balance": ..., "sms_count": ...}}` |
| `/secure/rate` | `GET` | `{"data": {"unit_rate": ..., "submit_sm_count": ...}}` |
| `/secure/send` | `POST` | Submit single MT SMS (`{"data": "Success \"<uuid>"}` when `compat.jasmin_rest_quirks = true`, else `{"data": "<uuid>"}`) |
| `/secure/sendbatch` | `POST` | Async batch submit with `batch_config` (`callback_url`, `errback_url`, `schedule_at`), `globals`, and `messages` |

### Examples
```bash
# Single REST send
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

# Batch send
curl -s -X POST http://127.0.0.1:1402/secure/sendbatch \
  -u "demo:secret" \
  -H "Content-Type: application/json" \
  -d '{
    "batch_config": { "callback_url": "https://hooks.example.com/batch-cb" },
    "globals": { "from": "SMSG", "dlr": "yes", "dlr_level": 2 },
    "messages": [
      { "to": ["628111111111", "628222222222"], "content": "Campaign A" }
    ]
  }'
```

---

## 3. Modern HTTP v2 API (`:1402`)

Clean JSON API mounted on `:1402` alongside REST. Authenticates with either **revocable scoped Bearer API keys** (`Authorization: Bearer smsg_live_<prefix>_<secret>`, provisioned via `POST /admin/api-keys`) or **HTTP Basic** (`Authorization: Basic <base64(user:pass)>`). Any non-`smsg_live_` Bearer token is strictly rejected with `401 Unauthorized`. Errors conform to **RFC 9457 (`application/problem+json`)**.

| Endpoint | Method | Description |
|---|---|---|
| `/v2/messages` | `POST` | Submit single MT message (`Idempotency-Key` supported) -> `202 Accepted` `{"id", "parts", "status", "unit_rate_micros", "client_ref", "idempotency_replayed"}` |
| `/v2/messages:batch` | `POST` | Submit array or `{"messages": [...]}` (`Idempotency-Key` expands as `<key>:<index>`) -> `202 Accepted` `{"accepted": N, "failed": M, "results": [...]}` |
| `/v2/messages/{id}` | `GET` | Unified message & carrier DLR status lookup (scoped to caller UID) -> `200 OK` |
| `/v2/balance` | `GET` | Live user balance (`balance`, `balance_micros`, `sms_count`) -> `200 OK` |
| `/v2/rate` | `POST` | Dry-run MT route rate & segment estimate (`unit_rate`, `unit_rate_micros`, `parts`) -> `200 OK` |
| `/openapi.json` | `GET` | Self-hosted OpenAPI `3.1.0` specification (alias: `/v2/openapi.json`; interactive playground at `https://smsg-rs.dev/reference/api-playground/`) |

### Example
```bash
curl -s -X POST http://127.0.0.1:1402/v2/messages \
  -H "Authorization: Bearer smsg_live_0123456789ab_..." \
  -H "Idempotency-Key: otp-req-001" \
  -H "Content-Type: application/json" \
  -d '{
    "to": "628123456789",
    "from": "SMSG",
    "content": "Modern v2 message",
    "tags": ["transactional", "otp"],
    "client_ref": "camp-2026-12"
  }'
```

---

## 4. gRPC v2 API (`:50051`)

Frozen contract defined in `proto/smsg/v2/gateway.proto` (`package smsg.v2`, service `SmsgGateway`, governed by `buf.yaml` lint/breaking CI) with exact fixed-point `int64 *_micros` monetary fields and typed `DlrMethod` / `TlvValueType` enums:

- `Ping(PingRequest) returns (PingResponse)` (`smsg-rs/PONG`)
- `GetBalance(BalanceRequest) returns (BalanceResponse)`
- `CheckRate(RateRequest) returns (RateResponse)`
- `Submit(SubmitRequest) returns (SubmitResponse)` (supports `idempotency_key` / `idempotency_replayed`)
- `SubmitBatch(SubmitBatchRequest) returns (SubmitBatchResponse)`
- `StreamSubmit(stream SubmitRequest) returns (stream SubmitAck)` — high-throughput bidirectional streaming (up to `[grpc].stream_max_in_flight`, default `256` concurrent in-flight per stream).
- `GetMessageStatus(MessageStatusRequest) returns (MessageStatusResponse)` — unified live DLR + CDR status lookup scoped to caller UID.

Standard infrastructure services mounted on `:50051`: `grpc.health.v1.Health` (transitions to `NOT_SERVING` on shutdown drain) and `grpc.reflection.v1` (enabling schema-free `grpcurl` discovery).

Authentication uses gRPC metadata: `authorization: Bearer smsg_live_...` (recommended), `authorization: Basic <base64(user:pass)>`, `x-username` + `x-password`, or `x-smsg-username` + `x-smsg-password`.

### `grpcurl` Examples (Using Server Reflection)
```bash
# Discover services and check gRPC health (no -proto flag required)
grpcurl -plaintext 127.0.0.1:50051 list
grpcurl -plaintext -d '{"service":"smsg.v2.SmsgGateway"}' \
  127.0.0.1:50051 grpc.health.v1.Health/Check

# Unary Submit with revocable Bearer API key & idempotency key
grpcurl -plaintext \
  -H "authorization: Bearer smsg_live_0123456789ab_..." \
  -d '{"client_ref":"req-1","to":"628123456789","from":"SMSG","content":"Hello gRPC","idempotency_key":"req-1"}' \
  127.0.0.1:50051 smsg.v2.SmsgGateway/Submit

# Check Balance & Message Status
grpcurl -plaintext -H "authorization: Bearer smsg_live_0123456789ab_..." \
  -d '{}' 127.0.0.1:50051 smsg.v2.SmsgGateway/GetBalance
grpcurl -plaintext -H "authorization: Bearer smsg_live_0123456789ab_..." \
  -d '{"message_id":"01960f3e-8b2a-7c4d-91a0-4e2b8f7c1234"}' \
  127.0.0.1:50051 smsg.v2.SmsgGateway/GetMessageStatus
```

---

## 5. Admin REST API (`127.0.0.1:8991`)

All `/admin/*` endpoints require `Authorization: Bearer <admin.token>` (unless `admin.insecure_dev_admin = true` for local testing). Every write persists to `ConfigStore` and immediately reloads the compiled `GatewaySnapshot` (and broadcasts `smsg.cluster.config.changed` in cluster mode). The zero-dependency embedded Admin Web UI is served at `GET /ui` (`/` redirects to `/ui`) with full CRUD tabs for Overview/Connectors, Users/Groups, Filters/Routes + Route Tester, Logs & Analytics, and DLQ.

### CORS (`admin.cors_allowed_origins`)
Browser-based external dashboards can enable CORS via `[admin].cors_allowed_origins` in `smsg.toml` (empty by default, which disables CORS headers):

```toml
[admin]
cors_allowed_origins = ["https://admin.example.com"] # or ["*"]
```

When configured, the Admin router handles `OPTIONS` preflight requests (`204 No Content` for matching origins, `403 Forbidden` for disallowed origins), sets `Access-Control-Allow-Methods: GET, POST, PATCH, PUT, DELETE, OPTIONS`, `Access-Control-Allow-Headers: Authorization, Content-Type`, and `Vary: Origin`.

### Endpoints

| Resource | Endpoints |
|---|---|
| **Groups** | `GET /admin/groups`, `POST /admin/groups`, `POST /admin/groups/{gid}/enable`, `POST /admin/groups/{gid}/disable`, `DELETE /admin/groups/{gid}` |
| **Users** | `GET /admin/users` (optional `?gid=<gid>`), `POST /admin/users`, `GET /admin/users/{uid}`, `PATCH /admin/users/{uid}`, `DELETE /admin/users/{uid}`, `POST /admin/users/{uid}/enable`, `POST /admin/users/{uid}/disable`, `POST /admin/users/{uid}/unbind`, `POST /admin/users/{uid}/ban`, `POST /admin/users/{uid}/quotas` |
| **API Keys** | `GET /admin/api-keys` (optional `?uid=<uid>`, redacted), `POST /admin/api-keys` (mints one-time `smsg_live_...` Bearer token), `DELETE /admin/api-keys/{id}` (immediate revocation) |
| **SMPP Connectors** | `GET /admin/connectors/smpp`, `POST /admin/connectors/smpp`, `GET /admin/connectors/smpp/{cid}`, `PATCH /admin/connectors/smpp/{cid}`, `POST /admin/connectors/smpp/{cid}/start`, `POST /admin/connectors/smpp/{cid}/stop`, `DELETE /admin/connectors/smpp/{cid}` |
| **HTTP Connectors** | `GET /admin/connectors/http`, `POST /admin/connectors/http`, `GET /admin/connectors/http/{cid}`, `DELETE /admin/connectors/http/{cid}` |
| **Filters** | `GET /admin/filters`, `POST /admin/filters`, `GET /admin/filters/{fid}`, `DELETE /admin/filters/{fid}` |
| **MT & MO Routes** | `GET/POST/DELETE /admin/routes/mt` (`DELETE` flushes all MT routes), `GET/DELETE /admin/routes/mt/{order}`, `GET/POST/DELETE /admin/routes/mo` (`DELETE` flushes all MO routes), `GET/DELETE /admin/routes/mo/{order}`, `POST /admin/routes/test` |
| **Interceptors** | `GET/POST /admin/interceptors/mt`, `DELETE /admin/interceptors/mt/{order}`, `GET/POST /admin/interceptors/mo`, `DELETE /admin/interceptors/mo/{order}` |
| **CDR Logs & Analytics** | `GET /admin/logs`, `GET /admin/analytics/summary`, `GET /admin/analytics/daily` |
| **Live Stats** | `GET /admin/stats`, `GET /admin/stats/users`, `GET /admin/stats/users/{uid}`, `GET /admin/stats/connectors/{cid}`, `GET /admin/stats/smpps` |
| **Operations** | `GET /admin/audit`, `GET /admin/cluster`, `GET/DELETE /admin/dlq`, `POST /admin/dlq/{id}/replay`, `POST /admin/tls/reload` |

### Partial `PATCH` Semantics & Credential Redaction
- **Credential redaction**: `GET /admin/users{,/:uid}` omits stored password hashes, and `GET /admin/connectors/smpp{,/:cid}` redacts carrier `password` to a boolean `password_set` indicator (never returning plaintext carrier passwords to the API or Web UI).
- `PATCH /admin/users/{uid}` updates only the supplied top-level/nested fields (`gid`, `username`, `password`, `enabled`, `mt.{authorizations,value_filters,defaults,quotas}`, `smpps.{bind,ip_allowlist,max_bindings}`) while preserving live in-memory ledger quotas unless `mt.quotas` fields are explicitly sent. Sending explicit `null` for an optional field (e.g. `{"mt": {"quotas": {"submit_sm_count": null}}}`) clears it to unlimited.
- `PATCH /admin/connectors/smpp/{cid}` updates any subset of `SmppClientConfig` fields — including `host`, `port`, `binds`, `max_window`, `interface_version` (`0x34` / `52` / `"3.4"` for SMPP v3.4 [default when omitted or `null`] or `0x50` / `80` / `"5.0"` for SMPP v5.0; serializes as integer `52` or `80`, invalid values rejected with `4xx`), `tls`, `submit_throughput`, `auto_detect_ton_npi`, `apply_ton_npi_on_unknown` (default `true`, applies connector TON/NPI defaults when an ESME sends `(0, 0)` UNKNOWN), `send_more_messages_to_send` (default `true`, set `false` to omit optional `0x0426` TLV on multipart submits for carriers returning `ESME_ROPTPARNOTALLWD`), `log_privacy`, `enabled`, timeouts, and TON/NPI defaults — and reloads the live snapshot.

### Live TLS Certificate Hot-Reload (`POST /admin/tls/reload`)
All configured native `rustls` TLS listeners (`legacy_http`, `rest_http`, `admin_http`, `smpp_tls`, and `grpc`) support zero-downtime certificate reloads without restarting `smsg`:
- **Admin API:** `POST /admin/tls/reload` (Bearer-authenticated, audited as `tls.reload`) re-reads each configured listener's PEM certificate and private key from disk. Returns `200 OK` when `failed == 0`, or `500 Internal Server Error` if any listener fails (healthy listeners still reload while failed listeners keep their previously active certificates).
  ```json
  {
    "status": "ok",
    "total": 2,
    "reloaded": 2,
    "failed": 0,
    "listeners": [
      {
        "listener": "admin_http",
        "cert_path": "/etc/smsg/tls/admin.crt",
        "key_path": "/etc/smsg/tls/admin.key",
        "reloaded": true
      },
      {
        "listener": "smpp_tls",
        "cert_path": "/etc/smsg/tls/smpp.crt",
        "key_path": "/etc/smsg/tls/smpp.key",
        "reloaded": true
      }
    ]
  }
  ```
  - `status` is `"ok"` (`failed == 0`), `"partial_error"` (some reloaded, some failed), or `"error"` (all attempted listeners failed). Each entry in `listeners` includes an optional `"error"` string (omitted when reload succeeds).
- **Unix signal:** Send `SIGHUP` to the `smsg` process (`kill -HUP <pid>` or `systemctl reload smsg`) to trigger the same non-fatal reload across all TLS listeners.
- **Automatic file watcher:** A lightweight background watcher polls configured cert/key files every 30 seconds (following symlinks with metadata + SHA-256 content fingerprinting) and automatically reloads changed certificates on disk (supporting in-place Kubernetes Secret / `cert-manager` rotations without pod restarts).

### `QuotaThreshold` Filter
`FilterDef::QuotaThreshold` matches an MT message when the submitting user's live ledger quotas satisfy every specified upper bound (`<=`):

```json
{
  "QuotaThreshold": {
    "submit_sm_count_lte": 0,
    "balance_micros_lte": 1000000
  }
}
```

- At least one of `submit_sm_count_lte` or `balance_micros_lte` is required (omitting both is rejected).
- Unlimited (`null` / `None`) user quotas never match a threshold on that dimension.
- Evaluated live on MT routes, MT interceptors, `/rate` dry-runs, and `POST /admin/routes/test` (which uses the target user's live ledger quotas or optional `user_balance_micros` / `user_submit_sm_count` overrides in the test request).

### Webhook Interceptor Payload (`user_quotas` & `parts_count`)
MT HTTP webhook interceptors (`mode: "send"` or `"rate_check"`) receive the user's live quota snapshot and computed multipart count directly in the JSON POST body (omitted for `mode: "mo"`):

```json
{
  "mode": "send",
  "uid": "u1",
  "gid": "default",
  "username": "demo",
  "source_addr": "SMSG",
  "destination_addr": "628123456789",
  "short_message_hex": "48656c6c6f",
  "data_coding": 0,
  "tags": [],
  "custom_tlvs": [],
  "user_quotas": {
    "balance_micros": 50000000,
    "submit_sm_count": 100
  },
  "parts_count": 1
}
```

### CDR Logs & Analytics Query Parameters
- `GET /admin/logs`: supports `uid`, `gid`, `cid`, `status`, `destination_addr`, `client_ref`, `from`, `to` (RFC3339 or `YYYY-MM-DD`; date-only `to` resolves to `23:59:59.999999Z`), `limit` (`1..500`, default `50`), and `offset` (default `0`). Returns `{"store_enabled": true|false, "total": N, "limit": L, "offset": O, "items": [...]}`.
- `GET /admin/analytics/summary`: supports `gid`, `uid`, `client_ref`, `from`, `to`. Returns `{"store_enabled", "total_messages", "delivered", "sent", "failed", "total_charge_micros", "total_charge"}`.
- `GET /admin/analytics/daily`: accepts the same filters and returns `{"store_enabled", "days": [{"date", "total_messages", "delivered", "sent", "failed", "total_charge_micros", "total_charge"}, ...]}`.

### Examples
```bash
# Create group
curl -s -X POST http://127.0.0.1:8991/admin/groups \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"gid": "default", "enabled": true}'

# Create user (plaintext password is hashed with Argon2id on the server)
curl -s -X POST http://127.0.0.1:8991/admin/users \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"uid": "u1", "gid": "default", "username": "demo", "password": "secret"}'

# Filter users by group ID
curl -s "http://127.0.0.1:8991/admin/users?gid=default" \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN"

# Partially update a user (preserves untouched fields & live quotas)
curl -s -X PATCH http://127.0.0.1:8991/admin/users/u1 \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"mt": {"quotas": {"http_throughput": 50.0}}, "smpps": {"max_bindings": 4}}'

# Top up user balance (+50.000000 in fixed-point micros)
curl -s -X POST http://127.0.0.1:8991/admin/users/u1/quotas \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"AdjustBalance": 50000000}'

# Inspect or partially patch an SMPP connector (e.g. TON/NPI & optional TLV toggles)
curl -s http://127.0.0.1:8991/admin/connectors/smpp/carrier_a \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN"

curl -s -X PATCH http://127.0.0.1:8991/admin/connectors/smpp/carrier_a \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"submit_throughput": 200.0, "auto_detect_ton_npi": true, "apply_ton_npi_on_unknown": true, "send_more_messages_to_send": false}'

# Inspect a single HTTP connector, filter, or route
curl -s http://127.0.0.1:8991/admin/connectors/http/mo_hook \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN"
curl -s http://127.0.0.1:8991/admin/filters/quota_low \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN"
curl -s http://127.0.0.1:8991/admin/routes/mt/20 \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN"

# Create a quota-spillover MT route using QuotaThreshold
curl -s -X POST http://127.0.0.1:8991/admin/routes/mt \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"order": 100, "filters": [{"QuotaThreshold": {"submit_sm_count_lte": 0}}], "kind": {"Static": "spillover_carrier"}, "rate": 15000}'

# Create a weighted MT route (70/30 split with bound-aware dynamic re-normalization)
curl -s -X POST http://127.0.0.1:8991/admin/routes/mt \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"order": 20, "filters": [{"DestinationAddr": "^628"}], "kind": {"Weighted": [{"connector": "carrier_a", "weight": 70}, {"connector": "carrier_b", "weight": 30}]}, "rate": 10000}'

# Flush all MT or MO routes (returns {"flushed": N})
curl -s -X DELETE http://127.0.0.1:8991/admin/routes/mt \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN"

# Dry-run route test (returns configured & live effective weight shares for Weighted routes)
curl -s -X POST http://127.0.0.1:8991/admin/routes/test \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"direction": "mt", "uid": "u1", "destination_addr": "628123456789"}'

# Query CDR submit_log and delivery analytics
curl -s "http://127.0.0.1:8991/admin/logs?uid=u1&client_ref=camp-2026-12&from=2026-12-01&limit=50" \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN"
curl -s "http://127.0.0.1:8991/admin/analytics/summary?gid=default&from=2026-12-01&to=2026-12-31" \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN"
curl -s "http://127.0.0.1:8991/admin/analytics/daily?uid=u1&from=2026-12-01&to=2026-12-07" \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN"

# Hot-reload TLS certificates across all configured native TLS listeners
curl -s -X POST http://127.0.0.1:8991/admin/tls/reload \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN"

# Trigger live TLS certificate hot-reload across all configured TLS listeners
curl -s -X POST http://127.0.0.1:8991/admin/tls/reload \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN"

# Fetch live engine, per-user, per-connector (with per-session details), and SMPP server stats
curl -s http://127.0.0.1:8991/admin/stats \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN"
curl -s http://127.0.0.1:8991/admin/stats/users \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN"
curl -s http://127.0.0.1:8991/admin/stats/users/u1 \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN"
curl -s http://127.0.0.1:8991/admin/stats/connectors/carrier_a \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN"
curl -s http://127.0.0.1:8991/admin/stats/smpps \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN"
```

---

## 6. SMPP Server (`:2775` / TLS `:2776`) & Upstream Connectors

- **Versions**: SMPP v3.4 (`0x34`) and v5.0 (`0x50`), excluding cell broadcast (`broadcast_sm*`). Upstream SMPP client connectors default to `interface_version = 0x34` (`52`) and can be configured to `0x50` (`80`) per connector via `POST`/`PATCH /admin/connectors/smpp` (or `[bootstrap.smpp_connectors]`).
- **Binds**: `bind_transceiver`, `bind_transmitter`, `bind_receiver`; enforced against `user.smpps.bind`, `user.smpps.ip_allowlist` (IPv4-mapped IPv6 normalized), and `user.smpps.max_bindings`.
- **Operations**: Full pipelined `submit_sm`, `data_sm`, `enquire_link`, `unbind`; outbound `deliver_sm` / `data_sm` for DLRs and MO messages. (`QuerySm` and `SubmitMulti` on the SMPP server are planned for `v0.7.0`.)
- **TLS**: Enable optional SMPP-over-TLS by setting `smpp_server.tls_bind`, `tls_cert_path`, and `tls_key_path` in `smsg.toml` (supports live hot-reload via `POST /admin/tls/reload`, `SIGHUP`, and automatic file-mtime watching; legacy `cert_path`/`key_path` aliases remain accepted with a deprecation warning).
- **Proxy Client IPs**: SMPP PROXY protocol v2 is planned for `v0.7.0` (not yet implemented in `v0.6.0`).
- **Quick smoke test** using the built-in ESME load generator:
  ```bash
  smsg sim esme \
    --target 127.0.0.1:2775 \
    --system-id demo \
    --password secret \
    --binds 2 --window 64 --duration-secs 5 --dlr
  ```

---

## 7. Outbound Webhooks, Billing & Transport Configuration Notes

- **Outbound DLR/MO Webhook Retries**:
  - A callback is considered delivered when the target returns HTTP `2xx` with body containing `ACK/Jasmin` (response bodies are strictly byte-capped to prevent OOM/log flooding).
  - **Permanent `4xx` responses** (all `4xx` status codes **except** retryable `408 Request Timeout` and `429 Too Many Requests`) immediately stop the retry loop.
  - **`5xx`, `408`, `429`, non-ACK `2xx`, and network/timeout errors** retry up to `dlr_max_retries` / `mo_max_retries` (default `3`, `30s` interval).
  - SSRF validation is enforced atomically inside DNS resolution (blocking loopback, RFC1918, link-local, CGNAT, and special-use IPv4/IPv6 ranges unless explicitly allowed via `[security].allow_private_webhooks` or `[security].allowed_webhook_cidrs`).
  - When `[security].webhook_signing_secret` (or `SMSG_WEBHOOK_SIGNING_SECRET`) is set, outbound DLR, MO, interceptor, and batch callbacks include `X-Smsg-Timestamp` and `X-Smsg-Signature` (HMAC-SHA256).
- **Permanent Failure Refunds (`[compat].refund_on_permanent_failure`)**:
  - Defaults to `true`: upfront charges and `submit_sm_count` decrements are automatically refunded when an upstream carrier permanently rejects a message (e.g. `ESME_RINVDSTADR`), validity expires, or a message is dead-lettered. Set `refund_on_permanent_failure = false` only if legacy Jasmin no-refund billing behavior is required.
- **Native TLS & NATS Auth/TLS**:
  - All server listeners support native `rustls` TLS via PEM certificate/key paths in `smsg.toml` (`[http]`, `[admin]`, `[grpc]`, and `[smpp_server]`), with zero-downtime certificate hot-reload via `POST /admin/tls/reload`, Unix `SIGHUP`, and automatic periodic file-mtime watching.
  - Cluster NATS connections support structured auth and TLS under `[cluster]` (`nats_token` / `SMSG_NATS_TOKEN`, `nats_username`/`nats_password`, `nats_creds_path`, `nats_tls_enabled`, `nats_tls_ca_cert`) instead of embedding credentials in `nats_urls`. See [config/smsg.example.toml](../config/smsg.example.toml).
