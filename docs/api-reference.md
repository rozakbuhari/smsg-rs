# smsg-rs API Reference

`smsg-rs` exposes five network interfaces by default (all bind addresses are configurable in `smsg.toml`):

| Surface | Default Port | Protocol | Auth |
|---|---|---|---|
| **Legacy HTTP API** | `:1401` | HTTP/1.1 | `username` & `password` query/form/JSON fields |
| **REST & Modern v2 API** | `:1402` | HTTP/1.1 & HTTP/2 | HTTP Basic (REST) / Basic or Bearer (`v2`) |
| **gRPC v2 API** | `:50051` | gRPC (HTTP/2) | `authorization: Basic ...` or `x-username` + `x-password` metadata |
| **Admin REST API** | `127.0.0.1:8991` | HTTP/1.1 | `Authorization: Bearer <token>` (constant-time comparison) |
| **SMPP Server** | `:2775` (TLS `:2776`) | SMPP v3.4 / v5.0 | `bind_transceiver` / `bind_transmitter` / `bind_receiver` |

---

## 1. Legacy HTTP API (`:1401`)

Drop-in compatible with Jasmin's HTTP API.

| Endpoint | Method | Description |
|---|---|---|
| `/` | `GET` | Returns crate version string |
| `/ping` | `GET` | Health check (`200 OK`, body `Jasmin/PONG`) |
| `/metrics` | `GET` | Prometheus text exposition (40 Jasmin `httpapi_*`/`smppsapi_*`/`smppc_*` + 8 `smsg_*` metrics) |
| `/balance` | `GET` | Returns `{"balance": <float\|"ND">, "sms_count": <u64\|"ND">}` |
| `/rate` | `GET` | Dry-run routing & pricing (`{"unit_rate": <float>, "submit_sm_count": <int>}`) |
| `/send` | `GET`, `POST` | Submit MT SMS (`text/plain`: `Success "<uuid>"` or `Error "<reason>"`) |

### Parameters for `/send`
- **Required**: `username`, `password`, `to`, and either `content` or `hex-content`.
- **Optional**: `from`, `coding` (`0`–`14`), `priority` (`0`–`3`), `validity-period`, `sdt` (schedule delivery time), `dlr` (`yes`/`no`), `dlr-url`, `dlr-level` (`1` = SMSC ack, `2` = terminal DLR, `3` = both), `dlr-method` (`GET`/`POST`), `tags` (comma-separated), `custom_tlvs` (JSON object `{"0x1401:OctetString":"v"}` or tuple array `[[5121,"OctetString","v"]]`).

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

Drop-in compatible with Jasmin's REST API. Uses HTTP Basic Auth and JSON (`Accept: application/json`). Underscore keys (`dlr_url`, `hex_content`) are normalized automatically.

| Endpoint | Method | Description |
|---|---|---|
| `/ping` | `GET` | `{"data": "Jasmin/PONG"}` |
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
    "dlr_url": "https://hooks.example.com/dlr"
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

Clean JSON API mounted on `:1402` alongside REST. Supports both `Authorization: Basic <base64(user:pass)>` and `Authorization: Bearer <user:pass|base64(user:pass)>`. Returns `202 Accepted` on success.

| Endpoint | Method | Description |
|---|---|---|
| `/v2/messages` | `POST` | Submit single MT message -> `202 Accepted` `{"id": "<uuid>", "parts": 1}` |
| `/v2/messages:batch` | `POST` | Submit array or `{"messages": [...]}` -> `202 Accepted` `{"accepted": N, "failed": M, "results": [...]}` |

### Example
```bash
curl -s -X POST http://127.0.0.1:1402/v2/messages \
  -H "Authorization: Bearer demo:secret" \
  -H "Content-Type: application/json" \
  -d '{
    "to": "628123456789",
    "from": "SMSG",
    "content": "Modern v2 message",
    "tags": ["transactional", "otp"]
  }'
```

---

## 4. gRPC v2 API (`:50051`)

Defined in `proto/smsg/v2/gateway.proto` (`package smsg.v2`, service `SmsgGateway`):

- `Ping(PingRequest) returns (PingResponse)`
- `GetBalance(BalanceRequest) returns (BalanceResponse)`
- `CheckRate(RateRequest) returns (RateResponse)`
- `Submit(SubmitRequest) returns (SubmitResponse)`
- `SubmitBatch(SubmitBatchRequest) returns (SubmitBatchResponse)`
- `StreamSubmit(stream SubmitRequest) returns (stream SubmitAck)` — high-throughput bidirectional streaming (up to 256 concurrent in-flight per stream).

Authentication uses gRPC metadata: either `authorization: Basic <base64(user:pass)>` or `x-username` + `x-password`.

### `grpcurl` Examples
```bash
# Health check
grpcurl -plaintext -import-path proto -proto smsg/v2/gateway.proto \
  127.0.0.1:50051 smsg.v2.SmsgGateway/Ping

# Unary Submit with x-username / x-password metadata
grpcurl -plaintext -import-path proto -proto smsg/v2/gateway.proto \
  -H "x-username: demo" \
  -H "x-password: secret" \
  -d '{"client_ref":"req-1","to":"628123456789","from":"SMSG","content":"Hello gRPC"}' \
  127.0.0.1:50051 smsg.v2.SmsgGateway/Submit

# Check Balance
grpcurl -plaintext -import-path proto -proto smsg/v2/gateway.proto \
  -H "x-username: demo" \
  -H "x-password: secret" \
  -d '{}' \
  127.0.0.1:50051 smsg.v2.SmsgGateway/GetBalance
```

---

## 5. Admin REST API (`127.0.0.1:8991`)

All endpoints require `Authorization: Bearer <admin.token>` (unless `admin.insecure_dev_admin = true` for local testing). Every write persists to `ConfigStore` and immediately reloads the compiled `GatewaySnapshot` (and broadcasts `smsg.cluster.config.changed` in cluster mode).

| Resource | Endpoints |
|---|---|
| **Groups** | `GET /admin/groups`, `POST /admin/groups`, `POST /admin/groups/{gid}/enable`, `POST /admin/groups/{gid}/disable`, `DELETE /admin/groups/{gid}` |
| **Users** | `GET /admin/users`, `POST /admin/users`, `GET /admin/users/{uid}`, `DELETE /admin/users/{uid}`, `POST /admin/users/{uid}/enable`, `POST /admin/users/{uid}/disable`, `POST /admin/users/{uid}/unbind`, `POST /admin/users/{uid}/ban`, `POST /admin/users/{uid}/quotas` |
| **SMPP Connectors** | `GET /admin/connectors/smpp`, `POST /admin/connectors/smpp`, `POST /admin/connectors/smpp/{cid}/start`, `POST /admin/connectors/smpp/{cid}/stop`, `DELETE /admin/connectors/smpp/{cid}` |
| **HTTP Connectors** | `GET /admin/connectors/http`, `POST /admin/connectors/http`, `DELETE /admin/connectors/http/{cid}` |
| **Filters** | `GET /admin/filters`, `POST /admin/filters`, `DELETE /admin/filters/{fid}` |
| **MT & MO Routes** | `GET/POST /admin/routes/mt`, `DELETE /admin/routes/mt/{order}`, `GET/POST /admin/routes/mo`, `DELETE /admin/routes/mo/{order}`, `POST /admin/routes/test` |
| **Interceptors** | `GET/POST /admin/interceptors/mt`, `DELETE /admin/interceptors/mt/{order}`, `GET/POST /admin/interceptors/mo`, `DELETE /admin/interceptors/mo/{order}` |
| **Live Stats** | `GET /admin/stats` |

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

# Top up user balance (+50.000000 in fixed-point micros)
curl -s -X POST http://127.0.0.1:8991/admin/users/u1/quotas \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"AdjustBalance": 50000000}'

# Create a weighted MT route (70/30 split with bound-aware dynamic re-normalization)
curl -s -X POST http://127.0.0.1:8991/admin/routes/mt \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"order": 20, "filters": [{"DestinationAddr": "^628"}], "kind": {"Weighted": [{"connector": "carrier_a", "weight": 70}, {"connector": "carrier_b", "weight": 30}]}, "rate": 10000}'

# Dry-run route test (returns configured & live effective weight shares for Weighted routes)
curl -s -X POST http://127.0.0.1:8991/admin/routes/test \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"direction": "mt", "destination_addr": "628123456789"}'

# Fetch live engine stats
curl -s http://127.0.0.1:8991/admin/stats \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN"
```

---

## 6. SMPP Server (`:2775` / TLS `:2776`)

- **Versions**: SMPP v3.4 (`0x34`) and v5.0 (`0x50`).
- **Binds**: `bind_transceiver`, `bind_transmitter`, `bind_receiver`; enforced against `user.smpps.bind`, `user.smpps.ip_allowlist` (IPv4-mapped IPv6 normalized), and `user.smpps.max_bindings`.
- **Operations**: Full pipelined `submit_sm`, `data_sm`, `enquire_link`, `unbind`; outbound `deliver_sm` / `data_sm` for DLRs and MO messages.
- **TLS**: Enable optional SMPP-over-TLS by setting `smpp_server.tls_bind`, `cert_path`, and `key_path` in `smsg.toml`.
- **Quick smoke test** using the built-in ESME load generator:
  ```bash
  smsg sim esme \
    --target 127.0.0.1:2775 \
    --system-id demo \
    --password secret \
    --binds 2 --window 64 --duration-secs 5 --dlr
  ```
