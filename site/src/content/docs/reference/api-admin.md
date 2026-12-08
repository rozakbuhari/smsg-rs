---
title: Admin REST API & Embedded UI (:8991)
description: Complete reference for the smsg-rs Admin REST API (:8991), covering Bearer auth, CORS, full CRUD/PATCH endpoints, live TLS hot-reload, route dry-run testing, CDR logs/analytics, DLQ, stats, and the embedded /ui dashboard.
---

The Admin API listens on `127.0.0.1:8991` by default (configurable via `[admin].bind`, with optional native `rustls` TLS). Every `/admin/*` endpoint requires `Authorization: Bearer <admin.token>` (verified with constant-time `subtle` comparison unless `admin.insecure_dev_admin = true` in local development).

Every mutation persists to `ConfigStore` (SQLite in standalone; PostgreSQL in cluster), immediately compiles and atomically swaps a new `ArcSwap<GatewaySnapshot>`, records an audit event (`target = "smsg_audit"`), and in cluster mode broadcasts `smsg.cluster.config.changed` over NATS (propagating to peers in **4–6 ms**).

:::danger[Network Isolation]
Bind `:8991` to loopback or a private management network only. Never expose the Admin API or `/ui` directly to the public internet. See [Security Hardening](/guides/security-hardening/).
:::

---

## Embedded Zero-Dependency Web UI (`/ui`)

Open **`http://127.0.0.1:8991/ui`** (`/` redirects to `/ui`) for a self-contained admin dashboard compiled directly into the `smsg` binary—no Node.js runtime or external frontend container required. It provides full CRUD tabs for **Overview / Connectors**, **Users / Groups**, **Filters / Routes + Route Tester**, **CDR Logs & Analytics**, and **DLQ Replay/Purge**.

### Opt-In CORS for External Dashboards

Set `[admin].cors_allowed_origins` in `smsg.toml` (disabled when empty):

```toml
[admin]
cors_allowed_origins = ["https://admin.example.com"] # or ["*"]
```

Matching origins receive `Access-Control-Allow-Methods: GET, POST, PATCH, PUT, DELETE, OPTIONS`, `Access-Control-Allow-Headers: Authorization, Content-Type`, and `Vary: Origin`. Disallowed preflight origins receive `403 Forbidden`.

---

## Complete Endpoint Catalog

| Resource | Endpoints |
|---|---|
| **Groups** | `GET /admin/groups`, `POST /admin/groups`, `POST /admin/groups/{gid}/enable`, `POST /admin/groups/{gid}/disable`, `DELETE /admin/groups/{gid}` |
| **Users** | `GET /admin/users` (optional `?gid=<gid>`), `POST /admin/users`, `GET /admin/users/{uid}`, `PATCH /admin/users/{uid}`, `DELETE /admin/users/{uid}`, `POST /admin/users/{uid}/enable`, `POST /admin/users/{uid}/disable`, `POST /admin/users/{uid}/unbind`, `POST /admin/users/{uid}/ban`, `POST /admin/users/{uid}/quotas` |
| **API Keys** | `GET /admin/api-keys` (optional `?uid=<uid>`, redacted), `POST /admin/api-keys` (mints one-time `smsg_live_...` Bearer token), `DELETE /admin/api-keys/{id}` (immediate revocation) |
| **SMPP Connectors** | `GET /admin/connectors/smpp`, `POST /admin/connectors/smpp`, `GET /admin/connectors/smpp/{cid}`, `PUT /admin/connectors/smpp/{cid}`, `PATCH /admin/connectors/smpp/{cid}`, `POST /admin/connectors/smpp/{cid}/start`, `POST /admin/connectors/smpp/{cid}/stop`, `DELETE /admin/connectors/smpp/{cid}` |
| **HTTP Connectors** | `GET /admin/connectors/http`, `POST /admin/connectors/http`, `GET /admin/connectors/http/{cid}`, `DELETE /admin/connectors/http/{cid}` |
| **Filters** | `GET /admin/filters`, `POST /admin/filters`, `GET /admin/filters/{fid}`, `DELETE /admin/filters/{fid}` |
| **MT & MO Routes** | `GET/POST/DELETE /admin/routes/mt` (`DELETE` flushes all MT routes), `GET/DELETE /admin/routes/mt/{order}`, `GET/POST/DELETE /admin/routes/mo` (`DELETE` flushes all MO routes), `GET/DELETE /admin/routes/mo/{order}`, `POST /admin/routes/test` |
| **Interceptors** | `GET/POST /admin/interceptors/mt`, `DELETE /admin/interceptors/mt/{order}`, `GET/POST /admin/interceptors/mo`, `DELETE /admin/interceptors/mo/{order}` |
| **CDR Logs & Analytics** | `GET /admin/logs`, `GET /admin/analytics/summary`, `GET /admin/analytics/daily` |
| **Live Stats** | `GET /admin/stats`, `GET /admin/stats/users`, `GET /admin/stats/users/{uid}`, `GET /admin/stats/connectors/{cid}`, `GET /admin/stats/smpps` |
| **Operations** | `GET /admin/audit`, `GET /admin/cluster`, `GET/DELETE /admin/dlq`, `POST /admin/dlq/{id}/replay`, `POST /admin/tls/reload` (OpenAPI 3.1.0 is served on the REST/v2 `:1402` listener at `GET /openapi.json` and `GET /v2/openapi.json`) |

---

## Revocable Gateway API Keys (`/admin/api-keys`)

Provision scoped `smsg_live_<12-hex-prefix>_<48-hex-secret>` Bearer tokens for `/v2/*` HTTP and gRPC v2 clients without sharing user passwords:

- **One-time secret display:** `POST /admin/api-keys` returns the plaintext `token` once; only its BLAKE3 hash and `key_prefix` are stored in SQLite/PostgreSQL (`api_keys` table).
- **Scopes:** Pass any subset of `["messages:write", "messages:read", "balance:read", "rate:read"]` (empty array `[]` or `["*"]` permits all scopes).
- **Instant revocation:** `DELETE /admin/api-keys/{id}` revokes the key immediately across the gateway (audited as `api_key.revoke`) and broadcasts `smsg.cluster.config.changed` in cluster mode.

```bash
# Mint a scoped Bearer API key for user u1
curl -s -X POST http://127.0.0.1:8991/admin/api-keys \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "uid": "u1",
    "name": "checkout-otp-service",
    "scopes": ["messages:write", "messages:read", "balance:read", "rate:read"]
  }'

# List active keys (hashes/secrets omitted) and revoke by ID
curl -s "http://127.0.0.1:8991/admin/api-keys?uid=u1" \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN"
curl -s -X DELETE http://127.0.0.1:8991/admin/api-keys/<key-id> \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN"
```

---

## Credential Redaction & Partial `PATCH` Semantics

- **Redacted GET responses:** `GET /admin/users` and `GET /admin/users/{uid}` omit stored password hashes; `GET /admin/connectors/smpp` and `GET /admin/connectors/smpp/{cid}` replace plaintext carrier passwords with `password_set: true|false`.
- **`PATCH /admin/users/{uid}`:** Updates only the supplied fields (`gid`, `username`, `password`, `enabled`, `mt.{authorizations,value_filters,defaults,quotas}`, `smpps.{bind,ip_allowlist,max_bindings}`) while preserving live ledger quotas unless `mt.quotas` is explicitly included. Pass explicit `null` (e.g. `{"mt":{"quotas":{"submit_sm_count":null}}}`) to reset a quota to unlimited.
- **`PATCH /admin/connectors/smpp/{cid}`:** Updates any subset of `SmppClientConfig`—including `host`, `port`, `binds`, `max_window`, `interface_version` (`0x34` / `52` / `"3.4"` or `0x50` / `80` / `"5.0"`), `tls`, `submit_throughput`, `auto_detect_ton_npi`, `apply_ton_npi_on_unknown`, `send_more_messages_to_send`, `dlr_msgid_base`, `custom_tlvs`, `log_privacy`, and `enabled`—and reloads the live snapshot.

---

## Live TLS Hot-Reload (`POST /admin/tls/reload`)

Re-reads PEM certificate and private key files for every configured native TLS listener (`legacy_http`, `rest_http`, `admin_http`, `smpp_tls`, `grpc`) with zero downtime. Returns `200 OK` when `failed == 0`, or `500` on partial/total failure (healthy listeners reload while failed listeners retain their active certificates):

```bash
curl -s -X POST http://127.0.0.1:8991/admin/tls/reload \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN"
```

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

---

## CDR Logs & Delivery Analytics

Requires `[cdr].enabled = true` and `[cdr].store_enabled = true` in `smsg.toml`:

- **`GET /admin/logs`** — Filter by `uid`, `gid`, `cid`, `status`, `destination_addr`, `client_ref`, `from`, `to` (RFC3339 or `YYYY-MM-DD`; date-only `to` resolves to `23:59:59.999999Z`), `limit` (`1..500`, default `50`), `offset` (default `0`).
- **`GET /admin/analytics/summary`** — Filter by `gid`, `uid`, `client_ref`, `from`, `to`. Returns `total_messages`, `delivered`, `sent`, `failed`, `total_charge_micros`, `total_charge`.
- **`GET /admin/analytics/daily`** — Same filters; returns daily breakdown array under `days`.

---

## Common `curl` Examples

```bash
# Top up user balance (+50.000000 in fixed-point micros)
curl -s -X POST http://127.0.0.1:8991/admin/users/u1/quotas \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"AdjustBalance": 50000000}'

# Patch connector to SMPP v5.0 & disable 0x0426 TLV
curl -s -X PATCH http://127.0.0.1:8991/admin/connectors/smpp/carrier_a \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"interface_version": "5.0", "send_more_messages_to_send": false}'

# Dry-run route resolution
curl -s -X POST http://127.0.0.1:8991/admin/routes/test \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"direction": "mt", "uid": "u1", "destination_addr": "628123456789"}'

# Query CDR analytics summary
curl -s "http://127.0.0.1:8991/admin/analytics/summary?gid=default&from=2026-12-01&to=2026-12-31" \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN"

# Inspect per-connector stats (including per-bind session details)
curl -s http://127.0.0.1:8991/admin/stats/connectors/carrier_a \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN"
```

For day-to-day CLI operations without writing raw JSON, use [`smsgctl`](/reference/cli-smsgctl/), or explore every Admin endpoint interactively in the [OpenAPI 3.1 Playground](/reference/api-playground/).
