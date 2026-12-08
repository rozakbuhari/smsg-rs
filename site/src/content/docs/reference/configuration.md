---
title: Configuration Reference (smsg.toml)
description: Annotated reference for smsg.toml (frozen schema_version = 1 with deny_unknown_fields) and environment variables in smsg-rs v0.6.0, covering storage/WAL/DLR/engine/HTTP/gRPC/cluster tuning knobs, canonical TLS keys, security, compat flags, CDR, OTel tracing, and declarative bootstrap.
---

`smsg-rs` loads its runtime configuration from a strictly validated TOML file (`smsg run -c /etc/smsg/smsg.toml`), with sensitive values overridable via environment variables. As of `v0.6.0`, **`smsg.toml` schema v1 is frozen** with `#[serde(deny_unknown_fields)]` — typos or unrecognized keys fail fast on startup and during `smsg config check`:

```bash
smsg config check -c /etc/smsg/smsg.toml
```

---

## Top-Level Settings

| Key | Default | Description |
|---|---|---|
| `schema_version` | `1` | Frozen configuration schema version (currently `1`; unsupported versions are rejected on load). |
| `mode` | `"standalone"` | `"standalone"` (local `fjall` WAL + SQLite) or `"cluster"` (NATS JetStream + PostgreSQL). |
| `data_dir` | `"/var/lib/smsg"` | Directory for `config.db`, `wal/`, and `dlr/` in standalone mode. |

---

## `[storage]`, `[wal]`, `[dlr]`, and `[engine]` — Core Engine & Standalone Tuning

All four sections are optional and fall back to production-tested defaults.

### `[storage]` (Standalone SQLite)

| Key | Default | Description |
|---|---|---|
| `sqlite_max_connections` | `8` | Max SQLite pool connections in standalone mode. |

### `[wal]` (Standalone Rotating `fjall` WAL)

| Key | Default | Description |
|---|---|---|
| `cache_size_bytes` | `268435456` (256 MiB) | `fjall` block cache size in bytes. |
| `segment_max_bytes` | `67108864` (64 MiB) | Maximum size of a rotating WAL segment before sealing. |
| `segment_max_entries` | `50000` | Maximum entries per WAL segment before rotation. |
| `group_commit_max_msgs` | `4096` | Maximum ingress commands coalesced per group-commit fsync batch. |
| `channel_capacity` | `16384` | Bounded flusher MPSC channel capacity. |
| `max_queue_depth` | `1000000` | Maximum queued MT parts before returning `QueueFull` (`0` = unlimited). |
| `sync_mode` | `"sync_data"` | Durability mode: `"sync_data"` (recommended), `"sync_all"`, or `"buffered"`. |

### `[dlr]` (Standalone Hourly `fjall` + `moka` DLR Store)

| Key | Default | Description |
|---|---|---|
| `cache_size_bytes` | `134217728` (128 MiB) | `fjall` block cache size for hourly DLR keyspaces. |
| `moka_max_capacity` | `1500000` | Hot in-memory `moka` DLR correlation cache entries. |
| `pending_msg_capacity` | `500000` | Pending-message origin correlation cache entries. |
| `retention_hours` | `72` | Hourly DLR keyspace retention window before `O(1)` drop eviction. |

### `[engine]` (Webhook, Retry & Idempotency Controls)

| Key | Default | Description |
|---|---|---|
| `dlr_http_timeout_secs` | `30` | Outbound HTTP DLR webhook request timeout. |
| `dlr_retry_delay_secs` | `30` | Base retry delay for failed DLR webhooks. |
| `dlr_max_retries` | `3` | Maximum DLR webhook delivery retries. |
| `mo_http_timeout_secs` | `30` | Outbound HTTP MO webhook request timeout. |
| `mo_retry_delay_secs` | `30` | Base retry delay for failed MO webhooks. |
| `mo_max_retries` | `3` | Maximum MO webhook delivery retries. |
| `submit_not_ready_retry_secs` | `30` | Re-queue delay when a target SMSC connector is not yet bound. |
| `submit_not_ready_max_age_secs` | `1200` | Maximum age (seconds) before an unroutable/unbound MT expires to DLQ. |
| `idempotency_ttl_secs` | `86400` (24 h) | TTL for `(uid, idempotency_key)` deduplication cache (`0` = disabled). |
| `idempotency_max_entries` | `100000` | Max cached idempotency outcomes (`0` = disabled). |

---

## `[http]` — Legacy HTTP & REST/v2 Listeners

| Key | Default | Description |
|---|---|---|
| `legacy_bind` | `"0.0.0.0:1401"` | Bind address for [Legacy HTTP API](/reference/api-http-legacy/). |
| `rest_bind` | `"0.0.0.0:1402"` | Bind address for [REST & Modern HTTP v2 API](/reference/api-rest-v2/). |
| `tls_cert_path` / `tls_key_path` | `None` | Canonical PEM certificate chain & private key for Legacy and REST/v2 listeners (`cert_path`/`key_path` aliases accepted with a deprecation warning). |
| `legacy_tls_cert_path` / `legacy_tls_key_path` | `None` | Per-listener TLS override for `:1401`. |
| `rest_tls_cert_path` / `rest_tls_key_path` | `None` | Per-listener TLS override for `:1402`. |
| `expose_metrics` | `true` | Serve `GET /metrics` on `legacy_bind`. Set `false` when using `metrics_bind`. |
| `metrics_bind` | `None` | Optional dedicated internal listener for `GET /metrics` & `GET /readyz` (e.g. `"127.0.0.1:9100"`). |
| `request_timeout_secs` | `30` | Per-request HTTP timeout (`0` = disabled). |
| `max_body_bytes` | `2097152` (2 MiB) | Maximum HTTP request body size in bytes. |
| `max_batch_recipients` | `10000` | Maximum recipients per `/secure/sendbatch` request. |
| `max_v2_batch_items` | `10000` | Maximum items per `POST /v2/messages:batch` request. |
| `max_concurrent_batches` | `64` | Maximum concurrent background `/secure/sendbatch` jobs. |
| `max_schedule_horizon_secs` | `604800` (7 days) | Maximum allowed `schedule_at` future horizon. |
| `admin_auth_max_failures_per_min` | `10` | Per-IP auth failure cap before lockout on Admin endpoints. |

---

## `[smpp_server]` — SMPP v3.4 / v5.0 Server

| Key | Default | Description |
|---|---|---|
| `bind` | `"0.0.0.0:2775"` | Plaintext SMPP server listen address. |
| `tls_bind` | `None` | Optional native `rustls` SMPP-over-TLS listen address (commonly `"0.0.0.0:2776"`). |
| `tls_cert_path` / `tls_key_path` | `None` | Canonical PEM certificate chain & private key for `tls_bind` (supports live hot-reload; legacy `cert_path`/`key_path` aliases still accepted with deprecation warning). |
| `system_id` | `"smsg"` | Server `system_id` returned in `bind_*_resp`. |
| `bind_timeout_secs` | `30` | Max seconds to complete bind after TCP accept. |
| `enquire_link_interval_secs` | `30` | Keep-alive `enquire_link` interval. |
| `inactivity_timeout_secs` | `300` | Disconnect idle ESME sessions after this duration. |
| `response_timeout_secs` | `60` | Max seconds to await a PDU response from an ESME. |
| `pdu_read_timeout_secs` | `10` | Per-frame read timeout once header bytes start arriving. |
| `max_unauthenticated_conns` | `256` | Cap on concurrent pre-bind sockets (DoS protection). |

---

## `[grpc]` — gRPC v2 Listener

| Key | Default | Description |
|---|---|---|
| `bind` | `None` (example: `"127.0.0.1:50051"`) | Listen address for [gRPC v2 Reference](/reference/grpc-v2/). Omit to disable gRPC. |
| `tls_cert_path` / `tls_key_path` | `None` | Canonical PEM certificate chain & private key for native gRPC TLS (supports live hot-reload). |
| `max_batch_size` | `10000` | Maximum messages accepted in a single `SubmitBatch` RPC. |
| `concurrency_limit_per_connection` | `256` | Maximum concurrent RPCs per HTTP/2 connection. |
| `request_timeout_secs` | `30` | Per-RPC timeout for unary requests and stream establishment (`0` = disabled). |
| `max_decoding_message_size` | `16777216` (16 MiB) | Maximum decoded inbound protobuf message size in bytes. |
| `stream_max_in_flight` | `256` | Maximum concurrent in-flight submissions per `StreamSubmit` stream. |

---

## `[admin]` — Admin REST API & Embedded Web UI

| Key | Default | Description |
|---|---|---|
| `bind` | `"127.0.0.1:8991"` | Bind address for [Admin API & `/ui`](/reference/api-admin/). Keep private. |
| `token` | `None` | Bearer token (prefer `SMSG_ADMIN_TOKEN` env var; placeholder strings are rejected when `insecure_dev_admin = false`). |
| `insecure_dev_admin` | `false` | Disables Admin Bearer auth for local dev only. Never enable in production. |
| `cors_allowed_origins` | `[]` | Allowed CORS origins for external dashboards and the [OpenAPI Playground](/reference/api-playground/) (e.g. `["https://smsg-rs.dev", "http://localhost:4321"]`). |
| `tls_cert_path` / `tls_key_path` | `None` | Canonical PEM certificate chain & private key for Admin HTTPS (supports live hot-reload). |

---

## `[cluster]` — Active-Active Cluster Settings

Required when `mode = "cluster"`:

| Key | Default | Env Override | Description |
|---|---|---|---|
| `node_id` | `$HOSTNAME` / `"node-1"` | `SMSG_NODE_ID` | Unique identifier for this cluster node. |
| `nats_urls` | `[]` | — | List of NATS JetStream broker URLs (`["nats://nats-1:4222", ...]`). |
| `nats_token` | `None` | `SMSG_NATS_TOKEN` | NATS bearer token authentication. |
| `nats_username` / `nats_password` | `None` | — | NATS username/password authentication. |
| `nats_creds_path` | `None` | — | Path to NATS `.creds` NKey/JWT credentials file (`async-nats/nkeys`). |
| `nats_tls_enabled` | `false` | — | Require TLS when connecting to NATS brokers. |
| `nats_tls_ca_cert` | `None` | — | Custom PEM CA certificate bundle for verifying NATS TLS servers. |
| `postgres_url` | `""` | `SMSG_POSTGRES_URL` | PostgreSQL DSN (supports `?sslmode=require` and `?sslmode=verify-full&sslrootcert=...`). |
| `stream_replicas` | `1` (use `3` in prod) | — | JetStream Raft replication factor for `SMSG_MT`, `SMSG_DLQ`, `SMSG_DLR`, `SMSG_LEASES`, etc. |
| `lease_ttl_secs` | `15` | — | KV lease TTL in `SMSG_LEASES` and `SMSG_NODES`. |
| `lease_renew_secs` | `5` | — | Heartbeat & lease renewal cadence (`< self_fence_secs`). |
| `self_fence_secs` | `10.0` | — | Proactive local SMSC unbind threshold (`< lease_ttl_secs`). |
| `credit_lease_chunk` | `10.0` (example `100.0`) | — | Per-node leased billing chunk size in currency units. |
| `credit_lease_ttl_secs` | `60` | — | Expiry window after which unspent leases from dead nodes are reaped back to `user_quotas`. |
| `mt_stream_max_bytes` | `4294967296` (4 GiB) | — | JetStream storage safety cap for `SMSG_MT`. |
| `mt_stream_max_msgs` | `10000000` (10M) | — | JetStream message count safety cap for `SMSG_MT`. |
| `mt_stream_max_age_secs` | `604800` (7 d) | — | JetStream max age retention for `SMSG_MT`. |
| `dlq_stream_max_bytes` | `2147483648` (2 GiB) | — | JetStream storage safety cap for `SMSG_DLQ`. |
| `dlq_stream_max_msgs` | `5000000` (5M) | — | JetStream message count safety cap for `SMSG_DLQ`. |
| `dlq_stream_max_age_secs` | `2592000` (30 d) | — | JetStream max age retention for `SMSG_DLQ`. |
| `dlr_ttl_hours` | `72` | — | TTL for `SMSG_DLR` KV bucket. |
| `dlr_pending_ttl_hours` | `24` | — | TTL for `SMSG_DLR_PENDING` KV bucket. |
| `pg_max_connections` | `32` | — | Maximum PostgreSQL connection pool size per node. |

---

## `[security]` — SSRF, Trusted Proxies & Webhook Signing

| Key | Default | Env Override | Description |
|---|---|---|---|
| `allow_private_webhooks` | `false` | — | Allow callbacks to private/loopback/link-local IPs. Keep `false` in production. |
| `allowed_webhook_cidrs` | `[]` | — | Explicit internal CIDRs allowed for webhooks/interceptors (e.g. `["10.0.10.0/24"]`). |
| `trusted_proxies` | `[]` | — | Reverse-proxy CIDRs allowed to pass real client IPs via `X-Forwarded-For` / `X-Real-IP` on HTTP/REST/v2/Admin/gRPC. *(Note: SMPP PROXY protocol v2 is planned for `v0.7.0`.)* |
| `webhook_signing_secret` | `None` | `SMSG_WEBHOOK_SIGNING_SECRET` | Shared secret enabling HMAC-SHA256 signing (`X-Smsg-Timestamp` + `X-Smsg-Signature`) on outbound webhooks. |

---

## `[compat]` — Protocol & Billing Compatibility

| Key | Default | Description |
|---|---|---|
| `jasmin_rest_quirks` | `true` | Preserves Jasmin REST's historical missing trailing quote on `/secure/send`. |
| `long_content_max_parts` | `5` | Max segments allowed when splitting long HTTP/REST/gRPC SMS payloads. |
| `long_content_split` | `"sar"` | Multipart splitting method: `"sar"` (16-bit SAR TLVs `0x020C..0x020F`) or `"udh"` (8-bit UDH headers). |
| `dlr_pdu_mode` | `"deliver_sm"` | Downstream ESME DLR PDU type: `"deliver_sm"` or `"data_sm"`. |
| `smpp_receipt_on_success_submit_sm_resp` | `false` | Emit synthetic `ACCEPTD` DLR to ESME on upstream `submit_sm_resp` `ESME_ROK`. |
| `billing_http` | `true` | Deduct user balance/SMS count on HTTP/REST/v2/gRPC submits. |
| `billing_smpps` | `true` | Deduct user balance/SMS count on SMPP Server submits. |
| `refund_on_permanent_failure` | `true` | Refund upfront charges and `submit_sm_count` on permanent carrier rejection, validity expiry, or dead-lettering (`jookies/jasmin#603`). Set `false` for legacy Jasmin no-refund parity. |

---

## `[logging]`, `[cdr]`, and `[telemetry]`

```toml
[logging]
level = "info"                             # overridden by RUST_LOG
json = false                               # true for structured JSON logs
log_privacy = true                         # redact SMS bodies & secrets from logs
audit_log_path = "/var/log/smsg/audit.jsonl" # or SMSG_AUDIT_LOG_PATH

[cdr]
enabled = false                            # zero overhead when false
store_enabled = false                      # SQLite / PostgreSQL submit_log
jsonl_path = "/var/log/smsg/cdr.jsonl"     # or SMSG_CDR_JSONL_PATH
nats_subject_prefix = "smsg.cdr"           # cluster NATS pub/sub prefix
retention_days = 30                        # hourly submit_log pruning (0 = disable)
log_body = true                            # still redacted when log_privacy = true

[telemetry]
otlp_endpoint = "http://127.0.0.1:4318/v1/traces" # or OTEL_EXPORTER_OTLP_ENDPOINT
service_name = "smsg-rs"                   # or OTEL_SERVICE_NAME
sample_ratio = 1.0                         # 0.0..=1.0 trace sampling ratio
```

---

## `[[bootstrap.*]]` — Idempotent Startup Entities

Seed groups, users, SMPP connectors, HTTP connectors, filters, and MT/MO routes declaratively on startup. Notable `[[bootstrap.smpp_connectors]]` interoperability keys:

- `interface_version`: `0x34` (`52` / `"3.4"`, default) or `0x50` (`80` / `"5.0"`).
- `auto_detect_ton_npi` (default `false`): infer `(TON, NPI)` from address format.
- `apply_ton_npi_on_unknown` (default `true`): apply defaults when an ESME sends `(0, 0)` UNKNOWN.
- `send_more_messages_to_send` (default `true`): toggle optional `0x0426` TLV on multipart submits.
- `submit_throughput` (default `0.0` = unlimited), `binds` (default `1`), `max_window` (default `256`).

See `config/smsg.example.toml` in the repository for a ready-to-edit template.
