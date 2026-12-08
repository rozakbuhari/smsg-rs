# smsg-rs Architecture

`smsg-rs` is a high-performance Rust SMS gateway designed as a drop-in replacement for Jasmin SMS Gateway (v0.10–v0.12), eliminating Python/Twisted single-threaded bottlenecks, RabbitMQ/Redis coordination races, and pickle-based configuration persistence.

---

## 1. Crate Topology

The workspace is structured as focused library crates assembled into the `smsg` binary:

| Crate | Responsibility |
|---|---|
| `smsg-core` | Domain types (`Group`, `User`, `SmppClientConfig`, `HttpConnector`), fixed-point `Money` (micros), `PasswordHash` (`Argon2id` + `LegacyMd5`), `AuthCache` (keyed-BLAKE3), error mapping |
| `smsg-sms` | GSM 03.38 / UCS-2 / Latin-1 encoding, SAR & UDH8 multipart splitting, MO multipart reassembly, SMPP delivery receipt parsing & ID base normalization |
| `smsg-smpp` | Zero-copy SMPP v3.4/v5.0 codec (excl. cell `broadcast_sm`), pipelined SMPP server (`:2775`, TLS `:2776`), ESME session registry, upstream SMPP client pool |
| `smsg-router` | All 10 Jasmin filters + 7 modern native filters (including `QuotaThreshold`), compiled `CompiledTable` (radix-trie + roaring bitmap + `RegexSet` prefix-anchored regexes), immutable `GatewaySnapshot` in `ArcSwap` |
| `smsg-store` | Polymorphic `AnyMessageLog`, `AnyDlrStore`, `AnyLedger`, `AnyConfigStore`, and `AnyCdrStore` spanning Standalone (`fjall` + SQLite) and Cluster (NATS JetStream + PostgreSQL), using versioned evolvable `prost` wire framing (`SMGW\x01`, `SMDL\x01`, `SMDR\x01`, `SMPO\x01`, `SMMT\x01`, `SMMP\x01`, `SMDP\x02`, `SMMO\x01`, `X-Smsg-Schema-Version: 1`) and checksummed `sqlx::migrate!` runners |
| `smsg-engine` | Unified 9-step MT ingress pipeline, idempotency cache, revocable BLAKE3 API keys, lock-free Prometheus histograms/telemetry, egress workers, DLR rendezvous & HTTP/SMPP throwers, MO routing, SSRF-guarded webhook interceptors, opt-in CDR pipeline, active-active cluster HA (`ConnectorLeaseController`, `ClusterEsmeRouter`) |
| `smsg-http` | Legacy HTTP (`:1401` + `/ping`, `/readyz`, `/metrics` with 78 families), Jasmin REST & complete HTTP `/v2` (`:1402`, RFC 9457, OpenAPI 3.1.0), Admin REST API (`:8991`, constant-time Bearer auth, `/admin/api-keys`, optional CORS, CDR logs/analytics), embedded Web UI (`/ui`), optional native `rustls` TLS on HTTP/Admin listeners |
| `smsg-grpc` | Frozen Tonic gRPC v2 service (`:50051`, optional native `rustls` TLS) with `GetMessageStatus`, bidirectional `StreamSubmit`, `grpc.health.v1`, and `grpc.reflection.v1` |
| `smsg-sim` | Built-in SMSC simulator, ESME/HTTP/gRPC load generators, and DLR/MO webhook sink (`smsg sim ...`) |
| `smsg-wasm` | Client-side WebAssembly (`wasm32`) bindings for `smsg-sms` & `smsg-smpp` powering browser SMS & SMPP tools |
| `smsg` | Single-binary CLI (`run`, `sim`, `config check|export|apply`, `db migrate`, `migrate jasmin`, `user hash-password`, `ctl`) |

---

## 2. The 9-Step MT Submission Pipeline

Every MT message — whether ingested via Legacy HTTP (`:1401`), REST/v2 (`:1402`), gRPC v2 (`:50051`), or SMPP Server (`:2775`) — traverses the exact same 9-step pipeline (`crates/smsg-engine/src/ingress.rs`):

```
Ingress (HTTP / REST / v2 / gRPC / SMPP)
  │
  ▼
1. Authenticate & verify `user.enabled && group.enabled`
   - Lock-free keyed-BLAKE3 `AuthCache` hit (<1 µs) with 0 ms revocation lag
     (`user.auth_epoch` + live `GatewaySnapshot` check)
   - Legacy Jasmin MD5 hashes auto-upgrade to Argon2id on first valid login
  │
  ▼
2. Normalize & encode payload (GSM 03.38 / Latin-1 / UCS-2 / raw hex)
   - Validates `dlr-url` against SSRF rules (private/loopback/link-local blocked by default)
  │
  ▼
3. Initial multipart split (SAR TLVs or UDH8, bounded by `long_content_max_parts`)
  │
  ▼
4. Enforce `MtCredential` authorizations, `CompiledValueFilters` (Jasmin `re.match`),
   and default `source_addr`
  │
  ▼
5. Per-user GCRA throughput rate limiter (`governor`), shared across all binds/requests
  │
  ▼
6. Optional MT HTTP Webhook Interceptor (`mt_interceptors` table)
   - SSRF-guarded JSON POST with configurable `timeout_ms` and `fail_open`
   - Receives live `user_quotas` (`balance_micros`, `submit_sm_count`) and `parts_count`
   - Can mutate body/coding (triggers automatic re-split), add/remove tags, lock PDU params,
     reject with custom HTTP/SMPP status, or short-circuit with `ESME_ROK`
  │
  ▼
7. Compiled route resolution (`ArcSwap<GatewaySnapshot>`)
   - Evaluates `mt_routes` in descending `order` (`0` = DefaultRoute) with live user quotas
     (`QuotaThreshold` filter support)
   - Selects bound connector (`Default`, `Static`, `RandomRoundrobin`, `Failover`, `Weighted`)
   - Applies connector defaults (or `auto_detect_ton_npi` rules when enabled) & request overrides
     while respecting interceptor `lock_params`
  │
  ▼
8. Ledger charge reservation (`Money` fixed-point micros)
   - Lock-free hot path (`try_charge_fast`) supporting early/late split (`early_decrement_percent`)
     with late-portion escrow and `submit_sm_count` quotas
   - When `[compat].refund_on_permanent_failure = true` (default), permanent carrier rejections
     (e.g. `ESME_RINVDSTADR`), validity expirations, and dead-lettered messages automatically
     refund upfront charges and `submit_sm_count` (set `false` for legacy Jasmin no-refund mode)
  │
  ▼
9. Durable `MessageLog::append_ingress`
   - Persists all 1..N parts atomically before returning Message ID (`UUIDv7`)
   - Automatically calls `ledger.abort_charge` if WAL/JetStream persistence fails
```

---

## 3. Compiled Lock-Free Routing (`ArcSwap`)

Configuration mutations (via Admin API, `smsg config apply`, or cluster NATS broadcasts) rebuild an immutable `GatewaySnapshot` off the hot path and swap it atomically via `ArcSwap`:

- **Zero reader locks** on the data plane; in-flight requests finish on their pinned snapshot while new requests immediately observe the new version (`smsg_snapshot_version`).
- **`CompiledTable`** compiles filter conjunctions into fast pre-indexed structures (prefix radix trie for E.164 prefixes, roaring bitmaps for `uid`/`gid`/`cid`/`tag`, and pre-compiled prefix-anchored regexes matching Jasmin's `re.match` semantics).
- **Verified lookup latency** (10,000 routes, Criterion release bench): **45.7 ns** E.164 prefix hit, **48.7 ns** user+tag hit, **82.7 ns** default fallback.
- Disabling or deleting a user or group immediately invalidates cached credentials (`auth_epoch += 1`) and actively unbinds their live SMPP Server sessions.

### `QuotaThreshold` Filter
`FilterDef::QuotaThreshold { submit_sm_count_lte, balance_micros_lte }` evaluates against the user's live ledger quotas (`FilterContext::with_quotas`) during both MT interceptor matching and MT route resolution (including `/rate` dry-runs and `POST /admin/routes/test`):
- At least one of `submit_sm_count_lte` or `balance_micros_lte` must be specified.
- Every specified bound must hold (`<=`); unlimited (`None`) user quotas do not match a threshold on that dimension.
- Enables zero-latency quota spillover routing natively inside the compiled router without external Redis counters or webhook round-trips.

### Connector Address, TON/NPI & Optional TLV Controls
Each upstream SMPP connector (`SmppClientConfig`) exposes fine-grained carrier interoperability options:
- **`auto_detect_ton_npi`** (default `false`): Preserves static `source_addr_ton`/`source_addr_npi` and `dest_addr_ton`/`dest_addr_npi` connector defaults when `false`. When `true`, Step 7 infers default `(ton, npi)` values via `smsg_core::detect_ton_npi` for non-empty `source_addr` and `destination_addr` whenever the incoming request did not specify explicit TON/NPI values (e.g. HTTP/REST/v2/gRPC ingress) and no interceptor locked those parameters (stripping leading `+` on the SMPP wire for `TON=1, NPI=1`):
- **`apply_ton_npi_on_unknown`** (default `true`): When an SMPP Server ESME submits `TON=0, NPI=0` (`UNKNOWN`), applies the connector's configured `source_addr_ton`/`npi` and `dest_addr_ton`/`npi` defaults (or `auto_detect_ton_npi` when enabled) rather than forwarding `(0, 0)` verbatim (`jookies/jasmin#497`, `#717`). Set `false` to preserve raw ESME `(0, 0)` values.
- **`send_more_messages_to_send`** (default `true`): Controls whether multipart `submit_sm` PDUs append the optional `more_messages_to_send` (`0x0426`) TLV. Set `false` for carriers that reject `0x0426` with `ESME_ROPTPARNOTALLWD` (`jookies/jasmin#545`).

| Address Pattern | Inferred `(TON, NPI)` | SMPP 3.4 Meaning |
|---|---|---|
| Empty string | `(0, 0)` | Unknown / Unknown |
| Leading `+` followed by 1+ ASCII digits (e.g. `+628123456789`) | `(1, 1)` | International / ISDN |
| Pure ASCII digits, length `>= 7` and not starting with `0` (e.g. `628123456789`) | `(1, 1)` | International / ISDN |
| Pure ASCII digits, length `<= 6` (short code, e.g. `12345`) or leading `0` (e.g. `08123456789`) | `(2, 1)` | National / ISDN |
| Any other non-empty string (alphanumeric Sender ID, e.g. `ACME`, `Bank123`, `ACME-OTP`) | `(5, 0)` | Alphanumeric / Unknown |

---

## 4. Storage Modes, Transport Security & Active-Active Cluster

All engine logic talks to four zero-cost polymorphic traits (`AnyMessageLog`, `AnyDlrStore`, `AnyLedger`, `AnyConfigStore`):

| Subsystem | Standalone Mode (`mode = "standalone"`) | Cluster Mode (`mode = "cluster"`) |
|---|---|---|
| **Message Queue / WAL** | Rotating `fjall` LSM WAL (`data_dir/wal`, `PersistMode::SyncData`, versioned `prost` frames `SMGW\x01`/`SMDL\x01`) partitioned by `(cid, priority)` | NATS JetStream `WorkQueue` stream `SMSG_MT` (`smsg.mt.>`) + dead-letter stream `SMSG_DLQ` (`smsg.dlq.>`) with versioned `prost` frames (`SMMT\x01`/`SMMP\x01`), `X-Smsg-Schema-Version: 1`, and configurable `max_bytes`/`max_msgs`/`max_age` safety caps |
| **DLR Correlation** | Hourly-sharded `fjall` keyspaces (`data_dir/dlr`, `SMDR\x01`) with automatic hourly drop eviction | NATS JetStream KV `SMSG_DLR` (`SMDR\x01`, 72 h TTL) + `SMSG_DLR_PENDING` (`SMPO\x01`, 24 h TTL) using atomic CAS transitions |
| **Billing Ledger** | Lock-free in-memory atomics + periodic SQLite checkpoints (`sqlx::migrate!`) + WAL crash replay | PostgreSQL (`sqlx::migrate!` under session advisory lock `7382910451234567`, `user_quotas`, `credit_leases`, `settled_bills`) with per-node leased credit chunks (`credit_lease_chunk`) and expired-lease reaper |
| **Configuration Store** | Embedded SQLite WAL (`data_dir/config.db`, checksummed `sqlx::migrate!`) | PostgreSQL (`groups`, `users`, `api_keys`, `smpp_connectors`, `http_connectors`, `filters`, `mt_routes`, `mo_routes`, `mt_interceptors`, `mo_interceptors`, `cluster_meta`) + NATS broadcast on `smsg.cluster.config.changed` |
| **SMSC Binds** | Direct local `ConnectorManager` per configured `binds` | `ConnectorLeaseController` over NATS JetStream KV (`SMSG_LEASES`, `SMSG_NODES`) with fair slot balancing and proactive self-fencing |
| **Cross-Node ESME Delivery** | Local `SmppServerRegistry` | `ClusterEsmeRouter` via NATS JetStream stream `SMSG_ESME_DELIVER` (`SMDP\x02`) & MO reassembly (`SMMO\x01`) so DLRs and MOs reach ESMEs bound to any gateway node |
| **CDR / `submit_log` (Opt-in)** | SQLite `submit_log` table (`data_dir/config.db`) + optional JSONL file | PostgreSQL `submit_log` table + NATS `{nats_subject_prefix}.{kind}` pub/sub + optional JSONL file |

### Transport Security (Native TLS, NATS Auth/TLS & Trusted Proxies)
- **Native `rustls` TLS with hot-reload on all listeners**: SMPP-over-TLS (`[smpp_server].tls_bind`/`tls_cert_path`/`tls_key_path`), HTTP Legacy/REST (`[http]`), Admin (`[admin]`), and gRPC (`[grpc]`) listeners all support native TLS certificate/key configuration and live certificate hot-reload (via `POST /admin/tls/reload`, Unix `SIGHUP`, and automatic periodic file-mtime watching) so credentials and SMS payloads are encrypted end-to-end without mandatory sidecar proxies or restarts.
- **Structured NATS Authentication & TLS**: Cluster mode supports structured `[cluster]` NATS auth (`nats_token` / `SMSG_NATS_TOKEN`, `nats_username` + `nats_password`, or `nats_creds_path` NKey/JWT credentials) and TLS (`nats_tls_enabled`, `nats_tls_ca_cert`), redacting any embedded URL userinfo before logging.
- **Trusted Proxy Client-IP Propagation**: When running HTTP, REST/v2, Admin, or gRPC listeners behind HAProxy, Envoy, or an L7 load balancer, configure `[security].trusted_proxies` (with `option forwardfor` / `X-Forwarded-For` or `X-Real-IP`) so per-IP auth failure lockouts and Admin audit `source_ip` evaluate the real client IP rather than the proxy IP. **SMPP PROXY protocol v2** (preserving ESME client IPs behind L4 proxies like HAProxy for `smpps.ip_allowlist` and SMPP per-IP lockout) is **planned for `v0.7.0`** (not yet implemented in `v0.6.0`; see `deploy/haproxy/haproxy.cfg`). In `v0.6.0`, preserve ESME source IPs via direct connections or L4 client-IP preservation (e.g. AWS NLB client IP preservation).

---

## 5. Structured CDR Pipeline (`[cdr]`)

`CdrPipeline` (`crates/smsg-engine/src/cdr.rs`) provides opt-in, non-blocking Call Detail Record streaming and persistent delivery logging. When `[cdr].enabled = false` (the default), no channels or background workers are allocated and `CdrPipeline::emit` is a single boolean no-op.

When enabled, hot ingress/egress/DLR/MO paths enqueue events via a non-blocking bounded MPSC channel (`16_384` slots; drops with warning counter on backpressure rather than stalling traffic) to a background worker that fans out to four sinks:

- **Lifecycle Events (`CdrEventKind`)**: `submitted`, `acked`, `dlr_updated`, `dead_lettered`, `mo_received` — each carrying `msg_id`, `server_msgid`, `client_ref`, `uid`/`gid`, `source_connector` (`http`/`rest`/`v2`/`grpc`/`smpps`), `routed_cid`, addresses, `parts`, `unit_rate_micros`, `total_charge_micros`, `status`/`status_code`/`dlr_err`, `trials`, `tags`, and optional `short_message`.
- **Sinks**:
  1. **In-memory ring buffer** (`1_000` most recent events) + structured tracing log (`target = "smsg_cdr"`).
  2. **JSONL file** (`cdr.jsonl_path` / `SMSG_CDR_JSONL_PATH`): append-only newline-delimited JSON.
  3. **NATS publish** (cluster mode): publishes JSON to `{cdr.nats_subject_prefix}.{kind}` (default `smsg.cdr.submitted`, `smsg.cdr.acked`, `smsg.cdr.dlr_updated`, `smsg.cdr.dead_lettered`, `smsg.cdr.mo_received`).
  4. **Persistent `submit_log` store** (`cdr.store_enabled = true`): SQLite (standalone) or PostgreSQL (cluster) backing `GET /admin/logs`, `GET /admin/analytics/summary`, and `GET /admin/analytics/daily`, with automatic hourly pruning of rows older than `retention_days` (`0` disables pruning).

```toml
[cdr]
enabled = true
store_enabled = true
# jsonl_path = "/var/log/smsg/cdr.jsonl"   # or SMSG_CDR_JSONL_PATH
nats_subject_prefix = "smsg.cdr"
retention_days = 30
log_body = true                            # still redacted when [logging].log_privacy = true
```

---

## 6. DLR Rendezvous & Fenced HA Leasing

### Out-of-Order DLR Rendezvous
Carriers frequently deliver a `deliver_sm` receipt *before* returning `submit_sm_resp` (especially over multi-bind or high-throughput links). Both `StandaloneDlrStore` and `ClusterDlrStore` implement an atomic 3-state rendezvous (`EarlyReceipts` / `Registered` / `Dispatched`) keyed on `(cid, canonical_smsc_id)`:
- If `deliver_sm` arrives first, the receipt is buffered under `EarlyReceipts` (up to 8 receipts per key).
- When `submit_sm_resp` registers the `DlrOrigin`, any buffered early receipts are returned and dispatched immediately.
- Once a final receipt is matched, the key transitions atomically to `Dispatched`, preventing duplicate delivery.

### Fenced Active-Active Connector Leasing
Many carriers enforce strict bind limits (often `binds = 1`, returning `ESME_RALYBND` if two nodes bind simultaneously). `ConnectorLeaseController` coordinates bind slots via NATS JetStream KV (`SMSG_LEASES`, `SMSG_NODES`):
1. Each configured connector with `N` binds exposes slots `0..N-1`.
2. Active nodes heartbeat to `SMSG_NODES` and compute a deterministic fair share (`floor(N / active_nodes)` plus remainder).
3. On graceful scale-out or rolling deploy, surplus slots **unbind from the SMSC first**, then CAS-delete their lease key so a peer acquires the slot in **~80–120 ms** with **0 `ESME_RALYBND`**.
4. On network partition or NATS stall, every node tracks `last_renewed` and **self-fences** (unbinds locally) at `self_fence_secs` (default `10 s`), strictly before `lease_ttl_secs` (default `15 s`), guaranteeing single-owner binds even under split-brain.

---

## 7. Jasmin Bugs Eliminated by Design

Every regression below is covered by automated integration tests in `crates/smsg-engine/tests/jasmin_bug_regressions_and_crash.rs`:

1. **DLR arrives before `submit_sm_resp` (lost receipts)**: Solved by the atomic `EarlyReceipts` ↔ `Registered` rendezvous in `DlrStore` (tested with `dlr_before_resp_prob = 1.0`, 0 lost / 0 duplicate).
2. **Multipart MO corruption & sender cross-talk**: `MoReassembler` keys segments on `(cid, source_addr, destination_addr, ref_num)` with TTL eviction and out-of-order reassembly.
3. **Duplicate DLR delivery under multi-worker races**: Single-owner atomic CAS transition to `Dispatched` eliminates duplicate webhook/ESME DLRs.
4. **Quota drift / negative balances on crash**: Fixed-point `Money` (micros) + WAL early-charge replay (standalone) and PostgreSQL leased chunks with idempotent `settled_bills` + expired-lease reaping (cluster).
5. **>255 concurrent multipart MT reference collisions**: 16-bit SAR reference counter (`AtomicU16`) and per-segment correlation avoid 8-bit reference wrap collisions.
6. **Sub-1 msg/s throttling & multi-day validity/DLR retention**: Nanosecond-resolution GCRA (`governor`) handles fractional TPS (e.g. `0.2 msg/s`), and hourly keyspaces / 72 h KV TTL handle multi-day receipts cleanly.
7. **Failover MO routing, permanent 4xx webhook non-retry, and DLR connector attribution**: Failover routes skip failed targets cleanly; outbound HTTP DLR/MO webhooks stop retrying immediately on permanent `4xx` responses (all `4xx` except retryable `408 Request Timeout` and `429 Too Many Requests`), retry `5xx`/`408`/`429`/network errors with bounded response-body reads and SSRF-pinned DNS resolution, and include the exact originating `connector` ID in DLR callbacks.
8. **Arbitrary code execution via pickle & `EvalPyFilter`**: `smsg-rs` never deserializes Python `pickle` files and replaces in-process `EvalPyFilter` / Python interceptors with SSRF-guarded HTTP webhook interceptors.
9. **Billing fairness on permanent upstream failure (`jookies/jasmin#603`)**: `[compat].refund_on_permanent_failure` defaults to `true`, automatically refunding upfront charges and `submit_sm_count` on permanent carrier rejections, validity expirations, and dead-lettering (with an explicit opt-out `false` toggle if strict Jasmin no-refund compatibility is required).
