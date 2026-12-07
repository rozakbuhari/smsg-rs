# Migrating from Jasmin SMS Gateway to smsg-rs

This guide walks through migrating an existing **Jasmin 0.10–0.12** installation to `smsg-rs` with zero user password resets and minimal cutover risk.

---

## 1. Security First: Never Import `.jasmin` Pickle Files

Jasmin persists runtime state as Python `pickle` binaries under `/etc/jasmin/store/*.jasmin`. Because Python `pickle` is a stack-based VM capable of arbitrary code execution (CWE-502), **`smsg-rs` explicitly refuses to read binary or ASCII pickle files**.

Instead, export your live Jasmin configuration safely as plain text via `jcli` (or structured JSON from your automation/inventory scripts).

### Exporting from `jcli`

Connect to `jcli` (default TCP port `8990`) or script an export session that captures the list commands **and** the per-entity show commands (required for MD5 password hashes, user quotas, and SMPP connector hosts/credentials):

```bash
# Example helper to capture a complete, safe plain-text dump via jcli
{
  echo "group -l"
  echo "user -l"
  # For each uid in your Jasmin instance, export full details + MD5 password hash:
  # echo "user -s u1"
  echo "smppccm -l"
  # For each cid, export host, port, credentials, and throughput:
  # echo "smppccm -s carrier_a"
  echo "httpccm -l"
  echo "filter -l"
  echo "mtrouter -l"
  echo "morouter -l"
  echo "quit"
} | nc 127.0.0.1 8990 > jasmin-dump.txt
```

> **Tip:** If you manage Jasmin via Ansible/Terraform or the Jasmin REST manager, you can also feed a structured JSON file with keys `groups`, `users`, `smpp_connectors` (`smppccm`), `http_connectors` (`httpccm`), `filters`, `mt_routes` (`mtrouter`), and `mo_routes` (`morouter`) directly into `smsg migrate jasmin`.

---

## 2. Converting Your Export with `smsg migrate jasmin`

Run the built-in migration CLI to generate either a bootstrap TOML config (for standalone or GitOps startup) or a full declarative JSON snapshot (for `smsg config apply` against standalone SQLite or cluster PostgreSQL):

```bash
# Option A: Generate a standalone smsg.toml with [bootstrap] tables
smsg migrate jasmin \
  --input jasmin-dump.txt \
  --output smsg-migrated.toml

# Option B: Generate a full declarative JSON snapshot (preserves all fine-grained
# MtAuthorizations, MtValueFilters, SmppsCredential, and SmppClientConfig fields)
smsg migrate jasmin \
  --input jasmin-dump.txt \
  --output smsg-snapshot.json \
  --format json
```

### What `smsg migrate jasmin` Preserves Automatically

- **Groups & Users**: Enabled/disabled status (`!` prefix in `jcli`), group membership, balance, `early_percent`, `sms_count`, `http_throughput`, `smpps_throughput`, `max_bindings`, `mt_messaging_cred` authorizations, value filters, and default `src_addr`.
- **Zero-Reset Passwords (`PasswordHash::LegacyMd5`)**: 32-character hex MD5 hashes from `user -s <uid>` (or `password_md5` in JSON) are imported as `PasswordHash::LegacyMd5`. Existing HTTP and SMPP clients continue authenticating without changing credentials; on their first successful login, `smsg-rs` transparently upgrades the stored hash to **Argon2id**.
- **SMPP & HTTP Connectors**: Host, port, bind mode (`transceiver`/`transmitter`/`receiver`), credentials, `submit_throughput`, `dlr_msgid` base (`0`/`1`/`2`), and HTTP MO webhook URLs/methods.
- **All 10 Standard Jasmin Filters**:
  - `TransparentFilter`
  - `ConnectorFilter`
  - `UserFilter`
  - `GroupFilter`
  - `SourceAddrFilter`
  - `DestinationAddrFilter`
  - `ShortMessageFilter`
  - `DateIntervalFilter`
  - `TimeIntervalFilter`
  - `TagFilter`
- **MT & MO Routes**: `DefaultRoute`, `StaticMTRoute`/`StaticMORoute`, `RandomRoundrobinMTRoute`/`RandomRoundrobinMORoute`, `FailoverMTRoute`/`FailoverMORoute`, and `DistributedMTRoute`/`WeightedMTRoute`/`WeightedMORoute` (migrated to `Weighted` with parsed weights) with exact order, rates, and filter lists.

### Applying a Migrated JSON Snapshot to an Existing Store

Validate first with `--dry-run`, then apply idempotently to either standalone SQLite or cluster PostgreSQL:

```bash
# Preview changes without writing
smsg config apply -c /etc/smsg/smsg.toml -f smsg-snapshot.json --dry-run

# Apply idempotently (in cluster mode, automatically notifies peer nodes over NATS)
smsg config apply -c /etc/smsg/smsg.toml -f smsg-snapshot.json
```

---

## 3. Replacing `EvalPyFilter` and Python Interceptors

`smsg-rs` intentionally omits in-process Python execution (`EvalPyFilter` and Jasmin's `interceptor.py` daemon). If your dump contains an `EvalPyFilter`, `smsg migrate jasmin` skips it and prints an explicit warning.

Replace every `EvalPyFilter` with the **HTTP Webhook Interceptor + `TagFilter`** pattern:

1. **Host a lightweight internal HTTP service** (Go, Rust, Python FastAPI, Node, etc.) that receives the JSON `InterceptorPayload` POST from `smsg-rs`:
   ```json
   {
     "mode": "send",
     "uid": "u1",
     "gid": "default",
     "username": "alice",
     "source_addr": "MYBANK",
     "destination_addr": "628123456789",
     "short_message_hex": "4f54502031323334",
     "data_coding": 0,
     "tags": []
   }
   ```
2. **Return routing tags or mutations** in the JSON response:
   ```json
   {
     "action": "continue",
     "add_tags": ["otp_priority"],
     "lock_params": ["source_addr"]
   }
   ```
   (To reject a message instead, return `{"action": "reject", "http_status": 403, "smpp_status": 69}`.)
3. **Register the interceptor** via the Admin API (see [API Reference](api-reference.md)):
   ```bash
   curl -X POST http://127.0.0.1:8991/admin/interceptors/mt \
     -H "Authorization: Bearer $SMSG_ADMIN_TOKEN" \
     -H "Content-Type: application/json" \
     -d '{
       "order": 100,
       "filters": [],
       "url": "http://10.0.0.20:9000/intercept/mt",
       "timeout_ms": 200,
       "fail_open": false
     }'
   ```
   > **SSRF Note:** Private/RFC1918 webhook targets are blocked by default. Allowlist your internal interceptor CIDR explicitly under `[security]`:
   > ```toml
   > [security]
   > allow_private_webhooks = false
   > allowed_webhook_cidrs = ["10.0.0.0/24"]
   > ```
4. **Route on the tag** with a `TagFilter` (`{"Tag": "otp_priority"}`) in your MT/MO route.

> **Tip:** MT webhook interceptors automatically receive `"user_quotas": {"balance_micros": ..., "submit_sm_count": ...}` and `"parts_count"` in `InterceptorPayload` (for both `send` and `rate_check` modes), so custom webhooks no longer need side-channel calls to look up user balances or remaining SMS counts.

### Replacing Redis/Python Quota-Spillover Interceptors with `QuotaThreshold`

Many Jasmin deployments (such as `smsgw`'s `mt-interceptor.py` querying Redis to tag `rate_limit_reached` and spill traffic onto a fallback carrier) only used Python interceptors because Jasmin filters could not inspect live user quotas.

In `smsg-rs`, replace the Redis + Python interceptor stack with the built-in **`QuotaThreshold`** filter — zero external state, zero HTTP round-trip:

```bash
# High-order spillover route triggered when the user's remaining submit_sm_count <= 0
# (or balance_micros <= threshold)
curl -s -X POST http://127.0.0.1:8991/admin/routes/mt \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "order": 100,
    "filters": [{"QuotaThreshold": {"submit_sm_count_lte": 0}}],
    "kind": {"Static": "spillover_carrier"},
    "rate": 15000
  }'
```

You can combine `submit_sm_count_lte` and/or `balance_micros_lte` with other filters (e.g., `Group`, `User`, `DestinationAddr`) in the same route. Unlimited (`null`) quotas never trigger `QuotaThreshold`.

---

## 4. Replacing RabbitMQ `sms-logger` / `submit_log` Taps with the CDR Pipeline

Jasmin deployments commonly attach external consumers (such as `sms-logger` / `submit_log` workers) to RabbitMQ `messaging` / `bill_request` exchanges to build delivery logs and billing dashboards. `smsg-rs` provides a native, opt-in CDR pipeline (`[cdr]` in `smsg.toml`):

```toml
[cdr]
enabled = true
store_enabled = true                       # SQLite (standalone) or PostgreSQL (cluster) submit_log
# jsonl_path = "/var/log/smsg/cdr.jsonl"   # optional append-only JSONL stream
nats_subject_prefix = "smsg.cdr"           # cluster NATS subjects: smsg.cdr.{submitted,acked,dlr_updated,dead_lettered,mo_received}
retention_days = 30                        # hourly pruning (0 disables)
log_body = true                            # redacted as "** <N> byte content **" when [logging].log_privacy = true
```

- **Query directly via Admin API & `/ui`**: Use `GET /admin/logs` (filterable by `uid`, `gid`, `cid`, `status`, `destination_addr`, `client_ref`, `from`, `to`), `GET /admin/analytics/summary`, and `GET /admin/analytics/daily`, or browse the **Logs** tab in `/ui`. Pass `client_ref` (or `campaign_id`) on HTTP `/send`, REST `/secure/send`, `/v2/messages`, or gRPC `Submit` to correlate campaigns end-to-end.
- **Stream to external pipelines (cluster mode)**: Subscribe to `smsg.cdr.>` (or `smsg.cdr.submitted`, `smsg.cdr.acked`, `smsg.cdr.dlr_updated`, `smsg.cdr.dead_lettered`, `smsg.cdr.mo_received`) on NATS instead of tapping RabbitMQ exchanges.

---

## 5. Replacing `stunnel` with Native SMPP-over-TLS (`:2776`)

Jasmin's SMPP server has no native TLS listener, so production setups typically wrap `:2775` in a `stunnel` sidecar. `smsg-rs` terminates SMPP-over-TLS natively on `:2776` with automatic certificate hot-reload:

- **Standalone / `smsg.toml`**: Set `tls_bind`, `cert_path`, and `key_path` under `[smpp_server]`.
- **Kubernetes (Helm)**: Enable `smppTls` in `deploy/helm/smsg-rs/values.yaml` (either pointing at an existing TLS Secret or letting `cert-manager` provision and renew it automatically):

```yaml
smppTls:
  enabled: true
  # Option A: existing kubernetes.io/tls secret
  secretName: smsg-smpp-tls
  # Option B: auto-issue via cert-manager (omit secretName or keep both)
  certManager:
    enabled: true
    issuerRef:
      name: letsencrypt-prod
      kind: ClusterIssuer
    dnsNames:
      - smpp.example.com
  reloaderAnnotation: true # optional Stakater Reloader annotation
```

The Helm chart automatically exposes TCP port `2776` (`smpp-tls`), mounts the TLS secret read-only at `/etc/smsg/tls`, and renders `[smpp_server].tls_bind`, `cert_path`, and `key_path`.

---

## 6. Compatibility Flags (`[compat]`)

Review the `[compat]` block in `smsg.toml` before cutover:

```toml
[compat]
# Preserves Jasmin REST's historical missing trailing quote on /secure/send
# (`{"data": "Success \"<uuid>"}`). Set to `false` once REST clients accept raw UUIDs.
jasmin_rest_quirks = true

# Multipart splitting defaults matching Jasmin
long_content_max_parts = 5
long_content_split = "sar"          # "sar" or "udh"

# DLR PDU type sent to downstream ESMEs
dlr_pdu_mode = "deliver_sm"         # "deliver_sm" or "data_sm"
smpp_receipt_on_success_submit_sm_resp = false

billing_http = true
billing_smpps = true
```

---

## 7. Rolling Cutover Checklist

1. **Stage & validate configuration**:
   - Run `smsg migrate jasmin` and review all warnings (especially `EvalPyFilter` or users missing `user -s` password hashes).
   - Set a strong `[admin].token` (or `SMSG_ADMIN_TOKEN` env var) and run `smsg config check -c /etc/smsg/smsg.toml`.
2. **Dry-run against the built-in simulator**:
   - Point staging connectors at `smsg sim smsc --bind 127.0.0.1:2776 --dlr` and a webhook sink `smsg sim sink --bind 127.0.0.1:18080`.
   - Verify HTTP `/send`, REST `/secure/send`, SMPP binds, multipart splits, and DLR callbacks end-to-end.
3. **Check carrier bind limits**:
   - If a carrier allows multiple binds, bring `smsg-rs` online in parallel and drain traffic gradually at your load balancer (HAProxy/Envoy).
   - If a carrier enforces a **strict single bind (`binds = 1`)**, stop the Jasmin SMPP connector (`smppccm -0 <cid>`) immediately before starting the `smsg-rs` connector (`POST /admin/connectors/smpp/<cid>/start`) to avoid `ESME_RALYBND`.
4. **Cut over ingress traffic**:
   - Shift HTTP (`:1401`), REST (`:1402`), and SMPP ESMEs (`:2775`) behind your load balancer.
   - Monitor Prometheus `/metrics` (the 40 Jasmin `httpapi_*`, `smppsapi_*`, `smppc_*` counters work with existing Jasmin alert rules!) and the Grafana dashboard at `deploy/grafana/smsg-overview.json`.
5. **Verify password auto-upgrade & balance reconciliation**:
   - Export a clean post-cutover baseline with `smsg config export -c /etc/smsg/smsg.toml -o baseline.json` and commit it (redacting secrets) to your ops repository.
