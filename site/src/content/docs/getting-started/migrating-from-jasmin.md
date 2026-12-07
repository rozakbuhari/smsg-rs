---
title: Migrating from Jasmin SMS Gateway
description: Step-by-step guide to migrating Jasmin 0.10–0.12 to smsg-rs safely without Python pickle deserialization, including zero-reset MD5 password upgrades, EvalPyFilter replacements, and rolling cutover.
---

This tutorial walks through migrating an existing **Jasmin 0.10–0.12** installation to `smsg-rs` with minimal cutover risk—covering safe pickle-free export, zero-reset password handling, replacing `EvalPyFilter` and `stunnel`, and executing a rolling cutover.

:::note[Independent Clean-Room Implementation]
`smsg-rs` is an independent clean-room Rust implementation inspired by and client-API compatible with Jasmin SMS Gateway (Apache-2.0). It is not affiliated with or endorsed by Jookies LTD.
:::

---

## 1. Security First: Never Import `.jasmin` Pickle Files

Jasmin persists runtime state as Python `pickle` binaries under `/etc/jasmin/store/*.jasmin`. Because Python `pickle` is a stack-based VM capable of arbitrary code execution (**CWE-502**), **`smsg-rs` explicitly refuses to read binary or ASCII pickle files**.

Instead, export your live Jasmin configuration safely as plain text via `jcli` or as structured JSON from your automation/inventory scripts.

### Exporting via `jcli`

Capture both the list commands **and** the per-entity show commands (required for user quotas, authorizations, value filters, and SMPP connector hosts/credentials):

```bash
# Capture a safe plain-text dump via jcli (default TCP port 8990)
{
  echo "group -l"
  echo "user -l"
  # For each uid, export quotas, authorizations, and value filters:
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

### Handling User Passwords (`jcli` Hides Passwords)

:::caution[jcli Omits Passwords Intentionally]
Upstream Jasmin's `jcli` (`jasmin/protocols/cli/usersm.py`: `if key == 'password': pass`) **never prints user passwords or MD5 hashes** in `user -s <uid>`. Any user imported solely from a `jcli` text dump is created with a locked random Argon2id placeholder and cannot log in until you set or import their password.
:::

Choose one of two migration paths for user credentials:

1. **Option 1 — Zero-Reset Migration (Export MD5 Hashes on the Trusted Jasmin Host):**
   Run a one-time Python export script **locally on the existing Jasmin server** (never copying pickle files to `smsg-rs`) to emit a structured JSON file containing each user's existing `password_md5` hex digest:

   ```python
   # Run ONLY on the trusted Jasmin host under the jasmin user; chmod 600 the output file.
   import json, pickle

   with open("/etc/jasmin/store/jcli-prod.users", "rb") as f:
       users = pickle.load(f)

   out = {
       "users": [
           {
               "uid": u.uid,
               "gid": u.group.gid,
               "username": u.username,
               "password_md5": (
                   u.password.hex()
                   if isinstance(u.password, (bytes, bytearray))
                   else str(u.password)
               ),
               "enabled": u.enabled,
           }
           for u in users
       ]
   }
   with open("jasmin-users-md5.json", "w") as f:
       json.dump(out, f, indent=2)
   ```

   Merge those `password_md5` values into your JSON export (or into the generated `smsg-snapshot.json` before `smsg config apply`). `smsg-rs` imports 32-character hex `password_md5` values (or `"md5:<32-hex>"`) as `PasswordHash::LegacyMd5`: existing clients authenticate with zero password resets and are **transparently upgraded to Argon2id on first successful login**.

2. **Option 2 — Clean Password Reset / Rotation:**
   Import from your `jcli` dump (which locks placeholder accounts with random Argon2id hashes), then assign fresh credentials via `PATCH /admin/users/{uid}` or your secrets manager before cutover.

---

## 2. Convert & Apply with `smsg migrate jasmin`

Always use **`--format json`** for production migrations so that fine-grained user authorizations (`MtAuthorizations`), value filters (`MtValueFilters`), MT defaults (`MtDefaults`), SMPP bind/IP allowlists (`SmppsCredential`), and full connector TON/NPI/timer fields are preserved:

```bash
# Recommended for production: full declarative JSON snapshot
smsg migrate jasmin \
  --input jasmin-dump.txt \
  --output smsg-snapshot.json \
  --format json

# Minimal standalone/dev bootstrap TOML only (omits fine-grained authorizations & IP allowlists)
smsg migrate jasmin \
  --input jasmin-dump.txt \
  --output smsg-migrated.toml
```

### What Gets Preserved Automatically

- **Groups & Users:** Enabled/disabled status (`!` prefix), group membership, balance, `early_percent`, `sms_count`, `http_throughput`, `smpps_throughput`, `max_bindings`, and (with `--format json`) `mt_messaging_cred` authorizations, value filters, default `src_addr`, and SMPP IP allowlists.
- **SMPP & HTTP Connectors:** Host, port, bind mode (`transceiver`/`transmitter`/`receiver`), credentials, `submit_throughput`, `dlr_msgid` base (`0`/`1`/`2`), and HTTP MO webhook URLs/methods.
- **All 10 Standard Jasmin Filters:** `Transparent`, `Connector`, `User`, `Group`, `SourceAddr`, `DestinationAddr`, `ShortMessage`, `DateInterval`, `TimeInterval`, `Tag`.
- **MT & MO Routes:** `DefaultRoute`, `Static`, `RandomRoundrobin`, `Failover`, and `Distributed`/`Weighted` routes with exact orders, rates, and filters.

### Dry-Run & Apply to Live Store

```bash
# Preview changes without modifying SQLite or PostgreSQL
smsg config apply -c /etc/smsg/smsg.toml -f smsg-snapshot.json --dry-run

# Apply idempotently (in cluster mode, automatically broadcasts to peer nodes over NATS)
smsg config apply -c /etc/smsg/smsg.toml -f smsg-snapshot.json
```

---

## 3. Replace `EvalPyFilter` & Python Interceptors

`smsg-rs` intentionally omits in-process Python execution (`EvalPyFilter` and `interceptor.py`). If your dump contains an `EvalPyFilter`, `smsg migrate jasmin` skips it and prints a warning.

### Pattern A: Quota-Spillover → Built-In `QuotaThreshold` Filter

If you used a Redis + Python interceptor only to detect exhausted SMS counts or low balances and spill traffic to a fallback carrier, replace it with the zero-latency native `QuotaThreshold` filter (no external service or HTTP hop required):

```bash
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

### Pattern B: Custom Business Logic → HTTP Webhook Interceptor + `Tag` Filter

Host a lightweight internal HTTP service that receives `InterceptorPayload` (which already includes live `user_quotas` and `parts_count`) and returns `add_tags`, mutations, or rejections. Register it via `POST /admin/interceptors/mt` and allowlist its private CIDR under `[security].allowed_webhook_cidrs`. See the [Routing Cookbook](/guides/routing-cookbook/) for complete webhook interceptor recipes.

---

## 4. Replace RabbitMQ `sms-logger` & `stunnel`

- **Delivery Logs & Analytics:** Replace RabbitMQ `messaging` / `bill_request` log consumers with the opt-in `[cdr]` pipeline (`store_enabled = true`, optional `jsonl_path`, and NATS `smsg.cdr.*` in cluster mode). Query via `GET /admin/logs`, `GET /admin/analytics/summary`, `GET /admin/analytics/daily`, or the embedded `/ui` **Logs** tab.
- **SMPP-over-TLS:** Replace external `stunnel` sidecars with native `[smpp_server].tls_bind = "0.0.0.0:2776"`, `cert_path`, and `key_path`, complete with live certificate hot-reload (`POST /admin/tls/reload`, `SIGHUP`, and automatic 30-second file watching). See [Security Hardening](/guides/security-hardening/).

---

## 5. Review `[compat]` Flags Before Cutover

```toml
[compat]
# Preserves Jasmin REST's historical missing trailing quote on /secure/send
# (`{"data": "Success \"<uuid>"}`). Set false once clients accept raw UUIDs.
jasmin_rest_quirks = true

long_content_max_parts = 5
long_content_split = "sar"          # "sar" (16-bit SAR TLVs) or "udh" (8-bit UDH)
dlr_pdu_mode = "deliver_sm"         # "deliver_sm" or "data_sm"
smpp_receipt_on_success_submit_sm_resp = false
billing_http = true
billing_smpps = true

# Automatically refund upfront charge & submit_sm_count on permanent carrier rejection,
# validity expiry, or dead-lettering (fixes jookies/jasmin#603). Set false only if
# strict legacy Jasmin no-refund parity is required.
refund_on_permanent_failure = true
```

---

## 6. Rolling Cutover Checklist

1. **Stage & validate:** Run `smsg migrate jasmin --format json`, review warnings, set a strong `SMSG_ADMIN_TOKEN`, and run `smsg config check -c /etc/smsg/smsg.toml`.
2. **Dry-run against simulators:** Point staging connectors at `smsg sim smsc --bind 127.0.0.1:2776 --dlr` and `smsg sim sink --bind 127.0.0.1:18080`. Verify HTTP `/send`, REST `/secure/send`, SMPP binds, multipart splits, and DLR callbacks end-to-end.
3. **Respect carrier bind limits:**
   - Multi-bind carriers: bring `smsg-rs` online in parallel and shift traffic at your load balancer.
   - Strict single-bind carriers (`binds = 1`): stop Jasmin's connector (`smppccm -0 <cid>`) immediately before starting `smsg-rs`'s connector (`smsgctl connectors start <cid>`) to avoid `ESME_RALYBND`.
4. **Shift ingress & monitor:** Move `:1401`, `:1402`, and `:2775`/`:2776` behind your load balancer (blocking `/metrics` externally on `:1401`) and watch Prometheus [Metrics](/reference/metrics/) (`httpapi_*`, `smppsapi_*`, `smppc_*`, `smsg_*`).
5. **Save post-cutover baseline:** Export a verified snapshot with `smsg config export -c /etc/smsg/smsg.toml -o baseline.json` (`chmod 600`).
