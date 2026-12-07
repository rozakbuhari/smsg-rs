---
title: Routing Cookbook
description: Practical routing recipes for all 10 Jasmin and 7 native smsg-rs filters, Weighted and Failover strategies, QuotaThreshold spillover, HTTP webhook interceptors, and dry-run testing.
---

`smsg-rs` compiles MT and MO routing tables into a lock-free `ArcSwap<GatewaySnapshot>` evaluated in **descending `order`** (`order = 0` is strictly reserved for the `Default` catch-all route; all filtered routes use `order > 0`). Within a route, filters are combined with logical **AND**.

For internals on how `smsg-router` achieves **45.7 ns** lookups across 10,000 routes, see [Compiled Lock-Free Routing Engine](/architecture/routing-engine/).

---

## Filter Catalog (10 Jasmin + 7 Native)

All 17 `FilterDef` variants are accepted in `POST /admin/filters`, `POST /admin/routes/{mt,mo}`, and `POST /admin/interceptors/{mt,mo}`:

### Standard Jasmin Filters (10)

| Filter | JSON Representation | Notes |
|---|---|---|
| `Transparent` | `"Transparent"` | Always matches. |
| `Connector` | `{"Connector": "carrier_a"}` | Matches inbound MO source `cid` (`RoaringBitmap` indexed). |
| `User` | `{"User": "u1"}` | Matches MT submitting `uid` (`RoaringBitmap` indexed). |
| `Group` | `{"Group": "vip"}` | Matches MT submitting `gid` (`RoaringBitmap` indexed). |
| `SourceAddr` | `{"SourceAddr": "^ACME"}` | Prefix-anchored regex (`re.match` semantics). |
| `DestinationAddr` | `{"DestinationAddr": "^6281[12]"}` | Prefix-anchored regex (`re.match` semantics). |
| `ShortMessage` | `{"ShortMessage": ".*OTP.*"}` | Prefix-anchored regex evaluated against decoded message text. |
| `DateInterval` | `{"DateInterval": {"start": "2026-01-01", "end": "2026-12-31"}}` | Inclusive UTC date window (`YYYY-MM-DD`). |
| `TimeInterval` | `{"TimeInterval": {"start": "22:00:00", "end": "06:00:00"}}` | UTC time-of-day window; supports midnight-wrapping ranges (`start > end`). |
| `Tag` | `{"Tag": "otp"}` | Matches request or interceptor-added tag (`RoaringBitmap` indexed). |

### Native Fast Filters (7)

| Filter | JSON Representation | Notes |
|---|---|---|
| `PrefixList` | `{"PrefixList": ["62811", "62812", "62813"]}` | Compiled into an E.164 digit radix trie (`O(L)` lookup, zero regex overhead). |
| `QuotaThreshold` | `{"QuotaThreshold": {"submit_sm_count_lte": 0, "balance_micros_lte": 1000000}}` | Evaluates live ledger quotas (`<=`); at least one bound required; unlimited (`null`) never matches. |
| `Tlv` | `{"Tlv": {"tag": 1281, "value_hex": "02"}}` | Matches TLV tag presence (`value_hex: null`) or exact hex value (e.g. `0x0501` USSD). |
| `DataCoding` | `{"DataCoding": [8, 24]}` | Matches SMPP `data_coding` byte (e.g. `8` = UCS-2, `0x18` = Flash UCS-2). |
| `Length` | `{"Length": {"min": 1, "max": 160}}` | Matches message byte length bounds (`min` and/or `max`). |
| `Not` | `{"Not": {"Tag": "promotional"}}` | Logical negation of any nested `FilterDef`. |
| `Any` | `{"Any": [{"Group": "fintech"}, {"Tag": "otp"}]}` | Logical OR across nested `FilterDef` clauses. |

---

## Recipe 1: High-Speed E.164 Prefix Routing (`PrefixList`)

Prefer `PrefixList` over `DestinationAddr` regexes for country/operator prefix tables—it compiles into the E.164 digit radix trie:

```bash
curl -s -X POST http://127.0.0.1:8991/admin/routes/mt \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "order": 50,
    "filters": [
      {"PrefixList": ["62811", "62812", "62813", "62821", "62822"]}
    ],
    "kind": {"Static": "telkomsel_direct"},
    "rate": 8500
  }'
```

*(Rates in Admin API JSON use fixed-point micros: `8500` = `0.008500` currency units per part. In `smsgctl routes add-mt --rate 0.0085`, pass human-readable floats.)*

---

## Recipe 2: Weighted Traffic Splitting with Bound-Aware Re-Normalization

Split traffic 70/30 across two carriers. If `carrier_a` loses all its binds, `smsg-rs` dynamically re-normalizes weights across remaining bound targets so traffic keeps flowing (and shows both configured and live effective shares in `POST /admin/routes/test`):

```bash
smsgctl routes add-mt \
  --order 40 \
  --kind weighted \
  --target carrier_a=70 \
  --target carrier_b=30 \
  --rate 0.01 \
  --filter "prefix:628"
```

---

## Recipe 3: Ordered Carrier Failover

Try `primary_smsc` first; if unbound, fall back in strict order to `secondary_smsc`, then `tertiary_smsc`:

```bash
smsgctl routes add-mt \
  --order 30 \
  --kind failover \
  --connector primary_smsc \
  --connector secondary_smsc \
  --connector tertiary_smsc \
  --rate 0.012 \
  --filter "tag:otp"
```

:::caution[MO Failover Connector Rule]
For MO routes (`MoRouteKind::Failover`), all targets in a single failover list must be the same connector class (all `http:<cid>` or all `smpps:<user>`). Mixing HTTP and SMPPS targets in one `Failover` MO route is rejected on validation to match Jasmin's `FailoverMORoute` behavior.
:::

---

## Recipe 4: Zero-Latency Quota Spillover (`QuotaThreshold`)

Route normal traffic onto a bulk/included route while a user has SMS quota remaining, and automatically spill over to a higher-rate pay-as-you-go carrier once `submit_sm_count <= 0` or `balance_micros <= 1_000_000` ($1.00):

```bash
curl -s -X POST http://127.0.0.1:8991/admin/routes/mt \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "order": 100,
    "filters": [
      {"Group": "enterprise"},
      {"QuotaThreshold": {"submit_sm_count_lte": 0}}
    ],
    "kind": {"Static": "payg_carrier"},
    "rate": 15000
  }'
```

---

## Recipe 5: Route USSD or Unicode Traffic by TLV / DataCoding

Separate USSD requests (`0x0501` = decimal `1281`) onto a USSD-capable gateway, and send UCS-2 (`data_coding = 8`) messages to a Unicode-safe carrier:

```bash
# USSD traffic (tag 0x0501 present)
curl -s -X POST http://127.0.0.1:8991/admin/routes/mt \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "order": 90,
    "filters": [{"Tlv": {"tag": 1281, "value_hex": null}}],
    "kind": {"Static": "ussd_gateway"},
    "rate": 5000
  }'

# Unicode (UCS-2 / Flash UCS-2) traffic
curl -s -X POST http://127.0.0.1:8991/admin/routes/mt \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "order": 80,
    "filters": [{"DataCoding": [8, 24]}],
    "kind": {"Static": "unicode_carrier"},
    "rate": 11000
  }'
```

---

## Recipe 6: Dynamic Routing via HTTP Webhook Interceptors

For external lookups (MNP/HLR, anti-fraud scoring, dynamic Sender ID rewriting), register an MT interceptor (`POST /admin/interceptors/mt`). Remember to allowlist internal RFC1918 CIDRs under `[security].allowed_webhook_cidrs` (see [Security Hardening](/guides/security-hardening/)).

```bash
curl -s -X POST http://127.0.0.1:8991/admin/interceptors/mt \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "order": 100,
    "filters": [{"Not": {"Tag": "bypass_check"}}],
    "url": "http://10.0.0.20:9000/intercept/mt",
    "timeout_ms": 150,
    "fail_open": false
  }'
```

Your webhook receives `InterceptorPayload` (including `user_quotas` and `parts_count`) and can return:

- **Tag & lock parameters:** `{"action": "continue", "add_tags": ["mnp_operator_b"], "source_addr": "MYBANK", "lock_params": ["source_addr"]}`
- **Reject with custom status:** `{"action": "reject", "http_status": 403, "smpp_status": 69}` (`69` = `0x45` `ESME_RSUBMITFAIL`)

Then match `"add_tags"` with a `{"Tag": "mnp_operator_b"}` MT route.

---

## Recipe 7: Dry-Run Route Testing (`POST /admin/routes/test`)

Test any route change before sending live traffic—either via `smsgctl` or `POST /admin/routes/test`. You can even override simulated `user_balance_micros` / `user_submit_sm_count` to verify `QuotaThreshold` spillover rules without mutating live balances:

```bash
# Quick CLI dry-run
smsgctl routes test \
  --direction mt \
  --username demo \
  --from ACME \
  --to 628123456789 \
  --content "Your OTP is 482910" \
  --tag otp

# Admin API dry-run with simulated zero SMS quota
curl -s -X POST http://127.0.0.1:8991/admin/routes/test \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "direction": "mt",
    "uid": "u1",
    "destination_addr": "628123456789",
    "user_submit_sm_count": 0
  }'
```

For Weighted routes, the response includes both configured weights and **live effective shares** based on currently bound connectors.
