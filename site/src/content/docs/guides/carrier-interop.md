---
title: Carrier Interoperability Guide
description: Configure smsg-rs for real-world SMPP carrier quirks including v3.4 vs v5.0 interface_version, TON/NPI auto-detection, hex/dec DLR IDs, 0x0426 toggle, USSD, Flash Class 0, WAP Push SI, custom TLV rules, and GSM-7 NLI shift tables.
---

Real-world SMPP carriers routinely deviate from the letter of the SMPP v3.4/v5.0 specifications. `smsg-rs` includes per-connector interoperability toggles and a lenient, zero-copy `smsg-smpp` codec so you can connect to picky SMSCs without patching source code.

---

## 1. SMPP v3.4 vs. v5.0 (`interface_version`)

Upstream SMPP connectors default to **SMPP v3.4 (`0x34` / `52`)**. Starting in `v0.5.3`, you can negotiate **SMPP v5.0 (`0x50` / `80`)** per connector (for example, to exchange `congestion_state` `0x0428`, `billing_identification` `0x060B`, or MNP `0x0611..0x0613` TLVs):

```toml
# In config/smsg.toml bootstrap
[[bootstrap.smpp_connectors]]
cid = "carrier_v5"
host = "smsc.carrier.example"
port = 2775
interface_version = 0x50   # accepts 0x34 / 52 / "3.4" or 0x50 / 80 / "5.0"
```

Or update live via Admin API:

```bash
curl -s -X PATCH http://127.0.0.1:8991/admin/connectors/smpp/carrier_v5 \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"interface_version": "5.0"}'
```

:::note[SMPP v5.0 Scope]
`smsg-rs` supports SMPP v3.4 and v5.0 bind negotiation, `submit_sm`, `deliver_sm`, `data_sm`, `enquire_link`, `unbind`, and v5.0 optional TLVs (`0x0428`, `0x0600..0x0613`). Cell Broadcast PDUs (`broadcast_sm`, `query_broadcast_sm`, `cancel_broadcast_sm`) are not implemented in `v0.5.x` (planned for `v1.2+`).
:::

---

## 2. TON / NPI Handling & `auto_detect_ton_npi`

Incorrect `source_addr_ton`/`npi` or `dest_addr_ton`/`npi` values are the #1 cause of `ESME_RINVSRCADR` (`0x0A`) and `ESME_RINVDSTADR` (`0x0B`). `smsg-rs` gives you two orthogonal connector controls:

- **`auto_detect_ton_npi`** (default `false`): When `true`, infers `(TON, NPI)` automatically for HTTP/REST/gRPC submissions (and SMPP `(0, 0)` when `apply_ton_npi_on_unknown = true`) and strips any leading `+` when `TON = 1` (`jookies/jasmin#357`):

| Address Pattern | Inferred `(TON, NPI)` | SMPP 3.4 Meaning |
|---|---|---|
| Empty string | `(0, 0)` | Unknown / Unknown |
| Leading `+` + ASCII digits (e.g. `+628123456789`) | `(1, 1)` | International / ISDN (leading `+` stripped on wire) |
| Pure ASCII digits, length `>= 7`, no leading `0` | `(1, 1)` | International / ISDN |
| Pure ASCII digits, length `<= 6` (short code) or leading `0` | `(2, 1)` | National / ISDN |
| Any other non-empty string (e.g. `ACME`, `Bank-OTP`) | `(5, 0)` | Alphanumeric / Unknown (max 11 GSM-7 septets) |

- **`apply_ton_npi_on_unknown`** (default `true`): When a downstream ESME binds to `smsg-rs`'s SMPP server and sends `(TON=0, NPI=0)`, applies the upstream connector's defaults (or `auto_detect_ton_npi`) instead of forwarding `(0, 0)` verbatim (`jookies/jasmin#497`, `#717`). Set `false` if you need to pass `(0, 0)` through untouched.

```bash
curl -s -X PATCH http://127.0.0.1:8991/admin/connectors/smpp/carrier_a \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"auto_detect_ton_npi": true, "apply_ton_npi_on_unknown": true}'
```

---

## 3. Hex ↔ Decimal DLR Message ID Conversion (`dlr_msgid_base`)

Many legacy SMSCs return a hexadecimal `message_id` in `submit_sm_resp` (e.g. `"1A2B3C"`) and then send a decimal `id:` inside the `deliver_sm` receipt (e.g. `"1715004"`), or vice versa. Configure `dlr_msgid_base` per connector:

| `dlr_msgid_base` Value | JSON Enum | Behavior |
|---|---|---|
| `0` (default) | `"Same"` | Correlate `submit_sm_resp` and `deliver_sm` IDs verbatim. |
| `1` | `"RespHexDlrDec"` | `submit_sm_resp` returns hex; `deliver_sm` receipt reports decimal. |
| `2` | `"RespDecDlrHex"` | `submit_sm_resp` returns decimal; `deliver_sm` receipt reports hex. |

`smsg-sms` also parses **TLV-only DLRs** (`receipted_message_id` `0x001E` + `message_state` `0x0427`) and receipts carried in **`message_payload` (`0x0424`)** automatically.

---

## 4. Disabling `more_messages_to_send` (`0x0426`)

By default, `smsg-rs` includes the optional `more_messages_to_send` (`0x0426`) TLV on multipart `submit_sm` PDUs. Some SMSCs reject `0x0426` with **`ESME_ROPTPARNOTALLWD` (`0x000000C1`)** (`jookies/jasmin#545`).

Disable it per connector without restarting:

```bash
curl -s -X PATCH http://127.0.0.1:8991/admin/connectors/smpp/carrier_picky \
  -H "Authorization: Bearer $SMSG_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"send_more_messages_to_send": false}'
```

If a carrier also rejects SAR TLVs (`0x020C..0x020F`), set `[compat].long_content_split = "udh"` in `smsg.toml` to use 8-bit UDH concatenation headers (`esm_class |= 0x40`) instead.

---

## 5. USSD, Flash Class 0, and WAP Push SI

### USSD (`0x0501` & `0x1383`)

Pass `ussd_service_op` (`0x0501`) and optional `its_session_info` (`0x1383`) via `custom_tlvs` (and optionally `service_type = "USSD"` on the connector):

```bash
curl -G "http://127.0.0.1:1401/send" \
  --data-urlencode "username=demo" \
  --data-urlencode "password=secret" \
  --data-urlencode "to=628123456789" \
  --data-urlencode "content=1. Check Balance" \
  --data-urlencode 'custom_tlvs={"0x0501:Int1":"02","0x1383:OctetString":"0100"}'
```

### Flash SMS (Class 0)

`smsg-sms` validates and encodes 3GPP TS 23.038 Class 0 Flash `data_coding` values directly:

| `data_coding` | Hex | Meaning |
|---:|---|---|
| `16` | `0x10` | GSM-7 Class 0 (Flash SMS) |
| `20` | `0x14` | 8-bit binary Class 0 |
| `24` | `0x18` | UCS-2 Class 0 (Unicode Flash SMS) |
| `240` | `0xF0` | GSM-7 Class 0 (`0xF0` message-class mask) |
| `244` | `0xF4` | 8-bit binary Class 0 (`0xF0` mask) |

Pass `coding=16` (GSM-7 Flash) or `coding=24` (UCS-2 Flash) on HTTP, REST, v2, gRPC, or SMPP.

### WAP Push (SI / SL)

Use `data_coding = 245` (`0xF5`, 8-bit binary Class 1) with `hex-content` / `raw_content` prefixed by the standard 7-byte WDP port-addressing UDH (`06 05 04 0B 84 23 F0` — `dest_port = 2948`, `src_port = 9200`, matching `WapPushUdh::STANDARD_BYTES` in `smsg-smpp`) and `esm_class` UDHI bit (`0x40`).

---

## 6. Custom TLV Validation (`TlvRule`)

Enforce required carrier/regulatory TLVs (such as India TRAI DLT `0x1400` PE ID and `0x1401` Template ID) at egress using `SmppClientConfig.custom_tlvs`:

```json
{
  "custom_tlvs": [
    {
      "tag": 5120,
      "value_type": "COctetString",
      "max_length": 32,
      "required": true
    },
    {
      "tag": 5121,
      "value_type": "COctetString",
      "max_length": 32,
      "required": true
    }
  ]
}
```

Supported `value_type` values: `Int1`, `Int2`, `Int4`, `Int8`, `OctetString`, `COctetString`. See [SMPP Optional Parameters (TLVs)](/reference/smpp-tlvs/) for the full standard & vendor tag catalog.

---

## 7. GSM-7 National Language Shift Tables (3GPP TS 23.038)

`smsg-sms` implements 3GPP TS 23.038 §6.2.1.2.4 **National Language Identifier (NLI)** locking shift (`UDH IEI 0x25`) and single shift (`UDH IEI 0x24`) tables for:

- `0x00` — Default GSM-7 alphabet
- `0x01` — **Turkish** (`ğ`, `Ğ`, `ş`, `Ş`, `ı`, `İ`, etc.)
- `0x02` — **Spanish** (`á`, `í`, `ó`, `ú`, `Á`, `Í`, `Ó`, `Ú`, etc.)
- `0x03` — **Portuguese** (`ã`, `õ`, `ç`, `á`, `ê`, `ô`, etc.)

Both outbound encoding and inbound MO UDH decoding honor NLI shift tables, keeping Turkish/Spanish/Portuguese messages in 7-bit GSM encoding instead of dropping to 70-character UCS-2 segments.

## Related References

- [SMPP Status Codes (`ESME_*`)](/reference/smpp-status-codes/) — Exact retry vs. permanent failure classification and troubleshooting notes.
- [SMPP Optional Parameters (TLVs)](/reference/smpp-tlvs/) — Complete 64-tag catalog + vendor range `0x1400..0x3FFF`.
