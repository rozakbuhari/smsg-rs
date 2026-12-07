---
title: gRPC v2 API (:50051)
description: Complete reference for smsg-rs's tonic gRPC v2 service (smsg.v2.SmsgGateway) defined in proto/smsg/v2/gateway.proto, including Ping, GetBalance, CheckRate, Submit, SubmitBatch, and bidirectional StreamSubmit.
---

`smsg-rs` exposes a high-throughput `tonic` gRPC v2 service on `:50051` (`[grpc].bind`, with optional native `rustls` TLS and live certificate hot-reload). The service schema lives in `proto/smsg/v2/gateway.proto` under `package smsg.v2`.

## Authentication Metadata

Pass gateway user credentials in gRPC call metadata using either method:

1. **HTTP Basic metadata:** `authorization: Basic <base64(username:password)>`
2. **Explicit headers:** `x-username: <username>` and `x-password: <password>`

W3C `traceparent` metadata is also accepted and propagated across the entire MT pipeline.

---

## Service Definition (`smsg.v2.SmsgGateway`)

| RPC | Request | Response | Description |
|---|---|---|---|
| `Ping` | `PingRequest` | `PingResponse` | Liveness check (no auth required) |
| `GetBalance` | `BalanceRequest` | `BalanceResponse` | Returns live user balance and `sms_count` |
| `CheckRate` | `RateRequest` | `RateResponse` | Dry-run route resolution & pricing without charging |
| `Submit` | `SubmitRequest` | `SubmitResponse` | Unary single MT submission |
| `SubmitBatch` | `SubmitBatchRequest` | `SubmitBatchResponse` | Unary batch MT submission |
| `StreamSubmit` | `stream SubmitRequest` | `stream SubmitAck` | High-throughput bidirectional pipelined streaming (up to 256 concurrent in-flight per stream) |

:::note[Throughput & Parity Context]
In pinned 8-vCPU benchmarks with `SyncData` fsync enabled, `StreamSubmit` reaches **253,884 msg/s** (p50 `0.82 ms` / p99 `3.57 ms`) as a durable WAL ingest burst when outpacing an 8-bind 20 ms SMSC simulator (accumulating WAL backlog), while **2-node cluster simultaneous ingress + egress** sustains **121,033 in / 120,954 out msg/s** at 100% real-time parity with zero backlog. See [Benchmarks](/benchmarks/).
:::

---

## Message Schemas

### `SubmitRequest`

| Field # | Name | Type | Description |
|---:|---|---|---|
| 1 | `client_ref` | `string` | Caller/campaign correlation ID (echoed in `SubmitAck` and recorded in CDR `submit_log`) |
| 2 | `to` | `string` | Destination MSISDN (required) |
| 3 | `from` | `optional string` | Source address / Sender ID |
| 4 | `content` | `optional string` | UTF-8 message text |
| 5 | `raw_content` | `optional bytes` | Raw binary message payload (alternative to `content`) |
| 6 | `coding` | `optional uint32` | SMPP `data_coding` byte |
| 7 | `priority` | `optional uint32` | SMPP priority (`0`–`3`) |
| 8 | `sdt` | `optional string` | Scheduled delivery time |
| 9 | `validity_period_mins` | `optional uint32` | Validity period in minutes |
| 10 | `dlr` | `optional bool` | Request delivery receipt |
| 11 | `dlr_url` | `optional string` | HTTP DLR callback URL (SSRF-validated) |
| 12 | `dlr_level` | `optional uint32` | `1` (SMSC ack), `2` (terminal DLR), `3` (both) |
| 13 | `dlr_method` | `optional string` | `"GET"` or `"POST"` |
| 14 | `tags` | `repeated string` | Routing/interceptor tags |
| 15 | `custom_tlvs` | `repeated CustomTlvProto` | Custom SMPP TLVs (`tag: uint32`, `value_type: string`, `value: bytes`) |

### `SubmitResponse` & `SubmitAck`

- **`SubmitResponse`:** `message_id` (`string`, UUIDv7), `parts` (`uint32`), `unit_rate` (`double`).
- **`SubmitAck`** (used by `SubmitBatch` and `StreamSubmit`): `client_ref` (`string`), `ok` (`bool`), `message_id` (`string`), `parts` (`uint32`), `error` (`string`), `smpp_status` (`uint32`).

### `BalanceResponse` & `RateResponse`

- **`BalanceResponse`:** `optional double balance`, `optional uint64 sms_count` (omitted when unlimited).
- **`RateResponse`:** `double unit_rate`, `uint32 submit_sm_count`.

:::note[Planned `v0.6.0` Proto Contract Freeze]
Before `v1.0.0`, `v0.6.0` will finalize `gateway.proto` with fixed-point `int64 *_micros` monetary fields, typed proto enums, `idempotency_key`, `GetMessageStatus`, `grpc.health.v1`, `grpc.reflection.v1`, and `buf breaking` CI enforcement. See the [Roadmap](/project/roadmap/).
:::

---

## `grpcurl` Examples

```bash
# Liveness check
grpcurl -plaintext -import-path proto -proto smsg/v2/gateway.proto \
  127.0.0.1:50051 smsg.v2.SmsgGateway/Ping

# Unary Submit with x-username / x-password metadata
grpcurl -plaintext -import-path proto -proto smsg/v2/gateway.proto \
  -H "x-username: demo" \
  -H "x-password: secret" \
  -d '{
    "client_ref": "otp-001",
    "to": "628123456789",
    "from": "SMSG",
    "content": "Your OTP is 482910",
    "dlr": true,
    "dlr_level": 2,
    "dlr_url": "https://hooks.example.com/dlr",
    "tags": ["otp"]
  }' \
  127.0.0.1:50051 smsg.v2.SmsgGateway/Submit

# Check Balance
grpcurl -plaintext -import-path proto -proto smsg/v2/gateway.proto \
  -H "x-username: demo" \
  -H "x-password: secret" \
  -d '{}' \
  127.0.0.1:50051 smsg.v2.SmsgGateway/GetBalance

# Dry-run CheckRate
grpcurl -plaintext -import-path proto -proto smsg/v2/gateway.proto \
  -H "x-username: demo" \
  -H "x-password: secret" \
  -d '{"to": "628123456789", "content": "Hello gRPC"}' \
  127.0.0.1:50051 smsg.v2.SmsgGateway/CheckRate
```

## Load Testing `StreamSubmit`

Test bidirectional streaming throughput against your gateway using the built-in gRPC load generator (see [CLI & `smsgctl` Reference](/reference/cli-smsgctl/)):

```bash
smsg sim grpc \
  --target http://127.0.0.1:50051 \
  --username demo --password secret \
  --streams 8 --in-flight 64 --duration-secs 10
```
