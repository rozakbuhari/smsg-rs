---
title: Prometheus Metrics & OpenTelemetry Tracing
description: Complete catalog of all 49 Prometheus metric families exposed by smsg-rs v0.5.3 (httpapi_*, smppsapi_*, smppc_*, smsg_*) plus W3C OpenTelemetry distributed tracing configuration.
---

`smsg-rs` exposes Prometheus text exposition format `0.0.4` with compliant `# HELP` and `# TYPE` metadata for **all 49 metric families** at `GET :1401/metrics` (or on an isolated internal port when `[http].metrics_bind` is configured).

:::caution[Block `/metrics` Externally]
Either configure `[http].metrics_bind = "127.0.0.1:9100"` with `[http].expose_metrics = false`, or block `/metrics` at your reverse proxy (as in `deploy/haproxy/haproxy.cfg`) so only Prometheus scrapes it. Import `deploy/grafana/smsg-overview.json` into Grafana (v10+) for ready-made dashboards.
:::

---

## 1. Legacy HTTP API Metrics (`httpapi_*` — 10 Families)

Drop-in compatible with Jasmin Prometheus dashboards:

| Metric | Type | Description |
|---|---|---|
| `httpapi_request_count` | counter | Total HTTP API requests received. |
| `httpapi_throughput_error_count` | counter | Requests rejected due to user throughput limits. |
| `httpapi_auth_error_count` | counter | HTTP API authentication failures. |
| `httpapi_server_error_count` | counter | HTTP API internal server errors. |
| `httpapi_charging_error_count` | counter | Submissions rejected due to insufficient balance or SMS quota. |
| `httpapi_interceptor_error_count` | counter | Submissions rejected or failed by MT webhook interceptors. |
| `httpapi_route_error_count` | counter | Submissions that failed MT route resolution. |
| `httpapi_send_count` | counter | Total HTTP API `/send` requests processed. |
| `httpapi_rate_count` | counter | Total HTTP API `/rate` requests processed. |
| `httpapi_balance_count` | counter | Total HTTP API `/balance` requests processed. |

---

## 2. SMPP Server Metrics (`smppsapi_*` — 14 Families)

| Metric | Type | Description |
|---|---|---|
| `smppsapi_created_at` | gauge | Unix timestamp (s) when the SMPP server stats collector started. |
| `smppsapi_last_received_pdu_at` | gauge | Unix timestamp (s) of the most recent PDU received by the SMPP server. |
| `smppsapi_last_sent_pdu_at` | gauge | Unix timestamp (s) of the most recent PDU sent by the SMPP server. |
| `smppsapi_last_received_elink_at` | gauge | Unix timestamp (s) of the most recent `enquire_link` received. |
| `smppsapi_last_sent_elink_at` | gauge | Unix timestamp (s) of the most recent `enquire_link` sent. |
| `smppsapi_connected_count` | gauge | Current active TCP/TLS connections to the SMPP server. |
| `smppsapi_bind_count` | counter | Total successful ESME bind handshakes accepted. |
| `smppsapi_unbind_count` | counter | Total ESME unbind events recorded. |
| `smppsapi_bound_connections_count` | gauge | Current number of bound ESME sessions. |
| `smppsapi_submit_sm_request_count` | counter | Total `submit_sm` PDUs received by the SMPP server. |
| `smppsapi_submit_sm_count` | counter | Total `submit_sm` PDUs accepted with `ESME_ROK`. |
| `smppsapi_deliver_sm_count` | counter | Total `deliver_sm` PDUs delivered to ESMEs (DLRs + MOs). |
| `smppsapi_data_sm_count` | counter | Total `data_sm` PDUs accepted with `ESME_ROK`. |
| `smppsapi_elink_count` | counter | Total `enquire_link` PDUs exchanged on the SMPP server. |

---

## 3. Upstream SMPP Connector Metrics (`smppc_*` — 16 Families)

Labeled per connector with `{cid="<connector_id>"}` (aggregated across all binds owned by this node):

| Metric | Type | Description |
|---|---|---|
| `smppc_created_at` | gauge | Unix timestamp (s) when connector stats were created. |
| `smppc_last_received_pdu_at` | gauge | Unix timestamp (s) of the most recent PDU received from the SMSC. |
| `smppc_last_sent_pdu_at` | gauge | Unix timestamp (s) of the most recent PDU sent to the SMSC. |
| `smppc_last_received_elink_at` | gauge | Unix timestamp (s) of the most recent `enquire_link` received. |
| `smppc_last_sent_elink_at` | gauge | Unix timestamp (s) of the most recent `enquire_link` sent. |
| `smppc_last_seqNum` | counter | Cumulative outbound SMPP PDU sequence count across binds (`bind + submit_sm + data_sm + enquire_link`). |
| `smppc_connected_count` | counter | Total transport connections established by the connector. |
| `smppc_bound_count` | counter | Total successful SMPP bind handshakes completed. |
| `smppc_disconnected_count` | counter | Total transport disconnections experienced. |
| `smppc_submit_sm_request_count` | counter | Total `submit_sm` PDUs sent upstream. |
| `smppc_submit_sm_count` | counter | Total `submit_sm` PDUs acknowledged with `ESME_ROK`. |
| `smppc_deliver_sm_count` | counter | Total `deliver_sm` PDUs received from the SMSC. |
| `smppc_data_sm_count` | counter | Total `data_sm` PDUs exchanged successfully. |
| `smppc_elink_count` | counter | Total `enquire_link` PDUs exchanged. |
| `smppc_throttled_error_count` | counter | Total throttling / congestion responses (`ESME_RTHROTTLED`) received from the SMSC. |
| `smppc_interceptor_error_count` | counter | Total MO webhook interceptor failures or rejections for inbound traffic from this SMSC. |

---

## 4. Native `smsg-rs` Operational Metrics (`smsg_*` — 9 Families)

| Metric | Type | Description |
|---|---|---|
| `smsg_http_send_success_count` | counter | Total HTTP API message submissions accepted for delivery. |
| `smsg_http_send_error_count` | counter | Total HTTP API message submissions that returned an error. |
| `smsg_smpps_interceptor_error_count` | counter | Total SMPP server MT submissions rejected or failed by webhook interceptors. |
| `smsg_wal_pending_messages` | gauge | Current pending message parts in local `fjall` WAL (standalone) or shared JetStream `SMSG_MT` stream (cluster — aggregate with `max`, not `sum`). |
| `smsg_wal_active_segments` | gauge | Current active rotating `fjall` WAL segments on disk (`0` in cluster mode). |
| `smsg_wal_last_seq` | counter | Highest WAL sequence number persisted by the message log. |
| `smsg_dlr_active_hour_keyspaces` | gauge | Current active hourly DLR keyspaces (standalone mode). |
| `smsg_snapshot_version` | gauge | Monotonically increasing compiled `GatewaySnapshot` version (`cluster_meta.version` in cluster mode). |
| `smsg_process_resident_memory_bytes` | gauge | Resident set size (RSS) of the `smsg` process in bytes (parsed from Linux `/proc/self/status` `VmRSS:`, accurate on 4K/16K/64K ARM64 & x86_64 kernels since `v0.5.3`). |

For recommended Prometheus alert rules built on these metrics, see the [Cluster HA Runbook](/guides/cluster-ha-runbook/).

---

## 5. OpenTelemetry Distributed Tracing (OTLP)

When `[telemetry].otlp_endpoint` (or `OTEL_EXPORTER_OTLP_ENDPOINT`) is unset, tracing export has **zero hot-path overhead**. When configured, `smsg-rs` exports OTLP HTTP/protobuf spans and propagates W3C `traceparent` headers end-to-end across:

```text
HTTP / REST / v2 / gRPC / SMPP Ingress → WAL / NATS JetStream → Upstream SMSC → Outbound DLR/MO Webhooks
```

```toml
[telemetry]
otlp_endpoint = "http://127.0.0.1:4318/v1/traces" # or OTEL_EXPORTER_OTLP_ENDPOINT
service_name = "smsg-prod"                        # or OTEL_SERVICE_NAME
sample_ratio = 0.1                                # sample 10% of traces in high-RPS prod
```

`smsg-rs` also returns the active `traceparent` header on HTTP `/send` responses so callers can correlate downstream carrier delivery logs directly in Jaeger, Tempo, or AWS X-Ray.
