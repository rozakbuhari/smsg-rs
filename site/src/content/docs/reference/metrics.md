---
title: Prometheus Metrics & OpenTelemetry Tracing
description: Complete catalog of all 78 Prometheus metric families exposed by smsg-rs v0.6.0 (httpapi_*, smppsapi_*, smppc_*, smsg_* counters/gauges, and 6 lock-free latency histograms) plus W3C OpenTelemetry distributed tracing configuration.
---

`smsg-rs` exposes Prometheus text exposition format `0.0.4` with compliant `# HELP` and `# TYPE` metadata for **all 78 metric families** (10 `httpapi_*`, 14 `smppsapi_*`, 16 `smppc_*`, 9 core `smsg_*`, **6 lock-free latency histograms**, and **23 operational counters/gauges**) at `GET :1401/metrics` (or on an isolated internal port when `[http].metrics_bind` is configured).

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

## 4. Core `smsg-rs` Engine Metrics (`smsg_*` — 9 Families)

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
| `smsg_process_resident_memory_bytes` | gauge | Resident set size (RSS) of the `smsg` process in bytes (parsed from Linux `/proc/self/status` `VmRSS:`, accurate on 4K/16K/64K ARM64 & x86_64 kernels). |

---

## 5. Lock-Free Latency Histograms (`smsg_*_duration_seconds` — 6 Families)

Recorded via lock-free `AtomicHistogram` (`O(log B)` with zero allocations) and rendered as standard cumulative Prometheus `_bucket`, `_sum`, and `_count` series for `histogram_quantile()` SLO alerts:

| Metric | Type | Finite `le` Buckets (seconds) | Description |
|---|---|---|---|
| `smsg_http_submit_duration_seconds` | histogram | `0.0005` .. `10.0` (14 buckets) | End-to-end HTTP MT submission latency. |
| `smsg_grpc_submit_duration_seconds` | histogram | `0.0005` .. `10.0` (14 buckets) | End-to-end gRPC MT submission latency. |
| `smsg_smpp_submit_duration_seconds` | histogram | `0.0005` .. `10.0` (14 buckets) | End-to-end SMPP Server MT submission latency. |
| `smsg_wal_fsync_duration_seconds` | histogram | `0.0001` .. `1.0` (11 buckets) | Durable WAL append and fsync latency. |
| `smsg_dlr_turnaround_duration_seconds` | histogram | `0.1` .. `900.0` (10 buckets) | End-to-end carrier DLR turnaround latency. |
| `smsg_webhook_rtt_duration_seconds` | histogram | `0.0005` .. `10.0` (14 buckets) | Outbound HTTP DLR and MO webhook round-trip latency. |

---

## 6. Operational Telemetry Counters & Gauges (`smsg_*` — 23 Families)

| Subsystem | Metric | Type | Description |
|---|---|---|---|
| **gRPC v2** | `smsg_grpc_requests_total` | counter | Total gRPC API requests handled by the gateway. |
| **gRPC v2** | `smsg_grpc_errors_total` | counter | Total gRPC API requests returning a non-`OK` status. |
| **gRPC v2** | `smsg_grpc_active_streams` | gauge | Current number of active gRPC streaming RPCs. |
| **DLQ** | `smsg_dlq_enqueued_total` | counter | Total MT messages moved into the dead-letter queue. |
| **DLQ** | `smsg_dlq_replayed_total` | counter | Total DLQ entries replayed back into the active log. |
| **DLQ** | `smsg_dlq_purged_total` | counter | Total DLQ entries permanently purged. |
| **DLR** | `smsg_dlr_matched_total` | counter | Total carrier DLRs correlated immediately against registered MT records. |
| **DLR** | `smsg_dlr_early_total` | counter | Total carrier DLRs buffered early before MT `submit_sm_resp` registration completed. |
| **DLR** | `smsg_dlr_miss_total` | counter | Total carrier DLRs that could not be matched to any registered MT record. |
| **DLR** | `smsg_dlr_expired_total` | counter | Total expired hourly DLR keyspaces evicted during housekeeping. |
| **Webhooks** | `smsg_webhook_success_total` | counter | Total outbound DLR/MO webhook deliveries acknowledged with HTTP `2xx`. |
| **Webhooks** | `smsg_webhook_retry_total` | counter | Total outbound DLR/MO webhook delivery retry attempts scheduled. |
| **Webhooks** | `smsg_webhook_4xx_total` | counter | Total outbound DLR/MO webhook responses returning HTTP `4xx`. |
| **Webhooks** | `smsg_webhook_5xx_total` | counter | Total outbound DLR/MO webhook responses returning HTTP `5xx`. |
| **Webhooks** | `smsg_webhook_ssrf_blocked_total` | counter | Total outbound webhook targets blocked by SSRF IP/DNS validation. |
| **CDR** | `smsg_cdr_dropped_total` | counter | Total CDR pipeline events dropped due to bounded channel saturation. |
| **Cluster HA** | `smsg_ha_self_fence_total` | counter | Total cluster HA self-fence events triggered upon lease loss. |
| **Cluster HA** | `smsg_ha_lease_acquired_total` | counter | Total cluster HA connector lease acquisitions succeeded. |
| **Cluster HA** | `smsg_ha_lease_released_total` | counter | Total cluster HA connector leases cleanly released. |
| **Auth** | `smsg_auth_cache_hits_total` | counter | Total user authentication requests satisfied from the in-memory `AuthCache`. |
| **Auth** | `smsg_auth_cache_misses_total` | counter | Total user authentication requests requiring full hash verification. |
| **Auth** | `smsg_auth_ip_lockouts_total` | counter | Total authentication requests blocked by per-IP failure lockout. |
| **Idempotency** | `smsg_idempotency_hits_total` | counter | Total MT submissions served from the idempotency deduplication cache. |

For recommended Prometheus alert rules built on these metrics, see the [Cluster HA Runbook](/guides/cluster-ha-runbook/).

---

## 7. OpenTelemetry Distributed Tracing (OTLP)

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
