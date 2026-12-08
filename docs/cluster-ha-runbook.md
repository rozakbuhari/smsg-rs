# Active-Active Cluster HA Runbook

This runbook covers deploying, sizing, operating, and recovering multi-node active-active `smsg-rs` clusters backed by **NATS JetStream** and **PostgreSQL**.

---

## 1. Deployment Topologies

### Docker Compose (Staging / Bare-Metal)

A complete reference topology lives in `deploy/docker-compose.cluster.yml`:
- **3-node NATS JetStream cluster** (`nats-1`, `nats-2`, `nats-3`, `nats:2.11-alpine -js`, token-authenticated via `NATS_TOKEN`)
- **PostgreSQL 17** (`postgres:17-alpine`)
- **2 active-active `smsg` nodes** (`smsg-1`, `smsg-2`) configured via `deploy/config/smsg-cluster.toml` (with `SMSG_POSTGRES_URL`, `SMSG_ADMIN_TOKEN`, and `SMSG_NATS_TOKEN` injected via environment variables)
- **HAProxy 3.1** (`deploy/haproxy/haproxy.cfg`) load balancing `:1401` (Legacy HTTP, blocking `/metrics` externally and logging `%HP` path without query strings), `:1402` (REST/v2), `:2775` (SMPP TCP `leastconn`; note SMPP PROXY protocol v2 is planned for `v0.7.0`), and `:50051` (gRPC `h2`)
- **Prometheus** (`deploy/prometheus/prometheus.yml`) scraping `:1401/metrics` internally, bound to `127.0.0.1:9090` on the host

```bash
export SMSG_ADMIN_TOKEN="$(openssl rand -hex 32)"
export POSTGRES_PASSWORD="$(openssl rand -hex 24)"
export NATS_TOKEN="$(openssl rand -hex 24)"
docker compose -f deploy/docker-compose.cluster.yml up -d --build
```

### Kubernetes / Helm

The production Helm chart is located at `deploy/helm/smsg-rs/`:
- Runs non-root (`uid/gid 10001`), read-only root filesystem, `automountServiceAccountToken: false`, `seccompProfile: { type: RuntimeDefault }`, dropped capabilities, `preStop` graceful drain sleep (`5s`), `/readyz` readinessProbe (PG/NATS readiness) + `/ping` livenessProbe, and `terminationGracePeriodSeconds: 30`.
- Isolates Admin API/UI (`:8991`) onto a dedicated `ClusterIP`-only `<release>-smsg-rs-admin` Service so changing `service.type` to `LoadBalancer` or `NodePort` never exposes Admin publicly.
- Includes `PodDisruptionBudget` (`minAvailable: 1`), `HorizontalPodAutoscaler` (`2..10` replicas), and an optional `NetworkPolicy` (`networkPolicy.enabled=true`).
- Reads `admin-token`, `postgres-url`, and (optionally) `nats-token` from `secrets.existingSecret` (recommended in production). Rendering intentionally fails if `existingSecret` is unset and placeholder defaults are unchanged (override with `--set secrets.allowInsecureDefaults=true` **only** for local dev/CI chart lint checks).

```bash
helm lint deploy/helm/smsg-rs --set secrets.allowInsecureDefaults=true

# With autoscaling enabled (default: 2..10 replicas):
helm upgrade --install smsg deploy/helm/smsg-rs \
  --namespace sms-gateway --create-namespace \
  --set secrets.existingSecret=smsg-secrets

# Or with a fixed replica count (autoscaling.enabled=false is REQUIRED, otherwise
# HPA manages replicas and replicaCount is ignored):
helm upgrade --install smsg deploy/helm/smsg-rs \
  --namespace sms-gateway --create-namespace \
  --set secrets.existingSecret=smsg-secrets \
  --set autoscaling.enabled=false \
  --set replicaCount=3
```

#### Native SMPP-over-TLS (`:2776`) on Kubernetes

`smsg-rs` terminates SMPP-over-TLS natively on port `2776` (`smpp-tls`), eliminating the need for external `stunnel` sidecars or separate TCP TLS proxies. When `smppTls.enabled=true`, the chart configures `tls_bind`, `tls_cert_path`, and `tls_key_path` under `[smpp_server]`, mounts the TLS Secret read-only at `smppTls.mountPath` (`/etc/smsg/tls`), and exposes port `smpp-tls` (`2776`) on both the Deployment and Service.

**Option A — Existing Kubernetes TLS Secret** (keys `tls.crt` and `tls.key`):

```bash
kubectl -n sms-gateway create secret tls my-smpp-tls \
  --cert=fullchain.pem --key=privkey.pem

helm upgrade --install smsg deploy/helm/smsg-rs \
  --namespace sms-gateway \
  --set secrets.existingSecret=smsg-secrets \
  --set smppTls.enabled=true \
  --set smppTls.secretName=my-smpp-tls
```

**Option B — Automated provisioning with `cert-manager`**:

When `smppTls.certManager.enabled=true`, the chart renders a `cert-manager.io/v1` `Certificate` targeting `smppTls.secretName` (defaulting to `<release>-smsg-rs-smpp-tls` when left empty):

```bash
helm upgrade --install smsg deploy/helm/smsg-rs \
  --namespace sms-gateway \
  --set secrets.existingSecret=smsg-secrets \
  --set smppTls.enabled=true \
  --set smppTls.certManager.enabled=true \
  --set smppTls.certManager.issuerRef.name=letsencrypt-prod \
  --set smppTls.certManager.issuerRef.kind=ClusterIssuer \
  --set smppTls.certManager.dnsNames[0]=smpp.example.com
```

**Certificate Rotation:** `smsg-rs` supports zero-downtime TLS certificate hot-reload across all configured native TLS listeners (`legacy_http`, `rest_http`, `admin_http`, `smpp_tls`, and `grpc`) via three mechanisms:
1. **Automatic file watching (30 s interval):** A background watcher polls configured cert/key files on disk (following symlinks with metadata + SHA-256 content fingerprinting) and reloads them automatically when updated (the Helm chart mounts the TLS Secret as a directory rather than `subPath`, so kubelet propagates rotated `tls.crt`/`tls.key` files in place without pod restarts).
2. **Admin API:** Call `POST /admin/tls/reload` (with Bearer auth) to trigger an immediate reload and inspect the JSON summary (`status`, `total`, `reloaded`, `failed`, and per-listener `listeners` results).
3. **Unix signal:** Send `SIGHUP` (`kill -HUP <pid>` or `systemctl reload smsg`) for non-fatal reload on bare-metal/VM deployments.

If a rotated certificate or key fails validation, `smsg-rs` logs the error and keeps the previously loaded certificates active. If your cluster runs [Stakater Reloader](https://github.com/stakater/Reloader) and you prefer automatic rolling restarts on Secret updates, set `--set smppTls.reloaderAnnotation=true` to add `secret.reloader.stakater.com/reload` to the Deployment.

---

## 2. Infrastructure Sizing & Configuration

### NATS JetStream (`stream_replicas = 3`)
- Deploy **3 or 5 NATS nodes** across failure domains (AZs) with fast NVMe storage for JetStream file storage (`-sd /data`).
- Enable structured NATS authentication and TLS in production via `[cluster]` (`nats_token` / `SMSG_NATS_TOKEN`, `nats_username`/`nats_password`, or `nats_creds_path`, plus `nats_tls_enabled = true` and `nats_tls_ca_cert`) rather than embedding plaintext credentials in `nats_urls`.
- `smsg-rs` automatically provisions these streams and KV buckets:
  - `SMSG_MT` (`WorkQueue`, `smsg.mt.>`, 120 s dedupe window, `max_ack_pending = 262,144`)
  - `SMSG_DLQ` (`Limits`, `smsg.dlq.>`, dead-lettered MT parts)
  - `SMSG_ESME_DELIVER` (cross-node DLR/MO delivery to bound ESMEs)
  - `SMSG_DLR` (KV, 72 h TTL) & `SMSG_DLR_PENDING` (KV, 24 h TTL)
  - `SMSG_LEASES` & `SMSG_NODES` (KV, `max_age = lease_ttl_secs`)

### PostgreSQL
- PostgreSQL is **off the hot ingress path** — nodes lease credit chunks (`credit_lease_chunk`, default `100.0` in cluster configs) and flush/renew asynchronously every `lease_renew_secs` (default `5 s`).
- Use streaming replication (e.g. CloudNativePG / Patroni / RDS Multi-AZ) for config and billing durability.
- Tables initialized automatically: `groups`, `users`, `smpp_connectors`, `http_connectors`, `filters`, `mt_routes`, `mo_routes`, `mt_interceptors`, `mo_interceptors`, `cluster_meta`, `user_quotas`, `credit_leases`, `settled_bills` (indexed via `idx_settled_bills_created_at` with automatic hourly batched 7-day pruning, matching standalone SQLite), and `submit_log` (when `[cdr].store_enabled = true`).

### Verified Cluster Performance Characteristics
From `bench/RESULTS.md` and `README.md` (2-node cluster on 4 + 4 gateway vCPUs, 8 SMSC binds):
- **Durable gRPC ingress (peak, R1)**: **235,937 msg/s** across 2 nodes (`p99 10.8 ms`, `165 MiB` RSS per node, PostgreSQL ~0% CPU).
- **Cluster simultaneous In + Out (R1, 0 ms SMSC)**: **121,033 in / 120,954 out msg/s** (100% real-time parity, 0 backlog).
- **Cluster egress drain (R1, JetStream → 8-bind SMSC)**: **144,887 avg / 155,731 peak msg/s** (~24% CPU/node, NATS-bound).
- **3-node NATS R3 Raft cluster (`stream_replicas = 3`, 1 ms SMSC)**: **53,985 in / 53,957 out msg/s** (100% parity, `0` errors, `p99 24.1 ms`, `48–123 MiB` RSS).

---

## 3. Single-Bind SMSC Fencing & Rolling Deploys

### Tuning Lease Timers (`[cluster]`)
```toml
[cluster]
lease_ttl_secs = 15       # KV TTL in SMSG_LEASES & SMSG_NODES
lease_renew_secs = 5      # Heartbeat + lease renewal interval
self_fence_secs = 10.0    # MUST be strictly < lease_ttl_secs
```

**Invariant:** `lease_renew_secs < self_fence_secs < lease_ttl_secs`.
If a node loses connectivity to NATS for `self_fence_secs`, it immediately unbinds all upstream SMSC connections locally before its lease key can expire on NATS, preventing dual-bind `ESME_RALYBND` errors.

### Zero-Downtime Rolling Deploy Procedure
1. Ensure at least 2 replicas are healthy (`up{job="smsg"} >= 2`) and `smsg_snapshot_version` matches across all nodes.
2. Send `SIGTERM` to one node (Kubernetes rolling update runs the `preStop` sleep hook first so EndpointSlices drain traffic cleanly, or run `docker compose restart smsg-1`).
3. On `SIGTERM`, `smsg` executes graceful shutdown:
   - Stops accepting new HTTP/REST/gRPC/SMPP connections and drains in-flight egress/DLR tasks.
   - `ConnectorLeaseController::release_all_leases()` **unbinds** each owned SMSC slot first (awaiting `unbind_resp`), then CAS-deletes its `SMSG_LEASES` key.
   - A standby peer immediately detects the delete watch event and acquires the slot in **~13–120 ms** (verified `ESME_RALYBND = 0` on strict `binds = 1` carriers).
   - Releases unused PostgreSQL credit leases cleanly back to `user_quotas`.
4. Wait for the replaced node to pass `GET :1401/readyz` (PG + NATS readiness) and `GET :1401/ping` (`200 smsg-rs/PONG`), then verify slot rebalancing before rolling the next node.

---

## 4. Monitoring & Recommended Prometheus Alerts

Import `deploy/grafana/smsg-overview.json` into Grafana (v10+) and point it at your Prometheus datasource.

### Recommended Alerting Rules

| Alert | PromQL Expression | Severity | Action |
|---|---|---|---|
| **GatewayNodeDown** | `up{job="smsg"} == 0` for `30s` | Critical | Check pod/container logs, NATS/Postgres connectivity; verify peer took over leased binds. |
| **ConfigSnapshotDrift** | `(max by (cluster) (smsg_snapshot_version) - min by (cluster) (smsg_snapshot_version)) > 0` for `5m` | Warning | `smsg_snapshot_version` reflects the cluster `cluster_meta.version` (use `for: 5m` to ignore transient rolling-deploy reloads). Inspect NATS `smsg.cluster.config.changed` connectivity or verify via `GET /admin/cluster`. |
| **HttpErrorRateHigh** | `sum(rate(smsg_http_send_error_count[5m])) / clamp_min(sum(rate(httpapi_send_count[5m])), 1) > 0.05` | Warning | Break down by `httpapi_auth_error_count`, `httpapi_route_error_count`, `httpapi_throughput_error_count`, `httpapi_server_error_count`. |
| **SmscThrottlingSpike** | `sum by (cid) (rate(smppc_throttled_error_count[5m])) > 1` | Warning | Lower `submit_throughput` on connector `cid` or contact carrier to raise TPS allocation. |
| **SmscDisconnectStorm** | `sum by (cid) (rate(smppc_disconnected_count[5m])) > 0.2` | Critical | Check carrier firewall/VPN, credentials, or `ESME_RALYBND` collisions. |
| **WalBacklogGrowing** | `max by (cluster) (smsg_wal_pending_messages) > 100000` for `5m` | Warning | In cluster mode, `smsg_wal_pending_messages` tracks JetStream `SMSG_MT` pending backlog (use `max`, not `sum`, because every node observes the shared stream); in standalone mode it tracks local `fjall` WAL depth. Check carrier bind health, throttling, or `nats stream info SMSG_MT`. |
| **HighRssMemory** | `smsg_process_resident_memory_bytes > 800 * 1024 * 1024` for `5m` | Warning | Inspect queue/WAL backlog (`smsg_wal_pending_messages`) and, in standalone mode, active WAL segments (`smsg_wal_active_segments`; always `0` in cluster mode since queues live in NATS JetStream). |

---

## 5. Disaster Recovery & DLQ Replay

### Backing Up & Restoring Declarative Configuration
Use `smsg config export` on a schedule (e.g. nightly CronJob) to capture a deterministic, versioned JSON snapshot of all gateway entities:

```bash
# Export full cluster configuration from PostgreSQL
smsg config export -c /etc/smsg/smsg.toml -o /backups/smsg-config-$(date +%F).json

# Restore to a fresh cluster (validate with --dry-run first)
smsg config apply -c /etc/smsg/smsg.toml -f /backups/smsg-config-2026-12-05.json --dry-run
smsg config apply -c /etc/smsg/smsg.toml -f /backups/smsg-config-2026-12-05.json
```

### Hard Node Crash Recovery
If a gateway node crashes without graceful shutdown (`SIGKILL` / host power loss):
1. **SMSC binds**: Peer nodes take over all orphaned `SMSG_LEASES` keys automatically after `lease_ttl_secs` (15 s default).
2. **In-flight MT messages**: Unacknowledged messages in JetStream `SMSG_MT` are redelivered automatically once their ack-wait expires.
3. **Leased user credits**: Peer nodes run `ClusterLedger::reap_expired_leases()` periodically, returning unspent credit from expired `credit_leases` rows back to `user_quotas` after `credit_lease_ttl_secs` (60 s default).

### Inspecting & Replaying Dead-Letter Queue (`SMSG_DLQ`)
Messages that exceed carrier retries or encounter permanent rejection are published to the NATS JetStream `SMSG_DLQ` stream (`smsg.dlq.<cid>`). Use `smsgctl` (or the `/admin/dlq` API and embedded `/ui` **DLQ** tab) to inspect, replay, or purge entries safely:

```bash
# Preferred: inspect, replay, or purge DLQ records via smsgctl
smsgctl dlq list --limit 50
smsgctl dlq replay <dlq-id>
smsgctl dlq purge --yes

# Low-level NATS CLI inspection (optional, for JetStream stream diagnostics)
nats stream info SMSG_DLQ
nats stream view SMSG_DLQ --last 20
```

Always confirm the root cause (e.g. expired credentials, invalid sender ID, or carrier outage) before replaying DLQ traffic so replayed messages do not loop back into `SMSG_DLQ`.
