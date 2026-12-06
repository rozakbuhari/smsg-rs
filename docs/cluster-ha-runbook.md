# Active-Active Cluster HA Runbook

This runbook covers deploying, sizing, operating, and recovering multi-node active-active `smsg-rs` clusters backed by **NATS JetStream** and **PostgreSQL**.

---

## 1. Deployment Topologies

### Docker Compose (Staging / Bare-Metal)

A complete reference topology lives in `deploy/docker-compose.cluster.yml`:
- **3-node NATS JetStream cluster** (`nats-1`, `nats-2`, `nats-3`, `nats:2.11-alpine -js`)
- **PostgreSQL 17** (`postgres:17-alpine`)
- **2 active-active `smsg` nodes** (`smsg-1`, `smsg-2`) configured via `deploy/config/smsg-cluster.toml`
- **HAProxy 3.1** (`deploy/haproxy/haproxy.cfg`) load balancing `:1401` (Legacy HTTP), `:1402` (REST/v2), `:2775` (SMPP TCP `leastconn`), and `:50051` (gRPC `h2`)
- **Prometheus** (`deploy/prometheus/prometheus.yml`) scraping `:1401/metrics`

```bash
export SMSG_ADMIN_TOKEN="$(openssl rand -hex 32)"
export POSTGRES_PASSWORD="$(openssl rand -hex 24)"
docker compose -f deploy/docker-compose.cluster.yml up -d --build
```

### Kubernetes / Helm

The production Helm chart is located at `deploy/helm/smsg-rs/`:
- Runs non-root (`uid/gid 10001`), read-only root filesystem, dropped capabilities, `terminationGracePeriodSeconds: 30`.
- Includes `PodDisruptionBudget` (`minAvailable: 1`) and `HorizontalPodAutoscaler` (`2..10` replicas).
- Reads `admin-token` and `postgres-url` from `secrets.existingSecret` (recommended in production).

```bash
helm lint deploy/helm/smsg-rs
helm upgrade --install smsg deploy/helm/smsg-rs \
  --namespace sms-gateway --create-namespace \
  --set secrets.existingSecret=smsg-secrets \
  --set replicaCount=3
```

#### Native SMPP-over-TLS (`:2776`) on Kubernetes

`smsg-rs` terminates SMPP-over-TLS natively on port `2776` (`smpp-tls`), eliminating the need for external `stunnel` sidecars or separate TCP TLS proxies. When `smppTls.enabled=true`, the chart configures `tls_bind`, `cert_path`, and `key_path` under `[smpp_server]`, mounts the TLS Secret read-only at `smppTls.mountPath` (`/etc/smsg/tls`), and exposes port `smpp-tls` (`2776`) on both the Deployment and Service.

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

**Certificate Rotation:** `smsg-rs` also supports hot-reloading TLS certificates natively without pod restarts (and the chart mounts the TLS Secret as a directory rather than `subPath`, allowing kubelet to propagate rotated `tls.crt`/`tls.key` files in place). If your cluster runs [Stakater Reloader](https://github.com/stakater/Reloader) and you prefer automatic rolling restarts on Secret updates, set `--set smppTls.reloaderAnnotation=true` to add `secret.reloader.stakater.com/reload` to the Deployment.

---

## 2. Infrastructure Sizing & Configuration

### NATS JetStream (`stream_replicas = 3`)
- Deploy **3 or 5 NATS nodes** across failure domains (AZs) with fast NVMe storage for JetStream file storage (`-sd /data`).
- `smsg-rs` automatically provisions these streams and KV buckets:
  - `SMSG_MT` (`WorkQueue`, `smsg.mt.>`, 120 s dedupe window, `max_ack_pending = 262,144`)
  - `SMSG_DLQ` (`Limits`, `smsg.dlq.>`, dead-lettered MT parts)
  - `SMSG_ESME_DELIVER` (cross-node DLR/MO delivery to bound ESMEs)
  - `SMSG_DLR` (KV, 72 h TTL) & `SMSG_DLR_PENDING` (KV, 24 h TTL)
  - `SMSG_LEASES` & `SMSG_NODES` (KV, `max_age = lease_ttl_secs`)

### PostgreSQL
- PostgreSQL is **off the hot ingress path** — nodes lease credit chunks (`credit_lease_chunk`, default `100.0` in cluster configs) and flush/renew asynchronously every `lease_renew_secs` (default `5 s`).
- Use streaming replication (e.g. CloudNativePG / Patroni / RDS Multi-AZ) for config and billing durability.
- Tables initialized automatically: `groups`, `users`, `smpp_connectors`, `http_connectors`, `filters`, `mt_routes`, `mo_routes`, `mt_interceptors`, `mo_interceptors`, `cluster_meta`, `user_quotas`, `credit_leases`, `settled_bills`.

### Verified Cluster Performance Characteristics
From `bench/RESULTS.md` (2-node cluster on 8 total gateway vCPUs):
- **Durable gRPC ingress**: **~236k msg/s** across 2 nodes (`p99 ~10.8 ms`, `165 MiB` RSS per node, PostgreSQL ~0% CPU).
- **Cluster egress drain (known limitation)**: Currently **~32.5k msg/s** across 2 nodes due to per-message JetStream pull-fetch + individual ack overhead. Plan carrier egress throughput accordingly or use Standalone mode (~120k msg/s sustained ingest = egress on 8 vCPU) if a single region requires >35k msg/s egress today.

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
2. Send `SIGTERM` to one node (Kubernetes rolling update or `docker compose restart smsg-1`).
3. On `SIGTERM`, `smsg` executes graceful shutdown:
   - Stops accepting new HTTP/REST/gRPC/SMPP connections.
   - `ConnectorLeaseController::release_all_leases()` **unbinds** each owned SMSC slot first, then CAS-deletes its `SMSG_LEASES` key.
   - A standby peer immediately detects the delete watch event and acquires the slot in **~80–120 ms** (verified `ESME_RALYBND = 0` on strict `binds = 1` carriers).
   - Releases unused PostgreSQL credit leases cleanly back to `user_quotas`.
4. Wait for the replaced node to pass `GET :1401/ping` (`200 Jasmin/PONG`) and verify slot rebalancing before rolling the next node.

---

## 4. Monitoring & Recommended Prometheus Alerts

Import `deploy/grafana/smsg-overview.json` into Grafana (v10+) and point it at your Prometheus datasource.

### Recommended Alerting Rules

| Alert | PromQL Expression | Severity | Action |
|---|---|---|---|
| **GatewayNodeDown** | `up{job="smsg"} == 0` for `30s` | Critical | Check pod/container logs, NATS/Postgres connectivity; verify peer took over leased binds. |
| **ConfigSnapshotDrift** | `max(smsg_snapshot_version) - min(smsg_snapshot_version) > 0` for `2m` | Warning | Inspect NATS connectivity for `smsg.cluster.config.changed`; trigger reload or restart lagging node. |
| **HttpErrorRateHigh** | `sum(rate(smsg_http_send_error_count[5m])) / clamp_min(sum(rate(httpapi_send_count[5m])), 1) > 0.05` | Warning | Break down by `httpapi_auth_error_count`, `httpapi_route_error_count`, `httpapi_throughput_error_count`, `httpapi_server_error_count`. |
| **SmscThrottlingSpike** | `sum by (cid) (rate(smppc_throttled_error_count[5m])) > 1` | Warning | Lower `submit_throughput` on connector `cid` or contact carrier to raise TPS allocation. |
| **SmscDisconnectStorm** | `sum by (cid) (rate(smppc_disconnected_count[5m])) > 0.2` | Critical | Check carrier firewall/VPN, credentials, or `ESME_RALYBND` collisions. |
| **WalBacklogGrowing** | `smsg_wal_pending_messages > 100000` for `5m` | Warning | Egress is slower than ingress; check carrier bind health, throttling, or scale egress binds. |
| **HighRssMemory** | `smsg_process_resident_memory_bytes > 800 * 1024 * 1024` for `5m` | Warning | Inspect WAL backlog growth (`smsg_wal_pending_messages`) and active segments (`smsg_wal_active_segments`). |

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
Messages that exceed carrier retries or encounter permanent rejection are published to the NATS JetStream `SMSG_DLQ` stream (`smsg.dlq.<cid>`):

```bash
# Inspect DLQ stream depth and subjects with the NATS CLI
nats stream info SMSG_DLQ
nats stream view SMSG_DLQ --last 20

# Move or replay DLQ messages for a specific connector back to SMSG_MT after fixing carrier issues
# (republish payloads from `smsg.dlq.<cid>` to `smsg.mt.<cid>.<priority>` or drain via a consumer)
nats consumer add SMSG_DLQ dlq-inspector --pull --ack explicit --filter "smsg.dlq.carrier_a"
```

Always confirm the root cause (e.g. expired credentials, invalid sender ID, or carrier outage) before replaying DLQ traffic so replayed messages do not loop back into `SMSG_DLQ`.
