---
title: Active-Active Cluster HA Runbook
description: Operations runbook for deploying, sizing, monitoring, rolling-upgrading, and recovering active-active smsg-rs clusters backed by NATS JetStream R3 and PostgreSQL.
---

This runbook covers operating multi-node active-active `smsg-rs` (`v0.5.3`) clusters backed by **NATS JetStream** and **PostgreSQL** across Docker Compose, Kubernetes (Helm), and bare-metal VMs.

---

## 1. Deployment Topologies

### Docker Compose (Staging / Single-Host)

The reference stack in `deploy/docker-compose.cluster.yml` deploys 3 NATS 2.11 JetStream brokers (token-authenticated), PostgreSQL 17, 2 active-active `smsg` nodes, HAProxy 3.1 (`:1401`, `:1402`, `:2775`, `:50051` with `/metrics` blocked externally), and Prometheus (`127.0.0.1:9090`). See the [Active-Active Cluster Tutorial](/getting-started/cluster-docker/) for the walkthrough.

### Kubernetes / Helm (`deploy/helm/smsg-rs/`)

The included Helm chart ships hardened by default:
- Non-root (`uid/gid 10001`), read-only root filesystem, `automountServiceAccountToken: false`, `RuntimeDefault` seccomp, dropped capabilities, `preStop` 5 s drain sleep, `/readyz` readinessProbe + `/ping` livenessProbe, and `terminationGracePeriodSeconds: 30`.
- Dedicated `ClusterIP`-only `<release>-smsg-rs-admin` Service for `:8991` so exposing `service.type=LoadBalancer` never exposes Admin publicly.
- `PodDisruptionBudget` (`minAvailable: 1`), `HorizontalPodAutoscaler` (`2..10` replicas), and optional `NetworkPolicy`.
- Requires `secrets.existingSecret` (keys `admin-token`, `postgres-url`, and optional `nats-token`); rendering fails if placeholder defaults are unchanged.

```bash
# Autoscaling enabled (default: 2..10 replicas)
helm upgrade --install smsg deploy/helm/smsg-rs \
  --namespace sms-gateway --create-namespace \
  --set secrets.existingSecret=smsg-secrets

# Fixed replica count (autoscaling.enabled=false is required)
helm upgrade --install smsg deploy/helm/smsg-rs \
  --namespace sms-gateway --create-namespace \
  --set secrets.existingSecret=smsg-secrets \
  --set autoscaling.enabled=false \
  --set replicaCount=3
```

#### Native SMPP-over-TLS (`:2776`) & Zero-Downtime Certificate Rotation

Enable `smppTls.enabled=true` with either an existing `kubernetes.io/tls` Secret (`smppTls.secretName`) or automated `cert-manager` provisioning (`smppTls.certManager.enabled=true`). Because the chart mounts the TLS Secret as a directory (not `subPath`), `smsg-rs`'s 30-second symlink-aware file watcher automatically hot-reloads rotated certificates across all TLS listeners without pod restarts (also triggerable on demand via `POST /admin/tls/reload` or `SIGHUP`).

---

## 2. Infrastructure Sizing & Provisioned Resources

### NATS JetStream (`stream_replicas = 3`)

- Deploy **3 or 5 NATS nodes** across Availability Zones on fast NVMe / high-IOPS `gp3` storage (`-sd /data`).
- Configure structured auth (`nats_token` / `SMSG_NATS_TOKEN`, `nats_username`/`nats_password`, or `nats_creds_path`) and TLS (`nats_tls_enabled = true`, `nats_tls_ca_cert`).
- Auto-provisioned JetStream assets:
  - `SMSG_MT` (`WorkQueue`, `smsg.mt.>`, 120 s dedupe window, `max_ack_pending = 262,144`)
  - `SMSG_DLQ` (`Limits`, `smsg.dlq.>`, dead-lettered MT parts)
  - `SMSG_ESME_DELIVER` (cross-node DLR/MO delivery to bound ESMEs)
  - `SMSG_DLR` (KV, 72 h TTL) & `SMSG_DLR_PENDING` (KV, 24 h TTL)
  - `SMSG_LEASES` & `SMSG_NODES` (KV, `max_age = lease_ttl_secs`)

### PostgreSQL

- PostgreSQL sits **off the hot ingress path**—nodes lease credit chunks (`credit_lease_chunk`) into lock-free atomics and flush asynchronously every `lease_renew_secs`.
- Auto-created tables: `groups`, `users`, `smpp_connectors`, `http_connectors`, `filters`, `mt_routes`, `mo_routes`, `mt_interceptors`, `mo_interceptors`, `cluster_meta`, `user_quotas`, `credit_leases`, `settled_bills` (with `idx_settled_bills_created_at` and automatic hourly batched 7-day pruning since `v0.5.3`, matching standalone SQLite), and optional `submit_log` (when `[cdr].store_enabled = true`).

### Verified Cluster Throughput Characteristics

From `bench/RESULTS.md` (2-node cluster on 4 + 4 gateway vCPUs, 8 SMSC binds):

| Profile | Throughput | Notes |
|---|---:|---|
| **2-Node Cluster Simultaneous In + Out (R1, 0 ms SMSC)** | **121,033 in / 120,954 out msg/s** | 100% real-time parity, 0 backlog, ~144 MiB RSS/node |
| **2-Node Cluster gRPC Ingest Peak (R1)** | **235,937 msg/s** | Ingest burst into JetStream, p99 10.8 ms, 165 MiB RSS/node |
| **3-Node NATS R3 Raft Cluster (1 ms SMSC)** | **53,985 in / 53,957 out msg/s** | 100% parity, 0 errors, p99 24.1 ms, 48–123 MiB RSS/node |
| **3-Node NATS R3 Meta-Leader Kill** | **99.996% ok** (1.545M msgs) | Hard-stopped Raft leader mid-burst; all 8 leases preserved |

---

## 3. Single-Bind Fencing & Zero-Downtime Rolling Upgrades

### Lease Timer Invariant

```toml
[cluster]
lease_ttl_secs = 15       # KV TTL in SMSG_LEASES & SMSG_NODES
lease_renew_secs = 5      # Heartbeat + lease renewal interval
self_fence_secs = 10.0    # MUST satisfy: lease_renew_secs < self_fence_secs < lease_ttl_secs
```

If a node cannot renew leases with NATS for `self_fence_secs`, it proactively unbinds all upstream SMSC connections locally before `lease_ttl_secs` expires on NATS, preventing dual-bind `ESME_RALYBND` errors during network partitions.

### Rolling Upgrade Procedure

1. Confirm at least 2 replicas are healthy (`up{job="smsg"} >= 2`) and share the same `smsg_snapshot_version`.
2. Send `SIGTERM` to one node (Kubernetes runs the 5 s `preStop` sleep first; on bare metal/EC2, drain from your load balancer first).
3. On `SIGTERM`, `smsg`:
   - Stops accepting new ingress connections and drains in-flight tasks.
   - **Unbinds** every owned SMSC slot first (awaiting `unbind_resp`), then CAS-deletes its `SMSG_LEASES` key—standby peers take over in **~13–120 ms** with `0` `ESME_RALYBND`.
   - Releases unused PostgreSQL credit lease chunks back to `user_quotas`.
4. Wait for the replaced node to pass `GET :1401/readyz` (`200 OK`) and `GET :1401/ping` (`smsg-rs/PONG`), verify slot rebalancing via `smsgctl cluster`, then proceed to the next node.

---

## 4. Recommended Prometheus Alerting Rules

Import `deploy/grafana/smsg-overview.json` into Grafana (v10+). Full metric catalog: [Prometheus Metrics](/reference/metrics/).

| Alert | PromQL Expression | Severity | Action |
|---|---|---|---|
| **GatewayNodeDown** | `up{job="smsg"} == 0` for `30s` | Critical | Inspect node logs, NATS/PG connectivity, and verify peer lease takeover. |
| **ConfigSnapshotDrift** | `(max by (cluster) (smsg_snapshot_version) - min by (cluster) (smsg_snapshot_version)) > 0` for `5m` | Warning | Check NATS `smsg.cluster.config.changed` delivery and `GET /admin/cluster`. |
| **HttpErrorRateHigh** | `sum(rate(smsg_http_send_error_count[5m])) / clamp_min(sum(rate(httpapi_send_count[5m])), 1) > 0.05` | Warning | Break down by `httpapi_{auth,route,throughput,charging,server}_error_count`. |
| **SmscThrottlingSpike** | `sum by (cid) (rate(smppc_throttled_error_count[5m])) > 1` | Warning | Lower `submit_throughput` or `max_window` on `cid` or raise carrier TPS cap. |
| **SmscDisconnectStorm** | `sum by (cid) (rate(smppc_disconnected_count[5m])) > 0.2` | Critical | Check carrier VPN/firewall, credentials, or external duplicate binds. |
| **WalBacklogGrowing** | `max by (cluster) (smsg_wal_pending_messages) > 100000` for `5m` | Warning | Use `max` (not `sum`) in cluster mode because every node observes shared `SMSG_MT`. |
| **HighRssMemory** | `smsg_process_resident_memory_bytes > 800 * 1024 * 1024` for `5m` | Warning | Check `smsg_wal_pending_messages` and carrier egress drain health. |

---

## 5. Disaster Recovery, Crash Recovery & DLQ Replay

### Config Backups & Restores

```bash
# Scheduled declarative export from PostgreSQL (or SQLite in standalone)
smsg config export -c /etc/smsg/smsg.toml -o /backups/smsg-config-$(date +%F).json

# Dry-run & restore into a fresh cluster
smsg config apply -c /etc/smsg/smsg.toml -f /backups/smsg-config-2026-12-07.json --dry-run
smsg config apply -c /etc/smsg/smsg.toml -f /backups/smsg-config-2026-12-07.json
```

### Hard Crash & NATS R3 Raft Recovery

- **Hard `smsg` node crash (`SIGKILL`):** Peers take over orphaned `SMSG_LEASES` keys after `lease_ttl_secs` (15 s default); JetStream redelivers unacked `SMSG_MT` messages after ack-wait; `ClusterLedger::reap_expired_leases()` returns unspent credit chunks to `user_quotas` after `credit_lease_ttl_secs` (60 s default).
- **Single NATS broker loss in a 3-node R3 cluster:** Remaining `2/3` quorum automatically elects a new Raft leader with zero cluster downtime and preserves all SMSC bind leases. Replace the failed broker on a clean volume and rejoin the cluster route list so JetStream catches up Raft logs automatically.

### Dead-Letter Queue (`SMSG_DLQ`) Operations

```bash
# Inspect, replay, or purge DLQ entries via smsgctl
smsgctl dlq list --limit 50
smsgctl dlq replay <dlq-id>
smsgctl dlq purge --yes

# Low-level NATS diagnostics (optional)
nats stream info SMSG_DLQ
```

Always confirm the upstream issue (expired credentials, blocked sender ID, or carrier outage) is resolved before replaying DLQ entries so they do not immediately dead-letter again.
