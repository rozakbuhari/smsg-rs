---
title: Active-Active Cluster on Docker
description: Boot a local 2-node active-active smsg-rs cluster backed by a 3-node NATS JetStream R3 cluster, PostgreSQL 17, HAProxy, and Prometheus, and test live SMSC bind failover and rebalancing.
---

This tutorial boots the complete reference active-active cluster from `deploy/docker-compose.cluster.yml` and walks you through observing **zero-`ESME_RALYBND` failover** and **automatic bind slot rebalancing** (`8+0 ↔ 4+4`).

## What Gets Deployed

`deploy/docker-compose.cluster.yml` starts:

- **2 active-active `smsg` nodes** (`smsg-1`, `smsg-2`) configured via `deploy/config/smsg-cluster.toml`.
- **3-node NATS 2.11 JetStream cluster** (`nats-1`, `nats-2`, `nats-3`, Raft `stream_replicas = 3`, token-authenticated).
- **PostgreSQL 17** for durable configuration, `user_quotas`, `credit_leases`, and `settled_bills`.
- **HAProxy 3.1** load balancing `:1401` (Legacy HTTP, blocking `/metrics` externally and stripping query strings from access logs), `:1402` (REST/v2), `:2775` (SMPP TCP `leastconn`), and `:50051` (gRPC `h2`).
- **Prometheus** scraping `:1401/metrics` internally, exposed on `127.0.0.1:9090`.

:::note[SMPP Proxy Client IPs]
HAProxy routes SMPP (`:2775`) over TCP `leastconn`. **SMPP PROXY protocol v2** is planned for `v0.7.0` (not yet implemented in `v0.5.3`). For HTTP/REST/v2/Admin/gRPC, client IPs propagate via `[security].trusted_proxies` and `X-Forwarded-For` / `X-Real-IP`.
:::

---

## 1. Launch the Cluster

Clone the repository, generate high-entropy runtime secrets, and bring up the stack:

```bash
git clone https://github.com/rozakbuhari/smsg-rs.git
cd smsg-rs

export SMSG_ADMIN_TOKEN="$(openssl rand -hex 32)"
export POSTGRES_PASSWORD="$(openssl rand -hex 24)"
export NATS_TOKEN="$(openssl rand -hex 24)"

docker compose -f deploy/docker-compose.cluster.yml up -d --build
```

Verify both nodes are up and serving through HAProxy:

```bash
curl -fsS http://127.0.0.1:1401/ping
# smsg-rs/PONG

docker compose -f deploy/docker-compose.cluster.yml ps
```

---

## 2. Inspect Cluster Membership & Config Sync

Use `smsgctl` against `smsg-1` (or `docker compose exec`) to verify both nodes joined `SMSG_NODES` and agree on `snapshot_version`:

```bash
export SMSG_ADMIN_URL="http://127.0.0.1:8991"
smsgctl cluster
smsgctl stats
```

Create a group, user, and an 8-bind SMPP connector pointing at a mock SMSC (for example `smsg sim smsc --bind 0.0.0.0:2776 --dlr` on your host):

```bash
smsgctl groups create default
smsgctl users create \
  --uid u1 --gid default \
  --username demo --password secret \
  --balance 1000.0
```

Every write to `smsg-1`'s Admin API commits to PostgreSQL, increments `cluster_meta.version`, and publishes `smsg.cluster.config.changed` on NATS—updating `smsg-2`'s compiled `ArcSwap<GatewaySnapshot>` in **4–6 ms**.

---

## 3. Observe Automatic Bind Rebalancing (`8+0 ↔ 4+4`)

When you configure an upstream SMPP connector with `binds = 8`, `ConnectorLeaseController` exposes 8 slots (`0..7`) in JetStream KV (`SMSG_LEASES`) and automatically splits them evenly across live nodes:

- **2 nodes live:** `smsg-1` owns 4 slots, `smsg-2` owns 4 slots (`4 + 4`).
- **Stop `smsg-2` gracefully:**

```bash
docker compose -f deploy/docker-compose.cluster.yml stop smsg-2
```

On `SIGTERM`, `smsg-2` executes graceful shutdown:
1. Unbinds its 4 upstream SMSC slots first (awaiting `unbind_resp`).
2. CAS-deletes its `SMSG_LEASES` keys.
3. Releases unused PostgreSQL credit lease chunks back to `user_quotas`.

Check `smsgctl cluster` on `smsg-1`: `smsg-1` immediately detects the release events and claims all 8 slots (`4+4 → 8+0` measured at **54 ms** in the Docker chaos suite, with **0 `ESME_RALYBND`**).

- **Bring `smsg-2` back:**

```bash
docker compose -f deploy/docker-compose.cluster.yml start smsg-2
```

`smsg-1` sees `smsg-2` appear in `SMSG_NODES`, unbinds 4 surplus slots first, releases their leases, and `smsg-2` claims them (`8+0 → 4+4` measured at **936 ms**, `0` `ESME_RALYBND`).

---

## 4. Test Single-Bind Rolling Takeover

For carriers that enforce a strict single bind (`binds = 1`), rolling restart the active node:

```bash
docker compose -f deploy/docker-compose.cluster.yml restart smsg-1
```

Because `smsg-rs` unbinds before releasing the KV lease key, the standby peer takes over the single bind in **~13 ms** (verified in `crates/smsg-engine/tests/cluster_ha_and_chaos.rs` with zero `ESME_RALYBND` collisions).

---

## 5. Open Prometheus & Grafana

- Prometheus UI: `http://127.0.0.1:9090`
- Import `deploy/grafana/smsg-overview.json` into Grafana (v10+) for pre-built gateway, connector, queue depth, and cluster HA panels.

## Cleanup

```bash
docker compose -f deploy/docker-compose.cluster.yml down -v
```

## Next Steps

- Learn the internals in [Active-Active Cluster HA Architecture](/architecture/active-active-ha/).
- Plan production sizing and alerts with the [Cluster HA Runbook](/guides/cluster-ha-runbook/).
- Deploy on AWS with [Deploying on AWS EC2](/guides/deploy-aws-ec2/).
