---
title: Active-Active Cluster HA & Fenced Leasing
description: Deep dive into smsg-rs's NATS JetStream + PostgreSQL active-active architecture, fenced KV SMSC bind leases, proactive self-fencing, automatic 8+0 to 4+4 rebalancing, and cross-node ESME return routing.
---

Traditional SMS gateways treat upstream SMPP client binds as a single-node stateful daemon—creating a Single Point of Failure (SPOF) because carriers reject simultaneous duplicate binds with **`ESME_RALYBND` (`0x05`)**.

`smsg-rs` solves this cleanly in `mode = "cluster"` by pairing **stateless active-active ingress nodes** with **fenced NATS JetStream KV slot leases** and **cross-node ESME return routing**.

---

## 1. Fenced SMSC Bind Leases (`ConnectorLeaseController`)

Every configured upstream SMPP connector with `binds = N` exposes `N` discrete slots (`0..N-1`) tracked in NATS JetStream KV buckets `SMSG_LEASES` and `SMSG_NODES`:

```mermaid
sequenceDiagram
    participant N1 as smsg-1<br/>(Owner)
    participant KV as NATS KV<br/>(SMSG_LEASES)
    participant N2 as smsg-2<br/>(Standby)
    participant SMSC as Upstream SMSC<br/>(max_binds=1)

    Note over N1,SMSC: Graceful rolling deploy (SIGTERM on smsg-1)
    N1->>SMSC: unbind (await unbind_resp)
    SMSC-->>N1: unbind_resp (ESME_ROK)
    N1->>KV: CAS delete<br/>lease(cid, 0)
    KV-->>N2: KV watch<br/>delete event
    N2->>KV: CAS create<br/>lease(cid, 0)
    N2->>SMSC: bind_transceiver
    SMSC-->>N2: bind_transceiver_resp<br/>(ESME_ROK)
    Note over N2,SMSC: Takeover ~13 ms<br/>ESME_RALYBND = 0
```

### Strict Unbind-Before-Release

During graceful shutdown (`SIGTERM`) or scale-out rebalancing, the relinquishing node **always sends SMPP `unbind` and awaits `unbind_resp` first**, and only then CAS-deletes its `SMSG_LEASES` key. A standby peer immediately observes the KV delete watch event and claims the slot—delivering **13 ms** single-bind rolling takeovers with **zero `ESME_RALYBND`** in the Docker chaos test suite (`crates/smsg-engine/tests/cluster_ha_and_chaos.rs`).

### Proactive Self-Fencing Under Network Partitions

What if a gateway node loses network connectivity to NATS while its TCP socket to the carrier SMSC stays alive?

`smsg-rs` enforces the strict timer invariant:

```text
lease_renew_secs (5s)  <  self_fence_secs (10s)  <  lease_ttl_secs (15s)
```

Every node records `last_renewed` for each owned lease. If NATS becomes unreachable and a lease goes unrenewed for `self_fence_secs`, the node **proactively unbinds all upstream SMSC connections locally** strictly before `lease_ttl_secs` expires in NATS KV. By the time a healthy peer sees the TTL expire and binds, the partitioned node has already disconnected—guaranteeing single-owner bind safety even under split-brain.

---

## 2. Automatic Dynamic Bind Rebalancing (`8+0 ↔ 4+4`)

Active nodes heartbeat into `SMSG_NODES` every `lease_renew_secs`. Each node computes its deterministic fair target share for an `N`-bind connector across `K` live nodes (`floor(N / K)` plus remainder sorted by `node_id`):

- **Node joins (`8+0 → 4+4`):** The existing node detects the new member in `SMSG_NODES`, unbinds its 4 surplus slots first, then releases those 4 KV leases so the joining node claims them automatically (measured at **936 ms**, `0` `ESME_RALYBND`, never exceeding 8 total binds).
- **Node leaves (`4+4 → 8+0`):** On graceful exit, the leaving node unbinds and releases its 4 slots; the surviving peer claims all 4 in **54 ms** (`0` `ESME_RALYBND`). On hard crash (`SIGKILL`), leases expire after `lease_ttl_secs` and peers claim them automatically.

---

## 3. Persistent JetStream Pull Egress & Fast Unleased NAKs

Each node maintains a dedicated egress NATS connection with lazy per-partition pull streams (`SMSG_MT`, `WorkQueue` retention, `smsg.mt.<cid>.<priority>`):

- **64-way sharded in-flight tracking** avoids single-map lock contention across worker cores.
- **JetStream stream safety caps (`v0.6.0`):** `SMSG_MT` (default `4 GiB` / `10M` msgs / `7 d`) and `SMSG_DLQ` (default `2 GiB` / `5M` msgs / `30 d`) enforce explicit `max_bytes`, `max_msgs`, and `max_age` guardrails (configurable under `[cluster]`) so a stalled carrier cannot exhaust broker disk.
- **Versioned `prost` wire envelopes:** Every JetStream message and KV record carries a 5-byte magic + version prefix (`SMMT\x01`, `SMMP\x01`, `SMDR\x01`, `SMPO\x01`, `SMDP\x02`, `SMMO\x01`) plus the `X-Smsg-Schema-Version: 1` header for safe mixed-version rolling upgrades.
- If a node pulls a message for a connector whose bind slot was just released to a peer, it immediately **NAKs** the JetStream message without waiting for ack-wait so the new slot owner delivers it right away.
- Under 3-node NATS JetStream R3 Raft (`stream_replicas = 3`), killing the JetStream meta-leader mid-burst maintains **99.996% delivery success** across 1.545M messages while preserving all 8 SMSC leases (`bench/RESULTS.md`).

---

## 4. Cross-Node ESME Return Routing (`SMSG_ESME_DELIVER`)

In an active-active cluster, an ESME client may be bound to **`smsg-1`**, while the upstream carrier delivers a `deliver_sm` receipt or MO message to **`smsg-2`** (whichever node holds that carrier's bind slot).

1. `smsg-2` resolves the target ESME username (for a DLR via `SMSG_DLR`, or for an MO via `mo_routes`).
2. If the target ESME is not bound locally on `smsg-2`, `ClusterEsmeRouter` publishes the receipt/MO envelope onto JetStream stream **`SMSG_ESME_DELIVER`**.
3. Whichever node currently owns an active RX/TRX session for that ESME consumes the envelope and pushes `deliver_sm` (or `data_sm`) over the ESME's live TCP/TLS socket—achieving **30/30 `DELIVRD` + 1/1 MO** even with 50% out-of-order cross-node receipts in the Docker chaos suite.

---

## 5. Sub-10ms Config Propagation, Zero-Lag Revocation & Advisory-Locked DDL

Admin API writes on *any* node commit atomically to PostgreSQL (`cluster_meta.version += 1`) and publish a lightweight notification on `smsg.cluster.config.changed`:

- Peer nodes reload from PostgreSQL and swap their `ArcSwap<GatewaySnapshot>` in **4–6 ms**.
- User bans / disables increment `auth_epoch` and invalidate peer `AuthCache` entries and live SMPP binds in **18 ms**.
- Revocable API key creations/revocations (`POST/DELETE /admin/api-keys`) propagate via the same `smsg.cluster.config.changed` channel.
- Startup and `smsg db migrate` SQL schema migrations acquire PostgreSQL session advisory lock `pg_advisory_lock(7382910451234567)` (always released on exit) so simultaneous Kubernetes pod rollouts never race DDL.

See the [Cluster HA Runbook](/guides/cluster-ha-runbook/) for sizing, Prometheus alerts, and rolling upgrade steps.
