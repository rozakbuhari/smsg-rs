---
title: Deploying on AWS EC2
description: Step-by-step production deployment guide for smsg-rs v0.6.0 on AWS EC2 in Standalone mode (single Graviton instance) and Multi-AZ Active-Active Cluster mode (NLB, 3-AZ NATS R3, RDS PostgreSQL 17).
---

This guide covers deploying **`smsg-rs` (`v0.6.0`)** on **AWS EC2** in two production topologies:

1. **Standalone Mode** — Single static binary on one EC2 instance using local `fjall` WAL + SQLite (zero external databases or brokers; ~**120k msg/s** sustained 0-backlog parity and up to **254k msg/s** durable WAL ingest burst on 8 vCPUs).
2. **Multi-AZ Active-Active Cluster** — Horizontally scalable cluster across 3 Availability Zones backed by **3-node NATS 2.11 JetStream R3** and **Amazon RDS PostgreSQL 17 Multi-AZ** behind an **AWS Network Load Balancer (NLB)**.

---

## 1. Instance Sizing & Carrier Networking

`smsg-rs` ships static binaries for **AWS Graviton (`arm64`)** and **x86_64 (`amd64`)**. Graviton (`c7g` / `c8g`) typically delivers 20–30% better price-performance.

| Role | Dev / < 5k msg/s | Mid (10k–50k msg/s) | High-RPS (100k+ msg/s) | Binary |
|---|---|---|---|---|
| **Standalone `smsg`** | `c7g.large` (2 vCPU) | `c7g.2xlarge` (8 vCPU) | `c7g.4xlarge` (16 vCPU) | `linux-arm64-static` |
| **Cluster `smsg` (×2+)** | `c7g.large` (2 vCPU) | `c7g.xlarge` (4 vCPU) | `c7g.2xlarge` (8 vCPU) | `linux-arm64-static` |
| **NATS R3 broker (×3)** | `c7g.large` + 50 GB `gp3` | `c7g.xlarge` + 100 GB `gp3` (6k IOPS) | `c7g.2xlarge` + 200 GB `gp3` (10k IOPS) | `nats-server` ARM64 |
| **RDS PostgreSQL 17 Multi-AZ** | `db.t4g.medium` | `db.m7g.large` | `db.m7g.xlarge` | Managed RDS (off hot path) |

:::tip[Static Egress IPs for Carrier Whitelisting]
Most upstream SMPP carriers whitelist source IPs strictly:
- **Standalone:** Attach an **Elastic IP (EIP)** directly to the EC2 instance (or route outbound through a NAT Gateway).
- **Cluster:** Place `smsg` instances in **private subnets** behind **NAT Gateways with fixed Elastic IPs** and whitelist those EIPs with every carrier.
:::

---

## Part 1 — Standalone Deployment (Single EC2 Instance)

### 1.1 Storage & Kernel Tuning

Launch Ubuntu 24.04 LTS (ARM64) with a 20 GB root volume and a dedicated **100 GB `gp3`** EBS volume (6,000 IOPS) for `/var/lib/smsg`, plus an IAM role with `AmazonSSMManagedInstanceCore`:

```bash
# Format & mount dedicated data volume (check device name via lsblk)
sudo mkfs.ext4 -L smsg-data /dev/nvme1n1
sudo mkdir -p /var/lib/smsg /var/log/smsg /etc/smsg
echo 'LABEL=smsg-data /var/lib/smsg ext4 defaults,noatime,nofail 0 2' | sudo tee -a /etc/fstab
sudo mount -a

# High-concurrency TCP & file-descriptor sysctls
sudo tee /etc/sysctl.d/99-smsg.conf >/dev/null <<'EOF'
fs.file-max = 2097152
net.core.somaxconn = 65535
net.core.netdev_max_backlog = 65535
net.ipv4.tcp_max_syn_backlog = 65535
net.ipv4.ip_local_port_range = 10240 65535
net.ipv4.tcp_tw_reuse = 1
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
EOF
sudo sysctl --system
```

### 1.2 Install `smsg` & `smsgctl` (`v0.6.0`)

```bash
VERSION="v0.6.0"
ARCH=$(uname -m)
[ "$ARCH" = "aarch64" ] && ASSET="linux-arm64-static" || ASSET="linux-amd64-static"
BASE_URL="https://github.com/rozakbuhari/smsg-rs/releases/download/${VERSION}"
TARBALL="smsg-${VERSION}-${ASSET}.tar.gz"

curl -fsSLO "${BASE_URL}/${TARBALL}"
curl -fsSLO "${BASE_URL}/SHA256SUMS.txt"
sha256sum -c SHA256SUMS.txt --ignore-missing

tar -xzf "${TARBALL}"
sudo install -m 0755 "smsg-${VERSION}-${ASSET}/smsg" /usr/local/bin/smsg
sudo install -m 0755 "smsg-${VERSION}-${ASSET}/smsgctl" /usr/local/bin/smsgctl
rm -rf "${TARBALL}" "smsg-${VERSION}-${ASSET}" SHA256SUMS.txt
```

### 1.3 System User, Secrets, Config & `systemd`

```bash
sudo useradd --system --home-dir /var/lib/smsg --shell /usr/sbin/nologin smsg
sudo chown -R smsg:smsg /var/lib/smsg /var/log/smsg

sudo tee /etc/smsg/smsg.env >/dev/null <<EOF
SMSG_ADMIN_TOKEN=$(openssl rand -hex 32)
SMSG_WEBHOOK_SIGNING_SECRET=$(openssl rand -hex 32)
SMSG_AUDIT_LOG_PATH=/var/log/smsg/audit.jsonl
RUST_LOG=info
EOF
sudo chown root:smsg /etc/smsg/smsg.env
sudo chmod 0640 /etc/smsg/smsg.env
```

Write `/etc/smsg/smsg.toml` (keeping `[admin].bind = "127.0.0.1:8991"`, `[security].allow_private_webhooks = false`, and `[logging].log_privacy = true`), validate with `smsg config check`, and enable `deploy/systemd/smsg.service`:

```bash
sudo -u smsg bash -c 'set -a; . /etc/smsg/smsg.env; set +a; /usr/local/bin/smsg config check -c /etc/smsg/smsg.toml'

sudo curl -fsSL \
  https://raw.githubusercontent.com/rozakbuhari/smsg-rs/main/deploy/systemd/smsg.service \
  -o /etc/systemd/system/smsg.service
sudo systemctl daemon-reload
sudo systemctl enable --now smsg
```

Access the embedded Web Admin UI safely over **AWS SSM Session Manager** without opening port `8991` or SSH:

```bash
aws ssm start-session \
  --target i-0123456789abcdef0 \
  --document-name AWS-StartPortForwardingSession \
  --parameters '{"portNumber":["8991"],"localPortNumber":["8991"]}'
# Open http://127.0.0.1:8991/ui
```

### 1.4 Standalone S3 Backups

Back up `/var/lib/smsg/config.db` online (`sqlite3 .backup`) plus a portable `smsg config export` JSON snapshot daily to S3 alongside EBS snapshots of `/var/lib/smsg`.

---

## Part 2 — Multi-AZ Active-Active Cluster on AWS EC2

```mermaid
flowchart TB
    Clients["Clients (HTTP / REST / gRPC / SMPP)"] --> NLB["AWS Network Load Balancer\n(:1401, :1402, :2775/:2776, :50051)"]

    subgraph VPC["AWS VPC (3 AZs — Private Subnets)"]
        NLB --> N1["smsg-1 (AZ-a)"]
        NLB --> N2["smsg-2 (AZ-b)"]
        NLB --> N3["smsg-3 (AZ-c, optional)"]

        subgraph NATS["3-Node NATS 2.11 JetStream R3"]
            J1["nats-1 (AZ-a)"] <--> J2["nats-2 (AZ-b)"]
            J2 <--> J3["nats-3 (AZ-c)"]
            J3 <--> J1
        end

        RDS[("RDS PostgreSQL 17 Multi-AZ\n(Config + Credit Leases)")]
        N1 & N2 & N3 --> NATS
        N1 & N2 & N3 --> RDS
    end

    N1 & N2 & N3 --> NAT["NAT Gateways (Static EIPs)"] --> SMSC["Upstream SMPP Carriers"]
```

### 2.1 Security Groups Matrix

| Security Group | Inbound Rules |
|---|---|
| `sg-smsg-nodes` | From NLB / client CIDRs → `1401`, `1402`, `2775`/`2776`, `50051`; from Prometheus SG → `1401` (or dedicated `metrics_bind`); from Bastion/VPN SG → `8991`. |
| `sg-nats-r3` | From `sg-smsg-nodes` → `4222`; from `sg-nats-r3` (self) → `6222`; from Prometheus SG → `8222`. |
| `sg-rds-pg` | From `sg-smsg-nodes` → `5432`. |

### 2.2 Amazon RDS PostgreSQL 17 (Multi-AZ)

Keep `rds.force_ssl = 1`. `smsg-rs` compiles `sqlx` with `tls-rustls-ring-native-roots`, supporting both `?sslmode=require` and full AWS CA verification:

```bash
sudo curl -fsSL https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem \
  -o /etc/smsg/rds-global-bundle.pem
```

Create the `smsg` role and database (`smsg` creates all tables—including `settled_bills` with automatic 7-day pruning—idempotently on startup):

```sql
CREATE ROLE smsg WITH LOGIN PASSWORD 'REPLACE_WITH_STRONG_PASSWORD';
CREATE DATABASE smsg OWNER smsg;
```

### 2.3 3-Node NATS 2.11 JetStream R3 Brokers

Launch `nats-1`, `nats-2`, `nats-3` across 3 AZs with dedicated `gp3` EBS volumes at `/var/lib/nats`, Route 53 private DNS (`nats-{1,2,3}.internal`), cluster route mesh on `:6222`, and NATS authentication + TLS. Verify Raft quorum with:

```bash
curl -fsS http://nats-1.internal:8222/jsz | jq '{server_id: .server_id, meta: .meta_cluster}'
```

### 2.4 Active-Active `smsg` Cluster Nodes

On each `smsg` node, set a unique `SMSG_NODE_ID` plus shared `SMSG_POSTGRES_URL`, `SMSG_ADMIN_TOKEN`, `SMSG_NATS_TOKEN` (or `nats_creds_path`), and `SMSG_WEBHOOK_SIGNING_SECRET` in `/etc/smsg/smsg.env`. Use identical `/etc/smsg/smsg.toml` with `mode = "cluster"`, `stream_replicas = 3`, `lease_ttl_secs = 15`, `lease_renew_secs = 5`, `self_fence_secs = 10.0`.

### 2.5 AWS Network Load Balancer (NLB)

Configure 4 Target Groups with Cross-Zone Load Balancing enabled and **HTTP `GET /ping` on port `1401`** as the health check for all 4 target groups (avoiding spurious unauthenticated TCP churn on `:2775` and `:50051`):

| Listener | Target Group Port | Notes |
|---|---:|---|
| `443` / `1401` | `1401` | Legacy HTTP API (block `/metrics` externally or isolate via `metrics_bind`) |
| `8443` / `1402` | `1402` | REST `/secure/*` & HTTP/2 `/v2/messages` |
| `50051` | `50051` | gRPC v2 (`StreamSubmit`) |
| `2775` / `2776` | `2775` / `2776` | Keep **NLB client IP preservation** enabled so `smpps.ip_allowlist` sees real ESME IPs (SMPP PROXY protocol v2 is planned for `v0.7.0`). NLB 350 s idle timeout pairs cleanly with `enquire_link_interval_secs = 30`. |

### 2.6 Zero-Downtime Rolling Upgrades

1. Deregister `smsg-1` from NLB target groups and wait ~30 s for connection draining.
2. `sudo systemctl stop smsg` — `smsg-1` unbinds its leased SMSC slots first, then releases KV leases (`smsg-2` takes over in ~13 ms with `0` `ESME_RALYBND`).
3. Install the new SHA256-verified `smsg` + `smsgctl` binaries and run `smsg config check`.
4. `sudo systemctl start smsg`, verify `/readyz` and `smsgctl cluster` rebalancing, re-register with NLB, then repeat on `smsg-2`.

For Prometheus alerts, DR backups, and DLQ operations, see the [Cluster HA Runbook](/guides/cluster-ha-runbook/).
