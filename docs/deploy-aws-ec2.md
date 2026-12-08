# Deploying `smsg-rs` on AWS EC2 (Standalone & Active-Active Cluster)

This guide covers production deployment of **`smsg-rs`** on **AWS EC2** in two topologies:

1. **[Standalone Mode](#part-1--standalone-deployment-single-ec2-instance)** — Single static binary on one EC2 instance using local `fjall` WAL + SQLite (zero external databases or brokers; **~120k msg/s** sustained 0-backlog parity and up to **254k msg/s** durable WAL ingest burst on 8 vCPU).
2. **[Active-Active Cluster Mode](#part-2--active-active-multi-az-cluster-on-aws-ec2)** — Multi-AZ horizontally scalable cluster backed by a **3-node NATS JetStream R3** cluster and **Amazon RDS PostgreSQL Multi-AZ** behind an **AWS Network Load Balancer (NLB)** (zero single point of failure, zero-`ESME_RALYBND` rolling deploys, automatic bind rebalancing).

---

## Sizing & AWS Architecture Recommendations

### Instance Type Selection

`smsg-rs` publishes native static binaries for both **AWS Graviton (`arm64`)** and **x86_64 (`amd64`)**. Graviton (`c7g` / `c8g`) typically delivers **20–30% better price-performance** for `smsg-rs` and NATS.

| Role | Dev / Low Traffic (< 5k msg/s) | Production Mid (10k–50k msg/s) | High-RPS Carrier (100k+ msg/s) | Binary Asset |
|---|---|---|---|---|
| **Standalone `smsg`** | `c7g.large` (2 vCPU, 4 GiB) | `c7g.2xlarge` (8 vCPU, 16 GiB) | `c7g.4xlarge` (16 vCPU, 32 GiB) | `linux-arm64-static` (or `linux-amd64-static` on `c7i`) |
| **Cluster `smsg` node (×2+)** | `c7g.large` (2 vCPU, 4 GiB) | `c7g.xlarge` (4 vCPU, 8 GiB) | `c7g.2xlarge` (8 vCPU, 16 GiB) | `linux-arm64-static` |
| **Cluster NATS R3 node (×3)** | `c7g.large` + `gp3` 50 GB (3k IOPS) | `c7g.xlarge` + `gp3` 100 GB (6k IOPS) | `c7g.2xlarge` + `gp3` 200 GB (10k IOPS) | Official `nats-server` ARM64 |
| **RDS PostgreSQL 17 (Multi-AZ)** | `db.t4g.medium` | `db.m7g.large` | `db.m7g.xlarge` | Managed RDS (off hot path!) |

> **Why RDS can stay modest:** In cluster mode, `smsg-rs` leases credit chunks locally (`AtomicI64`) and caches compiled routing snapshots in memory (`ArcSwap`). PostgreSQL sits at **< 1% CPU** even at 50k–235k msg/s. Put your IOPS budget into **EBS `gp3`** on the standalone node (for `fjall` `SyncData`) or on the **3 NATS R3 nodes** (for JetStream Raft FileStore).

### Critical Carrier Networking Note: Static Egress IPs

Most upstream SMPP SMSC carriers enforce **strict IP whitelisting** on bind connections:
- **Standalone:** Attach an **Elastic IP (EIP)** directly to the EC2 instance (or route through a NAT Gateway with a fixed EIP).
- **Cluster:** Place `smsg` nodes in **private subnets** behind **NAT Gateways with Elastic IPs** (1 per AZ, or a shared egress VPC) and whitelist those EIPs with your upstream carriers.

---

## Part 1 — Standalone Deployment (Single EC2 Instance)

### 1.1 Launch & Storage Preparation

1. Launch an **Ubuntu 24.04 LTS** (ARM64 for Graviton `c7g.*`, or x86_64 for `c7i.*`) EC2 instance with:
   - Root volume: 20 GB `gp3`
   - Dedicated data volume: e.g. **100 GB `gp3`** (6,000 IOPS, 400 MB/s throughput for high-RPS `SyncData` WAL) attached as `/dev/nvme1n1`
   - An **Elastic IP** for stable client & carrier connectivity
   - IAM instance profile with `AmazonSSMManagedInstanceCore` (for keyless Session Manager access and Admin UI port forwarding) and optional S3 write access for SQLite backups.

2. Format and mount the dedicated data volume at `/var/lib/smsg`:

```bash
# Verify the attached EBS device name first (lsblk)
sudo mkfs.ext4 -L smsg-data /dev/nvme1n1
sudo mkdir -p /var/lib/smsg /var/log/smsg /etc/smsg
echo 'LABEL=smsg-data /var/lib/smsg ext4 defaults,noatime,nofail 0 2' | sudo tee -a /etc/fstab
sudo mount -a
```

### 1.2 Security Group Rules (Standalone)

| Direction | Port | Protocol | Source / Destination | Purpose |
|---|---:|---|---|---|
| Inbound | `1401` | TCP | Client CIDRs / ALB | Legacy HTTP API (`/send`, `/rate`, `/balance`, `/ping`) |
| Inbound | `1402` | TCP | Client CIDRs / ALB | REST (`/secure/*`) & HTTP/2 `/v2/messages` |
| Inbound | `2775` / `2776` | TCP | ESME client CIDRs | SMPP v3.4/v5.0 Server (prefer TLS `:2776`) |
| Inbound | `50051` | TCP | Internal / client VPC | gRPC v2 API |
| Inbound | `8991` | TCP | **DO NOT EXPOSE PUBLICLY** | Admin REST API & Web UI (`/ui`) — keep bound to `127.0.0.1:8991` and access via SSM port-forwarding or VPN |
| Outbound | Carrier ports | TCP | Upstream SMSC IPs | Outbound SMPP client binds |
| Outbound | `443` / `80` | TCP | Webhook targets | Outbound DLR, MO, and interceptor webhooks |

### 1.3 OS & Kernel Tuning

Apply high-concurrency TCP and file-descriptor settings:

```bash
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

### 1.4 Install `smsg` & `smsgctl` Static Binaries

```bash
VERSION="v0.6.0"
ARCH=$(uname -m)
case "$ARCH" in
  aarch64) ASSET="linux-arm64-static" ;;
  x86_64)  ASSET="linux-amd64-static" ;;
  *) echo "Unsupported arch: $ARCH" >&2; exit 1 ;;
esac

BASE_URL="https://github.com/rozakbuhari/smsg-rs/releases/download/${VERSION}"
TARBALL="smsg-${VERSION}-${ASSET}.tar.gz"

curl -fsSLO "${BASE_URL}/${TARBALL}"
curl -fsSLO "${BASE_URL}/SHA256SUMS.txt"
sha256sum -c SHA256SUMS.txt --ignore-missing

tar -xzf "${TARBALL}"
sudo install -m 0755 "smsg-${VERSION}-${ASSET}/smsg" /usr/local/bin/smsg
sudo install -m 0755 "smsg-${VERSION}-${ASSET}/smsgctl" /usr/local/bin/smsgctl
rm -rf "${TARBALL}" "smsg-${VERSION}-${ASSET}" SHA256SUMS.txt

smsg --version
smsgctl --version
```

### 1.5 Create System User, Config & Secrets

```bash
sudo useradd --system --home-dir /var/lib/smsg --shell /usr/sbin/nologin smsg
sudo chown -R smsg:smsg /var/lib/smsg /var/log/smsg

# Generate strong random tokens
ADMIN_TOKEN=$(openssl rand -hex 32)
WEBHOOK_SECRET=$(openssl rand -hex 32)

sudo tee /etc/smsg/smsg.env >/dev/null <<EOF
SMSG_ADMIN_TOKEN=${ADMIN_TOKEN}
SMSG_WEBHOOK_SIGNING_SECRET=${WEBHOOK_SECRET}
SMSG_AUDIT_LOG_PATH=/var/log/smsg/audit.jsonl
RUST_LOG=info
EOF
sudo chown root:smsg /etc/smsg/smsg.env
sudo chmod 0640 /etc/smsg/smsg.env
```

Create `/etc/smsg/smsg.toml`:

```toml
mode = "standalone"
data_dir = "/var/lib/smsg"

[http]
legacy_bind = "0.0.0.0:1401"
rest_bind = "0.0.0.0:1402"

[smpp_server]
bind = "0.0.0.0:2775"
# Enable TLS 1.2/1.3 for external ESMEs (hot-reloads via file-mtime watching, SIGHUP, or POST /admin/tls/reload):
# tls_bind = "0.0.0.0:2776"
# tls_cert_path = "/etc/smsg/tls/fullchain.pem"
# tls_key_path = "/etc/smsg/tls/privkey.pem"
system_id = "smsg-prod"
bind_timeout_secs = 30
enquire_link_interval_secs = 30
inactivity_timeout_secs = 300
response_timeout_secs = 60
pdu_read_timeout_secs = 10
max_unauthenticated_conns = 512

[grpc]
bind = "0.0.0.0:50051"

[admin]
# Bind to loopback only; access via SSH/SSM tunnel or private VPC CIDR.
bind = "127.0.0.1:8991"
insecure_dev_admin = false

[security]
allow_private_webhooks = false
allowed_webhook_cidrs = []

[compat]
jasmin_rest_quirks = true
long_content_max_parts = 5
long_content_split = "sar"
dlr_pdu_mode = "deliver_sm"
billing_http = true
billing_smpps = true

[logging]
level = "info"
json = true
log_privacy = true

# Optional: export distributed traces to an OpenTelemetry collector (ADOT / Tempo / Jaeger)
# [telemetry]
# otlp_endpoint = "http://127.0.0.1:4318/v1/traces"
# service_name = "smsg-standalone"
# sample_ratio = 0.1
```

Validate configuration before starting:

```bash
sudo -u smsg bash -c 'set -a; . /etc/smsg/smsg.env; set +a; /usr/local/bin/smsg config check -c /etc/smsg/smsg.toml'
```

### 1.6 Install & Start the `systemd` Service

Download or copy [`deploy/systemd/smsg.service`](../deploy/systemd/smsg.service):

```bash
sudo curl -fsSL \
  https://raw.githubusercontent.com/rozakbuhari/smsg-rs/main/deploy/systemd/smsg.service \
  -o /etc/systemd/system/smsg.service

sudo systemctl daemon-reload
sudo systemctl enable --now smsg
sudo systemctl status smsg --no-pager
```

### 1.7 Verify Standalone Health & Access Web Admin UI Safely

```bash
# On the EC2 host
curl -fsS http://127.0.0.1:1401/ping
# Expected: smsg-rs/PONG

# Inspect live stats via smsgctl
sudo sh -c '. /etc/smsg/smsg.env && SMSG_ADMIN_TOKEN="$SMSG_ADMIN_TOKEN" /usr/local/bin/smsgctl stats'
```

Open the embedded **Web Admin Dashboard** securely from your laptop without exposing port `8991` to the internet:

```bash
# Via AWS SSM Session Manager (zero public SSH needed)
aws ssm start-session \
  --target i-0123456789abcdef0 \
  --document-name AWS-StartPortForwardingSession \
  --parameters '{"portNumber":["8991"],"localPortNumber":["8991"]}'

# Then open http://127.0.0.1:8991/ui in your browser and paste SMSG_ADMIN_TOKEN
```

### 1.8 Standalone Backups to S3

In standalone mode, both the control plane and the billing ledger live in `/var/lib/smsg/config.db` (SQLite WAL mode), while in-flight messages and DLQ records live in `/var/lib/smsg/wal/` (`fjall`). Back up `config.db` online (consistent snapshot) and export a portable declarative JSON snapshot via a daily systemd timer or cron job, alongside scheduled EBS snapshots of `/var/lib/smsg`:

```bash
# Safe online SQLite backup + declarative JSON snapshot
DATE=$(date +%F)
sqlite3 /var/lib/smsg/config.db ".backup '/tmp/config-${DATE}.db'"
bash -c "set -a; . /etc/smsg/smsg.env; set +a; /usr/local/bin/smsg config export -c /etc/smsg/smsg.toml -o '/tmp/smsg-snapshot-${DATE}.json'"
aws s3 cp "/tmp/config-${DATE}.db" s3://my-smsg-backups/standalone/
aws s3 cp "/tmp/smsg-snapshot-${DATE}.json" s3://my-smsg-backups/standalone/
rm -f "/tmp/config-${DATE}.db" "/tmp/smsg-snapshot-${DATE}.json"
```

---

## Part 2 — Active-Active Multi-AZ Cluster on AWS EC2

For zero-downtime upgrades, horizontal throughput scaling, and single-AZ failure tolerance, deploy **`smsg-rs`** in `mode = "cluster"` across **3 Availability Zones**.

### 2.1 Reference Multi-AZ Topology

```mermaid
flowchart TB
    Clients["Clients (HTTP / REST / gRPC / SMPP)"] --> NLB["AWS Network Load Balancer\n(:1401, :1402, :2775/:2776, :50051)"]

    subgraph VPC["AWS VPC (3 Availability Zones — Private Subnets)"]
        NLB --> N1["smsg-1 (AZ-a)\nStatic Binary / Container"]
        NLB --> N2["smsg-2 (AZ-b)\nStatic Binary / Container"]
        NLB --> N3["smsg-3 (AZ-c, optional)"]

        subgraph NATS["3-Node NATS 2.11 JetStream R3 Cluster"]
            J1["nats-1 (AZ-a)\ngp3 /data"]
            J2["nats-2 (AZ-b)\ngp3 /data"]
            J3["nats-3 (AZ-c)\ngp3 /data"]
            J1 <--> J2
            J2 <--> J3
            J3 <--> J1
        end

        RDS[("Amazon RDS PostgreSQL 17\nMulti-AZ (Config + Credit Leases)")]

        N1 --> NATS
        N2 --> NATS
        N3 --> NATS
        N1 --> RDS
        N2 --> RDS
        N3 --> RDS
    end

    N1 --> NAT["NAT Gateways (Elastic IPs\nwhitelisted by carriers)"]
    N2 --> NAT
    N3 --> NAT
    NAT --> SMSC["Upstream SMPP Carriers"]
    NAT --> WH["Client DLR / MO Webhooks\n(HMAC-SHA256 Signed)"]
```

> **Measured Performance (3-Node NATS R3 + 2 `smsg` nodes, `stream_replicas = 3`):** **53,985 msg/s** simultaneous ingress + egress (100% parity, 0 errors, p99 24.1 ms, 48–123 MiB RSS/node), and **99.996% success** across a hard kill of the JetStream meta-leader with automatic Raft failover and all SMSC slot leases preserved. See [bench/RESULTS.md](../bench/RESULTS.md#9-3-node-nats-jetstream-r3-raft-cluster-benchmark--live-broker-failover-v020).

### 2.2 VPC & Security Groups Matrix

Create four dedicated Security Groups:

| Security Group | Inbound Rules |
|---|---|
| **`sg-smsg-nlb`** | Client CIDRs → `1401`, `1402`, `2775`/`2776`, `50051` (NLB passes client IPs directly if client IP preservation is enabled; allow client CIDRs + VPC CIDR on `sg-smsg-nodes`). |
| **`sg-smsg-nodes`** | From NLB / client CIDRs → `1401`, `1402`, `2775`/`2776`, `50051`; from Prometheus SG → `1401` (`/metrics`); from Bastion/VPN SG → `8991` (Admin/UI). |
| **`sg-nats-r3`** | From `sg-smsg-nodes` → `4222` (client); from `sg-nats-r3` (self) → `6222` (cluster routes); from Prometheus SG → `8222` (monitoring). |
| **`sg-rds-pg`** | From `sg-smsg-nodes` → `5432` (PostgreSQL). |

### 2.3 Step 1 — Provision Amazon RDS PostgreSQL 17 (Multi-AZ)

1. Create an **Amazon RDS PostgreSQL 17** Multi-AZ DB instance in private subnets attached to `sg-rds-pg`:
   - Enable encryption at rest (KMS), automated backups (7–35 days), and Performance Insights.
   - Keep TLS enforced (`rds.force_ssl = 1`, the default on RDS PostgreSQL 17). `smsg-rs` (`v0.2.1+` / `main`) compiles `sqlx` with `tls-rustls-ring-native-roots`, supporting both `?sslmode=require` (encrypted transport out of the box) and `?sslmode=verify-full&sslrootcert=/etc/smsg/rds-global-bundle.pem` (full AWS RDS CA + hostname verification).
   - *(Optional, recommended for `verify-full`)* Download the AWS RDS global CA bundle on each `smsg` node:
     ```bash
     sudo curl -fsSL https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem \
       -o /etc/smsg/rds-global-bundle.pem
     ```
2. Create the `smsg` database and dedicated application role:

```sql
CREATE ROLE smsg WITH LOGIN PASSWORD 'REPLACE_WITH_STRONG_PASSWORD';
CREATE DATABASE smsg OWNER smsg;
```

> `smsg-rs` automatically creates its PostgreSQL tables (`groups`, `users`, `smpp_connectors`, `http_connectors`, `filters`, `mt_routes`, `mo_routes`, `mt_interceptors`, `mo_interceptors`, `cluster_meta`, `user_quotas`, `credit_leases`, `settled_bills` with 7-day automatic pruning, and optional `submit_log` when `[cdr].store_enabled = true`) idempotently on startup.

### 2.4 Step 2 — Deploy the 3-Node NATS 2.11 JetStream R3 Cluster

Launch **3 EC2 instances** (`nats-1` in AZ-a, `nats-2` in AZ-b, `nats-3` in AZ-c), each with a dedicated `gp3` EBS volume mounted at `/var/lib/nats` (e.g. 100 GB, 6,000 IOPS, 400 MB/s) and private DNS names (`nats-1.internal`, `nats-2.internal`, `nats-3.internal` via Route 53 Private Hosted Zone).

Install `nats-server` 2.11+ on each broker:

```bash
NATS_VER="v2.11.1"
ARCH=$(uname -m)
[ "$ARCH" = "aarch64" ] && NATS_ARCH="arm64" || NATS_ARCH="amd64"
curl -fsSLO "https://github.com/nats-io/nats-server/releases/download/${NATS_VER}/nats-server-${NATS_VER}-linux-${NATS_ARCH}.tar.gz"
tar -xzf "nats-server-${NATS_VER}-linux-${NATS_ARCH}.tar.gz"
sudo install -m 0755 "nats-server-${NATS_VER}-linux-${NATS_ARCH}/nats-server" /usr/local/bin/nats-server
sudo useradd --system --home-dir /var/lib/nats --shell /usr/sbin/nologin nats
sudo mkdir -p /etc/nats /var/lib/nats
sudo chown -R nats:nats /var/lib/nats
```

Create `/etc/nats/nats-server.conf` on each node (adjust `server_name` to `nats-1`, `nats-2`, `nats-3`):

```hcl
server_name: "nats-1"
listen: 0.0.0.0:4222
http: 0.0.0.0:8222

jetstream {
  store_dir: "/var/lib/nats"
  max_mem: 4G
  max_file: 80G
}

cluster {
  name: "smsg-nats"
  listen: 0.0.0.0:6222
  routes: [
    "nats-route://nats-1.internal:6222"
    "nats-route://nats-2.internal:6222"
    "nats-route://nats-3.internal:6222"
  ]
}
```

Create `/etc/systemd/system/nats-server.service` and start all 3 nodes:

```ini
[Unit]
Description=NATS JetStream Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=nats
Group=nats
ExecStart=/usr/local/bin/nats-server -c /etc/nats/nats-server.conf
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=3s
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
```

Verify Raft quorum across all 3 brokers (`cluster_size: 3`, non-empty `leader`):

```bash
curl -fsS http://nats-1.internal:8222/jsz | jq '{server_id: .server_id, meta: .meta_cluster}'
```

### 2.5 Step 3 — Deploy Active-Active `smsg` EC2 Nodes (`smsg-1`, `smsg-2`, ...)

On each `smsg` EC2 node (spread across AZs):
1. Apply the kernel sysctl tuning from [Section 1.3](#13-os--kernel-tuning).
2. Install `smsg` and `smsgctl` from [Section 1.4](#14-install-smsg--smsgctl-static-binaries) (or run `ghcr.io/rozakbuhari/smsg-rs:v0.6.0` under Docker/systemd).
3. Create the `smsg` system user and directories required by `smsg.service`:
   ```bash
   sudo mkdir -p /var/lib/smsg /var/log/smsg /etc/smsg
   sudo useradd --system --home-dir /var/lib/smsg --shell /usr/sbin/nologin smsg
   sudo chown -R smsg:smsg /var/lib/smsg /var/log/smsg
   ```
4. Create `/etc/smsg/smsg.env` with **unique `SMSG_NODE_ID`** per instance (e.g. EC2 instance ID or hostname) and shared secrets (ideally fetched from AWS Secrets Manager or SSM Parameter Store in user-data):

```bash
# On smsg-1 (set smsg-2 on node 2, or use IMDSv2 instance-id)
sudo tee /etc/smsg/smsg.env >/dev/null <<'EOF'
SMSG_NODE_ID=smsg-1
# Use sslmode=require (encrypted) or sslmode=verify-full&sslrootcert=/etc/smsg/rds-global-bundle.pem (CA + hostname verified)
SMSG_POSTGRES_URL=postgres://smsg:REPLACE_WITH_STRONG_PASSWORD@smsg-prod.xxxx.ap-southeast-1.rds.amazonaws.com:5432/smsg?sslmode=verify-full&sslrootcert=/etc/smsg/rds-global-bundle.pem
SMSG_ADMIN_TOKEN=REPLACE_WITH_SHARED_64_HEX_TOKEN
SMSG_WEBHOOK_SIGNING_SECRET=REPLACE_WITH_SHARED_HMAC_SECRET
SMSG_AUDIT_LOG_PATH=/var/log/smsg/audit.jsonl
# Optional OTLP trace export:
# OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector.internal:4318/v1/traces
# OTEL_SERVICE_NAME=smsg-prod
RUST_LOG=info
EOF
sudo chown root:smsg /etc/smsg/smsg.env
sudo chmod 0640 /etc/smsg/smsg.env
```

Create identical `/etc/smsg/smsg.toml` on every cluster node:

```toml
mode = "cluster"
data_dir = "/var/lib/smsg"

[http]
legacy_bind = "0.0.0.0:1401"
rest_bind = "0.0.0.0:1402"

[smpp_server]
bind = "0.0.0.0:2775"
# tls_bind = "0.0.0.0:2776"
# tls_cert_path = "/etc/smsg/tls/fullchain.pem"
# tls_key_path = "/etc/smsg/tls/privkey.pem"
system_id = "smsg-prod"
bind_timeout_secs = 30
enquire_link_interval_secs = 30
inactivity_timeout_secs = 300
response_timeout_secs = 60
pdu_read_timeout_secs = 10
max_unauthenticated_conns = 512

[grpc]
bind = "0.0.0.0:50051"

[admin]
# Keep private to VPC / loopback; never attach 8991 to a public load balancer.
bind = "127.0.0.1:8991"
insecure_dev_admin = false

[cluster]
# node_id and postgres_url are injected from /etc/smsg/smsg.env
nats_urls = [
    "nats://nats-1.internal:4222",
    "nats://nats-2.internal:4222",
    "nats://nats-3.internal:4222",
]
postgres_url = ""
stream_replicas = 3
lease_ttl_secs = 15
lease_renew_secs = 5
self_fence_secs = 10.0
credit_lease_chunk = 100.0
credit_lease_ttl_secs = 60

[security]
allow_private_webhooks = false
allowed_webhook_cidrs = []

[compat]
jasmin_rest_quirks = true
long_content_max_parts = 5
long_content_split = "sar"
dlr_pdu_mode = "deliver_sm"
billing_http = true
billing_smpps = true

[logging]
level = "info"
json = true
log_privacy = true

[telemetry]
service_name = "smsg-prod"
sample_ratio = 0.1
```

Install `deploy/systemd/smsg.service` and start `smsg` on all cluster nodes, then verify cluster membership and balanced bind slot leasing:

```bash
# On smsg-1 (or via SSM tunnel)
smsgctl cluster
smsgctl stats
```

Expect `mode: cluster` and multi-bind SMSCs evenly split across live nodes (e.g., an 8-bind carrier splits `4 + 4` across 2 nodes automatically; a single-bind carrier is leased by exactly 1 node with zero `ESME_RALYBND`).

### 2.6 Step 4 — Configure AWS Network Load Balancer (NLB)

Create an **AWS Network Load Balancer** spanning the same Availability Zones (internet-facing or internal depending on your clients) with these Target Groups:

| Listener Port | Protocol | Target Group Port | Health Check | Notes |
|---:|---|---:|---|---|
| `443` (or `1401`) | TLS (ACM cert) or TCP | `1401` | HTTP `GET /ping` on `:1401` (200 OK, interval `10s`, healthy `2`, unhealthy `2`) | Legacy HTTP API |
| `8443` (or `1402`) | TLS (ACM cert) or TCP | `1402` | HTTP `GET /ping` on `:1401` | REST `/secure/*` & `/v2/messages` |
| `50051` | TLS (ALPN `h2`) or TCP | `50051` | HTTP `GET /ping` on `:1401` | gRPC v2 streaming (`StreamSubmit`) |
| `2775` / `2776` | TCP (or TLS passthrough to `:2776`) | `2775` / `2776` | HTTP `GET /ping` on `:1401` | Persistent SMPP ESME TCP connections (keep NLB **client IP preservation** enabled so `smpps.ip_allowlist` sees real ESME IPs—SMPP PROXY protocol v2 is planned for `v0.7.0`; NLB default idle timeout 350s matches `inactivity_timeout_secs = 300` + `enquire_link_interval_secs = 30`) |

> **Tip:** Using **HTTP `GET /ping` on port `1401`** as the health check for all 4 target groups avoids generating spurious unauthenticated TCP connection churn on the SMPP server (`:2775`) and gRPC (`:50051`) ports.

Enable **Cross-Zone Load Balancing** on the NLB so traffic stays balanced even if one AZ has fewer healthy nodes during a rolling upgrade.

### 2.7 Zero-Downtime Rolling Upgrades on EC2

Because `smsg-rs` unbinds leased SMSC slots **before** deleting their KV lease keys on `SIGTERM`, you can upgrade nodes one at a time with **zero `ESME_RALYBND`** and **~13 ms single-bind takeover**:

1. Deregister `smsg-1` from all NLB target groups and wait for NLB connection draining (~30 s).
2. Stop `smsg-1`:
   ```bash
   sudo systemctl stop smsg
   ```
   Watch `smsgctl cluster` on `smsg-2` — `smsg-2` immediately takes over `smsg-1`'s bind slots (and returns unspent credit leases cleanly).
3. Install the new `smsg` + `smsgctl` binary version (`SHA256SUMS.txt`-verified) on `smsg-1` and run `smsg config check -c /etc/smsg/smsg.toml`.
4. Start `smsg-1` (`sudo systemctl start smsg`), verify `curl -fsS http://127.0.0.1:1401/ping` returns `smsg-rs/PONG` and multi-bind slots rebalance evenly (`smsgctl cluster`).
5. Re-register `smsg-1` with the NLB target groups, wait for Healthy, then repeat on `smsg-2`.

> For immutable ASG deployments, bake `smsg` + `smsgctl` + `smsg.service` into an AMI with Packer and use an **ASG Instance Refresh** with `MinHealthyPercentage = 50` and a 60 s warmup.

---

## Observability, Compliance & Operations on AWS

- **Prometheus & Grafana:** Scrape `http://<smsg-node>:1401/metrics` from Prometheus (or Amazon Managed Service for Prometheus via ADOT) and import [`deploy/grafana/smsg-overview.json`](../deploy/grafana/smsg-overview.json).
- **Distributed Tracing (OTLP):** Set `OTEL_EXPORTER_OTLP_ENDPOINT` to an ADOT Collector (`http://127.0.0.1:4318/v1/traces`) to trace SMS lifecycles end-to-end across HTTP/SMPP/gRPC → JetStream → SMSC → DLR webhooks into AWS X-Ray, Tempo, or Jaeger.
- **Audit Trail & Compliance:** Ship `/var/log/smsg/audit.jsonl` (and `journalctl -u smsg -o cat` JSON logs) via the CloudWatch Agent or Fluent Bit to CloudWatch Logs / S3 Object Lock. Inspect recent control-plane mutations anytime with `smsgctl audit`.
- **Webhook HMAC Verification:** Receivers of DLR/MO/interceptor callbacks verify `X-Smsg-Signature` (`sha256=<hex>`) over `"{X-Smsg-Timestamp}.{raw_body_or_query}"` using `SMSG_WEBHOOK_SIGNING_SECRET`.
- **Dead-Letter Queue (DLQ) Operations:** Inspect and replay failed messages across the entire cluster via `smsgctl dlq list`, `smsgctl dlq replay <id>`, or the embedded Web Admin UI (`:8991/ui`).

---

## Production Pre-Flight Checklist

- [ ] `SMSG_ADMIN_TOKEN` is a high-entropy random secret (`chmod 640 /etc/smsg/smsg.env`), and `:8991` is **never** exposed publicly.
- [ ] `[security].allow_private_webhooks = false` (SSRF protection active) and `SMSG_WEBHOOK_SIGNING_SECRET` is set for webhook callbacks.
- [ ] `[logging].log_privacy = true` (message bodies redacted in logs) and `SMSG_AUDIT_LOG_PATH` is configured.
- [ ] Carrier egress Elastic IPs are whitelisted with all upstream SMPP SMSCs.
- [ ] Dedicated `gp3` EBS volumes are mounted with `noatime` on standalone `/var/lib/smsg` or on all 3 NATS R3 `/var/lib/nats` brokers.
- [ ] NLB health checks target `GET :1401/ping` on all target groups, and `smsgctl cluster` confirms balanced bind slots across nodes.
- [ ] Automated backups are tested: S3 SQLite/JSON snapshots (standalone) or RDS automated backups + `smsg config export` (cluster).

For deeper HA internals, alert thresholds, and disaster-recovery procedures, see [Cluster & HA Operations Runbook](cluster-ha-runbook.md).
