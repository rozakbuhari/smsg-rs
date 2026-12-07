---
title: 60-Second Standalone Quickstart
description: Install smsg-rs v0.5.3 via static binary, Docker, or source, start a local mock carrier SMSC, send your first SMS across HTTP/REST/gRPC/SMPP, and explore the embedded Web Admin UI.
---

`smsg-rs` runs out of the box in **Standalone Mode** with zero external dependencies—no RabbitMQ, Redis, PostgreSQL, or Python required. It embeds a rotating `fjall` WAL (`SyncData` fsync enabled) and SQLite WAL config/ledger store inside a single static binary.

## 1. Install `smsg` and `smsgctl`

Choose the option that fits your environment:

### Option A: Static Binary (Linux amd64 / arm64, macOS)

Download a prebuilt archive from [GitHub Releases](https://github.com/rozakbuhari/smsg-rs/releases) and verify its SHA-256 checksum:

```bash
VERSION="v0.5.3"
ARCH=$(uname -m)
case "$ARCH" in
  aarch64|arm64) ASSET="linux-arm64-static" ;;
  x86_64)        ASSET="linux-amd64-static" ;;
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
smsg --version
```

### Option B: Docker (Multi-Arch `amd64` + `arm64`)

```bash
docker pull ghcr.io/rozakbuhari/smsg-rs:v0.5.3
```

### Option C: Build from Source

Requires Rust `1.100+` (Edition 2024). No external `protoc` or `cmake` is needed (`protox` and `ring` compile directly in Rust):

```bash
git clone https://github.com/rozakbuhari/smsg-rs.git
cd smsg-rs
cargo build --release -p smsg
# Binaries: ./target/release/smsg and ./target/release/smsgctl
```

---

## 2. Start a Local Mock Carrier SMSC

`smsg` includes a carrier-grade SMPP SMSC simulator in the same binary. Start it in one terminal with delivery receipts (`--dlr`) enabled:

```bash
smsg sim smsc --bind 127.0.0.1:2776 --latency-ms 5 --dlr
```

---

## 3. Create a Minimal Standalone Config & Run `smsg`

Create `smsg.local.toml` with a bootstrap group, user, upstream SMPP connector pointing at your local simulator, and a default MT route:

```toml
mode = "standalone"
data_dir = "./smsg-data"

[http]
legacy_bind = "127.0.0.1:1401"
rest_bind = "127.0.0.1:1402"

[smpp_server]
bind = "127.0.0.1:2775"
system_id = "smsg"

[grpc]
bind = "127.0.0.1:50051"

[admin]
bind = "127.0.0.1:8991"
insecure_dev_admin = false

[logging]
level = "info"
log_privacy = true

[[bootstrap.groups]]
gid = "default"
enabled = true

[[bootstrap.users]]
uid = "u1"
gid = "default"
username = "demo"
password = "change-me"

[[bootstrap.smpp_connectors]]
cid = "sim_carrier"
host = "127.0.0.1"
port = 2776
binds = 2
max_window = 256
username = "smppclient"
password = "password"

[[bootstrap.mt_routes]]
order = 0
kind = "default"
cid = "sim_carrier"
rate = 0.01
```

Validate the config and start the gateway:

```bash
export SMSG_ADMIN_TOKEN="$(openssl rand -hex 32)"
smsg config check -c smsg.local.toml
smsg run -c smsg.local.toml
```

:::tip[Verify Health]
In another terminal, confirm the gateway is alive and ready:
```bash
curl -fsS http://127.0.0.1:1401/ping     # smsg-rs/PONG
curl -fsS http://127.0.0.1:1401/readyz   # 200 OK
```
:::

---

## 4. Send Your First SMS

Every ingress surface traverses the exact same [9-step MT pipeline](/architecture/overview/). Try any of them:

### Legacy HTTP (`:1401`)

```bash
curl -G "http://127.0.0.1:1401/send" \
  --data-urlencode "username=demo" \
  --data-urlencode "password=change-me" \
  --data-urlencode "to=628123456789" \
  --data-urlencode "from=ACME" \
  --data-urlencode "content=Hello from smsg-rs"
# Success "01960f3c-..."
```

### Modern HTTP v2 (`:1402`)

```bash
curl -s -X POST http://127.0.0.1:1402/v2/messages \
  -H "Authorization: Bearer demo:change-me" \
  -H "Content-Type: application/json" \
  -d '{
    "to": "628123456789",
    "from": "ACME",
    "content": "Hello from HTTP v2",
    "tags": ["quickstart"]
  }'
```

### SMPP v3.4 / v5.0 (`:2775`)

```bash
smsg sim esme \
  --target 127.0.0.1:2775 \
  --system-id demo \
  --password change-me \
  --binds 2 --window 64 --duration-secs 5 --dlr
```

### gRPC v2 (`:50051`)

```bash
smsg sim grpc \
  --target http://127.0.0.1:50051 \
  --username demo --password change-me \
  --streams 4 --in-flight 32 --duration-secs 5
```

---

## 5. Open the Embedded Web UI & Run `smsgctl`

`smsg-rs` serves a zero-dependency, full-CRUD Admin Dashboard directly from the binary at **`http://127.0.0.1:8991/ui`**. Open it in your browser and paste your `SMSG_ADMIN_TOKEN` to inspect live connectors, users, routes, dry-run route tests, logs/analytics, and the DLQ.

Or manage the gateway from your terminal with `smsgctl`:

```bash
export SMSG_ADMIN_URL="http://127.0.0.1:8991"
smsgctl stats
smsgctl connectors list
smsgctl routes test --direction mt --username demo --to 628123456789 --content "hello"
smsgctl shell   # interactive jcli-style REPL
```

## Next Steps

- Scale out locally with the [Active-Active Cluster Tutorial](/getting-started/cluster-docker/).
- Coming from Jasmin? Follow the [Migrating from Jasmin Guide](/getting-started/migrating-from-jasmin/).
- Build advanced routing rules in the [Routing Cookbook](/guides/routing-cookbook/).
- Explore full [Configuration Reference](/reference/configuration/) and [API Reference](/reference/api-http-legacy/).
