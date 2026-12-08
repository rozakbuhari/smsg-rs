---
title: CLI & smsgctl Reference
description: Complete command reference for the smsg server binary, smsgctl remote admin CLI, interactive smsgctl shell REPL, config check/export/apply, Jasmin migration, and built-in smsg sim load generators.
---

`smsg-rs` ships two binaries (both included in release tarballs and container images):

1. **`smsg`** — Gateway server, config tools, Jasmin migrator, password hasher, simulators, and embedded `smsg ctl` alias.
2. **`smsgctl`** — Ergonomic remote administration CLI and interactive `jcli`-style REPL talking to the [Admin REST API (:8991)](/reference/api-admin/).

---

## 1. `smsg` Subcommands

### `smsg run`

Start the SMS gateway server using a TOML configuration file:

```bash
SMSG_ADMIN_TOKEN="..." smsg run -c /etc/smsg/smsg.toml
```

### `smsg config check | export | apply`

Manage declarative gateway configurations across both standalone SQLite and cluster PostgreSQL:

```bash
# Validate TOML syntax, TLS pairs, cluster timer invariants, and security settings
smsg config check -c /etc/smsg/smsg.toml

# Export all live entities (groups, users, connectors, filters, routes, interceptors) to JSON
smsg config export -c /etc/smsg/smsg.toml -o snapshot.json    # use '-o -' for stdout

# Dry-run and idempotently apply a JSON snapshot
smsg config apply -c /etc/smsg/smsg.toml -f snapshot.json --dry-run
smsg config apply -c /etc/smsg/smsg.toml -f snapshot.json
```

### `smsg db migrate`

Run pending checksummed `sqlx::migrate!` SQL migrations (standalone SQLite or cluster PostgreSQL) and exit cleanly without starting network listeners—ideal for Kubernetes `initContainer` / Helm pre-upgrade Jobs:

```bash
# Infer SQLite (data_dir/config.db) or PostgreSQL ([cluster].postgres_url) from smsg.toml
smsg db migrate -c /etc/smsg/smsg.toml

# Or target a database explicitly without a config file
smsg db migrate --sqlite-path /var/lib/smsg/config.db
smsg db migrate --postgres-url "postgres://smsg@db.internal:5432/smsg?sslmode=require"
```

In cluster mode, PostgreSQL migrations acquire a session-level advisory lock (`pg_advisory_lock(7382910451234567)`) so concurrent Kubernetes pod startups never race DDL. Pre-`v0.6.0` SQLite and PostgreSQL databases upgrade cleanly in place with zero data loss.

### `smsg migrate jasmin`

Safely convert a Jasmin `jcli` text dump or structured JSON export into `smsg-rs` JSON (recommended) or TOML—refusing Python `pickle` binaries (CWE-502):

```bash
smsg migrate jasmin --input jasmin-dump.txt --output smsg-snapshot.json --format json
```

### `smsg user hash-password`

Generate an Argon2id PHC hash without leaking the plaintext password in process arguments:

```bash
printf '%s' 'my-strong-password' | smsg user hash-password --stdin
```

---

## 2. Built-In Simulators & Load Generators (`smsg sim`)

All simulators ship inside the `smsg` binary for staging, carrier-quirk testing, and capacity planning.

:::caution[Testing Environments Only]
`smsg sim` subcommands (especially `smsg sim web`) are testing utilities intended for loopback or isolated staging networks—never expose them to the public internet.
:::

### `smsg sim smsc` — Mock Upstream SMPP Carrier

```bash
smsg sim smsc \
  --bind 127.0.0.1:2776 \
  --latency-ms 5 \
  --window 512 \
  --dlr \
  --dlr-before-resp-prob 0.0   # set > 0 (e.g. 0.5) to test out-of-order DLR rendezvous!
```

### `smsg sim esme` — Multi-Bind SMPP Load Generator

```bash
smsg sim esme \
  --target 127.0.0.1:2775 \
  --system-id demo --password secret \
  --version 3.4 \              # 3.4 or 5.0
  --bind-mode transceiver \    # transceiver or transmitter
  --binds 4 --window 512 \
  --rate 0 \                   # 0 = uncapped
  --duration-secs 10 \
  --dlr --dlr-drain-secs 3 \
  --live                       # 1-second live telemetry to stderr
```

Supports SMPP-over-TLS (`--tls`, `--tls-server-name`, `--tls-ca-path`, `--tls-insecure-skip-verify`), custom TON/NPI, address ranges (`--dest-range`), and explicit `--data-coding`.

### `smsg sim web` — Browser SMPP Load Test UI

Starts a local web dashboard with live SSE TPS and latency histograms:

```bash
smsg sim web --bind 127.0.0.1:8999 --host 127.0.0.1 --port 2775 --system-id demo --password secret
```

### `smsg sim grpc`, `smsg sim http`, and `smsg sim sink`

```bash
# Bidirectional streaming gRPC v2 load generator
smsg sim grpc \
  --target http://127.0.0.1:50051 \
  --username demo --password secret \
  --streams 8 --in-flight 64 --duration-secs 10

# HTTP/1.1 keep-alive load generator
smsg sim http --url "http://127.0.0.1:1401/send?username=demo&password=secret&to=628123456789&content=hi" \
  --concurrency 64 --duration-secs 10

# Local HTTP DLR / MO webhook sink (responds 200 OK with ACK/Jasmin)
smsg sim sink --bind 127.0.0.1:18080
```

---

## 3. Remote Admin CLI (`smsgctl` / `smsg ctl`)

### Global Flags & Environment Variables

| Flag | Env Var | Default | Description |
|---|---|---|---|
| `--url` | `SMSG_ADMIN_URL` | `http://127.0.0.1:8991` | Admin API base URL |
| `--token` | `SMSG_ADMIN_TOKEN` | — | Bearer token (prefer env var or `--token-file`) |
| `--token-file` | — | — | Read Bearer token from file (trims whitespace) |
| `--json` | — | `false` | Output raw pretty-printed JSON instead of ASCII tables |
| `--timeout-secs` | — | `15` | HTTP request timeout |

### Command Matrix

| Group | Commands |
|---|---|
| **Overview & Cluster** | `smsgctl stats`, `smsgctl stats users [uid]`, `smsgctl cluster`, `smsgctl audit [--limit N]` |
| **Groups** | `smsgctl groups list`, `create <gid> [--disabled]`, `enable <gid>`, `disable <gid>`, `delete <gid>` |
| **Users** | `smsgctl users list`, `get <uid>`, `create --uid ... --gid ... --username ... --password ... [--balance N] [--sms-count N]`, `enable`, `disable`, `unbind`, `ban`, `delete`, `topup <uid> --amount <delta>`, `set-balance <uid> (--balance N \| --unlimited)` |
| **Connectors** | `smsgctl connectors list`, `start <cid>`, `stop <cid>`, `delete <cid> [--http]` |
| **Routes** | `smsgctl routes list-mt`, `list-mo`, `add-mt`, `add-mo`, `delete-mt <order>`, `delete-mo <order>`, `flush-mt --yes`, `flush-mo --yes`, `test` |
| **DLQ** | `smsgctl dlq list [--cid C] [--limit N]`, `replay <id>`, `purge [--cid C] --yes` |
| **Interactive REPL** | `smsgctl shell` |

### Common Examples

```bash
export SMSG_ADMIN_URL="http://127.0.0.1:8991"
export SMSG_ADMIN_TOKEN="dev-secret-token"

# Inspect live stats & per-user SMPP sessions/quotas
smsgctl stats
smsgctl stats users u1

# Add a weighted MT route with filter shorthand
smsgctl routes add-mt \
  --order 20 --kind weighted \
  --target carrier_a=70 --target carrier_b=30 \
  --rate 0.01 \
  --filter "prefix:62811,62812" \
  --filter "tag:otp"

# Dry-run route matching
smsgctl routes test --direction mt --username demo --to 62811000111 --tag otp

# Inspect and replay dead-lettered messages
smsgctl dlq list --limit 25
smsgctl dlq replay <dlq-id>

# Launch interactive jcli-style REPL (supports every smsgctl subcommand)
smsgctl shell
```
