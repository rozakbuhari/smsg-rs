# smsg-rs

High-throughput, carrier-grade SMS gateway written in Rust, designed as a client-level drop-in replacement for [Jasmin SMS Gateway](https://github.com/jookies/jasmin) with modern performance, horizontal scalability, and high availability.

> **Non-Affiliation Notice:** `smsg-rs` is an independent clean-room Rust implementation inspired by Jasmin SMS Gateway (Apache-2.0). It is not affiliated with or endorsed by Jookies LTD.

## Key Capabilities (Milestone 1 — Standalone Engine)

- **Single Static Binary:** Replaces Jasmin's 7-process Python/Twisted/RabbitMQ/Redis/Celery topology with one multi-core Tokio binary (`fjall` rotating WAL + SQLite).
- **Jasmin Client Drop-In Compatibility:**
  - Legacy HTTP API (`:1401`): `/send`, `/rate`, `/balance`, `/ping`, `/metrics` (exact Grafana dashboard metric names)
  - REST API (`:1402`): `/ping`, `/secure/{balance,rate,send,sendbatch}` + native high-speed batch execution
  - Modern HTTP/2 `/v2/messages` & `/v2/messages:batch`, plus Bearer-authenticated Admin API (`:8991`)
  - SMPP v3.4/v5.0 Server (`:2775`, optional TLS `:2776`) & Multi-Bind Client Connectors
  - Outbound HTTP DLR & MO Throwers (`ACK/Jasmin` contract, SSRF-guarded)
- **Carrier-Grade Engineering:**
  - Lenient zero-copy SMPP codec tolerating real-world carrier quirks
  - Lock-free compiled routing (`ArcSwap`: 10-way E.164 digit trie + `RegexSet` + `RoaringBitmap`)
  - Zero-tombstone rotating WAL segments with dual-buffer ping-pong group commit
  - Hourly Bloom-filtered DLR rendezvous store (race-free `deliver_sm`-before-`submit_sm_resp` + duplicate-safe `Dispatched` sentinel)
  - Clean-room 3GPP TS 23.038 GSM-7 / UCS-2 / Latin-1 codecs with escape/surrogate-safe splitting and any-order MO reassembly

## Key Capabilities (Milestone 2 — Active-Active Cluster & gRPC v2)

- **Two modes, one binary:** `mode = "standalone"` (`fjall` + SQLite) or `mode = "cluster"`, where any number of identical nodes share **NATS JetStream** (WorkQueue `SMSG_MT`, KV `SMSG_LEASES` / `SMSG_NODES` / DLR rendezvous) and **PostgreSQL** (control plane + billing ledger).
- **Fenced SMSC bind leasing:** every connector bind slot is a CAS-renewed JetStream KV lease.
  - Fair split across live nodes (8 binds on 2 nodes = 4 + 4), rebalanced automatically when a node joins or leaves.
  - Proactive self-fencing before the lease TTL, and unbind-before-release, so single-bind SMSCs never see `ESME_RALYBND`.
- **Cross-node DLR/MO return routing:** receipts are correlated wherever they arrive, even before `submit_sm_resp`. Deliveries for an ESME bound on another node go through the `SMSG_ESME_DELIVER` stream.
- **Credit-lease billing:** each node spends a local `AtomicI64` credit chunk leased from PostgreSQL. A `FOR UPDATE SKIP LOCKED` reaper returns credit from crashed nodes.
- **gRPC v2 API (`:50051`, `proto/smsg/v2/gateway.proto`):** `Ping`, `GetBalance`, `CheckRate`, `Submit`, `SubmitBatch`, and pipelined bidirectional `StreamSubmit`.
- **Deployment:** `deploy/docker/Dockerfile`, `deploy/docker-compose.cluster.yml` (2 smsg nodes + 3-node NATS JetStream cluster + Postgres + HAProxy + Prometheus), and a Helm chart in `deploy/helm/smsg-rs`.

## Key Capabilities (Milestone 3 — Egress Optimization, Migration & Operations)

- **Persistent JetStream Pull Egress:** Dedicated egress NATS connection, lazy per-partition pull streams with non-blocking `try_recv()`, zero-lost-wakeup arrival signals, 64-way sharded in-flight tracking, and immediate unleased-message NAKs on slot release/shutdown — pushing 2-node cluster egress drain to **145k–155k msg/s** (**100% real-time parity** at 121k msg/s simultaneous ingress+egress) while each node uses ~24% of its 4 vCPUs.
- **Pickle-Free Jasmin Migration & Declarative Config Sync:** `smsg migrate jasmin` converts Jasmin `jcli` text dumps or JSON exports into `smsg-rs` config (explicitly refusing binary Python pickle files for CWE-502 safety, preserving legacy MD5 hashes for zero-reset login upgrade, and flagging `EvalPyFilter` replacements). `smsg config export` and `smsg config apply [--dry-run]` sync full snapshots across standalone SQLite or cluster PostgreSQL.
- **Observability & Documentation:** Bundled Grafana dashboard (`deploy/grafana/smsg-overview.json`) wired to Jasmin-compatible Prometheus metrics, plus full guides in [docs/architecture.md](docs/architecture.md), [docs/migrating-from-jasmin.md](docs/migrating-from-jasmin.md), [docs/cluster-ha-runbook.md](docs/cluster-ha-runbook.md), and [docs/api-reference.md](docs/api-reference.md).

## Headline Numbers (i7-14700K, details in [bench/RESULTS.md](bench/RESULTS.md))

| Path | Result |
|---|---|
| SMPP ingest → durable WAL → 8-bind SMSC (standalone, 8 vCPU) | 119,870 msg/s, p99 3.35 ms |
| HTTP `/send` (standalone, 8 vCPU) | 191,327 RPS, p99 2.64 ms |
| gRPC `StreamSubmit` durable ingest (standalone, 8 vCPU) | 253,884 msg/s, p99 3.57 ms |
| gRPC durable ingest, 2-node cluster (4 + 4 vCPU, peak burst) | 235,937 msg/s, p99 10.8 ms |
| Simultaneous ingress + egress, 2-node cluster (0 ms SMSC) | 121,033 msg/s in / 120,954 msg/s out (100% parity, 0 backlog) |
| Cluster egress drain (JetStream → 8-bind SMSC, 2 nodes) | 144,887 msg/s avg / 155,731 msg/s peak (NATS-bound, nodes ~24% CPU) |
| Rolling deploy, single-bind SMSC takeover | 13 ms takeover, 97 ms +20 MTs, 0 `ESME_RALYBND` |

## Quick Start

```bash
cargo build --release -p smsg
./target/release/smsg run -c config/smsg.example.toml                    # standalone
docker compose -f deploy/docker-compose.cluster.yml up --build           # 2-node cluster
./target/release/smsg sim grpc --target http://127.0.0.1:50051           # gRPC load generator
./target/release/smsg migrate jasmin --input jcli.txt --output smsg.toml # safe Jasmin import
./target/release/smsg config export -c smsg.toml -o snapshot.json        # declarative export
```

## License

Dual-licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) at your option.
