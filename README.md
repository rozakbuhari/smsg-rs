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

## License

Dual-licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) at your option.
