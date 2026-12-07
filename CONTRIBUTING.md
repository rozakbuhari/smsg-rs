# Contributing to `smsg-rs`

Thank you for your interest in contributing to `smsg-rs`! `smsg-rs` is a pure-community, dual-licensed (`MIT OR Apache-2.0`) open-source project. Bug reports, carrier interoperability captures, documentation improvements, and pull requests are all welcome.

---

## Project Guardrails

Before writing code, please keep these non-negotiable engineering rules in mind:

1. **Clean-Room Implementation & Non-Affiliation ([NOTICE](NOTICE)):**
   `smsg-rs` is an independent clean-room Rust implementation inspired by and client-API compatible with Jasmin SMS Gateway. **Do not copy source code** from Jasmin or any GPL/AGPL/proprietary SMS gateway. Implement protocols and character sets directly from public specifications (such as 3GPP TS 23.038 and the SMPP v3.4/v5.0 specifications).
2. **Zero `pickle` / Code-Executing Deserialization:**
   We refuse Python `pickle` payloads (CWE-502) and unsandboxed in-process script execution at every boundary.
3. **Permissive Supply Chain Only:**
   All crate dependencies must pass `cargo deny check` against [deny.toml](deny.toml) (permissive licenses only; no GPL, AGPL, or MPL dependencies).
4. **Security Disclosures:**
   Never report security vulnerabilities in public issues or PRs. Follow [SECURITY.md](SECURITY.md).

---

## Development Setup

### Prerequisites

- **Rust toolchain:** Rust `1.100+` (Edition 2024; see [rust-toolchain.toml](rust-toolchain.toml)) with `clippy`, `rustfmt`, and `llvm-tools-preview`.
  - No external `protoc` or `cmake` is required (`protox` and `ring` build natively in Rust).
- **Recommended CLI tools (matching CI):**
  ```bash
  cargo install cargo-nextest --locked
  cargo install cargo-deny --locked
  cargo install cargo-llvm-cov --locked
  ```
- **Docker (for cluster HA & chaos tests):**
  The workspace test suite includes real multi-node cluster HA and chaos tests (`crates/smsg-engine/tests/cluster_ha_and_chaos.rs`) that spin up `nats:2.11-alpine` and `postgres:17-alpine` containers.

### Pre-Pull-Request Verification

Every PR is gated by [`.github/workflows/ci.yml`](.github/workflows/ci.yml). Run these locally before pushing:

```bash
# 1. Code formatting
cargo fmt --all --check

# 2. Strict lints (zero warnings)
cargo clippy --workspace --all-targets -- -D warnings

# 3. License, ban, and RustSec advisory checks
cargo deny check

# 4. Full workspace test suite (includes Docker NATS + PostgreSQL chaos tests)
cargo nextest run --workspace

# 5. SMPP server line coverage gate (>= 92% required in CI)
cargo llvm-cov nextest -p smsg-smpp -p smsg-engine \
  -E 'not binary(cluster_ha_and_chaos)' \
  --lcov --output-path cov.lcov
```

If you do not have Docker running locally during rapid iteration, you can run unit and standalone integration tests first:

```bash
cargo nextest run --workspace -E 'not binary(cluster_ha_and_chaos)'
```

If your changes touch `deploy/`, also validate the Compose, Helm, and Grafana assets:

```bash
docker compose -f deploy/docker-compose.cluster.yml config -q
helm lint deploy/helm/smsg-rs --set secrets.allowInsecureDefaults=true
python3 -m json.tool deploy/grafana/smsg-overview.json > /dev/null
```

### Fuzzing (Optional / SMPP Changes)

When modifying the SMPP PDU codec or server session state machine (`crates/smsg-smpp`), consider running the fuzz targets briefly with nightly Rust:

```bash
cd crates/smsg-smpp/fuzz
cargo +nightly fuzz run decode_pdu -- -max_total_time=30
cargo +nightly fuzz run decode_then_encode_roundtrip -- -max_total_time=30
cargo +nightly fuzz run fuzz_smpp_server_session -- -max_total_time=30
```

---

## Pull Request Conventions

- **Discuss large changes first:** Check [ROADMAP.md](ROADMAP.md) and open an issue before investing time in large architectural changes or new external API surfaces.
- **Keep PRs focused:** One logical change per PR. Include unit/integration tests covering both happy paths and failure/edge cases (especially carrier quirks, auth/SSRF boundaries, and billing/DLR edge cases).
- **Update documentation atomically:** If you add or modify a config key, CLI flag, API endpoint, metric, or behavior, update `config/smsg.example.toml`, `docs/`, and `CHANGELOG.md` (`[Unreleased]`) in the same PR.
- **Commit messages:** Follow Conventional Commits style used in the repository history, e.g.:
  - `feat(smsg-smpp): support interface_version 0x50 on upstream connectors`
  - `fix(smsg-store): prune settled_bills older than 7 days on PostgreSQL`
  - `docs: clarify SMPP PROXY protocol v2 roadmap target`
  - `test(smsg-engine): add rolling takeover regression test`
- **No `TODO` / `unimplemented!` placeholders** in production code paths.

---

## Reporting Carrier Interoperability Quirks

Real-world SMSCs often deviate from strict SMPP v3.4/v5.0 specifications (custom TLVs, hex vs. decimal DLR IDs, `0x0426` rejections, unusual `data_coding` or `TON`/`NPI` behavior). If you encounter a carrier quirk, please open an issue using the **Carrier Interop Quirk** template and include a **sanitized** raw PDU hex dump (with phone numbers, passwords, and message text redacted).

---

## Licensing

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in `smsg-rs` by you, as defined in the Apache-2.0 license, shall be dual-licensed under [MIT](LICENSE-MIT) and [Apache-2.0](LICENSE-APACHE), without any additional terms or conditions.
