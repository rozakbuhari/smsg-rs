# Implementation Plan: `auth-and-codec-hardening`

Source spec: [spec/SPEC-auth-and-codec-hardening.md](../spec/SPEC-auth-and-codec-hardening.md)

## Overview

Harden the authentication, SMS/SMPP decoding, and SMPP session transport layers against four critical/high DoS and security defects (`C1`, `H1`, `H2`, `H3`) using strict Red-Green-Refactor TDD. Each task is self-contained, keeps the workspace compiling and passing tests, and preserves all carrier leniency rules and the CI `>= 92.0%` SMPP server coverage gate.

## Architecture Decisions

1. **Full-duplex multiplexed SMPP I/O via `tokio::io::split` (`C1`):**
   - Both `serve_connection_io` (`crates/smsg-smpp/src/session/server/session.rs`) and `SmppClientSession::run_on_stream` (`crates/smsg-smpp/src/session/client.rs`) split their owned `AsyncRead + AsyncWrite` stream into `(read_half, write_half)`.
   - All outbound writes enqueue into `write_buf: BytesMut` and drain asynchronously via `write_half.write(&write_buf[..])` inside the main `tokio::select!`, advancing `write_buf` via `bytes::Buf::advance(n)`.
   - A `write_deadline: Option<tokio::time::Instant>` arms when `write_buf` becomes non-empty, resets whenever `n > 0` bytes are written, and clears when `write_buf` empties. Exceeding `write_timeout` (15s default on server; `response_timeout_secs.clamp(5, 15)` on client) or `MAX_OUTBOUND_WRITE_BUF_BYTES` (4 MiB) immediately disconnects the stalled peer.
   - Graceful close/cancel/unbind flushes remaining `write_buf` under a bounded `2s` timeout so shutdown never hangs.
   - `SmppServerRegistry::deliver_with_failover` wraps `candidate.cmd_tx.send(cmd)` in `tokio::time::timeout(timeout.min(Duration::from_millis(500)), ...)` so full channels fail over immediately to healthy sibling binds.

2. **O(1) trailing-zero detection + bounded TLV count (`H1`):**
   - Precompute `non_zero_end` once via reverse scan (`rposition(|&b| b != 0)`) before the TLV loop in both `codec.rs` and `inspect.rs`.
   - Enforce `MAX_TLVS_PER_PDU = 256` with a dedicated `CodecError::TooManyTlvs { max: usize }` variant.

3. **Bounded, in-place DLR ID base conversion (`H2`):**
   - Cap `decimal_str_to_upper_hex` and `hex_str_to_decimal` at `MAX_NUMERIC_ID_DIGITS = 256` after leading-zero/prefix stripping, falling back to `None` (raw ID preservation) above the limit, and divide in-place in `decimal_str_to_upper_hex`.
   - Enforce `MAX_DLR_INPUT_BYTES = 65_536` in `smsg-wasm::parse_dlr_text`.

4. **Bounded, IP-normalized `AuthCache` (`H3`):**
   - Normalize `IpAddr` via `normalize_auth_ip`: IPv4-mapped IPv6 → IPv4, other IPv6 → `/64` prefix.
   - Check `is_ip_blocked` before cache hit AND immediately after acquiring `argon_permits` (with a 5s acquire timeout and `MAX_AUTH_PASSWORD_BYTES = 1024`).
   - Replace unbounded `DefaultKeyedRateLimiter<IpAddr>` with `moka::sync::Cache<IpAddr, Arc<governor::RateLimiter<NotKeyed, InMemoryState, DefaultClock>>>` bounded by `max_failure_entries` and `time_to_idle(60s)`, preserving `failure_limiter_len()` and `prune_failure_limiter()`.
   - Record failures in `EngineSmppServerHandler::authenticate_bind` on disabled user/group, banned user, `smpps.bind == false`, and `ip_allowlist` denial.

## Dependency Graph

```text
Task 1: O(N) SMPP TLV decoder + cap (smsg-smpp)              [H1] ──┐
Task 2: Bounded DLR base conversion + WASM cap (sms, wasm)   [H2] ──┼── Checkpoint 1
Task 3: AuthCache hardening + SMPP failure tracking (core,   [H3] ──┘
        engine)
                                                              │
Task 4: SMPP server & registry non-blocking writes + failover [C1a] ─┐
Task 5: SMPP client non-blocking writes + bounded flush       [C1b] ─┴── Checkpoint 2 (Complete)
```

- Tasks 1, 2, and 3 are independent leaf changes and low risk.
- Tasks 4 and 5 refactor the SMPP server and client I/O loops; keeping server (Task 4) and client (Task 5) separate ensures isolated diffs and clean coverage verification.

## Task List

### Phase 1: Codec & Auth Hardening
- [ ] Task 1: Fix O(N²) TLV decoder scan and enforce `MAX_TLVS_PER_PDU` (`H1`)
- [ ] Task 2: Bound DLR ID base conversion in `smsg-sms` and input size in `smsg-wasm` (`H2`)
- [ ] Task 3: Harden `AuthCache` lockout/stampede/pruning/IP bucketing and SMPP failure tracking (`H3`)

### Checkpoint: After Tasks 1–3
- [ ] Focused unit & integration tests pass for `smsg-core`, `smsg-sms`, `smsg-smpp`, `smsg-wasm`, and `smsg-engine` SMPP auth
- [ ] `cargo check -p smsg-wasm --target wasm32-unknown-unknown` succeeds

### Phase 2: Non-Blocking SMPP Transport & Failover
- [ ] Task 4: Multiplexed non-blocking writes, pre-bind `EnquireLink` cap, and failover timeout in SMPP server (`C1` server)
- [ ] Task 5: Multiplexed non-blocking writes and bounded bind/teardown flush in SMPP client (`C1` client)

### Checkpoint: Complete (`auth-and-codec-hardening`)
- [ ] All reproduction tests for `C1`, `H1`, `H2`, `H3` pass
- [ ] Full crate test suite passes (`smsg-core`, `smsg-sms`, `smsg-smpp`, `smsg-wasm`, `smsg-engine` non-chaos)
- [ ] `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo check -p smsg-wasm --target wasm32-unknown-unknown`, and `cargo deny check` pass
- [ ] `crates/smsg-smpp/src/session/server/` LCOV line coverage `>= 92.0%`
- [ ] Review with human before advancing to `ingress-lifecycle-and-ci`

## Risks and Mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| Refactoring `serve_connection_io` into multiplexed `read`/`write` alters subtle SMPP state-machine timing or drops coverage below 92% | High | Keep state-transition logic unchanged, extract small focused flush/write helpers, run the full `smsg-smpp` test suite (`smpps_*`, `session_tests`, proptests) and verify LCOV `>= 92.0%` immediately after Task 4. |
| `moka` lazy eviction makes `failure_limiter_len()` lag until `run_pending_tasks()` in existing unit tests | Medium | Call `self.failure_limiters.run_pending_tasks()` inside `prune_failure_limiter()` and verify all existing `auth.rs` tests pass unchanged. |
| `SmppServerConfig` struct literal construction in external tests breaks when adding `write_timeout` | Low | Check all struct literals of `SmppServerConfig` across workspace tests (most use `..SmppServerConfig::default()`, update any exhaustive literals if present). |
| `CodecError::TooManyTlvs` breaks exhaustive `match` arms on `CodecError` | Low | Audit all matches on `CodecError` across the workspace (`smsg-smpp`, `smsg-engine`, `smsg-sim`, `smsg-wasm`) before editing. |

## Open Questions

None — all thresholds and scope boundaries were approved in `spec/SPEC-auth-and-codec-hardening.md`.
