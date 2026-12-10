# Spec: `auth-and-codec-hardening` — V1

- **Capability Map Module:** `auth-and-codec-hardening` ([capability-map.md](capability-map.md))
- **Audit Findings Addressed:** `C1`, `H1`, `H2`, `H3`
- **Status:** Proposed (awaiting human approval)

---

## Objective

Eliminate four critical/high availability and security denial-of-service defects in the core authentication, SMS/SMPP decoding, and SMPP session transport layers so untrusted or misbehaving network peers cannot exhaust connection slots, stall failover, spike CPU quadratically, or bypass authentication rate limits:

1. **Non-blocking, bounded SMPP writes & failover (`C1`):** Prevent unauthenticated zero-window TCP peers from pinning `max_unauthenticated_conns` via pre-bind `enquire_link` write stalls, prevent stalled bound ESMEs from deadlocking `SmppServerRegistry::deliver_with_failover` or ignoring timers/kicks, and prevent full-duplex TCP deadlocks on upstream `SmppClientSession` connections.
2. **O(N) SMPP TLV decoding with count cap (`H1`):** Eliminate the O(N²) trailing-zero scan and >10× heap amplification in `smsg-smpp` `codec.rs` and `inspect.rs` (and `smsg-wasm` via `inspect.rs`).
3. **Bounded, allocation-light DLR message-ID base conversion (`H2`):** Eliminate O(N²) CPU and multi-GB transient allocations in `smsg-sms` `decimal_str_to_upper_hex` / `hex_str_to_decimal` and enforce an input size bound on `smsg-wasm::parse_dlr_text`.
4. **Hardened `AuthCache` & SMPP bind failure tracking (`H3`):** Close the cache-hit IP-lockout bypass, collapse queued Argon2id stampedes, eliminate the O(N²) `failure_limiter` prune storm and unbounded memory growth, normalize IPv4-mapped IPv6 and IPv6 `/64` buckets, and throttle restricted-user enumeration on SMPP binds.

---

## Tech Stack

- **Language:** Rust `1.100+`, Edition 2024
- **Crates modified:**
  - `smsg-core` (`moka 0.12`, `governor 0.10`, `blake3 1.8`, `argon2 0.5`, `tokio 1.44`)
  - `smsg-sms` (`compact_str 0.9`)
  - `smsg-smpp` (`tokio 1.44`, `tokio-util 0.7`, `bytes 1.10`)
  - `smsg-wasm` (`wasm-bindgen 0.2`)
  - `smsg-engine` (only `src/smpp_handler.rs` for `H3` bind-failure recording)
- **No new external dependencies required.**

---

## Commands

```bash
# Focused unit & integration tests (TDD loop)
cargo nextest run -p smsg-core -p smsg-sms -p smsg-smpp -p smsg-wasm
cargo nextest run -p smsg-engine --test smpps_credentials_and_billing

# WASM compile check (CI gate)
cargo check -p smsg-wasm --target wasm32-unknown-unknown

# Format, lint & supply-chain check (CI gates)
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo deny check

# SMPP server coverage gate (>= 92.0% on crates/smsg-smpp/src/session/server/)
cargo llvm-cov nextest -p smsg-smpp -p smsg-engine -E 'not binary(cluster_ha_and_chaos)' --lcov --output-path cov.lcov
```

---

## Project Structure

```text
crates/smsg-core/src/auth.rs                         → AuthCache lockout ordering, IP normalization, bounded failure tracker, Argon2id wait/recheck
crates/smsg-sms/src/receipt.rs                       → Bounded in-place decimal/hex ID base conversion
crates/smsg-smpp/src/codec.rs                        → O(1) trailing-zero check + MAX_TLVS_PER_PDU cap + CodecError::TooManyTlvs
crates/smsg-smpp/src/inspect.rs                      → Matching O(1) trailing-zero check + MAX_TLVS_PER_PDU cap for annotated decoder
crates/smsg-smpp/src/session/server/mod.rs           → SmppServerConfig::write_timeout (with backward-compatible Default)
crates/smsg-smpp/src/session/server/session.rs       → Split full-duplex reader/writer inside select!, write timeout, write buffer cap, pre-bind enquire_link cap
crates/smsg-smpp/src/session/server/registry.rs      → Bounded cmd_tx send timeout in deliver_with_failover
crates/smsg-smpp/src/session/client.rs               → Split full-duplex reader/writer inside select!, write timeout, bounded disconnect flush
crates/smsg-wasm/src/smpp_decoder.rs                 → MAX_DLR_INPUT_BYTES guard on parse_dlr_text
crates/smsg-engine/src/smpp_handler.rs               → record_auth_failure on restricted/disabled/banned/IP-denied SMPP bind rejections
```

Tests live alongside existing modules and integration suites:
- `crates/smsg-core/src/auth.rs` (`#[cfg(test)]`)
- `crates/smsg-sms/src/receipt.rs` (`#[cfg(test)]`)
- `crates/smsg-smpp/tests/codec_tests.rs`, `crates/smsg-smpp/tests/smpps_adversarial_and_tls.rs`, `crates/smsg-smpp/tests/session_tests.rs`
- `crates/smsg-wasm/src/smpp_decoder.rs` (`#[cfg(test)]`)
- `crates/smsg-engine/tests/smpps_credentials_and_billing.rs`

---

## Code Style

Follow existing workspace Rust conventions (`rustfmt.toml`, `clippy.toml`, Edition 2024, zero `unwrap()` in production paths, `tracing` structured fields, `CompactString` / `Bytes` on hot paths):

```rust
/// Normalizes an IP address into its authentication rate-limit / lockout bucket.
///
/// - IPv4-mapped IPv6 (`::ffff:a.b.c.d`) maps to `IpAddr::V4(a.b.c.d)` so dual-stack
///   listeners share one bucket with native IPv4 connections.
/// - Non-mapped IPv6 addresses are masked to their `/64` network prefix so a single
///   IPv6 allocation cannot rotate host bits to bypass lockouts or flood the tracker.
#[inline]
pub fn normalize_auth_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let segs = v6.segments();
                IpAddr::V6(std::net::Ipv6Addr::new(
                    segs[0], segs[1], segs[2], segs[3], 0, 0, 0, 0,
                ))
            }
        },
    }
}
```

---

## Detailed Design Requirements

### 1. Non-Blocking, Bounded SMPP Writes & Registry Failover (`C1`)
- **Full-duplex multiplexed I/O (Server & Client):**
  - Split `stream` via `tokio::io::split(stream)` into `(mut read_half, mut write_half)` in both `serve_connection_io` (`session.rs`) and `run_on_stream`/`run_bound_loop` (`client.rs`).
  - Drive `write_half.write(&write_buf[..])` as a branch inside the main `tokio::select!` (enabled when `!write_buf.is_empty()`), advancing `write_buf` (`bytes::Buf::advance`) on every positive write count.
  - Track `write_deadline: Option<tokio::time::Instant>`: armed when `write_buf` transitions from empty to non-empty, reset on forward write progress (`n > 0`), and cleared when `write_buf` becomes empty. If `write_deadline` expires (default `write_timeout = Duration::from_secs(15)` on `SmppServerConfig` and derived from `response_timeout_secs.max(5)` capped at 15s on `SmppClientSession`, with `Default` preserved), immediately disconnect the session.
  - Cap `write_buf` at `MAX_OUTBOUND_WRITE_BUF_BYTES = 4 * 1024 * 1024` (4 MiB): if a slow reader causes queued responses/PDUs to exceed the cap, disconnect the session instead of growing heap unboundedly.
  - On graceful close (`should_close` / `cancel` / `unbind`), flush any remaining `write_buf` with a bounded timeout (`Duration::from_secs(2)` max) so teardown can never hang.
  - While `write_buf` is draining, `bind_deadline`, `partial_read_deadline`, `inactivity_sleep`, `unbind_deadline`, `cancel`, `read_half.read(...)`, and `ServerSessionCmd::Unbind` continue to execute concurrently.
- **Pre-bind `EnquireLink` cap (Server):**
  - In `SessionState::Open`, allow at most `MAX_PRE_BIND_ENQUIRE_LINKS: u8 = 4` `EnquireLink` PDUs (each still returning `enquire_link_resp(EsmeRinvbndsts)` for Jasmin compatibility); on the 5th pre-bind `EnquireLink`, reply `EsmeRinvbndsts` and set `should_close = true`.
- **Failover send timeout (`SmppServerRegistry`):**
  - In `deliver_with_failover` (`registry.rs:287`), bound `candidate.cmd_tx.send(cmd)` with `tokio::time::timeout(timeout.min(Duration::from_millis(500)), ...)` so a stalled session with a full `cmd_tx` channel returns `DeliverError::Timeout` for that candidate and immediately fails over to the next healthy RX/TRX sibling bind.

### 2. O(N) SMPP TLV Decoding & Count Cap (`H1`)
- Add `pub const MAX_TLVS_PER_PDU: usize = 256;` and `CodecError::TooManyTlvs { max: usize }` in `crates/smsg-smpp/src/codec.rs`.
- In both `codec.rs::read_tlvs` and `inspect.rs::read_tlvs`:
  - Compute `let non_zero_end = self.buf[self.pos..].iter().rposition(|&b| b != 0).map_or(self.pos, |idx| self.pos + idx + 1);` **once** before the `while self.remaining() >= 4` loop.
  - Replace the per-iteration `.iter().all(|&b| b == 0)` scan with `if self.pos >= non_zero_end { ... break; }`.
  - Reject any PDU with more than `MAX_TLVS_PER_PDU` TLVs with `Err(CodecError::TooManyTlvs { max: MAX_TLVS_PER_PDU })`.

### 3. Bounded DLR Message-ID Base Conversion & WASM Limit (`H2`)
- Add `pub const MAX_NUMERIC_ID_DIGITS: usize = 256;` in `crates/smsg-sms/src/receipt.rs`.
- In `decimal_str_to_upper_hex` and `hex_str_to_decimal`:
  - After stripping leading zeros (and optional `0x`/`0X`), immediately return `None` if `trimmed.len() > MAX_NUMERIC_ID_DIGITS` (preserving the raw string in `normalize_smsc_id` without O(N²) work).
  - In `decimal_str_to_upper_hex`, perform long division **in-place** inside `digits` (avoiding per-iteration `Vec` allocation).
- In `crates/smsg-wasm/src/smpp_decoder.rs`:
  - Add `pub const MAX_DLR_INPUT_BYTES: usize = 65_536;` and reject oversized input at the entry of `parse_dlr_text` with `StandaloneDlrResult { valid: false, dlr: None, id_conversion: None, error: Some(...) }`.

### 4. Hardened `AuthCache` & SMPP Bind Failure Tracking (`H3`)
- Normalize `IpAddr` via `normalize_auth_ip(ip)` at entry to `is_ip_blocked`, `record_auth_failure`, and `verify`:
  - `::ffff:a.b.c.d` → `a.b.c.d`
  - non-mapped IPv6 → `/64` prefix (`segments[4..8] = 0`)
- Add `pub const MAX_AUTH_PASSWORD_BYTES: usize = 1024;` and `pub const DEFAULT_ARGON_WAIT_TIMEOUT: Duration = Duration::from_secs(5);`:
  - In `AuthCache::verify`:
    1. Reject `password.len() > MAX_AUTH_PASSWORD_BYTES` immediately (recording an auth failure if `peer_ip` is `Some`).
    2. Check `peer_ip.is_some_and(|ip| self.is_ip_blocked(ip))` **before** calling `try_verify_cached`.
    3. Bound `self.argon_permits.acquire()` with `tokio::time::timeout(self.argon_wait_timeout, ...)` (returning `None` on timeout without hanging callers).
    4. Immediately after acquiring the Argon2id permit, **re-check `is_ip_blocked(ip)`** before running `spawn_blocking(Argon2id)` so concurrent bad-password bursts from the same IP do not execute queued Argon2id hashes once lockout engages.
- Replace unbounded `DefaultKeyedRateLimiter<IpAddr>` with a bounded `moka::sync::Cache<IpAddr, Arc<governor::RateLimiter<NotKeyed, InMemoryState, DefaultClock>>>` (capped at `max_failure_entries`, `time_to_idle(Duration::from_secs(60))`), removing the O(N²) `retain_recent()` + `shrink_to_fit()` prune storm while keeping `failure_limiter_len()` and `prune_failure_limiter()` API-compatible (`run_pending_tasks()`).
- In `crates/smsg-engine/src/smpp_handler.rs`:
  - Call `self.engine.auth_cache.record_auth_failure(peer_addr.ip())` (and increment `auth_ip_lockouts_total` if locked out) when rejecting binds for disabled user/group, banned user, `smpps.bind == false`, or `ip_allowlist` denial.

---

## Testing Strategy

Follow strict Red-Green-Refactor TDD (`test-driven-development`): write failing reproduction tests first for every finding before implementing fixes.

| Target | Test Level | Required Reproduction / Regression Cases |
|---|---|---|
| `C1` (SMPP Server & Client) | Integration (`smsg-smpp/tests`) | (1) Unauthenticated client stops reading (`DuplexStream` tiny buffer / paused reader) and floods `enquire_link` → `bind_timeout` / `write_timeout` still fires and releases `unauth_permit`; (2) Stalled bound RX session with full `cmd_tx` fails over to healthy sibling RX bind within `< 1s`; (3) Stalled upstream client write times out / honors `cancel` without hanging. |
| `H1` (TLV Decoder) | Unit (`smsg-smpp`) | (1) 64 KiB PDU with ~16k `00 00 00 00` TLVs + trailing `0x01` returns `Err(CodecError::TooManyTlvs { max: 256 })` in `< 5ms` in both `SmppCodec` and `decode_frame_annotated`; (2) Valid trailing all-zero padding (e.g. 1 KiB of `0x00`) still decodes cleanly (carrier leniency preserved). |
| `H2` (DLR Base Conv + WASM) | Unit (`smsg-sms`, `smsg-wasm`) | (1) 64 KiB decimal/hex DLR ID returns raw string in `< 5ms` without O(N²) work; (2) Valid 39–100 digit decimal↔hex IDs still round-trip accurately; (3) `parse_dlr_text` rejects `> 65_536` bytes with `valid == false`. |
| `H3` (`AuthCache` + SMPP) | Unit (`smsg-core`) + Integration (`smsg-engine`) | (1) Locked-out IP is rejected by `AuthCache::verify` even when credentials are cached; (2) Concurrent bad-password burst from one IP re-checks `is_ip_blocked` after permit acquisition; (3) Unique-IP flood > `max_failure_entries` stays bounded in memory and completes fast without O(N²) stalls; (4) `::ffff:203.0.113.5` shares lockout with `203.0.113.5` and two IPv6 hosts in the same `/64` share lockout; (5) Repeated SMPP binds to a disabled/IP-denied `system_id` trigger IP lockout. |
| Coverage Gate | CI (`cargo llvm-cov`) | `crates/smsg-smpp/src/session/server/` line coverage stays `>= 92.0%`. |

---

## Boundaries

- **Always:**
  - Write failing reproduction tests before changing production code.
  - Keep `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo check -p smsg-wasm --target wasm32-unknown-unknown`, `cargo deny check`, and the `>= 92.0%` SMPP server coverage gate passing.
  - Preserve backwards compatibility on public structs (`SmppServerConfig::default()`, `AuthCache::new`/`with_lockout`, `CodecError`).
- **Ask first:**
  - Adding any new external crate dependency.
  - Changing wire-compatible SMPP v3.4/v5.0 behavior or `SmppServerHandler` trait signatures beyond what's specified here.
- **Never:**
  - Touch modules outside `auth-and-codec-hardening` (`ingress-lifecycle-and-ci`, `standalone-storage-durability`, `billing-and-cluster-ledger`, `cluster-ha-and-delivery`, or Wave 3/4 items) in this module's implementation.
  - Skip, delete, or weaken existing tests or fuzz targets.

---

## Success Criteria

1. All 4 reproduction test suites (`C1`, `H1`, `H2`, `H3`) fail before implementation and pass after implementation.
2. `cargo nextest run -p smsg-core -p smsg-sms -p smsg-smpp -p smsg-wasm -p smsg-engine -E 'not binary(cluster_ha_and_chaos)'` passes with 0 failures.
3. `cargo check -p smsg-wasm --target wasm32-unknown-unknown`, `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo deny check` all pass cleanly.
4. `crates/smsg-smpp/src/session/server/` line coverage remains `>= 92.0%`.

---

## Out of Scope (Deferred)

- `SmppServer` ban/register TOCTOU, out-of-band kick cancellation token, and `authenticate_bind` `select!` timeout (`H12` — Wave 3).
- `SmppClientSession` / `SmppServer` extreme/zero config panics (`H15` — Wave 3).
- `split_sms` UDH boundary fixes (`H19` — Wave 3) and `MoReassembler` eviction (`H20` — Wave 3).
- All remaining Wave 1/2 modules (`ingress-lifecycle-and-ci`, `standalone-storage-durability`, `billing-and-cluster-ledger`, `cluster-ha-and-delivery`) — each gets its own spec in build order.

---

## Open Questions

None blocking — the constants proposed above (`write_timeout = 15s`, `MAX_OUTBOUND_WRITE_BUF_BYTES = 4 MiB`, `MAX_PRE_BIND_ENQUIRE_LINKS = 4`, `MAX_TLVS_PER_PDU = 256`, `MAX_NUMERIC_ID_DIGITS = 256`, `MAX_DLR_INPUT_BYTES = 64 KiB`, `MAX_AUTH_PASSWORD_BYTES = 1024`, IPv6 `/64` bucketing) are conservative and preserve all existing valid SMPP/Jasmin workloads. Please flag if you want any threshold tuned differently.
