# Tasks: `auth-and-codec-hardening`

Plan: [tasks/plan.md](plan.md) · Spec: [spec/SPEC-auth-and-codec-hardening.md](../spec/SPEC-auth-and-codec-hardening.md)

---

## Task 1: Fix O(N²) TLV decoder scan and enforce `MAX_TLVS_PER_PDU` (`H1`)

**Description:** Replace the per-iteration `.all(|&b| b == 0)` scan in `smsg-smpp`'s `codec.rs::read_tlvs` and `inspect.rs::read_tlvs` with a single precomputed `non_zero_end` index (`O(1)` per iteration), add `pub const MAX_TLVS_PER_PDU: usize = 256` and `CodecError::TooManyTlvs { max: usize }`, and verify with failing-first TDD tests.

**Acceptance criteria:**
- [x] `SmppCodec::decode` and `decode_frame_annotated` reject a 64 KiB PDU with `> 256` zero-length TLVs followed by `0x01` with `CodecError::TooManyTlvs { max: 256 }` in `< 5 ms`.
- [x] Trailing all-zero padding (`>= 4` bytes of `0x00`) and `< 4` trailing padding bytes continue to decode cleanly per carrier leniency rule #1.
- [x] Valid PDUs with `<= 256` TLVs decode and round-trip identically to before.

**Verification:**
- [x] Tests pass: `cargo nextest run -p smsg-smpp -p smsg-wasm`
- [x] Build succeeds: `cargo check -p smsg-wasm --target wasm32-unknown-unknown`
- [x] Lint clean: `cargo clippy -p smsg-smpp -p smsg-wasm --all-targets -- -D warnings`

**Dependencies:** None

**Files likely touched:**
- `crates/smsg-smpp/src/codec.rs`
- `crates/smsg-smpp/src/inspect.rs`
- `crates/smsg-smpp/src/lib.rs` (re-export `MAX_TLVS_PER_PDU` if appropriate)
- `crates/smsg-smpp/tests/codec_tests.rs`

**Estimated scope:** Small (3–4 files)

---

## Task 2: Bound DLR ID base conversion in `smsg-sms` and input size in `smsg-wasm` (`H2`)

**Description:** Add `pub const MAX_NUMERIC_ID_DIGITS: usize = 256` in `crates/smsg-sms/src/receipt.rs` to bound `decimal_str_to_upper_hex` and `hex_str_to_decimal` (returning `None` above the cap so callers preserve the raw ID), refactor `decimal_str_to_upper_hex` to divide in-place without per-iteration `Vec` allocations, and add `pub const MAX_DLR_INPUT_BYTES: usize = 65_536` in `crates/smsg-wasm/src/smpp_decoder.rs::parse_dlr_text`.

**Acceptance criteria:**
- [x] Passing a 64 KiB decimal or hex ID to `normalize_smsc_id` completes in `< 5 ms` and preserves the raw ID without base conversion.
- [x] Valid multi-word numeric IDs (`39..=256` digits) still round-trip accurately between decimal and uppercase hex.
- [x] `smsg-wasm::parse_dlr_text` rejects inputs `> 65_536` bytes with `valid == false` and a clear error message.

**Verification:**
- [x] Tests pass: `cargo nextest run -p smsg-sms -p smsg-wasm`
- [x] Build succeeds: `cargo check -p smsg-wasm --target wasm32-unknown-unknown`
- [x] Lint clean: `cargo clippy -p smsg-sms -p smsg-wasm --all-targets -- -D warnings`

**Dependencies:** None

**Files likely touched:**
- `crates/smsg-sms/src/receipt.rs`
- `crates/smsg-wasm/src/smpp_decoder.rs`

**Estimated scope:** Small (2 files)

---

## Task 3: Harden `AuthCache` lockout/stampede/pruning/IP bucketing and SMPP failure tracking (`H3`)

**Description:** Update `AuthCache` in `crates/smsg-core/src/auth.rs` to normalize IPv4-mapped IPv6 → IPv4 and IPv6 → `/64` via `normalize_auth_ip`, check `is_ip_blocked` before `try_verify_cached` AND after acquiring `argon_permits` (bounded by a 5s wait timeout and `MAX_AUTH_PASSWORD_BYTES = 1024`), replace unbounded `DefaultKeyedRateLimiter` with a bounded `moka` cache of per-IP rate limiters, and record auth failures in `crates/smsg-engine/src/smpp_handler.rs` for disabled/banned/`smpps.bind=false`/IP-denied binds.

**Acceptance criteria:**
- [x] A locked-out IP is rejected by `AuthCache::verify` even when valid credentials are already cached.
- [x] A concurrent bad-password burst from one IP stops running Argon2id hashes once lockout engages (re-checked after permit acquire), and passwords `> 1024` bytes are rejected immediately.
- [x] Flooding `record_auth_failure` with unique IPs beyond `max_failure_entries` stays bounded in size and completes without O(N²) prune stalls.
- [x] `::ffff:203.0.113.5` shares lockout state with `203.0.113.5`, and two hosts in the same IPv6 `/64` share lockout state.
- [x] Repeated SMPP binds against disabled, banned, `smpps.bind=false`, or IP-disallowed accounts record failures and trigger IP lockout.

**Verification:**
- [x] Tests pass: `cargo nextest run -p smsg-core`
- [x] Integration tests pass: `cargo nextest run -p smsg-engine --test smpps_credentials_and_billing`
- [x] Lint clean: `cargo clippy -p smsg-core -p smsg-engine --all-targets -- -D warnings`

**Dependencies:** None

**Files likely touched:**
- `crates/smsg-core/src/auth.rs`
- `crates/smsg-core/src/lib.rs`
- `crates/smsg-engine/src/smpp_handler.rs`
- `crates/smsg-engine/tests/smpps_credentials_and_billing.rs`

**Estimated scope:** Medium (3–4 files)

---

## Checkpoint: After Tasks 1–3
- [x] `cargo nextest run -p smsg-core -p smsg-sms -p smsg-smpp -p smsg-wasm` passes
- [x] `cargo nextest run -p smsg-engine --test smpps_credentials_and_billing` passes
- [x] `cargo check -p smsg-wasm --target wasm32-unknown-unknown` passes

---

## Task 4: Multiplexed non-blocking writes, pre-bind `EnquireLink` cap, and failover timeout in SMPP server (`C1` server)

**Description:** Refactor `serve_connection_io` in `crates/smsg-smpp/src/session/server/session.rs` to split the stream with `tokio::io::split` and drive `write_half.write(&write_buf[..])` inside the main `tokio::select!` with `SmppServerConfig::write_timeout` (default `15s`), `MAX_OUTBOUND_WRITE_BUF_BYTES = 4 MiB`, bounded `2s` close flush, and `MAX_PRE_BIND_ENQUIRE_LINKS = 4`. Bound `candidate.cmd_tx.send(cmd)` in `SmppServerRegistry::deliver_with_failover` (`registry.rs`) to `timeout.min(Duration::from_millis(500))`.

**Acceptance criteria:**
- [x] An unauthenticated peer that stops reading and floods `enquire_link` PDUs is disconnected by `write_timeout`/`bind_timeout` or pre-bind cap and releases its `unauth_permit`.
- [x] A stalled bound RX/TRX session with a full `cmd_tx` fails over to a healthy sibling bind within `< 1s` instead of deadlocking `deliver_with_failover`.
- [x] Stalled writes do not prevent `inactivity_timeout`, `unbind_deadline`, `cancel`, or `ServerSessionCmd::Unbind` from firing.
- [x] `crates/smsg-smpp/src/session/server/` LCOV line coverage remains `>= 92.0%`.

**Verification:**
- [x] Tests pass: `cargo nextest run -p smsg-smpp`
- [x] Coverage gate: `cargo llvm-cov nextest -p smsg-smpp -p smsg-engine -E 'not binary(cluster_ha_and_chaos)' --lcov --output-path cov.lcov` (`>= 92.0%` on `crates/smsg-smpp/src/session/server/`)
- [x] Lint clean: `cargo clippy -p smsg-smpp --all-targets -- -D warnings`

**Dependencies:** None (isolated to `smsg-smpp` server)

**Files likely touched:**
- `crates/smsg-smpp/src/session/server/mod.rs`
- `crates/smsg-smpp/src/session/server/session.rs`
- `crates/smsg-smpp/src/session/server/registry.rs`
- `crates/smsg-smpp/tests/smpps_adversarial_and_tls.rs`
- `crates/smsg-smpp/tests/smpps_multibind_and_multipart.rs`

**Estimated scope:** Medium (4–5 files)

---

## Task 5: Multiplexed non-blocking writes and bounded bind/teardown flush in SMPP client (`C1` client)

**Description:** Refactor `SmppClientSession::run_on_stream` and `run_bound_loop` in `crates/smsg-smpp/src/session/client.rs` to bound the initial bind write by `bind_timeout`/`cancel`/`unbind_notify`, split the stream with `tokio::io::split` inside `run_bound_loop` to multiplex `read_half.read` and `write_half.write(&write_buf[..])` in `tokio::select!`, enforce `write_timeout` (`response_timeout_secs.clamp(5, 15)`s) and `MAX_OUTBOUND_WRITE_BUF_BYTES = 4 MiB`, and bound disconnect/cancel flushes to `2s`.

**Acceptance criteria:**
- [x] A blackholed/zero-window upstream SMSC does not hang `SmppClientSession` writes: `write_timeout`, `response_timeout`, `cancel`, and `unbind` continue making progress and cleanly fail pending window entries.
- [x] Full-duplex concurrent submit + deliver traffic completes without deadlock even when both peer buffers are small.
- [x] All existing SMPP client & interop tests pass unchanged.

**Verification:**
- [x] Tests pass: `cargo nextest run -p smsg-smpp -p smsg-engine -E 'not binary(cluster_ha_and_chaos)'`
- [x] Lint clean: `cargo clippy --workspace --all-targets -- -D warnings`

**Dependencies:** Task 4 (mirrors server write-loop pattern for consistency)

**Files likely touched:**
- `crates/smsg-smpp/src/session/client.rs`
- `crates/smsg-smpp/tests/session_tests.rs`

**Estimated scope:** Small (2 files)

---

## Checkpoint: Complete (`auth-and-codec-hardening`)
- [x] All Tasks 1–5 checked off with TDD regression tests
- [x] `cargo nextest run -p smsg-core -p smsg-sms -p smsg-smpp -p smsg-wasm -p smsg-engine -E 'not binary(cluster_ha_and_chaos)'` passes
- [x] `cargo check -p smsg-wasm --target wasm32-unknown-unknown` passes
- [x] `cargo fmt --all --check` passes
- [x] `cargo clippy --workspace --all-targets -- -D warnings` passes
- [x] `cargo deny check` passes
- [x] `crates/smsg-smpp/src/session/server/` LCOV line coverage `>= 92.0%` (`92.89%`)
- [ ] Human review before moving to module 2 (`ingress-lifecycle-and-ci`)
