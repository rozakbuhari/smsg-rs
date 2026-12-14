# Tasks: `ingress-lifecycle-and-ci`

Plan: [tasks/plan.md](plan.md) · Spec: [spec/SPEC-ingress-lifecycle-and-ci.md](../spec/SPEC-ingress-lifecycle-and-ci.md)

---

## Task 1: Unify byte-safe trusted-proxy client IP extraction across `smsg-core`, `smsg-http`, and `smsg-grpc` (`H6`)

**Description:** Add canonical byte-safe `extract_forwarded_client_ip` and `parse_forwarded_ip_token` helpers in `crates/smsg-core/src/proxy.rs` (scanning `X-Forwarded-For` raw bytes right-to-left, tolerating `[IPv6]` and `:port`, never falling back to `X-Real-IP` when any `X-Forwarded-For` header is present, reading rightmost `X-Real-IP` when XFF is absent, and matching both raw and canonical IPv4 against `trusted_proxies`). Delegate `crates/smsg-http/src/proxy.rs` and `crates/smsg-grpc/src/service.rs` to it.

**Acceptance criteria:**
- [x] `X-Forwarded-For: \x80, 198.51.100.7` alongside `X-Real-IP: 10.0.0.99` extracts `198.51.100.7` in both HTTP and gRPC.
- [x] A fully malformed `X-Forwarded-For` header with `X-Real-IP` present falls back to canonical `peer_ip`, never `X-Real-IP`.
- [x] `[2001:db8::1]:443`, `[2001:db8::1]`, and `203.0.113.5:54321` parse cleanly.
- [x] When no `X-Forwarded-For` header exists and multiple `X-Real-IP` headers exist, the rightmost `X-Real-IP` is used.
- [x] IPv4-mapped IPv6 CIDRs (`::ffff:10.0.0.0/104`) in `trusted_proxies` match in both HTTP and gRPC.

**Verification:**
- [x] Tests pass: `cargo nextest run -p smsg-core -p smsg-http -p smsg-grpc`
- [x] WASM check: `cargo check -p smsg-wasm --target wasm32-unknown-unknown`
- [x] Lint clean: `cargo clippy -p smsg-core -p smsg-http -p smsg-grpc --all-targets -- -D warnings`

**Dependencies:** None

**Files likely touched:**
- `crates/smsg-core/src/proxy.rs`
- `crates/smsg-core/src/lib.rs`
- `crates/smsg-http/src/proxy.rs`
- `crates/smsg-grpc/src/service.rs`

**Estimated scope:** Medium (4 files)

---

## Task 2: Eliminate `/secure/sendbatch` memory amplification OOM and make batch workers cancel-aware (`C2`)

**Description:** Harden `handle_secure_sendbatch` in `crates/smsg-http/src/rest.rs` to acquire `batch_semaphore` before parsing/storing recipients, cap `content` (`64 KiB`) and `hex_content` (`128 KiB`), replace eager `Vec<MtSubmitRequest>` cloning with `Arc`-shared `BatchGroup` templates + lazy per-recipient expansion (capped at `16 MiB` estimated bytes), and honor `engine.cancel.cancelled()` in `schedule_at` sleep and the dispatch loop.

**Acceptance criteria:**
- [x] A `/secure/sendbatch` request with `globals.content` > `64 KiB` (or `hex_content` > `128 KiB`) is rejected with `400 Bad Request` before expansion.
- [x] When `batch_semaphore` is saturated, `/secure/sendbatch` returns `429 Too Many Requests` before parsing/expanding `payload.messages`.
- [x] A 10,000-recipient batch with `Arc`-shared template succeeds cleanly without multiplying template memory by 10,000×.
- [x] Triggering `engine.cancel.cancel()` exits a sleeping `schedule_at` batch task immediately and releases its `batch_semaphore` permit.

**Verification:**
- [x] Tests pass: `cargo nextest run -p smsg-http`
- [x] Lint clean: `cargo clippy -p smsg-http --all-targets -- -D warnings`

**Dependencies:** None

**Files likely touched:**
- `crates/smsg-http/src/rest.rs`
- `crates/smsg-http/tests/wave3_http_fixes.rs` (or `crates/smsg-http/src/lib.rs` tests)

**Estimated scope:** Small (2 files)

---

## Task 3: Fix GitHub Actions command injection in `release.yml` and scope workflow permissions (`H8`)

**Description:** Replace all direct `${{ inputs.* }}` and `${{ steps.*.outputs.* }}` bash interpolations in `.github/workflows/release.yml` with `env:` variables, enforce strict semver tag validation (`^v[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.]+)?$`), scope write permissions down to per-job minimal sets in `release.yml`, and add top-level `permissions: { contents: read }` to `.github/workflows/ci.yml`.

**Acceptance criteria:**
- [x] Zero `${{ inputs.` or `${{ steps.` interpolations remain inside `run:` blocks in `.github/workflows/release.yml`.
- [x] Invalid `inputs.tag` values (shell metacharacters or non-semver) fail fast during tag resolution.
- [x] `release.yml` top-level permissions are `contents: read`, with `packages: write` only on Docker jobs and `contents: write` only on `publish-release`.
- [x] `ci.yml` defines top-level `permissions: { contents: read }`.

**Verification:**
- [x] Static check: YAML parse validation (`python3 -c 'import yaml; ...'`) and grep confirming zero `${{ inputs.`/`${{ steps.` inside `run:` blocks.

**Dependencies:** None

**Files likely touched:**
- `.github/workflows/release.yml`
- `.github/workflows/ci.yml`

**Estimated scope:** Small (2 files)

---

## Checkpoint: After Tasks 1–3
- [ ] `cargo nextest run -p smsg-core -p smsg-http -p smsg-grpc` passes
- [ ] `cargo check -p smsg-wasm --target wasm32-unknown-unknown` passes
- [ ] `cargo clippy -p smsg-core -p smsg-http -p smsg-grpc --all-targets -- -D warnings` passes

---

## Task 4: Add Hyper HTTP/1 header-read timeout, HTTP/2 keep-alive, connection cap, and bounded graceful drain in `smsg-http` (`H7` HTTP)

**Description:** Promote already-locked `hyper` and `hyper-util` (MIT) to direct dependencies of `smsg-http` and replace bare `axum::serve` in `crates/smsg-http/src/tls.rs` with a unified `serve_listener_hardened` driver using `hyper_util::server::conn::auto::Builder` + `TokioTimer` + `GracefulShutdown` (`10s` header-read timeout, `30s`/`15s` HTTP/2 keep-alive, `4096` connection semaphore, `10s` bounded drain timeout) while preserving `ConnectInfo<SocketAddr>` and TLS hot-reload.

**Acceptance criteria:**
- [x] A Slowloris TCP peer sending incomplete HTTP/1 headers (`GET /ping HTTP/1.1\r\n`) is disconnected automatically when `header_read_timeout` expires.
- [x] An open stalled HTTP connection does not hang `serve_http*` shutdown past `drain_timeout`.
- [x] `ConnectInfo<SocketAddr>` and reloadable TLS continue working identically across all existing `smsg-http` tests.
- [x] `cargo deny check` passes with zero new external crates added to `Cargo.lock`.

**Verification:**
- [x] Tests pass: `cargo nextest run -p smsg-http`
- [x] Audit clean: `cargo deny check`
- [x] Lint clean: `cargo clippy -p smsg-http --all-targets -- -D warnings`

**Dependencies:** None

**Files likely touched:**
- `Cargo.toml`
- `crates/smsg-http/Cargo.toml`
- `crates/smsg-http/src/tls.rs`
- `crates/smsg-http/src/lib.rs`

**Estimated scope:** Medium (4 files)

---

## Task 5: Add gRPC `StreamSubmit` concurrency/idle/cancel guards and bounded concurrent shutdown drain in `smsg` (`H7` gRPC & main)

**Description:** Configure HTTP/2 keep-alives (`30s`/`15s`) in `crates/smsg-grpc/src/lib.rs`, add `max_concurrent_streams` (`512` default) and `stream_idle_timeout` (`300s` default) to `GrpcServerConfig`/`SmsgGatewayServiceConfig`, enforce the concurrency permit, idle timeout, and `engine.cancel.cancelled()` termination inside `stream_submit` (`crates/smsg-grpc/src/service.rs`), and drain all listener tasks concurrently under a `15s` cap before `engine.shutdown().await` in `crates/smsg/src/main.rs`.

**Acceptance criteria:**
- [x] Opening more than `max_concurrent_streams` concurrent `StreamSubmit` streams returns `Status::resource_exhausted`, and closing a stream releases its permit.
- [x] An open idle `StreamSubmit` stream terminates immediately when `engine.cancel.cancel()` fires (and when `stream_idle_timeout` elapses).
- [x] `smsg` shutdown drains all listener tasks concurrently within `15s` and aborts stragglers so `engine.shutdown().await` always executes.

**Verification:**
- [x] Tests pass: `cargo nextest run -p smsg-grpc -p smsg`
- [x] Lint clean: `cargo clippy -p smsg-grpc -p smsg --all-targets -- -D warnings`

**Dependencies:** Task 4

**Files likely touched:**
- `crates/smsg-grpc/src/lib.rs`
- `crates/smsg-grpc/src/service.rs`
- `crates/smsg-grpc/tests/grpc_api_tests.rs`
- `crates/smsg/src/main.rs`

**Estimated scope:** Medium (4 files)

---

## Task 6: Fix OTLP distributed tracing Tokio-reactor panic (`reqwest-blocking-client`) and verify loopback export (`H13`)

**Description:** Switch `opentelemetry-otlp` in workspace `Cargo.toml` from `reqwest-client` to `reqwest-blocking-client` (with `reqwest-rustls`), ensure `TelemetryGuard` construction and `shutdown()` are safe when invoked from an async Tokio context (`crates/smsg/src/main.rs`), and add a regression test verifying real OTLP span export to a local loopback TCP listener with zero panics.

**Acceptance criteria:**
- [ ] Initializing OTLP tracing against a local loopback HTTP listener, recording a span, and shutting down succeeds inside a Tokio runtime with zero `no reactor running` panic and delivers a `POST /v1/traces` request.
- [ ] `cargo deny check` and workspace clippy/tests pass cleanly.

**Verification:**
- [ ] Tests pass: `cargo nextest run -p smsg`
- [ ] Audit clean: `cargo deny check`

**Dependencies:** None

**Files likely touched:**
- `Cargo.toml`
- `Cargo.lock`
- `crates/smsg/src/main.rs`

**Estimated scope:** Small (3 files)

---

## Checkpoint: Complete (`ingress-lifecycle-and-ci`)
- [ ] All Tasks 1–6 checked off with TDD regression tests
- [ ] `cargo nextest run --workspace -E 'not binary(cluster_ha_and_chaos)'` passes
- [ ] `cargo check -p smsg-wasm --target wasm32-unknown-unknown` passes
- [ ] `cargo fmt --all --check` passes
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes
- [ ] `cargo deny check` passes
- [ ] Fresh-context 5-axis adversarial code review of `main..HEAD` completed with all Critical/Required issues resolved
- [ ] Ready for patch release **`v0.6.2`**
