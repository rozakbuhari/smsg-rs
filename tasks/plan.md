# Implementation Plan: `ingress-lifecycle-and-ci`

Source spec: [spec/SPEC-ingress-lifecycle-and-ci.md](../spec/SPEC-ingress-lifecycle-and-ci.md)

## Overview

Remediate five critical/high security, availability, lifecycle, and CI findings (`C2`, `H6`, `H7`, `H8`, `H13`) across `smsg-core`, `smsg-http`, `smsg-grpc`, `smsg`, and `.github/workflows/`, releasing as patch **`v0.6.2`** after full verification and fresh-context code review.

## Architecture Decisions

1. **Single canonical byte-safe forwarded-IP extractor (`H6`):**
   - Implement `extract_forwarded_client_ip` and `parse_forwarded_ip_token` in `crates/smsg-core/src/proxy.rs` (zero new dependencies).
   - Both `crates/smsg-http/src/proxy.rs` and `crates/smsg-grpc/src/service.rs` delegate to this single implementation, eliminating drift and fixing RFC 7230 `obs-text` `X-Forwarded-For` drops, unsafe `X-Real-IP` fallback, leftmost `X-Real-IP` selection, `[IPv6]`/`:port` parsing, and IPv4-mapped trusted-proxy CIDR matching.

2. **Zero-amplification lazy batch expansion (`C2`):**
   - Acquire `batch_semaphore` upfront in `handle_secure_sendbatch` before iterating `payload.messages`.
   - Cap `content` (`64 KiB`) and `hex_content` (`128 KiB`) per message.
   - Store `Vec<BatchGroup { template: Arc<MtSubmitRequest>, recipients: Vec<CompactString> }>` (bounded by `max_batch_recipients` and `16 MiB` estimated total bytes) and materialize `MtSubmitRequest` lazily inside the bounded dispatch worker.
   - Select against `engine_bg.cancel.cancelled()` in `schedule_at` sleep and the dispatch loop so shutdown cancels sleeping/active batch tasks before `engine.shutdown()`.

3. **Unified hardened HTTP server driver (`H7` HTTP):**
   - Promote already-locked `hyper` and `hyper-util` (MIT, already in `Cargo.lock` via `axum`/`tonic`) as direct dependencies of `smsg-http`.
   - Route both plaintext `TcpListener` and `TlsListener` through one generic `serve_listener_hardened` helper built on `hyper_util::server::conn::auto::Builder` + `TokioTimer` + `GracefulShutdown` + `Arc<Semaphore>` (`4096` max connections, `10s` `http1_header_read_timeout`, `30s`/`15s` HTTP/2 keep-alives, `10s` bounded shutdown drain).

4. **Bounded gRPC `StreamSubmit` & concurrent server drain (`H7` gRPC + `smsg`):**
   - Add `http2_keepalive_interval(30s)` / `http2_keepalive_timeout(15s)` to `tonic::transport::Server::builder()`.
   - Add `max_concurrent_streams` (`512` default) and `stream_idle_timeout` (`300s` default) to `GrpcServerConfig` / `SmsgGatewayServiceConfig`.
   - Select against `engine.cancel.cancelled()` and `stream_idle_timeout` inside `stream_submit`.
   - In `crates/smsg/src/main.rs`, drain all active server tasks concurrently under `DEFAULT_SHUTDOWN_DRAIN_TIMEOUT` (`15s`), aborting stragglers so `engine.shutdown().await` always completes before `SIGKILL`.

5. **Blocking OTLP HTTP exporter (`H13`):**
   - Switch `opentelemetry-otlp` in `Cargo.toml` from `reqwest-client` to `reqwest-blocking-client` (with `reqwest-rustls`), which is `opentelemetry-otlp 0.33.1`'s native default for synchronous OS-thread `BatchSpanProcessor`. Verify construction, export, flush, and drop inside a real Tokio runtime via a loopback test (using `spawn_blocking` for construction/shutdown if `reqwest::blocking::Client` requires non-async drop safety).

6. **CI workflow hardening (`H8`):**
   - Pass all `inputs.*` and `steps.*.outputs.*` through `env:` in `.github/workflows/release.yml`, enforce strict `^v[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.]+)?$` tag validation, scope `permissions` per job, and add top-level `permissions: { contents: read }` to `.github/workflows/ci.yml`.

## Dependency Graph

```text
Task 1: Canonical byte-safe forwarded-IP parser (smsg-core/http/grpc)  [H6] ──┐
Task 2: /secure/sendbatch OOM cap & cancel-aware worker (smsg-http)    [C2] ──┼── Checkpoint 1
Task 3: GitHub Actions injection & permissions hardening (.github/)    [H8] ──┘
                                                                        │
Task 4: Hardened Hyper HTTP server timeouts, cap & drain (smsg-http)   [H7a] ─┐
Task 5: gRPC StreamSubmit caps/cancel + bounded main drain (grpc/smsg) [H7b] ─┼── Checkpoint 2 (Complete)
Task 6: OTLP tracing reqwest-blocking-client reactor fix (Cargo/smsg)  [H13] ─┘
```

## Task List

### Phase 1: Security & Input Boundaries
- [ ] Task 1: Unify byte-safe trusted-proxy client IP extraction across `smsg-core`, `smsg-http`, and `smsg-grpc` (`H6`)
- [ ] Task 2: Eliminate `/secure/sendbatch` memory amplification OOM and make batch workers cancel-aware (`C2`)
- [ ] Task 3: Fix GitHub Actions command injection in `release.yml` and scope workflow permissions (`H8`)

### Checkpoint: After Tasks 1–3
- [ ] `cargo nextest run -p smsg-core -p smsg-http -p smsg-grpc` passes
- [ ] `cargo clippy -p smsg-core -p smsg-http -p smsg-grpc --all-targets -- -D warnings` passes

### Phase 2: Transport Lifecycle, Shutdown & Telemetry
- [ ] Task 4: Add Hyper HTTP/1 header-read timeout, HTTP/2 keep-alive, connection cap, and bounded graceful drain in `smsg-http` (`H7` HTTP)
- [ ] Task 5: Add gRPC `StreamSubmit` concurrency/idle/cancel guards and bounded concurrent shutdown drain in `smsg` (`H7` gRPC & main)
- [ ] Task 6: Fix OTLP distributed tracing Tokio-reactor panic (`reqwest-blocking-client`) and verify loopback export (`H13`)

### Checkpoint: Complete (`ingress-lifecycle-and-ci`)
- [ ] All reproduction tests for `C2`, `H6`, `H7`, `H13` pass
- [ ] Full workspace tests (`cargo nextest run --workspace -E 'not binary(cluster_ha_and_chaos)'`) pass
- [ ] `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo check -p smsg-wasm --target wasm32-unknown-unknown`, and `cargo deny check` pass
- [ ] Fresh-context adversarial code review of `main..HEAD` completed with all Critical/Required findings resolved
- [ ] Ready for patch release **`v0.6.2`**

## Risks and Mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| `reqwest::blocking::Client` inside `opentelemetry-otlp` panics if dropped on a Tokio runtime thread during `telemetry_guard.shutdown()` | High | Test constructing, exporting, flushing, and dropping `SdkTracerProvider` *inside* `#[tokio::test]`; if `Drop` panics on a Tokio thread, wrap init/shutdown in `tokio::task::spawn_blocking` (or run `init_tracing` before entering the Tokio runtime / shutdown after runtime drop). |
| Custom `hyper_util::server::conn::auto::Builder` loop loses `ConnectInfo<SocketAddr>` or breaks TLS hot-reload / HTTP/2 | High | Reuse `Extension(ConnectInfo(remote_addr)).layer(router.clone())` + `TowerToHyperService` and run all existing `smsg-http` TLS hot-reload, legacy, REST, v2, and Admin integration tests unchanged. |
| `hyper-util` feature flags pull unexpected dependencies into `Cargo.lock` | Medium | Inspect `git diff Cargo.lock` and run `cargo deny check` immediately after Task 4 to confirm zero new crates or license changes. |
| `smsg-core` `proxy.rs` compiles on `wasm32-unknown-unknown` | Low | Keep `smsg-core::proxy` pure `std::net` + `ipnet` (zero runtime/tokio deps) and run `cargo check -p smsg-wasm --target wasm32-unknown-unknown`. |

## Open Questions

None — all limits and dependency promotions were approved.
