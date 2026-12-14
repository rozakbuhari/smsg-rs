# Spec: `ingress-lifecycle-and-ci` — V1

- **Capability Map Module:** `ingress-lifecycle-and-ci` ([capability-map.md](capability-map.md))
- **Audit Findings Addressed:** `C2`, `H6`, `H7`, `H8`, `H13`
- **Target Patch Release:** `v0.6.2`
- **Status:** Shipped (`v0.6.2`)

---

## Objective

Eliminate five critical/high availability, security, runtime-crash, and CI supply-chain defects across the HTTP/gRPC ingress surfaces, process shutdown lifecycle, OTLP telemetry exporter, and GitHub Actions workflows:

1. **Eliminate ~10,000× memory amplification OOM in `POST /secure/sendbatch` (`C2`):** Prevent a single ~2 MiB batch JSON request from cloning `MtSubmitRequest` 10,000 times (~19 GiB RAM), acquire the batch concurrency permit before parsing/storing recipients, and cancel sleeping/active `/secure/sendbatch` tasks cleanly on gateway shutdown.
2. **Eliminate trusted-proxy client IP spoofing (`H6`):** Fix RFC 7230 non-ASCII `obs-text` `X-Forwarded-For` bypasses, stop unsafe fallbacks to `X-Real-IP` when `X-Forwarded-For` is present, support `[IPv6]`/`:port` tokens, read rightmost `X-Real-IP` when used, and unify HTTP & gRPC extraction on one shared canonical helper.
3. **Add HTTP/gRPC Slowloris & connection/stream protections and bounded graceful shutdown drain (`H7`):** Enforce HTTP/1 header-read timeouts, HTTP/2 keep-alives, concurrent connection limits, gRPC `StreamSubmit` concurrency/idle/cancellation guards, and a concurrent bounded server drain timeout in `smsg` so `engine.shutdown().await` (WAL flush, ledger checkpoint, HA lease release) is guaranteed to execute before `SIGKILL`.
4. **Fix OTLP distributed tracing runtime panic (`H13`):** Resolve the `there is no reactor running` panic caused by running async `opentelemetry-otlp` (`reqwest-client`) inside synchronous OS-thread `BatchSpanProcessor`.
5. **Fix GitHub Actions command injection & overbroad token permissions (`H8`):** Eliminate shell interpolation of `${{ inputs.tag }}` / `${{ steps.tag.outputs.name }}` in `.github/workflows/release.yml`, validate release tags strictly, scope write permissions per job in `release.yml`, and add top-level read-only permissions to `ci.yml`.

---

## Tech Stack

- **Language:** Rust `1.100+`, Edition 2024
- **Crates & files modified:**
  - `smsg-core` (shared byte-safe forwarded-IP parser, zero new deps)
  - `smsg-http` (promote already-locked transitive `hyper 1` and `hyper-util 0.1` with `server-auto`, `tokio` features to direct deps — **zero new transitive crates** added to `Cargo.lock`)
  - `smsg-grpc` (`tonic 0.14`, `tokio 1.44`, `tokio-util 0.7`)
  - `smsg` (`Cargo.toml` switch `opentelemetry-otlp` feature `reqwest-client` → `reqwest-blocking-client`, `crates/smsg/src/main.rs`)
  - `.github/workflows/release.yml`, `.github/workflows/ci.yml`

---

## Commands

```bash
# Focused unit & integration tests (TDD loop)
cargo nextest run -p smsg-core -p smsg-http -p smsg-grpc -p smsg

# Full CI verification gates
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo check -p smsg-wasm --target wasm32-unknown-unknown
cargo deny check
cargo nextest run --workspace -E 'not binary(cluster_ha_and_chaos)'
```

---

## Project Structure

```text
Cargo.toml                                     → Promote hyper/hyper-util (already in Cargo.lock); switch opentelemetry-otlp to reqwest-blocking-client
crates/smsg-core/src/proxy.rs (or lib.rs)      → Canonical byte-safe extract_forwarded_client_ip helper shared by smsg-http & smsg-grpc
crates/smsg-http/Cargo.toml                    → Direct hyper & hyper-util deps (for header_read_timeout / auto builder)
crates/smsg-http/src/proxy.rs                  → Delegate to canonical byte-safe extractor + fix IPv4-mapped CIDR check
crates/smsg-http/src/rest.rs                   → Arc-shared batch templates, lazy per-recipient expansion, content size cap, permit-before-expand, cancel-aware sleep/dispatch
crates/smsg-http/src/tls.rs                    → Hyper auto::Builder with http1_header_read_timeout, HTTP/2 keep-alive, connection cap semaphore, bounded drain
crates/smsg-grpc/src/service.rs                → Delegate IP extraction to canonical helper; StreamSubmit concurrency cap, idle timeout, engine.cancel select!
crates/smsg-grpc/src/lib.rs                    → Configure HTTP/2 keep-alive & max concurrent streams in GrpcServerConfig
crates/smsg/src/main.rs                        → Concurrent bounded shutdown drain (15s) before engine.shutdown(); OTLP smoke test
.github/workflows/release.yml                  → Pass tag inputs/outputs via env:, validate semver tag regex, per-job minimal permissions
.github/workflows/ci.yml                       → Add top-level permissions: { contents: read }
```

---

## Code Style

Follow existing workspace Rust conventions (`rustfmt.toml`, `clippy.toml`, Edition 2024, zero `unwrap()` in production paths, explicit constants, structured `tracing` logs):

```rust
/// Parses a single forwarded IP token, tolerating optional IPv6 brackets (`[2001:db8::1]`)
/// and optional `:port` suffixes (`203.0.113.5:54321` or `[2001:db8::1]:443`).
pub fn parse_forwarded_ip_token(raw: &[u8]) -> Option<IpAddr> {
    let trimmed = trim_ascii_whitespace(raw);
    let s = std::str::from_utf8(trimmed).ok()?;
    if s.is_empty() {
        return None;
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Some(canonical_ip(ip));
    }
    if let Ok(sock) = s.parse::<SocketAddr>() {
        return Some(canonical_ip(sock.ip()));
    }
    let unbracketed = s.strip_prefix('[')?.strip_suffix(']')?;
    unbracketed.parse::<IpAddr>().ok().map(canonical_ip)
}
```

---

## Detailed Design Requirements

### 1. `/secure/sendbatch` Memory Cap, Lazy Expansion & Shutdown Tracking (`C2`)
- **Permit before expansion:** Acquire `state.batch_semaphore.clone().try_acquire_owned()` *before* parsing `payload.messages` and expanding recipients (returning `429` immediately when saturated).
- **Per-message content bounds:** In `handle_secure_sendbatch`, enforce `MAX_BATCH_CONTENT_BYTES = 65_536` on `content` and `MAX_BATCH_HEX_CONTENT_BYTES = 131_072` on `hex_content` (both in `globals` and per-message overrides), returning `400 Bad Request` when exceeded.
- **Zero-amplification lazy expansion:** Replace `expanded: Vec<MtSubmitRequest>` with compact `Vec<BatchGroup { template: Arc<MtSubmitRequest>, recipients: Vec<CompactString> }>` (sharing immutable `content`, `hex_content`, `dlr_url`, `tags`, `custom_tlvs` via `Arc`, capped at `max_batch_recipients` recipients and `MAX_BATCH_MEMORY_BYTES = 16 * 1024 * 1024` estimated payload bytes). Materialize each `MtSubmitRequest` lazily inside the `BATCH_DISPATCH_CONCURRENCY` worker loop right before calling `engine.submit_mt(...)`.
- **Cancel-aware teardown:** Inside the background batch task, wrap `tokio::time::sleep(wait)` and the dispatch loop in `tokio::select!` against `engine_bg.cancel.cancelled()` so gateway shutdown immediately exits sleeping/pending batch tasks rather than submitting concurrently with `engine.shutdown()`.

### 2. Byte-Safe Trusted-Proxy Client IP Extraction (`H6`)
- Add a shared `smsg_core::extract_forwarded_client_ip<'a, I, J>(peer_ip: IpAddr, trusted_proxies: &[IpNet], xff_headers: I, real_ip_headers: J) -> IpAddr` (where `I`, `J` yield raw `&'a [u8]` header values):
  1. Normalize `peer_ip` (`::ffff:a.b.c.d` → `a.b.c.d`) and check `is_trusted_proxy(peer_ip, trusted_proxies)` matching **both** raw `peer_ip` and canonicalized IPv4 against every CIDR. If untrusted or `trusted_proxies` is empty, return canonical `peer_ip`.
  2. Track `let mut saw_xff_header = false;`. Collect all raw `X-Forwarded-For` header byte slices; iterate headers in reverse (rightmost header first) and split each slice on `b','` right-to-left so non-ASCII `obs-text` bytes on the left of a header can **never** invalidate proxy-appended IPs on the right.
  3. Parse each rightmost token via `parse_forwarded_ip_token` (supporting bare IPv4/IPv6, `[IPv6]`, `IPv4:port`, `[IPv6]:port`). Return the first valid untrusted IP; if a malformed token is hit after at least one valid trusted hop, return the leftmost valid trusted hop; if no valid hop exists, fall back to canonical `peer_ip` — **never** fall back to `X-Real-IP` when `saw_xff_header == true`.
  4. Only when `!saw_xff_header`, inspect the **rightmost** (`last()`) `X-Real-IP` header via `parse_forwarded_ip_token`; otherwise return canonical `peer_ip`.
- Wire both `crates/smsg-http/src/proxy.rs` and `crates/smsg-grpc/src/service.rs` to call `smsg_core::extract_forwarded_client_ip`.

### 3. HTTP/gRPC Slowloris & Stream Limits + Bounded Graceful Shutdown (`H7`)
- **HTTP server (`crates/smsg-http/src/tls.rs`):**
  - Replace bare `axum::serve` inside `serve_http_reloadable` / `serve_http_with_reloadable_tls` with a shared `serve_http_incoming` driver using `hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())`:
    - `http1().timer(TokioTimer::new()).header_read_timeout(DEFAULT_HTTP_HEADER_READ_TIMEOUT)` (`10s`)
    - `http2().timer(TokioTimer::new()).keep_alive_interval(Some(Duration::from_secs(30))).keep_alive_timeout(Duration::from_secs(15))`
    - Bounded concurrent connections via `Arc<Semaphore>::new(DEFAULT_HTTP_MAX_CONNECTIONS)` (`4096`)
    - Graceful shutdown using `hyper_util::server::graceful::GracefulShutdown` bounded by `DEFAULT_HTTP_SHUTDOWN_DRAIN_TIMEOUT` (`10s`) so a single stalled keep-alive/Slowloris socket cannot hang `serve_http*` indefinitely.
- **gRPC server (`crates/smsg-grpc/src/lib.rs`, `src/service.rs`):**
  - Configure `tonic::transport::Server::builder()` with `.http2_keepalive_interval(Some(Duration::from_secs(30)))` and `.http2_keepalive_timeout(Some(Duration::from_secs(15)))`.
  - Add `max_concurrent_streams: usize` (default `512`) and `stream_idle_timeout: Duration` (default `300s`) to `GrpcServerConfig` / `SmsgGatewayServiceConfig` (backward-compatible `Default`).
  - In `stream_submit`: acquire a permit from `stream_semaphore` (returning `Status::resource_exhausted` when full, held for the stream's lifetime), select against `engine.cancel.cancelled()` and `stream_idle_timeout` while reading inbound items so idle/open streams terminate cleanly on shutdown.
- **Gateway shutdown orchestration (`crates/smsg/src/main.rs`):**
  - On `SIGTERM`/`SIGINT` (`cancel.cancel()`), drain `sighup_task`, `tls_watcher_task`, and all active listener tasks (`legacy_task`, `rest_task`, `admin_task`, `metrics_task`, `smpp_task`, `smpp_tls_task`, `grpc_task`) **concurrently** under a bounded `DEFAULT_SHUTDOWN_DRAIN_TIMEOUT = Duration::from_secs(15)` timeout, aborting any straggler listener handles if the timeout elapses, so `engine.shutdown().await` is **always** executed before K8s `terminationGracePeriodSeconds` / systemd `SIGKILL`.

### 4. OTLP Distributed Tracing Reactor Fix (`H13`)
- In workspace `Cargo.toml`, switch `opentelemetry-otlp`'s HTTP client feature from `reqwest-client` to `reqwest-blocking-client` (keeping `trace`, `http-proto`, `reqwest-rustls`) so the synchronous OS-thread `BatchSpanProcessor` executes blocking HTTP exports safely without requiring a Tokio reactor on its worker thread.
- In `crates/smsg/src/main.rs`: wrap `telemetry_guard.shutdown()` safely (and add an integration/unit test that builds a real `SdkTracerProvider` with `opentelemetry_otlp::SpanExporter::builder().with_http().with_endpoint(...)` pointed at a local loopback listener, emits a traced span, calls `force_flush`/`shutdown`, and verifies zero panic and an actual HTTP POST delivery!).

### 5. GitHub Actions Command Injection & Least-Privilege Permissions (`H8`)
- In `.github/workflows/release.yml`:
  - Set top-level `permissions: { contents: read }`.
  - Add job-level `permissions:` only where needed (`docker-build` / `docker-manifest`: `contents: read, packages: write`; `publish-release`: `contents: write`).
  - Pass `${{ inputs.tag }}`, `${{ steps.tag.outputs.name }}`, and `${{ steps.meta.outputs.tags }}` strictly via `env:` variables in every `run:` step (zero direct `${{ ... }}` interpolation inside bash).
  - Validate the resolved release tag against `^v[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.]+)?$` in `Resolve release tag`, failing fast on any invalid tag.
- In `.github/workflows/ci.yml`:
  - Add top-level `permissions: { contents: read }`.

---

## Testing Strategy

Follow strict Red-Green-Refactor TDD (`test-driven-development`):

| Target | Test Level | Required Reproduction / Regression Cases |
|---|---|---|
| `C2` (`sendbatch` OOM & shutdown) | Integration (`smsg-http`) | (1) Request with `globals.content` > `64 KiB` rejected with `400 Bad Request`; (2) 10,000-recipient batch with `Arc`-shared template succeeds without multi-GB allocation; (3) Sleeping `schedule_at` batch exits immediately when `engine.cancel.cancel()` fires (permit released). |
| `H6` (Trusted-proxy XFF/X-Real-IP) | Unit (`smsg-core`, `smsg-http`, `smsg-grpc`) | (1) `X-Forwarded-For: \x80, 198.51.100.7` + `X-Real-IP: 10.0.0.99` extracts `198.51.100.7` (ignores `X-Real-IP`, not broken by `obs-text`); (2) Fully malformed XFF + `X-Real-IP` falls back to `peer_ip`, NOT `X-Real-IP`; (3) `[2001:db8::1]:443` and `203.0.113.5:54321` parse cleanly; (4) Multiple `X-Real-IP` headers (with no XFF) use the rightmost; (5) IPv4-mapped trusted proxy CIDR (`::ffff:10.0.0.0/104`) matches in both HTTP and gRPC. |
| `H7` (HTTP/gRPC timeouts & shutdown) | Integration (`smsg-http`, `smsg-grpc`) | (1) Slowloris TCP client sending partial HTTP/1 headers (`GET /ping HTTP/1.1\r\n`) without `\r\n\r\n` is disconnected when `header_read_timeout` fires; (2) Stalled open connection does not hang `serve_http` shutdown past drain timeout; (3) Open idle gRPC `StreamSubmit` terminates immediately when `engine.cancel.cancel()` fires, and exceeding `max_concurrent_streams` returns `RESOURCE_EXHAUSTED`. |
| `H13` (OTLP exporter) | Unit/Integration (`smsg`) | Initializing OTLP exporter against a local `TcpListener`, recording a span, and flushing/shutting down succeeds with zero Tokio-reactor panic and delivers an HTTP POST to `/v1/traces`. |
| `H8` (CI workflows) | Static validation | Verify zero `${{ inputs.` / `${{ steps.` inside `run:` blocks in `.github/workflows/release.yml` and valid YAML + minimal permissions in both workflows. |

---

## Boundaries

- **Always:**
  - Write failing reproduction tests before changing production code.
  - Keep `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo check -p smsg-wasm --target wasm32-unknown-unknown`, `cargo deny check`, and `cargo nextest` passing.
  - Preserve backward compatibility on `HttpServerOptions::default()`, `GrpcServerConfig::default()`, and existing HTTP/gRPC response contracts.
- **Ask first:**
  - Adding any crate not already present in `Cargo.lock` (`hyper` and `hyper-util` are already in `Cargo.lock`, MIT licensed).
  - Changing any `proto/smsg/v2/gateway.proto` message or RPC signature (not needed for this module).
- **Never:**
  - Touch storage/cluster HA modules (`standalone-storage-durability`, `billing-and-cluster-ledger`, `cluster-ha-and-delivery`) or Wave 3/4 items in this module.
  - Skip, weaken, or delete existing tests.

---

## Success Criteria

1. All reproduction tests (`C2`, `H6`, `H7`, `H13`) fail before implementation and pass after implementation.
2. `cargo nextest run --workspace -E 'not binary(cluster_ha_and_chaos)'`, `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo check -p smsg-wasm --target wasm32-unknown-unknown`, and `cargo deny check` all pass cleanly.
3. Fresh-context 5-axis code review of `main..HEAD` completes with all Critical/Required issues resolved.
4. Released as patch **`v0.6.2`** via PR → CI green → merge → tag & push `v0.6.2`.

---

## Out of Scope (Deferred)

- Per-user `/secure/sendbatch` semaphore isolation (`H4` — Wave 3).
- Global DLR/MO webhook semaphore isolation (`H5` — Wave 3).
- Unauthenticated `/metrics` default & `grpc.reflection` toggle (`M6` — Wave 4).
- gRPC omitted `coding` GSM-7/UCS-2 auto-detection (`M7` — Wave 4).
- Standalone & cluster storage/billing/HA modules (`standalone-storage-durability`, `billing-and-cluster-ledger`, `cluster-ha-and-delivery`).

---

## Open Questions

1. **Direct workspace deps (`hyper` & `hyper-util`):** Both are already in `Cargo.lock` (pulled in by `axum 0.8` and `tonic 0.14`, MIT licensed), so promoting them to direct dependencies of `smsg-http` adds zero new crates to the lockfile and enables `http1_header_read_timeout` + bounded graceful drain. Confirm this is okay?
2. **Default caps:** Are `MAX_BATCH_CONTENT_BYTES = 64 KiB`, `DEFAULT_HTTP_HEADER_READ_TIMEOUT = 10s`, `DEFAULT_HTTP_MAX_CONNECTIONS = 4096`, `DEFAULT_GRPC_MAX_CONCURRENT_STREAMS = 512`, and `DEFAULT_SHUTDOWN_DRAIN_TIMEOUT = 15s` good defaults for your workloads?
