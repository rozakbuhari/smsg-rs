# Constraints

Last reviewed: 2026-12-14 by @rozakbuhari

Canonical quality contract for `smsg-rs`. Every autonomous task and PR must pass these gates.
Convenience runner: `node scripts/verify.mjs <fast|task|pr>` (or `./scripts/verify.mjs`; mirrors this file — if they drift, this file wins).

## Floor (always enforced, blocks every diff)

Checked by `node scripts/floor-guard.mjs` (exit `0` clean, `1` violation, `2` error):

- No new suppression comments or lint silencers: `#[allow(clippy::...)]`, `#[allow(dead_code)]`, `#[allow(unused...)]`, `#[allow(warnings)]`, `@ts-ignore`, `eslint-disable`, `nosemgrep`, `gitleaks:allow`
- No unfinished stubs: `todo!()`, `unimplemented!()`, `Err(_) => {}`, empty `catch {}`, or new `// TODO` / `# TODO` markers in code
- No skipped or deleted tests: no new `#[ignore]`, no deleted test files, no removed assertions in test files, and no net removal of `#[test]` / `#[tokio::test]` functions
- No silent weakening of security configs: no new `RUSTSEC-*` ignores in `deny.toml` and no new allowlist rules in `.gitleaks.toml` without human review
- No secrets in source (enforced by `gitleaks --redact`, never print secret values)
- This file does not get weakened to make a change pass

## Enforced with numbers (all block on failure)

| Dimension | Rule | Why this number | Checked by | Runs at |
|-----------|------|-----------------|------------|---------|
| Format | 0 formatting diffs (`rustfmt.toml`) | Zero noisy diffs and zero post-push CI format failures | `cargo fmt --all --check` | fast, task, pr, CI |
| Lint & types (Rust) | 0 compiler or Clippy warnings (`clippy.toml`, MSRV 1.100) | Catches UB/correctness/idiom issues early in an autonomous loop | `cargo clippy --workspace --all-targets -- -D warnings` (diff-scoped in `fast`) | fast, task, pr, CI |
| WASM compilation | 0 errors on `wasm32-unknown-unknown` | Prevents native-only deps leaking into browser tools | `cargo check -p smsg-wasm --target wasm32-unknown-unknown` | pr, CI |
| Floor guard | 0 floor violations | Stops agents taking cheap shortcuts to green | `node scripts/floor-guard.mjs` | fast, task, pr |
| Architecture & boundaries | 0 crate DAG violations, 0 cross-project leaks, 0 unapproved product/licensing edits | Enforces crate layering (`smsg-wasm` pure, `smsg-engine` transport-free) and human stop-gates | `node scripts/boundary-guard.mjs` | fast, task, pr |
| Security: secrets *(external)* | 0 leaked secrets | Prevents credentials from ever entering git or transcripts | `gitleaks dir . --redact --no-banner` | fast, task, pr |
| Security: dependencies *(external)* | 0 unexempted RustSec advisories, 0 disallowed licenses, 0 unknown sources | External vulnerability & license oracle (`deny.toml`) | `cargo deny check` | pr, CI |
| Coverage: changed Rust lines | >= 80.0% of changed instrumented `crates/*/src/**/*.rs` lines covered | High enough to force real tests on every change, low enough to allow error plumbing | `cargo llvm-cov nextest` + `node scripts/diff-coverage.mjs --changed-min 80.0` | task, pr |
| Coverage: SMPP server core | >= 92.0% line coverage on `crates/smsg-smpp/src/session/server/` | Matches existing CI gate on protocol state machine | `node scripts/diff-coverage.mjs --smpp-server-min 92.0 --require-smpp-server` | pr, CI |
| Coverage: workspace ratchet | >= 73.37% workspace Rust line coverage (baseline `73.87%`, 0.5% tolerance) | Prevents steady coverage decay without blocking on inherited gaps | `node scripts/diff-coverage.mjs --workspace-min 73.37` | pr |
| Contracts: Protobuf *(external)* | 0 lint errors and 0 breaking changes against `main` | Protects frozen `smsg.v2` gRPC contract | `buf lint && buf breaking --against '.git#branch=main'` | task (if `proto/` touched), pr, CI |
| Docs & reference freshness | 0 drift in generated SMPP/OpenAPI/gRPC reference docs and 0 broken Starlight links | Eliminates post-push `docs.yml` CI breaks | `node site/scripts/generate-smpp-reference.mjs && node site/scripts/sync-api-specs.mjs && git diff --exit-code` (+ `npm --prefix site run build` in `pr`/`CI`) | task (if sources touched), pr, CI |
| Learnings schema | 0 malformed entries or duplicate IDs in `docs/learnings/` | Keeps dynamic learnings retrieval reliable without bloating `AGENTS.md` | `node scripts/learnings.mjs validate` | fast (if `docs/learnings/` touched), pr |
| Harness script tests | 0 failing `scripts/tests/*.test.mjs` cases | Ensures diff/learnings/todo guard scripts cannot silently regress | `node --test scripts/tests/*.test.mjs` | fast (if `scripts/` touched), pr |
| Cluster chaos & deploy manifests | 0 test failures in Docker NATS+Postgres chaos tests; valid Compose, Dockerfile, Helm, Grafana JSON | Too heavy for local task loop (~90s budget), enforced before merge in CI | `.github/workflows/ci.yml` (`test` + `deploy-check`) | CI |

## Measured baseline (ratchets)

Measured on `main` (`0bcc857`, `v0.6.1`) on 2026-12-14 (`cargo llvm-cov nextest --workspace -E 'not binary(cluster_ha_and_chaos)'`):

| Metric | Today | Direction | Tolerance |
|--------|-------|-----------|-----------|
| Workspace Rust line coverage | 73.87% (39,294 / 53,192) | must not fall | 0.5% (enforced at `>= 73.37%`) |
| `crates/smsg-smpp/src/session/server/` line coverage | 92.68% (1,316 / 1,420) | must not fall below 92.0% | hard floor `92.0%` |

## Stage Budgets

| Stage | Command | Target budget | When to run |
|-------|---------|---------------|-------------|
| Fast | `node scripts/verify.mjs fast` | `< 15s` | After every code edit |
| Task | `node scripts/verify.mjs task` | `<= 90s` | Before committing each atomic task |
| Pre-PR | `node scripts/verify.mjs pr` | `~2–4 min` | Before opening or updating a PR |
| CI | `.github/workflows/ci.yml` + `docs.yml` | Unlimited | On every PR and push to `main` |

## Human Stop-Gates (never bypass autonomously)

1. **Product / licensing / roadmap / breaking API changes:** Editing `LICENSE-*`, `NOTICE`, `ROADMAP.md`, `CONTRIBUTING.md`, `SECURITY.md`, adding licensing/open-core positioning to `README.md` or `site/`, or introducing breaking `proto/smsg/v2` or `smsg.toml` changes requires explicit owner approval (`SMSG_HUMAN_APPROVED_BOUNDARY=1`).
2. **Merging & releasing:** Agents may open a green, adversarially reviewed PR, but **never** merge to `main` or push release tags without explicit owner confirmation.

## Exceptions

Tracked time-boxed exceptions to this file (max lifetime: 90 days; adding a row requires human review):

| ID | Rule | Path | Reason | Owner | Expires |
|----|------|------|--------|-------|---------|

*(Pre-existing RustSec dependency advisory ignores with review dates live in `deny.toml` and are guarded by `scripts/floor-guard.mjs`.)*
