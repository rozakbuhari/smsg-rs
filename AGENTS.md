# AGENTS.md — `smsg-rs`

Read [CONSTRAINTS.md](CONSTRAINTS.md) before writing code. Do not weaken it to make a change pass.

## Verification Loop (Required)

- **After edits (`< 15s`):** `node scripts/verify.mjs fast`
- **Before committing a task (`<= 90s`):** `node scripts/verify.mjs task`
- **Before opening/updating a PR:** `node scripts/verify.mjs pr`

All scripts auto-share the primary repo's `CARGO_TARGET_DIR` when run inside a linked git worktree so multi-GB Rust build caches are not duplicated.

## Human Stop-Gates

Stop and ask the owner before:
1. Editing `LICENSE-*`, `NOTICE`, `ROADMAP.md`, `CONTRIBUTING.md`, `SECURITY.md`, or adding licensing/commercial positioning to `README.md` / `site/`.
2. Making breaking changes to `proto/smsg/v2/gateway.proto`, `crates/smsg-http/openapi/v2.json`, or `smsg.toml` schema v1.
3. Merging any PR to `main` or creating/pushing release tags.

## Workspace Architecture Rules

- `smsg-core` has zero workspace dependencies.
- `smsg-wasm` depends only on `smsg-core`, `smsg-smpp`, `smsg-sms` (must compile on `wasm32-unknown-unknown`).
- `smsg-engine` must never depend on `smsg-http`, `smsg-grpc`, `smsg-sim`, or `smsg`.
- Never copy names, URLs, or credentials from unrelated personal projects into this repository.

## Learnings & Task Loop

- **Before planning or coding:** query relevant past lessons with `node scripts/learnings.mjs search --crate <pkg> --format md` (stored in `docs/learnings/`, never dump them here).
- **After non-obvious bugs, CI fixes, or review findings:** capture 0–2 reusable lessons with `node scripts/learnings.mjs add ...` and verify via `node scripts/learnings.mjs validate`.
- **Fresh-context module execution (Antigravity CLI):** run `workflows/task-loop.py` via `run_workflow` against an approved spec + `tasks/todo.md` (`node scripts/parse-todo.mjs`) to execute one fresh agent per task, run `verify.mjs pr`, run adversarial review, compound learnings, and open a ready-for-review PR.
