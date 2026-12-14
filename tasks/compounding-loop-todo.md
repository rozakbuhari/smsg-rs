# Tasks: `compounding-loop`

Plan: [tasks/compounding-loop-plan.md](compounding-loop-plan.md) · Spec: [spec/SPEC-compounding-loop.md](../spec/SPEC-compounding-loop.md)

---

## Task 1: Build `scripts/learnings.mjs` CLI with unit/integration tests

**Description:** Implement zero-dependency Node ESM CLI `scripts/learnings.mjs` supporting `validate`, `list [--category <cat>]`, `search [--crate <pkg>]... [--tag <tag>]... [--query <text>] [--limit 8] [--format md|json]`, and `add --category <cat> --title "<title>" --crates <c1,c2> --tags <t1,t2> [--severity high|medium|low]`. Enforce strict frontmatter schema, unique `L-NNN` IDs, allowed categories (`architecture`, `security`, `performance`, `ci-infra`, `testing`, `protocol`, `workflow`), valid workspace crate names (or `workspace`), and all four required markdown headings (`## Symptom`, `## Root Cause`, `## Rule / Prevention`, `## Verification`). Exit `0` clean, `1` validation error, `2` usage/runtime error. Write failing-first tests in `scripts/tests/learnings.test.mjs`.

**Acceptance criteria:**
- [x] `validate` passes on well-formed entries and fails (`exit 1`) on malformed frontmatter, duplicate IDs, unknown category/severity/crate, or missing required headings.
- [x] `search` ranks exact crate/tag matches ahead of keyword hits, honors `--limit`, and emits compact `md` or structured `json`.
- [x] `add` scaffolds a dated file with the next sequential `L-NNN` ID that immediately passes `validate` once placeholders are filled (or has valid non-stub sections).

**Verification:**
- [x] Tests pass: `node --test scripts/tests/learnings.test.mjs`
- [x] Guard check: `node scripts/floor-guard.mjs && node scripts/boundary-guard.mjs`

**Dependencies:** None

**Files likely touched:**
- `scripts/learnings.mjs`
- `scripts/tests/learnings.test.mjs`

**Estimated scope:** Medium (2 files)

---

## Task 2: Seed `docs/learnings/` with `README.md` and 5 real `smsg-rs` learnings

**Description:** Create `docs/learnings/README.md` documenting the learning format, categories, and CLI usage, and author 5 real, concise `smsg-rs` learnings derived from verified past sessions: (1) `L-001` shared `CARGO_TARGET_DIR` across linked git worktrees, (2) `L-002` `buf-setup-action` `github_token` rate limits & generated docs drift, (3) `L-003` `mimalloc` global allocator for glibc arena RSS bloat, (4) `L-004` multiplexed non-blocking SMPP writes & pre-bind `enquire_link` caps, and (5) `L-005` human stop-gates on product/licensing docs & cross-project leak prevention.

**Acceptance criteria:**
- [x] `node scripts/learnings.mjs validate` exits `0` with all 5 seeded entries valid.
- [x] `node scripts/learnings.mjs search --crate smsg-smpp --format md` returns `L-004` (plus workspace-scoped rules if within limit) in compact form.
- [x] Zero cross-project leaks or secrets (passes `boundary-guard.mjs` and `gitleaks`).

**Verification:**
- [x] Validate: `node scripts/learnings.mjs validate`
- [x] Search check: `node scripts/learnings.mjs search --crate smsg-smpp --format md`
- [x] Fast check: `node scripts/verify.mjs fast`

**Dependencies:** Task 1

**Files likely touched:**
- `docs/learnings/README.md`
- `docs/learnings/ci-infra/2026-12-14-worktree-cargo-target-dir.md`
- `docs/learnings/ci-infra/2026-12-14-ci-buf-token-and-docs-drift.md`
- `docs/learnings/performance/2026-12-14-mimalloc-glibc-arena-rss.md`
- `docs/learnings/protocol/2026-12-14-smpp-nonblocking-writes.md`
- `docs/learnings/workflow/2026-12-14-human-gates-and-leak-guards.md`

**Estimated scope:** Medium (6 small markdown files)

---

## Task 3: Build `scripts/parse-todo.mjs` CLI with unit/integration tests

**Description:** Implement zero-dependency Node ESM CLI `scripts/parse-todo.mjs` supporting `list [--todo tasks/todo.md] [--pending-only]`, `next [--todo tasks/todo.md]`, and `mark-done <task-number> [--todo tasks/todo.md]`. Parse `## Task N: <title>` blocks including description, acceptance criteria checkboxes, verification checkboxes, dependencies, files likely touched, and inferred workspace crates. Write failing-first tests in `scripts/tests/parse-todo.test.mjs`.

**Acceptance criteria:**
- [x] `list` accurately parses both `tasks/todo.md` and `tasks/compounding-loop-todo.md` into JSON with `id`, `title`, `done`, `crates`, `files`, `dependencies`, and `body`.
- [x] `next` returns the first unchecked task (exit `0`), or `{"done": true, "task": null}` when all tasks are complete.
- [x] `mark-done <N>` flips only Task `N`'s `- [ ]` lines to `- [x]` without altering any other section or task.

**Verification:**
- [x] Tests pass: `node --test scripts/tests/parse-todo.test.mjs`
- [x] Real file check: `node scripts/parse-todo.mjs list --todo tasks/compounding-loop-todo.md`
- [x] Guard check: `node scripts/floor-guard.mjs && node scripts/boundary-guard.mjs`

**Dependencies:** None

**Files likely touched:**
- `scripts/parse-todo.mjs`
- `scripts/tests/parse-todo.test.mjs`

**Estimated scope:** Small (2 files)

---

## Checkpoint: After Tasks 1–3
- [x] `node --test scripts/tests/*.test.mjs` passes
- [x] `node scripts/learnings.mjs validate` passes
- [x] `node scripts/parse-todo.mjs list --todo tasks/compounding-loop-todo.md` parses all 5 tasks cleanly

---

## Task 4: Build `workflows/task-loop.py` fresh-context Antigravity orchestrator

**Description:** Implement `workflows/task-loop.py` for Antigravity's `run_workflow` tool with 6 phases: (1) Discover pending tasks via `scripts/parse-todo.mjs` and retrieve relevant learnings via `scripts/learnings.mjs search`, (2) Sequential fresh-context `agent()` per pending task (TDD + `verify.mjs task` + atomic commit + `parse-todo.mjs mark-done`), halting immediately on `blocked_human_gate` or `failed`, (3) Run `node scripts/verify.mjs pr` (+ at most 1 fresh-context fixer round if red), (4) Fresh-context adversarial reviewer on `<base_ref>..HEAD` (max 2 fix/re-review rounds), (5) Fresh-context compounder capturing 0–2 non-obvious lessons into `docs/learnings/` and committing directly onto the feature branch, and (6) Push branch and open a ready-for-review PR (`gh pr create`) — hard-stopping before any merge or release tag. Support `dry_run: true` for non-mutating verification.

**Acceptance criteria:**
- [x] `python3 -c 'import ast; compile(open("workflows/task-loop.py").read(), "workflows/task-loop.py", "exec", flags=ast.PyCF_ALLOW_TOP_LEVEL_AWAIT)'` passes cleanly.
- [x] Enforces fresh `agent()` context per task, per adversarial review, and per compound pass with strict JSON `schema` outputs.
- [x] Halts cleanly on `blocked_human_gate` or unrecovered failure; never merges to `main` or creates/pushes tags.
- [x] Supports `Args`: `spec_path`, `todo_path` (default `tasks/todo.md`), `plan_path` (default `tasks/plan.md`), `base_ref` (default `origin/main`), `max_tasks` (optional), `open_pr` (default `true`), `dry_run` (default `false`).

**Verification:**
- [x] Syntax check: `python3 -c 'import ast; compile(open("workflows/task-loop.py").read(), "workflows/task-loop.py", "exec", flags=ast.PyCF_ALLOW_TOP_LEVEL_AWAIT)'`
- [x] Guard check: `node scripts/floor-guard.mjs && node scripts/boundary-guard.mjs`

**Dependencies:** Tasks 1, 2, 3

**Files likely touched:**
- `workflows/task-loop.py`

**Estimated scope:** Medium (1 file)

---

## Task 5: Wire learnings validation & script tests into `scripts/verify.mjs`, `CONSTRAINTS.md`, and `AGENTS.md`

**Description:** Update `scripts/verify.mjs` so `fast`/`task`/`pr` automatically run `node scripts/learnings.mjs validate` whenever `docs/learnings/` or `scripts/learnings.mjs` change, and run `node --test scripts/tests/*.test.mjs` whenever `scripts/` changes. Add the learnings validation and script-tests rows to `CONSTRAINTS.md` (tightening only — never loosening existing rules), and add a concise `## Learnings & Task Loop` section to `AGENTS.md` (keeping `AGENTS.md` strictly `< 80` lines).

**Acceptance criteria:**
- [x] `node scripts/verify.mjs fast` runs `learnings.mjs validate` and `node --test scripts/tests/*.test.mjs` cleanly on this branch.
- [x] `node scripts/floor-guard.mjs` reports clean (confirming `CONSTRAINTS.md` was only tightened, never weakened).
- [x] `wc -l AGENTS.md` is `< 80` lines.

**Verification:**
- [x] Fast gate: `node scripts/verify.mjs fast`
- [x] Line count check: `wc -l AGENTS.md`
- [x] Script tests: `node --test scripts/tests/*.test.mjs`

**Dependencies:** Tasks 1, 2, 3, 4

**Files likely touched:**
- `scripts/verify.mjs`
- `CONSTRAINTS.md`
- `AGENTS.md`

**Estimated scope:** Small (3 files)

---

## Checkpoint: Complete
- [x] `node --test scripts/tests/*.test.mjs` passes
- [x] `node scripts/learnings.mjs validate` passes
- [x] `python3 -c 'import ast; compile(open("workflows/task-loop.py").read(), "workflows/task-loop.py", "exec", flags=ast.PyCF_ALLOW_TOP_LEVEL_AWAIT)'` passes
- [x] `node scripts/verify.mjs fast` passes cleanly
- [x] Ready to push and open ready-for-review PR
