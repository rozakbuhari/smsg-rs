# Spec: Compounding Learnings Log & Fresh-Context Task Loop — V1

- **Status:** Approved (2026-12-14)
- **Intent:** [docs/intent/agentic-harness.md](../docs/intent/agentic-harness.md)
- **Quality Contract:** [CONSTRAINTS.md](../CONSTRAINTS.md)

---

## Objective

Complete the second half of the `smsg-rs` agentic harness so multi-task modules (starting with Wave 1–2 `ingress-lifecycle-and-ci` and beyond) can run **hands-off from approved tasks to a green, adversarially reviewed PR** without context rot or repeated mistakes:

1. **Compounding Learnings Log (`docs/learnings/` + `scripts/learnings.mjs`):** A lightweight, version-controlled, frontmatter-indexed knowledge base queried dynamically by crate/tag so `AGENTS.md` stays lean (`< 100` lines) while past bugs, CI fixes, and operational gotchas automatically inform future runs.
2. **Task State CLI (`scripts/parse-todo.mjs`):** A deterministic parser/updater for `tasks/todo.md` so both Antigravity workflows and any external agent read and check off atomic tasks cleanly.
3. **Fresh-Context Task-Per-Task Antigravity Workflow (`workflows/task-loop.py`):** A reusable Antigravity `run_workflow` script that executes each unchecked task in a **brand-new agent context**, runs `node scripts/verify.mjs task` + atomic commit per task, runs `node scripts/verify.mjs pr`, runs an independent **adversarial reviewer**, captures non-obvious lessons into `docs/learnings/`, and opens a green PR while strictly respecting human stop-gates.

---

## Tech Stack

- **Repo CLIs & validators:** Zero-dependency Node ESM (`Node >= 20`, stdlib only, `.mjs`) — consistent with `scripts/verify.mjs`, `scripts/floor-guard.mjs`, `scripts/boundary-guard.mjs`, `scripts/diff-coverage.mjs`, and `site/scripts/*.mjs`.
- **Antigravity workflow orchestrator:** Python `3.8+` (`workflows/task-loop.py`) — strictly required by Antigravity CLI's `run_workflow` tool runtime (`agent`, `phase`, `log`, `call_tool`, `args`). All data parsing and verification calls delegate to the `.mjs` scripts so repo tooling remains Node-first and tool-agnostic.
- **Test runner (scripts):** Built-in `node --test` (zero external test dependencies).

---

## Commands

```bash
# Learnings CLI (tool-agnostic, zero-dep Node ESM)
node scripts/learnings.mjs validate
node scripts/learnings.mjs list [--category <cat>]
node scripts/learnings.mjs search [--crate <pkg>]... [--tag <tag>]... [--query <text>] [--limit 8] [--format md|json]
node scripts/learnings.mjs add --category <cat> --title "<title>" --crates <c1,c2> --tags <t1,t2> [--severity high|medium|low]

# Todo state CLI (tool-agnostic, zero-dep Node ESM)
node scripts/parse-todo.mjs list [--todo tasks/todo.md] [--pending-only]
node scripts/parse-todo.mjs next [--todo tasks/todo.md]
node scripts/parse-todo.mjs mark-done <task-number> [--todo tasks/todo.md]

# Script unit/integration tests
node --test scripts/tests/*.test.mjs

# Pre-existing staged verification (extended to run learnings validate when docs/learnings/ changes)
node scripts/verify.mjs fast
node scripts/verify.mjs task
node scripts/verify.mjs pr

# Antigravity CLI fresh-context loop (invoked via run_workflow tool)
# ScriptPath: <repo>/workflows/task-loop.py
# Args: { "spec_path": "spec/SPEC-...", "todo_path": "tasks/todo.md", "base_ref": "origin/main", "open_pr": true, "dry_run": false }
```

---

## Project Structure

```text
docs/learnings/
  README.md                                    → Format rules, categories, and examples
  ci-infra/
    2026-12-14-worktree-cargo-target-dir.md    → Seed learning: shared target dir & disk bloat
    2026-12-14-ci-buf-token-and-docs-drift.md  → Seed learning: buf token rate limits & docs freshness
  performance/
    2026-12-14-mimalloc-glibc-arena-rss.md     → Seed learning: mimalloc global allocator
  protocol/
    2026-12-14-smpp-nonblocking-writes.md      → Seed learning: multiplexed SMPP I/O & pre-bind caps
  workflow/
    2026-12-14-human-gates-and-leak-guards.md  → Seed learning: stop-gates & cross-project leak prevention
scripts/
  learnings.mjs                                → Zero-dep Node ESM CLI: validate, list, search, add
  parse-todo.mjs                               → Zero-dep Node ESM CLI: list, next, mark-done for tasks/todo.md
  verify.mjs                                   → Updated: run `learnings.mjs validate` in fast/task/pr when docs/learnings/ changes
  tests/
    learnings.test.mjs                         → node --test suite for learnings.mjs
    parse-todo.test.mjs                        → node --test suite for parse-todo.mjs
workflows/
  task-loop.py                                 → Antigravity run_workflow fresh-context task loop orchestrator
AGENTS.md                                      → Updated (< 80 lines): add concise Learnings & Task Loop pointers
CONSTRAINTS.md                                 → Updated: add learnings schema validation row (tightening only)
```

---

## Code Style

### Learning Entry Format (`docs/learnings/<category>/<YYYY-MM-DD>-<slug>.md`)

Strict YAML-subset frontmatter (parsed without external YAML libs) + four required headings:

```markdown
---
id: L-001
title: Share CARGO_TARGET_DIR across linked git worktrees
category: ci-infra
crates: [workspace]
tags: [worktree, cargo, disk, llvm-cov]
severity: high
date: 2026-12-14
source: PR #12
---

## Symptom
Running `cargo llvm-cov` inside a linked git worktree duplicated 15+ GB of build artifacts and exhausted disk space (`os error 28`).

## Root Cause
Each git worktree defaults `CARGO_TARGET_DIR` to its own `target/` directory instead of sharing the primary checkout's cache.

## Rule / Prevention
Always run verification through `node scripts/verify.mjs` (which auto-exports `CARGO_TARGET_DIR` to `<primary-repo>/target` inside linked worktrees) and periodically prune `target/debug`.

## Verification
`node scripts/verify.mjs fast` runs in `< 2s` inside a worktree without creating a local `target/` directory.
```

Allowed `category` values: `architecture`, `security`, `performance`, `ci-infra`, `testing`, `protocol`, `workflow`.
Allowed `severity` values: `high`, `medium`, `low`.

### Antigravity Workflow Style (`workflows/task-loop.py`)

Each phase uses explicit `phase(...)`, structured `schema` outputs from `agent(...)`, and deterministic Node CLI checks:

```python
phase(f"Task {task['id']}: {task['title']}")
result = await agent(
    prompt=build_task_prompt(task, spec_path, relevant_learnings, base_ref),
    schema={
        "type": "object",
        "properties": {
            "status": {"type": "string", "enum": ["done", "blocked_human_gate", "failed"]},
            "commit_sha": {"type": "string"},
            "summary": {"type": "string"},
            "lessons": {"type": "array", "items": {"type": "string"}},
        },
        "required": ["status", "summary"],
    },
    role=f"Task {task['id']}: {task['title'][:40]}",
)
if result["status"] != "done":
    log(f"Halting loop at Task {task['id']}: {result['status']} — {result['summary']}")
    raise RuntimeError(f"Task {task['id']} stopped: {result['status']}")
```

---

## Testing Strategy

- **Unit & integration tests (`node --test scripts/tests/*.test.mjs`):**
  - `learnings.test.mjs`: valid entries pass `validate`; malformed frontmatter, duplicate IDs, invalid categories, missing headings, or unknown crate names fail (`exit 1`); `search` ranks exact crate/tag matches ahead of keyword hits and respects `--limit`; `add` scaffolds a valid file that passes `validate`.
  - `parse-todo.test.mjs`: parses `smsg-rs`'s real `tasks/todo.md` structure (tasks, checkboxes, verification commands, files likely touched, dependencies); `next` skips completed tasks; `mark-done` flips only that task's checkboxes without corrupting surrounding markdown.
- **Workflow smoke test:**
  - `python3 -c 'import ast; compile(open("workflows/task-loop.py").read(), "workflows/task-loop.py", "exec", flags=ast.PyCF_ALLOW_TOP_LEVEL_AWAIT)'` syntax check (matching Antigravity `run_workflow`'s top-level `await` compilation).
  - Dry-run check (`dry_run: true`) verifying task discovery + learnings retrieval without modifying files or spawning coding agents.
- **Dogfooding & full gate check:**
  - `node scripts/verify.mjs fast` and `node scripts/verify.mjs pr` must pass cleanly on the feature branch.
  - Note: Adding `scripts/tests/*.test.mjs` also gets exercised directly by `scripts/verify.mjs fast` whenever `scripts/` files change.

---

## Boundaries

- **Always:**
  - Spawn a **fresh `agent()` context per task**, per adversarial review, and per compounding pass (never reuse one mega-session across tasks).
  - Run `node scripts/verify.mjs task` before committing each task and `node scripts/verify.mjs pr` before opening a PR.
  - Validate every new learning entry with `node scripts/learnings.mjs validate`.
  - Keep `AGENTS.md` under 80 lines (learnings live in `docs/learnings/`, never dumped into `AGENTS.md`).
  - Cap review-fix cycles at **2 rounds** to prevent infinite loops.
- **Ask first (hard human stop-gates):**
  - Any task that trips `boundary-guard.mjs` (licensing/roadmap/product files or breaking public API/config contracts) must return `blocked_human_gate` and halt the loop immediately.
  - Merging any PR to `main` or creating/pushing release tags (loop stops after opening the PR).
  - Adding new external runtime dependencies (e.g. npm packages or pip packages).
- **Never:**
  - Auto-merge PRs or auto-tag releases from `workflows/task-loop.py`.
  - Weaken `CONSTRAINTS.md`, `deny.toml`, or `.gitleaks.toml` to get a task to green.
  - Record secrets, credentials, or unrelated personal project names inside `docs/learnings/`.
  - Auto-record trivial/obvious notes as learnings (compounder may legitimately record **0** learnings if nothing non-obvious surfaced).

---

## Success Criteria

1. `node scripts/learnings.mjs validate` passes (`exit 0`) on all seeded `docs/learnings/` entries and fails (`exit 1`) on deliberate schema/duplicate/missing-section violations.
2. `node scripts/learnings.mjs search --crate smsg-smpp --format md` returns only relevant compact entries (not the entire learnings directory).
3. `node scripts/parse-todo.mjs list --todo tasks/todo.md` accurately parses `smsg-rs`'s existing `tasks/todo.md` format, and `mark-done` updates checkboxes cleanly in test fixtures.
4. `node --test scripts/tests/*.test.mjs` passes with 100% green tests.
5. `node scripts/verify.mjs fast` runs `learnings.mjs validate` automatically when `docs/learnings/` changes and runs `node --test scripts/tests/*.test.mjs` when `scripts/` changes.
6. `workflows/task-loop.py` compiles cleanly under `ast.PyCF_ALLOW_TOP_LEVEL_AWAIT` and succeeds in a live Antigravity `run_workflow` `dry_run: true`, enforces fresh-context per task + deterministic post-task/post-fix verification + independent adversarial review (max 2 fix rounds) + compounding pass + PR creation, and halts cleanly on `blocked_human_gate` or unrecovered failures without merging/releasing.
7. `AGENTS.md` stays concise (`< 80` lines) and points agents to `CONSTRAINTS.md`, `scripts/verify.mjs`, `scripts/learnings.mjs`, and `workflows/task-loop.py`.

---

## Out of Scope (Deferred — V2 Backlog)

- **Semantic / embedding vector search over learnings:** Keyword + crate + tag matching is deterministic and zero-dependency; defer vector search unless `docs/learnings/` exceeds ~100 entries.
- **Parallel wave execution of independent tasks in `task-loop.py`:** V1 runs tasks sequentially in `workspace="inherit"` so git commits stay linear and simple; parallel `workspace="branch"` fan-out + merge orchestration is deferred to V2.
- **Wiring `floor-guard` / `boundary-guard` / `learnings validate` into `.github/workflows/ci.yml`:** Deferred to a tiny follow-up PR after Wave 1–2 `ingress-lifecycle-and-ci` finishes editing `.github/workflows/`.
- **Extracting harness + workflow into a cross-repo template:** Deferred until `smsg-rs` proves the loop end-to-end on `ingress-lifecycle-and-ci`.

---

## Resolved Decisions

1. **Task execution order (V1):** Sequential task-by-task execution (`1 → 2 → 3 ...`) with linear atomic commits on the feature branch (parallel branch fan-out deferred to V2).
2. **PR state:** Open a **ready-for-review PR** once `verify.mjs pr`, adversarial review, and compounding pass cleanly (hard stop — never auto-merge or auto-tag).
3. **Compounding step ownership:** Compounder commits new `docs/learnings/*.md` entries directly onto the feature PR branch so they are reviewed and merged alongside the work that produced them.
4. **Orchestrator language:** Keep `workflows/task-loop.py` in Python (required by Antigravity `run_workflow`); all repo CLIs (`scripts/*.mjs`) stay zero-dependency Node ESM.
