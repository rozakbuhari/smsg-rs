# Implementation Plan: Compounding Learnings Log & Fresh-Context Task Loop

Source spec: [spec/SPEC-compounding-loop.md](../spec/SPEC-compounding-loop.md)

## Overview

Implement the second half of `smsg-rs`'s agentic harness in 5 dependency-ordered, atomic vertical slices: a zero-dependency Node ESM learnings store (`scripts/learnings.mjs` + seeded `docs/learnings/`), a deterministic `tasks/todo.md` CLI (`scripts/parse-todo.mjs`), a reusable fresh-context Antigravity `run_workflow` orchestrator (`workflows/task-loop.py`), and integration into `scripts/verify.mjs`, `CONSTRAINTS.md`, and `AGENTS.md`.

## Architecture Decisions

- **Tool-agnostic Node ESM CLIs (`.mjs`):** All repo logic (`learnings.mjs`, `parse-todo.mjs`, `verify.mjs`, guards, and `node --test` suites) uses zero-dependency Node ESM so any agent (Antigravity, Claude Code, Codex) or human can invoke them identically.
- **Python only for `workflows/task-loop.py`:** Required by Antigravity CLI's `run_workflow` runtime (`agent`, `phase`, `log`, `args`). All parsing and verification delegates to `scripts/*.mjs`.
- **Separate plan/todo filenames (`tasks/compounding-loop-*.md`):** Avoids clobbering or merge-conflicting with the active Wave 1–2 `fix/v0.6.2-ingress-lifecycle-and-ci` branch.
- **Strict frontmatter subset without external YAML parser:** Keeps `scripts/learnings.mjs` zero-dependency and mechanically verifiable (`validate` rejects unknown keys, bad categories/severities, duplicate IDs, or missing required headings).
- **Hard stop-gates in code:** `workflows/task-loop.py` halts immediately on `blocked_human_gate` or unrecovered test failures, caps adversarial review-fix cycles at 2 rounds, and never merges or tags releases.

## Dependency Graph

```text
Task 1: scripts/learnings.mjs + tests
   ├── Task 2: docs/learnings/ (README + 5 real seed entries)
   │      └── Task 4: workflows/task-loop.py  ◀── Task 3: scripts/parse-todo.mjs + tests
   └── Task 5: wire into scripts/verify.mjs, CONSTRAINTS.md, AGENTS.md (depends on Tasks 1–4)
```

## Task List

### Phase 1: Foundation CLIs & Seed Knowledge
- [x] Task 1: Build `scripts/learnings.mjs` with `node --test` suite
- [x] Task 2: Seed `docs/learnings/` with `README.md` and 5 real `smsg-rs` learnings
- [x] Task 3: Build `scripts/parse-todo.mjs` with `node --test` suite

### Checkpoint: Foundation (After Tasks 1–3)
- [x] `node --test scripts/tests/*.test.mjs` passes
- [x] `node scripts/learnings.mjs validate` passes on all seeded learnings
- [x] `node scripts/parse-todo.mjs list --todo tasks/compounding-loop-todo.md` parses cleanly

### Phase 2: Fresh-Context Orchestrator & Harness Wiring
- [x] Task 4: Build `workflows/task-loop.py` fresh-context Antigravity workflow
- [x] Task 5: Wire learnings/script-tests into `scripts/verify.mjs`, `CONSTRAINTS.md`, and `AGENTS.md`

### Checkpoint: Complete (After Tasks 4–5)
- [x] `ast.PyCF_ALLOW_TOP_LEVEL_AWAIT` syntax check & live `run_workflow` dry-run pass
- [x] `node --test scripts/tests/*.test.mjs` passes
- [x] `node scripts/verify.mjs fast` passes cleanly (`< 5s`)
- [x] All acceptance criteria in `spec/SPEC-compounding-loop.md` satisfied

## Risks and Mitigations

| Risk | Impact | Mitigation |
|------|--------|------------|
| `tasks/todo.md` formatting drift breaks `parse-todo.mjs` | High | Test against both `tasks/todo.md` (Wave 1 real file) and `tasks/compounding-loop-todo.md`, plus edge-case fixtures in `parse-todo.test.mjs`. |
| `workflows/task-loop.py` infinite retry/review loop | Medium | Hard cap at 1 pre-PR fix round and 2 adversarial review-fix rounds; fail fast on `blocked_human_gate` or unrecovered `failed`. |
| `docs/learnings/` fills with noisy/obvious notes | Medium | Compounder prompt caps at 0–2 entries per PR and requires concrete `Symptom`, `Root Cause`, `Rule / Prevention`, and `Verification`; `learnings.mjs validate` rejects empty/malformed entries. |
| `CONSTRAINTS.md` edit trips `floor-guard.mjs` | Low | Only add/tighten rows in `CONSTRAINTS.md` (never remove or loosen existing thresholds); verify with `node scripts/floor-guard.mjs`. |
