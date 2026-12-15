---
id: L-007
title: Keep existing test assertions intact for floor-guard and validate mutable files structurally
category: testing
crates: [workspace, smsg-store]
tags: [testing, floor-guard, migrations, fixtures]
severity: medium
date: 2026-12-14
source: v0.6.3 standalone-storage-durability
---

## Symptom
`scripts/floor-guard.mjs` rejects PR diffs with `assertion-removed` if adding a SQLite migration (such as `0003_standalone_ledger_escrow.sql`) edits or removes an existing `assert_eq!(applied_count, 2)` line in `crates/smsg-store/src/tests.rs`. Separately, `scripts/tests/parse-todo.test.mjs` failed on a 4-task `tasks/todo.md` because it hardcoded `length >= 5` from an earlier feature.

## Root Cause
`scripts/floor-guard.mjs` checks `git diff` line-by-line and flags any removed line in a test file matching `assert!`, `assert_eq!`, `assert_ne!`, `assert_matches!`, `expect(`, or `should` as weakening the quality bar. Meanwhile, assertions tied to exact counts of evolving repo artifacts (`_sqlx_migrations` total rows or `tasks/todo.md` task count) break across unrelated feature cycles.

## Rule / Prevention
When adding SQLite migrations or extending legacy upgrade tests, scope the existing count query to the prior migration range (e.g., `WHERE version <= 2` while keeping `assert_eq!(applied_count, 2);` untouched) and add a separate assertion (`assert!(total_migrations >= 3);`) for newer migrations. For mutable per-feature files like `tasks/todo.md`, assert structural invariants (non-empty array and required task fields) instead of fixed item counts.

## Verification
`node scripts/floor-guard.mjs --base origin/main` reports clean and `node --test scripts/tests/parse-todo.test.mjs` passes on `tasks/todo.md`.
