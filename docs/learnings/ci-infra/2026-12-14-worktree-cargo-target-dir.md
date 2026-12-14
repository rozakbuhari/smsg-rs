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
Running `cargo llvm-cov` inside a linked git worktree created a second multi-GB `target/llvm-cov-target` directory and failed with `No space left on device (os error 28)`.

## Root Cause
Each linked git worktree defaults `CARGO_TARGET_DIR` to its own local `target/` folder instead of sharing the primary checkout's Cargo build cache, and long debug sessions can grow `target/debug` past 200 GB.

## Rule / Prevention
Run local checks via `node scripts/verify.mjs` (which auto-exports `CARGO_TARGET_DIR` to `<primary-repo>/target` inside linked worktrees). Avoid running two concurrent `cargo llvm-cov` builds against the same shared target dir at once, and periodically run `cargo clean` when `target/debug` grows large.

## Verification
`node scripts/verify.mjs fast` runs cleanly inside a linked worktree without creating a local `target/` directory.
