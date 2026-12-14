---
id: L-005
title: Enforce human stop-gates on licensing/roadmap docs and block cross-project leaks
category: workflow
crates: [workspace]
tags: [boundaries, licensing, governance, harness]
severity: high
date: 2026-12-14
source: PR #10 / PR #12
---

## Symptom
Fast autonomous doc and site updates previously introduced unintended licensing commitments (blocking future commercial options) and leaked branding from an unrelated personal project into `smsg-rs`.

## Root Cause
Agents had unrestricted write access to positioning/licensing files and lacked a deterministic diff-scoped boundary check before opening PRs.

## Rule / Prevention
Never edit `LICENSE-*`, `NOTICE`, `ROADMAP.md`, `CONTRIBUTING.md`, `SECURITY.md`, or add licensing/commercial-model claims in `README.md`/`site/` without explicit owner confirmation (`SMSG_HUMAN_APPROVED_BOUNDARY=1`). Never copy project names, domains, or fixtures from unrelated personal repos.

## Verification
`node scripts/boundary-guard.mjs` exits `0` on clean diffs and exits `1` on protected product-file edits or cross-project string leaks.
