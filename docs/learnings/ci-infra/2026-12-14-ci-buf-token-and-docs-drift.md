---
id: L-002
title: Pass github_token to buf-setup-action and check generated docs before pushing
category: ci-infra
crates: [workspace]
tags: [ci, buf, protobuf, docs, openapi]
severity: medium
date: 2026-12-14
source: PR #10
---

## Symptom
PR CI jobs failed post-push due to unauthenticated GitHub API rate limits in `bufbuild/buf-setup-action` and stale generated SMPP/OpenAPI/gRPC reference docs in `site/`.

## Root Cause
`buf-setup-action` hits unauthenticated GitHub API limits without `github_token`, and changing `status.rs`, `tlv.rs`, `egress.rs`, `gateway.proto`, or `openapi/v2.json` without regenerating `site/` artifacts causes `docs.yml` to fail on `git diff --exit-code`.

## Rule / Prevention
Keep `github_token: ${{ github.token }}` on `buf-setup-action` in `.github/workflows/ci.yml`. Always run `node scripts/verify.mjs task` / `pr` locally before pushing; it automatically runs `buf lint`, `buf breaking`, `generate-smpp-reference.mjs`, and `sync-api-specs.mjs` whenever contract or doc source files change.

## Verification
`node scripts/verify.mjs pr` passes with zero `git diff` drift on generated reference docs and zero `buf` errors.
