---
id: L-008
title: Match async-nats JetStream errors via jetstream::ErrorCode
category: protocol
crates: [smsg-store]
tags: [nats, jetstream, dlq, testing]
severity: medium
date: 2026-12-15
source: v0.6.4 billing-and-cluster-ledger
---

## Symptom
Handling JetStream error `10037` (`no message found`) from `stream::DeleteMessageErrorKind::JetStream` in `crates/smsg-store/src/cluster/log.rs` initially failed when attempting to import `async_nats::jetstream::errors`, tempting callers toward brittle `Display` string matching or raw numeric comparisons.

## Root Cause
In `async-nats` 0.53.0, JetStream error structs live in the private `async_nats::jetstream::errors` module and are publicly re-exported at `async_nats::jetstream::Error` and `async_nats::jetstream::ErrorCode` (including `ErrorCode::NO_MESSAGE_FOUND` for `10037`). `stream::DeleteMessageErrorKind::JetStream(js_err)` exposes `js_err.error_code()`, and `async_nats::jetstream::Error` implements `serde::Deserialize`, allowing unit tests to construct real JetStream error values offline from JSON.

## Rule / Prevention
Match JetStream server error variants using `async_nats::jetstream::ErrorCode` constants (e.g., `js_err.error_code() == jetstream::ErrorCode::NO_MESSAGE_FOUND`) via `jetstream::{Error, ErrorCode}` instead of string matching or importing the private `errors` module. For unit tests without a live NATS server, deserialize `async_nats::jetstream::Error` from JetStream JSON error payloads via `serde_json::from_str` and wrap in `DeleteMessageError::new(DeleteMessageErrorKind::JetStream(...))`.

## Verification
`cargo nextest run -p smsg-store h16_cluster_dlq_peek_replay_options_dedup_key_and_delete_10037` passes.
