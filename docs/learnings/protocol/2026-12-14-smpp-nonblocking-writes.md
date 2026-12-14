---
id: L-004
title: Multiplex non-blocking SMPP writes and cap pre-bind enquire_link frames
category: protocol
crates: [smsg-smpp, smsg-engine]
tags: [smpp, backpressure, dos, tokio, tls]
severity: high
date: 2026-12-14
source: PR #11
---

## Symptom
An unauthenticated or stalled SMPP peer that stopped reading TCP bytes could block `write_all` inside the session loop, starving inactivity/bind/unbind timeouts, pinning `unauth_permit`, or stalling `deliver_with_failover`.

## Root Cause
Synchronous/awaited `write_all` inside the main `tokio::select!` branch prevented timers and cancellation signals from firing while the kernel send buffer was full, and unbounded pre-bind `enquire_link` responses amplified outbound buffer pressure.

## Rule / Prevention
Always drive SMPP server and client I/O with split read/write halves multiplexed inside `tokio::select!`, bounded outbound write buffers (`MAX_OUTBOUND_WRITE_BUF_BYTES`), explicit `write_timeout`, bounded close flushes (including TLS), pre-bind `enquire_link` caps, and bounded `cmd_tx.send` failover timeouts.

## Verification
`cargo nextest run -p smsg-smpp` adversarial slow-reader and failover tests pass, and `crates/smsg-smpp/src/session/server/` stays `>= 92.0%` line coverage.
