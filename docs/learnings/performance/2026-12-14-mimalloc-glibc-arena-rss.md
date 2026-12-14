---
id: L-003
title: Keep mimalloc global allocator to prevent glibc arena RSS bloat under load
category: performance
crates: [smsg]
tags: [memory, rss, allocator, mimalloc, loadtest]
severity: high
date: 2026-12-14
source: PR #9
---

## Symptom
During high-concurrency SMPP load tests on Linux VMs, gateway RSS stayed elevated after bursts instead of returning freed memory to the OS.

## Root Cause
Default glibc `malloc` creates per-thread arenas under Tokio multi-threaded burst workloads and retains fragmented pages rather than purging them aggressively back to the OS.

## Rule / Prevention
Keep `mimalloc` configured as the `#[global_allocator]` in the `smsg` binary crate. Do not remove or conditionally drop it without benchmarking sustained burst + post-burst RSS recovery on Linux.

## Verification
`crates/smsg` retains `mimalloc::MiMalloc` as `#[global_allocator]` and passes workspace tests (`cargo nextest run -p smsg`).
