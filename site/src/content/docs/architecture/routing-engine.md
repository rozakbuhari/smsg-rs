---
title: Compiled Lock-Free Routing Engine
description: How smsg-router achieves 45.7 ns lookups across 10,000 routes using ArcSwap<GatewaySnapshot>, an E.164 digit radix trie, RegexSet, and RoaringBitmap pre-filtering.
---

Legacy SMS gateways evaluate routing rules by linearly scanning regexes per message under global locks (`O(N)` per SMS). `smsg-router` compiles the entire control plane—groups, users, connectors, filters, MT/MO routes, and interceptors—into an immutable, pre-indexed **`GatewaySnapshot`** swapped atomically with **`ArcSwap`**.

## Zero-Lock Read Path (`ArcSwap<GatewaySnapshot>`)

- Every ingress worker calls `snapshots.load()` to borrow an immutable pointer to the active `GatewaySnapshot` with **zero mutexes and zero read-side contention**.
- When an operator mutates a user, connector, filter, or route via the Admin API (or receives a cluster `smsg.cluster.config.changed` event), a background task compiles a fresh `GatewaySnapshot` off the hot path and publishes it via `ArcSwap::store`.
- In-flight messages finish cleanly on their pinned snapshot while new requests immediately observe the updated `smsg_snapshot_version`.
- Revoking or disabling a user increments `user.auth_epoch` in the new snapshot and actively unbinds their live SMPP server sessions (`0 ms` local revocation lag; `18 ms` across cluster nodes).

---

## Pre-Indexed Data Structures inside `CompiledTable`

Rather than iterating through thousands of routes on every SMS, `CompiledTable` partitions filter predicates at snapshot compilation time into three fast index tiers:

### 1. E.164 Digit Radix Trie (`PrefixList` & Anchor-Extracted Prefixes)

- Every `PrefixList` filter (and literal numeric prefixes extracted from `DestinationAddr` filters) is inserted into a compact digit radix trie.
- Given a destination MSISDN like `628123456789`, a single `O(L)` walk (at most 15–20 digits) yields the exact candidate set of routes whose prefix matches—skipping 99%+ of unrelated country/operator rules immediately.

### 2. `RoaringBitmap` Set Intersection (`User`, `Group`, `Connector`, `Tag`)

- Equality predicates on `uid`, `gid`, `cid`, and `tag` are mapped to dense route indices stored in compressed **`RoaringBitmap`** sets.
- Unconstrained routes (routes that do not filter on `uid`, for instance) live in a wildcard bitmap per dimension.
- Resolving candidate routes intersects the relevant bitmaps in nanoseconds using SIMD-friendly bitwise operations, then walks surviving route indices in **strict descending `order`** (`0` = `Default` fallback).

### 3. Pre-Compiled Prefix-Anchored Regexes (`RegexSet` / `Regex`)

- `SourceAddr`, `DestinationAddr`, and `ShortMessage` filters preserve Jasmin's `re.match` start-of-string semantics by compiling `^(?:<pattern>)` once at snapshot build time.
- Residual predicates—such as `DateInterval`, midnight-wrapping `TimeInterval`, `Length`, `DataCoding`, `Tlv`, `Not`, `Any`, and live **`QuotaThreshold`**—are evaluated only on the tiny candidate set that survived the trie and bitmap pre-filters, stopping immediately on the first matching highest-`order` route.

---

## Verified Criterion Micro-Benchmarks (10,000 Routes)

Measured in release mode (`--release`, `lto = "thin"`) across a compiled table of **10,000 MT routes** (`bench/RESULTS.md`):

| Benchmark Scenario | Target Gate | Measured Latency | Margin |
|---|---|---|---|
| `resolve_e164_prefix_hit` (radix trie) | `< 1.0 µs` | **45.7 ns** | **21.9× faster** |
| `resolve_user_tag_hit` (`RoaringBitmap`) | `< 1.0 µs` | **48.7 ns** | **20.5× faster** |
| `resolve_default_fallback` (full miss → `order = 0`) | `< 1.0 µs` | **82.7 ns** | **12.1× faster** |

---

## Live Connector Selection & Dynamic Weight Re-Normalization

Once a route matches, the router resolves its `MtRouteKind` / `MoRouteKind` against live bound connector health:

- **`Default(cid)` / `Static(cid)`:** Dispatches directly to `cid`.
- **`Failover(vec)`:** Selects the first connector in priority order that currently has at least one bound session (skipping disconnected carriers cleanly).
- **`RandomRoundrobin(vec)`:** Distributes uniformly across currently bound connectors.
- **`Weighted(targets)`:** Computes cumulative weights over **currently bound** targets only—if a 70/30 split loses the 70% carrier, the remaining bound carrier automatically receives 100% effective weight until the primary rebinds.

Inspect both configured and live effective shares anytime via `POST /admin/routes/test` or `smsgctl routes test` (see the [Routing Cookbook](/guides/routing-cookbook/)).
