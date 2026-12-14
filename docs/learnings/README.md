# `smsg-rs` Compounding Learnings Log

Short, categorized, machine-queryable engineering lessons captured after non-obvious bugs, CI breaks, performance regressions, or code-review findings.

Keeping lessons here (instead of dumping them into `AGENTS.md`) lets agents dynamically pull only the rules relevant to the crates they are touching.

## Commands

```bash
# Query relevant learnings before planning or implementing
node scripts/learnings.mjs search --crate smsg-smpp --format md
node scripts/learnings.mjs search --tag worktree --format md

# List all learnings (optionally by category)
node scripts/learnings.mjs list
node scripts/learnings.mjs list --category ci-infra

# Scaffold a new entry
node scripts/learnings.mjs add \
  --category protocol \
  --title "Short descriptive title" \
  --crates smsg-smpp,smsg-engine \
  --tags smpp,backpressure \
  --severity high \
  --source "PR #12"

# Validate schema, IDs, categories, crates, and required headings
node scripts/learnings.mjs validate
```

## Categories

- `architecture` — crate layering, state boundaries, data ownership
- `security` — auth, DoS bounds, secret handling, sandboxing
- `performance` — allocators, lock contention, batching, RSS/throughput
- `ci-infra` — GitHub Actions, Docker/Helm, worktrees, build caches
- `testing` — flakiness, coverage instrumentation, chaos tests
- `protocol` — SMPP, HTTP/gRPC contracts, encoding/DLR edge cases
- `workflow` — agent loop hygiene, stop-gates, repo guardrails

## Entry Rules

- One lesson per file under `docs/learnings/<category>/<YYYY-MM-DD>-<slug>.md`.
- Must include frontmatter (`id`, `title`, `category`, `crates`, `tags`, `severity`, `date`, `source`) and all four headings: `## Symptom`, `## Root Cause`, `## Rule / Prevention`, `## Verification`.
- Record only non-obvious, reusable lessons (0 entries is valid when a PR had no surprises).
