# Confirmed Statement of Intent: `smsg-rs` Agentic Harness & Autonomous Loop

Date: 2026-12-14
Status: Confirmed

- **Outcome:** Wire a tool-agnostic repo harness (`AGENTS.md`, `CONSTRAINTS.md`, local pre-PR verify script, and a compounding learnings log) plus a fresh-context task-per-task Antigravity CLI loop directly into `smsg-rs`.
- **User:** Solo owner operating `smsg-rs` in Antigravity CLI (while keeping the repo harness portable to Claude Code or any other agent).
- **Why now:** Rapid `v0.1`–`v0.6.0` shipping exposed concrete blind spots (no repo guardrails, late 8-Critical/26-High bug bashes, 500–1,300-step context-rot sessions, post-push CI failures, and surprise doc/licensing edits), and 4 Wave 1–2 modules plus Wave 3–4 are queued next.
- **Success:** The next `smsg-rs` module (`ingress-lifecycle-and-ci`) runs hands-off through research/spec, fresh-context task execution, local verification, and independent adversarial review to a green PR—with zero post-push CI fixes, no context-rot babysitting, and lessons compounded back into the repo.
- **Constraint:** Hands-off autonomy up to a green, pre-reviewed PR, with hard human stop-gates before (1) product/licensing/roadmap claims or breaking public API/config changes, and (2) merging to `main` or tagging releases; must stay compatible with the in-flight `auth-and-codec-hardening` work.
- **Out of scope:** Standalone bash/`tmux` Ralph daemons, GitHub Actions coding bots, auto-merge/auto-release, heavyweight BMAD/enterprise ceremony, and rolling the template out to other repos until `smsg-rs` proves it.
