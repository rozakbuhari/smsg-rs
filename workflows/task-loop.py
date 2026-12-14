"""Fresh-context task-per-task Antigravity run_workflow orchestrator for smsg-rs.

Executes a module's tasks/todo.md sequentially with:
  1. Discover pending tasks + retrieve relevant docs/learnings/ entries
  2. One fresh agent() context per task (TDD + verify.mjs task + atomic commit)
  3. Full pre-PR verification gate (verify.mjs pr, max 1 bounded fixer round)
  4. Independent fresh-context adversarial code review (max 2 fix rounds)
  5. Fresh-context compounding pass (0-2 learnings committed to feature branch)
  6. Push branch + open ready-for-review PR (HARD STOP: never merges or tags)

Args (passed via Antigravity run_workflow Args dict):
  spec_path: str   — Path to approved module spec (e.g. "spec/SPEC-ingress-lifecycle-and-ci.md")
  todo_path: str   — Path to task checklist (default: "tasks/todo.md")
  plan_path: str   — Path to implementation plan (default: "tasks/plan.md")
  base_ref: str    — Base git ref for diffs/PR (default: "origin/main")
  max_tasks: int   — Optional cap on how many pending tasks to execute this run
  open_pr: bool    — Push branch and open ready-for-review PR when green (default: True)
  dry_run: bool    — Discover tasks & learnings without spawning mutating agents (default: False)
"""

import json
import subprocess

TASK_RESULT_SCHEMA = {
    "type": "object",
    "properties": {
        "status": {"type": "string", "enum": ["done", "blocked_human_gate", "failed"]},
        "commit_sha": {"type": "string"},
        "summary": {"type": "string"},
        "lessons": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["status", "summary"],
}

REVIEW_SCHEMA = {
    "type": "object",
    "properties": {
        "approved": {"type": "boolean"},
        "blocking": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "location": {"type": "string"},
                    "severity": {"type": "string"},
                    "issue": {"type": "string"},
                    "suggested_fix": {"type": "string"},
                },
                "required": ["location", "issue"],
            },
        },
        "non_blocking": {"type": "array", "items": {"type": "string"}},
        "summary": {"type": "string"},
    },
    "required": ["approved", "blocking", "summary"],
}

FIX_SCHEMA = {
    "type": "object",
    "properties": {
        "status": {"type": "string", "enum": ["fixed", "blocked_human_gate", "failed"]},
        "commit_sha": {"type": "string"},
        "summary": {"type": "string"},
        "lessons": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["status", "summary"],
}

COMPOUND_SCHEMA = {
    "type": "object",
    "properties": {
        "added_files": {"type": "array", "items": {"type": "string"}},
        "commit_sha": {"type": "string"},
        "summary": {"type": "string"},
    },
    "required": ["added_files", "summary"],
}


def run_cmd(cmd, check=True):
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if check and proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise RuntimeError(f"Command failed (exit {proc.returncode}): {' '.join(cmd)}\n{detail[-3000:]}")
    return proc


def search_learnings(crates, limit=6):
    cmd = ["node", "scripts/learnings.mjs", "search", "--limit", str(limit), "--format", "md"]
    for c in crates:
        cmd.extend(["--crate", c])
    proc = run_cmd(cmd, check=False)
    if proc.returncode != 0:
        return "(learnings search unavailable)"
    return proc.stdout.strip() or "(no matching learnings)"


def build_task_prompt(task, spec_path, plan_path, todo_path, base_ref, learnings_md):
    return f"""Execute Task {task['id']}: {task['title']} in a fresh, focused session.

## Context Files (read these first)
- Quality contract: `CONSTRAINTS.md` and `AGENTS.md`
- Spec: `{spec_path}`
- Plan: `{plan_path}`
- Todo checklist: `{todo_path}`

## Relevant Past Learnings
{learnings_md}

## Your Single Task
{task['body']}

## Mandatory Rules
1. Follow strict TDD: write a failing test first, verify it fails, implement the minimal clean fix, and confirm green.
2. Stay strictly scoped to Task {task['id']}. Do NOT start other tasks.
3. Run `node scripts/verify.mjs task --base {base_ref}` and fix any failures before committing.
4. NEVER weaken `CONSTRAINTS.md`, `deny.toml`, or `.gitleaks.toml`.
5. HUMAN STOP-GATE: If completing this task requires editing `LICENSE-*`, `NOTICE`, `ROADMAP.md`, `CONTRIBUTING.md`, `SECURITY.md`, making breaking `proto/smsg/v2` / `smsg.toml` changes, or adding licensing claims, DO NOT bypass `boundary-guard.mjs` — return `status: "blocked_human_gate"` with a clear explanation.
6. When `verify.mjs task` passes:
   - Run `node scripts/parse-todo.mjs mark-done {task['id']} --todo {todo_path}`
   - Stage and create one clean atomic commit for Task {task['id']}.
7. Return your structured result via `finish`, including any non-obvious `lessons` discovered (or `[]` if none).
"""


async def main():
    spec_path = args.get("spec_path", "")
    todo_path = args.get("todo_path", "tasks/todo.md")
    plan_path = args.get("plan_path", "tasks/plan.md")
    base_ref = args.get("base_ref", "origin/main")
    max_tasks = args.get("max_tasks")
    open_pr = bool(args.get("open_pr", True))
    dry_run = bool(args.get("dry_run", False))

    phase("Discover & Load Learnings")
    branch = run_cmd(["git", "branch", "--show-current"]).stdout.strip()
    if not dry_run and branch in ("", "main", "master"):
        raise RuntimeError(f"Refusing to run mutating task-loop on branch '{branch}'. Switch to a feature branch first.")
    if not dry_run and not spec_path:
        raise RuntimeError("Args['spec_path'] is required for non-dry-run execution.")

    pending_raw = run_cmd(["node", "scripts/parse-todo.mjs", "list", "--todo", todo_path, "--pending-only"]).stdout
    pending_tasks = json.loads(pending_raw)
    if max_tasks is not None:
        pending_tasks = pending_tasks[: int(max_tasks)]

    log(f"Branch: {branch or '(detached)'} | Todo: {todo_path} | Pending tasks: {len(pending_tasks)}")

    task_learnings = {}
    for t in pending_tasks:
        crates = t.get("crates") or ["workspace"]
        task_learnings[t["id"]] = search_learnings(crates)
        log(f"  Task {t['id']}: {t['title']} (crates: {', '.join(crates)})")

    if dry_run:
        log("dry_run=True: discovery & learnings retrieval succeeded; skipping agent execution.")
        return {
            "dry_run": True,
            "branch": branch,
            "pending_count": len(pending_tasks),
            "pending_ids": [t["id"] for t in pending_tasks],
        }

    completed = []
    accumulated_lessons = []

    # Phase 2: Sequential fresh-context task execution
    for t in pending_tasks:
        phase(f"Task {t['id']}: {t['title']}")
        res = await agent(
            prompt=build_task_prompt(t, spec_path, plan_path, todo_path, base_ref, task_learnings[t["id"]]),
            schema=TASK_RESULT_SCHEMA,
            role=f"Task {t['id']}: {t['title'][:36]}",
        )
        log(f"Task {t['id']} -> {res['status']}: {res['summary']}")
        if res.get("lessons"):
            accumulated_lessons.extend(res["lessons"])
        if res["status"] != "done":
            raise RuntimeError(f"Halted at Task {t['id']} ({res['status']}): {res['summary']}")
        completed.append({"id": t["id"], "title": t["title"], "commit_sha": res.get("commit_sha", ""), "summary": res["summary"]})

    # Phase 3: Full pre-PR verification gate (max 1 bounded fixer round)
    phase("Pre-PR Verification")
    pr_check = run_cmd(["node", "scripts/verify.mjs", "pr", "--base", base_ref], check=False)
    if pr_check.returncode != 0:
        err_tail = ((pr_check.stdout or "") + "\n" + (pr_check.stderr or ""))[-4000:]
        log("verify.mjs pr failed; launching bounded fresh-context fixer (1 attempt).")
        fix_res = await agent(
            prompt=f"""`node scripts/verify.mjs pr --base {base_ref}` failed on branch `{branch}`.

Read `CONSTRAINTS.md` and fix the root cause without weakening any constraint or skipping tests.
Commit the fix atomically when `node scripts/verify.mjs pr --base {base_ref}` passes.

Failure output (tail):
```
{err_tail}
```""",
            schema=FIX_SCHEMA,
            role="Pre-PR Gate Fixer",
        )
        if fix_res.get("lessons"):
            accumulated_lessons.extend(fix_res["lessons"])
        if fix_res["status"] != "fixed":
            raise RuntimeError(f"Pre-PR gate fixer stopped ({fix_res['status']}): {fix_res['summary']}")
        run_cmd(["node", "scripts/verify.mjs", "pr", "--base", base_ref], check=True)
    log("verify.mjs pr passed cleanly.")

    # Phase 4: Fresh-context adversarial code review (max 2 fix rounds)
    review_summary = "No review findings."
    review_findings_log = []
    for round_num in range(1, 3):
        phase(f"Adversarial Review (Round {round_num})")
        rev = await agent(
            prompt=f"""Perform an independent adversarial code review of `git diff {base_ref}..HEAD`.

Check against:
- Spec: `{spec_path}`
- Quality bar: `CONSTRAINTS.md`
- Correctness, security/DoS bounds, concurrency/deadlocks, error handling, missing edge-case tests, and regressions.

Classify each real defect as `blocking` (must fix before PR) or `non_blocking` (minor/follow-up).
Set `approved: true` only when `blocking` is empty. Do NOT modify files during review.""",
            schema=REVIEW_SCHEMA,
            role=f"Adversarial Reviewer R{round_num}",
        )
        review_summary = rev["summary"]
        blocking = rev.get("blocking") or []
        log(f"Review R{round_num}: approved={rev['approved']}, blocking={len(blocking)} — {review_summary}")
        if not blocking:
            break

        review_findings_log.extend([f"{b['location']}: {b['issue']}" for b in blocking])
        phase(f"Review Fixer (Round {round_num})")
        fix = await agent(
            prompt=f"""Address these blocking adversarial review findings on branch `{branch}`:

{json.dumps(blocking, indent=2)}

Rules:
1. Verify each finding against the actual code; fix every valid defect with a failing-first test.
2. Run `node scripts/verify.mjs pr --base {base_ref}` before committing.
3. Never weaken `CONSTRAINTS.md` or bypass human stop-gates (return `blocked_human_gate` if triggered).
4. Commit fixes atomically.""",
            schema=FIX_SCHEMA,
            role=f"Review Fixer R{round_num}",
        )
        if fix.get("lessons"):
            accumulated_lessons.extend(fix["lessons"])
        if fix["status"] != "fixed":
            raise RuntimeError(f"Review fixer R{round_num} stopped ({fix['status']}): {fix['summary']}")
    else:
        # Final verification review after round 2 fixes
        phase("Adversarial Review (Final Check)")
        final_rev = await agent(
            prompt=f"""Verify that all previous blocking findings in `git diff {base_ref}..HEAD` are resolved and no new blocking issues were introduced against `{spec_path}` and `CONSTRAINTS.md`. Do NOT edit files.""",
            schema=REVIEW_SCHEMA,
            role="Adversarial Reviewer Final",
        )
        review_summary = final_rev["summary"]
        if final_rev.get("blocking"):
            raise RuntimeError(f"Blocking review findings remain after 2 fix rounds: {json.dumps(final_rev['blocking'])}")

    # Phase 5: Compound learnings directly onto the feature branch
    phase("Compound Learnings")
    commit_log = run_cmd(["git", "log", "--oneline", f"{base_ref}..HEAD"]).stdout.strip()
    compound = await agent(
        prompt=f"""Review what was learned during this module run on branch `{branch}` and record 0 to 2 genuinely non-obvious, reusable engineering lessons into `docs/learnings/`.

## Commits
{commit_log}

## Candidate Lessons From Tasks & Fixes
{json.dumps(accumulated_lessons, indent=2)}

## Review Findings Addressed
{json.dumps(review_findings_log, indent=2)}

## Rules
1. Only add a learning if it prevents a real future mistake (0 entries is completely valid if nothing non-obvious surfaced).
2. Check existing learnings first via `node scripts/learnings.mjs list` to avoid duplicates.
3. Scaffold each new entry with `node scripts/learnings.mjs add ...`, fill all 4 sections concisely, run `node scripts/learnings.mjs validate` and `node scripts/verify.mjs fast --base {base_ref}`, and commit directly onto `{branch}`.
4. Never include secrets or unrelated personal project names.""",
        schema=COMPOUND_SCHEMA,
        role="Compounder",
    )
    log(f"Compounded {len(compound['added_files'])} learning(s): {compound['summary']}")

    # Phase 6: Push & open ready-for-review PR (HARD STOP — never merge or release)
    pr_url = None
    if open_pr:
        phase("Open Ready-for-Review PR")
        run_cmd(["node", "scripts/verify.mjs", "fast", "--base", base_ref], check=True)
        run_cmd(["git", "push", "-u", "origin", branch], check=True)

        existing = run_cmd(["gh", "pr", "view", "--json", "url"], check=False)
        if existing.returncode == 0 and existing.stdout.strip():
            pr_url = json.loads(existing.stdout).get("url")
            log(f"PR already exists: {pr_url}")
        else:
            task_lines = "\n".join(f"- Task {c['id']}: {c['title']} ({c['commit_sha'][:7] if c['commit_sha'] else 'committed'})" for c in completed) or "- (no new tasks executed)"
            learning_lines = "\n".join(f"- `{p}`" for p in compound["added_files"]) or "- None needed"
            body = f"""## Summary
Automated fresh-context task-loop execution for `{spec_path}`.

### Completed Tasks
{task_lines}

### Verification & Adversarial Review
- `node scripts/verify.mjs pr --base {base_ref}`: PASS
- Independent adversarial review: {review_summary}

### Compounded Learnings
{learning_lines}

> **Human stop-gate:** Ready for review. Not auto-merged or released.
"""
            title = f"feat: complete {branch}"
            created = run_cmd(["gh", "pr", "create", "--base", "main", "--head", branch, "--title", title, "--body", body])
            pr_url = created.stdout.strip().splitlines()[-1]
            log(f"Opened ready-for-review PR: {pr_url}")

    return {
        "branch": branch,
        "completed_tasks": len(completed),
        "learnings_added": compound["added_files"],
        "pr_url": pr_url,
    }


await main()
