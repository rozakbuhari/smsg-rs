"""Fresh-context task-per-task Antigravity run_workflow orchestrator for smsg-rs.

Executes a module's tasks/todo.md sequentially with:
  1. Discover pending tasks + retrieve relevant docs/learnings/ entries
  2. One fresh agent() context per task (TDD + deterministic verify.mjs task + atomic commit)
  3. Full pre-PR verification gate (verify.mjs pr, max 1 bounded fixer round)
  4. Independent fresh-context adversarial code review (max 2 fix rounds + post-fix verify.mjs pr)
  5. Fresh-context compounding pass (0-2 learnings validated & committed to feature branch)
  6. Push branch + open ready-for-review PR (HARD STOP: never merges or tags)

Args (passed via Antigravity run_workflow Args dict):
  spec_path: str   — Path to approved module spec (e.g. "spec/SPEC-ingress-lifecycle-and-ci.md")
  todo_path: str   — Path to task checklist (default: "tasks/todo.md")
  plan_path: str   — Path to implementation plan (default: "tasks/plan.md")
  base_ref: str    — Base git ref for diffs/PR (default: "origin/main")
  repo_dir: str    — Optional explicit repository/worktree directory (default: current CWD)
  max_tasks: int        — Optional positive cap on pending tasks this run (skips PR if truncated)
  max_review_rounds: int — Max adversarial review+fix rounds before final check (default: 1)
  task_model: str       — Model tier for task workers: inherit|flash_lite|flash|pro (default: "inherit")
  fixer_model: str      — Model tier for gate/review fixers (default: "inherit")
  review_model: str     — Model tier for adversarial reviewers (default: "inherit")
  compound_model: str   — Model tier for compounding learnings (default: "flash")
  open_pr: bool         — Push branch and open ready-for-review PR when green (default: True)
  dry_run: bool         — Discover tasks & learnings without spawning mutating agents (default: False)
"""

import asyncio
import json
import os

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


async def run_cmd(cmd, cwd, check=True):
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        cwd=cwd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    out_b, err_b = await proc.communicate()
    stdout = out_b.decode("utf-8", errors="replace")
    stderr = err_b.decode("utf-8", errors="replace")
    if check and proc.returncode != 0:
        combined = "\n".join(part.strip() for part in (stdout, stderr) if part.strip())
        raise RuntimeError(f"Command failed (exit {proc.returncode}): {' '.join(cmd)}\n{combined[-3500:]}")
    return proc.returncode, stdout, stderr


async def assert_clean_tree(label, repo_dir):
    _, out, _ = await run_cmd(["git", "status", "--porcelain"], cwd=repo_dir, check=True)
    if out.strip():
        raise RuntimeError(f"Working tree is dirty ({label}); refusing to continue:\n{out.strip()}")


async def get_head_sha(repo_dir):
    _, out, _ = await run_cmd(["git", "rev-parse", "HEAD"], cwd=repo_dir, check=True)
    return out.strip()


async def search_learnings(crates, repo_dir, limit=6):
    cmd = ["node", "scripts/learnings.mjs", "search", "--limit", str(limit), "--format", "md"]
    for c in crates:
        cmd.extend(["--crate", c])
    rc, stdout, _ = await run_cmd(cmd, cwd=repo_dir, check=False)
    if rc != 0:
        return "(learnings search unavailable)"
    return stdout.strip() or "(no matching learnings)"


VALID_MODEL_TIERS = {"inherit", "flash_lite", "flash", "pro"}


def resolve_model_tier(name, default):
    val = args.get(name)
    if val is None or val == "":
        return default
    if val not in VALID_MODEL_TIERS:
        raise RuntimeError(f"Args[{name!r}] must be one of {sorted(VALID_MODEL_TIERS)}, got {val!r}")
    return val


def build_task_prompt(task, spec_path, plan_path, todo_path, base_ref, learnings_md, repo_dir):
    return f"""Execute Task {task['id']}: {task['title']} in a fresh, focused session.

## Working Directory (CRITICAL)
- Repository / linked worktree root: `{repo_dir}`
- Run ALL shell commands inside `{repo_dir}` (`cd {repo_dir} && ...`) and read/edit files ONLY under `{repo_dir}` (never touch any sibling checkout).

## Reference Files (read ONLY what Task {task['id']} needs — keep context lean)
- Quality contract: `{repo_dir}/CONSTRAINTS.md`
- Spec (read only the section(s) for Task {task['id']}): `{repo_dir}/{spec_path}`
- Plan (optional, only if implementation details are needed): `{repo_dir}/{plan_path}`
- Do NOT read `{repo_dir}/{todo_path}` or unrelated tasks; Task {task['id']} is fully specified below.

## Relevant Past Learnings
{learnings_md}

## Your Single Task
{task['body']}

## Mandatory Rules
1. Follow strict TDD: write a failing test first, verify it fails (use targeted `cargo nextest run -p <crate> <test> --status-level fail --final-status-level fail`), implement the minimal clean fix, and confirm green.
2. Stay strictly scoped to Task {task['id']}. Do NOT start other tasks.
3. Run `cd {repo_dir} && node scripts/verify.mjs task --base {base_ref}` and fix any failures before committing.
4. NEVER weaken `CONSTRAINTS.md`, `deny.toml`, or `.gitleaks.toml`.
5. HUMAN STOP-GATE: If completing this task requires editing `LICENSE-*`, `NOTICE`, `ROADMAP.md`, `CONTRIBUTING.md`, `SECURITY.md`, making breaking `proto/smsg/v2` / `smsg.toml` changes, or adding licensing claims, DO NOT bypass `boundary-guard.mjs` — return `status: "blocked_human_gate"` with a clear explanation.
6. When `verify.mjs task` passes:
   - Run `cd {repo_dir} && node scripts/parse-todo.mjs mark-done {task['id']} --todo {todo_path}`
   - Stage and create one clean atomic commit for Task {task['id']} inside `{repo_dir}` (leave working tree clean).
7. Return your structured result via `finish`, including any non-obvious `lessons` discovered (or `[]` if none).
"""


async def main():
    spec_path = args.get("spec_path") or ""
    todo_path = args.get("todo_path") or "tasks/todo.md"
    plan_path = args.get("plan_path") or "tasks/plan.md"
    base_ref = args.get("base_ref") or "origin/main"
    raw_repo_dir = args.get("repo_dir") or os.getcwd()
    max_tasks = args.get("max_tasks")
    max_review_rounds = int(args.get("max_review_rounds", 1))
    task_model = resolve_model_tier("task_model", "inherit")
    fixer_model = resolve_model_tier("fixer_model", "inherit")
    review_model = resolve_model_tier("review_model", "inherit")
    compound_model = resolve_model_tier("compound_model", "flash")
    open_pr = bool(args.get("open_pr", True))
    dry_run = bool(args.get("dry_run", False))

    if max_tasks is not None:
        max_tasks = int(max_tasks)
        if max_tasks < 1:
            raise RuntimeError(f"Args['max_tasks'] must be >= 1, got {max_tasks}")
    if max_review_rounds < 1:
        raise RuntimeError(f"Args['max_review_rounds'] must be >= 1, got {max_review_rounds}")

    phase("Discover & Load Learnings")
    _, repo_root_out, _ = await run_cmd(["git", "rev-parse", "--show-toplevel"], cwd=raw_repo_dir, check=True)
    repo_dir = repo_root_out.strip()

    _, branch_out, _ = await run_cmd(["git", "branch", "--show-current"], cwd=repo_dir, check=True)
    branch = branch_out.strip()
    if not dry_run and branch in ("", "main", "master"):
        raise RuntimeError(f"Refusing to run mutating task-loop on branch '{branch}'. Switch to a feature branch first.")
    if not dry_run and not spec_path:
        raise RuntimeError("Args['spec_path'] is required for non-dry-run execution.")

    _, pending_raw, _ = await run_cmd(
        ["node", "scripts/parse-todo.mjs", "list", "--todo", todo_path, "--pending-only"],
        cwd=repo_dir,
        check=True,
    )
    all_pending = json.loads(pending_raw)
    truncated_by_cap = max_tasks is not None and len(all_pending) > max_tasks
    pending_tasks = all_pending[:max_tasks] if max_tasks is not None else all_pending

    log(f"Repo: {repo_dir} | Branch: {branch or '(detached)'} | Todo: {todo_path} | Pending tasks: {len(pending_tasks)}/{len(all_pending)}")

    task_learnings = {}
    for t in pending_tasks:
        crates = t.get("crates") or ["workspace"]
        task_learnings[t["id"]] = await search_learnings(crates, repo_dir)
        log(f"  Task {t['id']}: {t['title']} (crates: {', '.join(crates)})")

    if dry_run:
        summary = {
            "dry_run": True,
            "repo_dir": repo_dir,
            "branch": branch,
            "pending_count": len(pending_tasks),
            "pending_ids": [t["id"] for t in pending_tasks],
        }
        log(f"dry_run=True: discovery & learnings retrieval succeeded: {json.dumps(summary)}")
        return summary

    await assert_clean_tree("pre-flight before Phase 2", repo_dir)

    completed = []
    accumulated_lessons = []

    # Phase 2: Sequential fresh-context task execution with deterministic post-task verification
    for t in pending_tasks:
        phase(f"Task {t['id']}: {t['title']}")
        head_before = await get_head_sha(repo_dir)
        res = await agent(
            prompt=build_task_prompt(t, spec_path, plan_path, todo_path, base_ref, task_learnings[t["id"]], repo_dir),
            schema=TASK_RESULT_SCHEMA,
            role=f"Task {t['id']}: {t['title'][:36]}",
            workspace="inherit",
            model=task_model,
        )
        log(f"Task {t['id']} -> {res['status']}: {res['summary']}")
        if res.get("lessons"):
            accumulated_lessons.extend(res["lessons"])
        if res["status"] != "done":
            raise RuntimeError(f"Halted at Task {t['id']} ({res['status']}): {res['summary']}")

        # Deterministic orchestrator verification (never rely solely on self-report)
        await assert_clean_tree(f"after Task {t['id']}", repo_dir)
        head_after = await get_head_sha(repo_dir)
        if head_after == head_before:
            raise RuntimeError(f"Task {t['id']} reported done without creating a commit.")

        _, check_raw, _ = await run_cmd(["node", "scripts/parse-todo.mjs", "list", "--todo", todo_path], cwd=repo_dir, check=True)
        matched = [x for x in json.loads(check_raw) if x["id"] == t["id"]]
        if not matched or not matched[0]["done"]:
            raise RuntimeError(f"Task {t['id']} is not marked done in {todo_path}.")

        await run_cmd(["node", "scripts/verify.mjs", "task", "--base", base_ref], cwd=repo_dir, check=True)
        completed.append({"id": t["id"], "title": t["title"], "commit_sha": head_after, "summary": res["summary"]})

    # Phase 3: Full pre-PR verification gate (max 1 bounded fixer round)
    phase("Pre-PR Verification")
    pr_rc, pr_out, pr_err = await run_cmd(["node", "scripts/verify.mjs", "pr", "--base", base_ref], cwd=repo_dir, check=False)
    if pr_rc != 0:
        err_tail = "\n".join(part.strip() for part in (pr_out, pr_err) if part.strip())[-4000:]
        log("verify.mjs pr failed; launching bounded fresh-context fixer (1 attempt).")
        fix_res = await agent(
            prompt=f"""`node scripts/verify.mjs pr --base {base_ref}` failed on branch `{branch}` in worktree `{repo_dir}`.

Run ALL shell commands inside `{repo_dir}` (`cd {repo_dir} && ...`) and edit files ONLY under `{repo_dir}`.
Read `{repo_dir}/CONSTRAINTS.md` and fix the root cause without weakening any constraint or skipping tests.
HUMAN STOP-GATE: If fixing this requires editing protected licensing/roadmap/product files or breaking frozen contracts, DO NOT bypass `boundary-guard.mjs` — return `status: "blocked_human_gate"`.
Commit the fix atomically inside `{repo_dir}` (leaving working tree clean) when `cd {repo_dir} && node scripts/verify.mjs pr --base {base_ref}` passes.

Failure output (tail):
```
{err_tail}
```""",
            schema=FIX_SCHEMA,
            role="Pre-PR Gate Fixer",
            workspace="inherit",
            model=fixer_model,
        )
        if fix_res.get("lessons"):
            accumulated_lessons.extend(fix_res["lessons"])
        if fix_res["status"] != "fixed":
            raise RuntimeError(f"Pre-PR gate fixer stopped ({fix_res['status']}): {fix_res['summary']}")
        await assert_clean_tree("after Pre-PR Gate Fixer", repo_dir)
        await run_cmd(["node", "scripts/verify.mjs", "pr", "--base", base_ref], cwd=repo_dir, check=True)
    log("verify.mjs pr passed cleanly.")

    # Phase 4: Fresh-context adversarial code review (bounded fix rounds + deterministic verify.mjs pr)
    review_summary = "No review findings."
    review_findings_log = []
    for round_num in range(1, max_review_rounds + 1):
        phase(f"Adversarial Review (Round {round_num})")
        rev = await agent(
            prompt=f"""Perform an independent adversarial code review of `git -C {repo_dir} diff {base_ref}..HEAD` inside worktree `{repo_dir}`.

Check against:
- Spec: `{repo_dir}/{spec_path}`
- Quality bar: `{repo_dir}/CONSTRAINTS.md`
- Correctness, security/DoS bounds, concurrency/deadlocks, error handling, missing edge-case tests, and regressions.

Classify each real defect as `blocking` (must fix before PR) or `non_blocking` (minor/follow-up).
Set `approved: true` only when `blocking` is empty. Do NOT modify files during review.""",
            schema=REVIEW_SCHEMA,
            role=f"Adversarial Reviewer R{round_num}",
            workspace="inherit",
            model=review_model,
        )
        review_summary = rev["summary"]
        blocking = rev.get("blocking") or []
        log(f"Review R{round_num}: approved={rev['approved']}, blocking={len(blocking)} — {review_summary}")
        if rev["approved"] is True and not blocking:
            break
        if not blocking and rev["approved"] is not True:
            raise RuntimeError(f"Review R{round_num} rejected without blocking items: {review_summary}")

        review_findings_log.extend([f"{b['location']}: {b['issue']}" for b in blocking])
        phase(f"Review Fixer (Round {round_num})")
        fix = await agent(
            prompt=f"""Address these blocking adversarial review findings on branch `{branch}` inside worktree `{repo_dir}`:

{json.dumps(blocking, indent=2)}

Rules:
0. Run ALL shell commands inside `{repo_dir}` (`cd {repo_dir} && ...`) and edit files ONLY under `{repo_dir}`.
1. Verify each finding against the actual code; fix every valid defect with a failing-first test.
2. Run `cd {repo_dir} && node scripts/verify.mjs pr --base {base_ref}` before committing.
3. Never weaken `CONSTRAINTS.md` or bypass human stop-gates (return `blocked_human_gate` if triggered).
4. Commit fixes atomically inside `{repo_dir}` and leave the working tree clean.""",
            schema=FIX_SCHEMA,
            role=f"Review Fixer R{round_num}",
            workspace="inherit",
            model=fixer_model,
        )
        if fix.get("lessons"):
            accumulated_lessons.extend(fix["lessons"])
        if fix["status"] != "fixed":
            raise RuntimeError(f"Review fixer R{round_num} stopped ({fix['status']}): {fix['summary']}")
        await assert_clean_tree(f"after Review Fixer R{round_num}", repo_dir)
        await run_cmd(["node", "scripts/verify.mjs", "pr", "--base", base_ref], cwd=repo_dir, check=True)
    else:
        phase("Adversarial Review (Final Check)")
        final_rev = await agent(
            prompt=f"""Verify that all previous blocking findings in `git -C {repo_dir} diff {base_ref}..HEAD` (worktree `{repo_dir}`) are resolved and no new blocking issues were introduced against `{repo_dir}/{spec_path}` and `{repo_dir}/CONSTRAINTS.md`. Do NOT edit files.

Previous blocking findings:
{json.dumps(review_findings_log, indent=2)}""",
            schema=REVIEW_SCHEMA,
            role="Adversarial Reviewer Final",
            workspace="inherit",
            model=review_model,
        )
        review_summary = final_rev["summary"]
        if final_rev["approved"] is not True or final_rev.get("blocking"):
            raise RuntimeError(
                f"Blocking review findings remain after {max_review_rounds} fix round(s): approved={final_rev['approved']}, blocking={json.dumps(final_rev.get('blocking', []))}"
            )

    # Phase 5: Compound learnings directly onto the feature branch
    phase("Compound Learnings")
    _, commit_log, _ = await run_cmd(["git", "log", "--oneline", f"{base_ref}..HEAD"], cwd=repo_dir, check=True)
    compound = await agent(
        prompt=f"""Review what was learned during this module run on branch `{branch}` inside worktree `{repo_dir}` and record 0 to 2 genuinely non-obvious, reusable engineering lessons into `{repo_dir}/docs/learnings/`.

## Working Directory
Run ALL shell commands inside `{repo_dir}` (`cd {repo_dir} && ...`) and edit files ONLY under `{repo_dir}`.

## Commits
{commit_log.strip()}

## Candidate Lessons From Tasks & Fixes
{json.dumps(accumulated_lessons, indent=2)}

## Review Findings Addressed
{json.dumps(review_findings_log, indent=2)}

## Rules
1. Only add a learning if it prevents a real future mistake (0 entries is completely valid if nothing non-obvious surfaced).
2. Check existing learnings first via `cd {repo_dir} && node scripts/learnings.mjs list` to avoid duplicates.
3. Scaffold each new entry with `cd {repo_dir} && node scripts/learnings.mjs add ...`, fill all 4 sections concisely, run `cd {repo_dir} && node scripts/learnings.mjs validate && node scripts/verify.mjs fast --base {base_ref}`, and commit directly onto `{branch}` inside `{repo_dir}` (leaving working tree clean).
4. Never include secrets or unrelated personal project names.""",
        schema=COMPOUND_SCHEMA,
        role="Compounder",
        workspace="inherit",
        model=compound_model,
    )
    await assert_clean_tree("after Compounder", repo_dir)
    await run_cmd(["node", "scripts/learnings.mjs", "validate"], cwd=repo_dir, check=True)
    log(f"Compounded {len(compound['added_files'])} learning(s): {compound['summary']}")

    # Phase 6: Push & open ready-for-review PR (HARD STOP — never merge or release)
    pr_url = None
    if open_pr and truncated_by_cap:
        log("Skipping PR creation because max_tasks truncated remaining pending tasks.")
    elif open_pr:
        phase("Open Ready-for-Review PR")
        await run_cmd(["node", "scripts/verify.mjs", "fast", "--base", base_ref], cwd=repo_dir, check=True)
        await run_cmd(["git", "push", "-u", "origin", branch], cwd=repo_dir, check=True)

        base_branch = base_ref[len("origin/") :] if base_ref.startswith("origin/") else base_ref
        _, open_prs_raw, _ = await run_cmd(
            ["gh", "pr", "list", "--head", branch, "--state", "open", "--json", "url"],
            cwd=repo_dir,
            check=True,
        )
        open_prs = json.loads(open_prs_raw or "[]")
        if open_prs:
            pr_url = open_prs[0].get("url")
            log(f"Open PR already exists: {pr_url}")
        else:
            task_lines = (
                "\n".join(
                    f"- Task {c['id']}: {c['title']} (`{c['commit_sha'][:7]}`)"
                    for c in completed
                )
                or "- (no new tasks executed)"
            )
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
            _, created_out, _ = await run_cmd(
                ["gh", "pr", "create", "--base", base_branch, "--head", branch, "--title", title, "--body", body],
                cwd=repo_dir,
                check=True,
            )
            pr_url = created_out.strip().splitlines()[-1]
            log(f"Opened ready-for-review PR: {pr_url}")

    summary = {
        "repo_dir": repo_dir,
        "branch": branch,
        "completed_tasks": len(completed),
        "learnings_added": compound["added_files"],
        "pr_url": pr_url,
    }
    log(f"task-loop complete: {json.dumps(summary)}")
    return summary


await main()
