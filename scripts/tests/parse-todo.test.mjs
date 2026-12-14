import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { describe, it } from 'node:test';

const SCRIPT = resolve(import.meta.dirname, '..', 'parse-todo.mjs');
const REPO_ROOT = resolve(import.meta.dirname, '..', '..');

const runCli = (args) => {
  try {
    const stdout = execFileSync(process.execPath, [SCRIPT, ...args], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return { status: 0, stdout, stderr: '' };
  } catch (e) {
    return {
      status: e.status ?? 1,
      stdout: e.stdout?.toString('utf8') ?? '',
      stderr: e.stderr?.toString('utf8') ?? '',
    };
  }
};

const withTempTodo = (content, fn) => {
  const dir = mkdtempSync(join(tmpdir(), 'smsg-todo-test-'));
  const file = join(dir, 'todo.md');
  writeFileSync(file, content, 'utf8');
  try {
    return fn(file);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
};

const SAMPLE_TODO = `# Tasks: \`sample-module\`

Plan: [plan.md](plan.md) · Spec: [SPEC.md](../spec/SPEC.md)

---

## Task 1: Already finished task

**Description:** Done earlier.

**Acceptance criteria:**
- [x] Criteria A
- [x] Criteria B

**Verification:**
- [x] Tests pass: \`cargo nextest run -p smsg-core\`

**Dependencies:** None

**Files likely touched:**
- \`crates/smsg-core/src/auth.rs\`

---

## Task 2: Harden HTTP ingress batch cap

**Description:** Cap batch items and enforce request timeout.

**Acceptance criteria:**
- [ ] Rejects oversized batches
- [ ] Enforces timeout

**Verification:**
- [ ] Tests pass: \`cargo nextest run -p smsg-http\`

**Dependencies:** Task 1

**Files likely touched:**
- \`crates/smsg-http/src/lib.rs\`
- \`crates/smsg-engine/src/handler.rs\`

---

## Checkpoint: After Tasks 1-2
- [ ] All tests pass
`;

describe('parse-todo.mjs', () => {
  it('lists all tasks with done state, inferred crates, files, and dependencies', () => {
    withTempTodo(SAMPLE_TODO, (file) => {
      const res = runCli(['list', '--todo', file]);
      assert.equal(res.status, 0, res.stderr);
      const tasks = JSON.parse(res.stdout);
      assert.equal(tasks.length, 2);
      assert.equal(tasks[0].id, 1);
      assert.equal(tasks[0].done, true);
      assert.deepEqual(tasks[0].crates, ['smsg-core']);
      assert.equal(tasks[1].id, 2);
      assert.equal(tasks[1].done, false);
      assert.deepEqual(tasks[1].crates, ['smsg-engine', 'smsg-http']);
      assert.deepEqual(tasks[1].files, [
        'crates/smsg-http/src/lib.rs',
        'crates/smsg-engine/src/handler.rs',
      ]);
      assert.equal(tasks[1].dependencies, 'Task 1');
    });
  });

  it('filters pending tasks with --pending-only', () => {
    withTempTodo(SAMPLE_TODO, (file) => {
      const res = runCli(['list', '--todo', file, '--pending-only']);
      assert.equal(res.status, 0, res.stderr);
      const tasks = JSON.parse(res.stdout);
      assert.equal(tasks.length, 1);
      assert.equal(tasks[0].id, 2);
    });
  });

  it('returns the next unchecked task and reports done when all are complete', () => {
    withTempTodo(SAMPLE_TODO, (file) => {
      const nextRes = runCli(['next', '--todo', file]);
      assert.equal(nextRes.status, 0, nextRes.stderr);
      const nextObj = JSON.parse(nextRes.stdout);
      assert.equal(nextObj.done, false);
      assert.equal(nextObj.task.id, 2);

      const markRes = runCli(['mark-done', '2', '--todo', file]);
      assert.equal(markRes.status, 0, markRes.stderr);

      // Checkpoint checkbox must NOT be modified by mark-done 2
      const updated = readFileSync(file, 'utf8');
      assert.match(updated, /## Checkpoint: After Tasks 1-2\n- \[ \] All tests pass/);

      const afterRes = runCli(['next', '--todo', file]);
      assert.equal(afterRes.status, 0, afterRes.stderr);
      const afterObj = JSON.parse(afterRes.stdout);
      assert.equal(afterObj.done, true);
      assert.equal(afterObj.task, null);
    });
  });

  it('parses the repository tasks/todo.md and tasks/compounding-loop-todo.md cleanly', () => {
    const r1 = runCli(['list', '--todo', join(REPO_ROOT, 'tasks', 'todo.md')]);
    assert.equal(r1.status, 0, r1.stderr);
    const t1 = JSON.parse(r1.stdout);
    assert.ok(t1.length >= 5);

    const r2 = runCli(['list', '--todo', join(REPO_ROOT, 'tasks', 'compounding-loop-todo.md')]);
    assert.equal(r2.status, 0, r2.stderr);
    const t2 = JSON.parse(r2.stdout);
    assert.equal(t2.length, 5);
    assert.equal(t2[0].id, 1);
  });

  it('exits 2 on missing file or unknown task id in mark-done', () => {
    const missing = runCli(['list', '--todo', '/tmp/no-such-todo-xyz.md']);
    assert.equal(missing.status, 2);

    withTempTodo(SAMPLE_TODO, (file) => {
      const badId = runCli(['mark-done', '99', '--todo', file]);
      assert.equal(badId.status, 2);
    });
  });
});
