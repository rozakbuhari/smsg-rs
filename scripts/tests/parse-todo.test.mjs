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

## Task 1: First task with fenced code example

**Description:** Includes a fenced block with fake headings and checkboxes:
\`\`\`markdown
## Fake heading inside fence
- [ ] Fake checkbox inside fence
\`\`\`

**Acceptance criteria:**
- [ ] Criteria A
- [ ] Criteria B

**Verification:**
- [ ] Tests pass: \`cargo nextest run -p smsg-core\`

**Dependencies:** None

**Files likely touched:**
- \`crates/smsg-core\`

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
  it('lists all tasks ignoring fenced headings/checkboxes and infers directory-only crates', () => {
    withTempTodo(SAMPLE_TODO, (file) => {
      const res = runCli(['list', '--todo', file]);
      assert.equal(res.status, 0, res.stderr);
      const tasks = JSON.parse(res.stdout);
      assert.equal(tasks.length, 2);
      assert.equal(tasks[0].id, 1);
      assert.equal(tasks[0].done, false);
      assert.equal(tasks[0].unchecked, 3);
      assert.deepEqual(tasks[0].crates, ['smsg-core']);
      assert.equal(tasks[1].id, 2);
      assert.deepEqual(tasks[1].crates, ['smsg-engine', 'smsg-http']);
      assert.equal(tasks[1].dependencies, 'Task 1');
    });
  });

  it('marks only Task 1 done while preserving fenced checkboxes, Task 2, and checkpoints', () => {
    withTempTodo(SAMPLE_TODO, (file) => {
      const m1 = runCli(['mark-done', '1', '--todo', file]);
      assert.equal(m1.status, 0, m1.stderr);

      const updated = readFileSync(file, 'utf8');
      assert.match(updated, /- \[ \] Fake checkbox inside fence/);
      assert.match(updated, /- \[x\] Criteria A/);
      assert.match(updated, /- \[ \] Rejects oversized batches/);
      assert.match(updated, /## Checkpoint: After Tasks 1-2\n- \[ \] All tests pass/);

      const pending = JSON.parse(runCli(['list', '--todo', file, '--pending-only']).stdout);
      assert.equal(pending.length, 1);
      assert.equal(pending[0].id, 2);

      const nextObj = JSON.parse(runCli(['next', '--todo', file]).stdout);
      assert.equal(nextObj.done, false);
      assert.equal(nextObj.task.id, 2);

      assert.equal(runCli(['mark-done', '2', '--todo', file]).status, 0);
      const afterAll = JSON.parse(runCli(['next', '--todo', file]).stdout);
      assert.equal(afterAll.done, true);
      assert.equal(afterAll.task, null);
    });
  });

  it('parses the repository tasks/todo.md and tasks/compounding-loop-todo.md cleanly', () => {
    const r1 = runCli(['list', '--todo', join(REPO_ROOT, 'tasks', 'todo.md')]);
    assert.equal(r1.status, 0, r1.stderr);
    const todoTasks = JSON.parse(r1.stdout);
    assert.ok(Array.isArray(todoTasks) && todoTasks.length >= 1);
    for (const task of todoTasks) {
      assert.ok(Number.isInteger(task.id) && task.id > 0);
      assert.equal(typeof task.title, 'string');
      assert.ok(task.title.length > 0);
      assert.equal(typeof task.done, 'boolean');
      assert.ok(Array.isArray(task.crates));
      assert.ok(Array.isArray(task.files));
    }

    const r2 = runCli(['list', '--todo', join(REPO_ROOT, 'tasks', 'compounding-loop-todo.md')]);
    assert.equal(r2.status, 0, r2.stderr);
    assert.equal(JSON.parse(r2.stdout).length, 5);
  });

  it('exits 2 on missing file, unknown task id, or task with zero checkboxes', () => {
    assert.equal(runCli(['list', '--todo', '/tmp/no-such-todo-xyz.md']).status, 2);

    withTempTodo('## Task 1: No boxes\n\nJust text.\n', (file) => {
      assert.equal(runCli(['mark-done', '99', '--todo', file]).status, 2);
      assert.equal(runCli(['mark-done', '1', '--todo', file]).status, 2);
    });
  });
});
