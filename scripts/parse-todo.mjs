#!/usr/bin/env node
// parse-todo.mjs — deterministic parser/updater for smsg-rs tasks/todo.md files.
//
// Usage:
//   node scripts/parse-todo.mjs list [--todo tasks/todo.md] [--pending-only]
//   node scripts/parse-todo.mjs next [--todo tasks/todo.md]
//   node scripts/parse-todo.mjs mark-done <task-number> [--todo tasks/todo.md]
//
// Exit codes: 0 ok, 2 usage or missing file/task error.

import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

const bail = (msg) => {
  console.error(`parse-todo.mjs: ${msg}`);
  process.exit(2);
};

const getRepoRoot = () => {
  try {
    return execFileSync('git', ['rev-parse', '--show-toplevel'], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }).trim();
  } catch {
    return process.cwd();
  }
};

const cmd = process.argv[2];
if (!cmd || !['list', 'next', 'mark-done'].includes(cmd)) {
  bail('Usage: scripts/parse-todo.mjs <list|next|mark-done> [task-number] [--todo <path>] [--pending-only]');
}

let targetId = null;
let todoPath = null;
let pendingOnly = false;
let i = 3;

if (cmd === 'mark-done') {
  const rawId = process.argv[i++];
  if (!rawId || !/^\d+$/.test(rawId)) bail('mark-done requires a numeric <task-number>');
  targetId = Number(rawId);
}

for (; i < process.argv.length; i++) {
  const a = process.argv[i];
  if (a === '--todo') {
    const val = process.argv[++i];
    if (!val) bail('missing value for --todo');
    todoPath = resolve(val);
  } else if (a === '--pending-only') {
    pendingOnly = true;
  } else {
    bail(`unknown argument: ${a}`);
  }
}

const resolvedTodo = todoPath ?? join(getRepoRoot(), 'tasks', 'todo.md');
if (!existsSync(resolvedTodo)) bail(`todo file not found: ${resolvedTodo}`);

const raw = readFileSync(resolvedTodo, 'utf8');
const eol = raw.includes('\r\n') ? '\r\n' : '\n';
const lines = raw.split(/\r?\n/);

// Compute fenced code block membership per line so `## ` or `- [ ]` inside fences are ignored.
const inFenceAt = new Array(lines.length).fill(false);
{
  let inFence = false;
  let fenceChar = '';
  for (let idx = 0; idx < lines.length; idx++) {
    const m = /^\s*(`{3,}|~{3,})/.exec(lines[idx]);
    if (m) {
      inFenceAt[idx] = true;
      if (!inFence) {
        inFence = true;
        fenceChar = m[1][0];
      } else if (m[1][0] === fenceChar) {
        inFence = false;
        fenceChar = '';
      }
    } else {
      inFenceAt[idx] = inFence;
    }
  }
}

// Find all top-level `## ` section boundaries outside fenced code blocks
const headings = [];
for (let idx = 0; idx < lines.length; idx++) {
  if (!inFenceAt[idx] && /^##\s+/.test(lines[idx])) headings.push(idx);
}

const parseTaskBlock = (startIdx, endIdx) => {
  const heading = lines[startIdx];
  const m = /^##\s+Task\s+(\d+):\s*(.+)$/.exec(heading);
  if (!m) return null;

  const id = Number(m[1]);
  const title = m[2].trim();
  const blockLines = lines.slice(startIdx, endIdx);
  const body = blockLines.join('\n').trim();

  let unchecked = 0;
  let checked = 0;
  for (let idx = startIdx; idx < endIdx; idx++) {
    if (inFenceAt[idx]) continue;
    const l = lines[idx];
    if (/^\s*-\s+\[\s\]\s+/.test(l)) unchecked++;
    else if (/^\s*-\s+\[[xX]\]\s+/.test(l)) checked++;
  }

  let dependencies = 'None';
  const depMatch = /^\*\*Dependencies:\*\*\s*(.+)$/m.exec(body);
  if (depMatch) dependencies = depMatch[1].trim();

  const files = [];
  const filesSection = /\*\*Files likely touched:\*\*\s*\n([\s\S]*?)(?:\n\n|\n\*\*|\n---|$)/.exec(body);
  if (filesSection) {
    for (const fl of filesSection[1].split('\n')) {
      const fm = /^\s*-\s+`([^`]+)`/.exec(fl);
      if (fm) files.push(fm[1].trim());
    }
  }

  const crateSet = new Set();
  for (const f of files) {
    const cm = /^crates\/([^/]+)(?:\/|$)/.exec(f);
    if (cm) crateSet.add(cm[1]);
  }

  return {
    id,
    title,
    done: checked > 0 && unchecked === 0,
    checked,
    unchecked,
    dependencies,
    files,
    crates: [...crateSet].sort(),
    startLine: startIdx,
    endLine: endIdx,
    body,
  };
};

const tasks = [];
for (let h = 0; h < headings.length; h++) {
  const start = headings[h];
  const end = h + 1 < headings.length ? headings[h + 1] : lines.length;
  const parsed = parseTaskBlock(start, end);
  if (parsed) tasks.push(parsed);
}

const publicView = ({ startLine: _s, endLine: _e, ...rest }) => rest;

if (cmd === 'list') {
  const out = (pendingOnly ? tasks.filter((t) => !t.done) : tasks).map(publicView);
  console.log(JSON.stringify(out, null, 2));
  process.exit(0);
}

if (cmd === 'next') {
  const pending = tasks.find((t) => !t.done) ?? null;
  console.log(JSON.stringify({ done: pending === null, task: pending ? publicView(pending) : null }, null, 2));
  process.exit(0);
}

if (cmd === 'mark-done') {
  const task = tasks.find((t) => t.id === targetId);
  if (!task) bail(`task ${targetId} not found in ${resolvedTodo}`);
  if (task.checked + task.unchecked === 0) {
    bail(`task ${targetId} has zero checkboxes to mark done in ${resolvedTodo}`);
  }

  const updated = [...lines];
  for (let idx = task.startLine; idx < task.endLine; idx++) {
    if (inFenceAt[idx]) continue;
    updated[idx] = updated[idx].replace(/^(\s*-\s+)\[\s\](\s+)/, '$1[x]$2');
  }
  writeFileSync(resolvedTodo, updated.join(eol), 'utf8');
  console.log(`parse-todo: marked Task ${targetId} done in ${resolvedTodo}`);
  process.exit(0);
}
