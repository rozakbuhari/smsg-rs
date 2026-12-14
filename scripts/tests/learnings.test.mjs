import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { describe, it } from 'node:test';

const SCRIPT = resolve(import.meta.dirname, '..', 'learnings.mjs');

const runCli = (args, dir) => {
  try {
    const stdout = execFileSync(process.execPath, [SCRIPT, ...args, '--dir', dir], {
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

const withTempDir = (fn) => {
  const dir = mkdtempSync(join(tmpdir(), 'smsg-learnings-test-'));
  try {
    return fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
};

const writeLearning = (dir, relPath, content) => {
  const full = join(dir, relPath);
  mkdirSync(resolve(full, '..'), { recursive: true });
  writeFileSync(full, content, 'utf8');
  return full;
};

const VALID_ENTRY = `---
id: L-001
title: Multiplexed non-blocking SMPP writes
category: protocol
crates: [smsg-smpp]
tags: [smpp, backpressure, tokio]
severity: high
date: 2026-12-14
source: PR #11
---

## Symptom
Slow peers stalled the SMPP session loop during writes.

## Root Cause
Blocking write_all inside select! starved timeouts and cancellation.

## Rule / Prevention
Split the stream and drive non-blocking writes inside the main select loop with write_timeout.

## Verification
cargo nextest run -p smsg-smpp passes adversarial slow-reader tests.
`;

describe('learnings.mjs validate', () => {
  it('passes on well-formed learning entries and ignores README.md', () => {
    withTempDir((dir) => {
      writeLearning(dir, 'README.md', '# Learnings\n');
      writeLearning(dir, 'protocol/2026-12-14-smpp.md', VALID_ENTRY);

      const res = runCli(['validate'], dir);
      assert.equal(res.status, 0, res.stderr);
      assert.match(res.stdout, /1 learning\(s\) valid/);
    });
  });

  it('fails on missing required headings', () => {
    withTempDir((dir) => {
      const broken = VALID_ENTRY.replace('## Verification\n', '');
      writeLearning(dir, 'protocol/2026-12-14-smpp.md', broken);

      const res = runCli(['validate'], dir);
      assert.equal(res.status, 1);
      assert.match(res.stderr, /missing heading.*## Verification/i);
    });
  });

  it('fails on duplicate IDs across files', () => {
    withTempDir((dir) => {
      writeLearning(dir, 'protocol/2026-12-14-a.md', VALID_ENTRY);
      writeLearning(dir, 'protocol/2026-12-14-b.md', VALID_ENTRY);

      const res = runCli(['validate'], dir);
      assert.equal(res.status, 1);
      assert.match(res.stderr, /duplicate id L-001/i);
    });
  });

  it('fails on unknown category, severity, or crate name', () => {
    withTempDir((dir) => {
      const bad = VALID_ENTRY
        .replace('category: protocol', 'category: bogus')
        .replace('crates: [smsg-smpp]', 'crates: [smsg-nonexistent]')
        .replace('severity: high', 'severity: extreme');
      writeLearning(dir, 'bogus/2026-12-14-bad.md', bad);

      const res = runCli(['validate'], dir);
      assert.equal(res.status, 1);
      assert.match(res.stderr, /invalid category/i);
      assert.match(res.stderr, /invalid crate/i);
      assert.match(res.stderr, /invalid severity/i);
    });
  });

  it('fails when file directory does not match frontmatter category', () => {
    withTempDir((dir) => {
      writeLearning(dir, 'security/2026-12-14-wrong-dir.md', VALID_ENTRY);

      const res = runCli(['validate'], dir);
      assert.equal(res.status, 1);
      assert.match(res.stderr, /directory.*does not match category/i);
    });
  });
});

describe('learnings.mjs search and list', () => {
  it('ranks exact crate and tag matches ahead of workspace-wide or keyword matches and respects limit', () => {
    withTempDir((dir) => {
      writeLearning(dir, 'protocol/2026-12-14-smpp.md', VALID_ENTRY);
      writeLearning(
        dir,
        'ci-infra/2026-12-14-worktree.md',
        VALID_ENTRY.replace('id: L-001', 'id: L-002')
          .replace('title: Multiplexed non-blocking SMPP writes', 'title: Shared CARGO_TARGET_DIR')
          .replace('category: protocol', 'category: ci-infra')
          .replace('crates: [smsg-smpp]', 'crates: [workspace]')
          .replace('tags: [smpp, backpressure, tokio]', 'tags: [cargo, worktree]')
      );
      writeLearning(
        dir,
        'performance/2026-12-14-http.md',
        VALID_ENTRY.replace('id: L-001', 'id: L-003')
          .replace('title: Multiplexed non-blocking SMPP writes', 'title: HTTP body cap')
          .replace('category: protocol', 'category: performance')
          .replace('crates: [smsg-smpp]', 'crates: [smsg-http]')
          .replace('tags: [smpp, backpressure, tokio]', 'tags: [http, limits]')
      );

      const res = runCli(['search', '--crate', 'smsg-smpp', '--tag', 'backpressure', '--limit', '2', '--format', 'json'], dir);
      assert.equal(res.status, 0, res.stderr);
      const parsed = JSON.parse(res.stdout);
      assert.equal(parsed.length, 2);
      assert.equal(parsed[0].id, 'L-001');
      assert.equal(parsed[1].id, 'L-002');
    });
  });

  it('lists filtered by category', () => {
    withTempDir((dir) => {
      writeLearning(dir, 'protocol/2026-12-14-smpp.md', VALID_ENTRY);
      const res = runCli(['list', '--category', 'protocol'], dir);
      assert.equal(res.status, 0, res.stderr);
      assert.match(res.stdout, /L-001/);
      assert.match(res.stdout, /Multiplexed non-blocking SMPP writes/);
    });
  });
});

describe('learnings.mjs add', () => {
  it('scaffolds a valid entry with sequential L-NNN id that passes validate', () => {
    withTempDir((dir) => {
      writeLearning(dir, 'protocol/2026-12-14-smpp.md', VALID_ENTRY);

      const addRes = runCli(
        [
          'add',
          '--category',
          'security',
          '--title',
          'Bound AuthCache lockout map',
          '--crates',
          'smsg-core,smsg-engine',
          '--tags',
          'auth,dos',
          '--severity',
          'high',
          '--source',
          'PR #11',
        ],
        dir
      );
      assert.equal(addRes.status, 0, addRes.stderr);
      const createdPath = addRes.stdout.trim();
      const content = readFileSync(createdPath, 'utf8');
      assert.match(content, /id: L-002/);
      assert.match(content, /category: security/);

      const valRes = runCli(['validate'], dir);
      assert.equal(valRes.status, 0, valRes.stderr);
    });
  });
});
