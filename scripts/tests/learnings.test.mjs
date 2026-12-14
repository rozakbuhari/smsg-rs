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
\`\`\`md
## Not a real heading inside code fence
\`\`\`
cargo nextest run -p smsg-smpp passes adversarial slow-reader tests.
`;

describe('learnings.mjs validate', () => {
  it('passes on well-formed learning entries (including fenced code blocks) and ignores README.md', () => {
    withTempDir((dir) => {
      writeLearning(dir, 'README.md', '# Learnings\n');
      writeLearning(dir, 'protocol/2026-12-14-smpp.md', VALID_ENTRY);

      const res = runCli(['validate'], dir);
      assert.equal(res.status, 0, res.stderr);
      assert.match(res.stdout, /1 learning\(s\) valid/);
    });
  });

  it('fails on missing required headings or empty sections', () => {
    withTempDir((dir) => {
      const broken = VALID_ENTRY.replace('## Verification\n', '');
      writeLearning(dir, 'protocol/2026-12-14-smpp.md', broken);

      const res = runCli(['validate'], dir);
      assert.equal(res.status, 1);
      assert.match(res.stderr, /missing heading.*## Verification/i);
    });
  });

  it('fails on malformed frontmatter, duplicate keys, unknown keys, or bad id/date', () => {
    withTempDir((dir) => {
      writeLearning(dir, 'protocol/2026-12-14-nofm.md', '# No frontmatter\n');
      const dupAndBad = VALID_ENTRY
        .replace('id: L-001', 'id: BAD-1\nid: BAD-2\nextra_key: oops')
        .replace('date: 2026-12-14', 'date: 14/12/2026');
      writeLearning(dir, 'protocol/2026-12-14-bad.md', dupAndBad);

      const res = runCli(['validate'], dir);
      assert.equal(res.status, 1);
      assert.match(res.stderr, /missing YAML frontmatter/i);
      assert.match(res.stderr, /duplicate frontmatter field/i);
      assert.match(res.stderr, /unknown frontmatter field/i);
      assert.match(res.stderr, /invalid id/i);
      assert.match(res.stderr, /invalid date/i);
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

  it('fails on unknown category, severity, crate name, or mismatched/nested path', () => {
    withTempDir((dir) => {
      const bad = VALID_ENTRY
        .replace('category: protocol', 'category: bogus')
        .replace('crates: [smsg-smpp]', 'crates: [smsg-nonexistent]')
        .replace('severity: high', 'severity: extreme');
      writeLearning(dir, 'bogus/2026-12-14-bad.md', bad);
      writeLearning(dir, 'extra/protocol/2026-12-14-nested.md', VALID_ENTRY.replace('L-001', 'L-002'));
      writeLearning(dir, 'security/2026-12-14-wrong-dir.md', VALID_ENTRY.replace('L-001', 'L-003'));

      const res = runCli(['validate'], dir);
      assert.equal(res.status, 1);
      assert.match(res.stderr, /invalid category/i);
      assert.match(res.stderr, /invalid crate/i);
      assert.match(res.stderr, /invalid severity/i);
      assert.match(res.stderr, /expected path layout/i);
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

      const mdRes = runCli(['search', '--query', 'CARGO_TARGET_DIR', '--format', 'md'], dir);
      assert.equal(mdRes.status, 0, mdRes.stderr);
      assert.match(mdRes.stdout, /### L-002: Shared CARGO_TARGET_DIR/);
    });
  });

  it('lists filtered by category and rejects invalid category or non-integer limit', () => {
    withTempDir((dir) => {
      writeLearning(dir, 'protocol/2026-12-14-smpp.md', VALID_ENTRY);
      const res = runCli(['list', '--category', 'protocol'], dir);
      assert.equal(res.status, 0, res.stderr);
      assert.match(res.stdout, /L-001/);

      const badCat = runCli(['list', '--category', 'typo'], dir);
      assert.equal(badCat.status, 2);

      const badLim = runCli(['search', '--limit', '1.5'], dir);
      assert.equal(badLim.status, 2);
    });
  });
});

describe('learnings.mjs add', () => {
  it('scaffolds a valid entry with sequential L-NNN id and deduplicated crates/tags', () => {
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
          'smsg-core,smsg-engine,smsg-core',
          '--tags',
          'auth,dos,auth',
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
      assert.match(content, /crates: \[smsg-core, smsg-engine\]/);
      assert.match(content, /tags: \[auth, dos\]/);

      const valRes = runCli(['validate'], dir);
      assert.equal(valRes.status, 0, valRes.stderr);
    });
  });

  it('rejects newline injection, whitespace-only values, and malformed tags', () => {
    withTempDir((dir) => {
      const nl = runCli(['add', '--category', 'security', '--title', 'Line1\nid: L-999', '--crates', 'smsg-core', '--tags', 'auth'], dir);
      assert.equal(nl.status, 2);

      const ws = runCli(['add', '--category', 'security', '--title', '   ', '--crates', 'smsg-core', '--tags', 'auth'], dir);
      assert.equal(ws.status, 2);

      const badTag = runCli(['add', '--category', 'security', '--title', 'Valid title', '--crates', 'smsg-core', '--tags', '""'], dir);
      assert.equal(badTag.status, 2);

      const bracketTag = runCli(['add', '--category', 'security', '--title', 'Valid title', '--crates', 'smsg-core', '--tags', 'foo]bar'], dir);
      assert.equal(bracketTag.status, 2);
    });
  });
});
