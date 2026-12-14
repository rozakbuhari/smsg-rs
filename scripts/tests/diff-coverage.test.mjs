import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const repoRoot = execFileSync('git', ['rev-parse', '--show-toplevel'], { encoding: 'utf8' }).trim();
const scriptPath = resolve(repoRoot, 'scripts/diff-coverage.mjs');

const withLcov = (content, fn) => {
  const dir = mkdtempSync(join(tmpdir(), 'smsg-diff-cov-test-'));
  const lcovPath = join(dir, 'cov.lcov');
  writeFileSync(lcovPath, content, 'utf8');
  try {
    fn(lcovPath);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
};

test('skips SMPP server gate when --smpp-server-min and --require-smpp-server are omitted', () => {
  const smppFile = resolve(repoRoot, 'crates/smsg-smpp/src/session/server/session.rs');
  const lcov = `SF:${smppFile}\nDA:1,0\nDA:2,0\nend_of_record\n`;
  withLcov(lcov, (lcovPath) => {
    const res = spawnSync(
      process.execPath,
      [scriptPath, '--lcov', lcovPath, '--base', 'HEAD', '--changed-min', '80.0'],
      { cwd: repoRoot, encoding: 'utf8' }
    );
    assert.equal(res.status, 0, `expected exit 0, got ${res.status}: ${res.stderr}`);
  });
});

test('enforces SMPP server gate when --smpp-server-min and --require-smpp-server are passed', () => {
  const smppFile = resolve(repoRoot, 'crates/smsg-smpp/src/session/server/session.rs');
  const failLcov = `SF:${smppFile}\nDA:1,0\nDA:2,0\nend_of_record\n`;
  withLcov(failLcov, (lcovPath) => {
    const res = spawnSync(
      process.execPath,
      [
        scriptPath,
        '--lcov',
        lcovPath,
        '--base',
        'HEAD',
        '--changed-min',
        '80.0',
        '--smpp-server-min',
        '92.0',
        '--require-smpp-server',
      ],
      { cwd: repoRoot, encoding: 'utf8' }
    );
    assert.equal(res.status, 1, `expected exit 1, got ${res.status}: ${res.stdout}`);
  });

  const passLcov = `SF:${smppFile}\nDA:1,5\nDA:2,3\nend_of_record\n`;
  withLcov(passLcov, (lcovPath) => {
    const res = spawnSync(
      process.execPath,
      [
        scriptPath,
        '--lcov',
        lcovPath,
        '--base',
        'HEAD',
        '--changed-min',
        '80.0',
        '--smpp-server-min',
        '92.0',
        '--require-smpp-server',
      ],
      { cwd: repoRoot, encoding: 'utf8' }
    );
    assert.equal(res.status, 0, `expected exit 0, got ${res.status}: ${res.stderr}`);
  });
});
