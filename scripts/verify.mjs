#!/usr/bin/env node
// verify.mjs — staged deterministic quality-gate runner mirroring CONSTRAINTS.md.
// Usage:
//   node scripts/verify.mjs fast [--crate <pkg>]... [--base <ref>]
//   node scripts/verify.mjs task [--crate <pkg>]... [--base <ref>]
//   node scripts/verify.mjs pr   [--base <ref>]
//
// Exit codes: 0 pass, non-zero fail (never masks scanner/tool errors).

import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const env = {
  ...process.env,
  PATH: `${join(homedir(), '.local', 'bin')}:${join(homedir(), '.cargo', 'bin')}:${process.env.PATH || ''}`,
};

class StepExitError extends Error {
  constructor(code) {
    super(`step exited with code ${code}`);
    this.code = code;
  }
}

const bail = (msg, code = 2) => {
  console.error(`verify.mjs: ${msg}`);
  process.exit(code);
};

const capture = (cmd, args) => {
  try {
    return execFileSync(cmd, args, { encoding: 'utf8', env, stdio: ['ignore', 'pipe', 'pipe'] });
  } catch {
    return null;
  }
};

const run = (cmd, args, { cwd } = {}) => {
  const res = spawnSync(cmd, args, { env, cwd, stdio: 'inherit' });
  if (res.error) {
    console.error(`verify.mjs: failed to execute ${cmd}: ${res.error.message}`);
    throw new StepExitError(2);
  }
  if (res.status !== 0) {
    throw new StepExitError(res.status ?? 1);
  }
};

const runBestEffort = (cmd, args) => {
  const res = spawnSync(cmd, args, { env, stdio: 'inherit' });
  if (res.error) {
    console.error(`verify.mjs: cleanup warning (${cmd}): ${res.error.message}`);
  } else if (res.status !== 0) {
    console.error(`verify.mjs: cleanup warning (${cmd} ${args.join(' ')}) exited ${res.status}`);
  }
};

let ranCargo = false;
let ranLlvmCov = false;

const cleanupWorkspaceArtifacts = () => {
  if (env.VERIFY_KEEP_ARTIFACTS === '1') return;
  if (!ranCargo && !ranLlvmCov) return;
  if (ranLlvmCov) {
    console.log('==> [cleanup] cargo llvm-cov clean --workspace');
    runBestEffort('cargo', ['llvm-cov', 'clean', '--workspace']);
  }
  if (ranCargo) {
    console.log('==> [cleanup] cargo clean --workspace');
    runBestEffort('cargo', ['clean', '--workspace']);
  }
};

const requireCmd = (cmd) => {
  const probe = spawnSync('which', [cmd], { env, stdio: 'ignore' });
  if (probe.status !== 0) bail(`required tool not found on PATH: ${cmd}`, 2);
};

const repoRoot = capture('git', ['rev-parse', '--show-toplevel'])?.trim();
if (!repoRoot) bail('not inside a git work tree');
process.chdir(repoRoot);

// In linked git worktrees, share the primary repo's Cargo target dir by default
// to avoid duplicating multi-GB Rust build caches on disk.
if (!env.CARGO_TARGET_DIR) {
  const gitCommonDir = capture('git', ['rev-parse', '--git-common-dir'])?.trim();
  if (gitCommonDir && gitCommonDir !== '.git') {
    env.CARGO_TARGET_DIR = resolve(gitCommonDir, '..', 'target');
  }
}

const stage = process.argv[2];
if (!stage || !['fast', 'task', 'pr'].includes(stage)) {
  bail('Usage: scripts/verify.mjs <fast|task|pr> [--crate <pkg>]... [--base <ref>]');
}

let explicitBase = null;
const explicitCrates = [];
let verbose = env.VERIFY_VERBOSE === '1';
for (let i = 3; i < process.argv.length; i++) {
  const arg = process.argv[i];
  if (arg === '--base') {
    explicitBase = process.argv[++i];
    if (!explicitBase) bail('missing value for --base');
  } else if (arg === '--crate' || arg === '-p') {
    const pkg = process.argv[++i];
    if (!pkg) bail(`missing value for ${arg}`);
    explicitCrates.push(pkg);
  } else if (arg === '--verbose') {
    verbose = true;
  } else {
    bail(`unknown argument: ${arg}`);
  }
}

const nextestQuietArgs = verbose ? [] : ['--status-level', 'fail', '--final-status-level', 'fail'];

const resolveBase = () => {
  if (explicitBase) return explicitBase;
  for (const cand of ['origin/main', 'main']) {
    if (capture('git', ['rev-parse', '--verify', cand]) !== null) return cand;
  }
  bail('could not resolve base ref (tried origin/main, main)');
};

const base = resolveBase();
const mergeBase = capture('git', ['merge-base', base, 'HEAD'])?.trim();
if (!mergeBase) bail(`could not compute merge-base against ${base}`);

const trackedFiles = (capture('git', ['diff', '--name-only', mergeBase, '--']) ?? '')
  .split('\n')
  .filter(Boolean);
const untrackedFiles = (capture('git', ['ls-files', '--others', '--exclude-standard']) ?? '')
  .split('\n')
  .filter(Boolean);
const changedFiles = [...new Set([...trackedFiles, ...untrackedFiles])].sort();

const hasMatchingChange = (re) => changedFiles.some((f) => re.test(f));

const detectTouchedCrates = () => {
  const crates = new Set();
  for (const f of changedFiles) {
    const m = /^crates\/([^/]+)\//.exec(f);
    if (m) crates.add(m[1]);
    else if (f === 'Cargo.toml' || f === 'Cargo.lock') crates.add('__WORKSPACE__');
  }
  return [...crates].sort();
};

const readWorkspaceRatchet = () => {
  const text = readFileSync(join(repoRoot, 'CONSTRAINTS.md'), 'utf8');
  const m = /Workspace Rust line coverage\s*\|\s*([0-9]+(?:\.[0-9]+)?)%/.exec(text);
  if (!m) bail('could not parse Workspace Rust line coverage baseline from CONSTRAINTS.md');
  const baseline = Number(m[1]);
  // 0.5% ratchet tolerance per CONSTRAINTS.md
  return Math.max(0.0, baseline - 0.5).toFixed(2);
};

const runFast = (scope) => {
  console.log('==> [fast] cargo fmt --all --check');
  run('cargo', ['fmt', '--all', '--check']);

  if (scope === 'workspace') {
    ranCargo = true;
    console.log('==> [fast] cargo clippy --workspace --all-targets -- -D warnings');
    run('cargo', ['clippy', '--workspace', '--all-targets', '--', '-D', 'warnings']);
  } else {
    const pkgs = explicitCrates.length > 0 ? explicitCrates : detectTouchedCrates();
    if (pkgs.length === 0) {
      console.log('==> [fast] clippy skipped (no Rust crate files changed)');
    } else if (pkgs.includes('__WORKSPACE__')) {
      ranCargo = true;
      console.log('==> [fast] cargo clippy --workspace --all-targets -- -D warnings');
      run('cargo', ['clippy', '--workspace', '--all-targets', '--', '-D', 'warnings']);
    } else {
      ranCargo = true;
      const pArgs = pkgs.flatMap((p) => ['-p', p]);
      console.log(`==> [fast] cargo clippy ${pArgs.join(' ')} --all-targets -- -D warnings`);
      run('cargo', ['clippy', ...pArgs, '--all-targets', '--', '-D', 'warnings']);
    }
  }

  console.log('==> [fast] floor-guard');
  run(process.execPath, ['scripts/floor-guard.mjs', '--base', base]);

  console.log('==> [fast] boundary-guard');
  run(process.execPath, ['scripts/boundary-guard.mjs', '--base', base]);

  console.log('==> [fast] gitleaks');
  requireCmd('gitleaks');
  run('gitleaks', ['dir', '.', '--redact', '--no-banner']);

  if (
    existsSync(join(repoRoot, 'docs', 'learnings')) &&
    (scope === 'workspace' || hasMatchingChange(/^(docs\/learnings\/|scripts\/learnings\.mjs$)/))
  ) {
    console.log('==> [fast] learnings validate');
    run(process.execPath, ['scripts/learnings.mjs', 'validate']);
  }

  const scriptTestDir = join(repoRoot, 'scripts', 'tests');
  if (existsSync(scriptTestDir) && (scope === 'workspace' || hasMatchingChange(/^scripts\//))) {
    const testFiles = readdirSync(scriptTestDir)
      .filter((f) => f.endsWith('.test.mjs'))
      .sort()
      .map((f) => join('scripts', 'tests', f));
    if (testFiles.length > 0) {
      console.log(`==> [fast] node --test (${testFiles.length} harness test file(s))`);
      run(process.execPath, ['--test', ...testFiles]);
    }
  }
};

const runProtoChecks = () => {
  requireCmd('buf');
  console.log('==> [contract] buf lint');
  run('buf', ['lint']);
  if (capture('git', ['rev-parse', '--verify', 'main']) !== null) {
    console.log('==> [contract] buf breaking --against .git#branch=main');
    run('buf', ['breaking', '--against', '.git#branch=main']);
  }
};

const runDocsGenCheck = () => {
  console.log('==> [docs] verify generated SMPP & API reference docs are fresh');
  run(process.execPath, ['site/scripts/generate-smpp-reference.mjs']);
  run(process.execPath, ['site/scripts/sync-api-specs.mjs']);
  run('git', [
    'diff',
    '--exit-code',
    '--',
    'site/src/content/docs/reference/smpp-status-codes.md',
    'site/src/content/docs/reference/smpp-tlvs.md',
    'site/public/openapi/v2.json',
    'site/src/content/docs/reference/grpc-v2.md',
  ]);
};

const withTempLcov = (fn) => {
  const dir = mkdtempSync(join(tmpdir(), 'smsg-lcov-'));
  const lcovPath = join(dir, 'cov.lcov');
  try {
    fn(lcovPath);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
};

try {
  if (stage === 'fast') {
    runFast('diff');
  } else if (stage === 'task') {
    runFast('diff');

    const pkgs = explicitCrates.length > 0 ? explicitCrates : detectTouchedCrates();
    if (pkgs.length > 0) {
      withTempLcov((lcovPath) => {
        ranCargo = true;
        ranLlvmCov = true;
        if (pkgs.includes('__WORKSPACE__')) {
          console.log('==> [task] cargo llvm-cov nextest --workspace (non-chaos)');
          run('cargo', [
            'llvm-cov',
            'nextest',
            '--workspace',
            '-E',
            'not binary(cluster_ha_and_chaos)',
            ...nextestQuietArgs,
            '--failure-output',
            'immediate-final',
            '--lcov',
            '--output-path',
            lcovPath,
          ]);
        } else {
          const pArgs = pkgs.flatMap((p) => ['-p', p]);
          console.log(`==> [task] cargo llvm-cov nextest ${pArgs.join(' ')} (non-chaos)`);
          run('cargo', [
            'llvm-cov',
            'nextest',
            ...pArgs,
            '-E',
            'not binary(cluster_ha_and_chaos)',
            ...nextestQuietArgs,
            '--failure-output',
            'immediate-final',
            '--lcov',
            '--output-path',
            lcovPath,
          ]);
        }
        const checkSmppServer = pkgs.includes('__WORKSPACE__') || pkgs.includes('smsg-smpp');
        console.log(
          checkSmppServer
            ? '==> [task] diff-coverage (changed >= 80.0%, SMPP server >= 92.0%)'
            : '==> [task] diff-coverage (changed >= 80.0%)'
        );
        const diffCovArgs = [
          'scripts/diff-coverage.mjs',
          '--lcov',
          lcovPath,
          '--base',
          base,
          '--changed-min',
          '80.0',
        ];
        if (checkSmppServer) {
          diffCovArgs.push('--smpp-server-min', '92.0', '--require-smpp-server');
        }
        run(process.execPath, diffCovArgs);
      });
    } else {
      console.log('==> [task] Rust coverage skipped (no Rust crate files changed)');
    }

    if (hasMatchingChange(/^(proto\/|buf\.yaml$)/)) {
      runProtoChecks();
    }
    if (
      hasMatchingChange(
        /^(crates\/smsg-smpp\/src\/(status|tlv)\.rs|crates\/smsg-engine\/src\/egress\.rs|crates\/smsg-http\/openapi\/v2\.json|proto\/smsg\/v2\/gateway\.proto|site\/scripts\/)/
      )
    ) {
      runDocsGenCheck();
    }
  } else if (stage === 'pr') {
    runFast('workspace');

    ranCargo = true;
    console.log('==> [pr] wasm32 check (smsg-wasm)');
    run('cargo', ['check', '-p', 'smsg-wasm', '--target', 'wasm32-unknown-unknown']);

    console.log('==> [pr] cargo deny check');
    run('cargo', ['deny', 'check']);

    runProtoChecks();

    withTempLcov((lcovPath) => {
      ranLlvmCov = true;
      console.log('==> [pr] cargo llvm-cov nextest --workspace (non-chaos)');
      run('cargo', [
        'llvm-cov',
        'nextest',
        '--workspace',
        '-E',
        'not binary(cluster_ha_and_chaos)',
        ...nextestQuietArgs,
        '--failure-output',
        'immediate-final',
        '--lcov',
        '--output-path',
        lcovPath,
      ]);

      const wsMin = readWorkspaceRatchet();
      console.log(
        `==> [pr] diff-coverage (changed >= 80.0%, SMPP server >= 92.0%, workspace >= ${wsMin}%)`
      );
      run(process.execPath, [
        'scripts/diff-coverage.mjs',
        '--lcov',
        lcovPath,
        '--base',
        base,
        '--changed-min',
        '80.0',
        '--smpp-server-min',
        '92.0',
        '--require-smpp-server',
        '--workspace-min',
        wsMin,
      ]);
    });

    if (
      hasMatchingChange(
        /^(Cargo\.toml|site\/|docs\/|proto\/smsg\/v2\/gateway\.proto|buf\.yaml|crates\/smsg-http\/openapi\/v2\.json|crates\/smsg-wasm\/|crates\/smsg-smpp\/src\/(status|tlv)\.rs|crates\/smsg-engine\/src\/egress\.rs|bench\/RESULTS\.md|\.github\/workflows\/docs\.yml)$/
      )
    ) {
      runDocsGenCheck();
      if (existsSync(join(repoRoot, 'site', 'node_modules'))) {
        console.log('==> [pr] Astro site build & link validation');
        run('npm', ['--prefix', 'site', 'run', 'build']);
      } else {
        console.log(
          "==> [pr] site/node_modules not installed locally; run 'npm --prefix site ci && npm --prefix site run build' before merging site changes"
        );
      }
    }
  }

  console.log(`==> verify.mjs [${stage}]: ALL GATES PASSED`);
} catch (err) {
  if (err instanceof StepExitError) {
    process.exitCode = err.code;
  } else {
    throw err;
  }
} finally {
  cleanupWorkspaceArtifacts();
}
