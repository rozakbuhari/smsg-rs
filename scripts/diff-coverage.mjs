#!/usr/bin/env node
// diff-coverage.mjs — enforces changed-lines coverage, SMPP server coverage (>= 92%),
// and overall workspace coverage ratchet from a single cargo-llvm-cov LCOV file.
//
// Usage:
//   node scripts/diff-coverage.mjs --lcov <path> [--base <ref>]
//     [--changed-min 80.0] [--smpp-server-min 92.0]
//     [--require-smpp-server] [--workspace-min <pct>]
//
// Exit codes:
//   0  all requested gates satisfied
//   1  one or more coverage thresholds missed
//   2  scanner / input / git error (never treated as clean)

import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, realpathSync, statSync } from 'node:fs';
import { basename } from 'node:path';

const bail = (msg) => {
  console.error(`diff-coverage: ERROR: ${msg}`);
  process.exit(2);
};

const runGit = (args, { allowDiffExit = false } = {}) => {
  try {
    return execFileSync('git', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  } catch (e) {
    if (allowDiffExit && e.status === 1 && typeof e.stdout === 'string') return e.stdout;
    bail(`git ${args.join(' ')} failed (exit ${e.status ?? 'unknown'}): ${(e.stderr || '').trim()}`);
  }
};

// Parse CLI args
const args = {
  lcov: null,
  base: null,
  changedMin: 80.0,
  smppServerMin: null,
  requireSmppServer: false,
  workspaceMin: null,
};

for (let i = 2; i < process.argv.length; i++) {
  const flag = process.argv[i];
  const next = () => {
    if (i + 1 >= process.argv.length) bail(`missing value for ${flag}`);
    return process.argv[++i];
  };
  if (flag === '--lcov') args.lcov = next();
  else if (flag === '--base') args.base = next();
  else if (flag === '--changed-min') args.changedMin = Number(next());
  else if (flag === '--smpp-server-min') args.smppServerMin = Number(next());
  else if (flag === '--require-smpp-server') args.requireSmppServer = true;
  else if (flag === '--workspace-min') args.workspaceMin = Number(next());
  else bail(`unknown argument: ${flag}`);
}

if (!args.lcov) bail('missing required --lcov <path>');
if (
  Number.isNaN(args.changedMin) ||
  (args.smppServerMin !== null && Number.isNaN(args.smppServerMin))
) {
  bail('invalid numeric threshold');
}
if (args.workspaceMin !== null && Number.isNaN(args.workspaceMin)) {
  bail('invalid --workspace-min value');
}

const repoRoot = runGit(['rev-parse', '--show-toplevel']).trim();
process.chdir(repoRoot);

const resolveBase = () => {
  if (args.base) return args.base;
  for (const cand of ['origin/main', 'main']) {
    try {
      execFileSync('git', ['rev-parse', '--verify', cand], { stdio: 'ignore' });
      return cand;
    } catch {
      // try next candidate
    }
  }
  bail('could not resolve default base ref (tried origin/main, main)');
};

const base = resolveBase();
const mergeBase = runGit(['merge-base', base, 'HEAD']).trim();

const parseLcov = (path) => {
  if (!existsSync(path) || !statSync(path).isFile()) bail(`LCOV file not found: ${path}`);
  if (statSync(path).size === 0) bail(`LCOV file is empty: ${path}`);

  const rootPrefix = realpathSync(repoRoot).replace(/\\/g, '/').replace(/\/$/, '') + '/';
  const files = new Map();
  let cur = null;

  for (const raw of readFileSync(path, 'utf8').split('\n')) {
    const line = raw.trim();
    if (line.startsWith('SF:')) {
      let sf = line.slice(3).replace(/\\/g, '/');
      if (sf.startsWith(rootPrefix)) {
        sf = sf.slice(rootPrefix.length);
      } else {
        const m = /(crates\/.+)$/.exec(sf);
        if (m) sf = m[1];
      }
      cur = sf;
      if (!files.has(cur)) files.set(cur, new Map());
    } else if (cur && line.startsWith('DA:')) {
      const parts = line.slice(3).split(',');
      if (parts.length < 2) continue;
      const ln = Number(parts[0]);
      const hits = Number(parts[1]);
      if (Number.isNaN(ln) || Number.isNaN(hits)) continue;
      const lm = files.get(cur);
      lm.set(ln, (lm.get(ln) ?? 0) + hits);
    }
  }

  let totalRecords = 0;
  for (const lm of files.values()) totalRecords += lm.size;
  if (files.size === 0 || totalRecords === 0) {
    bail(`LCOV file contained zero coverage records: ${path}`);
  }
  return files;
};

const isProdRustSource = (relpath) => {
  if (!relpath.startsWith('crates/') || !relpath.includes('/src/') || !relpath.endsWith('.rs')) {
    return false;
  }
  const b = basename(relpath);
  return b !== 'tests.rs' && !b.endsWith('_tests.rs') && !b.endsWith('_test.rs');
};

const collectChangedLines = () => {
  let diff = runGit(['diff', '--unified=0', mergeBase, '--', 'crates/']);
  const untracked = runGit(['ls-files', '--others', '--exclude-standard', '--', 'crates/'])
    .split('\n')
    .filter(Boolean);
  for (const uf of untracked) {
    diff += '\n' + runGit(['diff', '--no-index', '--unified=0', '/dev/null', uf], { allowDiffExit: true });
  }

  const changed = new Map();
  let curFile = '';
  let inHeader = false;
  let newLine = 0;

  for (const line of diff.split('\n')) {
    if (line.startsWith('diff ')) inHeader = true;
    else if (line.startsWith('@@')) {
      inHeader = false;
      const m = /^@@ -\d+(?:,\d+)? \+(\d+)/.exec(line);
      if (m) newLine = Number(m[1]);
    } else if (inHeader) {
      if (line.startsWith('+++ ')) {
        const rawPath = line.slice(4).trim().replace(/\t$/, '');
        curFile = rawPath === '/dev/null' ? '' : rawPath.replace(/^[ab]\//, '');
      }
    } else if (line.startsWith('+')) {
      if (curFile) {
        if (!changed.has(curFile)) changed.set(curFile, new Set());
        changed.get(curFile).add(newLine);
      }
      newLine++;
    } else if (line.startsWith(' ')) {
      newLine++;
    }
  }
  return changed;
};

const lcov = parseLcov(args.lcov);
let failed = false;

// 1. Changed Rust lines coverage
const changed = collectChangedLines();
let chgCovered = 0;
let chgTotal = 0;
const uncovered = [];

for (const relpath of [...changed.keys()].sort()) {
  if (!isProdRustSource(relpath)) continue;
  const fileCov = lcov.get(relpath);
  if (!fileCov) continue;
  for (const ln of [...changed.get(relpath)].sort((a, b) => a - b)) {
    if (fileCov.has(ln)) {
      chgTotal++;
      if (fileCov.get(ln) > 0) chgCovered++;
      else uncovered.push(`${relpath}:${ln}`);
    }
  }
}

if (chgTotal === 0) {
  console.log('diff-coverage: changed Rust lines = N/A (0 instrumented changed lines)');
} else {
  const pct = (chgCovered / chgTotal) * 100.0;
  console.log(
    `diff-coverage: changed Rust lines = ${chgCovered}/${chgTotal} (${pct.toFixed(2)}%, required >= ${args.changedMin.toFixed(1)}%)`
  );
  if (pct < args.changedMin) {
    failed = true;
    console.error('  Uncovered changed lines (first 25):');
    for (const loc of uncovered.slice(0, 25)) console.error(`    ${loc}`);
  }
}

// 2. Optional SMPP server coverage gate (>= 92.0% when requested)
if (args.smppServerMin !== null || args.requireSmppServer) {
  const smppMin = args.smppServerMin ?? 92.0;
  const smppEntries = [...lcov.entries()].filter(([k]) =>
    k.includes('crates/smsg-smpp/src/session/server/')
  );
  if (smppEntries.length > 0) {
    let sCov = 0;
    let sTot = 0;
    for (const [, lm] of smppEntries) {
      for (const h of lm.values()) {
        sTot++;
        if (h > 0) sCov++;
      }
    }
    const sPct = sTot ? (sCov / sTot) * 100.0 : 0.0;
    console.log(
      `diff-coverage: smsg-smpp/src/session/server/ = ${sCov}/${sTot} (${sPct.toFixed(2)}%, required >= ${smppMin.toFixed(1)}%)`
    );
    if (sPct < smppMin) {
      failed = true;
      console.error(`  FAIL: SMPP server coverage ${sPct.toFixed(2)}% < ${smppMin.toFixed(1)}%`);
    }
  } else if (args.requireSmppServer) {
    bail('no LCOV entries found for crates/smsg-smpp/src/session/server/');
  }
}

// 3. Optional workspace-wide ratchet
if (args.workspaceMin !== null) {
  const wsEntries = [...lcov.entries()].filter(([k]) => isProdRustSource(k));
  if (wsEntries.length === 0) bail('no workspace Rust source files found in LCOV');
  let wCov = 0;
  let wTot = 0;
  for (const [, lm] of wsEntries) {
    for (const h of lm.values()) {
      wTot++;
      if (h > 0) wCov++;
    }
  }
  const wPct = wTot ? (wCov / wTot) * 100.0 : 0.0;
  console.log(
    `diff-coverage: workspace Rust src = ${wCov}/${wTot} (${wPct.toFixed(2)}%, ratchet >= ${args.workspaceMin.toFixed(2)}%)`
  );
  if (wPct < args.workspaceMin) {
    failed = true;
    console.error(
      `  FAIL: workspace coverage ${wPct.toFixed(2)}% fell below ratchet ${args.workspaceMin.toFixed(2)}%`
    );
  }
}

process.exit(failed ? 1 : 0);
