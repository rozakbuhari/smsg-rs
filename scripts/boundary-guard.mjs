#!/usr/bin/env node
// boundary-guard.mjs — enforces smsg-rs crate layering, cross-project leak prevention,
// and human stop-gates on product/licensing/roadmap files.
// Usage: node scripts/boundary-guard.mjs [--base <ref>]
// Exit codes: 0 clean, 1 boundary violation(s), 2 guard could not run.

import { execFileSync } from 'node:child_process';

const explicitBase = (() => {
  const i = process.argv.indexOf('--base');
  return i > -1 ? process.argv[i + 1] : null;
})();

const run = (cmd, args, { diffExit = false } = {}) => {
  try {
    return execFileSync(cmd, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  } catch (e) {
    return diffExit && e.status === 1 && typeof e.stdout === 'string' ? e.stdout : null;
  }
};
const bail = (msg) => {
  console.error('boundary-guard: ' + msg);
  process.exit(2);
};

const top = run('git', ['rev-parse', '--show-toplevel'])?.trim();
if (!top) bail('not inside a git work tree');
process.chdir(top);

const resolveBase = () => {
  if (explicitBase) return explicitBase;
  for (const candidate of ['origin/main', 'main']) {
    if (run('git', ['rev-parse', '--verify', candidate]) !== null) return candidate;
  }
  bail('could not resolve default base ref (tried origin/main, main)');
};

const base = resolveBase();
const mergeBase = run('git', ['merge-base', base, 'HEAD'])?.trim();
if (!mergeBase) bail('no merge base against ' + base);

const findings = [];
const flag = (rule, where) => findings.push({ rule, where });

// ---------------------------------------------------------------------------
// 1. Workspace crate dependency layering (normal dependencies)
// ---------------------------------------------------------------------------
const ALLOWED_WORKSPACE_DEPS = {
  'smsg-core': [],
  'smsg-sms': ['smsg-core'],
  'smsg-smpp': ['smsg-core'],
  'smsg-store': ['smsg-core'],
  'smsg-router': ['smsg-core', 'smsg-sms'],
  'smsg-wasm': ['smsg-core', 'smsg-smpp', 'smsg-sms'],
  'smsg-engine': ['smsg-core', 'smsg-router', 'smsg-smpp', 'smsg-sms', 'smsg-store'],
  'smsg-grpc': ['smsg-core', 'smsg-engine'],
  'smsg-http': ['smsg-core', 'smsg-engine', 'smsg-router', 'smsg-smpp', 'smsg-sms', 'smsg-store'],
  'smsg-sim': ['smsg-core', 'smsg-grpc', 'smsg-smpp', 'smsg-sms'],
  smsg: [
    'smsg-core',
    'smsg-engine',
    'smsg-grpc',
    'smsg-http',
    'smsg-router',
    'smsg-sim',
    'smsg-smpp',
    'smsg-sms',
    'smsg-store',
  ],
};

const metaRaw = run('cargo', ['metadata', '--no-deps', '--format-version', '1']);
if (!metaRaw) bail('cargo metadata failed');
let meta;
try {
  meta = JSON.parse(metaRaw);
} catch {
  bail('could not parse cargo metadata JSON');
}

const wsNames = new Set(meta.packages.map((p) => p.name));
for (const pkg of meta.packages) {
  const allowed = ALLOWED_WORKSPACE_DEPS[pkg.name];
  if (!allowed) {
    flag('unregistered-workspace-crate', `${pkg.manifest_path} (${pkg.name} not in layering map)`);
    continue;
  }
  const allowedSet = new Set(allowed);
  for (const dep of pkg.dependencies) {
    if (dep.kind !== null) continue; // normal deps only
    if (!wsNames.has(dep.name)) continue;
    if (!allowedSet.has(dep.name)) {
      flag('crate-layer-violation', `${pkg.name} -> ${dep.name} (forbidden by workspace DAG)`);
    }
  }
}

// ---------------------------------------------------------------------------
// 2. Diff-scoped checks: cross-project leakage + human stop-gate files
// ---------------------------------------------------------------------------
const tracked = run('git', ['diff', '--unified=0', mergeBase, '--']);
if (tracked === null) bail('could not diff against ' + mergeBase);

const untrackedRaw = run('git', ['ls-files', '--others', '--exclude-standard']);
if (untrackedRaw === null) bail('could not list untracked files');

const untracked = untrackedRaw
  .split('\n')
  .filter(Boolean)
  .map((f) => {
    const d = run('git', ['diff', '--no-index', '--unified=0', '/dev/null', f], { diffExit: true });
    if (d === null) bail('could not diff untracked file ' + f);
    return d;
  })
  .join('\n');

const diff = tracked + '\n' + untracked;
const pathOf = (s) => s.replace(/^[ab]\//, '').replace(/\t$/, '');

const touchedFiles = new Set();
const added = [];
let file = '';
let oldFile = '';
let inHeader = false;
let newLine = 0;

for (const line of diff.split('\n')) {
  if (line.startsWith('diff ')) inHeader = true;
  else if (line.startsWith('@@')) {
    inHeader = false;
    const m = /^@@ -\d+(?:,\d+)? \+(\d+)/.exec(line);
    if (m) newLine = Number(m[1]);
  } else if (inHeader) {
    if (line.startsWith('--- ')) oldFile = pathOf(line.slice(4));
    else if (line.startsWith('+++ ')) {
      const newFile = pathOf(line.slice(4));
      file = newFile === '/dev/null' ? oldFile : newFile;
      if (file) touchedFiles.add(file);
    }
  } else if (line.startsWith('+')) {
    added.push({ file, line: newLine++, text: line.slice(1) });
  } else if (line.startsWith(' ')) {
    newLine++;
  }
}

// 2a. Forbidden cross-project references (never leak unrelated personal repos)
const FORBIDDEN_CROSS_PROJECT = /\b(?:spektroom|mitra\.spektroom|rozakbuhari\/reel)\b/i;
for (const l of added) {
  if (l.file === 'scripts/boundary-guard.mjs' || l.file === 'CONSTRAINTS.md') continue;
  if (FORBIDDEN_CROSS_PROJECT.test(l.text)) {
    flag('cross-project-leak', `${l.file}:${l.line}`);
  }
}

// 2b. Human stop-gate on product/licensing/roadmap positioning
const PROTECTED_PRODUCT_FILES = new Set([
  'LICENSE-MIT',
  'LICENSE-APACHE',
  'NOTICE',
  'ROADMAP.md',
  'CONTRIBUTING.md',
  'SECURITY.md',
]);
const LICENSING_CLAIM = /\b(?:open-core|enterprise paywall|commercial license|dual-licens)\b/i;
const humanApproved = process.env.SMSG_HUMAN_APPROVED_BOUNDARY === '1';

if (!humanApproved) {
  for (const f of touchedFiles) {
    if (PROTECTED_PRODUCT_FILES.has(f)) {
      flag('human-gate-product-file', `${f} (requires explicit human approval)`);
    }
  }
  for (const l of added) {
    if (l.file === 'README.md' || l.file.startsWith('site/')) {
      if (LICENSING_CLAIM.test(l.text)) {
        flag('human-gate-licensing-claim', `${l.file}:${l.line}`);
      }
    }
  }
}

if (findings.length === 0) {
  console.log(`boundary-guard: clean (base=${base})`);
  process.exit(0);
}

console.error(`boundary-guard: ${findings.length} boundary violation(s) (base=${base}):`);
for (const f of findings) console.error(`  [${f.rule}] ${f.where}`);
console.error(
  '\nFix the violation, or if a protected product/licensing change was explicitly approved by the owner, re-run with SMSG_HUMAN_APPROVED_BOUNDARY=1.'
);
process.exit(1);
