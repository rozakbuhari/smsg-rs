#!/usr/bin/env node
// floor-guard.mjs — diff-scoped enforcement of the CONSTRAINTS.md floor for smsg-rs.
// Adapted from constraint-driven-development/references/floor-guard.md.
// Usage: node scripts/floor-guard.mjs [--base <ref>]
// Exit codes: 0 clean, 1 floor violation(s), 2 guard could not run.

import { execFileSync } from 'node:child_process';

const explicitBase = (() => {
  const i = process.argv.indexOf('--base');
  return i > -1 ? process.argv[i + 1] : null;
})();

const git = (args, { diffExit = false } = {}) => {
  try {
    return execFileSync('git', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  } catch (e) {
    return diffExit && e.status === 1 && typeof e.stdout === 'string' ? e.stdout : null;
  }
};
const bail = (msg) => {
  console.error('floor-guard: ' + msg);
  process.exit(2);
};

const top = git(['rev-parse', '--show-toplevel'])?.trim();
if (!top) bail('not inside a git work tree');
process.chdir(top);

const resolveBase = () => {
  if (explicitBase) return explicitBase;
  for (const candidate of ['origin/main', 'main']) {
    if (git(['rev-parse', '--verify', candidate]) !== null) return candidate;
  }
  bail('could not resolve default base ref (tried origin/main, main)');
};

const base = resolveBase();
const mergeBase = git(['merge-base', base, 'HEAD'])?.trim();
if (!mergeBase) bail('no merge base against ' + base);

const tracked = git(['diff', '--unified=0', mergeBase, '--']);
if (tracked === null) bail('could not diff against ' + mergeBase);

const untrackedFiles = git(['ls-files', '--others', '--exclude-standard']);
if (untrackedFiles === null) bail('could not list untracked files');

const untracked = untrackedFiles
  .split('\n')
  .filter(Boolean)
  .map((f) => {
    const d = git(['diff', '--no-index', '--unified=0', '/dev/null', f], { diffExit: true });
    if (d === null) bail('could not diff untracked file ' + f);
    return d;
  })
  .join('\n');

const diff = tracked + '\n' + untracked;

const added = [];
const removed = [];
const deleted = [];
const pathOf = (s) => s.replace(/^[ab]\//, '').replace(/\t$/, '');
let file = '';
let oldFile = '';
let inHeader = false;
let oldLine = 0;
let newLine = 0;

for (const line of diff.split('\n')) {
  if (line.startsWith('diff ')) inHeader = true;
  else if (line.startsWith('@@')) {
    inHeader = false;
    const m = /^@@ -(\d+)(?:,\d+)? \+(\d+)/.exec(line);
    if (m) {
      oldLine = Number(m[1]);
      newLine = Number(m[2]);
    }
  } else if (inHeader) {
    if (line.startsWith('--- ')) oldFile = pathOf(line.slice(4));
    else if (line.startsWith('+++ ')) {
      const newFile = pathOf(line.slice(4));
      file = newFile === '/dev/null' ? oldFile : newFile;
      if (newFile === '/dev/null') deleted.push(file);
    }
  } else if (line.startsWith('+')) added.push({ file, line: newLine++, text: line.slice(1) });
  else if (line.startsWith('-')) removed.push({ file, oldPath: oldFile, line: oldLine++, text: line.slice(1) });
  else if (line.startsWith(' ')) {
    oldLine++;
    newLine++;
  }
}

const findings = [];
const flag = (rule, where) => findings.push({ rule, where });
const at = (l) => `${l.file}:${l.line}`;
const atBase = (l) => `${l.oldPath}:${l.line} (removed)`;

const isGuardSelf = (f) => f === 'scripts/floor-guard.mjs' || f === 'scripts/boundary-guard.mjs';
const isCodeFile = (f) => /\.(rs|js|mjs|cjs|ts|tsx|astro|py|sh|yml|yaml)$/.test(f) && !isGuardSelf(f);
const isTestFile = (f) =>
  /(?:^|\/)tests\/.*\.rs$|\/tests\.rs$|_tests?\.rs$|\.(test|spec)\.(?:js|mjs|cjs|ts|tsx)$/.test(f);
const isConstraints = (f) => f === 'CONSTRAINTS.md';
const fileExistedInBase = (f) => git(['cat-file', '-e', `${mergeBase}:${f}`]) !== null;

// 1. Silenced checker (Rust + JS/TS + security tools)
const CODE_SUPPRESSIONS =
  /#!?\[allow\((?:clippy::|dead_code|unused|warnings)|@ts-ignore|@ts-nocheck|eslint-disable|biome-ignore|istanbul ignore|nosemgrep|gitleaks:allow|Stryker disable/;
const UNIVERSAL_SUPPRESSIONS = /nosemgrep|gitleaks:allow/;

// 4. Unfinished work
const STUBS =
  /\btodo!\(|\bunimplemented!\(|Err\(_\)\s*=>\s*\{\s*\}|throw new (?:Error|NotImplemented).*[Nn]ot implemented|catch\s*(?:\(\w*\))?\s*\{\s*\}|(?:\/\/|#)\s*TODO\b/;

// 2. Test made easier (added skips)
const SKIPS = /#\[ignore(?:\s*=|\s*\(|\s*\])|\.(skip|todo)\b|\bxit\(|\bxdescribe\(/;

const gitleaksExisted = fileExistedInBase('.gitleaks.toml');
const denyExisted = fileExistedInBase('deny.toml');

for (const l of added) {
  const { file: f, text } = l;
  if (isGuardSelf(f)) continue;

  if (isCodeFile(f)) {
    if (CODE_SUPPRESSIONS.test(text)) flag('silenced-checker', at(l));
    if (STUBS.test(text)) flag('unfinished-work', at(l));
    if (SKIPS.test(text)) flag('test-made-easier', at(l));
  } else if (!isConstraints(f) && UNIVERSAL_SUPPRESSIONS.test(text)) {
    flag('silenced-checker', at(l));
  }

  if (isConstraints(f) && /^\| *(W|E)\d+ *\|/.test(text.trim())) {
    flag('new-exception', at(l));
  }

  if (f === 'deny.toml' && denyExisted && /\bRUSTSEC-\d{4}-\d+\b/.test(text)) {
    flag('deny-ignore-added', at(l));
  }

  if (
    f === '.gitleaks.toml' &&
    gitleaksExisted &&
    /^\s*(?:'''|"|\[\[allowlists\]\])/.test(text)
  ) {
    flag('gitleaks-allowlist-added', at(l));
  }
}

// 2b. Test file deleted or assertion removed from an existing test file.
for (const f of deleted) {
  if (isTestFile(f)) flag('test-deleted', `${f} (file deleted)`);
}
for (const l of removed) {
  if (
    isTestFile(l.file) &&
    !deleted.includes(l.file) &&
    /\b(?:assert!|assert_eq!|assert_ne!|assert_matches!|expect\(|should)\b/.test(l.text)
  ) {
    flag('assertion-removed', atBase(l));
  }
}

// 2c. Net removal of Rust #[test] / #[tokio::test] functions across the diff.
const TEST_ATTR = /^\s*#\[(?:tokio::)?test(?:\(|\])/;
const removedTestAttrs = removed.filter((l) => l.file.endsWith('.rs') && TEST_ATTR.test(l.text));
const addedTestAttrs = added.filter((l) => l.file.endsWith('.rs') && TEST_ATTR.test(l.text));
if (removedTestAttrs.length > addedTestAttrs.length) {
  for (const l of removedTestAttrs.slice(addedTestAttrs.length)) {
    flag('test-removed', atBase(l));
  }
}

// 1b/5. Rule in CONSTRAINTS.md weakened or removed.
const ruleKey = (t) => {
  const s = t.trim();
  if (s.startsWith('|')) return s.split('|').map((c) => c.trim()).filter(Boolean)[0] ?? '';
  if (/^[-*] /.test(s)) return s.slice(2).split(':')[0].trim();
  return null;
};
const isException = (t) => /^\| *(W|E)\d+ *\|/.test(t.trim());
const MIN_BEFORE = /(>=|>|≥|at least|minimum|\bmin\b|no less than|not fall|not drop)\s*$/;
const MAX_BEFORE = /(<=|<|≤|at most|maximum|\bmax\b|no more than|under|below|not grow|not exceed)\s*$/;
const MIN_AFTER = /^\s*\S*\s*(?:\|\s*)?(or more|or higher|must not fall|must not drop)/;
const MAX_AFTER = /^\s*\S*\s*(?:\|\s*)?(or less|or lower|must not grow|must not exceed)/;

const thresholds = (t) => {
  const out = [];
  const re = /\d+(?:\.\d+)?/g;
  let m;
  while ((m = re.exec(t))) {
    const before = t.slice(Math.max(0, m.index - 24), m.index).toLowerCase();
    const after = t.slice(m.index + m[0].length, m.index + m[0].length + 40).toLowerCase();
    const dir =
      MIN_BEFORE.test(before) || MIN_AFTER.test(after)
        ? 'min'
        : MAX_BEFORE.test(before) || MAX_AFTER.test(after)
          ? 'max'
          : null;
    out.push({ n: Number(m[0]), dir });
  }
  return out;
};

const removedRules = removed.filter((l) => isConstraints(l.file) && ruleKey(l.text) !== null);
const addedRules = added.filter((l) => isConstraints(l.file) && ruleKey(l.text) !== null);

for (const r of removedRules) {
  const a = addedRules.find((x) => ruleKey(x.text) === ruleKey(r.text));
  if (!a) {
    if (!isException(r.text)) flag('rule-removed', atBase(r));
    continue;
  }
  const before = thresholds(r.text);
  const after = thresholds(a.text);
  let verdict = null;
  for (const dir of ['min', 'max', null]) {
    const was = before.filter((x) => x.dir === dir);
    const now = after.filter((x) => x.dir === dir);
    was.forEach((b, i) => {
      const n = now[i];
      if (verdict) return;
      if (!n) verdict = 'threshold-removed';
      else if (n.n === b.n) return;
      else if (dir === 'min' ? n.n < b.n : dir === 'max' ? n.n > b.n : true) {
        verdict = dir ? 'threshold-loosened' : 'threshold-changed';
      }
    });
  }
  if (verdict) flag(verdict, `${atBase(r)} -> ${at(a)}`);
}

if (findings.length === 0) {
  console.log(`floor-guard: clean (base=${base})`);
  process.exit(0);
}

console.error(`floor-guard: ${findings.length} floor violation(s) (base=${base}):`);
for (const f of findings) console.error(`  [${f.rule}] ${f.where}`);
console.error(
  '\nEach finding is a move that lowers the quality bar. Fix the code, or route a justified exception through human review.'
);
process.exit(1);
