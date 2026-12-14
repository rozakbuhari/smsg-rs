#!/usr/bin/env node
// learnings.mjs — zero-dependency CLI for smsg-rs's compounding learnings log.
//
// Usage:
//   node scripts/learnings.mjs validate [--dir <path>]
//   node scripts/learnings.mjs list [--category <cat>] [--dir <path>]
//   node scripts/learnings.mjs search [--crate <pkg>]... [--tag <tag>]...
//     [--query <text>] [--limit 8] [--format md|json] [--dir <path>]
//   node scripts/learnings.mjs add --category <cat> --title "<title>"
//     --crates <c1,c2> --tags <t1,t2> [--severity high|medium|low]
//     [--source "<ref>"] [--dir <path>]
//
// Exit codes: 0 ok, 1 validation failure, 2 usage/runtime error.

import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { basename, join, relative, resolve } from 'node:path';

const ALLOWED_CATEGORIES = new Set([
  'architecture',
  'security',
  'performance',
  'ci-infra',
  'testing',
  'protocol',
  'workflow',
]);
const ALLOWED_SEVERITIES = new Set(['high', 'medium', 'low']);
const ALLOWED_CRATES = new Set([
  'workspace',
  'smsg',
  'smsg-core',
  'smsg-sms',
  'smsg-smpp',
  'smsg-router',
  'smsg-store',
  'smsg-engine',
  'smsg-http',
  'smsg-grpc',
  'smsg-sim',
  'smsg-wasm',
]);
const REQUIRED_FIELDS = ['id', 'title', 'category', 'crates', 'tags', 'severity', 'date', 'source'];
const REQUIRED_HEADINGS = ['## Symptom', '## Root Cause', '## Rule / Prevention', '## Verification'];

const bail = (msg, code = 2) => {
  console.error(`learnings.mjs: ${msg}`);
  process.exit(code);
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

const walkMarkdown = (dir) => {
  if (!existsSync(dir)) return [];
  const results = [];
  const walk = (cur) => {
    for (const entry of readdirSync(cur).sort()) {
      const full = join(cur, entry);
      const st = statSync(full);
      if (st.isDirectory()) {
        walk(full);
      } else if (entry.endsWith('.md') && entry !== 'README.md') {
        results.push(full);
      }
    }
  };
  walk(dir);
  return results;
};

const stripOuterQuotes = (raw) => {
  const s = raw.trim();
  if (s.length >= 2) {
    const q = s[0];
    if ((q === '"' || q === "'") && s[s.length - 1] === q && !s.slice(1, -1).includes(q)) {
      return s.slice(1, -1).trim();
    }
  }
  return s;
};

const parseListValue = (raw) => {
  const s = raw.trim();
  if (!s.startsWith('[') || !s.endsWith(']')) return null;
  const inner = s.slice(1, -1).trim();
  if (!inner) return [];
  return inner
    .split(',')
    .map((item) => stripOuterQuotes(item))
    .filter(Boolean);
};

const parseLearning = (filePath, rootDir) => {
  const rel = relative(rootDir, filePath).replace(/\\/g, '/');
  const raw = readFileSync(filePath, 'utf8');
  const errors = [];

  const fmMatch = /^---\r?\n([\s\S]*?)\r?\n---\r?\n([\s\S]*)$/.exec(raw);
  if (!fmMatch) {
    return { filePath, rel, meta: {}, sections: {}, body: '', errors: [`${rel}: missing YAML frontmatter`] };
  }

  const fmBlock = fmMatch[1];
  const body = fmMatch[2];
  const meta = {};

  for (const line of fmBlock.split(/\r?\n/)) {
    if (!line.trim() || line.trim().startsWith('#')) continue;
    const idx = line.indexOf(':');
    if (idx === -1) {
      errors.push(`${rel}: malformed frontmatter line`);
      continue;
    }
    const key = line.slice(0, idx).trim();
    const val = line.slice(idx + 1).trim();
    if (!REQUIRED_FIELDS.includes(key)) {
      errors.push(`${rel}: unknown frontmatter field "${key}"`);
      continue;
    }
    if (key in meta) {
      errors.push(`${rel}: duplicate frontmatter field "${key}"`);
      continue;
    }
    if (key === 'crates' || key === 'tags') {
      const parsed = parseListValue(val);
      if (parsed === null) errors.push(`${rel}: field "${key}" must be an inline list like [a, b]`);
      else meta[key] = parsed;
    } else {
      meta[key] = stripOuterQuotes(val);
    }
  }

  for (const field of REQUIRED_FIELDS) {
    if (meta[field] === undefined || meta[field] === '' || (Array.isArray(meta[field]) && meta[field].length === 0)) {
      errors.push(`${rel}: missing required field "${field}"`);
    }
  }

  if (meta.id && !/^L-\d{3,}$/.test(meta.id)) {
    errors.push(`${rel}: invalid id "${meta.id}" (expected L-NNN)`);
  }
  if (meta.category && !ALLOWED_CATEGORIES.has(meta.category)) {
    errors.push(`${rel}: invalid category "${meta.category}"`);
  }
  if (meta.severity && !ALLOWED_SEVERITIES.has(meta.severity)) {
    errors.push(`${rel}: invalid severity "${meta.severity}"`);
  }
  if (meta.date && !/^\d{4}-\d{2}-\d{2}$/.test(meta.date)) {
    errors.push(`${rel}: invalid date "${meta.date}" (expected YYYY-MM-DD)`);
  }
  if (Array.isArray(meta.crates)) {
    for (const c of meta.crates) {
      if (!ALLOWED_CRATES.has(c)) errors.push(`${rel}: invalid crate "${c}"`);
    }
  }

  // Enforce exact <category>/<YYYY-MM-DD>-<slug>.md layout
  const parts = rel.split('/');
  if (parts.length !== 2) {
    errors.push(`${rel}: expected path layout <category>/<YYYY-MM-DD>-<slug>.md`);
  } else {
    const [catDir, fname] = parts;
    if (meta.category && catDir !== meta.category) {
      errors.push(`${rel}: directory "${catDir}" does not match category "${meta.category}"`);
    }
    if (!/^\d{4}-\d{2}-\d{2}-[a-z0-9][a-z0-9-]*\.md$/.test(fname)) {
      errors.push(`${rel}: invalid filename "${fname}" (expected YYYY-MM-DD-slug.md)`);
    }
  }

  // Parse ## sections while ignoring fenced code blocks
  const sections = {};
  let currentHeading = null;
  let buf = [];
  let inFence = false;
  let fenceMarker = '';
  for (const line of body.split(/\r?\n/)) {
    const fence = /^\s*(`{3,}|~{3,})/.exec(line);
    if (fence) {
      if (!inFence) {
        inFence = true;
        fenceMarker = fence[1][0];
      } else if (fence[1][0] === fenceMarker) {
        inFence = false;
        fenceMarker = '';
      }
      if (currentHeading) buf.push(line);
      continue;
    }
    if (!inFence && /^##\s+/.test(line)) {
      if (currentHeading) sections[currentHeading] = buf.join('\n').trim();
      currentHeading = line.trim();
      buf = [];
    } else if (currentHeading) {
      buf.push(line);
    }
  }
  if (currentHeading) sections[currentHeading] = buf.join('\n').trim();

  for (const h of REQUIRED_HEADINGS) {
    if (!(h in sections)) {
      errors.push(`${rel}: missing heading "${h}"`);
    } else if (!sections[h]) {
      errors.push(`${rel}: empty section "${h}"`);
    }
  }

  return { filePath, rel, meta, sections, body, errors };
};

const loadAll = (rootDir) => walkMarkdown(rootDir).map((f) => parseLearning(f, rootDir));

const slugify = (s) =>
  s
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 60) || 'learning';

const sanitizeScalar = (label, raw) => {
  if (typeof raw !== 'string') bail(`--${label} is required`);
  if (/[\r\n]/.test(raw)) bail(`--${label} must be single-line (no newlines allowed)`);
  const cleaned = stripOuterQuotes(raw).trim();
  if (!cleaned) bail(`--${label} cannot be empty or whitespace-only`);
  return cleaned;
};

const sanitizeTags = (rawTags) => {
  const out = [];
  const seen = new Set();
  for (const t of rawTags) {
    if (/[\r\n[\],]/.test(t)) bail(`invalid tag "${t}" (newlines, brackets, and commas not allowed)`);
    const cleaned = stripOuterQuotes(t).trim();
    if (!cleaned || /^['"]+$/.test(cleaned)) bail('tags cannot be empty or quotes-only');
    if (!seen.has(cleaned)) {
      seen.add(cleaned);
      out.push(cleaned);
    }
  }
  return out;
};

// CLI parsing
const cmd = process.argv[2];
if (!cmd || !['validate', 'list', 'search', 'add'].includes(cmd)) {
  bail('Usage: scripts/learnings.mjs <validate|list|search|add> [options]');
}

const opts = {
  dir: null,
  category: null,
  crates: [],
  tags: [],
  query: null,
  limit: 8,
  format: 'md',
  title: null,
  severity: 'medium',
  source: 'manual',
};

for (let i = 3; i < process.argv.length; i++) {
  const a = process.argv[i];
  const next = () => {
    if (i + 1 >= process.argv.length) bail(`missing value for ${a}`);
    return process.argv[++i];
  };
  if (a === '--dir') opts.dir = resolve(next());
  else if (a === '--category') opts.category = next();
  else if (a === '--crate') opts.crates.push(next());
  else if (a === '--crates') opts.crates.push(...next().split(',').map((s) => s.trim()).filter(Boolean));
  else if (a === '--tag') opts.tags.push(next());
  else if (a === '--tags') opts.tags.push(...next().split(',').map((s) => s.trim()).filter(Boolean));
  else if (a === '--query') opts.query = next();
  else if (a === '--limit') opts.limit = Number(next());
  else if (a === '--format') opts.format = next();
  else if (a === '--title') opts.title = next();
  else if (a === '--severity') opts.severity = next();
  else if (a === '--source') opts.source = next();
  else bail(`unknown argument: ${a}`);
}

const repoRoot = getRepoRoot();
const rootDir = opts.dir ?? join(repoRoot, 'docs', 'learnings');

if (cmd === 'validate') {
  if (!existsSync(rootDir)) bail(`learnings directory not found: ${rootDir}`);
  const entries = loadAll(rootDir);
  const allErrors = [];
  const seenIds = new Map();

  for (const e of entries) {
    allErrors.push(...e.errors);
    if (e.meta.id) {
      if (seenIds.has(e.meta.id)) {
        allErrors.push(`${e.rel}: duplicate id ${e.meta.id} (already used in ${seenIds.get(e.meta.id)})`);
      } else {
        seenIds.set(e.meta.id, e.rel);
      }
    }
  }

  if (allErrors.length > 0) {
    console.error(`learnings: ${allErrors.length} validation error(s):`);
    for (const err of allErrors) console.error(`  - ${err}`);
    process.exit(1);
  }
  console.log(`learnings: ${entries.length} learning(s) valid`);
  process.exit(0);
}

if (cmd === 'list') {
  if (!existsSync(rootDir)) bail(`learnings directory not found: ${rootDir}`);
  if (opts.category && !ALLOWED_CATEGORIES.has(opts.category)) {
    bail(`invalid --category "${opts.category}" (allowed: ${[...ALLOWED_CATEGORIES].join(', ')})`);
  }
  const entries = loadAll(rootDir)
    .filter((e) => !opts.category || e.meta.category === opts.category)
    .sort((a, b) => (a.meta.id || '').localeCompare(b.meta.id || ''));

  for (const e of entries) {
    const crates = (e.meta.crates || []).join(',');
    console.log(`${e.meta.id || '???'} | ${e.meta.category || '?'} | [${crates}] | ${e.meta.title || e.rel}`);
  }
  process.exit(0);
}

if (cmd === 'search') {
  if (!['md', 'json'].includes(opts.format)) bail(`invalid --format "${opts.format}" (expected md or json)`);
  if (!Number.isInteger(opts.limit) || opts.limit < 1) bail('invalid --limit (expected positive integer)');

  const entries = loadAll(rootDir).filter((e) => e.errors.length === 0);
  const wantCrates = new Set(opts.crates);
  const wantTags = new Set(opts.tags.map((t) => t.toLowerCase()));
  const queryTerms = opts.query ? opts.query.toLowerCase().split(/\s+/).filter(Boolean) : [];
  const hasFilters = wantCrates.size > 0 || wantTags.size > 0 || queryTerms.length > 0;

  const scored = [];
  for (const e of entries) {
    let score = 0;
    const eCrates = e.meta.crates || [];
    const eTags = (e.meta.tags || []).map((t) => t.toLowerCase());
    const haystack = `${e.meta.title} ${e.body}`.toLowerCase();

    for (const c of wantCrates) {
      if (eCrates.includes(c)) score += 10;
    }
    if (wantCrates.size > 0 && eCrates.includes('workspace')) {
      score += 3;
    }
    for (const t of wantTags) {
      if (eTags.includes(t)) score += 6;
    }
    for (const q of queryTerms) {
      if (haystack.includes(q)) score += 2;
    }
    if (!hasFilters) {
      score = e.meta.severity === 'high' ? 3 : e.meta.severity === 'medium' ? 2 : 1;
    }
    if (score > 0) {
      const sevBoost = e.meta.severity === 'high' ? 0.5 : e.meta.severity === 'medium' ? 0.2 : 0;
      scored.push({ score: score + sevBoost, entry: e });
    }
  }

  scored.sort((a, b) => b.score - a.score || (a.entry.meta.id || '').localeCompare(b.entry.meta.id || ''));
  const displayPath = (filePath, rel) => {
    const relToRepo = relative(repoRoot, filePath).replace(/\\/g, '/');
    return relToRepo.startsWith('..') ? rel : relToRepo;
  };
  const top = scored.slice(0, opts.limit).map(({ entry }) => ({
    id: entry.meta.id,
    title: entry.meta.title,
    category: entry.meta.category,
    crates: entry.meta.crates,
    tags: entry.meta.tags,
    severity: entry.meta.severity,
    path: displayPath(entry.filePath, entry.rel),
    rule: entry.sections['## Rule / Prevention'] || '',
    verification: entry.sections['## Verification'] || '',
  }));

  if (opts.format === 'json') {
    console.log(JSON.stringify(top, null, 2));
  } else if (top.length === 0) {
    console.log('(no matching learnings)');
  } else {
    for (const item of top) {
      console.log(`### ${item.id}: ${item.title} (${item.category}, crates: ${item.crates.join(', ')})`);
      console.log(`- **Rule:** ${item.rule.replace(/\s+/g, ' ')}`);
      console.log(`- **Verify:** ${item.verification.replace(/\s+/g, ' ')}`);
      console.log(`- **Ref:** \`${item.path}\`\n`);
    }
  }
  process.exit(0);
}

if (cmd === 'add') {
  if (!opts.category || !ALLOWED_CATEGORIES.has(opts.category)) {
    bail(`--category must be one of: ${[...ALLOWED_CATEGORIES].join(', ')}`);
  }
  const cleanTitle = sanitizeScalar('title', opts.title);
  const cleanSource = sanitizeScalar('source', opts.source);
  const uniqueCrates = [...new Set(opts.crates)];
  if (uniqueCrates.length === 0) bail('--crates is required (comma-separated, e.g. smsg-core or workspace)');
  for (const c of uniqueCrates) {
    if (!ALLOWED_CRATES.has(c)) bail(`invalid crate "${c}"`);
  }
  const cleanTags = sanitizeTags(opts.tags);
  if (cleanTags.length === 0) bail('--tags is required (comma-separated)');
  if (!ALLOWED_SEVERITIES.has(opts.severity)) bail(`invalid --severity "${opts.severity}"`);

  const existing = loadAll(rootDir);
  let maxNum = 0;
  for (const e of existing) {
    const m = /^L-(\d+)$/.exec(e.meta.id || '');
    if (m) maxNum = Math.max(maxNum, Number(m[1]));
  }
  const nextId = `L-${String(maxNum + 1).padStart(3, '0')}`;
  const today = new Date().toISOString().slice(0, 10);
  const outDir = join(rootDir, opts.category);
  mkdirSync(outDir, { recursive: true });
  const outFile = join(outDir, `${today}-${slugify(cleanTitle)}.md`);
  if (existsSync(outFile)) bail(`file already exists: ${outFile}`);

  const content = `---
id: ${nextId}
title: ${cleanTitle}
category: ${opts.category}
crates: [${uniqueCrates.join(', ')}]
tags: [${cleanTags.join(', ')}]
severity: ${opts.severity}
date: ${today}
source: ${cleanSource}
---

## Symptom
Describe the concrete failure, regression, or review finding observed.

## Root Cause
Explain the underlying technical cause.

## Rule / Prevention
State the actionable guardrail or design rule future tasks must follow.

## Verification
Name the command or test that proves the rule holds.
`;
  writeFileSync(outFile, content, 'utf8');
  console.log(outFile);
  process.exit(0);
}
