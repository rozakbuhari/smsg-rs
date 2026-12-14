import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync, chmodSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const repoRoot = execFileSync('git', ['rev-parse', '--show-toplevel'], { encoding: 'utf8' }).trim();
const releaseWorkflowPath = resolve(repoRoot, '.github/workflows/release.yml');
const ciWorkflowPath = resolve(repoRoot, '.github/workflows/ci.yml');

const parseYaml = (filePath) => {
  const py = `
import json, sys, yaml

def normalize(obj):
    if isinstance(obj, dict):
        return {str(k): normalize(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [normalize(v) for v in obj]
    return obj

with open(sys.argv[1], "r", encoding="utf-8") as f:
    data = yaml.safe_load(f)
print(json.dumps(normalize(data)))
`;
  const raw = execFileSync('python3', ['-c', py, filePath], { encoding: 'utf8' });
  return JSON.parse(raw);
};

test('ci.yml parses as valid YAML and defines top-level read-only contents permission', () => {
  const ci = parseYaml(ciWorkflowPath);
  assert.deepEqual(ci.permissions, { contents: 'read' });
});

test('release.yml parses as valid YAML and scopes permissions minimally per job', () => {
  const rel = parseYaml(releaseWorkflowPath);
  assert.deepEqual(rel.permissions, { contents: 'read' });

  const jobs = rel.jobs;
  assert.equal(jobs['build-binaries'].permissions, undefined);
  assert.deepEqual(jobs['docker-build'].permissions, {
    contents: 'read',
    packages: 'write',
  });
  assert.deepEqual(jobs['docker-manifest'].permissions, {
    contents: 'read',
    packages: 'write',
  });
  assert.deepEqual(jobs['publish-release'].permissions, {
    contents: 'write',
  });
});

test('release.yml has zero GitHub Actions expression interpolations inside run: blocks', () => {
  const rel = parseYaml(releaseWorkflowPath);
  const violations = [];

  for (const [jobName, job] of Object.entries(rel.jobs)) {
    for (const step of job.steps ?? []) {
      if (typeof step.run !== 'string') continue;
      if (/\$\{\{\s*(inputs|steps)\./.test(step.run) || /\$\{\{/.test(step.run)) {
        violations.push(`${jobName} / ${step.name ?? '<unnamed>'}: ${step.run}`);
      }
    }
  }

  assert.deepEqual(violations, []);
});

test('release.yml tag resolution accepts valid semver tags and rejects invalid or malicious tags', () => {
  const rel = parseYaml(releaseWorkflowPath);
  const tagSteps = [];

  for (const [jobName, job] of Object.entries(rel.jobs)) {
    for (const step of job.steps ?? []) {
      if (step.name === 'Resolve release tag') {
        tagSteps.push({ jobName, step });
      }
    }
  }

  assert.equal(tagSteps.length, 2, 'expected Resolve release tag in build-binaries and publish-release');

  const dir = mkdtempSync(join(tmpdir(), 'smsg-workflow-tag-test-'));
  try {
    for (const { jobName, step } of tagSteps) {
      assert.equal(step.env?.INPUT_TAG, '${{ inputs.tag }}', `${jobName} must pass inputs.tag via env`);
      assert.equal(step.env?.EVENT_NAME, '${{ github.event_name }}', `${jobName} must pass event_name via env`);

      const validCases = [
        { eventName: 'workflow_dispatch', inputTag: 'v0.6.2', refName: 'main', expected: 'v0.6.2' },
        { eventName: 'workflow_dispatch', inputTag: 'v1.2.3-rc.1', refName: 'main', expected: 'v1.2.3-rc.1' },
        { eventName: 'push', inputTag: '', refName: 'v0.6.2', expected: 'v0.6.2' },
      ];

      for (const tc of validCases) {
        const outPath = join(dir, `out-${jobName}-${tc.expected}.txt`);
        writeFileSync(outPath, '', 'utf8');
        const res = spawnSync('bash', ['-euo', 'pipefail', '-c', step.run], {
          env: {
            PATH: process.env.PATH,
            EVENT_NAME: tc.eventName,
            INPUT_TAG: tc.inputTag,
            GITHUB_REF_NAME: tc.refName,
            GITHUB_OUTPUT: outPath,
          },
          encoding: 'utf8',
        });
        assert.equal(res.status, 0, `${jobName} rejected valid tag ${tc.expected}: ${res.stderr}`);
        assert.equal(readFileSync(outPath, 'utf8').trim(), `name=${tc.expected}`);
      }

      const marker = join(dir, `pwned-${jobName}`);
      const invalidTags = [
        `v0.6.2; touch ${marker}`,
        `$(touch ${marker})`,
        `\`touch ${marker}\``,
        `v0.6.2$(touch ${marker})`,
        'v0.6',
        '0.6.2',
        'v0.6.2-rc_1',
        'v0.6.2\nfoo=bar',
        'v0.6.2 ',
        '',
        'latest',
      ];

      for (const badTag of invalidTags) {
        const outPath = join(dir, `bad-${jobName}.txt`);
        writeFileSync(outPath, '', 'utf8');
        const res = spawnSync('bash', ['-euo', 'pipefail', '-c', step.run], {
          env: {
            PATH: process.env.PATH,
            EVENT_NAME: 'workflow_dispatch',
            INPUT_TAG: badTag,
            GITHUB_REF_NAME: 'main',
            GITHUB_OUTPUT: outPath,
          },
          encoding: 'utf8',
        });
        assert.notEqual(res.status, 0, `${jobName} unexpectedly accepted invalid tag: ${JSON.stringify(badTag)}`);
        assert.equal(readFileSync(outPath, 'utf8'), '', `${jobName} wrote GITHUB_OUTPUT for invalid tag`);
        assert.equal(existsSync(marker), false, `${jobName} executed injected command for tag: ${badTag}`);
      }
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('release.yml docker-manifest rejects invalid INPUT_TAG before invoking docker', () => {
  const rel = parseYaml(releaseWorkflowPath);
  const step = rel.jobs['docker-manifest'].steps.find(
    (s) => s.name === 'Create and push multi-arch manifest list'
  );
  assert.ok(step, 'docker-manifest step should exist');
  assert.equal(step.env?.META_TAGS, '${{ steps.meta.outputs.tags }}');
  assert.equal(step.env?.INPUT_TAG, '${{ inputs.tag }}');

  const dir = mkdtempSync(join(tmpdir(), 'smsg-workflow-manifest-test-'));
  try {
    const binDir = join(dir, 'bin');
    const digestDir = join(dir, 'digests');
    const dockerCalledMarker = join(dir, 'docker-called');
    const injectMarker = join(dir, 'injected');
    execFileSync('mkdir', ['-p', binDir, digestDir]);
    writeFileSync(join(digestDir, 'deadbeef'), '', 'utf8');

    const fakeDocker = join(binDir, 'docker');
    writeFileSync(fakeDocker, `#!/usr/bin/env bash\ntouch "${dockerCalledMarker}"\n`, 'utf8');
    chmodSync(fakeDocker, 0o755);

    const res = spawnSync('bash', ['-euo', 'pipefail', '-c', step.run], {
      cwd: digestDir,
      env: {
        PATH: `${binDir}:${process.env.PATH}`,
        REGISTRY: 'ghcr.io',
        IMAGE_NAME: 'Owner/smsg-rs',
        META_TAGS: '',
        INPUT_TAG: `v0.6.2; touch ${injectMarker}`,
        GITHUB_REF_NAME: 'main',
      },
      encoding: 'utf8',
    });

    assert.notEqual(res.status, 0, 'docker-manifest should reject malicious INPUT_TAG');
    assert.equal(existsSync(dockerCalledMarker), false, 'docker must not be called for invalid INPUT_TAG');
    assert.equal(existsSync(injectMarker), false, 'injected command must not execute');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
