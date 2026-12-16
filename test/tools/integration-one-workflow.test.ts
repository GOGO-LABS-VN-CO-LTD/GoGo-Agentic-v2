import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { parse } from 'yaml';
import { integrationShards } from '../../tools/ci-shards.ts';
import { slotGateProblem } from '../../tools/integration-one-gate.ts';
import { policySchema } from '../../tools/trusted-admission/contract.ts';

type Step = { name?: string; uses?: string; run?: string; env?: Record<string, string>; with?: Record<string, unknown>;
  'timeout-minutes'?: number };
type Workflow = {
  on: Record<string, { inputs: Record<string, { required?: boolean; type?: string }> }>;
  permissions: Record<string, string>;
  jobs: Record<string, { if: string; 'runs-on': string; 'timeout-minutes': number; steps: Step[] }>;
};

const text = readFileSync(new URL('../../.github/workflows/integration-one.yml', import.meta.url), 'utf8');
const workflow = parse(text) as Workflow;
const job = workflow.jobs.run!;
const step = (name: string) => {
  const found = job.steps.find(entry => entry.name?.startsWith(name));
  assert.ok(found, `missing step ${name}`);
  return found;
};
const index = (name: string) => job.steps.findIndex(entry => entry.name?.startsWith(name));
const policyText = readFileSync(new URL('../../tools/trusted-admission/policy.json', import.meta.url), 'utf8');
const policy = policySchema.parse(JSON.parse(policyText));
const head = spawnSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).stdout.trim();

void test('#429 integration-one is a dispatch-only, read-only, develop-only advisory lane with CI time bounds', () => {
  assert.deepEqual(Object.keys(workflow.on), ['workflow_dispatch']);
  // Owner 2026-12-10: whole slots only, no name filter.
  assert.deepEqual(Object.keys(workflow.on.workflow_dispatch!.inputs).sort(), ['ref', 'slot']);
  assert.equal(workflow.on.workflow_dispatch!.inputs.ref!.required, true);
  assert.equal(workflow.on.workflow_dispatch!.inputs.slot!.required, true);
  assert.doesNotMatch(text, /test-name-pattern|NODE_OPTIONS|workflow_sha/u);
  assert.deepEqual(workflow.permissions, { contents: 'read' });
  assert.equal(job.if, "github.ref == 'refs/heads/develop'");
  assert.equal(job['runs-on'], "${{ vars.V2_RUNNER == 'blacksmith-4vcpu-ubuntu-2604' && 'blacksmith-4vcpu-ubuntu-2604' || 'ubuntu-24.04' }}");
  assert.ok(job['timeout-minutes'] <= 20, 'no longer than the CI integration job');
  assert.equal(step('Run ')['timeout-minutes'], 19);
  assert.doesNotMatch(text, /\$\{\{\s*secrets\./u, 'the lane must not read secrets');
  assert.doesNotMatch(text, /contents:\s*write|pull-requests:\s*write|checks:\s*write/u);
  const checkouts = job.steps.filter(entry => entry.uses?.startsWith('actions/checkout@'));
  assert.equal(checkouts.length, 1, 'only the commit under test is checked out');
  assert.equal(checkouts[0]?.with?.['persist-credentials'], false);
});

void test('#429 integration-one rejects malformed refs and slots before checkout', () => {
  const validate = step('Validate inputs').run!;
  const run = (ref: string, slot: string) => spawnSync('bash', ['-ec', validate], {
    env: { ...process.env, REF: ref, SLOT: slot }, encoding: 'utf8',
  }).status;
  const sha = 'a'.repeat(40);
  assert.equal(run(sha, 'integration-postgres-a'), 0);
  assert.notEqual(run('develop', 'integration-postgres-a'), 0);
  assert.notEqual(run(sha.slice(1), 'integration-postgres-a'), 0);
  assert.notEqual(run(sha, 'postgres-a; rm -rf /'), 0);
  assert.notEqual(run(sha, ''), 0);
  assert.ok(index('Validate inputs') < job.steps.findIndex(entry => entry.uses?.startsWith('actions/checkout@')));
});

void test('#429 a commit that predates the lane is refused before anything runs', () => {
  const guard = step('Require a commit that contains this lane').run!;
  assert.ok(index('Require a commit') < index('Install dependencies'));
  const directory = mkdtempSync(join(tmpdir(), 'integration-one-old-'));
  try {
    assert.notEqual(spawnSync('bash', ['-ec', guard], { cwd: directory, encoding: 'utf8' }).status, 0);
    assert.equal(spawnSync('bash', ['-ec', guard], { encoding: 'utf8' }).status, 0);
  } finally { rmSync(directory, { recursive: true, force: true }); }
});

void test('#429 every integration slot resolves to its roster script, the launcher included', () => {
  const resolve = step('Resolve slot script').run!;
  const directory = mkdtempSync(join(tmpdir(), 'integration-one-'));
  try {
    for (const shard of integrationShards) {
      const output = join(directory, shard.name);
      writeFileSync(output, '');
      const result = spawnSync('bash', ['-ec', resolve], { env: { ...process.env, SLOT: shard.name, REF: head, GITHUB_OUTPUT: output }, encoding: 'utf8' });
      assert.equal(result.status, 0, `${shard.name}: ${result.stderr}`);
      const gate = policy.roster.find(entry => entry.slot === shard.name);
      assert.ok(gate?.kind === 'tap');
      assert.equal(readFileSync(output, 'utf8'), `script=${gate.script}\n`, shard.name);
    }
    const unknown = spawnSync('bash', ['-ec', resolve], { env: { ...process.env, SLOT: 'integration-none', REF: head, GITHUB_OUTPUT: join(directory, 'none') }, encoding: 'utf8' });
    assert.notEqual(unknown.status, 0);
  } finally { rmSync(directory, { recursive: true, force: true }); }
});

void test('#429 the run applies the trusted-admission slot gate of the commit under test', () => {
  assert.equal(step('Run ').run!.trim().split('\n').at(-1), 'npm run "$SCRIPT" 2>&1 | tee integration.log');
  assert.equal(step('Apply the slot gate').run, 'node --import tsx tools/integration-one-gate.ts "$SLOT" integration.log');
  const gate = policy.roster.find(entry => entry.kind === 'tap' && (entry.requiredCases?.length ?? 0) > 0);
  assert.ok(gate?.kind === 'tap');
  const escape = (value: string) => value.replaceAll('#', '\\#');
  const cases = [...gate.requiredCases!, ...Array.from({ length: gate.minimum - gate.requiredCases!.length }, (_, i) => `case ${i}`)];
  const tap = (names: string[], suffix = '') => ['TAP version 13', `# Subtest: ${escape(gate.title)}`,
    ...names.map((name, i) => `    ok ${i + 1} - ${escape(name)}${suffix}`), `    1..${names.length}`,
    `ok 1 - ${escape(gate.title)}`, '1..1', `# tests ${names.length + 1}`, `# pass ${names.length + 1}`,
    '# fail 0', '# cancelled 0', '# skipped 0', '# todo 0'].join('\n');
  assert.equal(slotGateProblem(gate.slot, tap(cases), policyText), undefined);
  // A protected case dropped while every remaining case passes is refused, as in full CI.
  assert.match(slotGateProblem(gate.slot, tap([...cases.slice(1), 'extra case']), policyText) ?? '', /did not satisfy the policy/u);
  // Skipped cases and a run that only reports its file are refused.
  assert.ok(slotGateProblem(gate.slot, tap(cases, ' # SKIP not configured'), policyText));
  assert.ok(slotGateProblem(gate.slot, 'TAP version 13\n# Subtest: file.test.ts\n1..0\nok 1 - file.test.ts\n1..1\n# tests 1\n# pass 1\n# fail 0\n', policyText));
  assert.equal(slotGateProblem('integration-none', tap(cases), policyText), 'unknown integration slot integration-none');
});
