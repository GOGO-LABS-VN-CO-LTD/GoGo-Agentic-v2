import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { parse } from 'yaml';
import { integrationShards } from '../../tools/ci-shards.ts';
import { filteredRunProblem } from '../../tools/integration-one-gate.ts';
import { policySchema } from '../../tools/trusted-admission/contract.ts';
import { observeSuite } from '../../tools/trusted-admission/gate.ts';
import { requireObservation } from '../../tools/trusted-admission/verify.ts';

type Step = { name?: string; uses?: string; run?: string; env?: Record<string, string>; with?: Record<string, unknown> };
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

void test('#429 integration-one is a dispatch-only, read-only, develop-only advisory lane', () => {
  assert.deepEqual(Object.keys(workflow.on), ['workflow_dispatch']);
  assert.deepEqual(Object.keys(workflow.on.workflow_dispatch!.inputs).sort(), ['ref', 'slot', 'test_name_pattern']);
  assert.equal(workflow.on.workflow_dispatch!.inputs.ref!.required, true);
  assert.equal(workflow.on.workflow_dispatch!.inputs.slot!.required, true);
  assert.deepEqual(workflow.permissions, { contents: 'read' });
  assert.equal(job.if, "github.ref == 'refs/heads/develop'");
  assert.equal(job['runs-on'], 'blacksmith-4vcpu-ubuntu-2604');
  assert.ok(job['timeout-minutes'] <= 20, 'no longer than the CI integration job');
  assert.doesNotMatch(text, /\$\{\{\s*secrets\./u, 'the lane must not read secrets');
  assert.doesNotMatch(text, /contents:\s*write|pull-requests:\s*write|checks:\s*write/u);
  const checkout = job.steps.find(entry => entry.uses?.startsWith('actions/checkout@'));
  assert.equal(checkout?.with?.['persist-credentials'], false);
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
  assert.ok(job.steps.findIndex(entry => entry.name === 'Validate inputs') <
    job.steps.findIndex(entry => entry.uses?.startsWith('actions/checkout@')));
});

const policy = policySchema.parse(JSON.parse(readFileSync(new URL('../../tools/trusted-admission/policy.json', import.meta.url), 'utf8')));
const head = spawnSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).stdout.trim();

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

void test('#429 the name pattern filters node test cases through NODE_OPTIONS', () => {
  const runStep = step('Run ');
  assert.match(runStep.run!, /NODE_OPTIONS="--test-name-pattern=\$PATTERN" npm run "\$SCRIPT"/u);
  assert.doesNotMatch(runStep.run!, /npm run "\$SCRIPT" -- /u, 'npm appends args after the test paths');
  assert.equal(job.steps.find(entry => entry.name?.startsWith('Run '))?.['timeout-minutes' as keyof Step], 19);
  const directory = mkdtempSync(join(tmpdir(), 'integration-one-pattern-'));
  try {
    const file = join(directory, 'two.test.mjs');
    writeFileSync(file, "import { test } from 'node:test';\ntest('wanted case', () => {});\ntest('other case', () => {});\n");
    const run = spawnSync(process.execPath, ['--test', '--test-reporter=tap', file],
      // NODE_TEST_CONTEXT would make the child report to this runner instead of printing TAP.
      { env: { ...Object.fromEntries(Object.entries(process.env).filter(([key]) => key !== 'NODE_TEST_CONTEXT')),
        NODE_OPTIONS: '--test-name-pattern=wanted' }, encoding: 'utf8' });
    assert.equal(run.status, 0, run.stderr);
    assert.match(run.stdout, /^ok \d+ - wanted case$/mu);
    assert.doesNotMatch(run.stdout, /^ok \d+ - other case$/mu);
    assert.equal(filteredRunProblem(run.stdout), undefined);
  } finally { rmSync(directory, { recursive: true, force: true }); }
});

void test('#429 a full-slot run applies the trusted-admission gate; a filtered run must match a case', () => {
  assert.match(step('Apply the slot gate').run!, /tools\/integration-one-gate\.ts "\$SLOT" integration\.log "\$PATTERN"/u);
  const gate = policy.roster.find(entry => entry.kind === 'tap' && (entry.requiredCases?.length ?? 0) > 0);
  assert.ok(gate?.kind === 'tap');
  const cases = [...gate.requiredCases!, ...Array.from({ length: gate.minimum }, (_, index) => `case ${index}`)];
  const tap = (names: string[]) => ['TAP version 13', `# Subtest: ${gate.title.replaceAll('#', '\\#')}`,
    ...names.map((name, index) => `    ok ${index + 1} - ${name.replaceAll('#', '\\#')}`), `    1..${names.length}`,
    `ok 1 - ${gate.title.replaceAll('#', '\\#')}`, '1..1', `# tests ${names.length + 1}`, `# pass ${names.length + 1}`,
    '# fail 0', '# cancelled 0', '# skipped 0', '# todo 0'].join('\n');
  assert.doesNotThrow(() => requireObservation(observeSuite(gate, tap(cases)), gate));
  // Dropping one protected case while every remaining case passes is refused, as in full CI.
  assert.throws(() => requireObservation(observeSuite(gate, tap(cases.slice(1))), gate));
  assert.equal(filteredRunProblem('# tests 0\n# pass 0\n# fail 0\n# cancelled 0\n# todo 0'), 'no test matched the pattern');
  assert.equal(filteredRunProblem('# tests 2\n# pass 1\n# fail 1\n# cancelled 0\n# todo 0'), 'filtered run has fail 1');
});

void test('#429 integration-one resolves the slot script from the shard registry', () => {
  const resolve = step('Resolve slot script').run!;
  assert.match(resolve, /integrationShards/u);
  for (const shard of integrationShards) assert.match(shard.name, /^integration-[a-z0-9-]+$/u);
  const runStep = step('Run ');
  assert.equal(runStep.env?.SCRIPT, '${{ steps.slot.outputs.script }}');
  assert.equal(runStep.env?.PATTERN, '${{ inputs.test_name_pattern }}');
  assert.doesNotMatch(runStep.run!, /\$\{\{/u, 'inputs reach the shell only through env');
});
