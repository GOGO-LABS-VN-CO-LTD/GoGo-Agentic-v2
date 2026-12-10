import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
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
      assert.equal(readFileSync(output, 'utf8'), `script=${gate.script}\nsuite=${gate.title}\n`, shard.name);
    }
    const unknown = spawnSync('bash', ['-ec', resolve], { env: { ...process.env, SLOT: 'integration-none', REF: head, GITHUB_OUTPUT: join(directory, 'none') }, encoding: 'utf8' });
    assert.notEqual(unknown.status, 0);
  } finally { rmSync(directory, { recursive: true, force: true }); }
});

const suiteTap = (title: string, names: string[]) => ['TAP version 13', `# Subtest: ${title.replaceAll('#', '\\#')}`,
    ...names.map((name, index) => `    ok ${index + 1} - ${name.replaceAll('#', '\\#')}`), `    1..${names.length}`,
    `ok 1 - ${title.replaceAll('#', '\\#')}`, '1..1', `# tests ${names.length + 1}`, `# pass ${names.length + 1}`,
    '# fail 0', '# cancelled 0', '# skipped 0', '# todo 0'].join('\n');

const suite = 'PostgreSQL G5 publication';
const wanted = '#415/A-03 publication requires a bound publisher';
const checkoutPath = '.integration-one-control';

for (const pattern of ['#415/A-03', 'publication requires', 'skipped case', 'two.test.mjs']) {
  void test(`#429 filtered dispatch through npm: ${pattern}`, () => {
    const runStep = step('Run ');
    assert.equal(runStep['timeout-minutes' as keyof Step], 19);
    const directory = mkdtempSync(join(tmpdir(), 'integration-one-pattern-'));
    try {
      symlinkSync(resolve('.'), join(directory, checkoutPath));
      symlinkSync(resolve('node_modules'), join(directory, 'node_modules'));
      writeFileSync(join(directory, 'package.json'), JSON.stringify({ scripts: {
        fixture: 'node --import tsx --test --test-reporter=tap two.test.mjs',
      } }));
      const fileOnly = pattern === 'two.test.mjs';
      writeFileSync(join(directory, 'two.test.mjs'), `
        import { test } from 'node:test';
        test('unrelated', () => { throw Error('unselected'); });
        ${fileOnly ? '' : `test('${suite}', async t => {
          await t.test('${wanted}', () => {});
          await t.test('skipped case', { skip: true }, () => {});
          await t.test('sibling', () => { throw Error('unselected'); });
        });`}
      `);
      const env: NodeJS.ProcessEnv = { ...process.env, SCRIPT: 'fixture', PATTERN: pattern, SUITE: suite };
      delete env.NODE_TEST_CONTEXT;
      const run = spawnSync('bash', ['-ec', runStep.run!], { cwd: directory, env, encoding: 'utf8' });
      assert.equal(run.status, 0, run.stdout + run.stderr);
      const tap = readFileSync(join(directory, 'integration.log'), 'utf8');
      if (fileOnly || pattern === 'skipped case') {
        assert.match(tap, /# pass 1/u, 'only the file or parent passed');
        assert.equal(filteredRunProblem(tap, pattern), 'no test matched the pattern');
      } else {
        assert.match(tap, /    ok 1 - .*#415\/A-03 publication requires/u);
        assert.doesNotMatch(tap, /# Subtest: (?:sibling|unrelated|skipped case)/u);
        assert.equal(filteredRunProblem(tap, pattern), undefined);
      }
    } finally { rmSync(directory, { recursive: true, force: true }); }
  });
}

void test('#429 a target without the gate uses the workflow revision for verification', () => {
  const checkout = job.steps.find(entry => entry.uses?.startsWith('actions/checkout@') && entry.with?.path === checkoutPath);
  assert.equal(checkout?.with?.ref, '${{ github.workflow_sha }}');
  assert.equal(checkout?.with?.['persist-credentials'], false);
  const directory = mkdtempSync(join(tmpdir(), 'integration-one-old-'));
  try {
    const controlTools = join(directory, checkoutPath, 'tools');
    mkdirSync(controlTools, { recursive: true });
    for (const file of ['integration-one-gate.ts', 'integration-one-filter.ts']) {
      copyFileSync(resolve('tools', file), join(controlTools, file));
    }
    copyFileSync(resolve('package.json'), join(directory, 'package.json'));
    symlinkSync(resolve('node_modules'), join(directory, 'node_modules'));
    symlinkSync(resolve('tools/trusted-admission'), join(controlTools, 'trusted-admission'));
    const gate = policy.roster.find(entry => entry.slot === 'integration-postgres-b-publication');
    assert.ok(gate?.kind === 'tap');
    mkdirSync(join(directory, 'tools'));
    symlinkSync(resolve('tools/trusted-admission'), join(directory, 'tools/trusted-admission'));
    writeFileSync(join(directory, 'integration.log'), suiteTap(gate.title, [
      ...gate.requiredCases ?? [], ...Array.from({ length: gate.minimum }, (_, i) => `case ${i}`),
    ]));
    const result = spawnSync('bash', ['-ec', step('Apply the slot gate').run!], {
      cwd: directory, encoding: 'utf8', env: { ...process.env, SLOT: gate.slot, PATTERN: '' },
    });
    assert.equal(result.status, 0, result.stdout + result.stderr);
    assert.match(result.stdout, /slot gate passed/u);
  } finally { rmSync(directory, { recursive: true, force: true }); }
});

void test('#429 a full-slot run applies the trusted-admission gate; a filtered run must match a case', () => {
  const gate = policy.roster.find(entry => entry.kind === 'tap' && (entry.requiredCases?.length ?? 0) > 0);
  assert.ok(gate?.kind === 'tap');
  const cases = [...gate.requiredCases!, ...Array.from({ length: gate.minimum }, (_, index) => `case ${index}`)];
  assert.doesNotThrow(() => requireObservation(observeSuite(gate, suiteTap(gate.title, cases)), gate));
  // Dropping one protected case while every remaining case passes is refused, as in full CI.
  assert.throws(() => requireObservation(observeSuite(gate, suiteTap(gate.title, cases.slice(1))), gate));
  assert.equal(filteredRunProblem('# tests 0\n# pass 0\n# fail 0\n# cancelled 0\n# todo 0', 'case'), 'no test matched the pattern');
  assert.equal(filteredRunProblem('# tests 2\n# pass 1\n# fail 1\n# cancelled 0\n# todo 0', 'case'), 'filtered run has fail 1');
});

void test('#429 integration-one resolves the slot script from the shard registry', () => {
  const resolve = step('Resolve slot script').run!;
  assert.match(resolve, /integrationShards/u);
  for (const shard of integrationShards) assert.match(shard.name, /^integration-[a-z0-9-]+$/u);
  const runStep = step('Run ');
  assert.equal(runStep.env?.SUITE, '${{ steps.slot.outputs.suite }}');
  assert.equal(runStep.env?.SCRIPT, '${{ steps.slot.outputs.script }}');
  assert.equal(runStep.env?.PATTERN, '${{ inputs.test_name_pattern }}');
  assert.doesNotMatch(runStep.run!, /\$\{\{/u, 'inputs reach the shell only through env');
});
