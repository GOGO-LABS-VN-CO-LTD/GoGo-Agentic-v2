import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { parse } from 'yaml';
import { integrationShards } from '../../tools/ci-shards.ts';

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
  assert.ok(job['timeout-minutes'] <= 30);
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

void test('#429 integration-one resolves the slot script from the shard registry', () => {
  const resolve = step('Resolve slot script').run!;
  assert.match(resolve, /integrationShards/u);
  for (const shard of integrationShards) assert.match(shard.name, /^integration-[a-z0-9-]+$/u);
  const runStep = step('Run ');
  assert.equal(runStep.env?.SCRIPT, '${{ steps.slot.outputs.script }}');
  assert.equal(runStep.env?.PATTERN, '${{ inputs.test_name_pattern }}');
  assert.match(runStep.run!, /--test-name-pattern="\$PATTERN"/u);
  assert.doesNotMatch(runStep.run!, /\$\{\{/u, 'inputs reach the shell only through env');
});
