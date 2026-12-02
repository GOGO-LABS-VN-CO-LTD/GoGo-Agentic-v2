import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { runInNewContext } from 'node:vm';
import { parse } from 'yaml';
import { guestInstallArgs, guestSlotArgs } from '../../tools/ci-guest-like.ts';
import { policySchema } from '../../tools/trusted-admission/contract.ts';

type Job = {
  if: string;
  'runs-on': string;
  env: { CANDIDATE_SHA: string; TRUSTED_REF: string };
  steps: { uses?: string; with?: Record<string, unknown>; run?: string }[];
  needs?: string | string[];
};
type Workflow = {
  on: { pull_request: { types: string[] }; workflow_call: { inputs: { candidate_sha: unknown } } };
  permissions: Record<string, string>;
  jobs: Record<string, Job>;
};

const root = new URL('../../', import.meta.url);
const workflow = (name: string) => parse(readFileSync(new URL(`.github/workflows/${name}.yml`, root), 'utf8')) as Workflow;

void test('guest-like runs for opted-in drafts and has a standalone dispatch path', () => {
  const definition = workflow('ci-guest-like');
  const job = definition.jobs['guest-like'];
  assert.ok(job);
  const actions = ['opened', 'reopened', 'synchronize', 'converted_to_draft', 'labeled'];
  assert.deepEqual(definition.on.pull_request.types, actions);
  assert.deepEqual(definition.on.workflow_call.inputs.candidate_sha, { required: true, type: 'string' });
  assert.deepEqual(definition.permissions, { contents: 'read' });
  assert.equal(job['runs-on'], 'blacksmith-4vcpu-ubuntu-2604');
  const condition = job.if.trim().slice(3, -2)
    .replace('.labels.*.name', '.labels.map(label => label.name)');
  const runs = (github: object, inputs: object = {}) => runInNewContext(condition, {
    github, inputs, contains: (labels: string[], name: string) => labels.includes(name),
  }, { timeout: 100 }) as unknown;
  const dispatch = { event_name: 'workflow_dispatch', sha: 'fixture-sha' };
  assert.equal(runs(dispatch, { candidate_sha: dispatch.sha }), true);
  assert.equal(runs(dispatch, { candidate_sha: 'other-sha' }), false);
  for (const action of actions) {
    for (const [draft, labels, expected] of [
      [true, [{ name: 'ci:integration' }], true], [false, [{ name: 'ci:integration' }], false], [true, [], false],
    ] as const) {
      assert.equal(runs({ event_name: 'pull_request', event: { action, pull_request: { draft, labels } } }), expected);
    }
  }

  const checkouts = job.steps.filter(step => step.uses?.startsWith('actions/checkout@'));
  assert.deepEqual(checkouts.map(step => step.with), [
    { ref: '${{ github.workflow_sha }}', path: 'harness', 'persist-credentials': false },
    { ref: '${{ env.TRUSTED_REF }}', path: 'protected', 'persist-credentials': false },
    { ref: '${{ env.CANDIDATE_SHA }}', path: 'candidate', 'persist-credentials': false },
  ]);
  assert.equal(job.env.CANDIDATE_SHA, '${{ github.event.pull_request.head.sha || inputs.candidate_sha }}');
  assert.match(job.env.TRUSTED_REF, /refs\/heads\/develop/);
  assert.equal(job.steps.at(-1)?.run, 'node harness/tools/ci-guest-like.ts protected candidate "$CANDIDATE_SHA"');

  const ci = workflow('ci');
  assert.deepEqual(ci.jobs['guest-like'], {
    if: "github.event_name == 'workflow_dispatch'",
    uses: './.github/workflows/ci-guest-like.yml',
    permissions: { contents: 'read' },
    with: { candidate_sha: '${{ github.sha }}' },
  });
  for (const { needs } of Object.values(ci.jobs)) {
    assert.ok(![needs ?? []].flat().includes('guest-like'));
  }
});

void test('container commands enforce offline install and read-only guest slots', () => {
  const config = {
    image: `node@sha256:${'a'.repeat(64)}`, source: '/stage/source', modules: '/stage/modules',
    dist: '/stage/dist', cache: '/stage/cache', home: '/stage/home',
  };
  const mounts = (args: string[]) => args.flatMap((arg, index) => arg === '--mount' ? [args[index + 1]] : []);
  const install = guestInstallArgs(config);
  const { roster } = policySchema.parse(JSON.parse(
    readFileSync(new URL('tools/trusted-admission/policy.json', root), 'utf8'),
  ));
  const slots = roster.map(gate => guestSlotArgs(config, gate.script));
  assert.equal(slots.length, 9);
  for (const args of [install, ...slots]) {
    for (const flag of ['--network=none', '--pull=never', '--read-only', '--platform=linux/amd64']) {
      assert.ok(args.includes(flag), flag);
    }
    assert.equal(args[args.indexOf('--user') + 1], '1000:1000');
    assert.equal(args[args.indexOf('--tmpfs') + 1], '/tmp:rw,nosuid,nodev,mode=1777');
    assert.equal(args[args.indexOf('--entrypoint') + 1], '/usr/bin/env');
    assert.equal(args[args.indexOf(config.image) + 1], '-i');
    assert.ok(args.includes('HOME=/home/admission'));
    assert.ok(args.includes('GIT_CONFIG_VALUE_0=/checkout'));
    assert.ok(args.includes('NPM_CONFIG_IGNORE_SCRIPTS=true'));
  }
  const common = [
    'type=bind,src=/stage/source,dst=/checkout,readonly',
    'type=bind,src=/stage/home,dst=/home/admission,readonly',
  ];
  assert.deepEqual(mounts(install), [
    ...common, 'type=bind,src=/stage/modules,dst=/checkout/node_modules',
    'type=bind,src=/stage/dist,dst=/checkout/dist', 'type=bind,src=/stage/cache,dst=/cache,readonly',
  ]);
  assert.deepEqual(install.slice(-6), ['npm', 'ci', '--offline', '--ignore-scripts', '--no-audit', '--no-fund']);
  assert.ok(install.includes('NPM_CONFIG_GLOBALCONFIG=/dev/null'));
  assert.ok(!install.some(arg => arg.startsWith('NPM_CONFIG_USERCONFIG=')));
  for (const [index, gate] of roster.entries()) {
    const args = slots[index] ?? assert.fail(gate.slot);
    assert.deepEqual(mounts(args), [
      ...common, 'type=bind,src=/stage/modules,dst=/checkout/node_modules,readonly',
      'type=bind,src=/stage/dist,dst=/checkout/dist',
    ]);
    assert.deepEqual(args.slice(-5), ['npm', '--ignore-scripts', 'run', '--silent', gate.script]);
  }
});
