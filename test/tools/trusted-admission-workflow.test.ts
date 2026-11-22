import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { bindJobs, gateStep, observedProducer, verifierJobs } from '../../tools/trusted-admission/control.ts';
import { hash, policySchema, rosterDigest, schemaVersion } from '../../tools/trusted-admission/contract.ts';
import type { RequestManifest, ResultManifest } from '../../tools/trusted-admission/contract.ts';
import { guestResult, requireGuestImage } from '../../tools/trusted-admission/gate.ts';
import type { Job, Run } from '../../tools/trusted-admission/github.ts';

const workflowText = (file: string) => readFileSync(
  new URL(`../../.github/workflows/trusted-admission-${file}.yml`, import.meta.url), 'utf8',
);
const policy = policySchema.parse(JSON.parse(readFileSync(
  new URL('../../tools/trusted-admission/policy.json', import.meta.url), 'utf8',
)));
const sha = 'a'.repeat(40);
const source = {
  id: 101, path: '.github/workflows/trusted-admission-executor.yml',
  ref: 'refs/heads/develop', revision: sha, blob: 'b'.repeat(40),
} as const;
const api = 'https://api.github.com/repos/example/repository';
const run: Run = {
  id: 431, run_attempt: 1, workflow_id: source.id, path: source.path, head_sha: sha,
  event: 'workflow_run', repository: { id: 819 }, head_repository: { id: 819 },
  status: 'completed', conclusion: 'success',
};
const job = (id: number, checkId: number): Job => ({
  id, run_id: run.id, run_attempt: run.run_attempt, head_sha: run.head_sha, check_run_url: `${api}/check-runs/${checkId}`,
  status: 'completed', conclusion: 'success', steps: [{ number: gateStep, status: 'completed', conclusion: 'success' }],
});

void test('S2 DoD 2 authenticates the protected executor and rejects green legacy v2/integration producers', () => {
  assert.equal(observedProducer(run, source, 819, 'workflow_run').runId, run.id);
  for (const foreign of [
    { path: '.github/workflows/ci.yml' },
    { workflow_id: 102 },
    { path: `${source.path}@refs/heads/pr-branch` },
    { head_sha: 'e'.repeat(40) },
    { event: 'pull_request' },
  ]) {
    assert.throws(() => observedProducer({ ...run, ...foreign }, source, 819, 'workflow_run'), /producer identity/);
  }
  assert.throws(() => bindJobs(api, run, [job(99, 199)], [201]), /executor job/);
  assert.throws(() => bindJobs(api, run, [job(99, 201)], [201, 201]), /Duplicate/);
  assert.equal(bindJobs(api, run, [job(99, 201)], [201]).get(201)?.id, 99);
});

void test('S2 docs-only coordinator jobs yield an empty proof roster and unexpected jobs fail closed', () => {
  const digest = hash('policy');
  const controller = { runId: 300, attempt: 1 };
  const executor = { runId: run.id, attempt: run.run_attempt };
  const request: RequestManifest = {
    schemaVersion, roster: [], controller, nonce: hash('nonce'),
    binding: {
      target: 'develop', repositoryId: 819, pullRequest: 82, scope: 'none', rosterDigest: rosterDigest([]),
      baseSha: sha, mergeBaseSha: sha, candidateSha: 'b'.repeat(40), policySha: sha, policyVersion: 1,
      policyDigest: digest, targetDigest: digest, proposedDigest: digest, policyChanged: false,
    },
  };
  const receipt: ResultManifest = {
    schemaVersion, executor, nonce: request.nonce, proofs: [], coordinatorCheckRunIds: [201, 202, 203],
    controllerArtifact: { ...controller, artifactId: 500, contentDigest: hash(JSON.stringify(request)) },
  };
  const jobs = [job(101, 201), job(102, 202), job(103, 203)];
  assert.deepEqual(verifierJobs(api, run, jobs, receipt, request),
    [{ ...executor, page: 1, totalCount: 0, jobs: [] }]);
  assert.throws(() => verifierJobs(api, run, [...jobs, job(104, 204)], receipt, request), /Unexpected executor job set/);
  jobs[1] = { ...job(102, 202), status: 'completed', conclusion: 'skipped' };
  assert.throws(() => verifierJobs(api, run, jobs, receipt, request), /unsuccessful executor job/);
});

void test('S2 host gate checks exact guest SHA, suite title, direct minimum and combined launcher case', () => {
  const launcher = policy.roster.find(entry => entry.slot === 'integration-launcher');
  const brain = policy.roster.find(entry => entry.slot === 'integration-temporal-brain');
  assert.ok(launcher?.kind === 'tap' && brain?.kind === 'tap');
  const status = `admission-v1 ${sha} 0\n`;
  const summary = '# tests 2\n# fail 0\n# skipped 0\n# todo 0\n';
  const tap = `# Subtest: ${launcher.title}\n    ok 1 - G2-02 combined Temporal to \\#43 to Docker launcher with stub credentials\n    1..1\nok 1 - ${launcher.title}\n${summary}`;
  assert.equal(guestResult(sha, launcher, status, tap).kind, 'tap');
  assert.throws(() => guestResult('c'.repeat(40), launcher, status, tap), /requested SHA/);
  assert.throws(() => guestResult(sha, brain, status, tap), /Suite observation/);
  assert.throws(() => guestResult(sha, launcher, status, tap.replace('G2-02', 'G2-03')), /Suite observation/);
  assert.throws(() => guestResult(sha, launcher, status, tap.replace('    ok', '        ok')), /Suite observation|suite plan/);
  assert.throws(() => guestResult(sha, launcher, status, tap.replace('# skipped 0', '# skipped 1')), /Suite observation/);
});

void test('TA2-F-03 counts only unique direct ordinals within the suite plan', () => {
  const gate = { kind: 'tap', slot: 'integration-fixture', script: 'test:fixture:it', title: 'Fixture suite', minimum: 2 } as const;
  const status = `admission-v1 ${sha} 0\n`;
  const tap = [
    '# Subtest: Fixture suite', '    # Subtest: first case', '        ok 1 - nested', '        1..1',
    '    ok 1 - first case', '    ok 2 - second case', '    1..2', 'ok 1 - Fixture suite',
    '# tests 4', '# fail 0', '# skipped 0', '# todo 0', '',
  ].join('\n');
  assert.equal(guestResult(sha, gate, status, tap).kind, 'tap');
  for (const [name, malformed] of [
    ['duplicate ordinal', tap.replace('ok 2 - second', 'ok 1 - second')],
    ['ordinal outside the plan', tap.replace('ok 2 - second', 'ok 3 - second')],
    ['missing direct case', tap.replace('    1..2', '    1..3')],
    ['missing plan', tap.replace('    1..2\n', '')],
    ['duplicate plan', tap.replace('    1..2', '    1..2\n    1..2')],
  ] as const) {
    assert.throws(() => guestResult(sha, gate, status, malformed), /ordinal|suite plan/, name);
  }
});

void test('S2 controller and observer have only trusted checkout and fixed entry points', () => {
  const controller = workflowText('controller');
  const observer = workflowText('observe');
  assert.match(controller, /\n  pull_request_target:\n    branches: \[develop\]/);
  for (const [text, command] of [[controller, 'prepare'], [observer, 'observe']] as const) {
    assert.deepEqual(text.match(/^ +ref:.*$/gm), ['          ref: ${{ github.workflow_sha }}']);
    // Only this top-level display field may reference the candidate. Checkout and steps stay protected.
    const workflow = text.replace(/^run-name: admission-request\/\$\{\{ github.event.pull_request.number \}\}\/\$\{\{ github.event.pull_request.head.sha \}\}\n/m, '');
    assert.doesNotMatch(workflow, /pull_request\.head|refs\/pull|head_sha|persist-credentials: true|:\s+write\b/);
    assert.deepEqual(text.match(/^        run: \|\n(?:^ {10}.+\n)+/gm), [
      '        run: |\n          npm ci --ignore-scripts --no-audit --no-fund\n' +
      `          node tools/trusted-admission/control.ts ${command} "$RUNNER_TEMP/admission-${command === 'prepare' ? 'request' : 'observation'}"\n`,
    ]);
    assert.equal([...text.matchAll(/^\s+run:/gm)].length, 1);
  }
});

void test('S2 requires a complete guest image pin before enabling suites', () => {
  const pin = { url: 'https://images.example.test/admission.qcow2', sha256: hash('offline image fixture') };
  assert.throws(() => requireGuestImage(null), /awaiting an approved pin/);
  assert.throws(() => requireGuestImage({ url: pin.url }));
  assert.throws(() => requireGuestImage({ ...pin, url: pin.url.replace('https', 'http') }));
  assert.throws(() => requireGuestImage({ ...pin, url: 'https://token@images.example.test/admission.qcow2' }));
  assert.deepEqual(requireGuestImage(pin), pin);
});

void test('S2 unprivileged suite jobs have no secrets, environment, Actions cache or write permission', () => {
  const executor = workflowText('executor');
  assert.match(executor, /\npermissions:\n  contents: read\njobs:/);
  const suite = executor.split('\n  suite:\n')[1]?.split('\n  collect:\n')[0];
  assert.ok(suite);
  assert.deepEqual(executor.match(/^ +ref:.*$/gm),
    Array<string>(3).fill('          ref: ${{ github.workflow_sha }}'));
  assert.doesNotMatch(suite, /^    permissions:/m);
  assert.doesNotMatch(executor, /\bsecrets\b|\benvironment:|\bcache:|actions\/cache|:\s+write\b/);
  for (const text of [workflowText('controller'), executor, workflowText('observe')]) {
    const actions = [...text.matchAll(/^\s+- uses: (\S+)$/gm)].map(match => match[1]);
    assert.ok(actions.length);
    for (const action of actions) {
      assert.match(action ?? '', /^actions\/(?:checkout|setup-node|upload-artifact)@[0-9a-f]{40}$/);
    }
    assert.equal((text.match(/persist-credentials: false/g) ?? []).length,
      actions.filter(action => action?.startsWith('actions/checkout@')).length);
  }
});
