import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { runInNewContext } from 'node:vm';
import { parse } from 'yaml';
import { integrationShards } from '../../tools/ci-shards.ts';
import { inspect } from '../../tools/trusted-admission/inspect.ts';
import { policyUnchanged } from '../../tools/trusted-admission/contract.ts';
import type { Evaluation } from '../../tools/trusted-admission/contract.ts';
import { decide } from '../../tools/trusted-admission/ledger.ts';
import type { Approval, Receipt } from '../../tools/trusted-admission/ledger.ts';

type Job = { name?: string; if?: string; needs?: string | string[]; outputs?: Record<string, string>; steps?: {
  id?: string; if?: string; run?: string; env?: Record<string, string>; with?: Record<string, unknown>;
}[] };
type Workflow = { on: { pull_request: { types: string[] } | null; push: { branches: string[] }; workflow_dispatch: { inputs: Record<string, { required?: boolean }> } };
  concurrency: { group: string; 'cancel-in-progress': string }; jobs: Record<string, Job> };
type Outcome = { result: string; outputs: Record<string, string> };

const root = new URL('../../', import.meta.url);
const workflow = parse(readFileSync(new URL('.github/workflows/ci.yml', root), 'utf8')) as Workflow;
const policy = JSON.parse(readFileSync(new URL('tools/trusted-admission/approval-policy.json', root), 'utf8')) as
  Parameters<typeof decide>[2];

const pull = (draft: boolean, action: string, branch = 'develop', labels: readonly string[] = []) => ({
  event_name: 'pull_request', base_ref: branch, ref: 'refs/pull/137/merge',
  event: { action, pull_request: { draft, number: 137, labels: labels.map(name => ({ name })) } },
});
const push = (branch: string) => ({
  event_name: 'push', base_ref: '', ref: `refs/heads/${branch}`, event: {},
});
const dispatch = { event_name: 'workflow_dispatch', base_ref: '', ref: 'refs/heads/pr-head', event: {} };

function condition(expression: string, context: object): unknown {
  const source = expression.replace(/^\$\{\{|\}\}$/g, '').trim()
    .replace(/\b(needs|steps)\.([\w-]+-[\w-]+)/g, '$1["$2"]')
    .replace('.labels.*.name', '.labels.map(label => label.name)');
  return runInNewContext(source, {
    always: () => true, cancelled: () => false,
    format: (template: string, number: number) => template.replace('{0}', String(number)),
    toJSON: JSON.stringify,
    fromJSON: JSON.parse,
    contains: (labels: string[], name: string) => labels.some(label => label.toLowerCase() === name.toLowerCase()),
    inputs: { candidate_sha: '' },
    ...context,
  }, { timeout: 100 });
}

function stepEnv(step: { env?: Record<string, string> }, context: object) {
  return Object.fromEntries(Object.entries(step.env ?? {}).map(([key, value]) => [key, String(condition(value, context))]));
}

function runJobs(github: object, lookup: Outcome = {
  result: 'success', outputs: { skip: 'false' },
}, scope: Outcome = { result: 'success', outputs: { v2: 'true', integration: 'true', integration_matrix: '{"include":[{}]}', v2_matrix: '{"include":[{}]}' } }) {
  const outcomes: Record<string, Outcome> = {};
  const run = (name: string): Outcome => {
    const prior = outcomes[name];
    if (prior) return prior;
    const job = workflow.jobs[name] ?? assert.fail(`Missing job ${name}`);
    const needs = Object.fromEntries([job.needs ?? []].flat().map(parent => [parent, run(parent)]));
    const ignoresSuccess = /\b(?:always|cancelled)\(\)/.test(job.if ?? '');
    const starts = (ignoresSuccess || Object.values(needs).every(parent => parent.result === 'success')) &&
      (job.if === undefined || Boolean(condition(job.if, { github, needs })));
    return outcomes[name] = !starts ? { result: 'skipped', outputs: {} }
      : name === 'admitted-tree' ? lookup : name === 'scope' ? scope : { result: 'success', outputs: {} };
  };
  for (const name of Object.keys(workflow.jobs)) run(name);
  return outcomes;
}

const suite = ['v2-shards', 'v2', 'integration-suite-linux', 'integration'];
function assertSuite(outcomes: ReturnType<typeof runJobs>, expected: string, lane: string) {
  for (const job of suite) assert.equal(outcomes[job]?.result, expected, `${lane}: ${job}`);
}

void test('Ready develop PRs do not allocate legacy suite runners', () => {
  for (const action of ['opened', 'reopened', 'synchronize', 'ready_for_review']) {
    assertSuite(runJobs(pull(false, action)), 'skipped', action);
  }
});

void test('Ready develop PRs publish inactive names for skipped legacy checks', () => {
  for (const action of ['opened', 'reopened', 'synchronize', 'ready_for_review']) {
    const github = pull(false, action);
    for (const name of ['v2', 'integration']) {
      assert.equal(condition(workflow.jobs[name]?.name ?? '', { github }), `legacy-${name}-inactive`, action);
    }
  }
});

void test('draft develop PRs without ci:integration skip every CI job', () => {
  for (const action of ['opened', 'reopened', 'synchronize', 'converted_to_draft']) {
    for (const labels of [[], ['ci:integration-extra', '"ci:integration']]) {
      const outcomes = runJobs(pull(true, action, 'develop', labels));
      for (const [job, outcome] of Object.entries(outcomes)) {
        assert.equal(outcome.result, 'skipped', `${action} ${JSON.stringify(labels)}: ${job}`);
      }
    }
  }
});

void test('labeled draft develop CI and other active lanes keep full scope', t => {
  assert.deepEqual(workflow.on.pull_request?.types,
    ['opened', 'reopened', 'synchronize', 'ready_for_review', 'converted_to_draft']);
  assert.deepEqual(workflow.on.push.branches, ['master', 'develop']);
  assert.ok(workflow.on.workflow_dispatch);
  for (const input of Object.values(workflow.on.workflow_dispatch.inputs ?? {})) {
    assert.notEqual(input.required, true);
  }
  const directory = mkdtempSync(join(tmpdir(), 'ci-draft-scope-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const f = fixture(directory);
  const scopeSteps = workflow.jobs.scope?.steps;
  const classify = scopeSteps?.find(step => step.id === 'classify');
  const matrix = scopeSteps?.find(step => step.id === 'matrix');
  const receipt = workflow.jobs.receipts?.steps?.find(step => step.id === 'lookup');
  const [verify, ...rosterSteps] = workflow.jobs.integration?.steps ?? [];
  assert.ok(classify?.run && classify.if && matrix?.run && matrix.if && receipt && verify?.run);

  const labeled = pull(true, 'synchronize', 'develop', ['ci:integration']);
  const master = pull(true, 'synchronize', 'master');
  for (const [lane, event, failedClassifier] of [
    ['draft with label', labeled, false],
    ['draft conversion with label', pull(true, 'converted_to_draft', 'develop', ['ci:integration']), false],
    ['draft with label on fallback', labeled, true],
    ['master PR', master, false],
    ['master PR on fallback', master, true],
    ['master push', push('master'), false],
    ['develop push', push('develop'), false],
    ['dispatch', dispatch, false],
  ] as const) {
    const output = join(directory, lane);
    writeFileSync(output, '');
    const env = { ...process.env, GITHUB_OUTPUT: output };
    const pr = 'pull_request' in event.event ? event.event.pull_request : undefined;
    const github = pr ? { ...event, event: { ...event.event, pull_request: { ...pr,
      base: { sha: failedClassifier ? 'f'.repeat(40) : f.before }, head: { sha: f.candidate } } } } : event;
    assert.equal(condition(classify.if, { github }), Boolean(pr), lane);
    if (pr) {
      execFileSync('bash', ['-ec', classify.run], { cwd: directory, env: { ...env, ...stepEnv(classify, { github }) }, stdio: 'pipe' });
    }

    const outputs = readOutputs(output);
    assert.deepEqual(outputs, pr ? { v2: 'true', integration: 'true' } : {}, lane);
    assert.equal(condition(matrix.if, { steps: { classify: { outputs }, 'push-scope': { outputs: {} } } }), true, lane);
    execFileSync('bash', ['-ec', matrix.run], {
      cwd: directory, env: { ...env, ...stepEnv(matrix, { vars: { V2_RUNNER: '' } }) },
    });
    const scopeOutputs = readOutputs(output);
    assert.deepEqual(JSON.parse(scopeOutputs.integration_matrix ?? ''), {
      include: integrationShards.map(shard => ({ ...shard, runner: 'ubuntu-24.04' })),
    }, lane);

    const needs = runJobs(github, undefined, { result: 'success', outputs: scopeOutputs });
    assert.equal(needs.scope?.result, 'success', lane);
    assert.equal(needs.v2?.result, 'success', lane);
    assert.equal(needs['integration-suite-linux']?.result, 'success', lane);
    assert.equal(needs.integration?.result, 'success', lane);
    if (pr || event.ref === 'refs/heads/master') {
      assert.equal(needs.receipts?.result, 'success', lane);
      assert.equal(condition(receipt.env?.CHECK_V2 ?? '', { needs }), true, lane);
      assert.equal(condition(receipt.env?.CHECK_INTEGRATION ?? '', { needs }), true, lane);
    } else {
      assert.equal(needs.receipts?.result, 'skipped', lane);
    }
    execFileSync('bash', ['-ec', verify.run], { env: { ...process.env, ...stepEnv(verify, { needs }) } });
    for (const step of rosterSteps) assert.equal(condition(step.if ?? '', { needs }), true, lane);
  }
});

void test('draft conversion keeps develop check names and master keeps the original actions', () => {
  for (const name of ['v2', 'integration']) {
    assert.equal(condition(workflow.jobs[name]?.name ?? '', { github: pull(true, 'converted_to_draft') }), name);
  }
  for (const action of ['opened', 'reopened', 'synchronize']) {
    assertSuite(runJobs(pull(false, action, 'master')), 'success', `master ${action}`);
    assert.equal(runJobs(pull(true, action, 'master')).receipts?.result, 'success');
  }
  for (const action of ['ready_for_review', 'converted_to_draft']) {
    const github = pull(true, action, 'master');
    assertSuite(runJobs(github), 'skipped', `master ${action}`);
    for (const name of ['v2', 'integration']) {
      assert.equal(condition(workflow.jobs[name]?.name ?? '', { github }), `legacy-${name}-inactive`);
    }
  }
  for (const name of ['v2', 'integration']) {
    assert.equal(condition(workflow.jobs[name]?.name ?? '', { github: pull(false, 'synchronize', 'master') }), name);
  }
  assertSuite(runJobs(push('master')), 'success', 'push master');
  assert.equal(runJobs(push('master')).receipts?.result, 'success');
  assert.equal(runJobs(push('master'))['admitted-tree']?.result, 'skipped');
});

void test('draft and Ready develop events share the PR cancellation group', () => {
  const context = (event: object) => ({ github: { ...event, run_id: 456 } });
  const group = (event: object) => workflow.concurrency.group.replace(/\$\{\{([\s\S]*?)\}\}/g,
    (_, expression: string) => String(condition(expression, context(event))));
  const cancels = (event: object) => condition(workflow.concurrency['cancel-in-progress'], context(event));
  for (const event of [pull(true, 'synchronize'), pull(true, 'converted_to_draft'), pull(false, 'ready_for_review'),
    pull(false, 'synchronize', 'master')]) {
    assert.equal(group(event), 'ci-pr-137');
    assert.equal(cancels(event), true);
  }
  for (const event of [dispatch, push('develop'), pull(true, 'converted_to_draft', 'master'),
    pull(false, 'ready_for_review', 'master')]) {
    assert.equal(group(event), 'ci-456');
    assert.equal(cancels(event), false);
  }
});

void test('dispatch and unproven develop pushes run all legacy suites without reuse', () => {
  for (const [event, lookup] of [[dispatch, undefined], [push('develop'), undefined],
    [push('develop'), { result: 'failure', outputs: { skip: 'true' } }]] as const) {
    const outcomes = runJobs(event, lookup);
    assertSuite(outcomes, 'success', event.event_name);
    assert.equal(outcomes.receipts?.result, 'skipped', event.event_name);
    assert.equal(outcomes['guest-like']?.result, 'skipped', event.event_name);
  }
  for (const name of ['v2-shards', 'integration-suite-linux']) {
    assert.equal(workflow.jobs[name]?.steps?.[0]?.with?.ref, '${{ github.event.pull_request.head.sha || github.sha }}');
  }
});

void test('labeled draft keeps the aggregate green when path scope skips all shards', () => {
  const github = pull(true, 'synchronize', 'develop', ['ci:integration']);
  const needs = runJobs(github, undefined, {
    result: 'success', outputs: { v2: 'false', integration: 'false', integration_matrix: '' },
  });
  assert.equal(needs.scope?.result, 'success');
  for (const job of ['receipts', 'v2', 'integration-suite-linux']) {
    assert.equal(needs[job]?.result, 'skipped', job);
  }
  assert.equal(needs.integration?.result, 'success', 'integration verifier is scheduled');
  const verify = workflow.jobs.integration?.steps?.[0];
  assert.ok(verify?.run);
  execFileSync('bash', ['-ec', verify.run], { env: { ...process.env, ...stepEnv(verify, { needs }) } });
});

void test('legacy scope failure, cancellation or missing matrix still feeds a failing aggregate', () => {
  const labeled = pull(true, 'synchronize', 'develop', ['ci:integration']);
  const verify = workflow.jobs.integration?.steps?.[0];
  assert.ok(verify?.run);
  for (const github of [labeled, push('develop')]) {
    for (const scope of [{ result: 'failure', outputs: {} }, { result: 'cancelled', outputs: {} },
      { result: 'success', outputs: { v2: 'true', integration: 'true', integration_matrix: '' } }]) {
      const needs = runJobs(github, undefined, scope);
      assert.equal(needs.scope?.result, scope.result);
      assert.equal(needs.v2?.result, 'success');
      assert.equal(needs['integration-suite-linux']?.result, 'skipped');
      assert.equal(needs.integration?.result, 'success', 'integration verifier is scheduled');
      assert.equal(spawnSync('bash', ['-ec', verify.run], {
        env: { ...process.env, ...stepEnv(verify, { needs }) },
      }).status, 1);
    }
  }
});

const repository = 'GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2';
const repositoryId = 820137;
const repoApi = `https://api.github.com/repos/${repository}`;
const name = 'trusted-admission/develop';
const checkId = 501;

function readOutputs(file: string): Record<string, string> {
  const outputs: Record<string, string> = {};
  for (const line of readFileSync(file, 'utf8').trim().split('\n').filter(Boolean)) {
    const separator = line.indexOf('=');
    assert.ok(separator > 0, line);
    outputs[line.slice(0, separator)] = line.slice(separator + 1);
  }
  return outputs;
}

function fixture(directory: string, editPath = 'src/source.ts', candidateText = 'Candidate text\n') {
  const git = (...args: string[]) => execFileSync('git', [
    '-C', directory, '-c', 'core.hooksPath=/dev/null', '-c', 'user.name=CI Fixture', '-c', 'user.email=ci@example.invalid',
    ...args,
  ], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
  git('init', '-q');
  const commit = (message: string) => git('-c', 'commit.gpgsign=false', 'commit', '--allow-empty', '-qm', message);
  const head = () => git('rev-parse', 'HEAD');
  const tree = (sha: string) => git('rev-parse', `${sha}^{tree}`);
  mkdirSync(join(directory, 'src'));
  mkdirSync(join(directory, 'tools', 'trusted-admission'), { recursive: true });
  for (const tool of ['ci-scope.ts', 'ci-shards.ts', 'trusted-admission/temporal-pilot.ts']) {
    copyFileSync(new URL(`tools/${tool}`, root), join(directory, 'tools', tool));
  }
  for (const name of ['policy.json', 'approval-policy.json']) {
    copyFileSync(new URL(`tools/trusted-admission/${name}`, root), join(directory, 'tools', 'trusted-admission', name));
  }
  const source = join(directory, editPath);
  mkdirSync(join(source, '..'), { recursive: true });
  commit('Earlier history');
  if (editPath !== 'tools/ci-scope.ts') writeFileSync(source, 'Initial text\n');
  git('add', '.');
  commit('Base');
  const before = head();
  writeFileSync(source, candidateText);
  git('add', '.');
  commit('PR head');
  const candidate = head();
  git('reset', '--soft', before);
  commit('Squash merge PR #137');
  const pushed = head();
  git('reset', '--soft', before);
  writeFileSync(source, 'Different text\n');
  git('add', '.');
  commit('Merge PR #137 with target-side changes');
  const changed = head();
  assert.notEqual(candidate, pushed);
  assert.equal(tree(candidate), tree(pushed));
  assert.notEqual(tree(candidate), tree(changed));

  const now = new Date();
  const subject = { repositoryId, target: 'develop' as const, candidateSha: candidate };
  const digest = 'a'.repeat(64);
  const receipt: Receipt = {
    binding: { ...subject, pullRequest: 137, baseSha: before, mergeBaseSha: before, policySha: before,
      policyVersion: 1, policyDigest: digest, targetDigest: digest, proposedDigest: digest, policyChanged: false,
      scope: 'full', rosterDigest: digest },
    controllerArtifact: { runId: 140, attempt: 1 },
    executorArtifact: { runId: 141, attempt: 1 },
    verifiedJobs: [{ jobId: 820 }, { jobId: 821 }],
  };
  const decision = { ...decide(receipt, [], policy, subject, now), generation: 2 };
  const check = { id: checkId, name, head_sha: candidate, external_id: 'canonical',
    status: 'completed', conclusion: 'success', url: `${repoApi}/check-runs/${checkId}`, app: { id: 5861007 },
    output: { title: 'Admitted', summary: JSON.stringify(decision) } };
  const pr = { number: 137, merged_at: now.toISOString(), merge_commit_sha: pushed,
    base: { ref: 'develop', repo: { id: repositoryId } }, head: { sha: candidate } };
  type ApiEntry = { body?: unknown; status?: number; headers?: Record<string, string>; timeout?: boolean };
  const routes: Record<string, ApiEntry> = Object.fromEntries([candidate, pushed, changed].map(sha =>
    [`/commits/${sha}`, { body: { sha, commit: { tree: { sha: tree(sha) } } } }]));
  routes[`/commits/${pushed}/pulls`] = { body: [pr] };
  routes[`/commits/${changed}/pulls`] = { body: [{ ...pr, merge_commit_sha: changed }] };
  const checks = (runs: unknown[], total_count = runs.length): ApiEntry => ({ body: { total_count, check_runs: runs } });
  const checkRoute = `/commits/${candidate}/check-runs`;
  const checkByIdRoute = `/check-runs/${checkId}`;
  routes[checkRoute] = checks([check]);
  routes[checkByIdRoute] = { body: check };

  const changedPolicy = { ...receipt, binding: { ...receipt.binding, policyChanged: true, proposedDigest: 'b'.repeat(64) } };
  const approval: Approval = {
    ...subject, schemaVersion: 1, type: 'approval', approvalId: 'a'.repeat(32), kind: 'ci-policy', scope: 'full',
    policySha: before, policyVersion: 1, policyDigest: digest, proposedDigest: changedPolicy.binding.proposedDigest,
    approvalPolicyVersion: policy.version, approverEpoch: policy.approverEpoch, approverId: policy.ownerIds![0]!,
    reviewRef: `https://github.com/${repository}/pull/137`, reviewedSha: candidate, supersedes: null,
    issuedAt: new Date(now.getTime() - 60_000).toISOString(), expiresAt: new Date(now.getTime() + 21_600_000).toISOString(),
  };
  const approved = { ...decide(changedPolicy, [approval], policy, subject, now), generation: 3 };
  assert.equal(approved.admit, true);
  const ledgerName = 'trusted-admission-ledger/develop';
  const ledgerCheck = (id: number, external_id: string, body: unknown) => ({
    ...check, name: ledgerName, id, external_id, url: `${repoApi}/check-runs/${id}`,
    output: { title: 'Ledger', summary: JSON.stringify(body) },
  });
  const ledgerRoute = `${checkRoute}:${ledgerName}`;
  const withDecision = (value: typeof decision) => ({ ...check, output: { ...check.output, summary: JSON.stringify(value) } });
  const admitted = (scope: 'none' | 'v2' | 'full', baseSha = before) => {
    const scoped = { ...receipt, binding: { ...receipt.binding, scope, baseSha },
      verifiedJobs: receipt.verifiedJobs.slice(0, scope === 'none' ? 0 : scope === 'v2' ? 1 : undefined) };
    const scopedDecision = { ...decide(scoped, [], policy, subject, now), generation: 2 };
    assert.equal(scopedDecision.admit, true);
    const canonical = withDecision(scopedDecision);
    return { [checkRoute]: checks([canonical]), [checkByIdRoute]: { body: canonical } };
  };
  const pushProof = (pushedSha: string, previous: string, evaluation: Evaluation, cwd = directory, pullRequest = 137,
    objects = directory) => {
    const candidateSha = evaluation.candidateSha;
    const binding = { ...evaluation, repositoryId, pullRequest };
    const ownerApproval: Approval = { ...approval, candidateSha, reviewedSha: candidateSha,
      reviewRef: `https://github.com/${repository}/pull/${pullRequest}`, scope: evaluation.scope,
      policySha: evaluation.policySha, policyDigest: evaluation.policyDigest, policyVersion: evaluation.policyVersion,
      proposedDigest: evaluation.proposedDigest,
    };
    const entries = policyUnchanged(evaluation) ? [] : [ownerApproval];
    const summary = JSON.stringify({ ...decide({ ...receipt, binding }, entries, policy,
      { ...subject, candidateSha }, now), generation: 2 });
    const canonical = { ...check, head_sha: candidateSha, output: { ...check.output, summary } };
    const revisionTree = (sha: string) =>
      execFileSync('git', ['rev-parse', `${sha}^{tree}`], { cwd: objects, encoding: 'utf8' }).trim();
    return run({
      [`/commits/${pushedSha}/pulls`]: { body: [{ ...pr, number: pullRequest, merge_commit_sha: pushedSha, head: { sha: candidateSha } }] },
      [`/commits/${pushedSha}`]: { body: { sha: pushedSha, commit: { tree: { sha: revisionTree(pushedSha) } } } },
      [`/commits/${candidateSha}`]: { body: { sha: candidateSha, commit: { tree: { sha: revisionTree(candidateSha) } } } },
      [`/commits/${candidateSha}/check-runs`]: checks([canonical]),
      [`/commits/${candidateSha}/check-runs:${ledgerName}`]:
        checks(entries.map(entry => ({ ...ledgerCheck(502, `approve:${entry.approvalId}`, entry), head_sha: candidateSha }))),
      [checkByIdRoute]: { body: canonical },
    }, pushedSha, previous, cwd);
  };
  const approvedCheck = withDecision(approved);
  const liveLedger = ledgerCheck(502, `approve:${approval.approvalId}`, approval);
  const revocation = ledgerCheck(503, `revoke:${approval.approvalId}`, {
    ...subject, schemaVersion: 1, type: 'revoke', approvalId: approval.approvalId,
    revokerId: approval.approverId, revokedAt: now.toISOString(),
  });
  const prior = new Date(now.getTime() - 4 * 3_600_000);
  const oldApproval = { ...approval, issuedAt: prior.toISOString(), expiresAt: new Date(now.getTime() + 3_600_000).toISOString() };
  const pastDecision = { ...decide(changedPolicy, [oldApproval], policy, subject, prior), generation: 3 };
  assert.equal(pastDecision.admit, true);
  const pastDeadline = withDecision(pastDecision);
  const oldLedger = ledgerCheck(502, `approve:${oldApproval.approvalId}`, oldApproval);

  const preload = join(directory, 'github-fixture.mjs');
  writeFileSync(preload, `
    import { readFileSync } from 'node:fs';
    const routes = JSON.parse(readFileSync(process.env.S4B_API_FIXTURE, 'utf8'));
    globalThis.fetch = async (input, init) => {
      const url = new URL(input);
      if (!url.href.startsWith('${repoApi}/') || (init?.method ?? 'GET') !== 'GET') throw new Error('Unexpected API request');
      const path = url.pathname.slice('${new URL(repoApi).pathname}'.length);
      const checkName = url.searchParams.get('check_name');
      if (path.endsWith('/check-runs') && url.searchParams.get('filter') !== 'all') throw new Error('Expected filter=all');
      const route = routes[path + (checkName && checkName !== '${name}' ? ':' + checkName : '')];
      if (!route) throw new Error('Unexpected API route ' + url.pathname);
      if (route.timeout) throw new DOMException('Fixture timeout', 'TimeoutError');
      return Response.json(route.body ?? null, { status: route.status ?? 200, headers: route.headers ?? {} });
    };
  `);
  const payload = join(directory, 'api.json');
  const output = join(directory, 'output');
  const run = (overrides: Record<string, ApiEntry> = {}, sha = pushed, previous = before,
    cwd: string | URL = root): Outcome & { log: string } => {
    const lookup = workflow.jobs['admitted-tree'];
    if (!lookup) return { result: 'skipped', outputs: {}, log: '' };
    const step = lookup.steps?.find(step => step.id === 'lookup');
    assert.equal(lookup.outputs?.skip, '${{ steps.lookup.outputs.skip }}');
    assert.ok(step?.run);
    writeFileSync(payload, JSON.stringify({ ...routes, ...overrides }));
    writeFileSync(output, '');
    const command = step.run.replace('tools/find-admitted-tree.ts', '"$LOOKUP_SCRIPT"');
    const result = spawnSync('bash', ['-ec', command], {
      cwd,
      env: { ...process.env, NODE_OPTIONS: `--import=${preload}`, S4B_API_FIXTURE: payload,
        LOOKUP_SCRIPT: fileURLToPath(new URL('tools/find-admitted-tree.ts', root)),
        GITHUB_API_URL: 'https://api.github.com', GITHUB_REPOSITORY: repository, GITHUB_REPOSITORY_ID: String(repositoryId),
        GITHUB_SHA: sha, GITHUB_OUTPUT: output, PREVIOUS_SHA: previous, GH_TOKEN: 'offline-fixture' },
      encoding: 'utf8', timeout: 10_000,
    });
    assert.ifError(result.error);
    assert.equal(result.status, 0, result.stderr);
    const outputs = readOutputs(output);
    return { result: 'success', outputs, log: result.stdout + result.stderr };
  };
  return { run, pushProof, git, commit, head, before, pushed, candidate, changed, tree, pr, check, decision, checkRoute, checkByIdRoute, checks,
    approvedCheck, ledgerRoute, liveLedger, revocation, pastDeadline, oldLedger, admitted };
}

void test('push develop with an admitted identical tree does not allocate the legacy matrix', t => {
  const directory = mkdtempSync(join(tmpdir(), 'ci-admitted-tree-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const f = fixture(directory);
  const lookup = f.run();
  assert.equal(runJobs(push('develop'), lookup)['integration-suite-linux']?.result, 'skipped',
    'same-tree admitted push: integration-suite-linux');
  assertSuite(runJobs(push('develop'), lookup), 'skipped', 'same-tree admitted push');
  for (const value of ['137', String(checkId), f.pushed, f.candidate, f.tree(f.pushed)]) {
    assert.ok(lookup.log.includes(value), value);
  }
  assertSuite(runJobs(push('develop'), f.run({
    [f.checkRoute]: f.checks([f.approvedCheck]), [f.checkByIdRoute]: { body: f.approvedCheck },
    [f.ledgerRoute]: f.checks([f.liveLedger]),
  })), 'skipped', 'policy approval still valid');
});

void test('push develop runs integration when admission scope none or v2 covers a src/ delta', t => {
  const directory = mkdtempSync(join(tmpdir(), 'ci-partial-admission-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const f = fixture(directory);
  for (const scope of ['none', 'v2'] as const) {
    const { evaluation } = inspect(directory, 'develop', f.before, f.candidate, f.before);
    const lookup = f.pushProof(f.pushed, f.before, { ...evaluation, scope });
    assert.equal(lookup.outputs.skip, 'false', scope);
    assert.notEqual(lookup.outputs.integration, 'false', scope);
    assertSuite(runJobs(push('develop'), lookup), 'success', scope);
  }
});

void test('#482 A skips a squash onto a base advanced only by plain Markdown', t => {
  const directory = mkdtempSync(join(tmpdir(), 'ci-moved-admission-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const f = fixture(directory);
  const { evaluation } = inspect(directory, 'develop', f.before, f.candidate, f.before);
  const cases = [
    ['docs/trusted-admission-s4.md', false, true],
    ['src/other.ts', false, false],
    ['test/other.test.ts', false, false],
    ['docs/g5-host-runbook.md', false, false],
    ['docs/trusted-admission-s4.md', true, false],
    ['docs/sub/.md', false, false, 'true\n'],
    ['docs/sub/.notes.md', false, true],
  ] as const;
  for (const [path, tamper, skip, content = 'Target-side change\n'] of cases) {
    f.git('checkout', '--detach', f.before);
    mkdirSync(join(directory, path, '..'), { recursive: true });
    writeFileSync(join(directory, path), content);
    f.git('add', '--', path);
    f.commit('Advance develop');
    const before = f.head();
    f.git('merge', '--squash', f.candidate);
    if (tamper) {
      writeFileSync(join(directory, 'src/source.ts'), 'Unexpected squash content\n');
      f.git('add', '--', 'src/source.ts');
    }
    f.commit('Squash PR');
    const lookup = f.pushProof(f.head(), before, evaluation);
    assert.equal(lookup.outputs.skip, String(skip), `${path} tamper=${String(tamper)}`);
    assertSuite(runJobs(push('develop'), lookup), skip ? 'skipped' : 'success', path);
    const current = inspect(directory, 'develop', before, f.candidate, before).evaluation;
    assert.equal(f.pushProof(f.head(), before, current).outputs.skip, String(skip), `republished against ${path}`);
  }
});

void test('#482 A bounds proof history and requires the shallow checkout to reach the common ancestor', t => {
  const directory = mkdtempSync(join(tmpdir(), 'ci-bounded-admission-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const upstream = join(directory, 'upstream');
  mkdirSync(upstream);
  const f = fixture(upstream);
  const { evaluation } = inspect(upstream, 'develop', f.before, f.candidate, f.before);
  f.git('checkout', '-B', 'develop', f.before);
  writeFileSync(join(upstream, 'note.md'), 'Plain Markdown on develop\n');
  f.git('add', 'note.md');
  f.commit('Advance develop');
  const before = f.head();
  f.git('merge', '--squash', f.candidate);
  f.commit('Squash PR');
  const pushed = f.head();

  // Keep the candidate on a local PR ref. The bounded fetch uses the file transport.
  f.git('update-ref', 'refs/pull/137/head', f.candidate);
  for (const [depth, skip] of [[2, false], [3, true]] as const) {
    const checkout = join(directory, `depth-${depth}`);
    execFileSync('git', ['clone', '--quiet', '--no-local', '--single-branch', `--depth=${depth}`, upstream, checkout]);
    assert.equal(f.pushProof(pushed, before, evaluation, checkout).outputs.skip, String(skip), `depth ${depth}`);
  }

  f.git('checkout', '--detach', before);
  for (let count = 1; count < 129; count++) f.commit('Advance beyond proof history budget');
  const tooFar = f.head();
  f.git('merge', '--squash', f.candidate);
  f.commit('Squash PR');
  assert.equal(f.pushProof(f.head(), tooFar, evaluation, upstream).outputs.skip, 'false');
});

void test('#482 B classifies scope v2 on the protected develop push delta', t => {
  for (const [path, v2] of [['docs/trusted-admission-s4.md', true], ['docs/adr/note.md', false]] as const) {
    const directory = mkdtempSync(join(tmpdir(), 'ci-push-path-scope-'));
    t.after(() => rmSync(directory, { recursive: true, force: true }));
    const f = fixture(directory, path);
    const { evaluation } = inspect(directory, 'develop', f.before, f.candidate, f.before);
    const lookup = f.pushProof(f.pushed, f.before, { ...evaluation, scope: 'v2' });
    assert.equal(lookup.outputs.integration, 'false', path);
    assert.equal(lookup.outputs.skip, String(!v2), path);
    const needs = { 'admitted-tree': lookup };
    const steps = workflow.jobs.scope?.steps;
    const pushScope = steps?.find(step => step.id === 'push-scope');
    const matrix = steps?.find(step => step.id === 'matrix');
    assert.ok(pushScope?.if && pushScope.run && matrix?.if);
    assert.equal(condition(pushScope.if, { needs }), true);
    assert.equal(condition(pushScope.if, { needs: { 'admitted-tree': { ...lookup, result: 'failure' } } }), false);
    const output = join(directory, 'scope-output');
    execFileSync('bash', ['-ec', pushScope.run], { env: { ...process.env, GITHUB_OUTPUT: output } });
    const outputs = readOutputs(output);
    const context = { steps: { classify: { outputs: {} }, 'push-scope': { outputs } } };
    assert.equal(condition(workflow.jobs.scope?.outputs?.integration ?? '', context), 'false');
    // #490 loads V2 shards in the same step, so the step runs; integration jobs gate on the scope output instead.
    assert.equal(condition(matrix.if, context), true);
    const integrationMatrix = JSON.stringify({ include: [{ name: 'integration-postgres-a' }] });
    const jobs = runJobs(push('develop'), lookup,
      { result: 'success', outputs: { ...outputs, integration_matrix: integrationMatrix } });
    assert.equal(jobs.v2?.result, v2 ? 'success' : 'skipped');
    assert.equal(jobs['integration-suite-linux']?.result, 'skipped');
    assert.equal(jobs.integration?.result, 'skipped');
  }
});

void test('#482 B does not use a classifier supplied by the candidate', t => {
  const directory = mkdtempSync(join(tmpdir(), 'ci-protected-push-classifier-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const f = fixture(directory, 'tools/ci-scope.ts', 'console.log("v2=false\\nintegration=false");\n');
  const { evaluation } = inspect(directory, 'develop', f.before, f.candidate, f.before);
  const lookup = f.pushProof(f.pushed, f.before, { ...evaluation, scope: 'v2' });
  assert.equal(lookup.outputs.skip, 'false');
  assert.notEqual(lookup.outputs.integration, 'false');
});

void test('push develop runs legacy suites when a stacked PR was admitted against another base', t => {
  const directory = mkdtempSync(join(tmpdir(), 'ci-stacked-admission-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const f = fixture(directory);
  const lookup = f.run(f.admitted('full', f.changed));
  assert.equal(lookup.outputs.skip, 'false');
  assertSuite(runJobs(push('develop'), lookup), 'success', 'admission base differs from the replaced tip');
});

void test('push develop runs legacy suites when the canonical check ID now reports failure', t => {
  const directory = mkdtempSync(join(tmpdir(), 'ci-lowered-canonical-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const f = fixture(directory);
  const lookup = f.run({ [f.checkByIdRoute]: { body: { ...f.check, conclusion: 'failure' } } });
  assert.equal(lookup.outputs.skip, 'false');
  assertSuite(runJobs(push('develop'), lookup), 'success', 'canonical check lowered after LIST');
});

void test('push develop runs legacy suites when the canonical decision changes after LIST', t => {
  const directory = mkdtempSync(join(tmpdir(), 'ci-changed-canonical-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const f = fixture(directory);
  const summary = JSON.stringify({ ...f.decision, generation: f.decision.generation + 1 });
  const lookup = f.run({ [f.checkByIdRoute]: { body: { ...f.check, output: { ...f.check.output, summary } } } });
  assert.equal(lookup.outputs.skip, 'false');
  assertSuite(runJobs(push('develop'), lookup), 'success', 'canonical decision changed after LIST');
});

void test('push develop runs legacy suites whenever tree or admission proof is incomplete', t => {
  const directory = mkdtempSync(join(tmpdir(), 'ci-unproven-tree-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const f = fixture(directory);
  const pulls = `/commits/${f.pushed}/pulls`;
  for (const [label, lookup] of [
    ['direct push', f.run({ [pulls]: { body: [] } })],
    ['different tree', f.run({}, f.changed)],
    ['ambiguous PRs', f.run({ [pulls]: { body: [f.pr, { ...f.pr, number: 138 }] } })],
    ['more PR pages', f.run({ [pulls]: { body: [f.pr], headers: { link: '<https://api.github.com/next>; rel="next"' } } })],
    ['wrong App', f.run({ [f.checkRoute]: f.checks([{ ...f.check, app: { id: 123 } }]) })],
    ['newer canonical failure', f.run({ [f.checkRoute]: f.checks([f.check, { ...f.check,
      id: 509, url: `${repoApi}/check-runs/509`, conclusion: 'failure' }]) })],
    ['queued canonical', f.run({ [f.checkRoute]: f.checks([{ ...f.check, status: 'queued', conclusion: null }]) })],
    ['wrong PR in summary', f.run({ [f.checkRoute]: f.checks([{ ...f.check, output: { ...f.check.output,
      summary: JSON.stringify({ ...f.decision, pullRequest: 138 }) } }]) })],
    ['invalid summary', f.run({ [f.checkRoute]: f.checks([{ ...f.check, output: { ...f.check.output, summary: '{}' } }]) })],
    ['incomplete checks', f.run({ [f.checkRoute]: f.checks([f.check], 2) })],
    ['revoked approval before canonical update', f.run({
      [f.checkRoute]: f.checks([f.approvedCheck]), [f.checkByIdRoute]: { body: f.approvedCheck },
      [f.ledgerRoute]: f.checks([f.liveLedger, f.revocation]),
    })],
    ['approval deadline passed before canonical update', f.run({
      [f.checkRoute]: f.checks([f.pastDeadline]), [f.checkByIdRoute]: { body: f.pastDeadline },
      [f.ledgerRoute]: f.checks([f.oldLedger]),
    })],
    ['checks forbidden', f.run({ [f.checkRoute]: { status: 403 } })],
    ['API timeout', f.run({ [pulls]: { timeout: true } })],
  ] as const) {
    assert.equal(lookup.outputs.skip, 'false', label);
    assertSuite(runJobs(push('develop'), lookup), 'success', label);
  }
});

void test('#489 V2-only scope runs all V2 slots with integration disabled', () => {
  const outcomes = runJobs(pull(true, 'synchronize', 'develop', ['ci:integration']), undefined, {
    result: 'success', outputs: { v2: 'true', v2_matrix: '{"include":[{}]}',
      integration: 'false', integration_matrix: '{"include":[{}]}' },
  });
  assert.equal(outcomes['v2-shards']?.result, 'success');
  assert.equal(outcomes.v2?.result, 'success');
  assert.equal(outcomes['integration-suite-linux']?.result, 'skipped');
});
