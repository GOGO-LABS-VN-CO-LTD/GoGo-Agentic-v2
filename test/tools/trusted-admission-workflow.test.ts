import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, join, resolve } from 'node:path';
import { test } from 'node:test';
import { bindJobs, executionSubject, gateStep, observedProducer, verifierJobs } from '../../tools/trusted-admission/control.ts';
import { hash, policyPath, policySchema, rosterDigest, schemaVersion } from '../../tools/trusted-admission/contract.ts';
import type { RequestManifest, ResultManifest } from '../../tools/trusted-admission/contract.ts';
import { legacyGateEvidence, requireCurrentDecisionRequest, requireLegacyPullRequest } from '../../tools/trusted-admission/e2e.ts';
import { guestResult, requireGuestImage } from '../../tools/trusted-admission/gate.ts';
import { masterTipCompletion } from '../../tools/trusted-admission/publisher.ts';
import type { GitHub, Job, Run } from '../../tools/trusted-admission/github.ts';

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
  id: 431, run_attempt: 1, workflow_id: source.id, path: source.path, head_sha: sha, head_branch: 'develop',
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

// Fields the run schema reads, copied from real GoGo-Agentic-v2 runs: controller 45012305782
// (pull_request_target, PR #103) and executor 45012343154 (workflow_run on develop 63f35b8).
const fixtureRun = (name: string) => JSON.parse(readFileSync(
  new URL(`../fixtures/trusted-admission/run-${name}.json`, import.meta.url), 'utf8',
)) as Run & { display_title: string };
const realController = fixtureRun('pull_request_target');
const realExecutor = fixtureRun('workflow_run');
const realDevelop = realExecutor.head_sha;
const controllerWorkflow = {
  id: realController.workflow_id, path: realController.path, ref: 'refs/heads/develop', revision: realDevelop, blob: 'b'.repeat(40),
} as const;
const executorWorkflow = { ...controllerWorkflow, id: realExecutor.workflow_id, path: realExecutor.path };

void test('TA-NEW-01 fixture lock: a real pull_request_target run reports the PR head, not the policy SHA', () => {
  assert.equal(realController.event, 'pull_request_target');
  assert.notEqual(realController.head_sha, realDevelop, 'PRT fixture must not carry head_sha === policy SHA');
  assert.equal(realController.display_title, `admission-request/103/${realController.head_sha}`);
  assert.equal(realExecutor.event, 'workflow_run');
  assert.equal(realExecutor.head_branch, 'develop');
});

void test('TA-NEW-01 authenticates the real pull_request_target controller by workflow, not by head_sha', () => {
  const repositoryId = realController.repository.id;
  assert.deepEqual(observedProducer(realController, controllerWorkflow, repositoryId, 'pull_request_target'), {
    runId: 45012305782, attempt: 1, repositoryId, event: 'pull_request_target',
    status: 'completed', conclusion: 'success', workflow: controllerWorkflow,
  });
  assert.equal(observedProducer(realExecutor, executorWorkflow, repositoryId, 'workflow_run').runId, 45012343154);
  for (const [name, foreign] of [
    ['push run of the same file', { event: 'push' }],
    ['pull_request run of the same file', { event: 'pull_request' }],
    ['another workflow id', { workflow_id: realController.workflow_id + 1 }],
    ['another workflow file', { path: '.github/workflows/ci.yml' }],
    ['YAML from a PR branch', { path: `${realController.path}@refs/heads/feature/x` }],
    ['fork head repository', { head_repository: { id: repositoryId + 1 } }],
    ['another repository', { repository: { id: repositoryId + 1 } }],
  ] as const) {
    assert.throws(() => observedProducer({ ...realController, ...foreign }, controllerWorkflow, repositoryId, 'pull_request_target'),
      /producer identity/, name);
  }
  for (const [name, foreign] of [
    ['workflow_run head_sha is not the policy revision', { head_sha: realController.head_sha }],
    ['workflow_run head_branch is not develop', { head_branch: 'feature/GOGO-19-worktree-lease' }],
    ['workflow_run head_branch is missing', { head_branch: null }],
    ['workflow_run of another event', { event: 'pull_request_target' }],
  ] as const) {
    assert.throws(() => observedProducer({ ...realExecutor, ...foreign }, executorWorkflow, repositoryId, 'workflow_run'),
      /producer identity/, name);
  }
  // The PRT run never passes as a workflow_run producer, and no other event is accepted.
  assert.throws(() => observedProducer(realController, controllerWorkflow, repositoryId, 'workflow_run'), /producer identity/);
  assert.throws(() => observedProducer({ ...realController, event: 'push' }, controllerWorkflow, repositoryId, 'push'),
    /producer identity/);
});

void test('TA-NEW-01 executionSubject binds a real controller request by candidate SHA and policy revision', async () => {
  // workflow() reads the protected blob with `git ls-tree <revision>` in cwd. Use this checkout's HEAD
  // (present on shallow CI checkouts too) in place of the fixture's develop SHA; every other field is real.
  const revision = execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
  const repositoryId = realController.repository.id;
  const executorRun: Run = { ...realExecutor, head_sha: revision };
  const digest = hash('policy');
  const request = (binding: Partial<RequestManifest['binding']> = {}): RequestManifest => ({
    schemaVersion, roster: [], controller: { runId: realController.id, attempt: realController.run_attempt }, nonce: hash('nonce'),
    binding: {
      target: 'develop', repositoryId, pullRequest: 103, scope: 'none', rosterDigest: rosterDigest([]),
      baseSha: revision, mergeBaseSha: 'f'.repeat(40), candidateSha: realController.head_sha, policySha: revision, policyVersion: 1,
      policyDigest: digest, targetDigest: digest, proposedDigest: digest, policyChanged: false, ...binding,
    },
  });
  const subject = (runs: { executor?: Partial<Run>; controller?: Partial<Run> }, manifest: RequestManifest) => {
    const requestText = JSON.stringify(manifest);
    const result: ResultManifest = {
      schemaVersion, nonce: manifest.nonce, executor: { runId: executorRun.id, attempt: 1 }, proofs: [], coordinatorCheckRunIds: [1, 2, 3],
      controllerArtifact: { runId: realController.id, attempt: 1, artifactId: 9, contentDigest: hash(requestText) },
    };
    const registered: Record<string, number> = {
      'actions/workflows/trusted-admission-controller.yml': realController.workflow_id,
      'actions/workflows/trusted-admission-executor.yml': realExecutor.workflow_id,
    };
    const gh = Object.assign(Object.create(null) as GitHub, {
      context: { id: repositoryId },
      json: (path: string) => registered[path] ?
        Promise.resolve({ id: registered[path], path: path.replace('actions/workflows/', '.github/workflows/'), state: 'active' }) :
        Promise.reject(new Error(`unexpected metadata read ${path}`)),
      run: (id: number) => Promise.resolve(id === executorRun.id ? { ...executorRun, ...runs.executor } :
        id === realController.id ? { ...realController, ...runs.controller } : Promise.reject(new Error('unknown run'))),
      artifact: (run: Run, name: string) => Promise.resolve(
        run.id === executorRun.id && name === 'admission-result-1' ?
          { artifact: { runId: run.id, attempt: 1, artifactId: 8, contentDigest: hash(JSON.stringify(result)) }, text: JSON.stringify(result) } :
          run.id === realController.id && name === 'admission-request-1' ?
            { artifact: result.controllerArtifact, text: requestText } : Promise.reject(new Error('unknown artifact'))),
    });
    return executionSubject(gh, revision, executorRun.id);
  };
  assert.deepEqual(await subject({}, request()), { repositoryId, target: 'develop', candidateSha: realController.head_sha });
  for (const [name, runs, manifest] of [
    ['controller head_sha differs from the request candidate', {}, request({ candidateSha: 'c'.repeat(40) })],
    ['request policy SHA is not the protected revision', {}, request({ policySha: 'd'.repeat(40) })],
    ['request base SHA is not the protected revision', {}, request({ baseSha: 'd'.repeat(40) })],
    ['controller push run of the same file', { controller: { event: 'push' } }, request()],
    ['controller with another workflow id', { controller: { workflow_id: 1 } }, request()],
    ['unsuccessful controller', { controller: { conclusion: 'failure' } }, request()],
    ['executor head_sha is not the revision', { executor: { head_sha: realController.head_sha } }, request()],
    ['executor head_branch is not develop', { executor: { head_branch: 'feature/x' } }, request()],
  ] as const) {
    assert.equal(await subject(runs, manifest), null, name);
  }
});

void test('TA-NEW-01b prepare admits a PR whose payload base.sha predates the protected develop tip', t => {
  const dir = mkdtempSync(join(tmpdir(), 'admission-prepare-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const env = { ...process.env, GIT_AUTHOR_DATE: '2026-11-22T00:00:00Z', GIT_COMMITTER_DATE: '2026-11-22T00:00:00Z' };
  const repo = join(dir, 'repo');
  mkdirSync(join(repo, 'tools/trusted-admission'), { recursive: true });
  const git = (...args: string[]) => execFileSync('git', args, { cwd: repo, env, encoding: 'utf8' }).trim();
  git('init', '--quiet', '--initial-branch=develop');
  git('config', 'user.name', 'Admission fixture');
  git('config', 'user.email', 'fixture@example.invalid');
  writeFileSync(join(repo, policyPath), readFileSync(resolve(import.meta.dirname, '../..', policyPath)));
  writeFileSync(join(repo, 'NOTES.md'), '# fixture\n');
  git('add', '--all');
  git('commit', '--quiet', '-m', 'old develop');
  const staleBase = git('rev-parse', 'HEAD');
  // The PR branched from the old develop and was not rebased (run 45012047265).
  git('checkout', '--quiet', '-b', 'candidate');
  writeFileSync(join(repo, 'NOTES.md'), '# fixture\n\nEdited by the PR.\n');
  git('add', '--all');
  git('commit', '--quiet', '-m', 'docs-only candidate');
  const candidate = git('rev-parse', 'HEAD');
  git('update-ref', 'refs/pull/103/head', candidate);
  git('checkout', '--quiet', 'develop');
  writeFileSync(join(repo, 'OTHER.md'), '# develop moved\n');
  git('add', '--all');
  git('commit', '--quiet', '-m', 'develop moved');
  const revision = git('rev-parse', 'HEAD');

  const repository = 'example/repository';
  const repositoryId = realController.repository.id;
  const remote = `https://github.com/${repository}.git`;
  // fetchObjects passes only PATH to git, so the remote is rewritten by a git shim on PATH.
  const bin = join(dir, 'bin');
  mkdirSync(bin);
  writeFileSync(join(bin, 'git'), [
    '#!/bin/sh',
    `for arg; do shift; if [ "$arg" = '${remote}' ]; then set -- "$@" '${repo}'; else set -- "$@" "$arg"; fi; done`,
    `PATH='${process.env.PATH ?? '/usr/bin:/bin'}' exec git "$@"`, '',
  ].join('\n'), { mode: 0o755 });
  const api = `https://api.github.com/repos/${repository}`;
  const responses = {
    [api]: { id: repositoryId, default_branch: 'develop' },
    [`${api}/branches/develop`]: { protected: true, commit: { sha: revision } },
    [`${api}/pulls/103`]: { number: 103, state: 'open', base: { ref: 'develop', repo: { id: repositoryId } }, head: { sha: candidate } },
  };
  const preload = join(dir, 'fake-api.mjs');
  writeFileSync(preload, `const responses = ${JSON.stringify(responses)};\n` +
    'globalThis.fetch = async input => { const url = String(input); if (!(url in responses)) throw new Error(`offline ${url}`);\n' +
    '  return Response.json(responses[url]); };\n');
  const eventFile = join(dir, 'event.json');
  writeFileSync(eventFile, JSON.stringify({ action: 'synchronize', repository: { id: repositoryId }, pull_request: {
    number: 103, head: { sha: candidate, ref: 'feature/GOGO-19-worktree-lease' }, base: { ref: 'develop', sha: staleBase },
  } }));
  const out = join(dir, 'request');
  const result = spawnSync(process.execPath, ['--import', import.meta.resolve('tsx'), '--import', preload,
    resolve(import.meta.dirname, '../../tools/trusted-admission/control.ts'), 'prepare', out], {
    cwd: repo, encoding: 'utf8', env: {
      ...env, PATH: `${bin}${delimiter}${process.env.PATH ?? ''}`, GH_TOKEN: 'offline-fixture',
      GITHUB_REPOSITORY: repository, GITHUB_REPOSITORY_ID: String(repositoryId), GITHUB_API_URL: 'https://api.github.com',
      GITHUB_WORKFLOW_SHA: revision, GITHUB_REF: 'refs/heads/develop', GITHUB_EVENT_PATH: eventFile,
      GITHUB_WORKFLOW_REF: `${repository}/.github/workflows/trusted-admission-controller.yml@refs/heads/develop`,
      GITHUB_RUN_ID: String(realController.id), GITHUB_RUN_ATTEMPT: '1',
    },
  });
  assert.equal(result.status, 0, result.stderr);
  const manifest = JSON.parse(readFileSync(join(out, 'manifest.json'), 'utf8')) as RequestManifest;
  assert.notEqual(staleBase, revision);
  assert.deepEqual({ ...manifest.binding, policyDigest: undefined, targetDigest: undefined, proposedDigest: undefined }, {
    target: 'develop', baseSha: revision, mergeBaseSha: staleBase, candidateSha: candidate, policySha: revision,
    policyVersion: policy.version, policyDigest: undefined, targetDigest: undefined, proposedDigest: undefined,
    policyChanged: false, scope: 'none', rosterDigest: rosterDigest([]), repositoryId, pullRequest: 103,
  });
  assert.deepEqual(manifest.controller, { runId: realController.id, attempt: 1 });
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
    const workflow = text.replace(/^run-name: admission-request\/[^\n]*\n/m, '');
    assert.doesNotMatch(workflow, /pull_request\.head|refs\/pull|head_sha|persist-credentials: true|:\s+write\b/);
    assert.deepEqual(text.match(/^        run: \|\n(?:^ {10}.+\n)+/gm), [
      '        run: |\n          npm ci --ignore-scripts --no-audit --no-fund\n' +
      `          node tools/trusted-admission/control.ts ${command} "$RUNNER_TEMP/admission-${command === 'prepare' ? 'request' : 'observation'}"\n`,
    ]);
    assert.equal([...text.matchAll(/^\s+run:/gm)].length, 1);
  }
});

void test('S4 evidence workflow uses a read-only job token and a bounded, isolated timeout canary', () => {
  const workflow = workflowText('e2e');
  assert.match(workflow, /\n  workflow_dispatch:/);
  assert.match(workflow, /timeout-canary:\n    name: S4 timeout canary[\s\S]*?timeout-minutes: 1\n/);
  assert.match(workflow, /name: Completion marker/);
  assert.match(workflow, /node tools\/trusted-admission\/e2e\.ts/);
  assert.match(workflow, /app_ready:[\s\S]*?default: false/);
  assert.match(workflow, /incomplete_run:[\s\S]*?control_run:/);
  assert.match(workflow, /options: \[adr, readme, mixed, runtime-rename, policy-edit\]/);
  assert.doesNotMatch(workflow, /secrets\.|environment:|:\s+write\b|pull_request\.head/);
  assert.deepEqual(workflow.match(/^ +ref:.*$/gm), ['          ref: ${{ github.workflow_sha }}']);
});

void test('S4 aggregate evidence binds PR, target, base and every expected legacy gate', () => {
  const binding: RequestManifest['binding'] = {
    repositoryId: 819, pullRequest: 82, target: 'master', baseSha: 'c'.repeat(40), mergeBaseSha: 'd'.repeat(40),
    candidateSha: 'e'.repeat(40), policySha: sha, policyVersion: 1, policyDigest: hash('policy'),
    targetDigest: hash('policy'), proposedDigest: hash('policy'), policyChanged: false, scope: 'full',
    rosterDigest: hash('roster'),
  };
  const legacy = { ...run, event: 'pull_request', head_sha: binding.candidateSha, pull_requests: [{
    number: binding.pullRequest, head: { ref: 'fixture', sha: binding.candidateSha },
    base: { ref: binding.target, sha: binding.baseSha },
  }] };
  assert.doesNotThrow(() => requireLegacyPullRequest(legacy, binding));
  assert.throws(() => requireLegacyPullRequest({ ...legacy, pull_requests: [{ ...legacy.pull_requests[0]!,
    base: { ref: 'develop', sha: binding.baseSha } }] }, binding));

  const slots = policy.roster.map(gate => gate.slot);
  const jobs = slots.map((name, index) => ({ ...job(200 + index, 300 + index), name }));
  assert.equal(legacyGateEvidence(jobs, slots).length, slots.length);
  assert.throws(() => legacyGateEvidence(jobs.slice(1), slots), /v2/);
  assert.throws(() => legacyGateEvidence(jobs, ['v2']), /integration-postgres/);
});

void test('S4 success rejects a journal request newer than the canonical decision request', () => {
  assert.doesNotThrow(() => requireCurrentDecisionRequest({ runId: 8, attempt: 1 },
    { request: { runId: 8, attempt: 1 } }));
  assert.throws(() => requireCurrentDecisionRequest({ runId: 9, attempt: 1 },
    { request: { runId: 8, attempt: 1 } }), /older admission request/);
});

void test('S4 master invalidation accepts only same-repository CI completions for protected master pushes', () => {
  const master = { ...run, path: '.github/workflows/ci.yml', event: 'push', head_branch: 'master' };
  assert.equal(masterTipCompletion(master, 819), true);
  assert.equal(masterTipCompletion({ ...master, head_branch: 'develop' }, 819), false);
  assert.equal(masterTipCompletion({ ...master, event: 'pull_request' }, 819), false);
  assert.equal(masterTipCompletion({ ...master, repository: { id: 1 } }, 819), false);
});

void test('S4 App evidence reports NOT RUN before the canary and S3 checkpoint', t => {
  const dir = mkdtempSync(join(tmpdir(), 'admission-e2e-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const event = join(dir, 'event.json');
  const summary = join(dir, 'summary.md');
  const output = join(dir, 'result');
  writeFileSync(event, JSON.stringify({ inputs: { scenario: 'app', app_ready: 'false' } }));
  const revision = execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
  const run = spawnSync(process.execPath, ['tools/trusted-admission/e2e.ts', output], {
    encoding: 'utf8', timeout: 5_000,
    env: {
      PATH: process.env.PATH, GH_TOKEN: 'unit-only', GITHUB_API_URL: 'https://api.github.com',
      GITHUB_REPOSITORY: 'example/fixture', GITHUB_REPOSITORY_ID: '1',
      GITHUB_EVENT_NAME: 'workflow_dispatch', GITHUB_EVENT_PATH: event, GITHUB_STEP_SUMMARY: summary,
      GITHUB_WORKFLOW_REF: 'example/fixture/.github/workflows/trusted-admission-e2e.yml@refs/heads/develop',
      GITHUB_REF: 'refs/heads/develop', GITHUB_WORKFLOW_SHA: revision, GITHUB_RUN_ID: '1', GITHUB_RUN_ATTEMPT: '1',
    },
  });
  assert.ifError(run.error);
  assert.equal(run.status, 0, run.stderr);
  assert.match(readFileSync(join(output, 'manifest.json'), 'utf8'), /"status": "NOT RUN"/);
  assert.match(readFileSync(summary, 'utf8'), /S4 app: NOT RUN/);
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

void test('GOGO-82 T2 executor enables KVM in its own step before the host gate it binds', () => {
  const suite = workflowText('executor').split('\n  suite:\n')[1]?.split('\n  collect:\n')[0];
  assert.ok(suite);
  assert.match(suite, /^    timeout-minutes: 36$/m);
  const steps = suite.split(/^ {6}- /m).slice(1);
  const kvm = steps.findIndex(step => step.startsWith('name: Enable KVM for the admission guest\n'));
  const host = steps.findIndex(step => step.startsWith('name: Admission host gate\n'));
  assert.ok(kvm >= 0 && host >= 0);
  assert.equal(kvm, host - 1);
  // GitHub numbers "Set up job" as step 1, so the gate's ordinal is its index plus two.
  assert.equal(host + 2, gateStep);
  const step = steps[kvm] ?? '';
  // A step-level condition could change how the runner numbers steps; the guard lives in the script.
  assert.doesNotMatch(step, /^ {8}if:/m);
  const script = step.split('        run: |\n')[1] ?? '';
  assert.deepEqual(script.trimEnd().split('\n').map(line => line.trim()), [
    'if [[ "$ADMISSION_SLOT" != none ]] && [[ "$(cat tools/trusted-admission/guest-image.json)" != null ]]; then',
    'echo \'KERNEL=="kvm", GROUP="kvm", MODE="0666", OPTIONS+="static_node=kvm"\' | sudo tee /etc/udev/rules.d/99-kvm4all.rules',
    'sudo udevadm control --reload-rules',
    'sudo udevadm trigger --name-match=kvm',
    'sudo udevadm settle',
    'test -w /dev/kvm',
    'fi',
  ]);
  assert.match(step, /^ {10}ADMISSION_SLOT: \$\{\{ matrix\.slot \}\}$/m);
});
