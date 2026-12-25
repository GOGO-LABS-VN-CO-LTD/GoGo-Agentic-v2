import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { appendFileSync, copyFileSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, delimiter, dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { fileURLToPath } from 'node:url';
import { parse } from 'yaml';
import { bindJobs, executionSubject, gateJob, hostGateLayouts, hostGateStep, observedProducer, verifierJobs, verifyExecution } from '../../tools/trusted-admission/control.ts';
import { pilotNamesFor, pilotTap } from './temporal-tap-fixtures.ts';
import { unitTap } from './unit-tap-fixtures.ts';
import { v2UnitShard } from '../../tools/ci-shards.ts';
import { failureReceiptSchema, gateCommand, hash, policyPath, policySchema, rosterDigest, schemaVersion } from '../../tools/trusted-admission/contract.ts';
import type { RequestManifest, ResultManifest } from '../../tools/trusted-admission/contract.ts';
import { legacyGateEvidence, requireCurrentDecisionRequest, requireLegacyPullRequest } from '../../tools/trusted-admission/e2e.ts';
import { guestResult, requireGuestImage } from '../../tools/trusted-admission/gate.ts';
import * as e2e from '../../tools/trusted-admission/e2e.ts';
import { fixtures } from '../../tools/trusted-admission/e2e-fixtures.ts';
import type { CheckWrite } from '../../tools/trusted-admission/app.ts';
import { GitHub } from '../../tools/trusted-admission/github.ts';
import type { Job, Run } from '../../tools/trusted-admission/github.ts';
import { approvalPolicyPath, approvalPolicySchema, canonicalName, decisionSchema, ledgerName,
  ledgerSchemaVersion } from '../../tools/trusted-admission/ledger.ts';
import type { CheckRun, Decision, Receipt } from '../../tools/trusted-admission/ledger.ts';
import { approve, ledger, markPending, onExecutorCompletion, publish, revoke, settleExecution, sweep, withLock } from '../../tools/trusted-admission/publisher.ts';
import type { Ctx } from '../../tools/trusted-admission/publisher.ts';
import { history, opsName, readOps } from '../../tools/trusted-admission/queue.ts';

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
// Step names exactly as the Jobs API reported them for executor suite jobs: GitHub-hosted run 45442344929
// (gate #5) and, with "Set up runner" inserted at #2, Blacksmith (#132, scope job 139058254219; gate #6).
const checkoutName = 'Run actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683';
const nodeName = 'Run actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020';
const hostedSuite = ['Set up job', checkoutName, nodeName, 'Enable KVM for the admission guest', 'Admission host gate'];
const blacksmithSuite = ['Set up job', 'Set up runner', ...hostedSuite.slice(1)];
const suiteSteps = (names: string[], gate: 'success' | 'failure' = 'success') => [
  ...names.map((name, index) => ({ name, number: index + 1, status: 'completed',
    conclusion: index === names.length - 1 ? gate : 'success' })),
  { name: 'Run actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02', number: names.length + 1,
    status: 'completed', conclusion: gate === 'success' ? 'success' : 'skipped' },
  { name: 'Complete job', number: names.length + 6, status: 'completed', conclusion: 'success' },
];
const job = (id: number, checkId: number): Job => ({
  id, run_id: run.id, run_attempt: run.run_attempt, head_sha: run.head_sha, check_run_url: `${api}/check-runs/${checkId}`,
  status: 'completed', conclusion: 'success', steps: suiteSteps(hostedSuite),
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

// Control code reads the protected workflow blobs with Git in its cwd (control.ts runtime()/workflow(), through
// github.ts git() and its stripped env). These cases therefore run in a Git fixture created and owned by the UID
// running the test, holding the protected workflow files at its HEAD: never in the checkout under test, which the
// admission guest keeps root-owned so that Git rightly refuses it (GOGO-82, run 45222692660).
const workflowDirectory = fileURLToPath(new URL('../../.github/workflows/', import.meta.url));
function gitFixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'admission-git-fixture-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const repo = join(dir, 'repo');
  mkdirSync(join(repo, '.github/workflows'), { recursive: true });
  const env = { ...process.env, GIT_AUTHOR_DATE: '2026-11-22T00:00:00Z', GIT_COMMITTER_DATE: '2026-11-22T00:00:00Z' };
  const git = (...args: string[]) => execFileSync('git', args, { cwd: repo, env, encoding: 'utf8' }).trim();
  git('init', '--quiet', '--initial-branch=develop');
  git('config', 'user.name', 'Admission fixture');
  git('config', 'user.email', 'fixture@example.invalid');
  for (const file of readdirSync(workflowDirectory).filter(name => name.startsWith('trusted-admission-'))) {
    copyFileSync(join(workflowDirectory, file), join(repo, '.github/workflows', file));
  }
  git('add', '--all');
  git('commit', '--quiet', '-m', 'protected workflows');
  return { repo, revision: git('rev-parse', 'HEAD') };
}

// A case whose control code reads Git from process.cwd() runs in its own child test process with the fixture as
// cwd, so no test changes the cwd of this process. The child re-runs exactly that case, unchanged.
const fixtureCase = 'V2_TA_GIT_FIXTURE_CASE';
function inOwnGitFixture() {
  const cwd = realpathSync(process.cwd());
  return basename(cwd) === 'repo' && basename(dirname(cwd)).startsWith('admission-git-fixture-')
    && dirname(dirname(cwd)) === realpathSync(tmpdir());
}
const tsxLoader = import.meta.resolve('tsx');
function inGitFixture(name: string, body: () => Promise<void>) {
  if (process.env[fixtureCase] !== undefined) {
    // The flag only selects a case inside its own Git fixture (gitFixture: <tmpdir>/admission-git-fixture-*/repo).
    // Anywhere else, the checkout root or any subdirectory included, every case fails instead of being dropped.
    if (!inOwnGitFixture()) {
      void test(name, () => assert.fail(`${fixtureCase} is set outside a Git fixture; the case would not run`));
    } else if (process.env[fixtureCase] === name) void test(name, body);
    return;
  }
  void test(name, t => {
    const { repo } = gitFixture(t);
    const pattern = `^${name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`;
    // NODE_TEST_CONTEXT would make the child report to this runner instead of printing its own TAP.
    const inherited = Object.fromEntries(Object.entries(process.env).filter(([key]) => key !== 'NODE_TEST_CONTEXT'));
    const child = spawnSync(process.execPath, ['--import', tsxLoader, '--test', '--test-reporter=tap',
      `--test-name-pattern=${pattern}`, fileURLToPath(import.meta.url)], {
      cwd: repo, env: { ...inherited, [fixtureCase]: name }, encoding: 'utf8', timeout: 120_000,
    });
    assert.ifError(child.error);
    assert.equal(child.status, 0, `${child.stdout}\n${child.stderr}`);
    assert.match(child.stdout, new RegExp(`^ok 1 - ${pattern.slice(1, -1)}$`, 'm'));
    assert.match(child.stdout, /^# pass 1$/m);
    assert.match(child.stdout, /^# fail 0$/m);
  });
}

inGitFixture('TA-NEW-01 executionSubject binds a real controller request by candidate SHA and policy revision', async () => {
  // workflow() reads the protected blob with `git ls-tree <revision>` in cwd: the Git fixture (inGitFixture).
  // Its HEAD stands in for the fixture's develop SHA; every other field is real.
  const revision = execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
  const repositoryId = realController.repository.id;
  const executorRun: Run = { ...realExecutor, head_sha: revision, conclusion: 'success',
    display_title: `admission-executor/${realController.id + 1}/1` };
  const digest = hash('policy');
  const request = (binding: Partial<RequestManifest['binding']> = {}): RequestManifest => ({
    schemaVersion, roster: [], controller: { runId: realController.id, attempt: realController.run_attempt }, nonce: hash('nonce'),
    binding: {
      target: 'develop', repositoryId, pullRequest: 103, scope: 'none', rosterDigest: rosterDigest([]),
      baseSha: revision, mergeBaseSha: 'f'.repeat(40), candidateSha: realController.head_sha, policySha: revision, policyVersion: 1,
      policyDigest: digest, targetDigest: digest, proposedDigest: digest, policyChanged: false, ...binding,
    },
  });
  const subject = (runs: { executor?: Partial<Run>; controller?: Partial<Run> }, manifest: RequestManifest,
    patch: Partial<ResultManifest> = {}, eventAttempt = 1) => {
    const requestText = JSON.stringify(manifest);
    const result: ResultManifest = {
      schemaVersion, nonce: manifest.nonce, executor: { runId: executorRun.id, attempt: 1 }, proofs: [], coordinatorCheckRunIds: [1, 2, 3],
      controllerArtifact: { runId: realController.id, attempt: 1, artifactId: 9, contentDigest: hash(requestText) }, ...patch,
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
            { artifact: { runId: realController.id, attempt: 1, artifactId: 9, contentDigest: hash(requestText) }, text: requestText } : Promise.reject(new Error('unknown artifact'))),
    });
    return executionSubject(gh, revision, { ...executorRun, run_attempt: eventAttempt });
  };
  assert.deepEqual(await subject({}, request()), { repositoryId, target: 'develop', candidateSha: realController.head_sha,
    request: request().controller, pullRequest: 103 });
  assert.equal(await subject({}, request(), {}, 2), null, 'executor event must match the recovered attempt');
  for (const patch of [
    { executor: { runId: executorRun.id + 1, attempt: 1 } }, { executor: { runId: executorRun.id, attempt: 2 } },
    { nonce: hash('another nonce') },
    { controllerArtifact: { ...request().controller, artifactId: 12, contentDigest: hash(JSON.stringify(request())) } },
  ]) assert.equal(await subject({}, request(), patch), null, 'unbound result cannot name the denial request');
  for (const [name, runs, manifest] of [
    ['controller head_sha differs from the request candidate', {}, request({ candidateSha: 'c'.repeat(40) })],
    ['request policy SHA is not the protected revision', {}, request({ policySha: 'd'.repeat(40) })],
    ['request base SHA is not the protected revision', {}, request({ baseSha: 'd'.repeat(40) })],
    ['controller push run of the same file', { controller: { event: 'push' } }, request()],
    ['controller with another workflow id', { controller: { workflow_id: 1 } }, request()],
    ['unsuccessful controller', { controller: { conclusion: 'failure' } }, request()],
    ['a later executor attempt cannot supply the subject for an older event', { executor: { run_attempt: 2 } }, request()],
    ['executor head_sha is not the revision', { executor: { head_sha: realController.head_sha } }, request()],
    ['executor head_branch is not develop', { executor: { head_branch: 'feature/x' } }, request()],
  ] as const) {
    assert.equal(await subject(runs, manifest), null, name);
  }
});

type FakeArtifacts = Record<string, { artifact: ResultManifest['controllerArtifact']; text: string }>;
function fakeApiPreload(dir: string, responses: Record<string, unknown>, artifacts: FakeArtifacts,
  jobsSequence?: { url: string; snapshots: unknown[] }) {
  const preload = join(dir, 'fake-api.mjs');
  writeFileSync(preload, `import { GitHub } from ${JSON.stringify(import.meta.resolve('../../tools/trusted-admission/github.ts'))};
const responses = ${JSON.stringify(responses)};
const sequence = ${JSON.stringify(jobsSequence)};
let reads = 0;
if (sequence) {
  const timeout = globalThis.setTimeout;
  globalThis.setTimeout = (callback, ms, ...args) => {
    if ([1000, 2000, 4000, 8000].includes(ms)) {
      process.stderr.write('jobs pause ' + ms + '\\n');
      return timeout(callback, 0, ...args);
    }
    return timeout(callback, ms, ...args);
  };
}
globalThis.fetch = async input => {
  const url = String(input);
  if (url === sequence?.url) {
    const snapshot = sequence.snapshots[Math.min(reads++, sequence.snapshots.length - 1)];
    process.stderr.write('jobs read\\n');
    return Response.json(snapshot);
  }
  if (!(url in responses)) throw new Error('offline ' + url);
  return Response.json(responses[url]);
};
const artifacts = ${JSON.stringify(artifacts)};
GitHub.prototype.artifact = async (run, name) => {
  const key = [run.id, run.run_attempt, name].join('/');
  if (!(key in artifacts)) throw new Error('missing artifact ' + key);
  return artifacts[key];
};`);
  return preload;
}

type FixtureChange = string | { path: string; before: string; after: string };
function preparedPullRequest(t: TestContext, ...changedFiles: FixtureChange[]) {
  const { repo } = gitFixture(t);
  const dir = dirname(repo);
  const env = { ...process.env, GIT_AUTHOR_DATE: '2026-11-22T00:00:00Z', GIT_COMMITTER_DATE: '2026-11-22T00:00:00Z' };
  mkdirSync(join(repo, 'tools/trusted-admission'), { recursive: true });
  const git = (...args: string[]) => execFileSync('git', args, { cwd: repo, env, encoding: 'utf8' }).trim();
  writeFileSync(join(repo, policyPath), readFileSync(resolve(import.meta.dirname, '../..', policyPath)));
  for (const change of changedFiles) {
    const file = typeof change === 'string' ? change : change.path;
    mkdirSync(dirname(join(repo, file)), { recursive: true });
    writeFileSync(join(repo, file), typeof change !== 'string' ? change.before : file.endsWith('.md') ? '# fixture\n' : '// fixture\n');
  }
  git('add', '--all');
  git('commit', '--quiet', '-m', 'old develop');
  const staleBase = git('rev-parse', 'HEAD');
  // The PR branched from the old develop and was not rebased (run 45012047265).
  git('checkout', '--quiet', '-b', 'candidate');
  for (const change of changedFiles) {
    const file = typeof change === 'string' ? change : change.path;
    writeFileSync(join(repo, file), typeof change !== 'string' ? change.after : file.endsWith('.md') ? '# fixture\n\nEdited by the PR.\n' : '// fixture\n// Edited by the PR.\n');
  }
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
  const responses: Record<string, unknown> = {
    [api]: { id: repositoryId, default_branch: 'develop' },
    [`${api}/branches/develop`]: { protected: true, commit: { sha: revision } },
    [`${api}/pulls/103`]: { number: 103, state: 'open', draft: false, base: { ref: 'develop', repo: { id: repositoryId } }, head: { sha: candidate } },
  };
  const eventFile = join(dir, 'event.json');
  const artifacts: FakeArtifacts = {};
  function control(command: 'prepare' | 'collect' | 'observe' | 'e2e', event: unknown, runId: number,
    extraEnv: NodeJS.ProcessEnv = {}, jobsSequence?: Parameters<typeof fakeApiPreload>[3]) {
    writeFileSync(eventFile, JSON.stringify(event));
    const preload = fakeApiPreload(dir, responses, artifacts, jobsSequence);
    const file = { prepare: 'controller', collect: 'executor', observe: 'observe', e2e: 'e2e' }[command];
    const out = mkdtempSync(join(dir, command));
    const args = command === 'e2e' ? ['e2e.ts', out] : ['control.ts', command, out];
    args[0] = resolve(import.meta.dirname, '../../tools/trusted-admission', args[0]!);
    const result = spawnSync(process.execPath, ['--import', tsxLoader, '--import', preload,
      ...args], {
      cwd: repo, encoding: 'utf8', env: {
        ...env, PATH: `${bin}${delimiter}${process.env.PATH ?? ''}`, GH_TOKEN: 'offline-fixture',
        GITHUB_REPOSITORY: repository, GITHUB_REPOSITORY_ID: String(repositoryId), GITHUB_API_URL: 'https://api.github.com',
        GITHUB_WORKFLOW_SHA: revision, GITHUB_REF: 'refs/heads/develop', GITHUB_EVENT_PATH: eventFile,
        GITHUB_EVENT_NAME: command === 'e2e' ? 'workflow_dispatch' : command === 'prepare' ? 'pull_request_target' : 'workflow_run',
        GITHUB_WORKFLOW_REF: `${repository}/.github/workflows/trusted-admission-${file}.yml@refs/heads/develop`,
        GITHUB_RUN_ID: String(runId), GITHUB_RUN_ATTEMPT: '1', GITHUB_STEP_SUMMARY: join(out, 'summary.md'), ...extraEnv,
      },
    });
    assert.ifError(result.error);
    return { ...result, manifestFile: join(out, 'manifest.json') };
  }
  const prepareEvent = { action: 'synchronize', repository: { id: repositoryId }, pull_request: {
    number: 103, head: { sha: candidate, ref: 'feature/GOGO-19-worktree-lease' }, base: { ref: 'develop', sha: staleBase },
  } };
  const result = control('prepare', prepareEvent, realController.id);
  assert.equal(result.status, 0, result.stderr);
  const requestText = readFileSync(result.manifestFile, 'utf8');
  const manifest = JSON.parse(requestText) as RequestManifest;
  function addArtifact(run: Run, name: string, artifactId: number, text: string) {
    const artifact = { runId: run.id, attempt: run.run_attempt, artifactId, contentDigest: hash(text) };
    artifacts[[run.id, run.run_attempt, name].join('/')] = { artifact, text };
    return artifact;
  }
  return { staleBase, revision, candidate, repositoryId, manifest, requestText, responses, addArtifact, control, prepareEvent };
}

void test('TA-NEW-01b prepare admits a PR whose payload base.sha predates the protected develop tip', t => {
  const { staleBase, revision, candidate, repositoryId, manifest } = preparedPullRequest(t, 'NOTES.md');
  assert.notEqual(staleBase, revision);
  assert.deepEqual({ ...manifest.binding, policyDigest: undefined, targetDigest: undefined, proposedDigest: undefined }, {
    target: 'develop', baseSha: revision, mergeBaseSha: staleBase, candidateSha: candidate, policySha: revision,
    policyVersion: policy.version, policyDigest: undefined, targetDigest: undefined, proposedDigest: undefined,
    policyChanged: false, scope: 'none', rosterDigest: rosterDigest([]), repositoryId, pullRequest: 103,
  });
  assert.deepEqual(manifest.controller, { runId: realController.id, attempt: 1 });
});

void test('#137 prepare binds ready_for_review to the current head and rejects a PR converted back to draft', t => {
  const { candidate, repositoryId, revision, responses, control, prepareEvent } = preparedPullRequest(t, 'NOTES.md');
  const event = { ...prepareEvent, action: 'ready_for_review', pull_request: { ...prepareEvent.pull_request, draft: false } };
  const ready = control('prepare', event, realController.id + 1);
  assert.equal(ready.status, 0, ready.stderr);
  assert.equal((JSON.parse(readFileSync(ready.manifestFile, 'utf8')) as RequestManifest).binding.candidateSha, candidate);
  responses[`${api}/pulls/103`] = { number: 103, state: 'open', draft: true,
    base: { ref: 'develop', repo: { id: repositoryId }, sha: revision }, head: { sha: candidate } };
  const reverted = control('prepare', event, realController.id + 2);
  assert.equal(reverted.status, 1, reverted.stderr);
  assert.match(reverted.stderr, /draft/);
  assert.throws(() => readFileSync(reverted.manifestFile), /ENOENT/);
});

function fixtureObservation(head: string, gate: RequestManifest['roster'][number], roster: RequestManifest['roster'], tap?: string) {
  const unit = v2UnitShard(gate.slot);
  const status = `admission-v1 ${head} 0\n`;
  if (gate.kind === 'check') return guestResult(head, gate, status, '', { command: gateCommand(gate, roster) });
  if (unit) return guestResult(head, gate, status, tap ?? unitTap(unit));
  const pilot = pilotNamesFor(gate.slot);
  const report = tap ?? (pilot ? pilotTap(pilot) : undefined);
  if (report !== undefined) return guestResult(head, gate, status, report);
  return { kind: 'tap', script: gate.script, title: gate.title, minimum: gate.minimum, suiteCount: 1,
    suitePassed: true, tests: gate.minimum, directPassed: gate.minimum, failed: 0, skipped: 0, todo: 0,
    requiredCase: gate.requiredCase, requiredCases: gate.requiredCases };
}

void test('#132 F-05 collect and verifyExecution bind the Blacksmith host gate to step 6', t => {
  const { revision, candidate, manifest, requestText, responses, addArtifact, control } = preparedPullRequest(t, 'README.md');
  const controller = { ...realController, head_sha: candidate };
  const executor = { ...realExecutor, head_sha: revision, conclusion: 'success' };
  for (const run of [controller, executor]) {
    responses[`${api}/actions/runs/${run.id}`] = run;
    responses[`${api}/actions/workflows/${basename(run.path)}`] = { id: run.workflow_id, path: run.path, state: 'active' };
  }
  const jobs: Job[] = ['plan', ...manifest.roster.map(gate => `Admission / ${gate.slot}`), 'collect'].map((name, i) => ({
    ...job(500 + i, 700 + i), name, run_id: executor.id, head_sha: revision,
    steps: name.startsWith('Admission / ') ? suiteSteps(blacksmithSuite) : [],
  }));
  responses[`${api}/actions/runs/${executor.id}/attempts/1/jobs?per_page=100&page=1`] = { total_count: jobs.length, jobs };
  const requestArtifact = addArtifact(controller, 'admission-request-1', 1, requestText);
  for (const [index, gate] of manifest.roster.entries()) {
    addArtifact(executor, `admission-job-1-${gate.slot}`, 2 + index, JSON.stringify({
      executor: { runId: executor.id, attempt: 1 }, requestArtifact, nonce: manifest.nonce,
      slot: gate.slot, checkRunId: 701 + index, measuredSha: candidate,
      observation: fixtureObservation(candidate, gate, manifest.roster),
    }));
  }
  const collect = (snapshots: { total_count: number; jobs: typeof jobs }[]) =>
    control('collect', { action: 'completed', workflow_run: controller }, executor.id, {
      ADMISSION_PLAN_CHECK_RUN_ID: '700', ADMISSION_CHECK_RUN_ID: String(701 + manifest.roster.length),
    }, { url: `${api}/actions/runs/${executor.id}/attempts/1/jobs?per_page=100&page=1`, snapshots });
  const suite = jobs[1]!;
  const gate = suite.steps.find(step => step.name === 'Admission host gate')!;
  const snapshot = (updated: typeof suite, count = jobs.length) => ({
    total_count: count, jobs: [jobs[0]!, updated, ...jobs.slice(2), ...(count > jobs.length ? [updated] : [])],
  });
  const pending = snapshot({ ...suite, steps: suite.steps.map(step => step === gate ? { ...step, status: 'in_progress', conclusion: null } : step) });
  const collected = collect([pending, snapshot(suite)]);
  assert.equal(collected.status, 0, collected.stderr);
  assert.equal(collected.stderr.trim(), 'jobs read\njobs pause 1000\njobs read');
  for (const [invalid, reads, error] of [
    [pending, 5, /Missing successful host gate/],
    [snapshot({ ...suite, steps: suite.steps.filter(step => step !== gate) }), 5, /Missing successful host gate/],
    [snapshot({ ...suite, steps: suite.steps.map(step => step === gate ? { ...step, conclusion: 'skipped' } : step) }), 1,
      /Missing successful host gate/],
    [snapshot({ ...suite, name: 'Admission / another-slot' }), 1, /artifact binding mismatch/],
    [snapshot({ ...suite, run_attempt: 2 }), 1, /foreign/],
    [snapshot(suite, jobs.length + 1), 1, /Duplicate executor jobs/],
  ] as const) {
    const rejected = collect([invalid]);
    assert.equal(rejected.status, 1, rejected.stderr);
    assert.match(rejected.stderr, error);
    assert.equal(rejected.stderr.match(/jobs read/g)?.length, reads);
    assert.throws(() => readFileSync(rejected.manifestFile), /ENOENT/);
  }
  const receiptText = readFileSync(collected.manifestFile, 'utf8');
  const receipt = JSON.parse(receiptText) as ResultManifest;
  assert.deepEqual(receipt.proofs.map(({ slot, gateStep }) => ({ slot, gateStep })),
    manifest.roster.map(gate => ({ slot: gate.slot, gateStep: 6 })));

  // observe invokes verifyExecution against the same Jobs API response for both receipts.
  const observe = (text: string) => {
    addArtifact(executor, 'admission-result-1', 30, text);
    return control('observe', { action: 'completed', workflow_run: executor }, 900);
  };
  const verified = observe(receiptText);
  assert.equal(verified.status, 0, verified.stderr);
  const { verifiedJobs } = JSON.parse(readFileSync(verified.manifestFile, 'utf8')) as Awaited<ReturnType<typeof verifyExecution>>;
  assert.deepEqual(verifiedJobs, manifest.roster.map((gate, index) => ({ slot: gate.slot, jobId: 501 + index, gateStep: 6 })));

  receipt.proofs[0]!.gateStep = 5;
  const denied = observe(JSON.stringify(receipt));
  assert.equal(denied.status, 1, denied.stderr);
  assert.equal(denied.stderr.trim(), 'Admission error: Execution proof binding mismatch for v2');
});

function collectFixture(prepared: ReturnType<typeof preparedPullRequest>, tapBySlot: Record<string, string> = {}) {
  const { revision, candidate, manifest, requestText, responses, addArtifact, control } = prepared;
  const controller = { ...realController, head_sha: candidate };
  const executor = { ...realExecutor, head_sha: revision, conclusion: 'success' };
  const incomplete = { ...executor, id: executor.id + 1, conclusion: 'failure' };
  for (const run of [controller, executor, incomplete]) {
    responses[`${api}/actions/runs/${run.id}`] = run;
    responses[`${api}/actions/workflows/${basename(run.path)}`] = { id: run.workflow_id, path: run.path, state: 'active' };
  }
  const requestArtifact = addArtifact(controller, 'admission-request-1', 1, requestText);
  for (const run of [executor, incomplete]) {
    const jobs: Job[] = manifest.roster.map((gate, index) => {
      const ok = run === executor || index === 0;
      const checkRunId = 710 + index;
      if (ok) {
        const observation = fixtureObservation(candidate, gate, manifest.roster, tapBySlot[gate.slot]);
        addArtifact(run, `admission-job-1-${gate.slot}`, 10 + index, JSON.stringify({
          executor: { runId: run.id, attempt: 1 }, requestArtifact, nonce: manifest.nonce,
          slot: gate.slot, checkRunId, measuredSha: candidate, observation,
        }));
      }
      return { ...job(510 + index, checkRunId), name: `Admission / ${gate.slot}`, run_id: run.id, head_sha: revision,
        conclusion: ok ? 'success' : 'failure', steps: suiteSteps(blacksmithSuite, ok ? 'success' : 'failure') };
    });
    jobs.push(...['plan', 'collect'].map((name, index) => ({ ...job(500 + index, 700 + index),
      name, run_id: run.id, head_sha: revision, conclusion: 'success' })));
    responses[`${api}/actions/runs/${run.id}/attempts/1/jobs?per_page=100&page=1`] = { total_count: jobs.length, jobs };
  }
  const collected = control('collect', { action: 'completed', workflow_run: controller }, executor.id, {
    ADMISSION_PLAN_CHECK_RUN_ID: '700', ADMISSION_CHECK_RUN_ID: '701',
  });
  assert.equal(collected.status, 0, collected.stderr);
  addArtifact(executor, 'admission-result-1', 30, readFileSync(collected.manifestFile, 'utf8'));
  return { controller, executor, incomplete };
}

for (const [slot, afterFirstRaise] of [
  ['integration-postgres-b-recovery', false],
  ['integration-postgres-b-recovery', true],
  ['integration-temporal-pilot-critique-a', false],
] as const) {
  void test(`#426 controller, executor and publisher admit an approved extra case in ${slot}${afterFirstRaise ? ' after the first raise merged' : ''}`, async t => {
    const active = policy.roster.find(entry => entry.slot === slot);
    assert.ok(active?.kind === 'tap');
    const gate = afterFirstRaise ? { ...active, minimum: active.minimum + 1 } : active;
    const pilotNames = pilotNamesFor(slot);
    const names = [...(pilotNames ?? gate.requiredCases ?? [])];
    while (names.length < gate.minimum) names.push(`existing case ${names.length + 1}`);
    names.push('new case');
    const tap = pilotNames ? pilotTap(names) : [
      `# Subtest: ${gate.title}`, ...names.map((name, i) => `    ok ${i + 1} - ${name}`),
      `    1..${names.length}`, `ok 1 - ${gate.title}`, '1..1', `# tests ${names.length}`, '# fail 0', '# skipped 0', '# todo 0',
    ].join('\n');
    const effective = { ...gate, minimum: names.length, ...(pilotNames && { pilotCases: names }) };
    const base = { ...policy, roster: [policy.roster[0]!, gate] };
    const proposal = { ...base, version: base.version + 1, gateVersion: base.gateVersion + 1, roster: [
      base.roster[0], { ...effective, title: 'candidate title', script: 'candidate', requiredCases: ['candidate requirement'] },
      { ...gate, slot: 'integration-new', script: 'candidate' },
    ] };
    // The same TAP must fail when the Owner is offered a policy edit without the matching expectations.
    const unchanged = preparedPullRequest(t, { path: policyPath, before: JSON.stringify(base),
      after: JSON.stringify({ ...base, version: proposal.version }) });
    assert.throws(() => collectFixture(unchanged, { [slot]: tap }),
      pilotNames ? /add 'new case' to the protected list/ : new RegExp(`raise ${slot} minimum ${gate.minimum} -> ${names.length}`));
    const prepared = preparedPullRequest(t, { path: policyPath, before: JSON.stringify(base), after: JSON.stringify(proposal) });
    const { manifest, candidate, control } = prepared;
    const { executor } = collectFixture(prepared, { [slot]: tap });
    assert.deepEqual(manifest.roster, [base.roster[0], effective]);
    assert.equal(manifest.binding.policyVersion, base.version);
    const verify = () => {
      const observed = control('observe', { action: 'completed', workflow_run: executor }, 900);
      assert.equal(observed.status, 0, observed.stderr);
      return JSON.parse(readFileSync(observed.manifestFile, 'utf8')) as Receipt;
    };
    const receipt = verify();
    assert.deepEqual(receipt.binding, manifest.binding);
    assert.equal(receipt.binding.rosterDigest, rosterDigest([policy.roster[0]!, effective]));
    const { repositoryId, target, candidateSha } = receipt.binding;
    const subject = { repositoryId, target, candidateSha };
    const { ctx } = appCheckFixture(subject, approvalPolicySchema.parse(JSON.parse(
      readFileSync(resolve(import.meta.dirname, '../..', approvalPolicyPath), 'utf8'))), () => new Date('2026-12-10T00:00:00Z'));
    const denied = await settleExecution(ctx, { ...subject, pullRequest: 103, request: manifest.controller }, receipt);
    assert.equal(denied?.admit, false);
    const owner = ctx.policy.ownerIds![0]!;
    const input = { candidate_sha: candidate, scope: manifest.binding.scope, proposed_digest: manifest.binding.proposedDigest,
      review_ref: 'https://github.com/example/repository/pull/103#pullrequestreview-83', ttl_hours: '6' };
    const dispatch = { runId: 700, runAttempt: 1, eventName: 'workflow_dispatch', actorId: owner,
      senderId: owner, actor: 'owner', triggeringActor: 'owner' };
    await assert.rejects(approve(ctx, receipt.binding, { ...input, proposed_digest: receipt.binding.policyDigest }, owner, dispatch),
      /Approval digest differs/);
    await assert.rejects(approve(ctx, receipt.binding, { ...input, candidate_sha: prepared.revision }, owner, dispatch),
      /Approval SHA differs/);
    const admitted = await approve(ctx, receipt.binding, input, owner, dispatch, () => Promise.resolve(verify()));
    assert.equal(admitted?.admit, true);
  });
}

void test('S4b Ready fixture uses a bound executor receipt without a legacy integration run', t => {
  const prepared = preparedPullRequest(t, ...fixtures.mixed.paths);
  const { candidate, manifest, responses, control } = prepared;
  const { controller, executor, incomplete } = collectFixture(prepared);
  const inputs = { scenario: 'aggregate-only', fixture: 'mixed', branch: 'develop', pull_request: '103',
    candidate_sha: candidate, evidence_run: '', incomplete_run: String(incomplete.id), control_run: String(executor.id) };
  const rehearse = () => control('e2e', { inputs }, 900);
  const accepted = rehearse();
  assert.equal(accepted.status, 0, accepted.stderr);
  const { status, result } = JSON.parse(readFileSync(accepted.manifestFile, 'utf8')) as {
    status: string;
    result: { baseline: unknown; control: { binding: RequestManifest['binding'] }; negative: { fault: string } };
  };
  assert.equal(status, 'PASS');
  assert.equal(result.baseline, null);
  assert.deepEqual(result.control.binding, manifest.binding);
  assert.equal(result.negative.fault, 'Missing successful host gate');

  const controllerRoute = `${api}/actions/runs/${controller.id}`;
  responses[controllerRoute] = { ...controller, head_sha: 'f'.repeat(40) };
  const wrongHead = rehearse();
  assert.equal(wrongHead.status, 1, wrongHead.stderr);
  assert.match(wrongHead.stderr, /Foreign or invalid controller request/);
  responses[controllerRoute] = controller;
  responses[`${api}/actions/runs/${executor.id}`] = { ...executor, workflow_id: executor.workflow_id + 1 };
  const wrongProducer = rehearse();
  assert.equal(wrongProducer.status, 1, wrongProducer.stderr);
  assert.match(wrongProducer.stderr, /Executor workflow producer identity mismatch/);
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
    const workflow = text.replace(/^run-name: >-\n(?:^ {2}\S.*\n)+/m, '');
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
  // The roster size lives in the protected policy.json only.
  assert.doesNotMatch(workflow, /\b(?:five|six|[0-9]+)[ -]shards?\b/i);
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
  assert.equal(legacyGateEvidence(jobs, slots, slots).length, slots.length);
  assert.throws(() => legacyGateEvidence(jobs.slice(1), slots, slots), /v2/);
  assert.throws(() => legacyGateEvidence(jobs, e2e.expectedSlots(policy, fixtures.readme), slots), /integration-postgres-a/);
  assert.throws(() => legacyGateEvidence(jobs, ['not-a-gate'], slots), /protected roster/);
});

void test('S4 App replay binds revocation to the prior check ID and permits duplicate retirement', async t => {
  const subject = { repositoryId: 819, target: 'develop', candidateSha: sha } as const;
  const appId = 5861007;
  const prior = { id: 100, externalId: 'canonical', conclusion: 'success' };
  const kept = { id: 101, externalId: 'canonical', conclusion: 'failure' };
  const failure: CheckRun = {
    id: kept.id, name: 'trusted-admission/develop', head_sha: subject.candidateSha,
    external_id: 'canonical', status: 'completed', conclusion: 'failure',
    url: `${api}/check-runs/${kept.id}`, app: { id: appId }, output: { title: 'Denied', summary: null },
  };
  const patched = { ...failure, id: prior.id, url: `${api}/check-runs/${prior.id}` };
  const retired = { ...patched, name: 'trusted-admission-retired/develop', external_id: 'retired' };
  const replay = (priorChecks: (typeof prior)[], latest: CheckRun, readBack: CheckRun) =>
    e2e.appCheckTransition({ subject, checks: priorChecks }, subject, latest, appId, {
      repoApi: api,
      get: id => {
        assert.equal(id, readBack.id);
        return Promise.resolve(readBack);
      },
    });

  await t.test('rejects a replacement ID after a single canonical success', async () => {
    await assert.rejects(replay([prior], failure, retired), /Expected failure on the prior canonical check ID/);
  });
  await t.test('accepts an in-place success-to-failure PATCH', async () => {
    assert.deepEqual(await replay([prior], patched, patched), {
      before: prior, after: { id: prior.id, externalId: 'canonical', conclusion: 'failure' },
    });
  });
  await t.test('accepts retirement when both IDs existed in the prior duplicate snapshot', async () => {
    assert.deepEqual(await replay([prior, kept], failure, retired), {
      before: prior, after: { id: prior.id, externalId: 'retired', conclusion: 'failure' },
    });
  });
  await t.test('rejects a new failure ID outside the prior duplicate snapshot even when the older check is retired', async () => {
    const replacement = { ...failure, id: 102, url: `${api}/check-runs/102` };
    await assert.rejects(replay([prior, kept], replacement, retired), /Expected both check IDs in the prior duplicate snapshot/);
  });
});

void test('S4 success rejects a journal request newer than the canonical decision request', () => {
  assert.doesNotThrow(() => requireCurrentDecisionRequest({ runId: 8, attempt: 1 },
    { request: { runId: 8, attempt: 1 } }));
  assert.throws(() => requireCurrentDecisionRequest({ runId: 9, attempt: 1 },
    { request: { runId: 8, attempt: 1 } }), /older admission request/);
});

function runAppEvidence(repo: string, revision: string, inputs: Record<string, string>, preload?: string) {
  const dir = mkdtempSync(join(dirname(repo), 'app-run-'));
  const event = join(dir, 'event.json');
  const summary = join(dir, 'summary.md');
  const output = join(dir, 'result');
  writeFileSync(event, JSON.stringify({ inputs: { scenario: 'app', ...inputs } }));
  const repository = 'example/repository';
  const run = spawnSync(process.execPath, [
    ...(preload ? ['--import', tsxLoader, '--import', preload] : []),
    fileURLToPath(new URL('../../tools/trusted-admission/e2e.ts', import.meta.url)), output,
  ], {
    cwd: repo, encoding: 'utf8', timeout: 5_000,
    env: {
      PATH: process.env.PATH, GH_TOKEN: 'unit-only', GITHUB_API_URL: 'https://api.github.com',
      GITHUB_REPOSITORY: repository, GITHUB_REPOSITORY_ID: '819',
      GITHUB_EVENT_NAME: 'workflow_dispatch', GITHUB_EVENT_PATH: event, GITHUB_STEP_SUMMARY: summary,
      GITHUB_WORKFLOW_REF: `${repository}/.github/workflows/trusted-admission-e2e.yml@refs/heads/develop`,
      GITHUB_REF: 'refs/heads/develop', GITHUB_WORKFLOW_SHA: revision, GITHUB_RUN_ID: '1', GITHUB_RUN_ATTEMPT: '1',
    },
  });
  assert.ifError(run.error);
  assert.equal(run.status, 0, run.stderr);
  return { manifest: readFileSync(join(output, 'manifest.json'), 'utf8'), summary: readFileSync(summary, 'utf8') };
}

void test('S4 App evidence reports NOT RUN before the canary and S3 checkpoint', t => {
  const { repo, revision } = gitFixture(t);
  const result = runAppEvidence(repo, revision, { app_ready: 'false' });
  assert.match(result.manifest, /"status": "NOT RUN"/);
  assert.match(result.summary, /S4 app: NOT RUN/);
});

void test('S4 App evidence records the check transition from prior_run', t => {
  const { repo, revision } = gitFixture(t);
  const policyText = readFileSync(resolve(import.meta.dirname, '../..', approvalPolicyPath), 'utf8');
  const approvalPolicy = approvalPolicySchema.parse(JSON.parse(policyText));
  mkdirSync(dirname(join(repo, approvalPolicyPath)), { recursive: true });
  writeFileSync(join(repo, approvalPolicyPath), policyText);

  const subject = { repositoryId: 819, target: 'develop', candidateSha: sha } as const;
  const before = { id: 100, externalId: 'canonical', conclusion: 'success' };
  const decision: Decision = {
    ...subject, schemaVersion: ledgerSchemaVersion, generation: 1, admit: false, reason: 'fixture denial',
    approvalPolicyVersion: approvalPolicy.version, pullRequest: 82, request: null, evaluation: null, executor: null,
    proofJobIds: [], approval: null, invalidateBy: null, decidedAt: '2026-11-22T00:00:00.000Z',
  };
  const check: CheckRun = {
    id: before.id, name: 'trusted-admission/develop', head_sha: sha, external_id: before.externalId,
    status: 'completed', conclusion: 'failure', url: `${api}/check-runs/${before.id}`,
    app: { id: approvalPolicy.appId }, output: { title: 'Denied', summary: JSON.stringify(decision) },
  };
  const priorRun: Run = {
    ...run, id: 77, run_attempt: 2, workflow_id: 55, path: '.github/workflows/trusted-admission-e2e.yml',
    event: 'workflow_dispatch', head_sha: revision,
  };
  const text = JSON.stringify({ scenario: 'app', status: 'PASS', result: { subject, checks: [before] } });
  const artifact = { runId: priorRun.id, attempt: priorRun.run_attempt, artifactId: 1, contentDigest: hash(text) };
  const listing = (name: string, filter: 'all' | 'latest', checks: CheckRun[]) => {
    const query = new URLSearchParams({ check_name: name, filter, app_id: String(approvalPolicy.appId), per_page: '100' });
    if (filter === 'all') query.set('page', '1');
    return [`${api}/commits/${sha}/check-runs?${query}`, { total_count: checks.length, check_runs: checks }] as const;
  };
  const preload = fakeApiPreload(dirname(repo), {
    [`${api}/pulls/82`]: {
      number: 82, state: 'open', draft: false, base: { ref: subject.target, repo: { id: subject.repositoryId } }, head: { sha },
      mergeable: false, mergeable_state: 'blocked', merge_commit_sha: null,
    },
    [check.url]: check,
    ...Object.fromEntries([
      listing(check.name, 'all', [check]), listing(check.name, 'latest', [check]),
      listing('trusted-admission-ledger/develop', 'all', []), listing('trusted-admission-ops/develop', 'all', []),
    ]),
    [`${api}/actions/workflows/trusted-admission-e2e.yml`]: { id: priorRun.workflow_id, path: priorRun.path },
    [`${api}/actions/runs/${priorRun.id}`]: priorRun,
    [`${api}/compare/${revision}...${revision}`]: { status: 'identical' },
  }, { [`${priorRun.id}/${priorRun.run_attempt}/admission-e2e-${priorRun.run_attempt}`]: { artifact, text } });
  const { manifest } = runAppEvidence(repo, revision, {
    app_ready: 'true', app_expected: 'failure', branch: subject.target, pull_request: '82', candidate_sha: sha,
    prior_run: String(priorRun.id),
  }, preload);
  const evidence = JSON.parse(manifest) as { status: string; result: { transition?: unknown } };
  assert.equal(evidence.status, 'PASS');
  assert.deepEqual(evidence.result.transition, {
    prior: artifact, before, after: { id: check.id, externalId: check.external_id, conclusion: check.conclusion },
  });
});

function appCheckFixture(subject: Ctx['subject'], policy: Ctx['policy'], now: Ctx['now']) {
  const appId = policy.appId;
  const runs = new Map<number, CheckRun>();
  const save = (id: number, headSha: string, body: CheckWrite) => {
    const check = {
      id, name: body.name, head_sha: headSha, external_id: body.external_id,
      status: body.conclusion === null ? 'queued' : 'completed', conclusion: body.conclusion,
      url: `${api}/check-runs/${id}`, app: { id: appId }, output: { title: body.title, summary: body.summary },
    };
    runs.set(id, check);
    return Promise.resolve(check);
  };
  const list = (headSha: string, checkName: string) =>
    [...runs.values()].filter(check => check.head_sha === headSha && check.name === checkName);
  const ctx: Ctx = {
    subject, policy, now, jobDeadline: Infinity,
    sleep: () => assert.fail('Unexpected wait for the writer slot'),
    fresh: () => Promise.resolve(), isLatest: () => Promise.resolve(true),
    checks: {
      repoApi: api, list: (headSha, checkName) => Promise.resolve(list(headSha, checkName)),
      get: id => Promise.resolve(runs.get(id)!),
      create: (headSha, body) => save(100 + runs.size, headSha, body),
      update: (id, body) => save(id, runs.get(id)!.head_sha, body),
    },
  };
  return { ctx, runs, list };
}

async function appExpiryFixture(t: TestContext, signedMargin?: number) {
  const { repo, revision } = gitFixture(t);
  const policyText = readFileSync(resolve(import.meta.dirname, '../..', approvalPolicyPath), 'utf8');
  const approvalPolicy = approvalPolicySchema.parse(JSON.parse(policyText));
  mkdirSync(dirname(join(repo, approvalPolicyPath)), { recursive: true });
  writeFileSync(join(repo, approvalPolicyPath), policyText);

  const subject = { repositoryId: 819, target: 'develop', candidateSha: sha } as const;
  const appId = approvalPolicy.appId;
  const pr = 82;
  const name = canonicalName(subject.target);
  let now = new Date(signedMargin === undefined ? '2026-11-22T00:00:00.000Z' : '2026-11-21T22:08:00.000Z');
  const { ctx, runs, list } = appCheckFixture(subject,
    { ...approvalPolicy, invalidateMarginMinutes: signedMargin ?? approvalPolicy.invalidateMarginMinutes }, () => now);
  const active = hash('protected policy');
  const proposed = hash('proposed policy');
  const receipt: Receipt = {
    binding: {
      ...subject, pullRequest: pr, scope: 'full', baseSha: revision, mergeBaseSha: revision,
      policySha: revision, policyVersion: 1, policyDigest: active, targetDigest: active, proposedDigest: proposed,
      policyChanged: true, rosterDigest: rosterDigest(policy.roster),
    },
    controllerArtifact: { runId: 800, attempt: 1 }, executorArtifact: { runId: 900, attempt: 1 },
    verifiedJobs: policy.roster.map((_, index) => ({ jobId: 1000 + index })),
  };
  const owner = approvalPolicy.ownerIds![0]!;
  await approve(ctx, receipt.binding, { candidate_sha: sha, scope: 'full', proposed_digest: proposed,
    review_ref: 'https://github.com/example/repository/pull/82#pullrequestreview-83', ttl_hours: '6' }, owner,
  { runId: 700, runAttempt: 1, eventName: 'workflow_dispatch', actorId: owner,
    senderId: owner, actor: 'owner', triggeringActor: 'owner' });
  await withLock(ctx, 'publish', receipt.controllerArtifact, held => publish(ctx, held, receipt));
  const before = list(sha, name)[0]!;
  assert.ok(before.output.summary);
  const admitted = decisionSchema.parse(JSON.parse(before.output.summary));
  assert.equal(before.conclusion, 'success');
  assert.ok(admitted.approval && admitted.invalidateBy);
  const priorRun: Run = {
    ...run, id: 77, run_attempt: 2, workflow_id: 55, path: '.github/workflows/trusted-admission-e2e.yml',
    event: 'workflow_dispatch', head_sha: revision,
  };
  const priorResult = {
    subject, pr, appId, checkedAt: now.toISOString(), decision: admitted, latestId: before.id,
    checks: [{ id: before.id, externalId: before.external_id, conclusion: before.conclusion }],
  };
  ctx.policy = approvalPolicy;
  const listing = (checkName: string, filter: 'all' | 'latest', checks: CheckRun[]) => {
    const query = new URLSearchParams({ check_name: checkName, filter, app_id: String(appId), per_page: '100' });
    if (filter === 'all') query.set('page', '1');
    return [`${api}/commits/${sha}/check-runs?${query}`, { total_count: checks.length, check_runs: checks }] as const;
  };
  function verify(mode: string, { pullRequest = pr, prior = mode !== 'newest-failed', latest }: {
    pullRequest?: number; prior?: boolean; latest?: CheckRun;
  } = {}) {
    const text = JSON.stringify({ schemaVersion: 1, scenario: 'app', status: 'PASS', repositoryId: subject.repositoryId,
      revision, runId: priorRun.id, attempt: priorRun.run_attempt, result: priorResult });
    const artifact = { runId: priorRun.id, attempt: priorRun.run_attempt, artifactId: 1, contentDigest: hash(text) };
    const canonical = list(sha, name);
    const preload = fakeApiPreload(dirname(repo), {
      [`${api}/pulls/${pullRequest}`]: { number: pullRequest, state: 'open', draft: false,
        base: { ref: subject.target, repo: { id: subject.repositoryId } }, head: { sha },
        mergeable: false, mergeable_state: 'blocked', merge_commit_sha: null },
      ...Object.fromEntries([...runs.values()].map(check => [check.url, check])),
      ...Object.fromEntries([
        listing(name, 'all', [...canonical].reverse()), listing(name, 'latest', latest ? [latest] : canonical.slice(-1)),
        listing(ledgerName(subject.target), 'all', list(sha, ledgerName(subject.target))),
        listing(opsName(subject.target), 'all', list(sha, opsName(subject.target))),
      ]),
      [`${api}/actions/workflows/trusted-admission-e2e.yml`]: { id: priorRun.workflow_id, path: priorRun.path },
      [`${api}/actions/runs/${priorRun.id}`]: priorRun,
      [`${api}/compare/${revision}...${revision}`]: { status: 'identical' },
    }, { [`${priorRun.id}/${priorRun.run_attempt}/admission-e2e-${priorRun.run_attempt}`]: { artifact, text } });
    appendFileSync(preload, `\nimport { mock } from 'node:test';
mock.timers.enable({ apis: ['Date'], now: ${now.getTime()} });\n`);
    const { manifest } = runAppEvidence(repo, revision, {
      app_ready: 'true', app_expected: mode, branch: subject.target, pull_request: String(pullRequest),
      candidate_sha: sha, ...(prior ? { prior_run: String(priorRun.id) } : {}),
    }, preload);
    return JSON.parse(manifest) as { status: string; result: {
      decision: Decision; checkedAt: string; latestId: number;
      checks: { id: number; conclusion: string }[];
      transition?: { before: { id: number }; after: { id: number } };
      expiry?: { approvalId: string; invalidateBy: string; effectiveInvalidateBy: string; expiresAt: string;
        readBackAt: string; sweepDoneId: number };
    } };
  }
  return { ctx, owner, active, admitted, deadline: Date.parse(admitted.invalidateBy), before, runs, verify,
    moveClock: (ms: number) => { now = new Date(ms); } };
}

void test('#412 Astra F-03 expiry harness accepts an older signed deadline and proves UTC read-back before expiry', async t => {
  const { ctx, active, admitted, before, verify, moveClock } = await appExpiryFixture(t, 120);
  assert.equal(admitted.invalidateBy, '2026-11-22T02:08:00.000Z');
  assert.equal(admitted.approval?.expiresAt, '2026-11-22T04:08:00.000Z');
  moveClock(Date.parse('2026-11-22T00:17:00.000Z'));
  assert.equal(await sweep(ctx, active), 'lowered');
  moveClock(Date.parse('2026-11-22T00:17:01.000Z'));
  const { status, result } = verify('expiry');
  assert.equal(status, 'PASS');
  assert.equal(result.transition?.after.id, before.id);
  assert.equal(result.expiry?.invalidateBy, admitted.invalidateBy);
  assert.equal(result.expiry?.effectiveInvalidateBy, '2026-11-22T00:08:00.000Z');
  assert.equal(result.expiry?.readBackAt, '2026-11-22T00:17:01.000Z');
  moveClock(Date.parse(admitted.approval.expiresAt));
  assert.throws(() => verify('expiry'), /Canonical failure was read back at or after expiresAt/);
});

void test('S4 expiry proof rejects a real revoke on the same PR, SHA and canonical ID', async t => {
  const { ctx, owner, admitted, deadline, before, verify, moveClock } = await appExpiryFixture(t);
  moveClock(deadline);
  await revoke(ctx, admitted.approval!.approvalId, owner);
  assert.throws(() => verify('expiry'), /Expected approval deadline reached/);
  const { status, result } = verify('failure');
  assert.equal(status, 'PASS');
  assert.equal(result.decision.reason, 'approval revoked');
  assert.equal(result.transition?.after.id, before.id);
});

void test('S4 expiry proof rejects a revocation tombstone recorded after the sweep', async t => {
  const { ctx, owner, active, admitted, deadline, before, verify, moveClock } = await appExpiryFixture(t);
  const approvalId = admitted.approval!.approvalId;
  moveClock(deadline);
  assert.equal(await sweep(ctx, active), 'lowered');
  const expired = await ctx.checks.get(before.id);
  assert.equal(verify('expiry').status, 'PASS');

  await revoke(ctx, approvalId, owner);
  assert.ok((await ledger(ctx)).some(entry => entry.type === 'revoke' && entry.approvalId === approvalId));
  assert.deepEqual(await ctx.checks.get(before.id), expired);
  assert.throws(() => verify('expiry'), /approval revoked/);

  const { status, result } = verify('failure');
  assert.equal(status, 'PASS');
  assert.equal(result.decision.reason, 'approval deadline reached');
  assert.equal(result.transition?.after.id, before.id);
});

void test('S4 expiry proof binds a sweep at invalidateBy to the same PR, approval and canonical check', async t => {
  const { ctx, active, admitted, deadline, before, verify, moveClock } = await appExpiryFixture(t);
  const canonical = () => ctx.checks.get(before.id);
  moveClock(deadline - 1);
  assert.equal(await sweep(ctx, active), 'kept');
  assert.deepEqual(await canonical(), before);
  moveClock(deadline);
  assert.equal(await sweep(ctx, active), 'lowered');
  const after = await canonical();
  const lowered = decisionSchema.parse(JSON.parse(after.output.summary!));
  assert.equal(after.conclusion, 'failure');
  assert.equal(lowered.generation, admitted.generation + 1);
  assert.equal(lowered.decidedAt, admitted.invalidateBy);
  const ops = await readOps(ctx);
  const decisions = history(ops).decisions;
  assert.deepEqual(decisions.find(d => d.generation === admitted.generation), admitted);
  assert.deepEqual(decisions.find(d => d.generation === lowered.generation), lowered);

  const { status, result } = verify('expiry');
  assert.equal(status, 'PASS');
  assert.ok(result.transition);
  assert.deepEqual([result.transition.before.id, result.transition.after.id], [before.id, before.id]);
  const { expiry } = result;
  assert.ok(expiry);
  assert.equal(expiry.approvalId, admitted.approval!.approvalId);
  assert.equal(expiry.invalidateBy, admitted.invalidateBy);
  assert.equal(expiry.expiresAt, admitted.approval!.expiresAt);
  assert.ok(ops.some(({ run, op }) => run.id === expiry.sweepDoneId && op.type === 'done' && op.outcome === 'written'));
  assert.throws(() => verify('expiry', { pullRequest: 83 }), /Expected the same PR in the prior success snapshot/);
  assert.throws(() => verify('expiry', { prior: false }), /Expiry requires prior_run/);
});

void test('S4 rejects a post-deadline receipt when the journal records lowering before invalidateBy', async t => {
  const { ctx, active, deadline, verify, moveClock } = await appExpiryFixture(t);
  moveClock(deadline - 1);
  const pending = await markPending(ctx, { runId: 801, attempt: 1 }, 82);
  assert.ok(pending);
  assert.equal(Date.parse(pending.decidedAt), deadline - 1);
  assert.deepEqual(history(await readOps(ctx)).decisions.at(-1), pending);
  moveClock(deadline);
  assert.equal(await sweep(ctx, active), 'kept');
  const { result } = verify('failure');
  assert.ok(Date.parse(result.checkedAt) >= deadline);
  assert.throws(() => verify('expiry'), /Check was lowered before effective invalidateBy/);
});

void test('S4 newest-failed harness offline requires the provider to select the newer failure over an older success', async t => {
  const { ctx, active, deadline, before, runs, verify, moveClock } = await appExpiryFixture(t);
  moveClock(deadline);
  assert.equal(await sweep(ctx, active), 'lowered');
  const failed = await ctx.checks.get(before.id);
  const newer = { ...failed, id: Math.max(...runs.keys()) + 1 };
  newer.url = `${api}/check-runs/${newer.id}`;
  runs.set(before.id, before);
  runs.set(newer.id, newer);
  const { status, result } = verify('newest-failed');
  assert.equal(status, 'PASS');
  assert.equal(result.latestId, newer.id);
  assert.deepEqual(result.checks.map(check => [check.id, check.conclusion]),
    [[before.id, 'success'], [newer.id, 'failure']]);
  assert.throws(() => verify('newest-failed', { latest: before }), /Latest read-back must select the highest ID/);
  runs.delete(before.id);
  assert.throws(() => verify('newest-failed'), /Expected an older success on the same SHA/);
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
  assert.match(suite, /^    timeout-minutes: 45$/m);
  const steps = suite.split(/^ {6}- /m).slice(1);
  const kvm = steps.findIndex(step => step.startsWith('name: Enable KVM for the admission guest\n'));
  const host = steps.findIndex(step => step.startsWith('name: Admission host gate\n'));
  assert.ok(kvm >= 0 && host >= 0);
  assert.equal(kvm, host - 1);
  // The layouts the verifier accepts are exactly these steps, in this order (plus a runner's own setup step).
  const names = steps.slice(0, host + 1).map(entry => {
    const uses = /^uses: (\S+)\n/.exec(entry)?.[1];
    return uses ? `Run ${uses}` : /^name: (.+)\n/.exec(entry)?.[1];
  });
  assert.deepEqual(hostGateLayouts.map(layout => layout.filter(name => !/^Set up (?:job|runner)$/.test(name))), [names, names]);
  assert.deepEqual(names, hostedSuite.slice(1));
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

void test('#281 fail-fast is enabled for the executor suite matrix', () => {
  const assertFailFast = (yaml: string) => {
    const { jobs } = parse(yaml) as { jobs: { suite: { strategy: { 'fail-fast': boolean } } } };
    assert.equal(jobs.suite.strategy['fail-fast'], true);
  };
  const executor = workflowText('executor');
  assertFailFast(executor);
  assert.throws(() => assertFailFast(executor.replace('fail-fast: true', 'fail-fast: false')), { code: 'ERR_ASSERTION' });
});

void test('TAS4-F-01 the E2E roster is the protected policy.json roster: every shard is required, none is listed twice', t => {
  const file = new URL('../../tools/trusted-admission/policy.json', import.meta.url);
  const all = (JSON.parse(readFileSync(file, 'utf8')) as { roster: { slot: string }[] }).roster.map(gate => gate.slot);
  assert.equal(all.length, 21);
  assert.equal(all.filter(slot => slot === 'integration-postgres-c').length, 1);
  const jobs = all.map((name, index) => ({ ...job(200 + index, 300 + index), name }));
  // A legacy run that lacks any one gate of the protected roster is not full evidence.
  for (const missing of all) {
    assert.throws(() => e2e.legacyGateEvidence(jobs.filter(entry => entry.name !== missing), all, all), new RegExp(missing));
  }
  assert.deepEqual(e2e.expectedSlots(policy, fixtures.mixed), all);
  assert.deepEqual(e2e.expectedSlots(policy, fixtures['policy-edit']), all);
  assert.deepEqual(e2e.expectedSlots(policy, fixtures.readme), all.slice(0, 3));
  assert.deepEqual(e2e.expectedSlots(policy, fixtures.adr), []);
  // The expectation follows the protected file: a policy without its last shard expects one gate less.
  const dir = mkdtempSync(join(tmpdir(), 'admission-roster-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const trimmed = join(dir, 'policy.json');
  writeFileSync(trimmed, JSON.stringify({ ...policy, roster: policy.roster.slice(0, -1) }));
  assert.deepEqual(e2e.expectedSlots(e2e.protectedPolicy(trimmed), fixtures.mixed), all.slice(0, -1));
  assert.deepEqual(e2e.expectedSlots(e2e.protectedPolicy(file.pathname), fixtures.mixed), all);
  assert.equal(Object.values(fixtures).some(fixture => 'slots' in fixture), false);
});

inGitFixture('TAS4-F-03 the proof-negative executor is bound to the fixture PR and SHA and must lack a gate proof', async () => {
  const revision = execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
  const repositoryId = realController.repository.id;
  const executorRun: Run = { ...realExecutor, head_sha: revision, conclusion: 'failure' };
  const digest = hash('policy');
  const manifestFor = (scope: 'none' | 'full'): RequestManifest => {
    const roster = scope === 'full' ? policy.roster : [];
    return { schemaVersion, roster, controller: { runId: realController.id, attempt: realController.run_attempt }, nonce: hash('nonce'),
      binding: { target: 'develop', repositoryId, pullRequest: 103, scope, rosterDigest: rosterDigest(roster),
        baseSha: revision, mergeBaseSha: 'f'.repeat(40), candidateSha: realController.head_sha, policySha: revision, policyVersion: 1,
        policyDigest: digest, targetDigest: digest, proposedDigest: digest, policyChanged: false } };
  };
  type Suite = { slot: string; ok: boolean; cancelled?: true; record?: Record<string, unknown> | null; failure?: string };
  let layout = hostedSuite;
  const suite = (index: number, { slot, ok, cancelled }: Suite): Job => ({
    id: 500 + index, run_id: executorRun.id, run_attempt: 1, head_sha: revision, name: `Admission / ${slot}`,
    check_run_url: `${api}/check-runs/${700 + index}`, status: 'completed',
    conclusion: cancelled ? 'cancelled' : ok ? 'success' : 'failure',
    steps: cancelled ? [] : suiteSteps(layout, ok ? 'success' : 'failure'),
  });
  const github = (manifest: RequestManifest, suites: Suite[], executor: Partial<Run>, controller: Partial<Run> = {}) => {
    const controllerRun = { ...realController, ...controller };
    const producer = { ...executorRun, ...executor };
    const jobs = [
      { ...suite(90, { slot: 'x', ok: suites.length > 0 }), name: 'plan', steps: [] },
      ...suites.map((entry, index) => suite(index, entry)),
    ].reverse().map(job => ({ ...job, run_id: producer.id }));
    const requestText = JSON.stringify(manifest);
    const controllerArtifact = { runId: controllerRun.id, attempt: 1, artifactId: 9, contentDigest: hash(requestText) };
    const records = new Map<string, string>(suites.flatMap((entry, index) => !entry.ok || entry.record === null ? [] : [[
      `admission-job-1-${entry.slot}`, JSON.stringify({ executor: { runId: producer.id, attempt: 1 }, requestArtifact: controllerArtifact,
        nonce: manifest.nonce, checkRunId: 700 + index, slot: entry.slot, measuredSha: null, observation: null, ...entry.record }),
    ] as const]));
    for (const entry of suites) {
      if (entry.failure) records.set(`admission-failure-1-${entry.slot}`, entry.failure);
    }
    const registered: Record<string, number> = {
      'actions/workflows/trusted-admission-controller.yml': realController.workflow_id,
      'actions/workflows/trusted-admission-executor.yml': realExecutor.workflow_id,
    };
    return Object.assign(Object.create(GitHub.prototype) as GitHub, {
      context: { id: repositoryId, api: 'https://api.github.com', repository: 'example/repository' },
      json: (path: string) => {
        if (path === `actions/runs/${producer.id}`) return Promise.resolve(producer);
        if (path === `actions/runs/${controllerRun.id}`) return Promise.resolve(controllerRun);
        if (path === `actions/runs/${producer.id}/attempts/1/jobs?per_page=100&page=1`) {
          return Promise.resolve({ total_count: jobs.length, jobs });
        }
        if (registered[path]) {
          return Promise.resolve({ id: registered[path], path: path.replace('actions/workflows/', '.github/workflows/'), state: 'active' });
        }
        return Promise.reject(new Error(`unexpected metadata read ${path}`));
      },
      artifact: (run: Run, name: string) => {
        const text = run.id === controllerRun.id && name === 'admission-request-1' ? requestText :
          run.id === producer.id ? records.get(name) : undefined;
        return text === undefined ? Promise.reject(new Error('Missing, ambiguous or foreign run artifact')) :
          Promise.resolve({ artifact: run.id === controllerRun.id ? controllerArtifact :
            { runId: run.id, attempt: 1, artifactId: 8, contentDigest: hash(text) }, text });
      },
    });
  };
  const negative = (manifest: RequestManifest, suites: Suite[], fixtureBinding = manifest.binding, executor: Partial<Run> = {}) =>
    e2e.proofNegative(github(manifest, suites, executor), revision, executorRun.id, fixtureBinding);
  const full = manifestFor('full');
  const slots = policy.roster.map(gate => gate.slot);
  const allBut = (failed: string): Suite[] => slots.map(slot => ({ slot, ok: slot !== failed }));

  // One host gate failed: it uploaded no record and `collect` never wrote a receipt.
  const missing = await negative(full, allBut(slots[0]!));
  assert.equal(missing.fault, 'Missing successful host gate');
  assert.deepEqual([missing.pullRequest, missing.candidateSha, missing.conclusion], [103, realController.head_sha, 'failure']);
  assert.deepEqual(missing.request, full.controller);
  // A green gate whose record belongs to another job of the attempt.
  const foreign = await negative(full, slots.map(slot => ({ slot, ok: true, record: slot === slots[0] ? { checkRunId: 799 } : {} })).reverse());
  assert.equal(foreign.fault, 'Executor gate artifact binding mismatch');

  // The same failed executor is no evidence for another PR, head or base.
  for (const patch of [{ pullRequest: 104 }, { candidateSha: 'c'.repeat(40) }, { baseSha: 'd'.repeat(40) }]) {
    await assert.rejects(negative(full, allBut(slots[0]!), { ...full.binding, ...patch }), /another PR, SHA, base or policy/);
  }
  // "Executor is not successful" alone proves nothing: no gate ran, so no record names the request.
  await assert.rejects(negative(full, slots.map(slot => ({ slot, ok: false }))), /No executor gate record binds this attempt/);
  await assert.rejects(negative(full, []), /No executor gate record binds this attempt/);
  const display_title = runName(workflowText('executor'), { event: { workflow_run: realController } });
  assert.equal(display_title, `admission-executor/${realController.id}/1`);
  const completion = (gh: GitHub, settle: Parameters<typeof onExecutorCompletion>[2], eventAttempt = 1) => onExecutorCompletion(
    () => verifyExecution(gh, revision, executorRun.id, eventAttempt),
    () => executionSubject(gh, revision, { ...executorRun, display_title, run_attempt: eventAttempt }),
    settle,
  );
  const failFast = (sibling: 'cancelled' | 'success' | 'failure' = 'cancelled'): Suite[] => slots.map((slot, index) => ({
    slot, ok: index === 0 && sibling === 'success',
    ...(index >= (sibling === 'cancelled' ? 1 : 2) ? { cancelled: true } : {}),
  }));
  const approvalPolicy = approvalPolicySchema.parse(JSON.parse(readFileSync(resolve(import.meta.dirname, '../..', approvalPolicyPath), 'utf8')));
  const subject = { repositoryId, target: 'develop', candidateSha: realController.head_sha } as const;
  const name = canonicalName(subject.target);
  const scenarios: { label: string; conclusion: string; suites: Suite[]; failedSlot?: string }[] = [
    { label: 'all siblings cancelled', conclusion: 'failure', suites: failFast(), failedSlot: slots[0]! },
    { label: 'one sibling succeeded', conclusion: 'failure', suites: failFast('success'), failedSlot: slots[1]! },
    { label: 'two failures in reverse Jobs API order', conclusion: 'failure', suites: failFast('failure'), failedSlot: slots[0]! },
    { label: 'plan failed before creating suite jobs', conclusion: 'failure', suites: [] },
    ...['cancelled', 'timed_out'].map(conclusion => ({ label: conclusion, conclusion,
      suites: slots.map((slot): Suite => ({ slot, ok: false, cancelled: true })) })),
  ];
  for (const { label, conclusion, suites, failedSlot } of scenarios) {
    const gh = github(full, suites, { display_title, conclusion });
    const { ctx, list } = appCheckFixture(subject, approvalPolicy, () => new Date('2026-11-22T00:00:00.000Z'));
    assert.equal((await markPending(ctx, full.controller, 103))?.reason, 'admission request pending');
    await assert.rejects(verifyExecution(gh, revision, executorRun.id, 1), /Executor is not successful/);
    const failedJob = failedSlot ? { slot: failedSlot, runId: executorRun.id, attempt: 1, jobId: 500 + slots.indexOf(failedSlot) } : undefined;
    const outcome = await completion(gh, async (bound, receipt, denial) => {
      assert.deepEqual(bound, { ...subject, pullRequest: 103, request: full.controller,
        ...(conclusion === 'failure' ? { executor: { runId: executorRun.id, attempt: 1 } } : {}),
        ...(failedJob ? { failedJob } : {}) });
      await settleExecution(ctx, bound, receipt, denial);
    });
    assert.equal(outcome, 'denied', label);
    const checks = list(subject.candidateSha, name);
    assert.equal(checks.length, 1);
    const [check] = checks;
    assert.equal(check?.status, 'completed');
    assert.equal(check.conclusion, 'failure');
    assert.ok(check.output.summary);
    const { request, pullRequest, admit, reason } = decisionSchema.parse(JSON.parse(check.output.summary));
    assert.deepEqual([request, pullRequest, admit], [full.controller, 103, false]);
    assert.equal(reason, failedSlot
      ? `Admission slot ${failedSlot} failed (executor run ${executorRun.id}, attempt 1, job ${500 + slots.indexOf(failedSlot)})`
      : 'receipt verification failed', label);
    assert.ok(reason.length <= 200);
  }
  const slot = 'integration-postgres-b-publication';
  const expectedAssertion = (actual: number) =>
    `#288 G5 publication via worker entry and Owner CLI: two-workers: error=rows mismatch [redacted] ${actual} !== 2 expected=2 actual=${actual}`;
  const runFailure = (manifest: RequestManifest, runId: number, actual: number | string) => {
    const destination = mkdtempSync(join(tmpdir(), 'ta-failure-receipt-'));
    try {
      const reporter = spawnSync(process.execPath, ['--test-reporter=tap', '--input-type=module', '-e', `
        import assert from 'node:assert/strict';
        import { test } from 'node:test';
        test('#288 G5 publication via worker entry and Owner CLI: two-workers',
          () => assert.strictEqual(${JSON.stringify(actual)}, 2, 'rows mismatch ghp_PublishFixture'));
        test('LaterCaseCanary', () => assert.strictEqual(9, 2, 'LaterErrorCanary'));
      `], { env: { ...process.env, NODE_TEST_CONTEXT: undefined }, encoding: 'utf8', timeout: 15_000 });
      assert.ifError(reporter.error);
      assert.equal(reporter.status, 1);
      assert.match(reporter.stdout, /code: 'ERR_ASSERTION'/);
      const tap = reporter.stdout;
      const input = { request: manifest, slot, record: {
        executor: { runId, attempt: 1 }, nonce: manifest.nonce,
        requestArtifact: { ...manifest.controller, artifactId: 9, contentDigest: hash(JSON.stringify(manifest)) },
        checkRunId: 700, slot,
      } };
      const gateModule = new URL('../../tools/trusted-admission/gate.ts', import.meta.url);
      const child = spawnSync(process.execPath, ['--import', tsxLoader, '--input-type=module', '-e', `
        import { runGate } from ${JSON.stringify(gateModule.href)};
        import { readFileSync } from 'node:fs';
        const { input, tap } = JSON.parse(readFileSync(0, 'utf8'));
        const head = input.request.binding.candidateSha;
        runGate(process.argv[1], () => input, () => ({
          head, status: 'admission-v1 ' + head + ' fail:gate:1\\n', tap: Buffer.from(tap)
        }));
      `, destination], { input: JSON.stringify({ input, tap }), encoding: 'utf8', timeout: 15_000 });
      assert.ifError(child.error);
      assert.equal(child.status, 1);
      const text = readFileSync(join(destination, 'failure', 'manifest.json'), 'utf8');
      assert.doesNotMatch(child.stdout + child.stderr + text, /LaterCaseCanary|LaterErrorCanary|PublishFixture|TestContext|\[eval1\]/);
      return JSON.parse(text) as Record<string, unknown>;
    } finally {
      rmSync(destination, { recursive: true, force: true });
    }
  };
  const failure = runFailure(full, executorRun.id, 1);
  const first = appCheckFixture(subject, approvalPolicy, () => new Date('2026-11-22T00:00:00.000Z'));
  const secondHead = 'd'.repeat(40);
  const secondController = { ...realController, id: realController.id + 1, head_sha: secondHead };
  const secondRequest = { ...full, controller: { ...full.controller, runId: secondController.id },
    binding: { ...full.binding, candidateSha: secondHead } };
  const secondExecutor = { ...executorRun, id: executorRun.id + 1, display_title: `admission-executor/${secondController.id}/1` };
  const secondFailure = runFailure(secondRequest, secondExecutor.id, 3);
  const second = { ...first, ctx: { ...first.ctx, subject: { ...subject, candidateSha: secondHead } } };
  const complete = async (manifest: RequestManifest, producer: Run, controller: Run, record: Record<string, unknown> | undefined,
    fixture: typeof first) => {
    const gh = github(manifest, [{ slot, ok: false, ...(record && { failure: JSON.stringify(record) }) }], producer, controller);
    return onExecutorCompletion(
      () => verifyExecution(gh, revision, producer.id, 1),
      () => executionSubject(gh, revision, producer),
      async (bound, receipt, denial) => {
        assert.equal(bound.candidateSha, manifest.binding.candidateSha);
        await settleExecution(fixture.ctx, bound, receipt, denial);
      },
    );
  };
  const checkSummary = (fixture: typeof first, head: string) => {
    const [check] = fixture.list(head, name);
    assert.equal(check?.conclusion, 'failure');
    assert.equal(check.head_sha, head);
    assert.ok(check.output.summary);
    assert.doesNotMatch(check.output.summary, /LaterCaseCanary|LaterErrorCanary|PublishFixture|TestContext|\[eval1\]/);
    const summary = decisionSchema.parse(JSON.parse(check.output.summary));
    assert.equal(summary.admit, false);
    return summary;
  };
  assert.equal(await complete(secondRequest, secondExecutor, secondController, secondFailure, second), 'denied');
  const secondSummary = checkSummary(second, secondHead);
  assert.partialDeepStrictEqual(secondFailure.diagnostic, { firstAssertion: expectedAssertion(3) });
  assert.partialDeepStrictEqual(secondSummary.guestFailure?.diagnostic, { firstAssertion: expectedAssertion(3) });
  assert.deepEqual(secondSummary.guestFailure?.diagnostic, secondFailure.diagnostic);
  const firstExecutor = { ...executorRun, display_title };
  for (const [reason, patch] of [
    ['missing case and ordinal', { name: 'unknown', ordinal: 'unknown' }],
    ['unknown case', { name: 'unknown' }],
    ['unknown ordinal', { ordinal: 'unknown' }],
    ['non-gate step', { step: 'install' }],
    ['case from another slot', { name: '#415/A-02 Owner quarantine resolution requires trusted proof' }],
  ] as const) {
    const invalid = { ...failure, diagnostic: { ...(failure.diagnostic as object), firstAssertion: 'rows mismatch', ...patch } };
    assert.equal(await complete(full, firstExecutor, realController, invalid, first), 'denied');
    assert.equal(checkSummary(first, subject.candidateSha).guestFailure, undefined, `F-02 ${reason}`);
  }
  const pathFailure = runFailure(full, firstExecutor.id, '/Users/Shared/Client Alpha/report.csv');
  const pathFixture = appCheckFixture(subject, approvalPolicy, () => new Date('2026-11-22T00:00:00.000Z'));
  assert.equal(await complete(full, firstExecutor, realController, pathFailure, pathFixture), 'denied');
  const pathSummary = checkSummary(pathFixture, subject.candidateSha);
  const pathAssertion = "#288 G5 publication via worker entry and Owner CLI: two-workers: error=rows mismatch [redacted] + actual - expected + '[redacted]' - 2 expected=2 actual=[redacted]";
  assert.partialDeepStrictEqual(pathFailure.diagnostic, { firstAssertion: pathAssertion }, 'F-01 failure manifest');
  assert.partialDeepStrictEqual(pathSummary.guestFailure?.diagnostic, { firstAssertion: pathAssertion }, 'F-01 check summary');
  assert.doesNotMatch(JSON.stringify([pathFailure, pathSummary]), /\/Users\/Shared|Client Alpha|Alpha\/report\.csv/);
  for (const invalid of [
    undefined, secondFailure, { ...failure, measuredSha: secondHead },
    { ...failure, executor: { runId: secondExecutor.id, attempt: 1 } },
    { ...failure, executor: { runId: executorRun.id, attempt: 2 } },
    { ...failure, nonce: hash('another request') }, { ...failure, checkRunId: 701 },
    { ...failure, diagnostic: { ...(failure.diagnostic as object), slot: 'integration-postgres-a' } },
    ...[5, 'first\nsecond', 'x '.repeat(151), 'secret ghp_Fixture123', 'error café', '/Users/Shared/Client Alpha/report.csv'].map(firstAssertion =>
      ({ ...failure, diagnostic: { ...(failure.diagnostic as object), firstAssertion } })),
  ]) {
    assert.equal(await complete(full, firstExecutor, realController, invalid, first), 'denied');
    assert.equal(checkSummary(first, subject.candidateSha).guestFailure, undefined);
  }
  assert.equal(await complete(full, firstExecutor, realController, failure, first), 'denied');
  const firstSummary = checkSummary(first, subject.candidateSha);
  assert.partialDeepStrictEqual(failure.diagnostic, { firstAssertion: expectedAssertion(1) });
  assert.partialDeepStrictEqual(firstSummary.guestFailure?.diagnostic, { firstAssertion: expectedAssertion(1) });
  assert.deepEqual(firstSummary.guestFailure?.diagnostic, failure.diagnostic);
  assert.equal(await complete(full, firstExecutor, realController, undefined, first), 'denied');
  assert.deepEqual(checkSummary(first, subject.candidateSha), firstSummary, 'same attempt retains evidence when the artifact is missing');
  const differentExecutor = { ...firstExecutor, id: secondExecutor.id };
  assert.equal(await complete(full, differentExecutor, realController, undefined, first), 'denied');
  assert.equal(checkSummary(first, subject.candidateSha).guestFailure, undefined, 'another executor cannot inherit evidence');
  assert.deepEqual(checkSummary(second, secondHead), secondSummary);
  const legacy = { ...failure, diagnostic: { ...(failure.diagnostic as object), firstAssertion: undefined } };
  const legacyRecord = JSON.parse(JSON.stringify(legacy)) as Record<string, unknown>;
  assert.equal(failureReceiptSchema.safeParse(legacyRecord).success, true);
  assert.equal(await complete(full, firstExecutor, realController, legacyRecord, first), 'denied');
  assert.deepEqual(checkSummary(first, subject.candidateSha).guestFailure?.diagnostic, legacyRecord.diagnostic);
  const unexpectedSettle = () => assert.fail('Unbound executor must not publish');
  const otherHead = 'c'.repeat(40);
  const otherController = { id: realController.id + 1, head_sha: otherHead, display_title: `admission-request/104/${otherHead}` };
  const otherRequest = { ...full, controller: { ...full.controller, runId: otherController.id },
    binding: { ...full.binding, pullRequest: 104, candidateSha: otherController.head_sha } };
  const otherTitle = `admission-executor/${otherController.id}/1`;
  const retitled = github(otherRequest, [], { display_title: otherTitle }, otherController);
  assert.deepEqual(await executionSubject(retitled, revision, { ...executorRun, display_title: otherTitle }),
    { ...subject, candidateSha: otherHead, pullRequest: 104, request: otherRequest.controller,
      executor: { runId: executorRun.id, attempt: 1 } });
  assert.equal(await completion(retitled, unexpectedSettle), 'nothing', 'changed title cannot deny another PR');
  for (const gh of [
    github(full, failFast(), { display_title, head_branch: 'feature/x' }),
    github(full, failFast(), { display_title, run_attempt: 2 }),
    github(full, failFast(), { display_title: `admission-executor/${realController.id}/2` }),
    github(full, failFast(), { display_title }, { workflow_id: 1 }),
    github(full, failFast(), { display_title }, { head_sha: 'c'.repeat(40) }),
  ]) assert.equal(await completion(gh, unexpectedSettle), 'nothing');
  assert.equal(await completion(github(full, failFast(), { display_title }), unexpectedSettle, 2), 'nothing');
  // A record that names another request cannot stand in for the subject.
  await assert.rejects(negative(full, allBut(slots[0]!).map(entry => ({ ...entry, record: { nonce: hash('other') } }))),
    /Executor gate artifact binding mismatch/);
  // Another fault of a green gate (here a record that measured no PR head) is not the missing-gate class.
  await assert.rejects(negative(full, slots.map(slot => ({ slot, ok: true }))), /must lack a host gate or a bound gate record/);
  // An attempt whose gates are all proven is a positive, whatever its conclusion says.
  const none = manifestFor('none');
  await assert.rejects(negative(none, [{ slot: 'none', ok: true }]), /not a negative/);
  // Not the protected executor at the protected revision.
  await assert.rejects(negative(full, allBut(slots[0]!), full.binding, { head_branch: 'feature/x' }), /producer identity/);
  await assert.rejects(negative(full, allBut(slots[0]!), full.binding, { run_attempt: 2 }), /fresh controller request/);

  // #132 F-01: on Blacksmith the gate is step 6 and step 5 is the (green) KVM step. A failed gate is still
  // the missing-gate class, and a fully green attempt is still recognised by its real gate steps.
  layout = blacksmithSuite;
  assert.equal((await negative(full, allBut(slots[0]!))).fault, 'Missing successful host gate');
  await assert.rejects(negative(full, slots.map(slot => ({ slot, ok: true }))), /must lack a host gate or a bound gate record/);
  // S-01: a record whose artifact names one slot but whose check run is another slot's job is foreign.
  const swapped = await negative(full, slots.map((slot, index) => ({ slot, ok: true,
    record: index < 2 ? { checkRunId: 700 + (1 - index) } : {} })));
  assert.equal(swapped.fault, 'Executor gate artifact binding mismatch');
});

void test('#132 F-01 the host gate is found by name inside an exact GitHub-hosted or Blacksmith layout', () => {
  assert.equal(hostGateStep({ steps: suiteSteps(hostedSuite) }), 5);
  assert.equal(hostGateStep({ steps: suiteSteps(blacksmithSuite) }), 6);
  const deny = (steps: Job['steps'], why: string) => assert.throws(() => hostGateStep({ steps }), /^Error: Missing successful host gate$/, why);
  deny(suiteSteps(hostedSuite, 'failure'), 'failed gate');
  deny(suiteSteps(blacksmithSuite, 'failure'), 'failed gate on Blacksmith');
  deny(suiteSteps(hostedSuite).map(step => ({ ...step, name: step.name === 'Admission host gate' ? 'Admission host gate ' : step.name })), 'renamed gate');
  deny(suiteSteps(hostedSuite).map(step => ({ number: step.number, status: step.status, conclusion: step.conclusion })), 'no step names');
  deny(suiteSteps(['Set up job', 'Set up runner', 'Set up runner', ...hostedSuite.slice(1)]), 'extra step before the gate');
  deny(suiteSteps(['Set up job', 'Run sneaky', ...hostedSuite.slice(1)]), 'foreign step before the gate');
  deny(suiteSteps([hostedSuite[0]!, nodeName, checkoutName, ...hostedSuite.slice(3)]), 'reordered setup');
  deny(suiteSteps(hostedSuite.filter(name => !name.startsWith('Enable KVM'))), 'KVM step missing');
  deny(suiteSteps(hostedSuite).map(step => step.number === 2 ? { ...step, name: checkoutName.replace(/@\w+$/, '@v4') } : step), 'unpinned checkout');
  deny(suiteSteps(hostedSuite).map(step => step.number === 4 ? { ...step, conclusion: 'skipped' } : step), 'skipped KVM step');
  deny(suiteSteps(hostedSuite).map(step => step.number === 5 ? { ...step, number: 8 } : step), 'gate after a gap');
  deny([...suiteSteps(hostedSuite), { name: 'Admission host gate', number: 9, status: 'completed', conclusion: 'success' }], 'two gates');
  deny([...suiteSteps(hostedSuite), { name: 'Late', number: 3, status: 'completed', conclusion: 'success' }], 'duplicate step number');
});

void test('#132 F-04 a prior App snapshot is read only from a run of protected develop the revision contains', async () => {
  const revision = 'a'.repeat(40);
  const prior: Run = { id: 77, run_attempt: 2, workflow_id: 55, path: '.github/workflows/trusted-admission-e2e.yml',
    head_sha: 'b'.repeat(40), head_branch: 'develop', event: 'workflow_dispatch', repository: { id: 819 },
    head_repository: { id: 819 }, status: 'completed', conclusion: 'success' };
  const read = async (patch: Partial<Run>, compare = 'ahead') => {
    const downloads: string[] = [];
    const compared: string[] = [];
    const gh = {
      context: { id: 819, api: 'https://api.github.com', repository: 'example/repository' },
      json: (path: string) => {
        if (path === 'actions/workflows/trusted-admission-e2e.yml') return Promise.resolve({ id: 55, path: prior.path });
        if (path.startsWith('compare/')) {
          compared.push(path);
          return Promise.resolve({ status: compare });
        }
        return Promise.reject(new Error(`unexpected read ${path}`));
      },
      run: (id: number) => Promise.resolve({ ...prior, id, ...patch }),
      artifact: (run: Run, name: string) => {
        downloads.push(`${run.id}/${name}`);
        return Promise.resolve({ artifact: { runId: run.id, attempt: run.run_attempt, artifactId: 1, contentDigest: hash('x') }, text: '{}' });
      },
    } as unknown as GitHub;
    try {
      await e2e.priorAppSnapshot(gh, revision, 77);
      return { ok: true, downloads, compared };
    } catch {
      return { ok: false, downloads, compared };
    }
  };
  assert.deepEqual(await read({}), { ok: true, downloads: ['77/admission-e2e-2'], compared: [`compare/${'b'.repeat(40)}...${revision}`] });
  assert.equal((await read({}, 'identical')).ok, true);
  assert.equal((await read({ path: `${prior.path}@refs/heads/develop` })).ok, true);
  for (const [why, patch, compare] of [
    ['head not on protected develop', {}, 'diverged'],
    ['head newer than the protected revision', {}, 'behind'],
    ['workflow from another branch', { path: `${prior.path}@refs/heads/feature/x` }, 'ahead'],
    ['another branch', { head_branch: 'feature/x' }, 'ahead'],
    ['another workflow', { workflow_id: 56 }, 'ahead'],
    ['fork head', { head_repository: { id: 1 } }, 'ahead'],
    ['not a dispatch', { event: 'push' }, 'ahead'],
    ['failed run', { conclusion: 'failure' }, 'ahead'],
  ] as const) {
    const result = await read(patch, compare);
    assert.deepEqual([result.ok, result.downloads], [false, []], why);
  }
});

void test('#132 S-01 a gate proof binds only the one suite job named for its slot', () => {
  const suite = (id: number, slot: string): Job => ({ ...job(id, 900 + id), name: `Admission / ${slot}`, steps: suiteSteps(blacksmithSuite) });
  const jobs = [{ ...job(1, 901), name: 'plan' }, suite(2, 'v2'), suite(3, 'integration-postgres-a')];
  assert.deepEqual(gateJob(jobs, jobs[1], 'v2'), { job: jobs[1], gateStep: 6 });
  const mismatch = /^Error: Executor gate artifact binding mismatch$/;
  // The artifact names v2 but its check run is the postgres job (or the coordinator).
  assert.throws(() => gateJob(jobs, jobs[2], 'v2'), mismatch);
  assert.throws(() => gateJob(jobs, jobs[0], 'v2'), mismatch);
  // The slot's job was renamed, or a second job carries the slot's name.
  assert.throws(() => gateJob([jobs[0]!, { ...jobs[1]!, name: 'Admission / v2x' }], { ...jobs[1]!, name: 'Admission / v2x' }, 'v2'), mismatch);
  assert.throws(() => gateJob([...jobs, suite(4, 'v2')], jobs[1], 'v2'), mismatch);
  assert.throws(() => gateJob(jobs, undefined, 'v2'), /^Error: Missing successful host gate$/);
  assert.throws(() => gateJob(jobs, { ...jobs[1]!, steps: suiteSteps(blacksmithSuite, 'failure') }, 'v2'), /^Error: Missing successful host gate$/);
});

// Evaluates the expression subset used by the admission workflows, with null for a missing path.
function workflowExpression(expression: string) {
  const tokens = expression.match(/'[^']*'|==|!=|&&|\|\||[!(),]|[A-Za-z_][\w.]*/g) ?? [];
  assert.equal(tokens.join(''), expression.replace(/'[^']*'|\s+/g, match => match.startsWith("'") ? match : ''),
    'Unsupported token in the workflow expression');
  assert.notEqual(tokens.length, 0);
  return (context: Record<string, unknown>) => {
    let at = 0;
    const take = (expected?: string) => {
      const token = tokens[at++];
      assert.ok(token !== undefined && (expected === undefined || token === expected), `Unexpected token ${token}`);
      return token;
    };
    const value = (): unknown => {
      const token = take();
      if (token === '!') return !value();
      if (token === '(') {
        const inner = any();
        take(')');
        return inner;
      }
      if (token.startsWith("'")) return token.slice(1, -1);
      if (token === 'true' || token === 'false') return token === 'true';
      if (token === 'always') {
        take('(');
        take(')');
        return true;
      }
      if (token === 'startsWith') {
        take('(');
        const subject = any();
        take(',');
        const prefix = any();
        take(')');
        return typeof subject === 'string' && typeof prefix === 'string' && subject.toLowerCase().startsWith(prefix.toLowerCase());
      }
      if (token === 'format') {
        take('(');
        const template = any();
        assert.ok(typeof template === 'string');
        const args: unknown[] = [];
        while (tokens[at] === ',') {
          take(',');
          args.push(any());
        }
        take(')');
        return template.replace(/\{(\d+)\}/g, (_, index: string) => {
          const arg = args[Number(index)];
          assert.ok(typeof arg === 'string' || typeof arg === 'number');
          return String(arg);
        });
      }
      assert.match(token, /^(github|inputs|needs)\./);
      return token.split('.').reduce<unknown>((entry, key) => (entry as Record<string, unknown> | null)?.[key] ?? null, context);
    };
    const comparison = (): unknown => {
      const left = value();
      if (tokens[at] !== '==' && tokens[at] !== '!=') return left;
      const equal = take() === '==';
      return (left === value()) === equal;
    };
    const all = (): unknown => {
      let result = comparison();
      while (tokens[at] === '&&') {
        take();
        const right = comparison();
        result = result && right;
      }
      return result;
    };
    const any = (): unknown => {
      let result = all();
      while (tokens[at] === '||') {
        take();
        const right = all();
        result = result || right;
      }
      return result;
    };
    const result = any();
    assert.equal(at, tokens.length);
    return result;
  };
}

type AdmissionWorkflow = { on: Record<string, { branches?: string[]; types?: string[]; inputs?: unknown }>;
  'run-name'?: string; jobs: Record<string, { if: string }> };

function jobCondition(text: string, jobName: string) {
  const { jobs } = parse(text) as AdmissionWorkflow;
  const evaluate = workflowExpression(jobs[jobName]!.if);
  return (github: Record<string, unknown>) => Boolean(evaluate({ github }));
}

function runName(text: string, github: Record<string, unknown>, inputs: Record<string, unknown> = {}) {
  const { 'run-name': name } = parse(text) as AdmissionWorkflow;
  assert.ok(name);
  return name.replace(/\$\{\{ (.*?) \}\}/g, (_, expression: string) => String(workflowExpression(expression)({ github, inputs })));
}

void test('#137 only ready develop PRs and protected dispatch can start admission', () => {
  const controller = workflowText('controller');
  const assertTriggers = (text: string) => assert.deepEqual((parse(text) as AdmissionWorkflow).on, {
    pull_request_target: { branches: ['develop'], types: ['opened', 'reopened', 'synchronize', 'edited', 'ready_for_review', 'converted_to_draft'] },
    workflow_dispatch: { inputs: {
      pull_request: { description: 'Open PR targeting master', required: true, type: 'string' },
      candidate_sha: { description: 'Exact current head of the master PR', required: true, type: 'string' },
    } },
  });
  assertTriggers(controller);
  for (const event of ['synchronize', 'ready_for_review']) {
    const mutant = controller.replace(`${event}, `, '');
    assert.notEqual(mutant, controller);
    assert.throws(() => assertTriggers(mutant), { code: 'ERR_ASSERTION' });
  }
  const develop = 'refs/heads/develop';
  const pull = (action: string, draft: boolean, changes?: object) => ({
    ref: develop, event_name: 'pull_request_target', event: { action, changes, pull_request: { draft, number: 103, head: { sha } } },
  });
  const dispatch = { ref: develop, event_name: 'workflow_dispatch', event: {} };
  const assertRequestGate = (text: string) => {
    const starts = jobCondition(text, 'request');
    for (const action of ['opened', 'reopened', 'synchronize', 'ready_for_review']) assert.equal(starts(pull(action, false)), true, action);
    for (const action of ['opened', 'reopened', 'synchronize', 'converted_to_draft']) assert.equal(starts(pull(action, true)), false, action);
    const baseChanged = { base: { ref: { from: 'master' } } };
    assert.equal(starts(pull('edited', false, baseChanged)), true, 'base changed');
    assert.equal(starts(pull('edited', true, baseChanged)), false, 'draft retargeted');
    assert.equal(starts(pull('edited', false, { title: {}, body: {} })), false, 'metadata edited');
    assert.equal(starts(dispatch), true, 'dispatch');
    assert.equal(starts({ ...dispatch, ref: 'refs/heads/master' }), false, 'dispatch from master');
  };
  assertRequestGate(controller);
  for (const [condition, replacement, killedBy] of [
    ["github.ref == 'refs/heads/develop'", 'true', /dispatch from master/],
    ["github.event_name == 'workflow_dispatch'", 'false', /dispatch/],
    ['github.event.pull_request.draft == false', 'true', /opened/],
    ["github.event.action != 'edited' || github.event.changes.base", 'true', /metadata edited/],
    ['|| github.event.changes.base', '', /base changed/],
  ] as const) {
    const mutant = controller.replace(condition, replacement);
    assert.notEqual(mutant, controller);
    assert.throws(() => assertRequestGate(mutant), killedBy);
  }
});

void test('#137 completion of a skipped controller cannot start executor, observer or metadata-only publisher work', () => {
  const controller = workflowText('controller');
  const executor = workflowText('executor');
  const observe = jobCondition(workflowText('observe'), 'verify');
  const publish = jobCondition(workflowText('publish'), 'publish');
  const ref = 'refs/heads/develop';
  const pr = (action: string, draft: boolean, changes?: object) => ({ event_name: 'pull_request_target',
    event: { action, changes, pull_request: { draft, number: 103, head: { sha } } },
  });
  const completed = (producer: string, display_title: string, conclusion = 'success') => ({
    ref, run_attempt: '1', event_name: 'workflow_run',
    event: { workflow_run: { path: `.github/workflows/trusted-admission-${producer}.yml`, conclusion, display_title, id: 123, run_attempt: 1 } },
  });
  const assertRouting = (executorText: string) => {
    const plan = jobCondition(executorText, 'plan');
    for (const [context, prefix, startsPlan, marksPending] of [
      [pr('ready_for_review', false), 'admission-request', true, true],
      [pr('synchronize', false), 'admission-request', true, true],
      [pr('synchronize', true), 'admission-draft', false, true],
      [pr('converted_to_draft', true), 'admission-draft', false, true],
      [pr('edited', false, { base: {} }), 'admission-request', true, true],
      [pr('edited', true, { base: {} }), 'admission-draft', false, true],
      [pr('edited', false, { title: {} }), 'admission-ignored', false, false],
      [pr('edited', true, { body: {} }), 'admission-ignored', false, false],
    ] as const) {
      const name = runName(controller, context);
      assert.equal(name, `${prefix}/103/${sha}`);
      const parent = completed('controller', name);
      assert.equal(plan(parent), startsPlan, name);
      assert.equal(publish(parent), marksPending, name);
      if (prefix !== 'admission-request') {
        assert.equal(publish(completed('controller', name, 'skipped')), marksPending, name);
      }
      const child = completed('executor', runName(executorText, parent));
      assert.equal(child.event.workflow_run.display_title, startsPlan ? 'admission-executor/123/1' : 'Trusted admission executor skipped');
      assert.equal(observe(child), startsPlan, name);
      assert.equal(publish(child), startsPlan, name);
    }
    const dispatch = runName(controller, { event_name: 'workflow_dispatch', event: {} }, { pull_request: '7', candidate_sha: sha });
    assert.equal(dispatch, `admission-request/7/${sha}`);
    assert.equal(plan(completed('controller', dispatch)), true);
  };
  assertRouting(executor);
  const mutant = executor.replace(/&&\s+startsWith\(github\.event\.workflow_run\.display_title, 'admission-request\/'\)/, '');
  assert.notEqual(mutant, executor);
  assert.throws(() => assertRouting(mutant), /admission-draft/);
});

void test('TAS4-F-04 the publisher job starts only for its own producers, a merged master PR, push, schedule and dispatch', () => {
  const starts = jobCondition(workflowText('publish'), 'publish');
  const develop = 'refs/heads/develop';
  const completed = (path: string, display_title: string, conclusion: string) => ({
    ref: develop, event_name: 'workflow_run', event: { action: 'completed', workflow_run: { path, display_title, conclusion } },
  });
  const closed = (merged: boolean) => ({
    ref: develop, event_name: 'pull_request_target', event: { action: 'closed', pull_request: { merged, base: { ref: 'master' } } },
  });
  const flows = '.github/workflows';
  const controller = `${flows}/trusted-admission-controller.yml`;
  const executor = `${flows}/trusted-admission-executor.yml@refs/heads/develop`;
  const title = 'admission-executor/123/1';
  assert.equal(starts(completed(controller, `admission-request/103/${sha}`, 'success')), true);
  for (const conclusion of ['success', 'failure', 'cancelled', 'timed_out']) {
    assert.equal(starts(completed(executor, title, conclusion)), true, `bound executor ${conclusion}`);
  }
  for (const conclusion of ['success', 'skipped', 'cancelled']) {
    assert.equal(starts(completed(executor, 'Trusted admission executor skipped', conclusion)), false, `unbound executor ${conclusion}`);
  }
  for (const foreign of [`${flows}/ci.yml`, `${flows}/trusted-admission-observe.yml`, `${flows}/trusted-admission-e2e.yml`,
    `x/${flows}/trusted-admission-executor.yml`, '']) {
    assert.equal(starts(completed(foreign, title, 'success')), false, foreign);
  }
  assert.equal(starts({ ref: develop, event_name: 'workflow_run', event: {} }), false);
  assert.equal(starts(closed(true)), true);
  assert.equal(starts(closed(false)), false);
  assert.equal(starts({ ref: develop, event_name: 'pull_request_target', event: {} }), false);
  for (const operation of ['approve', 'revoke', 'reconcile', 'duplicate-fixture', 'sweep']) {
    const dispatch = { ref: develop, event_name: 'workflow_dispatch', event: { inputs: { operation } } };
    assert.equal(starts(dispatch), true, operation);
    assert.equal(starts({ ...dispatch, ref: 'refs/heads/master' }), false, operation);
  }
  for (const event_name of ['push', 'schedule']) {
    assert.equal(starts({ ref: develop, event_name, event: {} }), true, event_name);
    assert.equal(starts({ ref: 'refs/heads/master', event_name, event: {} }), false, event_name);
  }
  assert.equal(starts({ ...closed(true), ref: 'refs/heads/master' }), false);
  assert.equal(starts(completed(executor, title, 'skipped')), false, 'bound executor skipped');
});

void test('#412 master push uses a secret-free signal and the protected publisher job', () => {
  const signal = parse(workflowText('master-signal')) as {
    name: string; on: unknown; permissions: unknown; jobs: Record<string, unknown>;
  };
  assert.deepEqual(signal.on, { push: { branches: ['master'] } });
  assert.deepEqual(signal.permissions, {});
  assert.deepEqual(signal.jobs, { signal: { 'runs-on': 'ubuntu-24.04', steps: [{ run: 'true' }] } });
  const publish = workflowText('publish');
  const triggers = parse(publish) as { on: { workflow_run: { workflows: string[]; types: string[] } } };
  assert.ok(triggers.on.workflow_run.workflows.includes(signal.name));
  assert.deepEqual(triggers.on.workflow_run.types, ['completed']);
  const starts = jobCondition(publish, 'publish');
  const workflow_run = { path: '.github/workflows/trusted-admission-master-signal.yml@refs/heads/master',
    event: 'push', head_branch: 'master', repository: { id: 819 }, head_repository: { id: 819 } };
  const context = { repository_id: 819, ref: 'refs/heads/develop', event_name: 'workflow_run' };
  assert.equal(starts({ ...context, event: { action: 'completed', workflow_run } }), true);
  for (const different of [{ event: 'workflow_dispatch' }, { head_branch: 'develop' },
    { repository: { id: 1 } }, { head_repository: { id: 1 } }, { path: workflow_run.path + '/other' }]) {
    assert.equal(starts({ ...context, event: { action: 'completed', workflow_run: { ...workflow_run, ...different } } }), false);
  }
  assert.equal(starts({ ...context, ref: 'refs/heads/master', event: { action: 'completed', workflow_run } }), false);
});

void test('Fable240 F-03 a secret-free job reports failed, skipped and cancelled scheduled publishes', t => {
  const { jobs } = parse(workflowText('publish')) as {
    jobs: Record<string, { if: string; needs?: string; steps: { run: string; env: Record<string, string> }[] }>;
  };
  const monitor = jobs['report-sweep-failure'];
  assert.ok(monitor, 'scheduled sweeps need a failure report job');
  assert.equal(monitor.needs, 'publish');
  assert.match(monitor.if, /\balways\(\)/, 'override the default success-only dependency condition');
  const evaluate = workflowExpression(monitor.if);
  for (const event_name of ['schedule', 'push', 'workflow_dispatch', 'workflow_run']) {
    for (const result of ['success', 'failure', 'skipped', 'cancelled']) {
      assert.equal(Boolean(evaluate({ github: { event_name }, needs: { publish: { result } } })),
        event_name === 'schedule' && result !== 'success', `${event_name}/${result}`);
    }
  }
  const step = monitor.steps[0]!;
  assert.deepEqual(step.env, { PUBLISH_RESULT: '${{ needs.publish.result }}' });
  assert.doesNotMatch(JSON.stringify(monitor), /secrets|environment|"uses"/);
  const dir = mkdtempSync(join(tmpdir(), 'sweep-failure-summary-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const summary = join(dir, 'summary');
  for (const result of ['failure', 'skipped', 'cancelled']) {
    const script = spawnSync('bash', ['-e', '-c', step.run], {
      env: { ...process.env, GITHUB_STEP_SUMMARY: summary, PUBLISH_RESULT: result }, encoding: 'utf8',
    });
    assert.equal(script.status, 1, script.stderr);
    assert.ok(readFileSync(summary, 'utf8').includes(`Scheduled trusted admission sweep ended with publisher result: ${result}.`));
  }
});

void test('S4 a master request is a dispatch of the protected controller from the develop tip', () => {
  const controller = { ...source, path: '.github/workflows/trusted-admission-controller.yml' };
  const dispatch: Run = { ...run, path: controller.path, event: 'workflow_dispatch' };
  assert.equal(observedProducer(dispatch, controller, 819, 'workflow_dispatch').event, 'workflow_dispatch');
  for (const foreign of [{ head_branch: 'master' }, { head_branch: null }, { head_sha: 'e'.repeat(40) }, { event: 'pull_request_target' }]) {
    assert.throws(() => observedProducer({ ...dispatch, ...foreign }, controller, 819, 'workflow_dispatch'), /producer identity/);
  }
  // No other event may claim a develop-tip binding by default.
  assert.throws(() => observedProducer({ ...dispatch, event: 'push' }, controller, 819, 'push'), /producer identity/);
});


void test('#320 executor uploads failure evidence only after a failed host gate', () => {
  const { jobs } = parse(workflowText('executor')) as { jobs: {
    suite: { steps: { id?: string; name?: string; if?: string; with?: Record<string, string> }[] };
    collect: { needs: string[]; if?: string };
  } };
  const { steps } = jobs.suite;
  const gate = steps.find(step => step.name === 'Admission host gate');
  const failure = steps.find(step => step.name === 'Upload guest failure receipt');
  const success = steps.find(step => step.with?.name?.startsWith('admission-job-'));
  assert.equal(gate?.id, 'host-gate');
  assert.ok(gate && failure && steps.indexOf(failure) > steps.indexOf(gate));
  assert.equal(failure.if, "\${{ failure() && steps.host-gate.outcome == 'failure' }}");
  assert.deepEqual(failure.with, {
    name: 'admission-failure-\${{ github.run_attempt }}-\${{ matrix.slot }}',
    path: '\${{ runner.temp }}/admission-job/failure/manifest.json', 'if-no-files-found': 'ignore', 'retention-days': 3,
  });
  assert.equal(success?.with?.path, '\${{ runner.temp }}/admission-job/manifest.json');
  assert.deepEqual(jobs.collect.needs, ['plan', 'suite']);
  assert.equal(jobs.collect.if, undefined);
});
