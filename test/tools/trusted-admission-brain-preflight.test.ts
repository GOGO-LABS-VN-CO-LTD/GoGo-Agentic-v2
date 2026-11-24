import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, relative, resolve, sep } from 'node:path';
import { after, test, type TestContext } from 'node:test';
import {
  authorizationReceiptSchema, authorizeBrain, harnessAt, preflightReceipt,
} from '../../tools/trusted-admission/brain-preflight.ts';
import { hash } from '../../tools/trusted-admission/contract.ts';
import { targetEvaluation } from '../../tools/trusted-admission/control.ts';
import type { Evaluation } from '../../tools/trusted-admission/contract.ts';
import { parse } from 'yaml';
import type { GitHub } from '../../tools/trusted-admission/github.ts';
import { approvalExternalId, approvalPolicyPath, ledgerName } from '../../tools/trusted-admission/ledger.ts';
import type { Approval, ApprovalPolicy, CheckRun, Entry, Subject } from '../../tools/trusted-admission/ledger.ts';

const candidate = 'c'.repeat(40);
const policySha = 'a'.repeat(40);
const owner = 42;
const t0 = new Date('2026-11-22T00:00:00.000Z');
const subject: Subject = { repositoryId: 819, target: 'develop', candidateSha: candidate };
const policy: ApprovalPolicy = {
  version: 1, appId: 5861007, ownerIds: [owner], approverEpoch: 1, maxTtlHours: 168, invalidateMarginMinutes: 120,
};
const evaluation: Evaluation = {
  target: 'develop', baseSha: policySha, mergeBaseSha: policySha, candidateSha: candidate, policySha,
  policyVersion: 2, policyDigest: hash('active'), targetDigest: hash('active'), proposedDigest: hash('proposed'),
  policyChanged: true, scope: 'full', rosterDigest: hash('roster'),
};
const approval = (overrides: Partial<Approval> = {}): Approval => ({
  schemaVersion: 1, type: 'approval', approvalId: 'f'.repeat(32), ...subject, kind: 'brain-real', scope: 'full',
  policySha, policyVersion: 2, policyDigest: evaluation.policyDigest, proposedDigest: evaluation.proposedDigest,
  approvalPolicyVersion: 1, approverEpoch: 1, approverId: owner,
  reviewRef: 'https://github.com/example/repository/issues/82', reviewedSha: candidate,
  issuedAt: t0.toISOString(), expiresAt: '2026-11-23T00:00:00.000Z', supersedes: null, ...overrides,
});
const harness = (seed: string) => ({
  tree: `${seed.repeat(40)}:${seed.repeat(40)}`,
  trees: { testBrainReal: seed.repeat(40), deployCognee: seed.repeat(40) },
  digest: hash(seed),
});

void test('R03-SEC-01 grants only the exact live brain approval and marks protected harness qualification', () => {
  const unchanged = { ...evaluation, proposedDigest: evaluation.policyDigest, policyChanged: false };
  const matching = approval({ proposedDigest: unchanged.proposedDigest });
  const result = authorizeBrain(unchanged, [matching], policy, subject, harness('a'), harness('a'), t0);
  assert.equal(result.authorization, 'granted');
  assert.deepEqual(result.approval, { approvalId: 'f'.repeat(32), expiresAt: '2026-11-23T00:00:00.000Z' });
  assert.deepEqual({ source: result.harness?.source, eligible: result.harness?.qualificationEligible },
    { source: 'develop', eligible: true });
});

void test('S-02 a policy-path change makes an otherwise equal harness qualification-ineligible', () => {
  const result = authorizeBrain(evaluation, [approval()], policy, subject, harness('a'), harness('a'), t0);
  assert.equal(result.authorization, 'granted');
  assert.deepEqual({ source: result.harness?.source, eligible: result.harness?.qualificationEligible },
    { source: 'candidate-approved', eligible: false });
});

void test('R03-SEC-01 denies every missing, moved, expired, revoked or untrusted approval', () => {
  const cases: [string, Entry[], ApprovalPolicy, Evaluation, Date, string][] = [
    ['no approval', [], policy, evaluation, t0, 'no Owner approval'],
    ['wrong SHA', [approval({ candidateSha: 'e'.repeat(40), reviewedSha: 'e'.repeat(40) })], policy, evaluation, t0, 'wrong SHA'],
    ['expired', [approval()], policy, evaluation, new Date('2026-11-23T00:00:00.000Z'), 'approval expired'],
    ['non-owner', [approval({ approverId: 43 })], policy, evaluation, t0, 'approver is not an Owner'],
    ['owners unpinned', [approval()], { ...policy, ownerIds: null }, evaluation, t0, 'approver is not an Owner'],
    ['policy digest moved', [approval()], policy, { ...evaluation, policyDigest: hash('changed') }, t0, 'active policy changed'],
  ];
  const revoked: Entry[] = [approval(), {
    schemaVersion: 1, type: 'revoke', approvalId: 'f'.repeat(32), ...subject, revokerId: owner,
    revokedAt: '2026-11-22T01:00:00.000Z',
  }];
  cases.push(['revoked', revoked, policy, evaluation, t0, 'approval revoked']);
  const older = approval({ approvalId: '1'.repeat(32) });
  const broken = approval({ approvalId: '2'.repeat(32), issuedAt: '2026-11-22T01:00:00.000Z', supersedes: null });
  cases.push(['broken supersession', [older, broken], policy, evaluation, t0, 'approval chain broken']);
  for (const [name, entries, activePolicy, inspected, now, reason] of cases) {
    const result = authorizeBrain(inspected, entries, activePolicy, subject, harness('a'), harness('a'), now);
    assert.deepEqual({ authorization: result.authorization, reason: result.reason, approval: result.approval },
      { authorization: 'denied', reason, approval: null }, name);
  }
});

void test('R03-SEC-01 changed harness needs a proposed digest distinct from protected policy', () => {
  const unchanged = { ...evaluation, proposedDigest: evaluation.policyDigest };
  const matching = approval({ proposedDigest: unchanged.proposedDigest });
  const denied = authorizeBrain(unchanged, [matching], policy, subject, harness('b'), harness('a'), t0);
  assert.equal(denied.authorization, 'denied');
  assert.equal(denied.reason, 'candidate harness is not covered by the proposed digest');
  assert.equal(denied.harness?.source, 'candidate-approved');
  assert.equal(denied.harness?.qualificationEligible, false);
});

void test('F-01 checkedAt is captured once at the decision after asynchronous preflight work', async () => {
  const decision = new Date(approval().expiresAt);
  let clock = new Date(decision.getTime() - 1);
  let harnessReads = 0;
  let clockReads = 0;
  const readHarness = () => {
    if (++harnessReads === 2) clock = decision;
    return harness('a');
  };
  const result = await preflightReceipt(subject.repositoryId, candidate, policy, subject, {
    inspect: () => Promise.resolve({ evaluation, pullRequest: 117 }),
    entries: () => Promise.resolve([approval()]),
    candidateHarness: readHarness,
    developHarness: readHarness,
    now: () => { clockReads++; return clock; },
  });
  assert.equal(result.error, null);
  assert.equal(clockReads, 1);
  assert.deepEqual({ authorization: result.receipt.authorization, reason: result.receipt.reason },
    { authorization: 'denied', reason: 'approval expired' });
  assert.equal(result.receipt.checkedAt, decision.toISOString());
});

const root = resolve(import.meta.dirname, '../..');
const cli = 'tools/trusted-admission/brain-preflight.ts';
const preload = new URL('../fixtures/trusted-admission/brain-preflight-cli.ts', import.meta.url);
// The CLI and harnessAt read committed harness trees with the control-plane git(), whose env is stripped. Run them
// on a Git fixture created and owned by the UID running the test, never on the checkout under test, which the
// admission guest keeps root-owned so that Git rightly refuses it (GOGO-82, run 45258700352; same pattern as the
// gitFixture of trusted-admission-workflow.test.ts). The fixture commits the tracked protected harness files.
const fixtureRoot = mkdtempSync(resolve(tmpdir(), 'admission-git-fixture-'));
after(() => rmSync(fixtureRoot, { recursive: true, force: true }));
const fixtureEnv = { ...process.env, GIT_AUTHOR_DATE: '2026-11-22T00:00:00Z', GIT_COMMITTER_DATE: '2026-11-22T00:00:00Z' };
/** Commits `files` (path -> bytes, mode) in a new repository under the fixture root and returns its path and HEAD. */
function commitFixture(name: string, files: Map<string, { bytes: Buffer; mode: number }>) {
  const repo = resolve(fixtureRoot, name);
  const git = (...args: string[]) => execFileSync('git', args, { cwd: repo, env: fixtureEnv, encoding: 'utf8' }).trim();
  mkdirSync(repo);
  git('init', '--quiet', '--initial-branch=develop');
  git('config', 'user.name', 'Admission fixture');
  git('config', 'user.email', 'fixture@example.invalid');
  for (const [path, { bytes, mode }] of files) {
    mkdirSync(dirname(resolve(repo, path)), { recursive: true });
    writeFileSync(resolve(repo, path), bytes, { mode });
    chmodSync(resolve(repo, path), mode);
  }
  git('add', '--all');
  git('commit', '--quiet', '-m', 'protected harness');
  return { repo, head: git('rev-parse', 'HEAD') };
}
// Protected harness files read from the filesystem (no Git call on the checkout, which the guest keeps root-owned).
function harnessFiles() {
  const files = new Map<string, { bytes: Buffer; mode: number }>();
  for (const top of ['test/brain-real', 'deploy/cognee']) {
    for (const entry of readdirSync(resolve(root, top), { recursive: true, withFileTypes: true })) {
      if (!entry.isFile()) continue;
      const absolute = resolve(entry.parentPath, entry.name);
      files.set(relative(root, absolute).split(sep).join('/'), { bytes: readFileSync(absolute), mode: statSync(absolute).mode & 0o777 });
    }
  }
  return files;
}
const { repo: fixtureRepo, head: fixtureHead } = commitFixture('repo', harnessFiles());
const revision = fixtureHead;
const gitDirectory = resolve(fixtureRepo, '.git');
const tipEvaluation: Evaluation = { ...evaluation, candidateSha: revision, baseSha: revision,
  mergeBaseSha: revision, policySha: revision, proposedDigest: evaluation.policyDigest, policyChanged: false };

function cliFixture(t: TestContext, inspected: Evaluation, entry?: Approval) {
  const directory = mkdtempSync(resolve(tmpdir(), 'brain-preflight-cli-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const control = resolve(directory, 'control');
  mkdirSync(resolve(control, 'tools/trusted-admission'), { recursive: true });
  symlinkSync(gitDirectory, resolve(control, '.git'));
  symlinkSync(resolve(root, cli), resolve(control, cli));
  symlinkSync(fixtureRepo, resolve(directory, 'candidate'));
  writeFileSync(resolve(control, approvalPolicyPath), JSON.stringify(policy));
  const runs: CheckRun[] = entry ? [{
    id: 1, name: ledgerName('develop'), head_sha: inspected.candidateSha, app: { id: policy.appId },
    url: 'https://api.github.com/repos/example/repository/check-runs/1', status: 'completed', conclusion: 'success',
    external_id: approvalExternalId(entry.approvalId), output: { title: null, summary: JSON.stringify(entry) },
  }] : [];
  const output = resolve(directory, 'output');
  const env = {
    ...process.env, NODE_OPTIONS: '--import=' + preload.href,
    GITHUB_REF: 'refs/heads/develop', GITHUB_WORKFLOW_SHA: revision,
    GITHUB_WORKFLOW_REF: 'example/repository/.github/workflows/brain-real.yml@refs/heads/develop',
    GITHUB_REPOSITORY: 'example/repository', GITHUB_REPOSITORY_ID: String(subject.repositoryId),
    GITHUB_API_URL: 'https://api.github.com',
    GITHUB_EVENT_NAME: inspected.candidateSha === revision ? 'schedule' : 'workflow_dispatch',
    GH_TOKEN: 'offline', GITHUB_OUTPUT: output, GITHUB_STEP_SUMMARY: resolve(directory, 'summary'),
    BRAIN_REAL_CANDIDATE_SHA: inspected.candidateSha,
    BRAIN_TEST_INPUT: JSON.stringify({ evaluation: inspected, runs, now: t0.getTime() }),
  };
  return { directory, control, env, output };
}

const tipApproval = approval({ candidateSha: revision, reviewedSha: revision, policySha: revision,
  proposedDigest: tipEvaluation.proposedDigest });
const deniedCases = [
  { name: 'no open PR', inspected: { ...tipEvaluation, candidateSha: candidate }, entry: undefined,
    exitCode: 1, reason: 'preflight unavailable' },
  { name: 'cron without approval', inspected: tipEvaluation, entry: undefined,
    exitCode: 0, reason: 'no Owner approval' },
  { name: 'wrong kind', inspected: tipEvaluation, entry: { ...tipApproval, kind: 'ci-policy' },
    exitCode: 0, reason: 'no Owner approval' },
  { name: 'wrong proposed digest', inspected: tipEvaluation, entry: { ...tipApproval, proposedDigest: hash('different proposal') },
    exitCode: 0, reason: 'proposed policy differs' },
] as const;

for (const { name, inspected, entry, exitCode, reason } of deniedCases) {
  void test('S-04 CLI writes a denied manifest and returns the expected exit status for ' + name, t => {
    const { directory, control, env, output } = cliFixture(t, inspected, entry);
    const args = ['--experimental-test-module-mocks', cli, '../candidate', directory];
    const result = spawnSync(process.execPath, args, { cwd: control, env, encoding: 'utf8' });
    assert.equal(result.status, exitCode, result.stderr);
    if (exitCode === 1) assert.match(result.stderr, /develop tip or the head of exactly one open develop PR/);
    const receipt = authorizationReceiptSchema.parse(JSON.parse(readFileSync(resolve(directory, 'manifest.json'), 'utf8')));
    assert.equal(receipt.authorization, 'denied');
    assert.equal(receipt.reason, reason);
    assert.equal(receipt.candidateSha, inspected.candidateSha);
    assert.equal(receipt.repositoryId, subject.repositoryId);
    assert.equal(receipt.pullRequest, null);
    assert.equal(receipt.approval, null);
    assert.deepEqual(receipt.evaluation, exitCode === 1 ? null : inspected);
    assert.match(readFileSync(output, 'utf8'), /^authorization=denied$/m);
  });
}

void test('P2 a partial live write preserves the staged workflow denial byte for byte', t => {
  const { directory, control, env, output } = cliFixture(t, { ...tipEvaluation, candidateSha: candidate });
  const workflow = parse(readFileSync(resolve(root, '.github/workflows/brain-real.yml'), 'utf8')) as {
    jobs: { preflight: { steps: { id?: string; run?: string }[] } };
  };
  const step = (id: string) => {
    const script = workflow.jobs.preflight.steps.find(step => step.id === id)?.run;
    assert.ok(script, id);
    return script;
  };
  const run = (id: string, cwd: string, fault = false) => spawnSync('bash', ['-eu', '-o', 'pipefail', '-c', step(id)], {
    cwd, encoding: 'utf8', env: { ...env, CANDIDATE_SHA: candidate, REPOSITORY_ID: '819', BRAIN_TEST_PARTIAL_WRITE: fault ? '1' : '0' },
  });
  const staged = run('authorization-fallback', directory);
  assert.equal(staged.status, 0, staged.stderr);
  const manifest = resolve(directory, 'brain-authorization/manifest.json');
  const before = readFileSync(manifest, 'utf8');
  assert.equal(authorizationReceiptSchema.parse(JSON.parse(before)).authorization, 'denied');
  const live = run('authorization', control, true);
  assert.equal(live.status, 1, live.stderr);
  assert.match(live.stderr, /injected ENOSPC after 16 receipt bytes/);
  assert.equal(readFileSync(manifest, 'utf8'), before);

  const retry = run('authorization', control);
  assert.equal(retry.status, 1, retry.stderr);
  assert.match(retry.stderr, /develop tip or the head of exactly one open develop PR/);
  const published = authorizationReceiptSchema.parse(JSON.parse(readFileSync(manifest, 'utf8')));
  assert.equal(published.checkedAt, t0.toISOString(), 'the complete live denial replaced the fallback');
  assert.equal(published.reason, 'preflight unavailable');
  assert.match(readFileSync(output, 'utf8'), /^authorization=denied$/m);
});

void test('F-03 develop no-PR approval binds candidate, fetched ref and control revision to one SHA', async () => {
  let branchReads = 0;
  const moved = 'b'.repeat(40);
  const gh = {
    context: { id: subject.repositoryId },
    json: (path: string) => {
      if (path === '') return Promise.resolve({ id: subject.repositoryId, default_branch: 'develop' });
      if (path === 'branches/develop') {
        branchReads++;
        return Promise.resolve({ protected: true, commit: { sha: branchReads === 1 ? policySha : moved } });
      }
      return Promise.reject(new Error(`Unexpected GitHub path: ${path}`));
    },
  } as unknown as GitHub;
  await assert.rejects(targetEvaluation(gh, moved, policySha),
    /Develop candidate, fetched ref and control revision must match/);
  assert.equal(branchReads, 1, 'the mismatch is rejected before a second ref read or Git fetch');
});

void test('R03-SEC-01 committed harness identity binds both trees and exact matrix bytes', () => {
  // Known committed bytes, then a different working tree: the identity must come from the commit, never the checkout.
  const committed = Buffer.from('// GOGO-82 committed matrix fixture\n');
  const { repo, head } = commitFixture('r03', new Map([
    ['test/brain-real/matrix.test.ts', { bytes: committed, mode: 0o644 }],
    ['deploy/cognee/README.md', { bytes: Buffer.from('cognee fixture\n'), mode: 0o644 }],
  ]));
  writeFileSync(resolve(repo, 'test/brain-real/matrix.test.ts'), '// changed after the commit\n');
  const observed = harnessAt(repo, head);
  const expected = createHash('sha256').update(committed).digest('hex');
  assert.equal(observed.digest, expected);
  assert.match(observed.tree, /^[0-9a-f]{40}:[0-9a-f]{40}$/);
});
