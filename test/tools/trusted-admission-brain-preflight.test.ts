import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { test } from 'node:test';
import {
  authorizeBrain, candidateEvaluation, harnessAt, preflightReceipt,
} from '../../tools/trusted-admission/brain-preflight.ts';
import { hash } from '../../tools/trusted-admission/contract.ts';
import { targetEvaluation } from '../../tools/trusted-admission/control.ts';
import type { Evaluation } from '../../tools/trusted-admission/contract.ts';
import type { GitHub } from '../../tools/trusted-admission/github.ts';
import type { Approval, ApprovalPolicy, Entry, Subject } from '../../tools/trusted-admission/ledger.ts';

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
  const decision = new Date('2026-11-23T00:00:00.000Z');
  const result = await preflightReceipt(subject.repositoryId, candidate, policy, subject, {
    inspect: () => Promise.resolve({ evaluation, pullRequest: 117 }),
    entries: () => Promise.resolve([approval()]),
    candidateHarness: () => harness('a'),
    developHarness: () => harness('a'),
    now: () => decision,
  });
  assert.equal(result.error, null);
  assert.equal(result.receipt.checkedAt, decision.toISOString());
  assert.deepEqual({ authorization: result.receipt.authorization, reason: result.receipt.reason },
    { authorization: 'denied', reason: 'approval expired' });
});

void test('S-04 candidate is not tip and has no open PR writes preflight unavailable', async () => {
  const gh = {
    context: { id: subject.repositoryId },
    json: (path: string) => {
      if (path === '') return Promise.resolve({ id: subject.repositoryId, default_branch: 'develop' });
      if (path === 'branches/develop') return Promise.resolve({ protected: true, commit: { sha: policySha } });
      if (path === `commits/${candidate}/pulls?per_page=100`) return Promise.resolve([]);
      return Promise.reject(new Error(`Unexpected GitHub path: ${path}`));
    },
  } as unknown as GitHub;
  const inspect = () => candidateEvaluation(gh, candidate, policySha);
  await assert.rejects(inspect(), /develop tip or the head of exactly one open develop PR/);
  const result = await preflightReceipt(subject.repositoryId, candidate, policy, subject, {
    inspect,
    entries: () => Promise.resolve([]), candidateHarness: () => harness('a'), developHarness: () => harness('a'),
    now: () => t0,
  });
  assert.match(String(result.error), /develop tip or the head of exactly one open develop PR/);
  assert.deepEqual({ authorization: result.receipt.authorization, reason: result.receipt.reason,
    pullRequest: result.receipt.pullRequest, evaluation: result.receipt.evaluation },
  { authorization: 'denied', reason: 'preflight unavailable', pullRequest: null, evaluation: null });
});

void test('S-04 cron without approval writes a denial receipt and remains an available decision', async () => {
  const result = await preflightReceipt(subject.repositoryId, candidate, policy, subject, {
    inspect: () => Promise.resolve({ evaluation, pullRequest: null }),
    entries: () => Promise.resolve([]), candidateHarness: () => harness('a'), developHarness: () => harness('a'),
    now: () => t0,
  });
  assert.equal(result.error, null);
  assert.deepEqual({ authorization: result.receipt.authorization, reason: result.receipt.reason },
    { authorization: 'denied', reason: 'no Owner approval' });
});

void test('S-04 ci-policy approval does not authorize brain-real', () => {
  const result = authorizeBrain(evaluation, [approval({ kind: 'ci-policy' })], policy, subject,
    harness('a'), harness('a'), t0);
  assert.deepEqual({ authorization: result.authorization, reason: result.reason },
    { authorization: 'denied', reason: 'no Owner approval' });
});

void test('S-04 proposed digest mismatch is denied', () => {
  const moved = { ...evaluation, proposedDigest: hash('different proposal') };
  const result = authorizeBrain(moved, [approval()], policy, subject, harness('a'), harness('a'), t0);
  assert.deepEqual({ authorization: result.authorization, reason: result.reason },
    { authorization: 'denied', reason: 'proposed policy differs' });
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
  const root = resolve(import.meta.dirname, '../..');
  const revision = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8' }).trim();
  const observed = harnessAt(root, revision);
  const expected = createHash('sha256').update(readFileSync(resolve(root, 'test/brain-real/matrix.test.ts'))).digest('hex');
  assert.equal(observed.digest, expected);
  assert.match(observed.tree, /^[0-9a-f]{40}:[0-9a-f]{40}$/);
});
