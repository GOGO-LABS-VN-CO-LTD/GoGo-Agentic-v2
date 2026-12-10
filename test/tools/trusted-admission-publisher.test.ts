import assert from 'node:assert/strict';
import { generateKeyPairSync, verify } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { execFileSync, spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { parse } from 'yaml';
import { fixtureToken, invalidInstallationTokens } from '../integration/fixtures/g5-token.ts';
import { appJwt, installationToken, RestChecks } from '../../tools/trusted-admission/app.ts';
import type { ChecksApi, CheckWrite } from '../../tools/trusted-admission/app.ts';
import { hash, rosterDigest, schemaVersion } from '../../tools/trusted-admission/contract.ts';
import type { RequestManifest } from '../../tools/trusted-admission/contract.ts';
import { controllerSubject, isLatestController, requireProtectedPolicy, requireUnchangedPolicy } from '../../tools/trusted-admission/control.ts';
import type { Evaluation, GuestFailure } from '../../tools/trusted-admission/contract.ts';
import { runSchema } from '../../tools/trusted-admission/github.ts';
import { inspect, policyDigestAt } from '../../tools/trusted-admission/inspect.ts';
import {
  approvalPolicySchema, canonicalBody, canonicalName, checkApproval, decide, decisionSchema, hour, ledgerName, parseDecision,
} from '../../tools/trusted-admission/ledger.ts';
import type { Approval, ApprovalPolicy, CheckRun, Decision, Receipt, Subject } from '../../tools/trusted-admission/ledger.ts';
import { checkRunSchema } from '../../tools/trusted-admission/ledger.ts';
import { unresolvedIntents } from '../../tools/trusted-admission/queue.ts';
import {
  append, appChecks, approvalFor, approve, approveInputSchema, ledger, loadApprovalPolicy, lower, ownerDispatch, publish, publisherDeadline, revocationFor, revoke, sweep,
} from '../../tools/trusted-admission/publisher.ts';
import type { Ctx, Dispatch } from '../../tools/trusted-admission/publisher.ts';
import * as publisher from '../../tools/trusted-admission/publisher.ts';
import { markPending, onExecutorCompletion, reconcile, withLock } from '../../tools/trusted-admission/publisher.ts';
import { doneSchema, history, intentSchema, jobTimeoutMinutes, journalDuplicateFixture, leaseMs, opsName,
  readOps, recordDecision, requireLease } from '../../tools/trusted-admission/queue.ts';

// Offline unit tests. Every assumption about GitHub behaviour here (PATCH of a completed check,
// app.id on read-back, filter=all listing, token scoping, dispatch actor fields) is a fake and
// is re-proved by the S4 E2E on real GitHub.
const appId = 5861007;
const owner = 42;
const repoApi = 'https://api.github.com/repos/example/repository';
const candidate = 'c'.repeat(40);
const policySha = 'a'.repeat(40);
const d = (seed: string) => hash(seed);
const t0 = new Date('2026-11-22T00:00:00.000Z');
const at = (hours: number) => new Date(t0.getTime() + hours * hour);
const subject: Subject = { repositoryId: 819, target: 'develop', candidateSha: candidate };
const policy: ApprovalPolicy = {
  version: 1, appId, ownerIds: [owner], approverEpoch: 1, maxTtlHours: 168, invalidateMarginMinutes: 120,
};
const evaluation = (changed: boolean): Evaluation => ({
  target: 'develop', baseSha: policySha, mergeBaseSha: policySha, candidateSha: candidate, policySha,
  policyVersion: 1, policyDigest: d('active'), targetDigest: d('active'),
  proposedDigest: changed ? d('proposed') : d('active'), policyChanged: changed, scope: 'full', rosterDigest: d('roster'),
});
const receipt = (changed = true, overrides: Partial<Evaluation> = {}): Receipt => ({
  binding: { ...evaluation(changed), ...overrides, repositoryId: 819, pullRequest: 7 },
  controllerArtifact: { runId: 800, attempt: 1 },
  executorArtifact: { runId: 900, attempt: 1 },
  verifiedJobs: [1, 2, 3, 4, 5, 6].map(jobId => ({ jobId })),
});
const approval = (overrides: Partial<Approval> = {}): Approval => ({
  schemaVersion: 1, type: 'approval', approvalId: 'f'.repeat(32), ...subject, kind: 'ci-policy', scope: 'full',
  policySha, policyVersion: 1, policyDigest: d('active'), proposedDigest: d('proposed'), approvalPolicyVersion: 1,
  approverEpoch: 1, approverId: owner, reviewRef: 'https://github.com/example/repository/pull/7', reviewedSha: candidate,
  issuedAt: t0.toISOString(), expiresAt: at(24).toISOString(), supersedes: null, ...overrides,
});

class FakeChecks implements ChecksApi {
  readonly repoApi = repoApi;
  runs: (CheckRun & { headSha: string })[] = [];
  writes = 0;
  afterWrite: ((run: CheckRun) => void) | undefined;
  corruptReadBack = false;
  staleReadBack: string | undefined;
  failReadBack = 0;
  beforeList: ((name: string) => void) | undefined;
  canonicalWrites = 0;
  writeLog: CheckWrite['conclusion'][] = [];
  private next = 1000;

  constructor(seed: CheckRun[] = []) {
    this.runs = seed.map(run => ({ ...structuredClone(run), headSha: run.head_sha }));
    this.next = Math.max(this.next, ...seed.map(run => run.id + 1));
  }

  insert(sha: string, body: CheckWrite, app = appId): CheckRun {
    const run = {
      id: this.next++, name: body.name, head_sha: sha, headSha: sha, external_id: body.external_id,
      status: body.conclusion === null ? 'queued' : 'completed',
      conclusion: body.conclusion, url: `${repoApi}/check-runs/${this.next}`, app: { id: app },
      output: { title: body.title, summary: body.summary },
    };
    run.url = `${repoApi}/check-runs/${run.id}`;
    this.runs.push(run);
    return structuredClone(run);
  }

  list(sha: string, name: string): Promise<CheckRun[]> {
    // Real listing is filtered by app_id; forged runs are still returned here to prove the
    // reader filters by app.id itself.
    this.beforeList?.(name);
    return Promise.resolve(this.runs.filter(run => run.headSha === sha && run.name === name).map(run => structuredClone(run)));
  }

  get(id: number): Promise<CheckRun> {
    const run = this.runs.find(entry => entry.id === id);
    if (!run) return Promise.reject(new Error('404'));
    const copy = structuredClone(run);
    const canonical = copy.name === canonicalName('develop');
    if (canonical && this.corruptReadBack) copy.conclusion = copy.conclusion === 'success' ? 'failure' : 'success';
    if (canonical && this.staleReadBack !== undefined) copy.output.summary = this.staleReadBack;
    if (canonical && this.failReadBack > 0) {
      this.failReadBack--;
      return Promise.reject(new Error('read-back timed out'));
    }
    return Promise.resolve(copy);
  }

  create(sha: string, body: CheckWrite): Promise<CheckRun> {
    this.writes++;
    if (body.name === canonicalName('develop')) {
      this.canonicalWrites++;
      this.writeLog.push(body.conclusion);
    }
    const run = this.insert(sha, body);
    this.afterWrite?.(run);
    return Promise.resolve(run);
  }

  update(id: number, body: CheckWrite): Promise<CheckRun> {
    this.writes++;
    if (body.name === canonicalName('develop') && body.external_id === 'canonical') {
      this.canonicalWrites++;
      this.writeLog.push(body.conclusion);
    }
    const run = this.runs.find(entry => entry.id === id);
    if (!run) return Promise.reject(new Error('404'));
    Object.assign(run, { name: body.name, external_id: body.external_id, conclusion: body.conclusion,
      status: body.conclusion === null ? 'queued' : 'completed',
      output: { title: body.title, summary: body.summary } });
    this.afterWrite?.(run);
    return Promise.resolve(structuredClone(run));
  }

  canonical() {
    return this.runs.filter(run => run.name === canonicalName('develop') && run.app?.id === appId);
  }
}

function setup(now = t0, overrides: Partial<ApprovalPolicy> = {}) {
  const checks = new FakeChecks();
  const clock = { now };
  const moved = { value: false };
  const ctx: Ctx = {
    checks, policy: { ...policy, ...overrides }, subject, jobDeadline: Infinity, now: () => clock.now,
    sleep: ms => {
      clock.now = new Date(clock.now.getTime() + ms);
      return Promise.resolve();
    },
    isLatest: () => Promise.resolve(true),
    fresh: () => moved.value ? Promise.reject(new Error('develop moved')) : Promise.resolve(),
  };
  return { checks, clock, ctx, moved };
}

function pub(ctx: Ctx, r: Receipt | null, denial?: string) {
  return withLock(ctx, 'publish', r?.controllerArtifact ?? null, held => publish(ctx, held, r, denial)) as Promise<Decision>;
}

function decisionOf(run: CheckRun | undefined): Decision {
  return decisionSchema.parse(JSON.parse(run?.output.summary ?? ''));
}

void test('S3 approval policy pins App 5861007, caps TTL at 7 days and pins exactly the provisioned Owner ID', () => {
  const pinned = loadApprovalPolicy();
  assert.equal(pinned.appId, appId);
  assert.equal(pinned.maxTtlHours, 168);
  // The Owner's numeric GitHub user ID; a login is never trusted for approvals.
  assert.deepEqual(pinned.ownerIds, [23242146]);
  assert.throws(() => approvalPolicySchema.parse({ ...pinned, maxTtlHours: 169 }));
  // Unset IDs still fail closed, and the pinned policy refuses anyone who is not the pinned Owner.
  assert.throws(() => ownerDispatch(dispatch(), { ...pinned, ownerIds: null }), /Owner IDs are not pinned/);
  assert.throws(() => ownerDispatch(dispatch({ actorId: 43, senderId: 43 }), pinned), /Only an Owner/);
  assert.equal(ownerDispatch(dispatch({ actorId: 23242146, senderId: 23242146 }), pinned), 23242146);
});

void test('S3 A1 accepts only an approval bound to exact SHA, scope, policy, identity and live window', () => {
  const entries = [approval()];
  const ok = (a: Approval, now = t0, p = policy) => checkApproval(a, [a], evaluation(true), p, subject, 'ci-policy', now);
  assert.equal(ok(approval()).valid, true);
  const cases: [string, Approval, Date?, ApprovalPolicy?][] = [
    ['wrong SHA', approval({ candidateSha: 'e'.repeat(40), reviewedSha: 'e'.repeat(40) })],
    ['review SHA differs', approval({ reviewedSha: 'e'.repeat(40) })],
    ['wrong approval kind', approval({ kind: 'brain-real' })],
    ['wrong scope', approval({ scope: 'v2' })],
    ['active policy changed', approval({ policyDigest: d('old') })],
    ['active policy changed', approval({ policyVersion: 2 })],
    ['active policy changed', approval({ policySha: 'b'.repeat(40) })],
    ['proposed policy differs', approval({ proposedDigest: d('other') })],
    ['approval policy version changed', approval({ approvalPolicyVersion: 2 })],
    ['approver epoch changed', approval(), t0, { ...policy, approverEpoch: 2 }],
    ['approver is not an Owner', approval({ approverId: 43 })],
    ['TTL exceeds the limit', approval({ expiresAt: new Date(t0.getTime() + 168 * hour + 1).toISOString() })],
    ['TTL exceeds the limit', approval({ expiresAt: t0.toISOString() })],
    ['approval issued in the future', approval(), at(-1)],
    ['approval expired', approval(), at(24)],
  ];
  for (const [reason, candidateApproval, now, p] of cases) {
    assert.deepEqual(ok(candidateApproval, now, p), { valid: false, reason }, reason);
  }
  assert.equal(ok(approval({ expiresAt: at(168).toISOString() }), at(167)).valid, true, 'exactly 7 days is allowed');
  assert.equal(ok(approval(), new Date(at(24).getTime() - 1)).valid, true, 'live one millisecond before expiry');
  const revoked = [...entries, revocationFor('f'.repeat(32), subject, owner, t0)];
  assert.deepEqual(checkApproval(approval(), revoked, evaluation(true), policy, subject, 'ci-policy', t0),
    { valid: false, reason: 'approval revoked' });
});

void test('R03-SEC-01 brain-real approval survives a control SHA move when policy content is unchanged', () => {
  const brain = approval({ kind: 'brain-real' });
  const moved = { ...evaluation(true), policySha: 'b'.repeat(40) };
  assert.deepEqual(checkApproval(brain, [brain], moved, policy, subject, 'brain-real', t0), {
    valid: true,
    approval: brain,
  });
  assert.deepEqual(checkApproval(brain, [brain], moved, policy, subject, 'ci-policy', t0), {
    valid: false,
    reason: 'wrong approval kind',
  });
});

void test('S3 policy-changed receipt is denied without a valid Owner approval; unchanged policy needs none', () => {
  assert.equal(decide(receipt(false), [], policy, subject, t0).admit, true);
  const denied = decide(receipt(true), [], policy, subject, t0);
  assert.equal(denied.admit, false);
  assert.equal(denied.reason, 'policy change: no Owner approval');
  assert.deepEqual(denied.executor, { runId: 900, attempt: 1 }, 'kept so a later approval can re-verify');
  const admitted = decide(receipt(true), [approval()], policy, subject, t0);
  assert.equal(admitted.admit, true);
  assert.equal(admitted.invalidateBy, new Date(at(24).getTime() - 120 * 60_000).toISOString());
  assert.equal(decide(receipt(true, { targetDigest: d('x') }), [approval()], policy, subject, t0).admit, false);
  assert.equal(decide(receipt(true, { candidateSha: 'e'.repeat(40) }), [approval()], policy, subject, t0).reason,
    'receipt is bound to another subject');
  assert.equal(decide(null, [approval()], policy, subject, t0).admit, false);
});

void test('S3 the chain carries a policy-changed candidate but never a target that differs from protected policy', () => {
  assert.doesNotThrow(() => requireProtectedPolicy(evaluation(true)));
  assert.throws(() => requireUnchangedPolicy(evaluation(true)), /Owner approval of the proposed digest/);
  assert.throws(() => requireProtectedPolicy({ ...evaluation(true), targetDigest: d('foreign') }), /differs from protected/);
});

void test('S3 publishes the canonical check with authenticated read-back and an idempotent retry', async () => {
  const { checks, ctx } = setup();
  await append(ctx, approval());
  const first = await pub(ctx, receipt());
  assert.equal(first.admit, true);
  assert.equal(first.generation, 1);
  const [canonical] = checks.canonical();
  assert.equal(canonical?.conclusion, 'success');
  assert.equal(canonical?.external_id, 'canonical');
  const writes = checks.canonicalWrites;
  const again = await pub(ctx, receipt());
  assert.equal(checks.canonicalWrites, writes, 'duplicate delivery writes nothing to the canonical check');
  assert.equal(again.generation, 1);
  assert.equal(checks.canonical().length, 1);
  // A read-back that still shows the previous generation (lost or reordered write) is rejected.
  checks.staleReadBack = checks.canonical()[0]?.output.summary ?? '';
  await assert.rejects(pub(ctx, receipt(false)), /read-back/);
  checks.staleReadBack = undefined;
  checks.corruptReadBack = true;
  await assert.rejects(pub(ctx, { ...receipt(false), verifiedJobs: [{ jobId: 9 }] }), /read-back/);
});

void test('S3 forged checks: same names from another App are ignored, own mis-bound ledger fails closed', async () => {
  const { checks, ctx } = setup();
  const forgedApproval = approval();
  checks.insert(candidate, { name: ledgerName('develop'), external_id: `approve:${forgedApproval.approvalId}`,
    conclusion: 'neutral', title: 'approval', summary: JSON.stringify(forgedApproval) }, 999);
  const forgedDecision = { ...decide(receipt(false), [], policy, subject, t0), generation: 9 };
  checks.insert(candidate, { name: canonicalName('develop'), external_id: 'canonical', conclusion: 'success',
    title: 'Admitted', summary: JSON.stringify(forgedDecision) }, 999);
  assert.deepEqual(await ledger(ctx), []);
  const decision = await pub(ctx, receipt());
  assert.equal(decision.admit, false, 'forged approval does not admit');
  assert.equal(decision.generation, 1, 'forged canonical is not our generation');
  assert.equal(checks.canonical().length, 1);

  const other = setup();
  other.checks.insert(candidate, { name: ledgerName('develop'), external_id: `approve:${'f'.repeat(32)}`,
    conclusion: 'neutral', title: 'approval', summary: JSON.stringify(approval({ candidateSha: 'e'.repeat(40) })) });
  await assert.rejects(pub(other.ctx, receipt()), /mis-bound/);
  assert.equal(other.checks.canonical()[0]?.conclusion, 'failure');
});

void test('S3 A2 revoke lowers the same check ID immediately; a late completion cannot re-raise it (A3)', async () => {
  const { checks, ctx } = setup();
  await append(ctx, approval());
  await pub(ctx, receipt());
  const [before] = checks.canonical();
  await revoke(ctx, 'f'.repeat(32), owner);
  const [after] = checks.canonical();
  assert.equal(after?.id, before?.id);
  assert.equal(after?.conclusion, 'failure');
  assert.equal(decisionOf(after).generation, 2);
  assert.equal(decisionOf(after).reason, 'approval revoked');
  const late = await pub(ctx, receipt());
  assert.equal(late.admit, false);
  assert.equal(late.reason, 'policy change: approval revoked');
  assert.equal(checks.canonical()[0]?.conclusion, 'failure');
});

void test('S3 A3 an epoch bump or new protected policy denies a late completion on the same SHA', async () => {
  const { checks, ctx } = setup(t0, { approverEpoch: 2 });
  await append(ctx, approval());
  assert.equal((await pub(ctx, receipt())).reason, 'policy change: approver epoch changed');
  const moved = setup();
  await append(moved.ctx, approval());
  const decision = await pub(moved.ctx, receipt(true, { policyDigest: d('new'), targetDigest: d('new') }));
  assert.equal(decision.reason, 'policy change: active policy changed');
  assert.equal(checks.canonical()[0]?.conclusion, 'failure');
});

void test('S3 a revoke that lands while success is being written lowers it again (deny wins)', async () => {
  const { checks, ctx } = setup();
  await append(ctx, approval());
  checks.afterWrite = run => {
    if (run.name !== canonicalName('develop') || run.conclusion !== 'success') return;
    checks.afterWrite = undefined;
    const tomb = revocationFor('f'.repeat(32), subject, owner, t0);
    checks.insert(candidate, { name: ledgerName('develop'), external_id: `revoke:${tomb.approvalId}`,
      conclusion: 'neutral', title: 'revoke', summary: JSON.stringify(tomb) });
  };
  await assert.rejects(pub(ctx, receipt()), /moved during publish/);
  assert.equal(checks.canonical()[0]?.conclusion, 'failure');
  assert.match(decisionOf(checks.canonical()[0]).reason, /approval revoked/);
});

void test('S3 two canonical checks or a malformed one are lowered and need reconciliation', async () => {
  const { checks, ctx } = setup();
  const body = (generation: number) => ({ name: canonicalName('develop'), external_id: 'canonical', conclusion: 'success',
    title: 'Admitted', summary: JSON.stringify({ ...decide(receipt(false), [], policy, subject, t0), generation }) }) as const;
  checks.insert(candidate, body(1));
  checks.insert(candidate, body(1));
  await assert.rejects(pub(ctx, receipt(false)), /Ambiguous/);
  assert.deepEqual(checks.canonical().map(run => run.conclusion), ['failure', 'failure']);
  const malformed = setup();
  malformed.checks.insert(candidate, { ...body(1), summary: '{"admit":true}' });
  await assert.rejects(pub(malformed.ctx, receipt(false)), /Ambiguous/);
  assert.equal(malformed.checks.canonical()[0]?.conclusion, 'failure');
});

void test('S3 expiry and policy invalidator lowers before the deadline and keeps live decisions', async () => {
  const { checks, clock, ctx } = setup();
  assert.equal(await sweep(ctx, d('active')), 'absent');
  await append(ctx, approval());
  await pub(ctx, receipt());
  clock.now = at(21.9);
  assert.equal(await sweep(ctx, d('active')), 'kept');
  assert.equal(await sweep({ ...ctx, policy: { ...policy, version: 2 } }, d('active')), 'lowered',
    'producer and consumer must use the same approval policy version');
  assert.equal(decisionOf(checks.canonical()[0]).reason, 'approval policy version changed');
  await pub(ctx, receipt());
  assert.equal(checks.canonical()[0]?.conclusion, 'success');
  assert.equal(await sweep(ctx, d('new protected policy')), 'lowered');
  const fresh = setup();
  await append(fresh.ctx, approval());
  await pub(fresh.ctx, receipt());
  fresh.clock.now = at(22); // 24 h expiry minus the 120 min margin
  assert.equal(await sweep(fresh.ctx, d('active')), 'lowered');
  assert.equal(fresh.checks.canonical()[0]?.conclusion, 'failure');
  assert.equal(await sweep(fresh.ctx, d('active')), 'kept', 'already denied');
  const plain = setup();
  await pub(plain.ctx, receipt(false));
  plain.clock.now = at(1000);
  assert.equal(await sweep(plain.ctx, d('active')), 'kept', 'unchanged policy has no deadline');
  assert.equal(await sweep({ ...plain.ctx, policy: { ...policy, version: 2 } }, d('active')), 'lowered',
    'a decision produced under another approval policy version is not consumed');
  assert.equal(decisionOf(plain.checks.canonical()[0]).reason, 'approval policy version changed');
  assert.equal(checks.canonical().length, 1);
});

void test('S3 ledger append is idempotent by external ID and rejects conflicting content', async () => {
  const { checks, ctx } = setup();
  await append(ctx, approval());
  await append(ctx, approval());
  assert.equal(checks.runs.filter(run => run.name === ledgerName('develop')).length, 1);
  await assert.rejects(append(ctx, approval({ scope: 'v2' })), /different content/);
  await assert.rejects(append(ctx, approval({ candidateSha: 'e'.repeat(40) })), /another subject/);
  await lower(ctx, 'test');
  assert.equal(checks.canonical()[0]?.conclusion, 'failure');
});

function dispatch(overrides: Partial<Dispatch> = {}): Dispatch {
  return { runId: 5, runAttempt: 1, eventName: 'workflow_dispatch', actorId: owner, actor: 'owner',
    triggeringActor: 'owner', senderId: owner, ...overrides };
}

void test('S3 only an Owner in a first-attempt dispatch writes the ledger; approval binds computed facts', () => {
  assert.equal(ownerDispatch(dispatch(), policy), owner);
  for (const forged of [
    { actorId: 43, senderId: 43 }, { runAttempt: 2 }, { senderId: 43 }, { triggeringActor: 'agent' },
    { eventName: 'workflow_run' },
  ]) {
    assert.throws(() => ownerDispatch(dispatch(forged), policy), /Only an Owner/);
  }
  const inputs = { pull_request: '7', candidate_sha: candidate, scope: 'full', proposed_digest: d('proposed'),
    review_ref: 'https://github.com/example/repository/pull/7', ttl_hours: '24' } as const;
  const made = approvalFor(evaluation(true), inputs, policy, subject, owner, dispatch(), t0, null);
  assert.equal(made.expiresAt, at(24).toISOString());
  assert.equal(made.approvalId, approvalFor(evaluation(true), inputs, policy, subject, owner, dispatch(), at(1), null).approvalId);
  assert.equal(checkApproval(made, [made], evaluation(true), policy, subject, 'ci-policy', t0).valid, true);
  assert.throws(() => approvalFor(evaluation(true), { ...inputs, candidate_sha: 'e'.repeat(40) }, policy, subject, owner,
    dispatch(), t0, null), /SHA/);
  assert.throws(() => approvalFor(evaluation(true), { ...inputs, scope: 'v2' }, policy, subject, owner, dispatch(), t0, null), /scope/);
  assert.throws(() => approvalFor(evaluation(true), { ...inputs, proposed_digest: d('x') }, policy, subject, owner,
    dispatch(), t0, null), /digest/);
  assert.throws(() => approvalFor(evaluation(true), { ...inputs, ttl_hours: '169' }, policy, subject, owner,
    dispatch(), t0, null), /TTL/);
});

void test('R03-SEC-01 brain-real approve and revoke write only the ledger, never the canonical check', async () => {
  const { checks, ctx } = setup();
  const parsed = approveInputSchema.parse({
    kind: 'brain-real', pull_request: '7', candidate_sha: candidate, scope: 'full', proposed_digest: d('proposed'),
    review_ref: 'https://github.com/example/repository/issues/82', ttl_hours: '24',
  });
  assert.equal(await approve(ctx, evaluation(true), parsed, owner, dispatch()), null);
  const entries = await ledger(ctx);
  assert.equal(entries.length, 1);
  assert.equal(entries[0]?.type === 'approval' && entries[0].kind, 'brain-real');
  assert.equal(checks.canonicalWrites, 0);
  const approvalId = entries[0]?.type === 'approval' ? entries[0].approvalId : '';
  await assert.rejects(revoke(ctx, approvalId, owner), /Approval kind does not match the ledger entry/);
  assert.equal((await ledger(ctx)).filter(entry => entry.type === 'revoke').length, 0);
  assert.equal(checks.canonicalWrites, 0);
  await revoke(ctx, approvalId, owner, 'brain-real');
  assert.equal((await ledger(ctx)).filter(entry => entry.type === 'revoke').length, 1);
  assert.equal(checks.canonicalWrites, 0);
  assert.ok(checks.runs.every(run => run.name === ledgerName('develop')));
});

void test('S3 App JWT is RS256 from a throwaway key and the installation token is scoped to checks:write', async () => {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const pem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const jwt = appJwt(appId, pem, t0);
  const [header, payload, signature] = jwt.split('.') as [string, string, string];
  assert.ok(verify('RSA-SHA256', Buffer.from(`${header}.${payload}`), publicKey, Buffer.from(signature, 'base64url')));
  const claims = JSON.parse(Buffer.from(payload, 'base64url').toString()) as { iss: string; iat: number; exp: number };
  assert.equal(claims.iss, String(appId));
  assert.ok(claims.exp - claims.iat <= 600);

  const calls: { url: string; body: unknown }[] = [];
  const respond = (granted: unknown, installationApp = appId): typeof fetch => (input, init) => {
    const url = input instanceof Request ? input.url : input.toString();
    calls.push({ url, body: typeof init?.body === 'string' ? JSON.parse(init.body) as unknown : undefined });
    const body = url.endsWith('/installation') ? { id: 184311075, app_id: installationApp } : granted;
    return Promise.resolve(new Response(JSON.stringify(body), { status: 200 }));
  };
  const good = { token: fixtureToken, permissions: { checks: 'write', metadata: 'read' }, repositories: [{ id: 819 }] };
  assert.equal(await installationToken(respond(good), appId, pem, 'example/repository', 819, t0), fixtureToken);
  assert.deepEqual(calls[1], { url: 'https://api.github.com/app/installations/184311075/access_tokens',
    body: { repository_ids: [819], permissions: { checks: 'write' } } });
  const missing: string[] = [];
  await assert.rejects(installationToken(input => {
    missing.push(input instanceof Request ? input.url : input.toString());
    return Promise.resolve(new Response(null, { status: 404 }));
  }, appId, pem, 'example/repository', 819, t0), /GitHub App request failed \(404\)/);
  assert.deepEqual(missing, [`${repoApi}/installation`]);
  await assert.rejects(installationToken(respond(good, 1), appId, pem, 'example/repository', 819, t0));
  for (const token of Object.values(invalidInstallationTokens)) {
    await assert.rejects(installationToken(respond({ ...good, token }), appId, pem, 'example/repository', 819, t0));
  }
  await assert.rejects(installationToken(respond({ ...good, permissions: { checks: 'write', contents: 'write' } }),
    appId, pem, 'example/repository', 819, t0));
  await assert.rejects(installationToken(respond({ ...good, repositories: [{ id: 1 }] }),
    appId, pem, 'example/repository', 819, t0));
  const { privateKey: ec } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  assert.throws(() => appJwt(appId, ec.export({ type: 'pkcs8', format: 'pem' }).toString(), t0), /RSA/);
});

void test('S3 REST listing pins app_id and filter=all, fails closed on short pages, and refuses writes without a key', async () => {
  const urls: string[] = [];
  const page = (total: number, count: number): typeof fetch => input => {
    urls.push(input instanceof Request ? input.url : input.toString());
    return Promise.resolve(new Response(JSON.stringify({ total_count: total, check_runs: Array.from({ length: count }, (_, i) => ({
      id: i + 1, name: 'trusted-admission/develop', head_sha: candidate, external_id: 'canonical', status: 'completed',
      conclusion: 'failure', url: `${repoApi}/check-runs/${i + 1}`, app: { id: appId }, output: { title: null, summary: null },
    })) }), { status: 200 }));
  };
  assert.equal((await new RestChecks(page(2, 2), 'example/repository', appId, 'read', null).list(candidate, 'x')).length, 2);
  const query = new URL(urls[0] ?? '').searchParams;
  assert.equal(query.get('filter'), 'all');
  assert.equal(query.get('app_id'), String(appId));
  await assert.rejects(new RestChecks(page(3, 2), 'example/repository', appId, 'read', null).list(candidate, 'x'),
    /pagination/);
  const readOnly = new RestChecks(page(0, 0), 'example/repository', appId, 'read', null);
  await assert.rejects(readOnly.create(candidate, { name: 'x', external_id: 'x', conclusion: 'failure', title: 'x',
    summary: 'x' }), /not provisioned/);
  await assert.rejects(appChecks({ GH_TOKEN: 'read', ADMISSION_APP_ID: '1' }, 'pem', policy,
    'example/repository', 819), /differs from the pinned App/);
});

void test('S3 only the publisher workflow can reach the App key, from a protected develop checkout', () => {
  const directory = new URL('../../.github/workflows/', import.meta.url);
  const files = readdirSync(directory).filter(file => /\.ya?ml$/.test(file));
  for (const file of files) {
    const text = readFileSync(new URL(file, directory), 'utf8');
    if (file === 'trusted-admission-publish.yml') continue;
    assert.doesNotMatch(text, /ADMISSION_APP_PRIVATE_KEY|environment:\s*trusted-admission/, file);
  }
  const text = readFileSync(new URL('trusted-admission-publish.yml', directory), 'utf8');
  const triggers = text.split('\npermissions:\n')[0] ?? '';
  // Invalidation is event-driven on protected branch movement; the schedule is a fallback.
  assert.deepEqual(triggers.match(/^  [a-z_]+:/gm),
    ['  workflow_run:', '  push:', '  pull_request_target:', '  schedule:', '  workflow_dispatch:']);
  assert.match(triggers, /\n  push:\n    branches: \[develop\]\n/);
  assert.match(triggers, /\n  pull_request_target:\n    types: \[closed\]\n    branches: \[master\]\n/);
  assert.match(triggers, /workflows: \[Trusted admission request, Trusted admission executor, Trusted admission master push signal\]\n/);
  // The job that holds the App key never names a field of the closed PR beyond its merged flag.
  assert.deepEqual(text.match(/github\.event\.pull_request\.[a-z_.]+/g), ['github.event.pull_request.merged']);
  assert.doesNotMatch(text, /github\.head_ref|refs\/pull/);
  assert.doesNotMatch(triggers, /tags:|branches-ignore|paths/);
  assert.match(text, /\npermissions:\n  contents: read\n  actions: read\n  checks: read\n  pull-requests: read\njobs:/);
  assert.doesNotMatch(text, /:\s+write\b|actions\/cache|\bcache:/);
  assert.deepEqual(text.match(/^ +ref:.*$/gm), ['          ref: ${{ github.workflow_sha }}']);
  assert.match(text, /\n    if: >-\n      github\.ref == 'refs\/heads\/develop' &&\n/);
  assert.equal((text.match(/environment: trusted-admission/g) ?? []).length, 1);
  for (const action of [...text.matchAll(/^\s+- uses: (\S+)$/gm)].map(match => match[1])) {
    assert.match(action ?? '', /^actions\/(?:checkout|setup-node)@[0-9a-f]{40}$/);
  }
  assert.equal((text.match(/persist-credentials: false/g) ?? []).length, 1);
  // The key appears once, as step env of the final publish step, never in npm ci or a run line.
  assert.equal((text.match(/secrets\./g) ?? []).length, 1);
  const steps = text.split(/\n      - /);
  const keyed = steps.filter(step => step.includes('ADMISSION_APP_PRIVATE_KEY'));
  assert.equal(keyed.length, 1);
  assert.equal(keyed[0], steps.at(-1));
  assert.match(keyed[0] ?? '', /run: node tools\/trusted-admission\/publish\.ts\n$/);
  assert.doesNotMatch(text.split('\n').filter(line => /^\s+run:/.test(line)).join('\n'), /\$\{\{/);
});

void test('S3 executor completion: only verification failures become denials, publish failures propagate', async () => {
  const settled: [string, Receipt | null, string | undefined][] = [];
  const bound = { ...subject, pullRequest: 7, request: receipt().controllerArtifact };
  const settle = (binding: typeof bound, r: Receipt | null, denial?: string) => {
    assert.deepEqual(binding.request, bound.request);
    settled.push([binding.candidateSha, r, denial]);
    return Promise.resolve();
  };
  const fail = () => Promise.reject(new Error('unverifiable'));
  assert.equal(await onExecutorCompletion(fail, () => Promise.resolve(null), settle), 'nothing');
  assert.deepEqual(settled, []);
  assert.equal(await onExecutorCompletion(fail, () => Promise.resolve(bound), settle), 'denied');
  assert.deepEqual(settled, [[candidate, null, 'receipt verification failed']]);
  assert.equal(await onExecutorCompletion(() => Promise.resolve(receipt()), () => Promise.resolve(null), settle), 'settled');
  let subjectRead = false;
  await assert.rejects(onExecutorCompletion(() => Promise.resolve(receipt()), () => {
    subjectRead = true;
    return Promise.resolve(bound);
  }, () => Promise.reject(new Error('Canonical check read-back does not match the write'))), /read-back/);
  assert.equal(subjectRead, false, 'a publish failure is not re-labelled as a verification failure');
});

void test('S3 Git is the only child process in the GitHub adapter and never receives the App key', t => {
  const dir = mkdtempSync(join(tmpdir(), 'admission-env-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const dump = join(dir, 'env.txt');
  // A fake git records its environment and prints an empty tree.
  writeFileSync(join(dir, 'git'), `#!/bin/sh\nenv >> '${dump}'\n`);
  chmodSync(join(dir, 'git'), 0o755);
  const root = new URL('../../', import.meta.url).pathname;
  const script = (takeFirst: boolean) => [
    `const entry = await import(${JSON.stringify(join(root, 'tools/trusted-admission/publish.ts'))});`,
    takeFirst ? 'const key = entry.takeAppKey();' : '',
    `const { policyDigestAt } = await import(${JSON.stringify(join(root, 'tools/trusted-admission/inspect.ts'))});`,
    `policyDigestAt(${JSON.stringify(dir)}, '${'a'.repeat(40)}');`,
    takeFirst ? "if (key !== 'throwaway-sentinel' || process.env.ADMISSION_APP_PRIVATE_KEY) process.exit(3);" : '',
  ].join('\n');
  const runWith = (takeFirst: boolean) => {
    writeFileSync(dump, '');
    const result = spawnSync(process.execPath, ['--import', 'tsx', '--input-type=module', '-e', script(takeFirst)], {
      cwd: root, encoding: 'utf8',
      env: { PATH: `${dir}:${process.env.PATH ?? ''}`, ADMISSION_APP_PRIVATE_KEY: 'throwaway-sentinel' },
    });
    assert.equal(result.status, 0, result.stderr);
    return readFileSync(dump, 'utf8');
  };
  // Positive control: loading inspect.ts before taking the key leaks it into the Git child.
  assert.match(runWith(false), /throwaway-sentinel/);
  const scrubbed = runWith(true);
  assert.match(scrubbed, /PATH=/);
  assert.doesNotMatch(scrubbed, /throwaway-sentinel|ADMISSION_APP_PRIVATE_KEY/);
  const github = readFileSync(new URL('../../tools/trusted-admission/github.ts', import.meta.url), 'utf8');
  assert.deepEqual([...github.matchAll(/execFileSync\(([^,]+),/g)].map(match => match[1]), ["'git'"]);
});

// ---- Astra round 1 (TA3-F-01..F-08) ----

const opsOf = async (ctx: Ctx) => readOps(ctx);
const successWrites = (checks: FakeChecks) => checks.writeLog.filter(entry => entry === 'success').length;

void test('TA3-F-01 the exact workflow command loads the publisher under Node strip-only type stripping', () => {
  const root = new URL('../../', import.meta.url).pathname;
  // Same command as the workflow step, plain node (no tsx loader), no GitHub environment.
  const result = spawnSync(process.execPath, ['tools/trusted-admission/publish.ts'], {
    cwd: root, encoding: 'utf8', env: { PATH: process.env.PATH ?? '' },
  });
  assert.doesNotMatch(result.stderr, /strip-only|SyntaxError|ERR_UNSUPPORTED/);
  assert.equal(result.status, 1);
  // It got past module loading and failed on the missing runtime context, as it should here.
  assert.match(result.stderr, /^Admission publisher error: /m);
  assert.match(result.stderr, /GITHUB_REPOSITORY|expected string/);
});

void test('TA3-F-02 concurrent writers are serialized per subject: one canonical check, consecutive generations', async () => {
  const { checks, ctx } = setup();
  const other = { ...receipt(false), verifiedJobs: [{ jobId: 9 }] };
  const [a, b] = await Promise.all([pub(ctx, receipt(false)), pub(ctx, other)]);
  assert.equal(checks.canonical().length, 1);
  assert.deepEqual([a.generation, b.generation].sort(), [1, 2]);
  const ops = (await opsOf(ctx)).map(({ op }) => op.type).filter(type => type !== 'snapshot');
  assert.deepEqual(ops, ['intent', 'intent', 'done', 'done']);
});

void test('TA3-F-02 an accepted success whose read-back fails is lowered, and a dead writer is reconciled', async () => {
  const { checks, ctx } = setup();
  checks.failReadBack = 1;
  await assert.rejects(pub(ctx, receipt(false)), /timed out/);
  assert.equal(checks.canonical()[0]?.conclusion, 'failure', 'unknown outcome lowered by the failing writer');
  // A writer that died after raising: intent without done, lease expired, canonical green.
  const dead = setup();
  await pub(dead.ctx, receipt(false));
  const intent = (opId: string, leaseUntil: Date) => dead.checks.insert(candidate, { name: opsName('develop'),
    external_id: `intent:${opId}`, conclusion: 'neutral', title: 'intent', summary: JSON.stringify({ schemaVersion: 1,
      type: 'intent', opId, ...subject, operation: 'publish', request: null, leaseUntil: leaseUntil.toISOString() }) });
  const deadId = 'd'.repeat(32);
  intent(deadId, new Date(dead.clock.now.getTime() - 1));
  const before = dead.checks.writeLog.length;
  await pub(dead.ctx, receipt(false));
  const done = (await opsOf(dead.ctx)).at(-1)?.op;
  assert.ok(done?.type === 'done');
  assert.deepEqual(done.reconciled, [deadId]);
  assert.deepEqual(dead.checks.writeLog.slice(before), ['failure', 'success'], 'lowered before the next grant');
  // A live writer ahead is waited for until its lease ends, then reconciled.
  const liveId = 'e'.repeat(32);
  const start = dead.clock.now.getTime();
  intent(liveId, new Date(start + 2 * 60_000));
  await pub(dead.ctx, receipt(false));
  assert.ok(dead.clock.now.getTime() - start >= 2 * 60_000, 'waited for the live lease');
  const last = (await opsOf(dead.ctx)).at(-1)?.op;
  assert.ok(last?.type === 'done' && last.reconciled.includes(liveId));
  // A lone waiter survives a full predecessor lease and reconciles before publishing.
  intent('f'.repeat(32), new Date(dead.clock.now.getTime() + leaseMs));
  const logAt = dead.checks.writeLog.length;
  await pub(dead.ctx, receipt(false));
  assert.deepEqual(dead.checks.writeLog.slice(logAt), ['failure', 'success']);
});

void test('TA3-F-02 the holder never raises after its lease and a waiter gives up fail-closed', async () => {
  const { checks, clock, ctx } = setup();
  checks.beforeList = name => {
    if (name === ledgerName('develop')) clock.now = new Date(clock.now.getTime() + leaseMs);
  };
  await assert.rejects(pub(ctx, receipt(false)), /lease expired/);
  assert.equal(successWrites(checks), 0);
  assert.equal(checks.canonical()[0]?.conclusion, 'failure');
  assert.throws(() => requireLease({ opId: 'x', leaseUntil: t0.getTime() + 20_000, history: history([]) }, at(0)));
  assert.doesNotThrow(() => requireLease({ opId: 'x', leaseUntil: t0.getTime() + 60_000, history: history([]) }, at(0)));
});

void test('TA3-F-03 a moved develop tip, policy or PR binding blocks raising and lowers at confirmation', async () => {
  const before = setup();
  before.moved.value = true;
  await assert.rejects(pub(before.ctx, receipt(false)), /develop moved/);
  assert.equal(successWrites(before.checks), 0, 'nothing raised once protected state moved');
  assert.equal(before.checks.canonical()[0]?.conclusion, 'failure');
  const during = setup();
  let calls = 0;
  during.ctx.fresh = () => ++calls > 1 ? Promise.reject(new Error('develop moved')) : Promise.resolve();
  await assert.rejects(pub(during.ctx, receipt(false)), /moved during publish/);
  assert.equal(during.checks.canonical()[0]?.conclusion, 'failure');
  assert.match(decisionOf(during.checks.canonical()[0]).reason, /develop moved/);
});

void test('TA3-F-04 a new controller request holds the SHA pending; only that request may finish admission', async () => {
  const { checks, ctx } = setup();
  await pub(ctx, receipt(false));
  assert.equal(checks.canonical()[0]?.conclusion, 'success');
  await markPending(ctx, { runId: 801, attempt: 1 }, 7);
  assert.equal(checks.canonical()[0]?.conclusion, 'failure', 'old success no longer counts');
  // The new executor dies before writing a receipt: no subject, nothing published, still pending.
  assert.equal(await onExecutorCompletion(() => Promise.reject(new Error('cancelled')), () => Promise.resolve(null),
    () => Promise.reject(new Error('must not settle'))), 'nothing');
  assert.equal(checks.canonical()[0]?.conclusion, 'failure');
  const stale = await pub(ctx, receipt(false));
  assert.equal(stale.reason, 'admission request pending');
  assert.deepEqual(stale.request, { runId: 801, attempt: 1 });
  const current = await pub(ctx, { ...receipt(false), controllerArtifact: { runId: 801, attempt: 1 } });
  assert.equal(current.admit, true);
  assert.deepEqual(current.request, { runId: 801, attempt: 1 });
});

void test('TA3-F-05 inside the invalidation margin no success is written, also on an idempotent retry', async () => {
  const short = setup();
  await append(short.ctx, approval({ expiresAt: at(1).toISOString() }));
  const decision = await pub(short.ctx, receipt());
  assert.equal(decision.reason, 'policy change: approval deadline reached');
  assert.equal(successWrites(short.checks), 0);
  const { checks, clock, ctx } = setup();
  await append(ctx, approval());
  await pub(ctx, receipt());
  clock.now = at(22.5);
  const retry = await pub(ctx, receipt());
  assert.equal(retry.admit, false);
  assert.equal(checks.canonical()[0]?.conclusion, 'failure');
});

void test('TA3-F-06 a revoke retry reuses the tombstone and always finishes lowering', async () => {
  const { checks, clock, ctx } = setup();
  await append(ctx, approval());
  await pub(ctx, receipt());
  // A first revoke appended its tombstone, then failed before lowering.
  await append(ctx, revocationFor('f'.repeat(32), subject, owner, t0));
  assert.equal(checks.canonical()[0]?.conclusion, 'success');
  clock.now = at(1);
  await revoke(ctx, 'f'.repeat(32), owner);
  assert.equal(checks.canonical()[0]?.conclusion, 'failure');
  assert.equal(checks.runs.filter(run => run.external_id === `revoke:${'f'.repeat(32)}`).length, 1);
});

void test('TA3-F-07 only the newest approval counts: no fallback to an older one, broken chains deny', async () => {
  const older = approval({ approvalId: '1'.repeat(32) });
  const newer = approval({ approvalId: '2'.repeat(32), supersedes: older.approvalId, issuedAt: at(1).toISOString() });
  const { ctx } = setup(at(2));
  await append(ctx, older);
  await append(ctx, newer);
  assert.equal((await pub(ctx, receipt())).approval?.approvalId, newer.approvalId);
  await revoke(ctx, newer.approvalId, owner);
  const after = await pub(ctx, receipt());
  assert.equal(after.admit, false, 'revoking the current approval does not revive the older one');
  assert.equal(after.reason, 'policy change: approval revoked');
  const broken = setup(at(2));
  await append(broken.ctx, older);
  await append(broken.ctx, { ...newer, supersedes: null });
  assert.equal((await pub(broken.ctx, receipt())).reason, 'policy change: approval chain broken');
});

void test('TA3-F-08 decisions are kept append-only with PR, request, executor and proofs, also after lowering', async () => {
  const { ctx } = setup();
  await pub(ctx, receipt(false));
  await lower(ctx, 'test');
  await withLock(ctx, 'sweep', null, () => lower(ctx, 'approval revoked'));
  const h = history(await opsOf(ctx));
  assert.equal(h.decisions[0]?.generation, 1);
  assert.equal(h.decisions[0]?.pullRequest, 7);
  assert.deepEqual(h.decisions[0]?.request, { runId: 800, attempt: 1 });
  assert.deepEqual(h.decisions[0]?.executor, { runId: 900, attempt: 1 });
  assert.equal(h.decisions[0]?.proofJobIds.length, 6);
  assert.deepEqual(h.latestExecutor, { runId: 900, attempt: 1 }, 'executor survives the lowered canonical check');
  assert.equal(h.decisions.at(-1)?.admit, false);
});

void test('TA3 Q2 Owner reconcile retires duplicates, leaves one canonical check and re-publishes', async () => {
  const { checks, ctx } = setup();
  await pub(ctx, receipt(false));
  const body = { name: canonicalName('develop'), external_id: 'canonical', conclusion: 'success' as const, title: 'Admitted',
    summary: JSON.stringify({ ...decide(receipt(false), [], policy, subject, t0), generation: 1 }) };
  checks.insert(candidate, body);
  await assert.rejects(pub(ctx, receipt(false)), /Ambiguous/);
  const decision = await reconcile(ctx, () => Promise.resolve(receipt(false)));
  assert.equal(decision?.admit, true);
  const live = checks.runs.filter(run => run.name === canonicalName('develop') && run.external_id === 'canonical');
  assert.equal(live.length, 1);
  assert.equal(live[0]?.conclusion, 'success');
  assert.equal(checks.runs.filter(run => run.external_id === 'retired' && run.conclusion === 'failure' &&
    run.name === 'trusted-admission-retired/develop').length, 1);
  assert.equal(checks.canonical().length, 1);
  assert.equal((await pub(ctx, receipt(false))).admit, true, 'no longer ambiguous');
});

void test('pubmm F-03 reconcile retries the exact pre-retirement check through RestChecks', async () => {
  const { checks, ctx } = setup();
  await pub(ctx, receipt(false));
  const duplicate = checkRunSchema.parse(checks.canonical()[0]);
  const survivor = checks.insert(candidate, canonicalBody(decisionOf(duplicate)));
  const get = checks.get.bind(checks);
  const update = checks.update.bind(checks);
  let patches = 0;
  let reads = 0;
  const api = new RestChecks(async (url, init) => {
    assert.equal(url, duplicate.url);
    if (init?.method === 'PATCH') {
      patches++;
      assert.ok(typeof init.body === 'string');
      const { output, ...body } = JSON.parse(init.body) as Omit<CheckWrite, 'title' | 'summary'> &
        { output: Pick<CheckWrite, 'title' | 'summary'> };
      return Response.json(await update(duplicate.id, { ...body, ...output }));
    }
    return Response.json(++reads === 1 ? duplicate : await get(duplicate.id));
  }, 'example/repository', appId, 'read', 'write');
  const reconcileCtx: Ctx = { ...ctx, checks: {
    repoApi,
    list: checks.list.bind(checks),
    create: checks.create.bind(checks),
    update: (id, body, previous) => id === duplicate.id ? api.update(id, body, previous) : update(id, body),
    get: id => id === duplicate.id ? api.get(id) : get(id),
  } };

  assert.equal((await reconcile(reconcileCtx, () => Promise.resolve(receipt(false))))?.admit, true);
  assert.deepEqual([patches, reads], [1, 2]);
  const retired = await get(duplicate.id);
  assert.deepEqual([retired.name, retired.external_id, retired.conclusion],
    ['trusted-admission-retired/develop', 'retired', 'failure']);
  assert.deepEqual(checks.canonical().map(run => run.id), [survivor.id]);
});

void test('F02 remainder: revoke validates kind before its lock; later revoke and sweep work holds intent', async () => {
  for (const operation of ['revoke', 'sweep'] as const) {
    const { ctx, checks } = setup();
    await pub(ctx, receipt(false));
    if (operation === 'revoke') await append(ctx, approval());
    const preflightReads: string[] = [];
    checks.beforeList = name => {
      if (name !== canonicalName('develop') && name !== ledgerName('develop')) return;
      const ops = checks.runs.filter(r => r.name === opsName('develop'));
      const intents = ops.filter(r => r.output.title === 'intent').map(r => intentSchema.parse(JSON.parse(r.output.summary ?? '')));
      const intent = intents.find(op => op.operation === operation);
      if (!intent) {
        preflightReads.push(name);
        return;
      }
      assert.ok(intent && !ops.some(r => r.external_id === `done:${intent.opId}`), operation);
    };
    if (operation === 'revoke') await revoke(ctx, approval().approvalId, owner);
    else assert.equal(await sweep(ctx, d('new')), 'lowered');
    assert.deepEqual(preflightReads, operation === 'revoke' ? [ledgerName('develop')]
      : [canonicalName('develop'), ledgerName('develop')]);
    assert.equal(checks.canonical()[0]?.conclusion, 'failure');
  }
});

void test('F03 remainder: a duplicate success still verifies the protected tip and PR', async () => {
  const { ctx, checks, moved } = setup();
  await pub(ctx, receipt(false));
  moved.value = true;
  await assert.rejects(pub(ctx, receipt(false)), /develop moved/);
  assert.equal(checks.canonical()[0]?.conclusion, 'failure');
});

// Real pull_request_target controller run 45012305782 (PR #103): head_sha is the PR head, never the
// policy SHA. controllerRun() retargets it to a test candidate and refuses a policy-SHA head.
const realController = JSON.parse(readFileSync(
  new URL('../fixtures/trusted-admission/run-pull_request_target.json', import.meta.url), 'utf8',
)) as Parameters<typeof controllerSubject>[2];
const controllerPath = '.github/workflows/trusted-admission-controller.yml';
function controllerRun(head: string, overrides: Partial<Parameters<typeof controllerSubject>[2]> = {}) {
  assert.notEqual(head, policySha, 'a pull_request_target controller run carries the PR head, not the policy SHA');
  return { ...realController, head_sha: head, display_title: `admission-request/7/${head}`,
    repository: { id: subject.repositoryId }, head_repository: { id: subject.repositoryId }, ...overrides };
}
type ControllerGh = { calls: string[]; gh: import('../../tools/trusted-admission/github.ts').GitHub };
function controllerGh(options: {
  pull?: { number: number; state?: string; head: string; base?: string }; compare?: string; workflowId?: number;
  manifest?: RequestManifest | undefined; candidateRef?: string; repositoryId?: number;
} = {}): ControllerGh {
  const calls: string[] = [];
  const pull = options.pull;
  const repositoryId = options.repositoryId ?? subject.repositoryId;
  const gh = Object.assign(Object.create(null) as import('../../tools/trusted-admission/github.ts').GitHub, {
    context: { id: repositoryId },
    json: (path: string) => {
      calls.push(path);
      if (pull && path === `pulls/${pull.number}`) {
        return Promise.resolve({ number: pull.number, state: pull.state ?? 'open',
          base: { ref: pull.base ?? 'develop', repo: { id: repositoryId } }, head: { sha: pull.head } });
      }
      if (path.startsWith('contents/')) {
        // A read at a ref the candidate controls is the TA-NEW-01 defect.
        if (options.candidateRef && path.endsWith(`?ref=${options.candidateRef}`)) {
          return Promise.reject(new Error('read the controller at a candidate-controlled ref'));
        }
        return Promise.resolve({ sha: 'b'.repeat(40) });
      }
      if (path.startsWith('compare/')) return Promise.resolve({ status: options.compare ?? 'ahead' });
      if (path === 'actions/workflows/trusted-admission-controller.yml') {
        return Promise.resolve({ id: options.workflowId ?? realController.workflow_id, path: controllerPath, state: 'active' });
      }
      return Promise.reject(new Error('metadata offline'));
    },
    artifact: (run: { id: number; run_attempt: number }, name: string) => {
      const text = JSON.stringify(options.manifest);
      return options.manifest && name === `admission-request-${run.run_attempt}` ?
        Promise.resolve({ artifact: { runId: run.id, attempt: run.run_attempt, artifactId: 9, contentDigest: hash(text) }, text }) :
        Promise.reject(new Error('artifact offline'));
    },
  });
  return { calls, gh };
}
function controllerManifest(run: { id: number; run_attempt: number }, binding: Partial<RequestManifest['binding']> = {}): RequestManifest {
  const digest = hash('policy');
  return {
    schemaVersion, roster: [], controller: { runId: run.id, attempt: run.run_attempt }, nonce: hash('nonce'),
    binding: {
      target: 'develop', repositoryId: subject.repositoryId, pullRequest: 7, scope: 'none', rosterDigest: rosterDigest([]),
      baseSha: policySha, mergeBaseSha: 'f'.repeat(40), candidateSha: candidate, policySha, policyVersion: 1,
      policyDigest: digest, targetDigest: digest, proposedDigest: digest, policyChanged: false, ...binding,
    },
  };
}

void test('F04 remainder: a successful protected run binds pending even if every artifact read fails', async () => {
  const { gh } = controllerGh({ pull: { number: 7, head: candidate } });
  const run = controllerRun(candidate, { id: 801, run_attempt: 2 });
  const { ctx, checks } = setup();
  await pub(ctx, receipt(false));
  const pending = await controllerSubject(gh, policySha, run);
  assert.equal(pending.candidateSha, candidate);
  await markPending(ctx, pending.request, pending.pullRequest);
  assert.equal(checks.canonical()[0]?.conclusion, 'failure');
  assert.deepEqual(decisionOf(checks.canonical()[0]).request, { runId: 801, attempt: 2 });
  await assert.rejects(controllerSubject(gh, policySha, { ...run, display_title: 'legacy title' }), /offline/);
  await assert.rejects(controllerSubject(gh, policySha, { ...run, event: 'pull_request' }), /producer/);
  const master = { ...run, event: 'workflow_dispatch', head_branch: 'develop' };
  await assert.rejects(controllerSubject(gh, policySha, master), /offline/);
  await assert.rejects(controllerSubject(gh, policySha, { ...master, head_branch: 'master' }), /producer/);
});

void test('S4 a moved target tip lowers the same check even when the policy digest is unchanged', async () => {
  const { ctx, checks } = setup();
  const verified = receipt(false);
  await pub(ctx, verified);
  const original = checks.canonical()[0];
  assert.ok(original);
  assert.equal(original.conclusion, 'success');
  assert.equal(await sweep(ctx, verified.binding.policyDigest, 'f'.repeat(40)), 'lowered');
  const lowered = checks.canonical()[0];
  assert.equal(lowered?.id, original.id);
  assert.equal(lowered?.conclusion, 'failure');
  assert.equal(decisionOf(lowered).reason, 'protected target tip moved');
});

void test('TA-NEW-01 controllerSubject never reads the controller at the candidate-controlled ref', async () => {
  // The real run verbatim: develop 63f35b8 ran it for PR #103 at head 94d9916.
  const revision = '63f35b8f9a202c320e60d8975ee6b1fd8adc37ee';
  const head = realController.head_sha;
  const gh = (manifest?: RequestManifest) =>
    controllerGh({ pull: { number: 103, head }, candidateRef: head, manifest, repositoryId: realController.repository.id });
  const titled = gh();
  assert.deepEqual(await controllerSubject(titled.gh, revision, realController),
    { target: 'develop', candidateSha: head, pullRequest: 103, request: { runId: 45012305782, attempt: 1 } });
  assert.deepEqual(titled.calls, ['pulls/103']);
  // Without a run-name, the manifest's own policy SHA is the only ref read.
  const untitled = { ...realController, display_title: 'Trusted admission controller' };
  const manifest: RequestManifest = { ...controllerManifest(untitled, { candidateSha: head, pullRequest: 103,
    policySha: revision, baseSha: revision, repositoryId: realController.repository.id }) };
  const legacy = gh(manifest);
  assert.deepEqual(await controllerSubject(legacy.gh, revision, untitled),
    { target: 'develop', candidateSha: head, pullRequest: 103, request: { runId: 45012305782, attempt: 1 } });
  assert.ok(!legacy.calls.some(path => path.includes(`ref=${head}`)), legacy.calls.join(' '));
  // PRA-F-02: the controller file is not read at all; GitHub runs the default branch's YAML.
  assert.ok(!legacy.calls.some(path => path.startsWith('contents/')), legacy.calls.join(' '));
});

void test('TA-NEW-01 controllerSubject denies foreign, moved or unbound controller runs', async () => {
  const pull = { number: 7, head: candidate };
  // Every case is denied before the fix too; TA_FIXTURE_BASELINE=1 checks only that it is denied.
  const baseline = process.env.TA_FIXTURE_BASELINE === '1';
  const deny = async (name: string, run: Parameters<typeof controllerSubject>[2], options: Parameters<typeof controllerGh>[0], error: RegExp,
    stale?: boolean) => {
    await assert.rejects(controllerSubject(controllerGh({ candidateRef: candidate, ...options }).gh, policySha, run), (thrown: Error) => {
      if (baseline) return true;
      assert.match(thrown.message, error, name);
      // PRA-F-01: a title-path deny is permanent (never retried); stale = the PR moved on.
      if (stale !== undefined) assert.deepEqual({ name: thrown.name, stale: (thrown as Error & { stale?: boolean }).stale },
        { name: 'SubjectDenied', stale }, name);
      return true;
    }, name);
  };
  await deny('run-name SHA differs from the run head', controllerRun(candidate, { display_title: `admission-request/7/${'e'.repeat(40)}` }),
    { pull }, /run-name differs from its run head/, false);
  await deny('PR closed', controllerRun(candidate), { pull: { ...pull, state: 'closed' } }, /not open into develop/, true);
  await deny('PR base is not develop', controllerRun(candidate), { pull: { ...pull, base: 'master' } }, /not open into develop/, true);
  await deny('PR head moved', controllerRun(candidate), { pull: { ...pull, head: 'e'.repeat(40) } }, /PR head changed/, true);
  await deny('push run of the same file', controllerRun(candidate, { event: 'push' }), { pull }, /producer/, false);
  await deny('unsuccessful controller', controllerRun(candidate, { conclusion: 'failure' }), { pull }, /producer/, false);
  await deny('fork head repository', controllerRun(candidate, { head_repository: { id: 1 } }), { pull }, /producer/, false);
  const untitled = controllerRun(candidate, { display_title: 'Trusted admission controller' });
  await deny('manifest candidate differs from the run head', untitled,
    { manifest: controllerManifest(untitled, { candidateSha: 'e'.repeat(40) }) }, /Foreign or invalid controller request/);
  await deny('manifest policy SHA is not on protected develop', untitled,
    { manifest: controllerManifest(untitled), compare: 'diverged' }, /identical/);
  await deny('another workflow id', untitled,
    { manifest: controllerManifest(untitled), workflowId: realController.workflow_id + 1 }, /producer identity/);
});

// PRA-F-01: the publisher job runs the real CLI (publish.ts -> main) with the App key, against a fake
// GitHub API that keeps check runs in memory. A permanent deny must end the job at once instead of
// holding the single develop writer until the job deadline; a transient read error is still retried.
// The fake setTimeout logs every retry pause (>= 1 s), advances the clock, and limits the number of
// pauses so an unintended retry loop fails fast.
type FixtureResponse = { status: number; body?: unknown; headers?: Record<string, string> };
type SweepCase = { eventName: string; event: unknown; seed: unknown[]; master: string; open: Record<string, unknown[]>;
  jobs?: FixtureResponse[]; jobReadyAfterMs?: number; checkout?: ReturnType<typeof publisherCheckout>;
  now?: Date; gitRemote?: string; noAppKey?: boolean; failCanonicalReadBack?: boolean; overLimitSha?: string;
  reads?: Record<string, FixtureResponse | 'ECONNRESET'> };
type DispatchCase = { runId: number; actorId: number; appId?: number;
  loseAck?: 'canonical' | 'done'; hideFailure?: boolean; hiddenDoneId?: number };
function publisherCheckout(t: import('node:test').TestContext, appOverride?: number) {
  const repo = mkdtempSync(join(tmpdir(), 'admission-checkout-'));
  t.after(() => rmSync(repo, { recursive: true, force: true }));
  mkdirSync(join(repo, 'tools/trusted-admission'), { recursive: true });
  const env = { ...process.env, GIT_AUTHOR_DATE: '2026-11-22T00:00:00Z', GIT_COMMITTER_DATE: '2026-11-22T00:00:00Z' };
  const git = (...args: string[]) => execFileSync('git', args, { cwd: repo, env, encoding: 'utf8' }).trim();
  git('init', '--quiet', '--initial-branch=develop');
  git('config', 'user.name', 'Admission fixture');
  git('config', 'user.email', 'fixture@example.invalid');
  writeFileSync(join(repo, 'tools/trusted-admission/approval-policy.json'),
    appOverride === undefined ? readFileSync(new URL('../../tools/trusted-admission/approval-policy.json', import.meta.url))
      : JSON.stringify({ ...loadApprovalPolicy(), appId: appOverride }));
  git('add', '--all');
  git('commit', '--quiet', '-m', 'develop');
  return { repo, revision: git('rev-parse', 'HEAD'), env, git };
}
function publisherRun(t: import('node:test').TestContext, pulls: readonly FixtureResponse[],
  run: Record<string, unknown> = {}, sweepCase?: SweepCase, dispatch?: DispatchCase) {
  const dir = mkdtempSync(join(tmpdir(), 'admission-publisher-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const { repo, revision, env } = sweepCase?.checkout ?? publisherCheckout(t, dispatch?.appId);
  const { appId: fixtureAppId } = loadApprovalPolicy(join(repo, 'tools/trusted-admission/approval-policy.json'));
  const repository = 'example/repository';
  const repositoryId = realController.repository.id;
  const key = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const runId = dispatch?.runId ?? 900;
  const gitRemote = sweepCase?.gitRemote;
  const realGit = execFileSync('which', ['git'], { encoding: 'utf8' }).trim();
  const shim = join(dir, 'git');
  writeFileSync(shim, `#!/bin/sh
exec "${realGit}" -c protocol.https.allow=never -c url."file://${gitRemote ?? dir}".insteadOf=https://github.com/${repository}.git "$@"
`, { mode: 0o700 });
  const calls = join(dir, 'calls.log');
  const preload = join(dir, 'fake-api.mjs');
  writeFileSync(preload, String.raw`
import { appendFileSync, writeFileSync } from 'node:fs';
const master = ${JSON.stringify(sweepCase?.master ?? null)}, open = ${JSON.stringify(sweepCase?.open ?? {})};
const log = line => appendFileSync(${JSON.stringify(calls)}, line + '\n');
const api = 'https://api.github.com', repoPath = '/repos/${repository}', repoApi = api + repoPath, repositoryId = ${repositoryId}, appId = ${fixtureAppId};
const pulls = ${JSON.stringify(pulls)}; let pullReads = 0;
const reads = ${JSON.stringify(sweepCase?.reads ?? {})};
const jobs = ${JSON.stringify(sweepCase?.jobs ?? null)}; let jobReads = 0;
const jobReadyAfterMs = ${JSON.stringify(sweepCase?.jobReadyAfterMs ?? null)};
const runs = ${JSON.stringify(sweepCase?.seed ?? [])}; let next = Math.max(4999, ...runs.map(run => run.id)) + 1;
process.on('exit', () => writeFileSync(${JSON.stringify(join(dir, 'runs.json'))}, JSON.stringify(runs)));
const json = (body, status = 200, headers) => Response.json(body ?? { message: 'fake' }, { status, headers });
const stored = run => structuredClone(run);
const realSetTimeout = globalThis.setTimeout; let pauses = 0;
const fixedTime = ${JSON.stringify(sweepCase?.now?.getTime() ?? null)};
const startedAt = fixedTime ?? Date.now(); let now = startedAt;
if (jobs) Date.now = () => now;
if (fixedTime !== null) {
  globalThis.Date = class extends Date {
    constructor(...args) { super(...(args.length ? args : [now])); }
    static now() { return now; }
  };
}
globalThis.setTimeout = (fn, ms, ...args) => {
  if (ms >= 1000) { log('PAUSE ' + ms); if (++pauses > (jobs ? 15 : 5)) { log('ABORT too many pauses'); process.exit(97); } now += ms; ms = 0; }
  return realSetTimeout(fn, ms, ...args);
};
const timeouts = new WeakMap();
const timeout = AbortSignal.timeout.bind(AbortSignal);
AbortSignal.timeout = ms => {
  const signal = timeout(ms);
  timeouts.set(signal, ms);
  return signal;
};
globalThis.fetch = async (input, init = {}) => {
  const url = new URL(input instanceof Request ? input.url : input); const method = init.method ?? 'GET'; const path = url.origin + url.pathname;
  log(method + ' ' + path);
  const body = init.body ? JSON.parse(init.body) : undefined;
  if (path === 'https://storage.example.test/slow') {
    const ms = timeouts.get(init.signal);
    now += ms;
    log('STORAGE timeout ' + ms + ' elapsed ' + (now - startedAt));
    throw new DOMException('Storage timed out', 'TimeoutError');
  }
  const read = reads[path.slice(repoApi.length)];
  if (method === 'GET' && path.startsWith(repoApi + '/') && read) {
    if (read === 'ECONNRESET') throw new TypeError('fetch failed', { cause: Object.assign(new Error('socket closed'), { code: read }) });
    return json(read.body, read.status, read.headers);
  }
  if (method === 'GET' && path === repoApi + '/actions/runs/${runId}/attempts/1/jobs') {
    if (jobs && (jobReadyAfterMs === null || now - startedAt < jobReadyAfterMs)) {
      const r = jobs[Math.min(jobReads++, jobs.length - 1)]; return json(r.body, r.status);
    }
    return json({ total_count: 1, jobs: [{
      run_id: ${runId}, run_attempt: 1, name: 'publish', status: 'in_progress', started_at: new Date(startedAt).toISOString() }] });
  }
  if (method === 'GET' && path === repoApi + '/installation') return json({ id: 77, app_id: appId });
  if (method === 'POST' && path === api + '/app/installations/77/access_tokens') return json({ token: 'ghs_fixture',
    permissions: { checks: 'write' }, repositories: [{ id: repositoryId }] });
  if (method === 'GET' && path === repoApi) return json({ id: repositoryId, default_branch: 'develop' });
  if (method === 'GET' && path === repoApi + '/branches/develop') return json({ protected: true, commit: { sha: '${revision}' } });
  if (method === 'GET' && master && path === repoApi + '/branches/master') return json({ protected: true, commit: { sha: master } });
  if (method === 'GET' && path === repoApi + '/pulls') { log('LIST pulls base=' + url.searchParams.get('base')); return json(open[url.searchParams.get('base')] ?? []); }
  if (method === 'GET' && pulls.length && path === repoApi + '/pulls/103') { const r = pulls[Math.min(pullReads++, pulls.length - 1)]; return json(r.body, r.status); }
  const pullNumber = /^\/pulls\/(\d+)$/.exec(path.slice(repoApi.length))?.[1];
  if (method === 'GET' && pullNumber) {
    for (const [ref, list] of Object.entries(open)) {
      const pull = list.find(entry => entry.number === Number(pullNumber));
      if (pull) return json({ ...pull, state: 'open', draft: false, base: { ref, repo: { id: repositoryId } } });
    }
  }
  const listed = /^\/commits\/([0-9a-f]{40})\/check-runs$/.exec(url.pathname.slice(repoPath.length));
  if (method === 'GET' && listed) {
    const name = url.searchParams.get('check_name');
    if (listed[1] === ${JSON.stringify(sweepCase?.overLimitSha ?? null)} && name === 'trusted-admission-ops/develop') {
      return json({ total_count: 1001, check_runs: [] });
    }
    const all = runs.filter(r => r.head_sha === listed[1] && r.name === name &&
      !(${dispatch?.hideFailure ?? false} && r.name === 'trusted-admission/develop' && r.conclusion === 'failure') &&
      r.id !== ${dispatch?.hiddenDoneId ?? 'null'});
    const page = Number(url.searchParams.get('page')); const size = Number(url.searchParams.get('per_page'));
    return json({ total_count: all.length, check_runs: all.slice((page - 1) * size, page * size).map(stored) });
  }
  if (method === 'POST' && path === repoApi + '/check-runs') {
    const id = next++;
    const r = { id, name: body.name, head_sha: body.head_sha, external_id: body.external_id, status: body.status,
      conclusion: body.conclusion ?? null, url: repoApi + '/check-runs/' + id, app: { id: appId }, output: body.output };
    runs.push(r); log('WROTE ' + r.name + ' ' + r.conclusion + ' ' + r.output.title);
    const loseAck = ${JSON.stringify(dispatch?.loseAck ?? null)};
    if ((loseAck === 'canonical' && r.name === 'trusted-admission/develop') ||
        (loseAck === 'done' && r.name === 'trusted-admission-ops/develop' && r.output.title === 'done')) {
      throw new Error('ghs_fixture');
    }
    return json(stored(r), 201);
  }
  const one = /^\/check-runs\/([0-9]+)$/.exec(url.pathname.slice(repoPath.length));
  const found = one && runs.find(r => r.id === Number(one[1]));
  if (method === 'GET' && found) {
    if (${Boolean(sweepCase?.failCanonicalReadBack)} && found.external_id === 'canonical' && found.conclusion === 'failure') {
      return json({ message: 'canonical read-back unavailable' }, 503);
    }
    return json(stored(found));
  }
  if (method === 'PATCH' && found) {
    Object.assign(found, { name: body.name, external_id: body.external_id, status: body.status, conclusion: body.conclusion ?? null, output: body.output });
    log('WROTE ' + found.name + ' ' + found.conclusion + ' ' + found.output.title); return json(stored(found));
  }
  throw new Error('offline ' + method + ' ' + path);
};
`);
  const eventFile = join(dir, 'event.json');
  writeFileSync(eventFile, JSON.stringify(sweepCase?.event ?? { action: 'completed', workflow_run: { ...realController, ...run } }));
  const result = spawnSync(process.execPath, ['--import', import.meta.resolve('tsx'), '--import', preload,
    new URL('../../tools/trusted-admission/publish.ts', import.meta.url).pathname], {
    cwd: repo, encoding: 'utf8', timeout: 60_000, env: {
      ...env, PATH: dir + ':' + process.env.PATH, GH_TOKEN: 'offline-fixture', GITHUB_REPOSITORY: repository, GITHUB_REPOSITORY_ID: String(repositoryId),
      GITHUB_API_URL: 'https://api.github.com', GITHUB_WORKFLOW_SHA: revision, GITHUB_REF: 'refs/heads/develop',
      GITHUB_WORKFLOW_REF: `${repository}/.github/workflows/trusted-admission-publish.yml@refs/heads/develop`,
      GITHUB_EVENT_NAME: sweepCase?.eventName ?? 'workflow_run', GITHUB_EVENT_PATH: eventFile, GITHUB_RUN_ID: String(runId), GITHUB_RUN_ATTEMPT: '1',
      GITHUB_ACTOR_ID: String(dispatch?.actorId ?? 0), GITHUB_ACTOR: 'fixture-owner', GITHUB_TRIGGERING_ACTOR: 'fixture-owner',
      ADMISSION_APP_PRIVATE_KEY: sweepCase?.noAppKey ? '' : key, ADMISSION_APP_ID: String(fixtureAppId),
    },
  });
  const log = existsSync(calls) ? readFileSync(calls, 'utf8').trim().split('\n') : [];
  const finalRuns = join(dir, 'runs.json');
  const serializedRuns = existsSync(finalRuns) ? readFileSync(finalRuns, 'utf8') : '[]';
  if (dispatch) {
    const exposed = [result.stdout, result.stderr, serializedRuns].join('\n');
    for (const secret of ['ghs_fixture', 'offline-fixture', ...key.trim().split('\n')]) {
      assert.ok(!exposed.includes(secret), 'publisher exposed a fixture credential');
    }
  }
  return {
    result, log, runs: JSON.parse(serializedRuns) as CheckRun[],
    pauses: log.filter(line => line.startsWith('PAUSE ')).length,
    pullReads: log.filter(line => line === `GET https://api.github.com/repos/${repository}/pulls/103`).length,
    checkWrites: log.filter(line => /^(POST|PATCH) https:\/\/api\.github\.com\/repos\/[^/]+\/[^/]+\/check-runs/.test(line)).length,
    canonicalWrites: log.filter(line => line.startsWith(`WROTE ${canonicalName('develop')} `)),
  };
}
const pullBody = (patch: Record<string, unknown> = {}) => ({ number: 103, state: 'open',
  base: { ref: 'develop', repo: { id: realController.repository.id } }, head: { sha: realController.head_sha }, ...patch });

const fixtureHead = realController.head_sha;
const fixtureSubject = { ...subject, repositoryId: realController.repository.id, candidateSha: fixtureHead };
const fixtureA: CheckRun = {
  id: 4900, name: canonicalName('develop'), head_sha: fixtureHead, external_id: 'canonical',
  status: 'completed', conclusion: 'success', url: `${repoApi}/check-runs/4900`, app: { id: appId },
  output: { title: 'Admitted', summary: JSON.stringify({ ...decide({ ...receipt(false), binding: {
    ...receipt(false).binding, ...fixtureSubject, pullRequest: 103,
  } }, [], policy, fixtureSubject, t0), generation: 1 }) },
};
const fixturePull = (patch: Record<string, unknown> = {}) => ({ status: 200, body: pullBody({
  title: 'DO NOT MERGE - duplicate check fixture', labels: [{ name: 'trusted-admission-fixture' }],
  head: { sha: fixtureHead, repo: { id: realController.repository.id } }, ...patch,
}) });
function fixtureDispatch(t: import('node:test').TestContext, options: {
  dispatch?: Partial<DispatchCase>; seed?: CheckRun[]; pulls?: readonly FixtureResponse[]; target?: string; operation?: string;
} = {}) {
  const dispatch = { runId: 900, actorId: 23242146, ...options.dispatch };
  return publisherRun(t, options.pulls ?? [fixturePull()], {}, {
    eventName: 'workflow_dispatch', seed: options.seed ?? [fixtureA], master: 'b'.repeat(40), open: {},
    event: { sender: { id: dispatch.actorId }, inputs: { operation: options.operation ?? 'duplicate-fixture',
      target: options.target ?? 'develop', pull_request: '103', candidate_sha: fixtureHead } },
  }, dispatch);
}

void test('#237 duplicate-fixture creates one newer failure and preserves A', t => {
  const write = fixtureDispatch(t);
  assert.equal(write.result.status, 0, write.result.stderr);
  const [a, b] = write.runs.filter(run => run.name === canonicalName('develop'));
  assert.deepEqual(a, fixtureA);
  assert.ok(b && b.id > fixtureA.id);
  assert.deepEqual([b.head_sha, b.external_id, b.status, b.conclusion, b.app?.id],
    [fixtureHead, 'canonical', 'completed', 'failure', appId]);
  assert.deepEqual([decisionOf(b).admit, decisionOf(b).pullRequest], [false, 103]);
  assert.deepEqual(write.canonicalWrites, [`WROTE ${canonicalName('develop')} failure Denied`]);
  const readFailure = write.log.indexOf(`GET ${repoApi}/check-runs/${b.id}`);
  assert.ok(readFailure > write.log.indexOf(write.canonicalWrites[0]!));
  assert.ok(write.log.lastIndexOf(`GET ${repoApi}/check-runs/${fixtureA.id}`) > readFailure);
  const ops = write.runs.filter(run => run.name === opsName('develop'));
  assert.deepEqual(ops.map(run => [run.app?.id, run.conclusion, run.output.title]),
    [[appId, 'neutral', 'intent'], [appId, 'neutral', 'done']]);
  const intent = intentSchema.parse(JSON.parse(ops[0]!.output.summary!));
  const done = doneSchema.parse(JSON.parse(ops[1]!.output.summary!));
  assert.deepEqual([intent.operation, done.opId, done.outcome], ['duplicate-fixture', intent.opId, 'written']);
  assert.deepEqual(ops.map(run => run.external_id), [`intent:${intent.opId}`, `done:${intent.opId}`]);
  assert.ok(ops.every(run => run.head_sha === fixtureHead && run.url === `${repoApi}/check-runs/${run.id}`));
  assert.ok(!write.log.some(line => line.startsWith('PATCH ')));

  const again = fixtureDispatch(t, { seed: write.runs, dispatch: { runId: 901 } });
  assert.equal(again.result.status, 0, again.result.stderr);
  assert.equal(again.checkWrites, 0);
  assert.deepEqual(again.runs, write.runs);

  const reconciled = fixtureDispatch(t, { operation: 'reconcile', seed: again.runs, dispatch: { runId: 902 } });
  assert.equal(reconciled.result.status, 0, reconciled.result.stderr);
  const retired = reconciled.runs.find(run => run.id === fixtureA.id);
  assert.deepEqual([retired?.name, retired?.external_id, retired?.conclusion],
    ['trusted-admission-retired/develop', 'retired', 'failure']);
  assert.deepEqual(reconciled.runs.filter(run => run.name === canonicalName('develop')).map(run => run.id), [b.id]);

  const after = fixtureDispatch(t, { seed: reconciled.runs, dispatch: { runId: 903 } });
  assert.equal(after.result.status, 0, after.result.stderr);
  assert.equal(after.checkWrites, 0);
  assert.deepEqual(after.runs, reconciled.runs);
});

void test('#237 duplicate-fixture denies out-of-scope dispatches before writing', t => {
  for (const [options, reason] of [
    [{ pulls: [fixturePull({ labels: [{ name: 'trusted-admission-fixture-extra' }] })] }, /requires the trusted-admission-fixture label/],
    [{ pulls: [fixturePull({ title: 'do not merge' })] }, /title must contain DO NOT MERGE/],
    [{ target: 'master' }, /targets develop only/],
    [{ pulls: [fixturePull({ head: { sha: candidate, repo: { id: realController.repository.id } } })] }, /PR head changed/],
    [{ dispatch: { actorId: owner } }, /Only an Owner/],
  ] as const) {
    const denied = fixtureDispatch(t, options);
    assert.equal(denied.result.status, 1, denied.result.stderr);
    assert.match(denied.result.stderr, reason);
    assert.equal(denied.checkWrites, 0);
    assert.deepEqual(denied.runs, [fixtureA]);
  }
  const moved = fixtureDispatch(t, { pulls: [fixturePull(), fixturePull({ labels: [] })] });
  assert.equal(moved.result.status, 1, moved.result.stderr);
  assert.match(moved.result.stderr, /requires the trusted-admission-fixture label/);
  assert.equal(moved.pullReads, 2);
  assert.equal(moved.checkWrites, 1);
  assert.deepEqual(moved.runs.map(run => run.output.title), ['Admitted', 'intent']);
  assert.deepEqual(moved.runs[0], fixtureA);
});

const unexpectedFixtureAppId = appId + 1;
const missingFixtureSuccess = /Duplicate fixture requires exactly one authenticated canonical success for this PR/;
for (const [name, seed, reason, dispatch] of [
  ['no canonical A', [], missingFixtureSuccess],
  ['canonical A failed', [{ ...fixtureA, conclusion: 'failure' }], missingFixtureSuccess],
  ['canonical A belongs to another PR', [{ ...fixtureA, output: { ...fixtureA.output,
    summary: JSON.stringify({ ...decisionOf(fixtureA), pullRequest: 104 }) } }], missingFixtureSuccess],
  ['unexpected pinned App', [{ ...fixtureA, app: { id: unexpectedFixtureAppId } }],
    /Duplicate fixture requires App 5861007/, { appId: unexpectedFixtureAppId }],
] as const satisfies readonly (readonly [string, CheckRun[], RegExp, Partial<DispatchCase>?])[]) {
  void test(`#241 duplicate-fixture denies ${name} before writing`, t => {
    const denied = fixtureDispatch(t, { seed, ...(dispatch ? { dispatch } : {}) });
    assert.equal(denied.result.status, 1, denied.result.stderr);
    assert.match(denied.result.stderr, reason);
    assert.equal(denied.checkWrites, 0);
    assert.deepEqual(denied.runs, seed);
  });
}

void test('#237 duplicate-fixture lost POST acknowledgement never resends B', t => {
  const lost = fixtureDispatch(t, { dispatch: { loseAck: 'canonical' } });
  assert.equal(lost.result.status, 1, lost.result.stderr);
  assert.match(lost.result.stderr, /BLOCKED.*outcome unknown/);
  assert.equal(lost.canonicalWrites.length, 1);
  assert.deepEqual(lost.runs.find(run => run.id === fixtureA.id), fixtureA);

  const hidden = fixtureDispatch(t, { seed: lost.runs, dispatch: { runId: 901, hideFailure: true } });
  assert.equal(hidden.result.status, 1, hidden.result.stderr);
  assert.match(hidden.result.stderr, /BLOCKED/);
  assert.equal(hidden.checkWrites, 0);
  assert.deepEqual(hidden.runs, lost.runs);

  const recovered = fixtureDispatch(t, { seed: hidden.runs, dispatch: { runId: 902 } });
  assert.equal(recovered.result.status, 0, recovered.result.stderr);
  assert.equal(recovered.canonicalWrites.length, 0);
  assert.equal(recovered.checkWrites, 1);
  assert.deepEqual(recovered.runs.slice(0, -1), lost.runs);
  assert.equal(recovered.runs.at(-1)?.output.title, 'done');
});

void test('#237 F-01 lost done POST acknowledgement and LIST lag allow replay and reconcile', t => {
  const lost = fixtureDispatch(t, { dispatch: { loseAck: 'done' } });
  assert.equal(lost.result.status, 1, lost.result.stderr);
  assert.match(lost.result.stderr, /BLOCKED: duplicate fixture completion could not be confirmed/);
  const done = lost.runs.at(-1)!;
  assert.equal(done.output.title, 'done');
  const b = lost.runs.find(run => run.name === canonicalName('develop') && run.conclusion === 'failure');
  assert.ok(b);

  const replay = fixtureDispatch(t, { seed: lost.runs, dispatch: { runId: 901, hiddenDoneId: done.id } });
  assert.equal(replay.result.status, 0, replay.result.stderr);
  assert.equal(replay.checkWrites, 1);
  assert.deepEqual(replay.runs.slice(0, -1), lost.runs);
  const replayedDone = replay.runs.at(-1)!;
  assert.ok(replayedDone.id > done.id);
  assert.equal(replayedDone.external_id, done.external_id);
  assert.deepEqual(replayedDone.output, done.output);

  const again = fixtureDispatch(t, { seed: replay.runs, dispatch: { runId: 902 } });
  assert.equal(again.result.status, 0, again.result.stderr);
  assert.equal(again.checkWrites, 0);

  const reconciled = fixtureDispatch(t, { operation: 'reconcile', seed: again.runs, dispatch: { runId: 903 } });
  assert.equal(reconciled.result.status, 0, reconciled.result.stderr);
  assert.equal(reconciled.runs.find(run => run.id === fixtureA.id)?.name, 'trusted-admission-retired/develop');
  assert.deepEqual(reconciled.runs.filter(run => run.name === canonicalName('develop')).map(run => run.id), [b.id]);

  const conflict = { ...replayedDone, output: { ...replayedDone.output,
    summary: JSON.stringify({ ...doneSchema.parse(JSON.parse(replayedDone.output.summary!)), outcome: 'failed' }) } };
  const blocked = fixtureDispatch(t, { seed: [...lost.runs, conflict], dispatch: { runId: 904 } });
  assert.equal(blocked.result.status, 1, blocked.result.stderr);
  assert.match(blocked.result.stderr, /BLOCKED: duplicate fixture journal unreadable/);
  assert.equal(blocked.checkWrites, 0);
});

const ownJob = (patch: Record<string, unknown> = {}, totalCount = 1): FixtureResponse => ({ status: 200, body: {
  total_count: totalCount, jobs: [{ run_id: 900, run_attempt: 1, name: 'publish', status: 'queued', started_at: null, ...patch }],
} });
const startedJob = () => ownJob({ status: 'in_progress', started_at: new Date().toISOString() });
const publisherPush = (t: import('node:test').TestContext, jobs: FixtureResponse[], jobReadyAfterMs?: number) =>
  publisherRun(t, [], {}, { eventName: 'push', event: {}, seed: [], master: 'b'.repeat(40), open: {}, jobs,
    ...(jobReadyAfterMs === undefined ? {} : { jobReadyAfterMs }) });
const ownJobReads = (log: string[]) => log.filter(line => line === `GET ${repoApi}/actions/runs/900/attempts/1/jobs`).length;
const pullLists = (log: string[]) => log.filter(line => line.startsWith('LIST pulls '));
const elapsedPauses = (log: string[]) => log.filter(line => line.startsWith('PAUSE '))
  .reduce((total, line) => total + Number(line.slice('PAUSE '.length)), 0);

void test('#153 publisher push tolerates 23 seconds of job status lag before sweeping both targets', t => {
  const { result, log } = publisherPush(t, [ownJob()], 23_000);
  assert.equal(result.status, 0, result.stderr);
  assert.ok(elapsedPauses(log) >= 23_000);
  assert.deepEqual(pullLists(log), ['LIST pulls base=develop', 'LIST pulls base=master']);
});

void test('#153 publisher push exits on a job that stays queued before accessing the App', t => {
  const { result, log, checkWrites } = publisherPush(t, [ownJob()]);
  assert.equal(result.status, 1, `${log.join(' | ')} | ${result.stderr}`);
  assert.match(result.stderr, /status: queued/);
  assert.ok(elapsedPauses(log) >= 60_000 && elapsedPauses(log) <= 90_000, log.join(' | '));
  assert.ok(!log.some(line => line.includes('/installation')));
  assert.deepEqual(pullLists(log), []);
  assert.equal(checkWrites, 0);
});

void test('#153 publisher retries pending and waiting jobs before sweeping', t => {
  const { result, log, pauses } = publisherPush(t, [ownJob({ status: 'pending' }), ownJob({ status: 'waiting' }), startedJob()]);
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual([ownJobReads(log), pauses], [3, 2]);
  assert.deepEqual(pullLists(log), ['LIST pulls base=develop', 'LIST pulls base=master']);
});

void test('#153 publisher reports unsupported known job statuses and redacts unrecognized values', t => {
  for (const [status, logged] of [['completed', 'completed'], ['requested', 'requested'], ['ghs_fixture', 'unrecognized']]) {
    const { result, log, pauses, checkWrites } = publisherPush(t, [ownJob({ status }), startedJob()]);
    assert.equal(result.status, 1, result.stderr);
    assert.match(result.stderr, new RegExp(`status: ${logged}\\b`));
    assert.doesNotMatch(result.stderr, /ghs_fixture/);
    assert.deepEqual([ownJobReads(log), pauses, checkWrites], [1, 0, 0]);
    assert.ok(!log.some(line => line.includes('/installation')));
  }
});

void test('#153 publisher push fails closed when its job identity or start time is invalid', t => {
  for (const [field, invalid] of [
    ['run_id', ownJob({ run_id: 901 })],
    ['run_attempt', ownJob({ run_attempt: 2 })],
    ['name', ownJob({ name: 'other-job' })],
    ['total_count', ownJob({}, 2)],
    ['started_at', ownJob({ status: 'in_progress' })],
  ] as const) {
    const { result, log, pauses, checkWrites } = publisherPush(t, [ownJob(), invalid, startedJob()]);
    const why = `${field}: ${log.join(' | ')} | ${result.stderr}`;
    assert.equal(result.status, 1, why);
    if (field === 'started_at') assert.match(result.stderr, /status: in_progress \(invalid started_at\)/);
    assert.deepEqual([ownJobReads(log), pauses], [2, 1], why);
    assert.ok(!log.some(line => line.includes('/installation')), why);
    assert.deepEqual(pullLists(log), [], why);
    assert.equal(checkWrites, 0, why);
  }
});

void test('#153 publisher startup still retries a transient jobs read failure', t => {
  for (const status of [502, 429]) {
    const { result, log, pauses } = publisherPush(t, [{ status }, startedJob()]);
    assert.equal(result.status, 0, `${log.join(' | ')} | ${result.stderr}`);
    assert.deepEqual([ownJobReads(log), pauses], [2, 1]);
    assert.deepEqual(pullLists(log), ['LIST pulls base=develop', 'LIST pulls base=master']);
  }
});

void test('PRA-F-01 a stale controller subject ends the publisher at once: no retry pause, no pending mark', t => {
  for (const [name, body] of [
    ['PR head changed', pullBody({ head: { sha: 'e'.repeat(40) } })],
    ['PR closed', pullBody({ state: 'closed' })],
    ['PR merged', pullBody({ state: 'closed', merged: true })],
    ['PR base is not develop', pullBody({ base: { ref: 'master', repo: { id: realController.repository.id } } })],
  ] as const) {
    const { result, log, pauses, pullReads, checkWrites } = publisherRun(t, [{ status: 200, body }]);
    const why = `${name}: ${log.join(' | ')} | ${result.stderr}`;
    assert.equal(pauses, 0, why);
    assert.equal(result.status, 0, why);
    assert.equal(pullReads, 1, why);
    assert.equal(checkWrites, 0, why);
    assert.match(result.stdout, /^controller subject denied, no pending mark: .*"stale":true/m, why);
    assert.doesNotMatch(result.stdout, /^pending:/m, why);
  }
});

void test('PRA-F-01 a foreign controller producer fails the publisher at once without a retry pause', t => {
  for (const [name, run] of [
    ['pull_request run of the controller file', { event: 'pull_request' }],
    ['run-name SHA differs from the run head', { display_title: `admission-request/103/${'e'.repeat(40)}` }],
  ] as const) {
    const { result, log, pauses, pullReads, checkWrites } = publisherRun(t, [{ status: 200, body: pullBody() }], run);
    const why = `${name}: ${log.join(' | ')} | ${result.stderr}`;
    assert.equal(pauses, 0, why);
    assert.equal(result.status, 1, why);
    assert.equal(pullReads, 0, why);
    assert.equal(checkWrites, 0, why);
    assert.match(result.stdout, /^controller subject denied, no pending mark: .*"stale":false/m, why);
    assert.match(result.stderr, /Admission publisher error: (Unexpected controller producer|Controller run-name differs)/, why);
  }
});

void test('PRA-F-01 a transient GitHub read error (502, 429) is retried and then marks the subject pending', t => {
  for (const status of [502, 429]) {
    const { result, log, pauses, canonicalWrites } = publisherRun(t, [{ status }, { status: 200, body: pullBody() }]);
    const why = `HTTP ${status}: ${log.join(' | ')} | ${result.stderr}`;
    assert.equal(result.status, 0, why);
    assert.equal(pauses, 1, why);
    // The pending mark: the canonical check lowered to failure, naming this controller request.
    assert.deepEqual(canonicalWrites, [`WROTE ${canonicalName('develop')} failure Denied`], why);
    assert.match(result.stdout, new RegExp(`^pending: .*"request":\\{"runId":${realController.id},"attempt":1\\}`, 'm'), why);
  }
});

function executorReadFixture(t: import('node:test').TestContext) {
  const checkout = publisherCheckout(t);
  const executor = runSchema.parse(JSON.parse(readFileSync(new URL('../fixtures/trusted-admission/run-workflow_run.json', import.meta.url), 'utf8')));
  mkdirSync(join(checkout.repo, '.github/workflows'), { recursive: true });
  const workflowPaths = [executor.path, realController.path];
  for (const path of workflowPaths) {
    writeFileSync(join(checkout.repo, path), readFileSync(new URL(`../../${path}`, import.meta.url)));
  }
  const git = (...args: string[]) => execFileSync('git', args, { cwd: checkout.repo, env: checkout.env, encoding: 'utf8' });
  git('add', ...workflowPaths);
  git('commit', '--quiet', '-m', 'protected admission workflows');
  checkout.revision = git('rev-parse', 'HEAD').trim();
  const run = { ...executor, head_sha: checkout.revision, conclusion: 'cancelled',
    display_title: `admission-executor/${realController.id}/1` };
  const controller = `/actions/runs/${realController.id}`;
  const now = new Date();
  const startedAt = new Date(now.getTime() - jobTimeoutMinutes * 60_000 + 32_000).toISOString();
  const publish = (reads: SweepCase['reads'] = {}) => publisherRun(t, [], {}, {
    eventName: 'workflow_run', event: { action: 'completed', workflow_run: run }, checkout,
    seed: [], master: '', open: {}, now, noAppKey: true, jobs: [ownJob({ status: 'in_progress', started_at: startedAt })],
    reads: {
      [`/actions/runs/${run.id}`]: { status: 200, body: run },
      [controller]: { status: 200, body: realController },
      '/actions/workflows/trusted-admission-executor.yml': { status: 200,
        body: { id: run.workflow_id, path: run.path, state: 'active' } },
      '/actions/workflows/trusted-admission-controller.yml': { status: 200,
        body: { id: realController.workflow_id, path: realController.path, state: 'active' } },
      ...reads,
    },
  });
  return { controller, publish };
}

void test('#281 retries executor controller and request artifact reads, then fails publish at the deadline', t => {
  const { controller, publish } = executorReadFixture(t);
  for (const [failedRead, error, message] of [
    [controller, { status: 503 }, /GitHub metadata request failed \(503\)/],
    [`${controller}/artifacts`, { status: 503 }, /GitHub metadata request failed \(503\)/],
    [controller, { status: 403, headers: { 'X-RateLimit-Remaining': '0' } }, /GitHub metadata request failed \(403\)/],
    [`${controller}/artifacts`, { status: 403, headers: { 'Retry-After': '1' } }, /GitHub metadata request failed \(403\)/],
    [controller, { status: 429 }, /GitHub metadata request failed \(429\)/],
    [controller, 'ECONNRESET', /fetch failed/],
    [`${controller}/artifacts`, 'ECONNRESET', /Artifact listing request failed/],
  ] as const) {
    const { result, pauses, log, checkWrites } = publish({ [failedRead]: error });
    assert.equal(result.status, 1, `${failedRead}: ${result.stdout}\n${result.stderr}`);
    assert.match(result.stderr, message);
    assert.equal(log.filter(line => line.endsWith(failedRead)).length, 2, failedRead);
    assert.equal(pauses, 1, failedRead);
    assert.equal(checkWrites, 0, failedRead);
    assert.doesNotMatch(result.stdout, /nothing to publish/);
  }
});

void test('#281 permission-denied controller and artifact reads yield no execution subject', t => {
  const { controller, publish } = executorReadFixture(t);
  for (const path of [controller, `${controller}/artifacts`]) {
    const { result, pauses, log, checkWrites } = publish({ [path]: { status: 403 } });
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /nothing to publish/);
    assert.equal(log.filter(line => line.endsWith(path)).length, 1);
    assert.equal(pauses, 0);
    assert.equal(checkWrites, 0);
  }
});

void test('#281 slow storage timeouts stop before Actions cancels the publish job', t => {
  const { controller, publish } = executorReadFixture(t);
  const { result, log, checkWrites } = publish({
    [`${controller}/artifacts`]: { status: 200, body: { total_count: 1, artifacts: [{
      id: 700, name: 'admission-request-1', expired: false, size_in_bytes: 100, digest: `sha256:${'0'.repeat(64)}`,
      workflow_run: { id: realController.id, repository_id: realController.repository.id, head_sha: realController.head_sha },
    }] } },
    '/actions/artifacts/700/zip': { status: 302, headers: { location: 'https://storage.example.test/slow' } },
  });
  assert.equal(result.status, 1, result.stdout);
  assert.deepEqual(log.filter(line => line.startsWith('STORAGE')), [
    'STORAGE timeout 30000 elapsed 30000', 'STORAGE timeout 1000 elapsed 31000',
  ]);
  assert.match(result.stderr, /Publisher deadline reached while reading execution subject/);
  assert.equal(checkWrites, 0);
});

void test('#137 a skipped draft controller creates a queued canonical check on the exact head', t => {
  const result = publisherRun(t, [{ status: 200, body: pullBody({ draft: true }) }], {
    conclusion: 'skipped', display_title: `admission-draft/103/${realController.head_sha}`,
  });
  assert.equal(result.result.status, 0, result.result.stderr);
  const check = result.runs.find(run => run.name === canonicalName('develop'));
  assert.deepEqual([check?.head_sha, check?.status, check?.conclusion], [realController.head_sha, 'queued', null]);
  assert.equal(decisionOf(check).reason, 'PR is a draft; waiting for ready_for_review');
});

void test('#137 converting to draft lowers prior success and fences old receipts until a fresh ready request', async () => {
  const { ctx, checks } = setup();
  const old = receipt(false);
  const draftRequest = { runId: old.controllerArtifact.runId + 1, attempt: 1 };
  const readyRequest = { runId: draftRequest.runId + 1, attempt: 1 };
  await pub(ctx, old);
  const id = checks.canonical()[0]?.id;
  await markPending(ctx, draftRequest, 7, true);
  assert.deepEqual(checks.canonical().map(check => [check.id, check.status, check.conclusion]), [[id, 'queued', null]]);
  await pub(ctx, old);
  assert.equal(await sweep(ctx, old.binding.policyDigest, old.binding.baseSha), 'kept');
  assert.equal(checks.canonical()[0]?.status, 'queued');
  await markPending(ctx, readyRequest, 7);
  await pub(ctx, { ...old, controllerArtifact: readyRequest });
  await markPending(ctx, draftRequest, 7, true);
  assert.deepEqual(checks.canonical().map(check => [check.id, check.status, check.conclusion]), [[id, 'completed', 'success']]);
});

function readyCycleFixture() {
  const { ctx, checks } = setup();
  const old = receipt(false);
  const draftRequest = { runId: 801, attempt: 1 };
  const current = { ...old, controllerArtifact: { runId: 802, attempt: 1 }, executorArtifact: { runId: 902, attempt: 1 } };
  const run = (id: number, kind: string) => ({ id, run_attempt: 1, head_sha: candidate, event: 'pull_request_target',
    display_title: `admission-${kind}/7/${candidate}`, created_at: '2026-11-21T23:58:00Z' });
  const transitions = [run(801, 'draft'), run(802, 'request')];
  const state = { events: [] as typeof transitions };
  ctx.isLatest = request => isLatestController({ json: path => {
    assert.equal(path, `actions/workflows/trusted-admission-controller.yml/runs?event=pull_request_target&head_sha=${candidate}&per_page=100&page=1`);
    const runs = [run(800, 'request'), ...state.events];
    return Promise.resolve({ total_count: runs.length, workflow_runs: runs });
  } }, 7, candidate, request);
  return { ctx, checks, old, draftRequest, current, state, transitions };
}

void test('#138 F-01 old receipt before both pending markers cannot raise success', async () => {
  const { ctx, checks, old, draftRequest, current, state, transitions } = readyCycleFixture();
  state.events = transitions;
  await assert.rejects(pub(ctx, old), /Newer or ambiguous controller request/);
  assert.deepEqual(checks.writeLog, ['failure']);
  await markPending(ctx, draftRequest, 7, true);
  await markPending(ctx, current.controllerArtifact, 7);
  assert.equal(checks.canonical()[0]?.conclusion, 'failure');
  assert.deepEqual(decisionOf(checks.canonical()[0]).request, current.controllerArtifact);
});

void test('#138 F-05 at identical timestamps a newer unknown run blocks A until a higher ready run supersedes it', async () => {
  const { ctx, checks, old, current, state, transitions } = readyCycleFixture();
  state.events = [{ ...transitions[0]!, display_title: 'legacy controller' }];
  await assert.rejects(pub(ctx, old), /Newer or ambiguous controller request/);
  assert.deepEqual(checks.writeLog, ['failure']);
  state.events.push(transitions[1]!);
  assert.equal((await pub(ctx, current)).admit, true);
  assert.deepEqual(checks.writeLog, ['failure', 'success']);
  assert.deepEqual(decisionOf(checks.canonical()[0]).request, current.controllerArtifact);
});

void test('#138 F-01 ready cycle change during publish lowers the written success', async () => {
  const { ctx, checks, old, state, transitions } = readyCycleFixture();
  checks.afterWrite = run => {
    if (run.name === canonicalName('develop') && run.conclusion === 'success') state.events = transitions;
  };
  await assert.rejects(pub(ctx, old), /moved during publish/);
  assert.deepEqual(checks.writeLog, ['success', 'failure']);
  assert.match(decisionOf(checks.canonical()[0]).reason, /Newer or ambiguous controller request/);
});

void test('#138 F-04 current receipt before ready marker raises queued check and keeps success after marker', async () => {
  const { ctx, checks, draftRequest, current, state, transitions } = readyCycleFixture();
  state.events = transitions;
  await markPending(ctx, draftRequest, 7, true);
  assert.equal(checks.canonical()[0]?.status, 'queued');
  assert.equal((await pub(ctx, current)).admit, true);
  const admitted = structuredClone(checks.canonical());
  assert.deepEqual(admitted.map(run => [run.status, run.conclusion]), [['completed', 'success']]);
  await markPending(ctx, current.controllerArtifact, 7);
  assert.deepEqual(checks.canonical(), admitted);
  assert.deepEqual(checks.writeLog, [null, 'success']);
});

void test('#138 F-02 late old receipt preserves the newer canonical success', async () => {
  const { ctx, checks, old, current, state, transitions } = readyCycleFixture();
  state.events = transitions;
  await pub(ctx, current);
  const admitted = structuredClone(checks.canonical());
  assert.equal((await pub(ctx, old)).admit, true);
  assert.deepEqual(checks.canonical(), admitted);
  assert.deepEqual(checks.writeLog, ['success']);
});

void test('#138 F-06 newest request ignores PR history, handles paginated workflow runs and the search cap', async () => {
  const { old, current } = readyCycleFixture();
  const make = (id: number) => ({ id, run_attempt: 1, head_sha: candidate, event: 'pull_request_target',
    display_title: `admission-ignored/7/${candidate}` });
  for (const length of [101, 1000, 1001]) {
    const runs = Array.from({ length }, (_, i) => make(1000 + i));
    runs[0] = { ...make(800), display_title: `admission-request/7/${candidate}` };
    runs[1] = { ...make(810), display_title: `admission-request/8/${candidate}` };
    runs[length - 1] = { ...make(802), display_title: `admission-request/7/${candidate}` };
    const query = { json: (path: string) => {
      const [route, search] = path.split('?');
      assert.equal(route, 'actions/workflows/trusted-admission-controller.yml/runs');
      const params = new URLSearchParams(search);
      const filtered = params.has('head_sha');
      const page = Number(params.get('page'));
      if (length >= 1000 && page > 1) assert.equal(filtered, false, 'filtered searches stop at the cap');
      const start = 100 * (page - 1);
      return Promise.resolve({ total_count: length, workflow_runs: runs.slice(start, start + 100) });
    } };
    assert.equal(await isLatestController(query, 7, candidate, old.controllerArtifact), false);
    assert.equal(await isLatestController(query, 7, candidate, current.controllerArtifact), true);
    await assert.rejects(isLatestController(query, 7, candidate, { runId: 9999, attempt: 1 }), /missing/);
  }
});

void test('#138 F-05 run order fences a later attempt and fails closed on incomplete or duplicate pages', async () => {
  const request = receipt(false).controllerArtifact;
  const run = { id: request.runId, run_attempt: 2, event: 'pull_request_target', head_sha: candidate,
    display_title: `admission-request/7/${candidate}` };
  const page = (runs: typeof run[], total = runs.length) => ({ json: () => Promise.resolve({ total_count: total, workflow_runs: runs }) });
  assert.equal(await isLatestController(page([run]), 7, candidate, request), false);
  const retry = { ...request, attempt: 2 };
  assert.equal(await isLatestController(page([run]), 7, candidate, retry), true);
  await assert.rejects(isLatestController(page([run], 2), 7, candidate, retry), /Incomplete/);
  await assert.rejects(isLatestController(page([run, run]), 7, candidate, retry), /Duplicate/);
});

void test('#420 F-01 replays a schema-v1 canonical denial from the legacy PostgreSQL B slot', () => {
  const guestFailure: GuestFailure = {
    executor: { runId: 910, attempt: 1 }, checkRunId: 911,
    diagnostic: {
      slot: 'integration-postgres-b', step: 'gate', exit: 1, ordinal: 3,
      file: 'postgres-g5.test.ts', name: '#289 G5 attempt cancellation via Owner CLI and worker entry: running',
      failureType: 'testCodeFailure', pass: 10, fail: 2, skip: 0, tapBytes: 500,
    },
  };
  // Canonical summary emitted by canonicalBody() on base 998ca9e.
  const decision: Decision = {
    schemaVersion: 1, generation: 1, admit: false, guestFailure,
    reason: 'receipt verification failed', ...subject, approvalPolicyVersion: 1,
    pullRequest: 7, request: { runId: 803, attempt: 1 }, evaluation: null, executor: null, proofJobIds: [],
    approval: null, invalidateBy: null, decidedAt: t0.toISOString(),
  };
  assert.deepEqual(parseDecision(JSON.stringify(decision)), decision);
  for (const diagnostic of [
    { ...guestFailure.diagnostic, slot: 'integration-postgres-b-publication' },
    { ...guestFailure.diagnostic, file: 'postgres-g5-publication.test.ts' },
    { ...guestFailure.diagnostic, name: '#411 builder usage survives execution worker death before settlement' },
  ]) {
    assert.equal(parseDecision(JSON.stringify({ ...decision, guestFailure: { ...guestFailure, diagnostic } })), null);
  }
});

void test('#138 F-08 verification denial retains request identity and preserves newer success byte for byte', async () => {
  const { ctx, checks, old, current } = readyCycleFixture();
  const verified = { ...current, controllerArtifact: { ...current.controllerArtifact, artifactId: 42, contentDigest: d('b') } };
  const binding = (r: Receipt) => ({ ...subject, pullRequest: 7, request: r.controllerArtifact });
  const settle: Parameters<typeof onExecutorCompletion>[2] = async (bound, r, reason) => {
    await publisher.settleExecution(ctx, bound, r, reason);
  };
  ctx.isLatest = () => Promise.resolve(true);
  await onExecutorCompletion(() => Promise.resolve(verified), () => Promise.resolve(null), settle);
  const green = structuredClone(checks.canonical());
  assert.equal(green[0]?.conclusion, 'success');
  const guestFailure: GuestFailure = {
    executor: { runId: 910, attempt: 1 }, checkRunId: 911,
    diagnostic: { slot: 'integration-postgres-b-publication', step: 'gate', exit: 1, ordinal: 3, name: 'unknown',
      failureType: 'testCodeFailure', pass: 10, fail: 2, skip: 0, tapBytes: 500 },
  };
  const fail = () => Promise.reject(new Error('temporary verification failure'));
  await onExecutorCompletion(fail, () => Promise.resolve({ ...binding(old), guestFailure }), settle);
  assert.deepEqual(checks.canonical(), green);
  assert.deepEqual(checks.writeLog, ['success']);
  const newer = { ...subject, pullRequest: 7, request: { runId: 803, attempt: 1 }, guestFailure };
  await onExecutorCompletion(fail, () => Promise.resolve(newer), settle);
  const denied = decisionOf(checks.canonical()[0]);
  assert.deepEqual(denied.guestFailure, guestFailure);
  assert.equal(denied.reason, 'receipt verification failed');
  assert.deepEqual([denied.request, denied.pullRequest], [newer.request, 7]);
  assert.deepEqual(history(await readOps(ctx)).latestRequest, newer.request);
  await pub(ctx, current);
  assert.deepEqual(checks.writeLog, ['success', 'failure']);
});

void test('#138 F-02 canonical request fences a stale receipt and denial when the ops list lags', async () => {
  const { ctx, checks, old, current, state, transitions } = readyCycleFixture();
  state.events = transitions;
  await pub(ctx, current);
  const green = structuredClone(checks.canonical());
  const hidden = new Set(checks.runs.filter(run => run.name === opsName('develop')).map(run => run.id));
  const list = checks.list.bind(checks);
  checks.list = async (sha, name) => (await list(sha, name)).filter(run => !hidden.has(run.id));
  ctx.isLatest = () => Promise.reject(new Error('canonical already proves this delivery is stale'));
  const bound = { ...subject, request: old.controllerArtifact, pullRequest: 7 };
  for (const r of [old, null]) {
    await publisher.settleExecution(ctx, bound, r, r ? undefined : 'receipt verification failed');
    assert.deepEqual(checks.canonical(), green);
  }
  assert.deepEqual(checks.writeLog, ['success']);
});

void test('#138 F-08 a stale verification denial cannot write before either pending marker', async () => {
  const { ctx, checks, old, current, transitions, state } = readyCycleFixture();
  state.events = transitions;
  const bound = { ...subject, pullRequest: 7, request: old.controllerArtifact };
  assert.equal(await publisher.settleExecution(ctx, bound, null, 'receipt verification failed'), null);
  assert.deepEqual(checks.writeLog, []);
  assert.equal((await pub(ctx, current)).admit, true);
});

void test('#138 F-08 a recorded newer intent fences stale denial before canonical reads or recovery', async () => {
  const { ctx, checks, old, current } = readyCycleFixture();
  await pub(ctx, old);
  const green = structuredClone(checks.canonical());
  const opId = 'a'.repeat(32);
  checks.insert(candidate, { name: opsName('develop'), external_id: `intent:${opId}`, title: 'intent', conclusion: 'neutral',
    summary: JSON.stringify({ ...subject, schemaVersion: 1, type: 'intent', operation: 'pending', opId,
      request: current.controllerArtifact, leaseUntil: ctx.now().toISOString() }) });
  checks.beforeList = name => { assert.notEqual(name, canonicalName('develop'), 'stale delivery touched canonical'); };
  await publisher.settleExecution(ctx, { ...subject, request: old.controllerArtifact, pullRequest: 7 }, null, 'verification failed');
  assert.deepEqual(checks.canonical(), green);
  assert.ok(!(await readOps(ctx)).some(({ op }) => op.type === 'done' && op.reconciled.includes(opId)));
});

void test('#138 F-07 App PATCH lowers the acknowledged ID while every read fails, honoring both rate limit headers', async t => {
  for (const existing of [false, true]) {
    const { ctx, checks, clock } = setup();
    const time = t.mock.method(Date, 'now', () => clock.now.getTime());
    const r = receipt(false);
    if (existing) await markPending(ctx, r.controllerArtifact, 7);
    const waits: number[] = [];
    ctx.jobDeadline = clock.now.getTime() + 120_000;
    ctx.sleep = ms => { waits.push(ms); clock.now = new Date(clock.now.getTime() + ms); return Promise.resolve(); };
    const update = checks.update.bind(checks);
    let ackId = 0;
    let attempts = 0;
    const api = new RestChecks(async (url, init) => {
      assert.equal(url, `${repoApi}/check-runs/${ackId}`);
      assert.equal(init?.method, 'PATCH');
      assert.equal(new Headers(init.headers).get('authorization'), 'Bearer app-write');
      if (++attempts === 1) return new Response(null, { status: 429, headers: {
        'retry-after': '2', 'x-ratelimit-remaining': '90', 'x-ratelimit-reset': String(Date.now() / 1000 + 3600),
      } });
      if (attempts === 2) return new Response(null, { status: 403, headers: {
        'x-ratelimit-remaining': '0', 'x-ratelimit-reset': String(Date.now() / 1000 + 7),
      } });
      if (attempts === 3) throw new TypeError('connection reset');
      if (attempts === 4) return new Response(null, { status: 503 });
      assert.ok(typeof init.body === 'string');
      const body = JSON.parse(init.body) as {
        name: string; external_id: string; conclusion: 'failure'; output: { title: string; summary: string };
      };
      return Response.json(await update(ackId, { ...body, title: body.output.title, summary: body.output.summary }));
    }, 'example/repository', appId, 'job-read', 'app-write');
    checks.afterWrite = run => {
      if (run.conclusion !== 'success') return;
      ackId = run.id;
      const offline = () => Promise.reject(new Error('job read quota exhausted'));
      checks.list = offline;
      checks.get = offline;
      checks.update = api.update.bind(api);
    };
    await assert.rejects(pub(ctx, r), /job read quota exhausted/);
    assert.deepEqual(waits, [2000, 7000, 4000, 8000]);
    assert.deepEqual(checks.canonical().map(run => [run.id, run.conclusion]), [[ackId, 'failure']]);
    assert.deepEqual(decisionOf(checks.canonical()[0]).request, r.controllerArtifact);
    time.mock.restore();
  }
});

void test('#138 F-07 malformed confirmation still fits the denial schema and lowers existing success', async () => {
  const { ctx, checks } = setup();
  const r = receipt(false);
  await pub(ctx, r);
  let reads = 0;
  ctx.fresh = () => ++reads === 2 ? Promise.reject(new Error('bad payload '.repeat(100))) : Promise.resolve();
  await assert.rejects(pub(ctx, r), /Admission moved during publish/);
  assert.deepEqual(checks.writeLog, ['success', 'failure']);
  assert.deepEqual(decisionOf(checks.canonical()[0]).request, r.controllerArtifact);
});

void test('#138 F-07 a mis-bound write acknowledgement cannot redirect the corrective PATCH', async () => {
  const { ctx, checks } = setup();
  const foreign = checks.insert('e'.repeat(40), { name: canonicalName('develop'), external_id: 'canonical',
    title: 'foreign', conclusion: 'success', summary: '{}' });
  const create = checks.create.bind(checks);
  checks.create = async (head, body) => {
    const own = await create(head, body);
    return body.conclusion === 'success' ? foreign : own;
  };
  await assert.rejects(pub(ctx, receipt(false)), /Mis-bound canonical write acknowledgement/);
  const stored = await checks.get(foreign.id);
  assert.deepEqual(stored, foreign);
  assert.equal(checks.runs.find(run => run.head_sha === candidate && run.name === canonicalName('develop'))?.conclusion, 'failure');
});

void test('#138 F-07 loss of final journal acknowledgement also lowers confirmed success', async () => {
  const { ctx, checks } = setup();
  const create = checks.create.bind(checks);
  checks.create = async (head, body) => {
    const run = await create(head, body);
    if (body.title === 'done') throw new Error('done response lost');
    return run;
  };
  await assert.rejects(pub(ctx, receipt(false)), /done response lost/);
  assert.deepEqual(checks.writeLog, ['success', 'failure']);
  assert.equal((await readOps(ctx)).filter(({ op }) => op.type === 'done').length, 1);
});

void test('F05 remainder: invalidateBy reached inside freshness forbids both POST and PATCH success', async () => {
  for (const patch of [false, true]) {
    const { ctx, checks, clock } = setup(new Date(at(22).getTime() - 100));
    await append(ctx, approval());
    if (patch) await markPending(ctx, receipt().controllerArtifact, 7);
    ctx.fresh = () => { clock.now = at(22); return Promise.resolve(); };
    await assert.rejects(pub(ctx, receipt()), /deadline/i);
    assert.equal(successWrites(checks), 0);
  }
});

void test('F07 remainder: confirmation and sweep both reject a superseded approval', async () => {
  const original = approval();
  const replacement = approval({ approvalId: '2'.repeat(32), supersedes: original.approvalId });
  for (const during of [false, true]) {
    const { ctx, checks } = setup();
    await append(ctx, original);
    if (during) {
      checks.afterWrite = run => {
        if (run.conclusion !== 'success') return;
        checks.insert(candidate, { name: ledgerName('develop'), external_id: `approve:${replacement.approvalId}`,
          title: 'approval', conclusion: 'neutral', summary: JSON.stringify(replacement) });
      };
      await assert.rejects(pub(ctx, receipt()), /moved during publish/);
    } else {
      await pub(ctx, receipt());
      await append(ctx, replacement);
      assert.equal(await sweep(ctx, d('active')), 'lowered');
    }
    assert.match(decisionOf(checks.canonical()[0]).reason, /superseded/);
  }
});

function seedIntent(checks: FakeChecks, leaseUntil: Date, bound = subject) {
  const opId = 'd'.repeat(32);
  checks.insert(bound.candidateSha, { name: opsName(bound.target), external_id: `intent:${opId}`, title: 'intent',
    conclusion: 'neutral', summary: JSON.stringify({ schemaVersion: 1, type: 'intent', opId, ...bound,
      operation: 'publish', request: null, leaseUntil: leaseUntil.toISOString() }) });
  return opId;
}

void test('Fable240 F-01 repeated absent and kept sweeps write no journal entries', async () => {
  const { ctx, checks } = setup();
  const absent = { ...ctx, subject: { ...ctx.subject, candidateSha: 'e'.repeat(40) } };
  for (const state of ['success', 'failure', 'queued'] as const) {
    if (state === 'success') await pub(ctx, receipt(false));
    if (state === 'failure') await sweep(ctx, d('new tip'));
    if (state === 'queued') await markPending(ctx, { runId: 801, attempt: 1 }, 7, true);
    const baseline = checks.runs.filter(run => run.name === opsName('develop')).length;
    assert.equal(checks.canonical()[0]?.status, state === 'queued' ? 'queued' : 'completed');
    assert.equal(checks.canonical()[0]?.conclusion, state === 'queued' ? null : state);
    for (let tick = 0; tick < 24; tick++) {
      assert.equal(await sweep(absent, d('active')), 'absent');
      assert.equal(await sweep(ctx, d('active')), 'kept');
    }
    assert.equal(checks.runs.filter(run => run.name === opsName('develop')).length, baseline, state);
  }
});

void test('Fable240 F-01 sweep recovers an unresolved intent even when the canonical success is valid', async () => {
  const { ctx, checks } = setup();
  await pub(ctx, receipt(false));
  const id = checks.canonical()[0]?.id;
  const interrupted = seedIntent(checks, t0);
  await sweep(ctx, d('active'));
  assert.equal(checks.canonical()[0]?.id, id);
  assert.equal(checks.canonical()[0]?.conclusion, 'failure');
  assert.match(decisionOf(checks.canonical()[0]).reason, /interrupted/);
  assert.ok((await readOps(ctx)).some(({ op }) => op.type === 'done' && op.reconciled.includes(interrupted)));
});

void test('#241 sweep keeps a valid canonical check when only the fixture intent is unresolved', async () => {
  const { ctx, checks, clock } = setup();
  const admitted = await pub(ctx, receipt(false));
  const original = structuredClone(checks.canonical()[0]!);
  await assert.rejects(journalDuplicateFixture(ctx, 7, () => Promise.resolve({
    originalId: original.id, originalDigest: hash(JSON.stringify(original)),
    decision: { ...decide(null, [], policy, subject, t0, { pullRequest: 7, denial: 'Owner duplicate fixture' }),
      generation: admitted.generation + 1 },
  }), () => Promise.reject(new Error('fixture interrupted before POST'))), /interrupted before POST/);
  assert.ok((await readOps(ctx)).some(({ op }) => op.type === 'intent' && op.operation === 'duplicate-fixture'));
  clock.now = new Date(t0.getTime() + leaseMs);
  const writes = checks.writes;
  assert.equal(await sweep(ctx, d('active')), 'kept');
  assert.equal(checks.writes, writes);
  assert.deepEqual(checks.canonical(), [original]);
});

void test('F08 remainder: recovery and production sweep retain every intervening generation', async () => {
  const { ctx, checks } = setup();
  await pub(ctx, receipt(false));
  seedIntent(checks, t0);
  await pub(ctx, receipt(false));
  await sweep(ctx, d('new tip'));
  const decisions = history(await readOps(ctx)).decisions;
  assert.deepEqual([...new Set(decisions.map(v => v.generation))], [1, 2, 3, 4]);
  assert.match(decisions.find(v => v.generation === 2)?.reason ?? '', /interrupted/);
  assert.equal(decisions.at(-1)?.admit, false);
});

void test('F09 remainder: ambiguous cleanup leaves an open intent on writer error and waiter timeout', async () => {
  for (const waiting of [false, true]) {
    const { ctx, checks, clock } = setup();
    await pub(ctx, receipt(false));
    if (waiting) {
      seedIntent(checks, new Date(t0.getTime() + leaseMs));
      ctx.jobDeadline = t0.getTime() + 40_000;
    }
    const original = checks.update.bind(checks);
    checks.update = (id, body) => body.conclusion === 'failure'
      ? Promise.reject(new Error('lower offline')) : original(id, body);
    checks.failReadBack = 1;
    await assert.rejects(pub(ctx, { ...receipt(false), verifiedJobs: [{ jobId: 77 }] }));
    const ops = await readOps(ctx);
    const own = ops.filter(v => v.op.type === 'intent').at(-1)?.op.opId;
    assert.ok(own);
    assert.ok(!ops.some(v => v.op.type === 'done' && v.op.opId === own), 'uncertain outcome must remain open');
    assert.equal(checks.canonical()[0]?.conclusion, 'success');
    checks.update = original;
    checks.failReadBack = 0;
    ctx.jobDeadline = Infinity;
    clock.now = new Date(t0.getTime() + leaseMs);
    await pub(ctx, receipt(false));
    assert.ok((await readOps(ctx)).some(v => v.op.type === 'done' && v.op.reconciled.includes(own)));
  }
});

void test('F09 legacy: an existing failed null done still requires recovery', async () => {
  const { ctx, checks } = setup();
  const opId = seedIntent(checks, t0);
  checks.insert(candidate, { name: opsName('develop'), external_id: `done:${opId}`, title: 'done', conclusion: 'neutral',
    summary: JSON.stringify({ schemaVersion: 1, type: 'done', opId, ...subject, decision: null, reconciled: [],
      outcome: 'failed' }) });
  await pub(ctx, receipt(false));
  assert.deepEqual(checks.writeLog, ['failure', 'success']);
});

void test('F10 remainder: slow freshness consumes lease or real hosted job time before success', async () => {
  const wf = readFileSync(new URL('../../.github/workflows/trusted-admission-publish.yml', import.meta.url), 'utf8');
  assert.match(wf, new RegExp(`timeout-minutes: ${jobTimeoutMinutes}\\b`));
  for (const job of [false, true]) {
    const { ctx, checks, clock } = setup();
    if (job) {
      const started = t0.getTime() - jobTimeoutMinutes * 60_000 + 100_000;
      ctx.jobDeadline = await publisherDeadline({ json: path => {
        assert.equal(path, 'actions/runs/7/attempts/2/jobs');
        return Promise.resolve({ total_count: 1, jobs: [{ run_id: 7, name: 'publish',
          status: 'in_progress', started_at: new Date(started).toISOString() }] });
      } }, 7, 2);
      assert.equal(ctx.jobDeadline, t0.getTime() + 100_000);
    }
    ctx.fresh = () => {
      clock.now = new Date(t0.getTime() + (job ? 25_000 : leaseMs));
      return Promise.resolve();
    };
    await assert.rejects(pub(ctx, receipt(false)), /lease expired/);
    assert.equal(successWrites(checks), 0);
  }
});

void test('F10 in-flight: a timed-out POST can land after cleanup and must be recovered', async () => {
  const { ctx, checks } = setup();
  let delayed: CheckWrite | undefined;
  const create = checks.create.bind(checks);
  checks.create = (sha, body) => {
    if (body.conclusion !== 'success') return create(sha, body);
    delayed = body;
    return Promise.reject(new Error('transport timeout'));
  };
  await assert.rejects(pub(ctx, receipt(false)), /outcome unknown/);
  assert.ok(delayed);
  const intent = (await readOps(ctx))[0]?.op;
  assert.ok(intent?.type === 'intent');
  assert.ok(!(await readOps(ctx)).some(v => v.op.type === 'done' && v.op.opId === intent.opId));
  checks.insert(candidate, delayed);
  checks.create = create;
  await assert.rejects(pub(ctx, receipt(false)), /Ambiguous/);
  assert.ok(checks.canonical().every(run => run.conclusion === 'failure'));
});

void test('F11 remainder: GitHub serializes writer jobs and a missing own LIST entry cannot grant', async () => {
  const { ctx, checks } = setup();
  ctx.jobDeadline = t0.getTime() + 60_000;
  const list = checks.list.bind(checks);
  checks.list = async (sha, name) => (await list(sha, name)).filter(run => run.output.title !== 'intent');
  let entered = false;
  await assert.rejects(withLock(ctx, 'publish', null, () => { entered = true; return Promise.resolve(null); }), /Timed out/);
  assert.equal(entered, false);
  assert.equal(checks.canonical()[0]?.conclusion, 'failure');
  const wf = readFileSync(new URL('../../.github/workflows/trusted-admission-publish.yml', import.meta.url), 'utf8');
  assert.match(wf, /\n    concurrency:\n      group: trusted-admission-develop-writer\n      queue: max\n/);
});

void test('F12 remainder: late or duplicate pending preserves completion; reconcile selects the current request', async () => {
  const { ctx, checks } = setup();
  const r = receipt(false);
  await pub(ctx, r);
  for (const runId of [800, 799]) await markPending(ctx, { runId, attempt: 1 }, 7);
  assert.equal(checks.canonical()[0]?.conclusion, 'success');
  assert.equal(checks.canonicalWrites, 1);
  await markPending(ctx, { runId: 801, attempt: 1 }, 7);
  assert.equal(history(await readOps(ctx)).latestExecutor, null);
  await reconcile(ctx, () => Promise.reject(new Error('wrong executor')));
  assert.equal(checks.canonical()[0]?.conclusion, 'failure');
});

void test('F13 remainder: concurrent revocations and approval dispatches append once and link in order', async () => {
  const { ctx, checks, clock } = setup();
  const inputs = { candidate_sha: candidate, pull_request: '7', proposed_digest: d('proposed'), scope: 'full' as const,
    review_ref: approval().reviewRef, ttl_hours: '24' };
  const issue = (id: number) => approve(ctx, evaluation(true), inputs, owner, dispatch({ runId: id }),
    () => Promise.reject(new Error('no executor expected')));
  await Promise.all([issue(7), issue(8)]);
  const beforeReplay = await ledger(ctx);
  clock.now = at(1);
  await issue(7);
  const entries = await ledger(ctx);
  assert.equal(entries.length, 2);
  assert.ok(entries[0]?.type === 'approval' && entries[1]?.type === 'approval');
  assert.equal(entries[1].supersedes, entries[0].approvalId);
  assert.deepEqual(entries, beforeReplay);
  await Promise.all([revoke(ctx, entries[0].approvalId, owner), revoke(ctx, entries[0].approvalId, owner)]);
  assert.equal((await ledger(ctx)).filter(e => e.type === 'revoke').length, 1);
  assert.equal(checks.canonical()[0]?.conclusion, 'failure');
});

void test('F09 acknowledged POST: cleanup reads the accepted ID even while LIST omits it', async () => {
  const { ctx, checks } = setup();
  const list = checks.list.bind(checks);
  checks.list = (sha, name) => name === canonicalName('develop') ? Promise.resolve([]) : list(sha, name);
  checks.failReadBack = 1;
  await assert.rejects(pub(ctx, receipt(false)), /read-back timed out/);
  assert.deepEqual(checks.canonical().map(run => run.conclusion), ['failure']);
});

void test('#153 a GET 404 after a POST or PATCH retries only the written ID', async () => {
  const { checks } = setup();
  const body: CheckWrite = { name: ledgerName('develop'), external_id: 'entry', conclusion: 'neutral',
    title: 'entry', summary: '{}' };
  const run = checks.insert(candidate, body);
  const requests: string[] = [];
  let reads = 0;
  const api = new RestChecks((input, init) => {
    const url = input instanceof Request ? input.url : input.toString();
    requests.push(`${init?.method} ${url}`);
    if (init?.method === 'GET' && (url !== run.url || reads++ % 2 === 0)) {
      return Promise.resolve(new Response(null, { status: 404 }));
    }
    return Promise.resolve(Response.json(run));
  }, 'example/repository', appId, 'read', 'write');
  await api.create(candidate, body);
  await assert.rejects(api.get(run.id + 1), /GitHub App request failed \(404\)/);
  assert.deepEqual(await api.get(run.id), checkRunSchema.parse(run));
  await api.update(run.id, body);
  assert.deepEqual(await api.get(run.id), checkRunSchema.parse(run));
  assert.deepEqual(requests, [`POST ${repoApi}/check-runs`, `GET ${repoApi}/check-runs/${run.id + 1}`,
    `GET ${run.url}`, `GET ${run.url}`, `PATCH ${run.url}`, `GET ${run.url}`, `GET ${run.url}`]);
});

void test('#153 a persistent GET 404 exhausts the short budget without replaying the POST', async t => {
  const { checks } = setup();
  const body: CheckWrite = { name: ledgerName('develop'), external_id: 'entry', conclusion: 'neutral',
    title: 'entry', summary: '{}' };
  const run = checks.insert(candidate, body);
  t.mock.timers.enable({ apis: ['Date', 'setTimeout'], now: t0 });
  t.mock.method(performance, 'now', () => Date.now() - t0.getTime());
  let writes = 0;
  const reads: number[] = [];
  const api = new RestChecks((_url, init) => {
    if (init?.method === 'POST') {
      writes++;
      return Promise.resolve(Response.json(run));
    }
    reads.push(Date.now() - t0.getTime());
    return Promise.resolve(new Response(null, { status: 404 }));
  }, 'example/repository', appId, 'read', 'write');
  await api.create(candidate, body);
  const rejection = assert.rejects(api.get(run.id), /GitHub App request failed \(404\)/);
  for (let step = 0; step < 101; step++) {
    await new Promise<void>(resolve => setImmediate(resolve));
    t.mock.timers.tick(100);
  }
  await rejection;
  assert.equal(writes, 1);
  assert.ok(reads.length > 1);
  assert.ok(reads.every(time => time < 10_000));
});

void test('#154 F-02 an acknowledged GET near the retry deadline can return a slow 200', async t => {
  const { checks } = setup();
  const body: CheckWrite = { name: ledgerName('develop'), external_id: 'entry', conclusion: 'neutral',
    title: 'entry', summary: '{}' };
  const run = checks.insert(candidate, body);
  t.mock.timers.enable({ apis: ['Date', 'setTimeout'], now: t0 });
  t.mock.method(performance, 'now', () => Date.now() - t0.getTime());
  const timeout = t.mock.method(AbortSignal, 'timeout', (ms: number) => {
    const controller = new AbortController();
    setTimeout(() => controller.abort(), ms);
    return controller.signal;
  });
  const api = new RestChecks((_url, init) => {
    if (init?.method === 'PATCH') return Promise.resolve(Response.json(run));
    return new Promise<Response>((resolve, reject) => {
      init?.signal?.addEventListener('abort', () => reject(new Error('aborted')), { once: true });
      setTimeout(() => resolve(Response.json(run)), 9_000);
    });
  }, 'example/repository', appId, 'read', 'write');
  await api.update(run.id, body);
  t.mock.timers.tick(7_800);
  const read = api.get(run.id);
  t.mock.timers.tick(9_000);
  assert.deepEqual(await read, checkRunSchema.parse(run));
  assert.deepEqual(timeout.mock.calls.map(call => call.arguments[0]), [30_000, 30_000]);
});

void test('#153 a lagging canonical LIST still confirms the acknowledged success', async () => {
  const { ctx, checks } = setup();
  const list = checks.list.bind(checks);
  checks.list = (sha, name) => name === canonicalName('develop') ? Promise.resolve([]) : list(sha, name);
  assert.equal((await pub(ctx, receipt(false))).admit, true);
  assert.deepEqual(checks.canonical().map(run => run.conclusion), ['success']);
});

for (const scenario of ['transient', 'persistent', 'overwritten', 'decidedAt overwrite', 'title overwrite', 'expired',
  'recovery lag', 'recovery overwrite', 'recovery persistent'] as const) {
  void test(`#153 canonical PATCH read-back: ${scenario}`, async t => {
    const { ctx, checks } = setup();
    await pub(ctx, receipt(false));
    const [previous] = checks.canonical().map(run => checkRunSchema.parse(run));
    assert.ok(previous);

    t.mock.timers.enable({ apis: ['Date', 'setTimeout'], now: t0 });
    t.mock.method(performance, 'now', () => Date.now() - t0.getTime());
    const reads: number[] = [];
    let patches = 0;
    const api = new RestChecks(async (url, init) => {
      assert.equal(url, previous.url);
      if (init?.method === 'PATCH') {
        patches++;
        assert.ok(typeof init.body === 'string');
        const { output, ...body } = JSON.parse(init.body) as Omit<CheckWrite, 'title' | 'summary'> &
          { output: Pick<CheckWrite, 'title' | 'summary'> };
        return Response.json(await checks.update(previous.id, { ...body, ...output }));
      }
      reads.push(performance.now());
      if (scenario === 'overwritten' || (scenario === 'recovery overwrite' && patches === 1)) {
        const decision = decisionSchema.parse(JSON.parse(previous.output.summary ?? ''));
        const overwrite = { ...previous.output, summary: JSON.stringify({ ...decision, generation: decision.generation + 2 }) };
        if (scenario === 'recovery overwrite') {
          return Response.json(await checks.update(previous.id, {
            name: previous.name, external_id: 'canonical', conclusion: 'success', title: 'Admitted', summary: overwrite.summary,
          }));
        }
        return Response.json({ ...previous, output: overwrite });
      }
      if (scenario === 'decidedAt overwrite' || scenario === 'title overwrite') {
        const written = await checks.get(previous.id);
        const output = scenario === 'decidedAt overwrite'
          ? { ...written.output, summary: JSON.stringify({ ...decisionOf(written), decidedAt: at(1).toISOString() }) }
          : { ...written.output, title: 'Overwritten' };
        return Response.json({ ...written, output });
      }
      if (scenario === 'recovery overwrite') return Response.json(await checks.get(previous.id));
      if ((scenario !== 'transient' && scenario !== 'recovery lag') || reads.length === 1) return Response.json(previous);
      return Response.json(await checks.get(previous.id));
    }, 'example/repository', appId, 'read', 'write');
    ctx.checks = {
      repoApi, list: checks.list.bind(checks), create: checks.create.bind(checks),
      update: api.update.bind(api),
      get: id => {
        if (id !== previous.id) return checks.get(id);
        if (scenario === 'expired') t.mock.timers.tick(8_000);
        return api.get(id);
      },
    };

    const recovery = scenario === 'recovery lag' || scenario === 'recovery overwrite' || scenario === 'recovery persistent';
    let fresh = 0;
    ctx.fresh = () => ++fresh === 2 ? Promise.reject(new Error('protected tip moved')) : Promise.resolve();
    const result = recovery ? pub(ctx, receipt(false)) : scenario === 'transient'
      ? markPending(ctx, { runId: 801, attempt: 1 }, 7) : lower(ctx, 'admission request pending');
    const expectedError = scenario === 'recovery lag' ? /Admission moved during publish: protected tip moved/
      : recovery ? /Lowered check read-back failed/
      : /Canonical check read-back does not match the write/;
    const verified = scenario === 'transient' ? result.then(decision => assert.equal(decision?.admit, false))
      : assert.rejects(result, expectedError);
    // Observe early rejection before advancing the fake clock.
    void verified.catch(() => {});
    for (let step = 0; step < 81; step++) {
      await new Promise<void>(resolve => setImmediate(resolve));
      t.mock.timers.tick(100);
    }
    await verified;
    if (recovery) assert.deepEqual(checks.canonical().map(run => run.conclusion), ['failure']);
    assert.equal(patches, scenario === 'recovery overwrite' ? 2 : 1);
    if (scenario === 'transient') assert.equal(reads.length, 2);
    else if (scenario === 'recovery lag') assert.equal(reads.length, 3);
    else if (scenario === 'recovery overwrite') assert.equal(reads.length, 2);
    else if (scenario === 'persistent' || scenario === 'recovery persistent') {
      assert.ok(reads.length > 1 && (reads.at(-1) ?? 0) >= 7_000);
      assert.ok(reads.every(time => time < 8_000));
    } else assert.equal(reads.length, 1);
  });
}

void test('pubmm F-01 confirmation keeps a valid newer request despite stale LIST', async () => {
  const { ctx, checks } = setup();
  const current = receipt(false);
  const next = { ...current, controllerArtifact: { runId: 801, attempt: 1 } };
  await markPending(ctx, current.controllerArtifact, 7);
  const id = checks.canonical()[0]!.id;
  const get = checks.get.bind(checks);
  const update = checks.update.bind(checks);
  const patches: number[] = [];
  checks.update = (checkId, body) => {
    patches.push(checkId);
    return update(checkId, body);
  };
  const list = checks.list.bind(checks);
  let stale: CheckRun | undefined;
  checks.list = async (sha, name) => name === canonicalName('develop') && stale ? [stale] : list(sha, name);
  let latest = current.controllerArtifact;
  let successor: Decision | undefined;
  ctx.isLatest = request => Promise.resolve(request.runId === latest.runId);
  checks.get = async checkId => {
    const run = await get(checkId);
    if (checkId === id && run.conclusion === 'success' && !successor) {
      stale = run;
      latest = next.controllerArtifact;
      successor = { ...decide(next, [], policy, subject, t0), generation: decisionOf(run).generation + 1 };
      await recordDecision(ctx, await update(id, canonicalBody(successor)), successor);
    }
    return run;
  };

  assert.deepEqual(await pub(ctx, current), successor);
  assert.ok(successor?.admit);
  assert.deepEqual(patches, [id]);
  assert.deepEqual(decisionOf(await get(id)), successor);
  const done = (await readOps(ctx)).at(-1)?.op;
  assert.ok(done?.type === 'done');
  assert.deepEqual(done.decision, successor);
});

void test('pubmm F-02 a newer LIST denial blocks confirmation by a stale GET success', async () => {
  const { ctx, checks } = setup();
  const current = receipt(false);
  await markPending(ctx, current.controllerArtifact, 7);
  const id = checks.canonical()[0]!.id;
  const get = checks.get.bind(checks);
  const list = checks.list.bind(checks);
  const update = checks.update.bind(checks);
  const observations: [string, number][] = [];
  let stale: CheckRun | undefined;
  checks.get = async checkId => {
    const run = await get(checkId);
    if (checkId !== id) return run;
    if (!stale && run.conclusion === 'success') {
      const successor = { ...decisionOf(run), generation: decisionOf(run).generation + 1 };
      stale = await update(id, canonicalBody(successor));
      await recordDecision(ctx, stale, successor);
      const denial = { ...decide(null, [], policy, subject, t0, {
        denial: 'newer denial', request: current.controllerArtifact, pullRequest: 7,
      }), generation: successor.generation + 1 };
      await recordDecision(ctx, await update(id, canonicalBody(denial)), denial);
      observations.push(['GET', successor.generation]);
      return stale;
    }
    if (stale && observations.length === 2) {
      observations.push(['GET', decisionOf(stale).generation]);
      return stale;
    }
    return run;
  };
  checks.list = async (sha, name) => {
    const runs = await list(sha, name);
    if (name === canonicalName('develop') && observations.length === 1) {
      observations.push(['LIST', decisionOf(runs[0]).generation]);
    }
    return runs;
  };

  await assert.rejects(pub(ctx, current), /Canonical check read-back does not match the write/);
  assert.deepEqual(observations, [['GET', 3], ['LIST', 4], ['GET', 3]]);
  const canonical = await get(id);
  assert.equal(canonical.conclusion, 'failure');
  assert.equal(decisionOf(canonical).generation, 5);
  const done = (await readOps(ctx)).at(-1)?.op;
  assert.ok(done?.type === 'done');
  assert.deepEqual(done.decision, decisionOf(canonical));
});

for (const scenario of ['older', 'older until deadline', 'reordered JSON', 'successor deny', 'successor success',
  'missing snapshot', 'snapshot for another ID', 'expired success'] as const) {
  void test(`#153 canonical journal read-back: ${scenario}`, async t => {
    const { ctx, checks } = setup();
    await markPending(ctx, { runId: 799, attempt: 1 }, 7);
    const first = checkRunSchema.parse(checks.canonical()[0]);
    await markPending(ctx, { runId: 800, attempt: 1 }, 7);
    const prior = checkRunSchema.parse(checks.canonical()[0]);
    assert.equal(decisionOf(prior).generation, 2);
    const ownerApproval = scenario === 'expired success'
      ? approval({ issuedAt: at(-24).toISOString(), expiresAt: at(2).toISOString() }) : approval();
    if (scenario === 'expired success' || scenario === 'successor success') await append(ctx, ownerApproval);

    t.mock.timers.enable({ apis: ['Date', 'setTimeout'], now: t0 });
    t.mock.method(performance, 'now', () => Date.now() - t0.getTime());
    const reads: number[] = [];
    const writes: string[] = [];
    let successor: Decision | undefined;
    let acknowledged: Decision | undefined;
    let cleanup = false;
    const api = new RestChecks(async (input, init) => {
      const url = new URL(input instanceof Request ? input.url : input);
      const method = init?.method;
      if (url.pathname.includes('/commits/')) {
        const name = url.searchParams.get('check_name') ?? '';
        if (name === prior.name && acknowledged && scenario === 'older until deadline') cleanup = true;
        const runs = await checks.list(candidate, name);
        return Response.json({ total_count: runs.length, check_runs: runs });
      }
      if (method === 'POST' || method === 'PATCH') {
        assert.ok(typeof init?.body === 'string');
        const { output, ...body } = JSON.parse(init.body) as Omit<CheckWrite, 'title' | 'summary'> &
          { output: Pick<CheckWrite, 'title' | 'summary'> };
        if (body.name === prior.name) writes.push(method);
        const run = method === 'POST' ? await checks.create(candidate, { ...body, ...output }) :
          await checks.update(prior.id, { ...body, ...output });
        if (run.id === prior.id && writes.length === 1) acknowledged = decisionOf(run);
        return Response.json(run);
      }
      const id = Number(url.pathname.split('/').at(-1));
      const run = await checks.get(id);
      if (id !== prior.id || !acknowledged || writes.length !== 1 || cleanup) return Response.json(run);
      reads.push(performance.now());
      if (scenario === 'older until deadline' || (scenario === 'older' && reads.length === 1)) return Response.json(first);
      if (scenario === 'reordered JSON') {
        const reordered = Object.fromEntries(Object.entries(decisionOf(run)).reverse());
        return Response.json({ ...run, output: { ...run.output, summary: JSON.stringify(reordered, null, 2) } });
      }
      if (scenario !== 'older' && !successor) {
        const deny = scenario === 'successor deny';
        const next = deny ? decide(null, [], policy, subject, at(1), { denial: 'newer denial',
          request: { runId: 800, attempt: 1 }, pullRequest: 7 }) : scenario === 'expired success' || scenario === 'successor success'
          ? decide({ ...receipt(), executorArtifact: { runId: 901, attempt: 1 } }, [ownerApproval],
            policy, subject, scenario === 'expired success' ? at(-1) : t0)
          : { ...acknowledged, executor: { runId: 901, attempt: 1 } };
        successor = { ...next, generation: acknowledged.generation + 1 };
        const updated = await checks.update(run.id, { name: run.name, external_id: 'canonical',
          conclusion: deny ? 'failure' : 'success', title: deny ? 'Denied' : 'Admitted', summary: JSON.stringify(successor) });
        if (scenario !== 'missing snapshot') {
          await recordDecision({ ...ctx, checks }, scenario === 'snapshot for another ID'
            ? { ...updated, id: updated.id + 1 } : updated, successor);
        }
        assert.equal(successor.admit, !deny);
        if (scenario === 'expired success') assert.equal(successor.invalidateBy, t0.toISOString());
        return Response.json(updated);
      }
      return Response.json(run);
    }, 'example/repository', appId, 'read', 'write');
    ctx.checks = api;
    const result = scenario === 'older until deadline' || scenario === 'older' || scenario === 'reordered JSON'
      ? markPending(ctx, { runId: 801, attempt: 1 }, 7) : pub(ctx, receipt(false));
    const accepted = scenario === 'older' || scenario === 'reordered JSON' ||
      scenario === 'successor deny' || scenario === 'successor success';
    const verified = accepted ? result.then(decision => {
      assert.deepEqual(decision, successor ?? acknowledged);
    }) : assert.rejects(result, /Canonical check read-back does not match the write/);
    void verified.catch(() => {});
    for (let step = 0; step < 81; step++) {
      await new Promise<void>(resolve => setImmediate(resolve));
      t.mock.timers.tick(100);
    }
    await verified;
    assert.ok(writes.every(method => method === 'PATCH'));
    assert.equal(writes.length, accepted || scenario === 'older until deadline' ? 1 : 2);
    assert.equal(checks.canonical().length, 1);
    if (accepted) {
      assert.deepEqual(decisionOf(checks.canonical()[0]), successor ?? acknowledged);
      const ops = await readOps(ctx);
      assert.ok(ops.some(({ op }) => op.type === 'snapshot' && op.decision.generation === acknowledged?.generation));
      const done = ops.at(-1)?.op;
      assert.ok(done?.type === 'done');
      assert.deepEqual(done.decision, successor ?? acknowledged);
    } else {
      assert.equal(checks.canonical()[0]?.conclusion, 'failure');
    }
    if (scenario === 'older' || scenario === 'older until deadline') {
      assert.ok(reads.length > 1);
      assert.ok(reads.every(time => time < 8_000));
      if (scenario === 'older until deadline') assert.ok((reads.at(-1) ?? 0) >= 7_000);
    }
  });
}

void test('#153 cleanup reuses an acknowledged denial when LIST misses it', async () => {
  const { ctx, checks } = setup();
  const list = checks.list.bind(checks);
  checks.list = (sha, name) => name === canonicalName('develop') ? Promise.resolve([]) : list(sha, name);
  checks.failReadBack = 1;
  await assert.rejects(markPending(ctx, receipt().controllerArtifact, 7), /read-back timed out/);
  assert.deepEqual(checks.canonical().map(run => run.conclusion), ['failure']);
});

void test('#154 F-01 cleanup reuses the patched canonical after read-back exhausts 404 retries', async t => {
  const { ctx, checks } = setup();
  const name = canonicalName('develop');
  const existing = checks.insert(candidate, { name, external_id: 'canonical', conclusion: 'success',
    title: 'Admitted', summary: '{}' });
  t.mock.timers.enable({ apis: ['Date', 'setTimeout'], now: t0 });
  t.mock.method(performance, 'now', () => Date.now() - t0.getTime());
  const list = checks.list.bind(checks);
  const get = checks.get.bind(checks);
  const update = checks.update.bind(checks);
  let patched = false;
  let cleanupListed = false;
  const failedReads: number[] = [];
  const cleanupReads: string[] = [];
  const api = new RestChecks(async (url, init) => {
    if (init?.method === 'PATCH') {
      patched = true;
      return Response.json(await get(existing.id));
    }
    if (!cleanupListed) {
      failedReads.push(performance.now());
      return new Response(null, { status: 404 });
    }
    assert.ok(typeof url === 'string');
    cleanupReads.push(url);
    return Response.json(await get(existing.id));
  }, 'example/repository', appId, 'read', 'write');
  checks.list = (sha, checkName) => {
    if (checkName !== name || !patched) return list(sha, checkName);
    cleanupListed = true;
    return Promise.resolve([]);
  };
  checks.get = id => id === existing.id ? api.get(id) : get(id);
  checks.update = async (id, body) => {
    const written = await update(id, body);
    return id === existing.id ? api.update(id, body) : written;
  };

  const rejection = assert.rejects(markPending(ctx, receipt().controllerArtifact, 7), /GitHub App request failed \(404\)/);
  for (let step = 0; step < 101; step++) {
    await new Promise<void>(resolve => setImmediate(resolve));
    t.mock.timers.tick(100);
  }
  await rejection;
  assert.ok(cleanupListed);
  assert.ok(failedReads.length > 1 && (failedReads.at(-1) ?? 0) >= 7_000);
  assert.deepEqual(checks.canonical().map(run => [run.id, run.conclusion]), [[existing.id, 'failure']]);
  assert.deepEqual(cleanupReads, [existing.url, existing.url]);
});

// Master signals are authenticated as workflow_run producers before routing.
void test('TAS4-F-02 only a develop push, the schedule or a PR merged into master selects sweep targets', () => {
  const closed = (merged: boolean, patch: Record<string, unknown> = {}) => ({ action: 'closed', repository: { id: 819 },
    pull_request: { merged, base: { ref: 'master' }, head: { sha: candidate } }, ...patch });
  assert.deepEqual(publisher.sweepTargets('pull_request_target', closed(true), 819), ['master']);
  assert.deepEqual(publisher.sweepTargets('pull_request_target', closed(false), 819), []);
  assert.deepEqual(publisher.sweepTargets('schedule', { schedule: publisherCron() }, 819), ['develop', 'master']);
  assert.deepEqual(publisher.sweepTargets('push', {}, 819), ['develop', 'master']);
  assert.equal(publisher.sweepTargets('workflow_run', {}, 819), null);
  assert.equal(publisher.sweepTargets('workflow_dispatch', {}, 819), null);
  assert.throws(() => publisher.sweepTargets('pull_request_target', closed(true, { action: 'opened' }), 819));
  assert.throws(() => publisher.sweepTargets('pull_request_target', closed(true, { repository: { id: 1 } }), 819));
  assert.throws(() => publisher.sweepTargets('pull_request_target',
    { ...closed(true), pull_request: { merged: true, base: { ref: 'develop' } } }, 819));
  assert.throws(() => publisher.sweepTargets('pull_request_target',
    { ...closed(true), pull_request: { merged: 'true', base: { ref: 'master' } } }, 819));
});

function publisherCron(): string {
  const workflow = parse(readFileSync(new URL('../../.github/workflows/trusted-admission-publish.yml', import.meta.url), 'utf8')) as
    { on: { schedule: { cron: string }[] } };
  assert.equal(workflow.on.schedule.length, 1);
  return workflow.on.schedule[0]!.cron;
}

function nextSweepTick(cron: string, after: Date): Date {
  const [minutes, hours, ...calendar] = cron.split(/\s+/);
  assert.deepEqual(calendar, ['*', '*', '*']);
  assert.match(minutes ?? '', /^\d{1,2}(,\d{1,2})*$/);
  assert.match(hours ?? '', /^(\*|\d{1,2}|\*\/(?:[1-9]|1\d|2[0-3]))$/);
  const minuteList = minutes!.split(',').map(Number);
  const hourStep = hours!.startsWith('*/') ? Number(hours!.slice(2)) : null;
  const tick = new Date((Math.floor(after.getTime() / 60_000) + 1) * 60_000);
  for (let minute = 0; minute < 24 * 60; minute++, tick.setUTCMinutes(tick.getUTCMinutes() + 1)) {
    const hour = tick.getUTCHours();
    const hourMatches = hourStep === null ? hours === '*' || Number(hours) === hour : hour % hourStep === 0;
    if (minuteList.includes(tick.getUTCMinutes()) && hourMatches) return tick;
  }
  assert.fail(`No tick found for ${cron}`);
}

void test('Fable240 F-02 scheduled publisher runs at :07 every 180 minutes UTC', () => {
  const cron = publisherCron();
  const dayStart = Date.UTC(2026, 10, 22);
  const dayEnd = Date.UTC(2026, 10, 23);
  let tick = nextSweepTick(cron, new Date(dayStart - 1));
  const firstTick = tick;
  const gaps: number[] = [];

  // The last tick of the day is compared with the first tick of the next day.
  while (tick.getTime() < dayEnd) {
    const next = nextSweepTick(cron, tick);
    gaps.push((next.getTime() - tick.getTime()) / 60_000);
    tick = next;
  }
  assert.equal(gaps.length, 8, `Cron ${cron}: ticks per UTC day`);
  assert.deepEqual(gaps, Array<number>(8).fill(180));
  assert.equal(firstTick.toISOString(), '2026-11-22T00:07:00.000Z');
});

async function scheduledExpiry(t: import('node:test').TestContext, deadline = new Date('2026-11-22T14:24:07.000Z'), oldMargin?: number) {
  const cron = publisherCron();
  const checkout = publisherCheckout(t);
  const pinned = loadApprovalPolicy();
  const [approverId] = pinned.ownerIds ?? [];
  assert.ok(approverId);
  const digest = policyDigestAt(checkout.repo, checkout.revision);
  const repositoryId = realController.repository.id;
  const { ctx, checks } = setup(t0, { ...pinned, invalidateMarginMinutes: oldMargin ?? pinned.invalidateMarginMinutes });
  const bound = { ...ctx, subject: { ...ctx.subject, repositoryId } };
  const entry = approval({ repositoryId, approverId, policySha: checkout.revision, policyDigest: digest,
    expiresAt: new Date(deadline.getTime() + (oldMargin ?? pinned.invalidateMarginMinutes) * 60_000).toISOString() });
  await append(bound, entry);
  const verified = receipt(true, { policySha: checkout.revision, baseSha: checkout.revision, mergeBaseSha: checkout.revision,
    policyDigest: digest, targetDigest: digest });
  const admitted = await pub(bound, { ...verified, binding: { ...verified.binding, repositoryId } });
  const canonical = checks.canonical()[0]!;
  assert.equal(canonical.conclusion, 'success');
  assert.equal(admitted.invalidateBy, deadline.toISOString());
  const seed = checks.runs.map(run => checkRunSchema.parse(run));
  const run = (now: Date, runs = seed, failure: Pick<SweepCase, 'noAppKey' | 'failCanonicalReadBack'> = {},
    trigger: Pick<SweepCase, 'eventName' | 'event'> = { eventName: 'schedule', event: { schedule: cron } }) =>
    publisherRun(t, [], {}, { ...trigger, checkout, now, seed: runs,
      master: 'b'.repeat(40), open: { develop: [{ number: verified.binding.pullRequest, head: { sha: candidate } }] }, ...failure });
  const journal = async (runs: CheckRun[]) => {
    const snapshot = new FakeChecks();
    snapshot.runs = runs.map(run => ({ ...run, headSha: run.head_sha }));
    return (await readOps({ ...bound, checks: snapshot })).map(({ op }) => op);
  };
  return { run, journal, canonical, admitted, cron, deadline, tick: nextSweepTick(cron, deadline) };
}

void test('#238 scheduled publisher sweeps the same canonical check within the configured 180 minutes', async t => {
  const { run, journal, canonical, admitted, cron, deadline, tick } = await scheduledExpiry(t);
  const before = run(new Date(deadline.getTime() - 1));
  assert.equal(before.result.status, 0, before.result.stderr);
  assert.equal(before.canonicalWrites.length, 0);
  assert.deepEqual(before.runs.find(check => check.id === canonical.id), checkRunSchema.parse(canonical));

  const expired = run(tick, before.runs);
  assert.equal(expired.result.status, 0, expired.result.stderr);
  const canonicalRuns = expired.runs.filter(check => check.name === canonical.name);
  assert.equal(canonicalRuns.length, 1);
  const [lowered] = canonicalRuns;
  assert.equal(lowered?.id, canonical.id);
  assert.equal(lowered.head_sha, canonical.head_sha);
  assert.equal(lowered.conclusion, 'failure');
  const patch = expired.log.indexOf(`PATCH ${canonical.url}`);
  assert.ok(patch >= 0 && expired.log.lastIndexOf(`GET ${canonical.url}`) > patch);
  const decision = decisionOf(lowered);
  assert.equal(decision.reason, 'approval deadline reached');
  assert.equal(decision.decidedAt, tick.toISOString());
  assert.equal(decision.generation, admitted.generation + 1);
  const ops = await journal(expired.runs);
  const intent = ops.filter(op => op.type === 'intent' && op.operation === 'sweep').at(-1);
  assert.ok(intent);
  const done = ops.find(op => op.type === 'done' && op.opId === intent.opId);
  assert.ok(done?.type === 'done');
  assert.equal(done.outcome, 'written');
  assert.deepEqual(done.decision, decision);

  const repeated = run(nextSweepTick(cron, tick), expired.runs);
  assert.equal(repeated.result.status, 0, repeated.result.stderr);
  assert.equal(repeated.canonicalWrites.length, 0);
  assert.deepEqual(repeated.runs.find(check => check.id === canonical.id), lowered);
  t.diagnostic(`${deadline.toISOString()} → ${tick.toISOString()}, check ${canonical.id} success → failure, generation ${admitted.generation} → ${decision.generation}, sweep done/written`);
  assert.ok(tick.getTime() - deadline.getTime() <= 180 * 60_000, `Next tick for ${cron}: ${tick.toISOString()} exceeds 180 minutes`);
  assert.ok(admitted.approval && tick.getTime() < Date.parse(admitted.approval.expiresAt));
  assert.equal(tick.toISOString(), '2026-11-22T15:07:00.000Z');
});

void test('#401 a deadline just after a scheduled tick still lowers the canonical check before expiry', async t => {
  const deadline = new Date('2026-11-22T00:08:00.000Z');
  const { run, canonical, admitted, tick } = await scheduledExpiry(t, deadline);
  const prior = run(new Date('2026-11-22T00:07:00.000Z'));
  assert.equal(prior.result.status, 0, prior.result.stderr);
  assert.equal(prior.canonicalWrites.length, 0);
  assert.equal(prior.runs.find(check => check.id === canonical.id)?.conclusion, 'success');

  const swept = run(tick, prior.runs);
  assert.equal(swept.result.status, 0, swept.result.stderr);
  const lowered = swept.runs.find(check => check.id === canonical.id);
  assert.equal(lowered?.conclusion, 'failure');
  assert.equal(lowered.head_sha, canonical.head_sha);
  const decision = decisionOf(lowered);
  assert.equal(decision.reason, 'approval deadline reached');
  assert.equal(decision.decidedAt, tick.toISOString());
  assert.ok(admitted.approval);
  assert.ok(Date.parse(decision.decidedAt) < Date.parse(admitted.approval.expiresAt),
    `Canonical check lowered at ${decision.decidedAt}, approval expires at ${admitted.approval.expiresAt}`);
});

function seedSweepDuplicates(checks: FakeChecks, conclusion: 'success' | 'failure' = 'success') {
  const verified = receipt(false);
  const admitted = { ...decide(verified, [], policy, subject, t0), generation: 1 };
  const denied = { ...decide(null, [], policy, subject, t0, {
    pullRequest: verified.binding.pullRequest, denial: 'Owner duplicate fixture',
  }), generation: admitted.generation + 1 };
  const name = canonicalName(subject.target);
  const a = checks.insert(candidate, { name, external_id: 'canonical', conclusion,
    title: 'Admitted', summary: JSON.stringify(admitted) });
  const b = checks.insert(candidate, { name, external_id: 'canonical', conclusion: 'failure',
    title: 'Denied', summary: JSON.stringify(denied) });
  return { a, b };
}

for (const conclusion of ['success', 'failure'] as const) {
  void test(`#256 F-01 sweep lowers duplicate A with ${conclusion} and admit=true beside denied B`, async () => {
    const { ctx, checks, clock } = setup();
    const { a, b } = seedSweepDuplicates(checks, conclusion);
    assert.equal(decisionOf(a).admit, true);
    assert.equal(decisionOf(b).admit, false);

    const cron = publisherCron();
    clock.now = nextSweepTick(cron, t0);
    assert.equal(await sweep(ctx, d('active'), policySha), 'lowered');
    const blocked = checks.canonical();
    assert.deepEqual(blocked.map(run => [run.id, run.status, run.conclusion, decisionOf(run).admit]),
      [[a.id, 'completed', 'failure', false], [b.id, 'completed', 'failure', false]]);
    const writes = checks.writes;
    clock.now = nextSweepTick(cron, clock.now);
    assert.equal(await sweep(ctx, d('active'), policySha), 'kept');
    assert.equal(checks.writes - writes, 0);
  });
}

void test('#256 F-02 sweep lowers duplicates when per-ID GET disagrees with LIST', async t => {
  const { ctx, checks } = setup();
  const { a, b } = seedSweepDuplicates(checks);
  const list = checks.list.bind(checks);
  let staleLists = 0;
  t.mock.method(checks, 'list', async (sha: string, name: string) => {
    const runs = await list(sha, name);
    // LIST shows A as denied during both inspections, then catches up before lowering.
    if (name !== a.name || staleLists >= 2) return runs;
    staleLists++;
    return runs.map(run => run.id === a.id ? { ...run, conclusion: 'failure', output: b.output } : run);
  });

  assert.equal(await sweep(ctx, d('active'), policySha), 'lowered');
  assert.equal(staleLists, 2);
  assert.deepEqual(checks.writeLog, ['failure']);
  assert.deepEqual(checks.canonical().map(run => [run.id, run.conclusion, decisionOf(run).admit]),
    [[a.id, 'failure', false], [b.id, 'failure', false]]);
});

void test('#248 scheduled sweep keeps blocked duplicates without writes and recovers an interrupted intent', async t => {
  const checkout = publisherCheckout(t);
  const cron = publisherCron();
  const pinned = loadApprovalPolicy();
  const { ctx, checks, clock } = setup(t0, pinned);
  const repositoryId = realController.repository.id;
  const bound = { ...ctx, subject: { ...ctx.subject, repositoryId } };
  const digest = policyDigestAt(checkout.repo, checkout.revision);
  const verified = receipt(false, { policySha: checkout.revision, baseSha: checkout.revision,
    mergeBaseSha: checkout.revision, policyDigest: digest, targetDigest: digest, proposedDigest: digest });
  verified.binding.repositoryId = repositoryId;
  const admitted = await pub(bound, verified);
  assert.equal(admitted.admit, true);
  const name = canonicalName('develop');
  const original = checks.canonical()[0]!;
  const duplicate = checks.insert(candidate, { name, external_id: 'canonical', conclusion: 'success',
    title: 'Admitted', summary: JSON.stringify(admitted) });
  const assertBlocked = (runs: CheckRun[]) => {
    const canonical = runs.filter(run => run.name === name);
    assert.deepEqual(canonical.map(run => run.id), [original.id, duplicate.id]);
    for (const run of canonical) {
      assert.equal(run.status, 'completed');
      assert.equal(run.conclusion, 'failure');
      assert.equal(decisionOf(run).admit, false);
    }
  };
  const run = (seed: CheckRun[], now: Date) => publisherRun(t, [], {}, {
    eventName: 'schedule', event: { schedule: cron }, checkout, seed, now, master: 'b'.repeat(40),
    open: { develop: [{ number: verified.binding.pullRequest, head: { sha: candidate } }] },
  });
  const journal = (runs: CheckRun[]) => readOps({ ...bound, checks: new FakeChecks(runs) });
  const journalCounts = (ops: Awaited<ReturnType<typeof readOps>>) => ({
    intent: ops.filter(({ op }) => op.type === 'intent').length,
    done: ops.filter(({ op }) => op.type === 'done').length,
  });

  const firstTick = nextSweepTick(cron, t0);
  const first = run(checks.runs.map(entry => checkRunSchema.parse(entry)), firstTick);
  assert.equal(first.result.status, 0, first.result.stderr);
  assert.match(first.result.stdout, /"result":"lowered"/);
  assertBlocked(first.runs);
  const baseline = await journal(first.runs);
  assert.deepEqual(unresolvedIntents(baseline), []);
  const counts = journalCounts(baseline);
  t.diagnostic(`first tick: checks ${original.id}, ${duplicate.id} completed/failure; ${counts.intent} intents, ${counts.done} done, 0 open`);

  let runs = first.runs;
  let tick = firstTick;
  for (let repeat = 1; repeat <= 3; repeat++) {
    tick = nextSweepTick(cron, tick);
    const repeated = run(runs, tick);
    assert.equal(repeated.result.status, 0, repeated.result.stderr);
    assertBlocked(repeated.runs);
    const ops = await journal(repeated.runs);
    const current = journalCounts(ops);
    t.diagnostic(`repeat ${repeat}: Δintent=${current.intent - counts.intent}, Δdone=${current.done - counts.done}, checkWrites=${repeated.checkWrites}`);
    assert.deepEqual(current, counts, `repeat ${repeat} added journal entries`);
    assert.equal(repeated.checkWrites, 0);
    assert.match(repeated.result.stdout, /"result":"kept"/);
    for (const { url } of [original, duplicate]) assert.ok(repeated.log.includes(`GET ${url}`));
    runs = repeated.runs;
  }

  clock.now = tick;
  const snapshot = new FakeChecks(runs);
  await reconcile({ ...bound, checks: snapshot }, executor => {
    assert.deepEqual(executor, verified.executorArtifact);
    return Promise.resolve(verified);
  });
  const retired = await snapshot.get(original.id);
  assert.equal(retired.name, 'trusted-admission-retired/develop');
  assert.equal(retired.conclusion, 'failure');
  assert.deepEqual(snapshot.canonical().map(entry => entry.id), [duplicate.id]);
  t.diagnostic(`reconcile: retired ${original.id} with failure, canonical ${duplicate.id}`);

  const interrupted = new FakeChecks(first.runs);
  const opId = seedIntent(interrupted, firstTick, bound.subject);
  const recovered = run(interrupted.runs, nextSweepTick(cron, firstTick));
  assert.equal(recovered.result.status, 0, recovered.result.stderr);
  assertBlocked(recovered.runs);
  const recoveredOps = await journal(recovered.runs);
  const done = recoveredOps.map(({ op }) => op).find(op => op.type === 'done' && op.reconciled.includes(opId));
  assert.ok(done?.type === 'done');
  assert.deepEqual(done.reconciled, [opId]);
  assert.deepEqual(unresolvedIntents(recoveredOps), []);
  t.diagnostic(`recovery: done.reconciled=${opId}, both duplicates still blocking`);
});

void test('Fable240 F-01 a failed PR leaves later develop and master sweeps running, then the tick fails', async t => {
  const checkout = publisherCheckout(t);
  const { ctx, checks } = setup();
  const repositoryId = realController.repository.id;
  const digest = policyDigestAt(checkout.repo, checkout.revision);
  for (const target of ['develop', 'master'] as const) {
    const bound = { ...ctx, subject: { ...ctx.subject, repositoryId, target } };
    const { binding, ...rest } = receipt(false, { target, policyDigest: digest, targetDigest: digest, proposedDigest: digest });
    assert.equal((await pub(bound, { ...rest, binding: { ...binding, repositoryId, pullRequest: target === 'develop' ? 7 : 8 } })).admit, true);
  }
  const seed = checks.runs.map(run => checkRunSchema.parse(run));
  const overLimitSha = 'e'.repeat(40);
  const { result, runs } = publisherRun(t, [], {}, {
    eventName: 'schedule', event: { schedule: publisherCron() }, checkout, seed, overLimitSha,
    master: 'b'.repeat(40), open: {
      develop: [{ number: 6, head: { sha: overLimitSha } }, { number: 7, head: { sha: candidate } }],
      master: [{ number: 8, head: { sha: candidate } }],
    },
  });
  const canonical = seed.filter(run => run.external_id === 'canonical');
  assert.equal(canonical.length, 2);
  for (const check of canonical) {
    const lowered = runs.find(run => run.id === check.id);
    assert.equal(lowered?.conclusion, 'failure', check.name);
    assert.equal(decisionOf(lowered).reason, 'protected target tip moved');
  }
  assert.equal(result.status, 1, result.stdout);
  assert.match(result.stderr, /"pullRequest":6/);
  assert.match(result.stderr, /total_count/);
  assert.match(result.stderr, /Sweep failed for 1 PR or target/);
});

void test('#238 scheduled publisher fails without an App key and writes no receipt', async t => {
  const { run, journal, canonical, tick } = await scheduledExpiry(t);
  const { result, runs, checkWrites } = run(tick, undefined, { noAppKey: true });
  assert.equal(checkWrites, 0);
  assert.deepEqual(runs.find(check => check.id === canonical.id), checkRunSchema.parse(canonical));
  assert.ok(!(await journal(runs)).some(op => op.type === 'intent' && op.operation === 'sweep'));
  t.diagnostic(`missing App key: exit ${result.status}, ${checkWrites} writes`);
  assert.equal(result.status, 1, result.stdout);
  assert.match(result.stderr, /Scheduled sweep requires the App key/);
});

void test('#238 scheduled publisher cannot report lowering when canonical read-back fails', async t => {
  const { run, journal, tick } = await scheduledExpiry(t);
  const { result, runs } = run(tick, undefined, { failCanonicalReadBack: true });
  assert.equal(result.status, 1, result.stdout);
  assert.match(result.stderr, /GitHub App request failed \(503\)/);
  assert.doesNotMatch(result.stdout, /"result":"lowered"/);
  const ops = await journal(runs);
  const intent = ops.find(op => op.type === 'intent' && op.operation === 'sweep');
  assert.ok(intent);
  assert.ok(!ops.some(op => op.type === 'done' && op.opId === intent.opId && op.outcome === 'written'));
});

void test('TAS4-F-02 the publisher CLI lowers a master success after a merged PR or the schedule, not after an unmerged close', async t => {
  // A real canonical success for an open master PR, admitted when master was at `admittedBase`.
  const checkout = publisherCheckout(t);
  const admittedBase = 'b'.repeat(40);
  const movedTip = 'f'.repeat(40);
  const name = canonicalName('master');
  const { ctx, checks } = setup();
  const repositoryId = realController.repository.id;
  const masterCtx: Ctx = { ...ctx, subject: { repositoryId, target: 'master', candidateSha: candidate } };
  const digest = policyDigestAt(checkout.repo, checkout.revision);
  const verified = receipt(false, { target: 'master', baseSha: admittedBase, policySha: checkout.revision,
    policyDigest: digest, targetDigest: digest, proposedDigest: digest });
  await pub(masterCtx, { ...verified, binding: { ...verified.binding, repositoryId } });
  const seed: CheckRun[] = checks.runs.map(run => checkRunSchema.parse(run));
  const admitted = seed.filter(run => run.name === name);
  assert.equal(admitted.length, 1);
  assert.equal(admitted[0]?.conclusion, 'success');
  const open = { master: [{ number: 7, head: { sha: candidate } }], develop: [] };
  const closed = (merged: boolean) => ({ action: 'closed', repository: { id: repositoryId },
    pull_request: { number: 9, merged, base: { ref: 'master' }, head: { sha: 'e'.repeat(40) } } });
  const canonical = (runs: CheckRun[]) => runs.filter(run => run.name === name && run.external_id === 'canonical');
  const sweeps = (log: string[]) => log.filter(line => line.startsWith('LIST pulls '));

  const merged = publisherRun(t, [], {}, { eventName: 'pull_request_target', event: closed(true), seed, checkout, master: movedTip, open });
  const why = `${merged.log.join(' | ')} | ${merged.result.stderr}`;
  assert.equal(merged.result.status, 0, why);
  assert.deepEqual(sweeps(merged.log), ['LIST pulls base=master'], why);
  assert.equal(canonical(merged.runs).length, 1, why);
  assert.equal(canonical(merged.runs)[0]?.id, admitted[0]?.id, why);
  assert.equal(canonical(merged.runs)[0]?.conclusion, 'failure', why);
  assert.equal(decisionOf(canonical(merged.runs)[0]).reason, 'protected target tip moved', why);

  // The tip did not move: the same merged event keeps the admitted success.
  const same = publisherRun(t, [], {}, { eventName: 'pull_request_target', event: closed(true), seed, checkout, master: admittedBase, open });
  assert.equal(same.result.status, 0, `${same.log.join(' | ')} | ${same.result.stderr}`);
  assert.equal(same.checkWrites, 0);
  assert.deepEqual(canonical(same.runs), admitted);

  const unmerged = publisherRun(t, [], {}, { eventName: 'pull_request_target', event: closed(false), seed, checkout, master: movedTip, open });
  assert.equal(unmerged.result.status, 0, `${unmerged.log.join(' | ')} | ${unmerged.result.stderr}`);
  assert.deepEqual(sweeps(unmerged.log), []);
  assert.equal(unmerged.checkWrites, 0);
  assert.deepEqual(canonical(unmerged.runs), admitted);
  assert.match(unmerged.result.stdout, /^pull request closed without a merge; no target tip moved:/m);

  const scheduled = publisherRun(t, [], {}, { eventName: 'schedule', event: { schedule: publisherCron() }, seed, checkout, master: movedTip, open });
  assert.equal(scheduled.result.status, 0, `${scheduled.log.join(' | ')} | ${scheduled.result.stderr}`);
  assert.deepEqual(sweeps(scheduled.log), ['LIST pulls base=develop', 'LIST pulls base=master']);
  assert.equal(canonical(scheduled.runs)[0]?.conclusion, 'failure');
  assert.equal(decisionOf(canonical(scheduled.runs)[0]).reason, 'protected target tip moved');

  // A CI completion no longer reaches the writer: the job-level filter drops it, and the CLI refuses it.
  const ci = publisherRun(t, [], { path: '.github/workflows/ci.yml', event: 'push', head_branch: 'master' });
  assert.equal(ci.result.status, 1);
  assert.equal(ci.checkWrites, 0);
  assert.match(ci.result.stderr, /Unsupported workflow_run producer/);
});

function protectedMove(t: import('node:test').TestContext, branch: Subject['target'] = 'develop', policyChange = false) {
  const checkout = publisherCheckout(t);
  const { repo, git } = checkout;
  const write = (path: string, value: string | Buffer) => {
    mkdirSync(join(repo, path, '..'), { recursive: true });
    writeFileSync(join(repo, path), value);
  };
  const commit = (name: string) => {
    git('add', '--all');
    git('commit', '--quiet', '-m', name);
    return git('rev-parse', 'HEAD');
  };
  write('tools/trusted-admission/policy.json', readFileSync(new URL('../../tools/trusted-admission/policy.json', import.meta.url)));
  write('package.json', '{"dependencies":{"yaml":"2.8.1"}}\n');
  write('docs/adr/product.md', 'Product decision.\n');
  write('docs/adr/platform.md', 'Platform decision.\n');
  const docsBase = commit('documentation baseline');
  write('src/version.ts', 'export const version = 2;\n');
  const base = commit('protected base');
  if (branch === 'master') git('checkout', '--quiet', '-b', 'master');
  git('checkout', '--quiet', '-b', 'candidate');
  write('docs/adr/product.md', 'Revised product decision.\n');
  if (policyChange) write('tools/ci-scope.ts', 'export const integrationRequired = true;\n');
  const head = commit('candidate');
  git('update-ref', 'refs/pull/7/head', head);
  git('checkout', '--quiet', branch);
  return { checkout, git, write, commit, docsBase, base, head, repo };
}

for (const movement of ['unrelated docs', 'unrelated docs merge', 'rename PR path', 'touch and revert PR path',
  'shared dependency', 'tracked emit outside PR paths'] as const) {
  void test(`#412 push judges ${movement} from Git history through the publisher CLI`, async t => {
    const { checkout, git, write, commit, repo, docsBase, base, head } = protectedMove(t, 'develop', true);
    const evaluation = inspect(repo, 'develop', base, head, base).evaluation;
    const repositoryId = realController.repository.id;
    const pinned = loadApprovalPolicy();
    const { ctx, checks } = setup(t0, pinned);
    const bound = { ...ctx, subject: { ...ctx.subject, repositoryId, candidateSha: head } };
    const entry = approval({ ...bound.subject, reviewedSha: head, approverId: pinned.ownerIds![0]!,
      scope: evaluation.scope, policySha: base, policyVersion: evaluation.policyVersion,
      policyDigest: evaluation.policyDigest, proposedDigest: evaluation.proposedDigest });
    await append(bound, entry);
    const admitted = await pub(bound, { ...receipt(), binding: { ...evaluation, repositoryId, pullRequest: 7 } });
    assert.equal(admitted.admit, true, admitted.reason);
    assert.equal(admitted.approval?.approvalId, entry.approvalId);
    assert.equal(evaluation.scope, 'full');
    const canonical = checks.canonical()[0]!;
    if (movement === 'unrelated docs merge') git('checkout', '--quiet', '-b', 'docs-update', docsBase);
    if (movement === 'unrelated docs' || movement === 'unrelated docs merge') {
      write('docs/adr/platform.md', 'Revised platform decision.\n');
    }
    if (movement === 'rename PR path') git('mv', 'docs/adr/product.md', 'docs/adr/research.md');
    if (movement === 'touch and revert PR path') write('docs/adr/product.md', 'Conflicting product decision.\n');
    if (movement === 'shared dependency') write('package.json', '{"dependencies":{"yaml":"2.9.1"}}\n');
    if (movement === 'tracked emit outside PR paths') write('dev/dist/note.md', 'Build output notes.\n');
    let tip = commit(movement);
    if (movement === 'unrelated docs merge') {
      git('checkout', '--quiet', 'develop');
      git('merge', '--no-ff', '--no-edit', 'docs-update');
      tip = git('rev-parse', 'HEAD');
    }
    if (movement === 'touch and revert PR path') {
      git('revert', '--no-edit', tip);
      tip = git('rev-parse', 'HEAD');
    }
    const { result, runs, log, checkWrites } = publisherRun(t, [], {}, {
      eventName: 'push', event: {}, now: at(1), seed: checks.runs, gitRemote: repo, master: base,
      checkout: { ...checkout, revision: tip }, open: { develop: [{ number: 7, head: { sha: head } }] },
    });
    assert.equal(result.status, 0, result.stderr);
    const check = runs.find(run => run.id === canonical.id);
    if (movement === 'unrelated docs' || movement === 'unrelated docs merge') {
      assert.equal(check?.conclusion, 'success');
      assert.equal(checkWrites, 0);
      assert.deepEqual(decisionOf(check), admitted);
    } else {
      assert.equal(check?.conclusion, 'failure');
      const patch = log.indexOf(`PATCH ${canonical.url}`);
      assert.ok(patch >= 0 && log.lastIndexOf(`GET ${canonical.url}`) > patch);
      const ops = await readOps({ ...bound, checks: new FakeChecks(runs) });
      assert.ok(ops.some(({ op }) => op.type === 'done' && op.outcome === 'written' &&
        op.decision?.generation === admitted.generation + 1));
    }
  });
}

void test('#412 sweep uses the earlier 240-minute deadline for an existing 120-minute decision', async t => {
  const oldDeadline = new Date('2026-11-22T02:08:00.000Z');
  const { run, canonical, admitted } = await scheduledExpiry(t, oldDeadline, 120);
  const before = run(new Date('2026-11-22T00:07:59.999Z'));
  assert.equal(before.result.status, 0, before.result.stderr);
  assert.equal(before.checkWrites, 0);
  const atDeadline = run(new Date('2026-11-22T00:08:00.000Z'), before.runs);
  assert.equal(atDeadline.result.status, 0, atDeadline.result.stderr);
  const lowered = atDeadline.runs.find(check => check.id === canonical.id);
  assert.equal(lowered?.conclusion, 'failure');
  assert.equal(decisionOf(lowered).generation, admitted.generation + 1);
  assert.equal(decisionOf(lowered).reason, 'approval deadline reached');
});

for (const executorAvailable of [false, true]) {
  void test(`#412 Owner supersede lowers its canonical even ${executorAvailable ? 'when verification fails' : 'without an executor'}`, async t => {
    const { checkout, git, write, commit, base, repo } = protectedMove(t);
    git('checkout', '--quiet', 'candidate');
    write('tools/checks.ts', 'export const expected = 42;\n');
    const head = commit('proposed policy');
    git('update-ref', 'refs/pull/7/head', head);
    git('checkout', '--quiet', 'develop');
    const evaluation = inspect(repo, 'develop', base, head, base).evaluation;
    const repositoryId = realController.repository.id;
    const dispatch = { runId: 901, actorId: 23242146 };
    const { ctx, checks } = setup(t0, loadApprovalPolicy());
    const bound = { ...ctx, subject: { ...ctx.subject, repositoryId, candidateSha: head } };
    const original = approval({ ...bound.subject, reviewedSha: head, scope: evaluation.scope, approverId: dispatch.actorId,
      policySha: base, policyVersion: evaluation.policyVersion, policyDigest: evaluation.policyDigest,
      proposedDigest: evaluation.proposedDigest });
    await append(bound, original);
    const admitted = await pub(bound, { ...receipt(), binding: { ...evaluation, repositoryId, pullRequest: 7 } });
    assert.equal(admitted.admit, true, admitted.reason);
    const canonical = checks.canonical()[0]!;
    if (!executorAvailable) {
      const revoked = publisherRun(t, [], {}, {
        eventName: 'workflow_dispatch', checkout: { ...checkout, revision: base }, seed: checks.runs,
        now: at(1), master: base, open: {},
        event: { sender: { id: dispatch.actorId }, inputs: { operation: 'revoke', target: 'develop',
          candidate_sha: head, approval_id: original.approvalId } },
      }, dispatch);
      assert.equal(revoked.result.status, 0, revoked.result.stderr);
      assert.equal(revoked.runs.find(run => run.id === canonical.id)?.conclusion, 'failure');
      assert.ok(revoked.log.lastIndexOf(`GET ${canonical.url}`) > revoked.log.indexOf(`PATCH ${canonical.url}`));
      const replayChecks = new FakeChecks(revoked.runs);
      const replay = await pub({ ...bound, checks: replayChecks, now: () => at(1) },
        { ...receipt(), binding: { ...evaluation, repositoryId, pullRequest: 7 } });
      assert.equal(replay.admit, false);
      assert.match(replay.reason, /approval revoked/);
      assert.equal(replayChecks.canonical()[0]?.id, canonical.id);
    }
    const seed = checks.runs.filter(run => executorAvailable || run.name !== opsName('develop'));
    const output = publisherRun(t, [], {}, {
      eventName: 'workflow_dispatch', checkout: { ...checkout, revision: base }, gitRemote: repo, seed,
      now: at(1), master: base, open: { develop: [{ number: 7, head: { sha: head } }] },
      event: { sender: { id: dispatch.actorId }, inputs: { operation: 'approve', target: 'develop',
        pull_request: '7', candidate_sha: head, scope: evaluation.scope, proposed_digest: evaluation.proposedDigest,
        review_ref: original.reviewRef, ttl_hours: '24' } },
      reads: { '/actions/runs/900': { status: 404 } },
    }, dispatch);
    assert.equal(output.result.status, executorAvailable ? 1 : 0, output.result.stderr);
    const lowered = output.runs.find(run => run.id === canonical.id);
    assert.equal(lowered?.conclusion, 'failure');
    assert.ok(output.log.lastIndexOf(`GET ${canonical.url}`) > output.log.indexOf(`PATCH ${canonical.url}`));
    const entries = await ledger({ ...bound, checks: new FakeChecks(output.runs) });
    assert.equal(entries.length, 2);
    assert.equal(entries[1]?.type === 'approval' && entries[1].supersedes, original.approvalId);
  });
}

void test('#412 authenticated master push signal wakes the protected publisher for master only', async t => {
  const { checkout, write, commit, repo, base, head } = protectedMove(t, 'master');
  const evaluation = inspect(repo, 'master', base, head, base).evaluation;
  const repositoryId = realController.repository.id;
  const { ctx, checks } = setup();
  const bound = { ...ctx, subject: { repositoryId, candidateSha: head, target: 'master' } } satisfies Ctx;
  assert.equal((await pub(bound, { ...receipt(false), binding: { ...evaluation, repositoryId, pullRequest: 7 } })).admit, true);
  const canonical = checks.runs.find(run => run.name === canonicalName('master'))!;
  write('docs/adr/product.md', 'Master changes the product decision.\n');
  const master = commit('direct master push');
  checkout.git('checkout', '--quiet', 'develop');
  const path = '.github/workflows/trusted-admission-master-signal.yml';
  const run = { ...realController, workflow_id: 42, path, event: 'push', head_branch: 'master',
    head_sha: master, status: 'completed', conclusion: 'success' };
  const signal = (workflow_run: typeof run) => publisherRun(t, [], {}, {
    eventName: 'workflow_run', event: { action: 'completed', workflow_run }, seed: checks.runs,
    gitRemote: repo, checkout: { ...checkout, revision: base }, master,
    open: { master: [{ number: 7, head: { sha: head } }] },
    reads: { '/actions/workflows/trusted-admission-master-signal.yml': { status: 200, body: { id: 42, path, state: 'active' } } },
  });
  const { result, log, runs } = signal(run);
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(log.filter(line => line.startsWith('LIST pulls ')), ['LIST pulls base=master']);
  assert.equal(runs.find(check => check.id === canonical.id)?.conclusion, 'failure');
  assert.ok(log.lastIndexOf(`GET ${canonical.url}`) > log.indexOf(`PATCH ${canonical.url}`));
  for (const foreign of [{ repository: { id: repositoryId + 1 } }, { head_repository: { id: repositoryId + 1 } },
    { event: 'workflow_dispatch' }, { head_branch: 'develop' }, { workflow_id: 43 }]) {
    const rejected = signal({ ...run, ...foreign });
    assert.equal(rejected.result.status, 1);
    assert.equal(rejected.checkWrites, 0);
  }
});

function watchdogStep() {
  const path = new URL('../../.github/workflows/trusted-admission-watchdog.yml', import.meta.url);
  const workflow = parse(readFileSync(path, 'utf8')) as {
    on: { schedule: { cron: string }[] }; jobs: { recover: { steps: { run: string }[] } };
  };
  return { cron: workflow.on.schedule[0]!.cron, script: workflow.jobs.recover.steps[0]!.run };
}

const recoverSweepDispatch = 'workflow run trusted-admission-publish.yml --ref develop -f operation=recover-sweep';

function runWatchdog(now: Date, slot: Date, develop: string, coveredTip?: string) {
  return execFileSync('bash', ['-ec', `
    date() {
      if [[ "$*" == "+%s" ]]; then echo ${now.getTime() / 1000}
      elif [[ "$*" == "-u -d @${slot.getTime() / 1000} +%FT%TZ" ]]; then echo ${slot.toISOString().replace('.000Z', 'Z')}
      else exit 2; fi
    }
    gh() {
      case "$1 $2" in
        "api repos/"*) echo ${develop} ;;
        "run list")
          [[ "$*" == *"--created >=${slot.toISOString().replace('.000Z', 'Z')}"* ]] || exit 3
          if [[ -n "${coveredTip ?? ''}" && ( "$*" == *"--commit ${coveredTip ?? ''} "* || "$*" != *"--commit "* ) ]]; then
            echo 1
          else
            echo 0
          fi ;;
        *) echo "$*" ;;
      esac
    }
    ${watchdogStep().script}
  `], { encoding: 'utf8' }).trim();
}

void test('#412 watchdog recovers the dropped first eligible tick before expiry', async t => {
  const deadline = new Date('2026-11-22T00:08:00.000Z');
  const { run, canonical, admitted, tick: dropped } = await scheduledExpiry(t, deadline);
  const recovery = nextSweepTick(watchdogStep().cron, dropped);
  assert.ok(admitted.approval);
  const expiresAt = Date.parse(admitted.approval.expiresAt);
  assert.equal(dropped.toISOString(), '2026-11-22T03:07:00.000Z');
  assert.equal(new Date(expiresAt).toISOString(), '2026-11-22T04:08:00.000Z');

  const before = run(new Date('2026-11-22T00:07:00.000Z'));
  assert.equal(before.result.status, 0, before.result.stderr);
  assert.equal(before.canonicalWrites.length, 0);
  assert.equal(before.runs.find(check => check.id === canonical.id)?.conclusion, 'success');

  assert.equal(runWatchdog(recovery, dropped, policySha, policySha), '');
  const dispatch = runWatchdog(recovery, dropped, policySha);
  assert.equal(dispatch, recoverSweepDispatch);
  const trigger = { eventName: 'workflow_dispatch', event: { inputs: { operation: dispatch.split('=').at(-1) } } };
  const missingKey = run(recovery, before.runs, { noAppKey: true }, trigger);
  assert.equal(missingKey.result.status, 1);
  assert.match(missingKey.result.stderr, /Recovery sweep requires the App key/);
  const after = run(recovery, before.runs, {}, trigger);
  assert.deepEqual(after.log.filter(line => line.startsWith('LIST pulls ')), ['LIST pulls base=develop', 'LIST pulls base=master']);
  assert.equal(after.result.status, 0, after.result.stderr);
  const lowered = after.runs.find(check => check.id === canonical.id);
  assert.equal(lowered?.conclusion, 'failure');
  const patch = after.log.indexOf(`PATCH ${canonical.url}`);
  assert.ok(patch >= 0 && after.log.lastIndexOf(`GET ${canonical.url}`) > patch);
  const decision = decisionOf(lowered);
  assert.equal(decision.reason, 'approval deadline reached');
  assert.ok(Date.parse(decision.decidedAt) < expiresAt, `Canonical lowered at ${decision.decidedAt}, expiry ${admitted.approval.expiresAt}`);
});

void test('#412 Astra F-01 watchdog recovers a lost develop push after a successful sweep', async t => {
  const { checkout, git, write, commit, repo, base, head } = protectedMove(t);
  const evaluation = inspect(repo, 'develop', base, head, base).evaluation;
  const repositoryId = realController.repository.id;
  const { ctx, checks } = setup();
  const bound = { ...ctx, subject: { ...ctx.subject, repositoryId, candidateSha: head } };
  assert.equal((await pub(bound, { ...receipt(false), binding: { ...evaluation, repositoryId, pullRequest: 7 } })).admit, true);
  const canonical = checks.canonical()[0]!;
  const slot = new Date('2026-11-22T00:07:00.000Z');
  const push = new Date('2026-11-22T00:08:00.000Z');
  const recovery = nextSweepTick(watchdogStep().cron, slot);
  const options = { checkout: { ...checkout, revision: base }, gitRemote: repo, master: base,
    open: { develop: [{ number: 7, head: { sha: head } }] } };
  const before = publisherRun(t, [], {}, { ...options, seed: checks.runs, now: slot,
    eventName: 'schedule', event: { schedule: publisherCron() } });
  assert.equal(before.result.status, 0, before.result.stderr);
  assert.equal(before.runs.find(check => check.id === canonical.id)?.conclusion, 'success');
  write('docs/adr/product.md', 'Develop changes the product decision.\n');
  const tip = commit('relevant push whose event was lost');
  assert.equal(runWatchdog(recovery, slot, tip, base), recoverSweepDispatch);
  assert.equal(recovery.toISOString(), '2026-11-22T00:17:00.000Z');
  assert.ok(recovery.getTime() - push.getTime() < hour);
  assert.ok(nextSweepTick(watchdogStep().cron, recovery).getTime() - recovery.getTime() <= hour);

  git('checkout', '--quiet', '--detach', base);
  const after = publisherRun(t, [], {}, { ...options, seed: before.runs, now: recovery,
    eventName: 'workflow_dispatch', event: { inputs: { operation: 'recover-sweep' } },
    reads: {
      '/branches/develop': { status: 200, body: { protected: true, commit: { sha: tip } } },
      [`/compare/${base}...${tip}`]: { status: 200, body: { status: 'ahead' } },
    },
  });
  assert.equal(after.result.status, 0, after.result.stderr);
  const lowered = after.runs.find(check => check.id === canonical.id);
  assert.equal(lowered?.conclusion, 'failure');
  assert.equal(decisionOf(lowered).generation, decisionOf(canonical).generation + 1);
  const patch = after.log.indexOf(`PATCH ${canonical.url}`);
  assert.ok(patch >= 0 && after.log.lastIndexOf(`GET ${canonical.url}`) > patch);
});

void test('#412 Astra F-02 scope none keeps the canonical across an unrelated source push', async t => {
  const { checkout, write, commit, repo, base, head } = protectedMove(t);
  const { evaluation, changedPaths } = inspect(repo, 'develop', base, head, base);
  assert.equal(evaluation.scope, 'none');
  assert.deepEqual(changedPaths, ['docs/adr/product.md']);
  const repositoryId = realController.repository.id;
  const { ctx, checks } = setup();
  const bound = { ...ctx, subject: { ...ctx.subject, repositoryId, candidateSha: head } };
  const admitted = await pub(bound, { ...receipt(false), verifiedJobs: [],
    binding: { ...evaluation, repositoryId, pullRequest: 7 } });
  assert.equal(admitted.admit, true, admitted.reason);
  const canonical = checks.canonical()[0]!;
  write('src/worker.ts', 'export const workerVersion = 2;\n');
  const tip = commit('unrelated worker push');
  const { result, runs, checkWrites } = publisherRun(t, [], {}, {
    eventName: 'push', event: {}, now: at(1), seed: checks.runs, gitRemote: repo, master: base,
    checkout: { ...checkout, revision: tip }, open: { develop: [{ number: 7, head: { sha: head } }] },
  });
  assert.equal(result.status, 0, result.stderr);
  const check = runs.find(run => run.id === canonical.id);
  assert.equal(check?.conclusion, 'success');
  assert.deepEqual(decisionOf(check), admitted);
  assert.equal(checkWrites, 0);
});

void test('#412 a queued sweep reads the newer protected tip even if its push event was lost', async t => {
  const { checkout, git, write, commit, repo, base, head } = protectedMove(t);
  const evaluation = inspect(repo, 'develop', base, head, base).evaluation;
  const repositoryId = realController.repository.id;
  const { ctx, checks } = setup();
  const bound = { ...ctx, subject: { ...ctx.subject, repositoryId, candidateSha: head } };
  assert.equal((await pub(bound, { ...receipt(false), binding: { ...evaluation, repositoryId, pullRequest: 7 } })).admit, true);
  const canonical = checks.canonical()[0]!;
  write('docs/adr/product.md', 'Develop changes the product decision.\n');
  const tip = commit('relevant push whose event was lost');
  git('checkout', '--quiet', '--detach', base);
  const { result, runs, log } = publisherRun(t, [], {}, {
    eventName: 'schedule', event: { schedule: publisherCron() }, gitRemote: repo, seed: checks.runs,
    checkout: { ...checkout, revision: base }, master: base, open: { develop: [{ number: 7, head: { sha: head } }] },
    reads: {
      '/branches/develop': { status: 200, body: { protected: true, commit: { sha: tip } } },
      [`/compare/${base}...${tip}`]: { status: 200, body: { status: 'ahead' } },
    },
  });
  assert.equal(result.status, 0, result.stderr);
  assert.equal(runs.find(run => run.id === canonical.id)?.conclusion, 'failure');
  assert.ok(log.lastIndexOf(`GET ${canonical.url}`) > log.indexOf(`PATCH ${canonical.url}`));
});
