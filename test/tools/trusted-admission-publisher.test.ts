import assert from 'node:assert/strict';
import { generateKeyPairSync, verify } from 'node:crypto';
import { chmodSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { appJwt, installationToken, RestChecks } from '../../tools/trusted-admission/app.ts';
import type { ChecksApi, CheckWrite } from '../../tools/trusted-admission/app.ts';
import { hash } from '../../tools/trusted-admission/contract.ts';
import { requireProtectedPolicy, requireUnchangedPolicy } from '../../tools/trusted-admission/control.ts';
import type { Evaluation } from '../../tools/trusted-admission/contract.ts';
import {
  approvalPolicySchema, canonicalName, checkApproval, decide, decisionSchema, hour, ledgerName,
} from '../../tools/trusted-admission/ledger.ts';
import type { Approval, ApprovalPolicy, CheckRun, Decision, Receipt, Subject } from '../../tools/trusted-admission/ledger.ts';
import {
  append, appChecks, approvalFor, ledger, loadApprovalPolicy, lower, ownerDispatch, publish, revocationFor, revoke, sweep,
} from '../../tools/trusted-admission/publisher.ts';
import type { Ctx, Dispatch } from '../../tools/trusted-admission/publisher.ts';
import { onExecutorCompletion } from '../../tools/trusted-admission/publisher.ts';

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
  executorArtifact: { runId: 900, attempt: 1 },
  verifiedJobs: [1, 2, 3, 4, 5, 6].map(jobId => ({ jobId })),
});
const approval = (overrides: Partial<Approval> = {}): Approval => ({
  schemaVersion: 1, type: 'approval', approvalId: 'f'.repeat(32), ...subject, kind: 'ci-policy', scope: 'full',
  policySha, policyVersion: 1, policyDigest: d('active'), proposedDigest: d('proposed'), approvalPolicyVersion: 1,
  approverEpoch: 1, approverId: owner, reviewRef: 'https://github.com/example/repository/pull/7', reviewedSha: candidate,
  issuedAt: t0.toISOString(), expiresAt: at(24).toISOString(), ...overrides,
});

class FakeChecks implements ChecksApi {
  readonly repoApi = repoApi;
  runs: (CheckRun & { headSha: string })[] = [];
  writes = 0;
  afterWrite: ((run: CheckRun) => void) | undefined;
  corruptReadBack = false;
  staleReadBack: string | undefined;
  private next = 1000;

  insert(sha: string, body: CheckWrite, app = appId): CheckRun {
    const run = {
      id: this.next++, name: body.name, head_sha: sha, headSha: sha, external_id: body.external_id, status: 'completed',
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
    return Promise.resolve(this.runs.filter(run => run.headSha === sha && run.name === name).map(run => structuredClone(run)));
  }

  get(id: number): Promise<CheckRun> {
    const run = this.runs.find(entry => entry.id === id);
    if (!run) return Promise.reject(new Error('404'));
    const copy = structuredClone(run);
    if (this.corruptReadBack) copy.conclusion = copy.conclusion === 'success' ? 'failure' : 'success';
    if (this.staleReadBack !== undefined) copy.output.summary = this.staleReadBack;
    return Promise.resolve(copy);
  }

  create(sha: string, body: CheckWrite): Promise<CheckRun> {
    this.writes++;
    const run = this.insert(sha, body);
    this.afterWrite?.(run);
    return Promise.resolve(run);
  }

  update(id: number, body: CheckWrite): Promise<CheckRun> {
    this.writes++;
    const run = this.runs.find(entry => entry.id === id);
    if (!run) return Promise.reject(new Error('404'));
    Object.assign(run, { name: body.name, external_id: body.external_id, conclusion: body.conclusion,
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
  const ctx: Ctx = { checks, policy: { ...policy, ...overrides }, subject, now: () => clock.now };
  return { checks, clock, ctx };
}

function decisionOf(run: CheckRun | undefined): Decision {
  return decisionSchema.parse(JSON.parse(run?.output.summary ?? ''));
}

void test('S3 approval policy pins App 5861007, caps TTL at 7 days and keeps Owner IDs unset until provisioned', () => {
  const pinned = loadApprovalPolicy();
  assert.equal(pinned.appId, appId);
  assert.equal(pinned.maxTtlHours, 168);
  assert.equal(pinned.ownerIds, null);
  assert.throws(() => approvalPolicySchema.parse({ ...pinned, maxTtlHours: 169 }));
  assert.throws(() => ownerDispatch(dispatch(), pinned), /Owner IDs are not pinned/);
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
  const first = await publish(ctx, receipt());
  assert.equal(first.admit, true);
  assert.equal(first.generation, 1);
  const [canonical] = checks.canonical();
  assert.equal(canonical?.conclusion, 'success');
  assert.equal(canonical?.external_id, 'canonical');
  const writes = checks.writes;
  const again = await publish(ctx, receipt());
  assert.equal(checks.writes, writes, 'duplicate delivery writes nothing');
  assert.equal(again.generation, 1);
  assert.equal(checks.canonical().length, 1);
  // A read-back that still shows the previous generation (lost or reordered write) is rejected.
  checks.staleReadBack = checks.canonical()[0]?.output.summary ?? '';
  await assert.rejects(publish(ctx, receipt(false)), /read-back/);
  checks.staleReadBack = undefined;
  checks.corruptReadBack = true;
  await assert.rejects(publish(ctx, { ...receipt(false), verifiedJobs: [{ jobId: 9 }] }), /read-back/);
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
  const decision = await publish(ctx, receipt());
  assert.equal(decision.admit, false, 'forged approval does not admit');
  assert.equal(decision.generation, 1, 'forged canonical is not our generation');
  assert.equal(checks.canonical().length, 1);

  const other = setup();
  other.checks.insert(candidate, { name: ledgerName('develop'), external_id: `approve:${'f'.repeat(32)}`,
    conclusion: 'neutral', title: 'approval', summary: JSON.stringify(approval({ candidateSha: 'e'.repeat(40) })) });
  await assert.rejects(publish(other.ctx, receipt()), /mis-bound/);
  assert.equal(other.checks.canonical()[0]?.conclusion, 'failure');
});

void test('S3 A2 revoke lowers the same check ID immediately; a late completion cannot re-raise it (A3)', async () => {
  const { checks, ctx } = setup();
  await append(ctx, approval());
  await publish(ctx, receipt());
  const [before] = checks.canonical();
  await revoke(ctx, 'f'.repeat(32), owner);
  const [after] = checks.canonical();
  assert.equal(after?.id, before?.id);
  assert.equal(after?.conclusion, 'failure');
  assert.equal(decisionOf(after).generation, 2);
  assert.equal(decisionOf(after).reason, 'approval revoked');
  const late = await publish(ctx, receipt());
  assert.equal(late.admit, false);
  assert.equal(late.reason, 'policy change: approval revoked');
  assert.equal(checks.canonical()[0]?.conclusion, 'failure');
});

void test('S3 A3 an epoch bump or new protected policy denies a late completion on the same SHA', async () => {
  const { checks, ctx } = setup(t0, { approverEpoch: 2 });
  await append(ctx, approval());
  assert.equal((await publish(ctx, receipt())).reason, 'policy change: approver epoch changed');
  const moved = setup();
  await append(moved.ctx, approval());
  const decision = await publish(moved.ctx, receipt(true, { policyDigest: d('new'), targetDigest: d('new') }));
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
  await assert.rejects(publish(ctx, receipt()), /moved during publish/);
  assert.equal(checks.canonical()[0]?.conclusion, 'failure');
  assert.match(decisionOf(checks.canonical()[0]).reason, /approval revoked/);
});

void test('S3 two canonical checks or a malformed one are lowered and need reconciliation', async () => {
  const { checks, ctx } = setup();
  const body = (generation: number) => ({ name: canonicalName('develop'), external_id: 'canonical', conclusion: 'success',
    title: 'Admitted', summary: JSON.stringify({ ...decide(receipt(false), [], policy, subject, t0), generation }) }) as const;
  checks.insert(candidate, body(1));
  checks.insert(candidate, body(1));
  await assert.rejects(publish(ctx, receipt(false)), /Ambiguous/);
  assert.deepEqual(checks.canonical().map(run => run.conclusion), ['failure', 'failure']);
  const malformed = setup();
  malformed.checks.insert(candidate, { ...body(1), summary: '{"admit":true}' });
  await assert.rejects(publish(malformed.ctx, receipt(false)), /Ambiguous/);
  assert.equal(malformed.checks.canonical()[0]?.conclusion, 'failure');
});

void test('S3 expiry and policy invalidator lowers before the deadline and keeps live decisions', async () => {
  const { checks, clock, ctx } = setup();
  assert.equal(await sweep(ctx, d('active')), 'absent');
  await append(ctx, approval());
  await publish(ctx, receipt());
  clock.now = at(21.9);
  assert.equal(await sweep(ctx, d('active')), 'kept');
  assert.equal(await sweep({ ...ctx, policy: { ...policy, version: 2 } }, d('active')), 'lowered',
    'producer and consumer must use the same approval policy version');
  assert.equal(decisionOf(checks.canonical()[0]).reason, 'approval policy version changed');
  await publish(ctx, receipt());
  assert.equal(checks.canonical()[0]?.conclusion, 'success');
  assert.equal(await sweep(ctx, d('new protected policy')), 'lowered');
  const fresh = setup();
  await append(fresh.ctx, approval());
  await publish(fresh.ctx, receipt());
  fresh.clock.now = at(22); // 24 h expiry minus the 120 min margin
  assert.equal(await sweep(fresh.ctx, d('active')), 'lowered');
  assert.equal(fresh.checks.canonical()[0]?.conclusion, 'failure');
  assert.equal(await sweep(fresh.ctx, d('active')), 'kept', 'already denied');
  const plain = setup();
  await publish(plain.ctx, receipt(false));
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
  const made = approvalFor(evaluation(true), inputs, policy, subject, owner, dispatch(), t0);
  assert.equal(made.expiresAt, at(24).toISOString());
  assert.equal(made.approvalId, approvalFor(evaluation(true), inputs, policy, subject, owner, dispatch(), at(1)).approvalId);
  assert.equal(checkApproval(made, [made], evaluation(true), policy, subject, 'ci-policy', t0).valid, true);
  assert.throws(() => approvalFor(evaluation(true), { ...inputs, candidate_sha: 'e'.repeat(40) }, policy, subject, owner,
    dispatch(), t0), /SHA/);
  assert.throws(() => approvalFor(evaluation(true), { ...inputs, scope: 'v2' }, policy, subject, owner, dispatch(), t0), /scope/);
  assert.throws(() => approvalFor(evaluation(true), { ...inputs, proposed_digest: d('x') }, policy, subject, owner,
    dispatch(), t0), /digest/);
  assert.throws(() => approvalFor(evaluation(true), { ...inputs, ttl_hours: '169' }, policy, subject, owner,
    dispatch(), t0), /TTL/);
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
  const good = { token: 'ghs_throwaway', permissions: { checks: 'write', metadata: 'read' }, repositories: [{ id: 819 }] };
  assert.equal(await installationToken(respond(good), appId, pem, 'example/repository', 819, t0), 'ghs_throwaway');
  assert.deepEqual(calls[1], { url: 'https://api.github.com/app/installations/184311075/access_tokens',
    body: { repository_ids: [819], permissions: { checks: 'write' } } });
  await assert.rejects(installationToken(respond(good, 1), appId, pem, 'example/repository', 819, t0));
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
  // No schedule until the App key exists (shadow cron would only burn hosted minutes).
  assert.deepEqual(triggers.match(/^  [a-z_]+:/gm), ['  workflow_run:', '  workflow_dispatch:']);
  assert.match(text, /\npermissions:\n  contents: read\n  actions: read\n  checks: read\n  pull-requests: read\njobs:/);
  assert.doesNotMatch(text, /:\s+write\b|actions\/cache|\bcache:/);
  assert.deepEqual(text.match(/^ +ref:.*$/gm), ['          ref: ${{ github.workflow_sha }}']);
  assert.match(text, /if: github\.ref == 'refs\/heads\/develop'/);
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
  const settle = (sha: string, r: Receipt | null, denial?: string) => {
    settled.push([sha, r, denial]);
    return Promise.resolve();
  };
  const fail = () => Promise.reject(new Error('unverifiable'));
  assert.equal(await onExecutorCompletion(fail, () => Promise.resolve(null), settle), 'nothing');
  assert.deepEqual(settled, []);
  assert.equal(await onExecutorCompletion(fail, () => Promise.resolve(subject), settle), 'denied');
  assert.deepEqual(settled, [[candidate, null, 'receipt verification failed']]);
  assert.equal(await onExecutorCompletion(() => Promise.resolve(receipt()), () => Promise.resolve(null), settle), 'settled');
  let subjectRead = false;
  await assert.rejects(onExecutorCompletion(() => Promise.resolve(receipt()), () => {
    subjectRead = true;
    return Promise.resolve(subject);
  }, () => Promise.reject(new Error('Canonical check read-back does not match the write'))), /read-back/);
  assert.equal(subjectRead, false, 'a publish failure is not re-labelled as a verification failure');
});

void test('S3 the App key never reaches Git or unzip child processes of the publisher', t => {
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
  assert.match(github, /execFileSync\('unzip', args, \{[^}]*env: \{ PATH: process\.env\.PATH \}/);
});
