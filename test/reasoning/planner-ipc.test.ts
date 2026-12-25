import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { test } from 'node:test';
import { listenPlannerAdapter } from '../../deploy/g5/host/g5-planner-adapter.ts';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import { productionPlannerRoute } from '../../src/entry/production-planning.ts';
import type { PlannerResult } from '../../src/entry/production-planning.ts';
import { planningGrantBindings } from '../../src/persistence/telegram-planning-claim.ts';
import { telegramIntakeRouteId } from '../../src/persistence/telegram-intake.ts';
import type { ClaimedDispatchOutcome } from '../../src/persistence/telegram-planning-trusted.ts';
import { buildClaimedTurn } from '../../src/persistence/telegram-planning-turns.ts';
import type { ClaimedTurn } from '../../src/persistence/telegram-planning-turns.ts';
import { createPlannerDispatchClient } from '../../src/reasoning/planner-ipc-client.ts';
import { lost } from '../../src/reasoning/receipt.ts';
import { gogo } from '../contracts/fixtures.ts';
import { brokerFixtureCertificates } from '../integration/broker-ipc-fixture.ts';
import { planningTestClaims, planningTestKey } from '../fixtures/telegram-planning-manifest.ts';

// tgp1b-adapter.md over a real mTLS Unix socket. The adapter's dispatcher here is a fake standing in for the 0118
// compare-and-set (exactly one caller per start wins); the database side is the PG-A case's job.
const environmentId = 'tg-production';
const route = { routeId: telegramIntakeRouteId(environmentId, gogo, '1001', '-2001'), scope: gogo, botId: '1001', chatId: '-2001',
  ownerUserId: '4001', repository: 'GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2-sandbox', baseRef: 'main', allowedPaths: ['src', 'test'] };
const claims = planningTestClaims({ environmentId, scope: gogo, route, signerKeyId: planningTestKey().signerKeyId });
const attemptId = 'tgp-attempt-' + '1'.repeat(64);
const pins = planningGrantBindings.map((name, index) => ({ binding: name,
  grantId: name === 'publish' ? 'tgp-publish-' + '3'.repeat(64) : 'tgp-grant-' + String(index).repeat(64),
  revision: 1 as const, revokeEpoch: 0 as const, resourceKind: name === 'publish' ? 'plan' as const : 'tool' as const,
  resourceId: name === 'publish' ? 'tgp-plan-' + '2'.repeat(64) : 'reasoning-launcher-openrouter',
  capabilityDigest: String(index).repeat(64), expiresAt: '2026-12-25T00:30:00.000Z' }));
const receipt = { attemptId, planId: 'tgp-plan-' + '2'.repeat(64), planRevision: 1 as const,
  grant: { grantId: 'tgp-publish-' + '3'.repeat(64), revision: 1 as const, revokeEpoch: 0 as const }, grants: pins,
  grantSetDigest: canonicalDigest(pins), manifestRevision: 1, manifestDigest: 'e'.repeat(64), routeId: route.routeId,
  requestRevision: 1, requestDigest: 'd'.repeat(64), scopeEpoch: 1, membershipEpoch: 1,
  issuedAt: '2026-12-25T00:00:00.000Z', expiresAt: '2026-12-25T00:30:00.000Z' };
const files = claims.repositories[0]!.snapshotPaths.map((path, index) => {
  const digest = sha256(`file-${index}`);
  return { path, digest, evidence: { scope: gogo, brain: claims.providerGrantPolicy.brainId,
    ref: { evidenceId: `tgp-file-${index}`, revision: 1, digest } } };
});
const facts = { goalId: 'tg-' + 'a'.repeat(64), createCursor: { lineage: '00000000-0000-4000-8000-000000000001', sequence: 1,
  token: 'c'.repeat(64) }, snapshot: { repositoryId: claims.repositories[0]!.repositoryId, commit: 'f'.repeat(40),
  files: files.map(({ path, digest }) => ({ path, digest })) }, files,
input: { scope: gogo, brain: 'telegram-intake', ref: { evidenceId: 'tg-' + 'a'.repeat(64), revision: 1, digest: '9'.repeat(64) } } };
const turn: ClaimedTurn = buildClaimedTurn({ receipt, claims, facts, slot: 'synthesis', route: productionPlannerRoute });
const leaseId = 'tgp-lease-' + '7'.repeat(64);
const adapterUri = 'urn:gogo:broker';
const workerUri = 'urn:gogo:worker';

async function harness(t: { after: (fn: () => unknown) => void }, onPost?: () => Promise<void>) {
  const directory = mkdtempSync(join(tmpdir(), 'planner-ipc-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const certs = brokerFixtureCertificates(directory);
  const path = join(directory, 'rpc.sock');
  let posts = 0;
  let dispatched = false;
  const binds: string[] = [];
  const answer: PlannerResult = { ok: true, receipt: { ...lost, providerRequestId: 'gen-1' }, proposal: { candidate: {} }, billedMicros: 50_000 };
  // Fake adapter dispatcher: the CAS lets exactly one request through, the POST counts, and the bind happens before
  // the answer, whether or not the worker is still connected.
  const dispatcher = { dispatch: async (claimed: ClaimedTurn, lease: string, prompt: string): Promise<ClaimedDispatchOutcome> => {
    assert.equal(claimed.turnId, turn.turnId);
    assert.equal(prompt, 'Plan this objective');
    if (dispatched || lease !== leaseId) return { kind: 'refused' };
    dispatched = true;
    posts += 1;
    await onPost?.();
    binds.push(answer.receipt.providerRequestId!);
    return { kind: 'answered', result: answer };
  } };
  const server = await listenPlannerAdapter({ ...certs.trust, ...certs.broker, workerUri, path }, dispatcher);
  t.after(() => server.close());
  const client = createPlannerDispatchClient({ ...certs.trust, ...certs.worker, adapterUri, path });
  return { certs, path, client, counts: () => ({ posts, binds: binds.length }) };
}

void test('#574 planner adapter IPC: two concurrent dispatches and a replay make exactly one provider call', { timeout: 20_000 }, async t => {
  const { client, counts } = await harness(t);
  const signal = () => AbortSignal.timeout(5_000);
  const both = await Promise.all([client(turn, leaseId, 'Plan this objective', signal()), client(turn, leaseId, 'Plan this objective', signal())]);
  assert.deepEqual(both.map(outcome => outcome.kind).sort(), ['answered', 'refused']);
  assert.deepEqual(await client(turn, leaseId, 'Plan this objective', signal()), { kind: 'refused' });
  assert.deepEqual(counts(), { posts: 1, binds: 1 });
});

void test('#574 planner adapter IPC: a lost answer (the worker hung up) still binds, and the worker is told nothing', { timeout: 20_000 }, async t => {
  let release!: () => void;
  const posted = new Promise<void>(resolve => { release = resolve; });
  let reached!: () => void;
  const inPost = new Promise<void>(resolve => { reached = resolve; });
  const { client, counts } = await harness(t, async () => { reached(); await posted; });
  const hangUp = new AbortController();
  const call = client(turn, leaseId, 'Plan this objective', hangUp.signal);
  await inPost;
  hangUp.abort();
  await assert.rejects(call);
  release();
  await new Promise(resolve => setTimeout(resolve, 100));
  assert.deepEqual(counts(), { posts: 1, binds: 1 });
  // A replay after the lost answer never sends again.
  assert.deepEqual(await client(turn, leaseId, 'Plan this objective', AbortSignal.timeout(5_000)), { kind: 'refused' });
  assert.deepEqual(counts(), { posts: 1, binds: 1 });
});

void test('#574 planner adapter IPC: wrong peer identities and a missing pin are refused before any dispatch', { timeout: 20_000 }, async t => {
  const { certs, path, counts } = await harness(t);
  const signal = () => AbortSignal.timeout(5_000);
  await assert.rejects(createPlannerDispatchClient(null)(turn, leaseId, 'Plan this objective', signal()), /claimed_planning_adapter_denied/u);
  // The worker refuses an adapter with another identity; the adapter refuses a worker certificate with another URI.
  await assert.rejects(createPlannerDispatchClient({ ...certs.trust, ...certs.worker, adapterUri: 'urn:gogo:other', path })(
    turn, leaseId, 'Plan this objective', signal()), /claimed_planning_adapter_denied/u);
  await assert.rejects(createPlannerDispatchClient({ ...certs.trust, ...certs.wrongSan, adapterUri, path })(
    turn, leaseId, 'Plan this objective', signal()));
  // A request that is not a claimed turn is denied by the adapter.
  await assert.rejects(createPlannerDispatchClient({ ...certs.trust, ...certs.worker, adapterUri, path })(
    { ...turn, turnId: 'tgp-turn-x' }, leaseId, 'Plan this objective', signal()), /claimed_planning_adapter_denied/u);
  assert.deepEqual(counts(), { posts: 0, binds: 0 });
});
