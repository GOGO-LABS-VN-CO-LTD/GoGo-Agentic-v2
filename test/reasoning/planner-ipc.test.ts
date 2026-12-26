import { getEventListeners } from 'node:events';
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
import { EvidenceRefSchema } from '../../src/contracts/scope.ts';
import { gogo } from '../contracts/fixtures.ts';
import { fakeOpenRouter } from '../fixtures/fake-openrouter.ts';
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

// tgp1b-3c.md Q2 at the adapter's own dispatcher, over a fake database: a reply carrying no provider request ID binds
// nothing and parks (the worker seals no observation); a reply with an ID binds before the answer goes back.
void test('#574 planner adapter: a reply without a provider request ID parks and binds nothing', async () => {
  const { ClaimedPlannerDispatch, claimedDispatchCorrelation } = await import('../../src/persistence/telegram-planning-trusted.ts');
  const statements: string[] = [];
  const pool = { end: () => Promise.resolve(), connect: () => Promise.resolve({ release: () => undefined,
    query: (statement: string) => {
      statements.push(statement.replace(/\s+/gu, ' ').trim().slice(0, 60));
      if (statement.includes('dispatch_claimed_turn')) {
        return Promise.resolve({ rows: [{ dispatched: { turnId: turn.turnId, invocation: turn.invocation, leaseId, remainingMs: 60_000 } }], rowCount: 1 });
      }
      if (statement.includes('record_telegram_planning_provider_request')) return Promise.resolve({ rows: [{ ok: true }], rowCount: 1 });
      return Promise.resolve({ rows: [], rowCount: 0 });
    } }) };
  let posts = 0;
  const reply = (providerRequestId: string | null): PlannerResult => ({ ok: true, receipt: { ...lost, providerRequestId }, proposal: {},
    billedMicros: 0 });
  const noId = new ClaimedPlannerDispatch(pool, environmentId, () => { posts += 1; return Promise.resolve(reply(null)); });
  assert.deepEqual(await noId.dispatch(turn, leaseId, 'Plan this objective'), { kind: 'parked' });
  assert.equal(posts, 1);
  assert.equal(statements.some(statement => statement.includes('record_telegram_planning_provider_request')), false);
  const withId = new ClaimedPlannerDispatch(pool, environmentId, () => { posts += 1; return Promise.resolve(reply('gen-1')); });
  assert.equal((await withId.dispatch(turn, leaseId, 'Plan this objective')).kind, 'answered');
  assert.equal(statements.filter(statement => statement.includes('record_telegram_planning_provider_request')).length, 1);
  // The correlation key is the invocation and lease of this dispatch, the same digest the 0120 definer derives.
  assert.equal(claimedDispatchCorrelation(turn.invocation.invocationId, leaseId),
    'tgp-correlation-' + canonicalDigest(['tgp-dispatch-correlation-v1', turn.invocation.invocationId, leaseId]));
  const { readFileSync } = await import('node:fs');
  assert.match(readFileSync(new URL('../../migrations/0120_telegram_planning_lost_request.sql', import.meta.url), 'utf8'),
    /'tgp-correlation-' \|\| v2\.g5_canonical_digest\(jsonb_build_array\('tgp-dispatch-correlation-v1', invocation, lease\)\)/u);
});

void test('#574 planner adapter IPC wire carries the parked outcome', async () => {
  const { PlannerDispatchReply } = await import('../../src/reasoning/planner-ipc-wire.ts');
  assert.deepEqual(PlannerDispatchReply.parse({ kind: 'parked' }), { kind: 'parked' });
});

// tgp1b-3c-review Q3/Q6 over a fake OpenRouter HTTP boundary (not a stubbed port): the completion POST records the
// `session_id` the production adapter sent; the Analytics lookup and the generation readback answer only from what was
// recorded, so the correlation the verifier recovers is the one production code derived.
function recordingPool() {
  const binds: unknown[][] = [];
  const pool = { end: () => Promise.resolve(), connect: () => Promise.resolve({ release: () => undefined,
    query: (statement: string, values: unknown[] = []) => {
      if (statement.includes('dispatch_claimed_turn')) {
        return Promise.resolve({ rows: [{ dispatched: { turnId: turn.turnId, invocation: turn.invocation, leaseId, remainingMs: 60_000 } }], rowCount: 1 });
      }
      if (statement.includes('record_telegram_planning_provider_request')) { binds.push(values); return Promise.resolve({ rows: [{ ok: true }], rowCount: 1 }); }
      return Promise.resolve({ rows: [], rowCount: 0 });
    } }) };
  return { pool, binds };
}

void test('#574 the adapter sends the CAS correlation as session_id and the verifier recovers exactly that generation', async () => {
  const { ClaimedPlannerDispatch, claimedDispatchCorrelation } = await import('../../src/persistence/telegram-planning-trusted.ts');
  const { openRouterCorrelationReadback, openRouterGenerationReadback } = await import('../../deploy/g5/host/g5-planner-verifier.ts');
  const { openRouterTurn } = await import('../../src/reasoning/api-turn.ts');
  const { verifiedPlannerTurn } = await import('../../src/entry/production-planning.ts');
  const provider = fakeOpenRouter({ drop: true });
  const { pool, binds } = recordingPool();
  const planner = verifiedPlannerTurn(openRouterTurn('planner-key', provider.fetcher), productionPlannerRoute, 300_000);
  // The POST reached the provider; its response was lost: nothing to bind, parked.
  assert.deepEqual(await new ClaimedPlannerDispatch(pool, environmentId, planner).dispatch(turn, leaseId, 'Plan this objective'), { kind: 'parked' });
  assert.deepEqual(binds, []);
  const correlation = claimedDispatchCorrelation(turn.invocation.invocationId, leaseId);
  assert.deepEqual(provider.sessions, [correlation]);
  const now = () => Date.parse('2026-12-25T00:20:00.000Z');
  const startedAt = '2026-12-25T00:05:00.000Z';
  const credentials = { managementKey: 'management-key', readKey: 'read-key', plannerKeyHash: 'planner-key-hash', fetcher: provider.fetcher, now };
  const recover = openRouterCorrelationReadback(credentials);
  const found = await recover({ correlation, startedAt }, AbortSignal.timeout(5_000));
  assert.equal(found.kind, 'unique');
  assert.equal(found.kind === 'unique' && found.providerRequestId, 'gen-fake-1');
  assert.ok(found.kind === 'unique' && EvidenceRefSchema.safeParse(found.evidence).success);
  // The lookup ran on the management key, the candidate readback on the read key, never on the planner key.
  assert.ok(provider.calls.some(call => call.startsWith('POST /api/v1/analytics/query Bearer management-key')));
  assert.ok(provider.calls.some(call => call.startsWith('GET /api/v1/generation Bearer read-key')));
  assert.deepEqual((await recover({ correlation: correlation.replace(/.$/u, 'x'), startedAt }, AbortSignal.timeout(5_000))).kind, 'none');
  // Everything it cannot vouch for keeps the hold.
  const variant = async (label: string, mutate: (state: ReturnType<typeof fakeOpenRouter>['state']) => void, at = startedAt) => {
    const probe = fakeOpenRouter();
    probe.generations.set('gen-fake-1', { ...provider.generations.get('gen-fake-1')! });
    mutate(probe.state);
    return [label, (await openRouterCorrelationReadback({ ...credentials, fetcher: probe.fetcher })({ correlation, startedAt: at },
      AbortSignal.timeout(5_000))).kind];
  };
  assert.deepEqual(await Promise.all([
    variant('baseline', () => undefined),
    variant('meta without session_id', state => { state.dimensions = ['generation_id', 'api_key_id']; }),
    variant('truncated', state => { state.truncated = true; }),
    variant('query refused', state => { state.queryStatus = 500; }),
    variant('row of another key', state => { state.rowKey = 'other-key-hash'; }),
    variant('readback of another session', state => { state.sessionOverride = 'tgp-correlation-other'; }),
    variant('window past 30 days', () => undefined, '2026-11-01T00:00:00.000Z'),
  ]), [['baseline', 'unique'], ['meta without session_id', 'incomplete'], ['truncated', 'incomplete'], ['query refused', 'incomplete'],
    ['row of another key', 'incomplete'], ['readback of another session', 'incomplete'], ['window past 30 days', 'incomplete']]);
  // A second generation in the same session: ambiguous, nothing binds.
  await planner('Plan this objective', AbortSignal.timeout(5_000), { sessionId: correlation });
  assert.equal((await recover({ correlation, startedAt }, AbortSignal.timeout(5_000))).kind, 'ambiguous');
  // The generation readback: terminal with its billing evidence; an unknown ID is missing.
  const generation = openRouterGenerationReadback('read-key', provider.fetcher);
  const read = await generation('gen-fake-1', AbortSignal.timeout(5_000));
  assert.equal(read.kind, 'terminal');
  assert.ok(read.kind === 'terminal' && read.receipt.providerRequestId === 'gen-fake-1' && read.billedUsd === 0.0123);
  assert.deepEqual(read.kind === 'terminal' && [read.billing?.billingPeriod, read.billing?.sessionId, read.billing?.evidence.evidenceId],
    ['2026-12', correlation, 'gen-fake-1']);
  assert.deepEqual(await generation('gen-fake-404', AbortSignal.timeout(5_000)), { kind: 'missing' });
  assert.deepEqual(await openRouterGenerationReadback('management-key', provider.fetcher)('gen-fake-1', AbortSignal.timeout(5_000)), { kind: 'pending' });
});

void test('#574 session_id is sent only when set; a non-2xx reply keeps a validated generation ID and parks after binding it', async () => {
  const { ClaimedPlannerDispatch } = await import('../../src/persistence/telegram-planning-trusted.ts');
  const { openRouterTurn } = await import('../../src/reasoning/api-turn.ts');
  const { verifiedPlannerTurn } = await import('../../src/entry/production-planning.ts');
  const plain = fakeOpenRouter();
  const result = await verifiedPlannerTurn(openRouterTurn('planner-key', plain.fetcher), productionPlannerRoute, 300_000)('Plan', AbortSignal.timeout(5_000));
  assert.ok(result.ok);
  assert.deepEqual(plain.sessions, [undefined]);
  const rejected = fakeOpenRouter({ status: 502, rejectedBody: { id: 'gen-rejected-1', error: { message: 'upstream' } } });
  const withId = recordingPool();
  assert.deepEqual(await new ClaimedPlannerDispatch(withId.pool, environmentId,
    verifiedPlannerTurn(openRouterTurn('planner-key', rejected.fetcher), productionPlannerRoute, 300_000)).dispatch(turn, leaseId, 'Plan'), { kind: 'parked' });
  assert.deepEqual(withId.binds.map(values => values[2]), ['gen-rejected-1']);
  for (const body of [{ error: { message: 'no id' } }, { id: 'not-a-generation; drop' }, { id: null }]) {
    const none = recordingPool();
    assert.deepEqual(await new ClaimedPlannerDispatch(none.pool, environmentId, verifiedPlannerTurn(openRouterTurn('planner-key',
      fakeOpenRouter({ status: 500, rejectedBody: body }).fetcher), productionPlannerRoute, 300_000)).dispatch(turn, leaseId, 'Plan'), { kind: 'parked' });
    assert.deepEqual(none.binds, [], JSON.stringify(body));
  }
});

void test('#574 reconciler poll: each hold alert reaches the sink once, a failed delivery is retried, recovery and the queue run', async () => {
  const { ClaimedReconcilePoll, usdDecimal } = await import('../../src/persistence/telegram-planning-trusted.ts');
  const { startPlannerVerifier } = await import('../../deploy/g5/host/g5-planner-verifier.ts');
  const alert = (n: number) => ({ alertId: String(n).repeat(64), turnId: `tgp-turn-${n}`, invocationId: `inv-${n}`, leaseId: `lease-${n}`,
    billingAccountId: 'account-1', microsHeld: 425_984, startedAt: '2026-12-25T00:00:00.000Z', raisedAt: '2026-12-25T00:01:00.000Z', ageMs: 60_000 });
  let held = [alert(1), alert(2)];
  let pending = [...held];
  const work: string[] = [];
  const reconciler = {
    holdAlerts: () => Promise.resolve(held),
    pendingAlerts: () => Promise.resolve(pending),
    acknowledge: (_scope: unknown, item: { alertId: string }) => {
      pending = pending.filter(a => a.alertId !== item.alertId);
      return Promise.resolve();
    },
    recoverHeld: (_s: unknown, a: { turnId: string }) => { work.push('recover ' + a.turnId); return Promise.reject(new Error('claimed_planning_correlation_unrecovered')); },
    queue: () => Promise.resolve([{ step: 'adjust' as const, turnId: 'tgp-turn-9', invocationId: 'inv-9', leaseId: 'lease-9', providerRequestId: 'gen-9',
      launcherManifestId: 'reasoning-launcher-openrouter', startedAt: '2026-12-25T00:00:00.000Z' }]),
    closeFromReadback: () => Promise.resolve('held' as const),
    adjustFromReadback: () => { work.push('adjust'); return Promise.resolve(null); },
  };
  const sent: string[] = [];
  let failFirst = true;
  const sink = (a: { turnId: string; alertId: string }) => {
    if (a.turnId === 'tgp-turn-1' && failFirst) { failFirst = false; return Promise.resolve(alert(2).alertId); }
    sent.push(a.turnId);
    return Promise.resolve(a.alertId);
  };
  const events: string[] = [];
  const readbacks = { correlation: () => Promise.resolve({ kind: 'none' as const }), generation: () => Promise.resolve({ kind: 'missing' as const }) };
  const poll = new ClaimedReconcilePoll(reconciler, [gogo], sink, readbacks, event => events.push(event.code));
  await poll.tick();
  assert.deepEqual(sent, ['tgp-turn-2']);
  await poll.tick();
  await poll.tick();
  assert.deepEqual(sent, ['tgp-turn-2', 'tgp-turn-1']);
  assert.ok(events.includes('claimed_hold_alert_undelivered'));
  assert.equal(work.filter(entry => entry === 'recover tgp-turn-1').length, 3);
  assert.equal(work.filter(entry => entry === 'adjust').length, 3);
  // A later lease on the same turn has its own alert ID.
  held = [];
  await poll.tick();
  held = [{ ...alert(2), leaseId: 'lease-3', alertId: alert(3).alertId }];
  pending = [...held];
  await poll.tick();
  assert.deepEqual(sent, ['tgp-turn-2', 'tgp-turn-1', 'tgp-turn-2']);
  assert.throws(() => new ClaimedReconcilePoll(reconciler, [], sink, readbacks, () => undefined), /claimed_reconciler_scopes_required/u);
  await assert.rejects(startPlannerVerifier({ pool: recordingPool().pool, environmentId, scopes: [gogo], providers: {}, forbiddenKeyPaths: [],
    intervalMs: 1_000, signal: AbortSignal.timeout(1_000), report: () => undefined }), /telegram_planner_alert_recipient_required/u);
  assert.deepEqual([usdDecimal(0.0123), usdDecimal(5), usdDecimal(100), usdDecimal(0), usdDecimal(1e-7)], ['0.0123', '5', '100', '0', '0.0000001']);
});

void test('#574 poll releases the abort listener after each elapsed interval', async () => {
  const { pollClaimedReconciliation } = await import('../../src/persistence/telegram-planning-trusted.ts');
  const controller = new AbortController();
  const listeners: number[] = [];
  await pollClaimedReconciliation({ tick: () => {
    listeners.push(getEventListeners(controller.signal, 'abort').length);
    if (listeners.length === 4) controller.abort();
    return Promise.resolve();
  } }, 1, controller.signal, event => assert.fail(event.code));
  assert.deepEqual(listeners, [0, 0, 0, 0]);
});
