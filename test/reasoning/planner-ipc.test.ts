import { getEventListeners } from 'node:events';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { test } from 'node:test';
import { listenPlannerAdapter } from '../../deploy/g5/host/g5-planner-adapter.ts';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import { productionCriticRoute as CLI_CRITIC_ROUTE, productionPlannerRoute } from '../../src/entry/production-planning.ts';
import type { PlannerResult } from '../../src/entry/production-planning.ts';
import { planningGrantBindings } from '../../src/persistence/telegram-planning-claim.ts';
import { telegramIntakeRouteId } from '../../src/persistence/telegram-intake.ts';
import type { ClaimedDispatchOutcome } from '../../src/persistence/telegram-planning-trusted.ts';
import { buildClaimedTurn } from '../../src/persistence/telegram-planning-turns.ts';
import type { ClaimedTurn } from '../../src/persistence/telegram-planning-turns.ts';
import { createPlannerDispatchClient } from '../../src/reasoning/planner-ipc-client.ts';
import { lost } from '../../src/reasoning/receipt.ts';
import { DomainDenial, EvidenceRefSchema } from '../../src/contracts/scope.ts';
import { gogo } from '../contracts/fixtures.ts';
import { critiqueObservationTestRing, testCritiqueObservationOpener, testCritiqueObservationSealer } from '../fixtures/critique-observation-double.ts';
import { testCritiqueObservationKey, testSealedBoxCodec } from '../fixtures/sealed-box-test-codec.ts';
import { critiqueObservationPublicKey, sealedBoxCritiqueObservationOpener, sealedBoxCritiqueObservationSealer }
  from '../../src/planning/critique-observation-box.ts';
import type { TelegramProductionConfig } from '../../src/entry/telegram-production-config.ts';
import { fakeOpenRouter } from '../fixtures/fake-openrouter.ts';
import { brokerFixtureCertificates } from '../integration/broker-ipc-fixture.ts';
import { planningTestClaims, planningTestKey, planningTestTurnContext } from '../fixtures/telegram-planning-manifest.ts';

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
const turn: ClaimedTurn = buildClaimedTurn({ receipt, claims, facts, slot: 'synthesis', route: productionPlannerRoute,
  context: planningTestTurnContext() });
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
      if (statement.includes('claimed_turn_prompt_binding')) {
        return Promise.resolve({ rows: [{ bound: { turnDigest: canonicalDigest(turn), context: turn.context } }], rowCount: 1 });
      }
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

// tgp1b-intake-design.md §1 at the adapter: the stored turn's bound context is read in the compare-and-set transaction.
// Another prompt, a stored turn with another digest or context, or no stored context refuses before the CAS: no
// dispatch, no provider POST.
void test('#574 planner adapter: only the prompt the stored turn binds reaches the CAS and the provider', async () => {
  const { ClaimedPlannerDispatch } = await import('../../src/persistence/telegram-planning-trusted.ts');
  const run = async (bound: unknown, prompt: string) => {
    const statements: string[] = [];
    let posts = 0;
    const pool = { end: () => Promise.resolve(), connect: () => Promise.resolve({ release: () => undefined,
      query: (statement: string) => {
        statements.push(statement);
        if (statement.includes('claimed_turn_prompt_binding')) return Promise.resolve({ rows: [{ bound }], rowCount: 1 });
        if (statement.includes('dispatch_claimed_turn')) {
          return Promise.resolve({ rows: [{ dispatched: { turnId: turn.turnId, invocation: turn.invocation, leaseId, remainingMs: 60_000 } }], rowCount: 1 });
        }
        return Promise.resolve({ rows: [{ ok: true }], rowCount: 1 });
      } }) };
    const outcome = await new ClaimedPlannerDispatch(pool, environmentId, () => {
      posts += 1;
      return Promise.resolve({ ok: true, receipt: { ...lost, providerRequestId: 'gen-1' }, proposal: {}, billedMicros: 0 } as PlannerResult);
    }).dispatch(turn, leaseId, prompt);
    return { outcome, posts, cas: statements.some(statement => statement.includes('dispatch_claimed_turn')) };
  };
  const stored = { turnDigest: canonicalDigest(turn), context: turn.context };
  assert.deepEqual(await run(stored, 'Plan this objective, then spend'), { outcome: { kind: 'refused' }, posts: 0, cas: false });
  assert.deepEqual(await run({ ...stored, turnDigest: 'e'.repeat(64) }, 'Plan this objective'), { outcome: { kind: 'refused' }, posts: 0, cas: false });
  assert.deepEqual(await run({ ...stored, context: { ...turn.context!, manifestDigest: 'e'.repeat(64) } }, 'Plan this objective'),
    { outcome: { kind: 'refused' }, posts: 0, cas: false });
  assert.deepEqual(await run(null, 'Plan this objective'), { outcome: { kind: 'refused' }, posts: 0, cas: false });
  assert.deepEqual(await run(stored, 'Plan this objective'), { outcome: { kind: 'answered', result: { ok: true,
    receipt: { ...lost, providerRequestId: 'gen-1' }, proposal: {}, billedMicros: 0 } }, posts: 1, cas: true });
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
      if (statement.includes('claimed_turn_prompt_binding')) {
        return Promise.resolve({ rows: [{ bound: { turnDigest: canonicalDigest(turn), context: turn.context } }], rowCount: 1 });
      }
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
    verifiedPlannerTurn(openRouterTurn('planner-key', rejected.fetcher), productionPlannerRoute, 300_000)).dispatch(turn, leaseId, 'Plan this objective'), { kind: 'parked' });
  assert.deepEqual(withId.binds.map(values => values[2]), ['gen-rejected-1']);
  for (const body of [{ error: { message: 'no id' } }, { id: 'not-a-generation; drop' }, { id: null }]) {
    const none = recordingPool();
    assert.deepEqual(await new ClaimedPlannerDispatch(none.pool, environmentId, verifiedPlannerTurn(openRouterTurn('planner-key',
      fakeOpenRouter({ status: 500, rejectedBody: body }).fetcher), productionPlannerRoute, 300_000)).dispatch(turn, leaseId, 'Plan this objective'), { kind: 'parked' });
    assert.deepEqual(none.binds, [], JSON.stringify(body));
  }
});

void test('#574 reconciler poll: each hold alert reaches the sink once, a failed delivery is retried, recovery and the queue run', async () => {
  const { ClaimedReconcilePoll, usdDecimal } = await import('../../src/persistence/telegram-planning-trusted.ts');
  const { startPlannerVerifier } = await import('../../deploy/g5/host/g5-planner-verifier.ts');
  const alert = (n: number, route: 'api' | 'claude_cli' = 'api') => ({ alertId: String(n).repeat(64), turnId: `tgp-turn-${n}`,
    invocationId: `inv-${n}`, leaseId: `lease-${n}`, route, billingAccountId: 'account-1', microsHeld: 425_984, startedAt: '2026-12-25T00:00:00.000Z', raisedAt: '2026-12-25T00:01:00.000Z', ageMs: 60_000 });
  // F-04: a held CLI start (alert 4) is alerted but never looked up on OpenRouter.
  let held = [alert(1), alert(2), alert(4, 'claude_cli')];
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
    queue: () => Promise.resolve([{ route: 'api' as const, step: 'adjust' as const, turnId: 'tgp-turn-9', invocationId: 'inv-9', leaseId: 'lease-9',
      providerRequestId: 'gen-9', launcherManifestId: 'reasoning-launcher-openrouter', startedAt: '2026-12-25T00:00:00.000Z' },
    { route: 'claude_cli' as const, step: 'stop' as const, turnId: 'tgp-turn-8', invocationId: 'inv-8', leaseId: 'lease-8',
      proofId: 'tgp-proof-8', sessionId: '00000000-0000-4000-8000-000000000008', startedAt: '2026-12-25T00:00:00.000Z' }]),
    closeCliSession: (_s: unknown, row: { proofId: string }) => { work.push('close-cli ' + row.proofId); return Promise.resolve('reconciled' as const); },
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
  assert.deepEqual(sent, ['tgp-turn-2', 'tgp-turn-4']);
  assert.deepEqual(work.filter(entry => entry.startsWith('recover')), ['recover tgp-turn-1', 'recover tgp-turn-2']);
  assert.deepEqual(work.filter(entry => entry.startsWith('close-cli')), ['close-cli tgp-proof-8']);
  await poll.tick();
  await poll.tick();
  assert.deepEqual(sent, ['tgp-turn-2', 'tgp-turn-4', 'tgp-turn-1']);
  assert.ok(events.includes('claimed_hold_alert_undelivered'));
  assert.equal(work.filter(entry => entry === 'recover tgp-turn-1').length, 3);
  assert.equal(work.filter(entry => entry === 'adjust').length, 3);
  // A later lease on the same turn has its own alert ID.
  held = [];
  await poll.tick();
  held = [{ ...alert(2), leaseId: 'lease-3', alertId: alert(3).alertId }];
  pending = [...held];
  await poll.tick();
  assert.deepEqual(sent, ['tgp-turn-2', 'tgp-turn-4', 'tgp-turn-1', 'tgp-turn-2']);
  assert.throws(() => new ClaimedReconcilePoll(reconciler, [], sink, readbacks, () => undefined), /claimed_reconciler_scopes_required/u);
  await assert.rejects(startPlannerVerifier({ pool: recordingPool().pool, environmentId, scopes: [gogo], providers: {}, forbiddenKeyPaths: [],
    intervalMs: 1_000, signal: AbortSignal.timeout(1_000), report: () => undefined, receiptPin: {} as never }), /telegram_planner_alert_recipient_required/u);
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

// tgp1b-3c.md Q1 at the launcher supervisor's own dispatcher, over a stateful fake database standing in for 0124: the
// first CAS per start binds its session; the launch commits once and never after a recorded end; the receipt needs the
// launched bound session; the end is per session (same proof replays, another conflicts). Each provisioned call is one
// transaction, as in PostgreSQL: a failure inside it (an injected failure included) rolls back every write it made
// (Astra slice-3 review F-01), so the receipt and the end commit together or not at all.
type CliDb = { bound?: string; launched: boolean; proof?: { proofId: string; session: string; evidence: string };
  receipt?: { session: string; envelope: string; settlement: string; sealed?: string }; fail: Set<string>; calls: string[] };
function cliDbPool(critic: ClaimedTurn, db: CliDb) {
  const answer = (row: Record<string, unknown>) => Promise.resolve({ rows: [row], rowCount: 1 });
  const fail = (fn: string) => { if (db.fail.delete(fn)) throw new Error(`${fn}_db_down`); };
  const state = () => ({ bound: db.bound, launched: db.launched, proof: db.proof, receipt: db.receipt });
  let begun: ReturnType<typeof state> | undefined;
  return { end: () => Promise.resolve(), connect: () => Promise.resolve({ release: () => undefined,
    query: (statement: string, args: unknown[] = []) => {
      if (/^BEGIN\b/u.test(statement)) { begun = state(); return Promise.resolve({ rows: [], rowCount: 0 }); }
      if (statement === 'COMMIT') { begun = undefined; return Promise.resolve({ rows: [], rowCount: 0 }); }
      if (statement === 'ROLLBACK') {
        if (begun) Object.assign(db, begun);
        begun = undefined;
        return Promise.resolve({ rows: [], rowCount: 0 });
      }
      for (const fn of ['dispatch_claimed_cli_turn', 'record_telegram_planning_cli_launch', 'record_telegram_planning_cli_observation',
        'record_telegram_planning_session_end', 'open_claimed_cli_sessions']) {
        if (!statement.includes(fn)) continue;
        db.calls.push(fn);
        fail(fn);
        if (fn === 'dispatch_claimed_cli_turn') {
          if (db.bound !== undefined || args[2] !== critic.tool.manifestId) return answer({ dispatched: null });
          db.bound = String(args[3]);
          return answer({ dispatched: { turnId: critic.turnId, invocation: critic.invocation, leaseId, remainingMs: 60_000, sessionId: db.bound } });
        }
        if (fn === 'record_telegram_planning_cli_launch') {
          const ok = args[1] === db.bound && !db.launched && !db.proof;
          if (ok) db.launched = true;
          return answer({ ok });
        }
        if (fn === 'record_telegram_planning_cli_observation') {
          // 0133: the sealed envelope and the receipt in one call; the receipt binds the envelope's digest.
          const sealed = JSON.parse(String(args[2])) as { digest: string };
          if (args[1] !== db.bound || !db.launched) return answer({ ok: false });
          if (db.receipt && db.receipt.envelope === sealed.digest) {
            assert.deepEqual(JSON.parse(String(args[3])), JSON.parse(db.receipt.settlement));
            assert.equal(String(args[2]), db.receipt.sealed);
          }
          db.receipt ??= { session: String(args[1]), envelope: sealed.digest, settlement: String(args[3]), sealed: String(args[2]) };
          return answer({ ok: db.receipt.envelope === sealed.digest });
        }
        if (fn === 'record_telegram_planning_session_end') {
          if (args[2] !== db.bound) throw Object.assign(new Error('telegram_planning_stop_proof_invalid'), { code: '22023' });
          const proof = { proofId: String(args[1]), session: String(args[2]), evidence: String(args[3]) };
          if (db.proof && JSON.stringify(db.proof) !== JSON.stringify(proof)) throw Object.assign(new Error('conflict'), { code: '23505' });
          db.proof = proof;
          return answer({ ok: true });
        }
        return answer({ sessions: db.bound && !db.proof ? [{ turn: critic, leaseId, sessionId: db.bound, launched: db.launched }] : [] });
      }
      return Promise.resolve({ rows: [], rowCount: 0 });
    } }) };
}
function memoryJournal(fail = new Set<string>()) {
  const records = new Map<string, unknown>();
  return { records, journal: {
    write: (record: { sessionId: string }) => { if (fail.delete('write')) return Promise.reject(new Error('journal_disk')); records.set(record.sessionId, record); return Promise.resolve(); },
    list: () => Promise.resolve([...records.values()]),
    remove: (sessionId: string) => { records.delete(sessionId); return Promise.resolve(); } } };
}
const criticTurn = () => buildClaimedTurn({ receipt, claims, facts, slot: `critique-${'b'.repeat(64)}`, requestDigest: 'b'.repeat(64),
  route: CLI_CRITIC_ROUTE });
const spawnFor = (critic: ClaimedTurn) => ({ sessionId }: { sessionId: string }) =>
  Promise.resolve({ receipt: sessionReceipt(critic, sessionId), output: { findings: [] } });
// TEST DOUBLE ONLY: the critic observation box behind the seal/open port (tgp1b-sealbox-decision.md (a) lands with its
// dependency); the sealer and opener share one test ring.
const observationRing = critiqueObservationTestRing();
const sealers = [testCritiqueObservationSealer(observationRing, 'critique-observation-test-v1', environmentId, claims.scope)];
const uuid = (n: number) => `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`;
const sessionReceipt = (critic: ClaimedTurn, sessionId: string, served: unknown = critic.invocation.requested) => ({
  raw: { source: 'claude_result' as const, eventId: sessionId, usage: { input_tokens: 3 } },
  served: served as ClaimedTurn['invocation']['requested'], servedSource: 'provider_reported' as const, providerRequestId: null,
  completedTurn: true as const });

void test('#574 launcher supervisor: one CLI critic session per claimed start, facts bound to it', async t => {
  const { ClaimedCliDispatch, cliObservation } = await import('../../src/persistence/telegram-planning-trusted.ts');
  const critic = criticTurn();
  assert.equal(critic.invocation.route, 'claude_cli');
  const db: CliDb = { launched: false, fail: new Set(), calls: [] };
  const pool = cliDbPool(critic, db);
  const sessions: string[] = [];
  let gate!: () => void;
  const opened = new Promise<void>(resolve => { gate = resolve; });
  let n = 0;
  const { journal, records } = memoryJournal();
  const supervisor = new ClaimedCliDispatch(pool, environmentId, critic.tool.manifestId, async ({ sessionId }) => {
    sessions.push(sessionId);
    await opened;
    return { receipt: sessionReceipt(critic, sessionId), output: { findings: [] } };
  }, journal, sealers, () => uuid(++n));
  const first = supervisor.dispatch(critic, leaseId, 'Critique this plan');
  const second = supervisor.dispatch(critic, leaseId, 'Critique this plan');
  assert.deepEqual(await second, { kind: 'refused' });
  gate();
  const won = await first;
  assert.deepEqual(await supervisor.dispatch(critic, leaseId, 'Critique this plan'), { kind: 'refused' });
  assert.deepEqual(sessions, [uuid(1)]);
  // 0133: status and IDs only; the review is sealed to the attester and never answered to the worker.
  assert.deepEqual(won, { kind: 'observed', turnId: critic.turnId, sessionId: uuid(1) });
  // Launch before the spawn, then the sealed envelope with the receipt and the end of exactly that session; the exit
  // record is gone once both are stored.
  assert.deepEqual(db.calls.filter(call => call !== 'dispatch_claimed_cli_turn'),
    ['record_telegram_planning_cli_launch', 'record_telegram_planning_cli_observation', 'record_telegram_planning_session_end']);
  assert.deepEqual([db.receipt?.session, db.proof?.session], [uuid(1), uuid(1)]);
  assert.equal(db.receipt?.envelope, cliObservation(sessionReceipt(critic, uuid(1)), { findings: [] }).envelope);
  const facts = JSON.parse(String(db.receipt?.settlement)) as { providerRequestId: unknown; outcome: string };
  assert.deepEqual([facts.providerRequestId, facts.outcome], [null, 'succeeded']);
  assert.equal(records.size, 0);
  await assert.rejects(supervisor.dispatch(turn, leaseId, 'Plan this objective'), /claimed_turn_binding/u);
  await assert.rejects(new ClaimedCliDispatch(pool, environmentId, 'reasoning-launcher-openrouter', () => Promise.reject(new Error('spawned')), journal, sealers)
    .dispatch(critic, leaseId, 'Critique this plan'), /claimed_turn_binding/u);

  // The same supervisor behind the adapter's mTLS wire: two concurrent requests and a replay after the winner's lost ACK.
  const wireDb: CliDb = { launched: false, fail: new Set(), calls: [] };
  const directory = mkdtempSync(join(tmpdir(), 'cli-supervisor-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const certs = brokerFixtureCertificates(directory);
  const path = join(directory, 'rpc.sock');
  let release!: () => void;
  const hold = new Promise<void>(resolve => { release = resolve; });
  const runs: Promise<unknown>[] = [];
  const wiredSessions: string[] = [];
  const wired = new ClaimedCliDispatch(cliDbPool(critic, wireDb), environmentId, critic.tool.manifestId, async ({ sessionId }) => {
    wiredSessions.push(sessionId); await hold; return { receipt: sessionReceipt(critic, sessionId), output: { findings: [] } };
  }, memoryJournal().journal, sealers, () => uuid(++n));
  const server = await listenPlannerAdapter({ ...certs.trust, ...certs.broker, workerUri, path }, {
    dispatch: (claimed: ClaimedTurn, lease: string, prompt: string) => { const run = wired.dispatch(claimed, lease, prompt); runs.push(run.catch(() => 0)); return run; } });
  t.after(() => server.close());
  const client = createPlannerDispatchClient({ ...certs.trust, ...certs.worker, adapterUri, path });
  const aborts = [new AbortController(), new AbortController()];
  const replies = aborts.map((abort, index) => client(critic, leaseId, 'Critique this plan', abort.signal)
    .then(value => ({ index, value }), (error: unknown) => ({ index, value: error })));
  const loser = await Promise.race(replies);
  assert.deepEqual(loser.value, { kind: 'refused' });
  for (let waited = 0; wiredSessions.length === 0 && waited < 5_000; waited += 10) await new Promise(resolve => setTimeout(resolve, 10));
  aborts[1 - loser.index]!.abort();
  assert.ok((await replies[1 - loser.index]!).value instanceof Error);
  release();
  await Promise.all(runs);
  assert.deepEqual(await client(critic, leaseId, 'Critique this plan', AbortSignal.timeout(10_000)), { kind: 'refused' });
  assert.equal(wiredSessions.length, 1);
  assert.deepEqual([wireDb.receipt?.session, wireDb.proof?.session], [wiredSessions[0], wiredSessions[0]]);
});

// F-02: the supervisor accepts output only from the bound session, served by the pinned model as the provider reported it.
void test('#574 launcher supervisor: another session or an unpinned model is never accepted as the critique', async () => {
  const { ClaimedCliDispatch } = await import('../../src/persistence/telegram-planning-trusted.ts');
  const critic = criticTurn();
  // A Claude result naming session B for bound session A: no receipt, the end of A is proven, the worker parks.
  const foreign: CliDb = { launched: false, fail: new Set(), calls: [] };
  assert.deepEqual(await new ClaimedCliDispatch(cliDbPool(critic, foreign), environmentId, critic.tool.manifestId,
    () => Promise.resolve({ receipt: sessionReceipt(critic, uuid(99)), output: { findings: [] } }), memoryJournal().journal, sealers, () => uuid(1))
    .dispatch(critic, leaseId, 'Critique this plan'), { kind: 'parked' });
  assert.equal(foreign.receipt, undefined);
  assert.equal(foreign.proof?.session, uuid(1));
  // Session A on another model: recorded as failed, no output.
  const rerouted: CliDb = { launched: false, fail: new Set(), calls: [] };
  const answer = await new ClaimedCliDispatch(cliDbPool(critic, rerouted), environmentId, critic.tool.manifestId,
    ({ sessionId }) => Promise.resolve({ receipt: sessionReceipt(critic, sessionId, { provider: 'claude', family: 'claude', model: 'claude-haiku-5-5' }),
      output: { findings: [] } }), memoryJournal().journal, sealers, () => uuid(2)).dispatch(critic, leaseId, 'Critique this plan');
  assert.deepEqual(answer, { kind: 'observed', turnId: critic.turnId, sessionId: uuid(2) });
  const facts = JSON.parse(rerouted.receipt!.settlement) as { outcome: string };
  assert.equal(facts.outcome, 'failed');
  // A child that died with no output: no receipt, its end proven, parked.
  const died: CliDb = { launched: false, fail: new Set(), calls: [] };
  assert.deepEqual(await new ClaimedCliDispatch(cliDbPool(critic, died), environmentId, critic.tool.manifestId,
    () => Promise.reject(new Error('exit 137')), memoryJournal().journal, sealers, () => uuid(3)).dispatch(critic, leaseId, 'Critique this plan'),
  { kind: 'parked' });
  assert.deepEqual([died.receipt, died.proof?.session], [undefined, uuid(3)]);
  // A launch the database refuses (lease ended, an end recorded): nothing is spawned, the session is proven never launched.
  const refusedLaunch: CliDb = { launched: true, fail: new Set(), calls: [] };
  let spawned = 0;
  assert.deepEqual(await new ClaimedCliDispatch(cliDbPool(critic, refusedLaunch), environmentId, critic.tool.manifestId,
    () => { spawned += 1; return Promise.reject(new Error('spawned')); }, memoryJournal().journal, sealers, () => uuid(5)).dispatch(critic, leaseId, 'Critique this plan'),
  { kind: 'parked' });
  assert.deepEqual([spawned, refusedLaunch.proof?.session, refusedLaunch.receipt], [0, uuid(5), undefined]);
  // A receipt the database no longer admits never blocks the session's end: recorded, the record removed, parked.
  const late: CliDb = { launched: false, fail: new Set(), calls: [], receipt: { session: uuid(4), envelope: 'f'.repeat(64), settlement: '{}' } };
  const lateJournal = memoryJournal();
  assert.deepEqual(await new ClaimedCliDispatch(cliDbPool(critic, late), environmentId, critic.tool.manifestId, spawnFor(critic),
    lateJournal.journal, sealers, () => uuid(4)).dispatch(critic, leaseId, 'Critique this plan'), { kind: 'parked' });
  assert.deepEqual([late.proof?.session, lateJournal.records.size], [uuid(4), 0]);
});

// F-05: restart-safe recovery keyed to the CAS-bound session. A DB failure after the child exited is replayed from the
// exit record; a crash before the launch committed is proven never launched (and can no longer launch); a launched
// session with no exit record stays held (reported, nothing recorded, never respawned).
void test('#574 launcher supervisor: recovery after restart resolves only first-hand facts', async () => {
  const { ClaimedCliDispatch } = await import('../../src/persistence/telegram-planning-trusted.ts');
  const critic = criticTurn();
  const canary = 'tgp-canary-' + 'c'.repeat(16);
  const spawnOk = ({ sessionId }: { sessionId: string }) => Promise.resolve({ receipt: sessionReceipt(critic, sessionId),
    output: { findings: [{ note: canary }] } });
  const noSpawn = () => Promise.reject(new Error('respawned'));
  // (a) The DB fails on the end after the receipt: one transaction, so neither commits; the exit record survives and the
  // restart replays both.
  const a: CliDb = { launched: false, fail: new Set(['record_telegram_planning_session_end']), calls: [] };
  const ja = memoryJournal();
  await assert.rejects(new ClaimedCliDispatch(cliDbPool(critic, a), environmentId, critic.tool.manifestId, spawnOk, ja.journal, sealers, () => uuid(1))
    .dispatch(critic, leaseId, 'Critique this plan'), /session_end_db_down/u);
  assert.equal(ja.records.size, 1);
  // tgp1b-slice2-rulings.md point 1: the journaled record carries the sealed envelope, never the reply.
  assert.equal(JSON.stringify([...ja.records.values()]).includes(canary), false);
  assert.equal(a.calls.includes('record_telegram_planning_cli_observation'), true);
  assert.deepEqual([a.receipt, a.proof], [undefined, undefined]);
  const [exitRecord] = [...ja.records.values()] as [{ observed: { envelope: unknown; settlement: unknown } }];
  const sealedBefore = JSON.stringify(exitRecord.observed.envelope);
  const settledBefore = JSON.stringify(exitRecord.observed.settlement);
  const events: string[] = [];
  // The restart holds only a rotated key, and its sealer fails if called: the replay resends the journaled facts.
  const rotated = [{ ...testCritiqueObservationSealer(critiqueObservationTestRing({ 'critique-observation-test-v2': randomBytes(32) }),
    'critique-observation-test-v2', environmentId, claims.scope), seal: () => assert.fail('resealed') }];
  await new ClaimedCliDispatch(cliDbPool(critic, a), environmentId, critic.tool.manifestId, noSpawn, ja.journal, rotated, () => uuid(9),
    event => events.push(event.code)).recover([gogo]);
  assert.deepEqual([a.receipt?.session, a.proof?.session, ja.records.size], [uuid(1), uuid(1), 0]);
  // The replay committed the journaled envelope byte for byte (a fresh seal would differ: random nonce) and its settlement.
  assert.equal(a.receipt?.sealed, sealedBefore);
  assert.equal(a.receipt?.settlement, settledBefore);
  assert.equal((JSON.parse(sealedBefore) as { keyId: string }).keyId, 'critique-observation-test-v1');
  assert.deepEqual(events, ['claimed_cli_session_recovered']);
  // (b) A crash between the CAS and the launch: never launched, proven ended; a late launch of that session is refused.
  const b: CliDb = { launched: false, fail: new Set(['record_telegram_planning_cli_launch']), calls: [] };
  await assert.rejects(new ClaimedCliDispatch(cliDbPool(critic, b), environmentId, critic.tool.manifestId, noSpawn, memoryJournal().journal, sealers, () => uuid(2))
    .dispatch(critic, leaseId, 'Critique this plan'), /cli_launch_db_down/u);
  events.length = 0;
  await new ClaimedCliDispatch(cliDbPool(critic, b), environmentId, critic.tool.manifestId, noSpawn, memoryJournal().journal, sealers, () => uuid(9),
    event => events.push(event.code)).recover([gogo]);
  assert.deepEqual([b.launched, b.proof?.session, events], [false, uuid(2), ['claimed_cli_session_never_launched']]);
  // (c) Launched, then the exit record could not be written: ambiguous. Nothing is recorded or respawned.
  const c: CliDb = { launched: false, fail: new Set(), calls: [] };
  await assert.rejects(new ClaimedCliDispatch(cliDbPool(critic, c), environmentId, critic.tool.manifestId, spawnOk, memoryJournal(new Set(['write'])).journal,
    sealers, () => uuid(3)).dispatch(critic, leaseId, 'Critique this plan'), /journal_disk/u);
  events.length = 0;
  await new ClaimedCliDispatch(cliDbPool(critic, c), environmentId, critic.tool.manifestId, noSpawn, memoryJournal().journal, sealers, () => uuid(9),
    event => events.push(event.code)).recover([gogo]);
  assert.deepEqual([c.launched, c.receipt, c.proof, events], [true, undefined, undefined, ['claimed_cli_session_ambiguous']]);
});

// I6c-2 (0133): the worker's critic turn settles from the supervisor's receipt by the envelope digest only. An
// `observed` reply settles; an `answered` reply (a review on the worker's wire) is refused; a replay settles from storage
// without a second dispatch; the planner's author is never called.
void test('#574 claimed critic: settles observed from the receipt, refuses an answered review, replays from storage', async () => {
  const { runClaimedCritic } = await import('../../src/reasoning/claimed-planning.ts');
  const { settlement } = await import('../../src/reasoning/receipt.ts');
  const critic = criticTurn();
  const cliReceipt = sessionReceipt(critic, uuid(1));
  let stored: { usage: ReturnType<typeof settlement>; observationDigest: string | null } | undefined;
  let dispatches = 0;
  const ports = (outcome: ClaimedDispatchOutcome, onDispatch = settlement(critic.invocation, cliReceipt, true)) => ({
    start: () => Promise.resolve({ leaseId, deadline: performance.now() + 60_000 }) as never,
    store: { settleCritic: () => Promise.resolve(stored) } as never,
    dispatch: () => { dispatches += 1; stored = { usage: onDispatch, observationDigest: 'a'.repeat(64) }; return Promise.resolve(outcome); } });
  const input = { turn: critic, route: CLI_CRITIC_ROUTE, signal: new AbortController().signal } as never;
  const observed: ClaimedDispatchOutcome = { kind: 'observed', turnId: critic.turnId, sessionId: uuid(1) };
  const done = await runClaimedCritic(input, ports(observed), 'Critique this plan');
  assert.deepEqual(done, { kind: 'observed', usage: stored!.usage, observationDigest: 'a'.repeat(64) });
  assert.deepEqual(await runClaimedCritic(input, ports(observed), 'Critique this plan'), done);
  assert.equal(dispatches, 1);
  // A review on the worker's wire is refused, even with a settled receipt behind it.
  stored = undefined;
  const answered: ClaimedDispatchOutcome = { kind: 'answered', result: { ok: true, receipt: cliReceipt, proposal: {}, billedMicros: 0 } };
  await assert.rejects(runClaimedCritic(input, ports(answered), 'Critique this plan'), /claimed_critic_answer_refused/u);
  stored = undefined;
  await assert.rejects(runClaimedCritic(input, ports({ ...observed, turnId: turn.turnId }), 'Critique this plan'), /claimed_turn_binding/u);
  // A settlement served by another model, or a receipt without an envelope, completes as failed.
  stored = undefined;
  const wrongModel = settlement(critic.invocation, { ...cliReceipt, served: { provider: 'claude', family: 'claude', model: 'claude-haiku-5-5' } }, true);
  assert.equal((await runClaimedCritic(input, ports(observed, wrongModel), 'Critique this plan')).kind, 'failed');
  stored = { usage: settlement(critic.invocation, cliReceipt, true), observationDigest: null };
  assert.equal((await runClaimedCritic(input, ports(observed), 'Critique this plan')).kind, 'failed');
  stored = undefined;
  await assert.rejects(runClaimedCritic(input, ports({ kind: 'parked' }), 'Critique this plan'), /claimed_planning_reconciliation_required/u);
  await assert.rejects(runClaimedCritic({ turn, route: productionPlannerRoute, signal: new AbortController().signal } as never,
    ports({ kind: 'parked' }), 'x'), /claimed_turn_binding/u);
});

// F-05: the supervisor's exit records on its own disk: atomic per-session files, mode 0600 in a 0700 directory, listed
// for replay (an unreadable file is listed raw, so recovery reports it), removed once the session's end is recorded.
void test('#574 launcher supervisor: file exit records survive a restart and are removed after the end', async t => {
  const { fileCliJournal } = await import('../../deploy/g5/host/g5-cli-supervisor.ts');
  const { statSync, writeFileSync, readdirSync } = await import('node:fs');
  const directory = join(mkdtempSync(join(tmpdir(), 'cli-journal-')), 'exits');
  t.after(() => rmSync(join(directory, '..'), { recursive: true, force: true }));
  const record = { version: 3 as const, turn: criticTurn(), leaseId, sessionId: uuid(7), exitedAt: '2026-12-26T00:00:00.000Z',
    observed: null, endDigest: 'e'.repeat(64) };
  const first = await fileCliJournal(directory);
  await first.write(record);
  assert.equal(statSync(directory).mode & 0o777, 0o700);
  assert.equal(statSync(join(directory, `${uuid(7)}.json`)).mode & 0o777, 0o600);
  writeFileSync(join(directory, `${uuid(8)}.json`), '{torn');
  writeFileSync(join(directory, 'notes.txt'), 'ignored');
  const reopened = await fileCliJournal(directory);
  assert.deepEqual(await reopened.list(), [JSON.parse(JSON.stringify(record)), '{torn']);
  await reopened.remove(uuid(7));
  await reopened.remove(uuid(8));
  assert.deepEqual(readdirSync(directory).sort(), ['notes.txt']);
  await assert.rejects(reopened.write({ ...record, sessionId: '../escape' }), /invalid|session/iu);
  await assert.rejects(reopened.remove('../escape'), /claimed_cli_session_invalid/u);
});

// I6c-2 (0133) seam: over the mTLS wire the worker receives status and IDs only. The supervisor's sealed envelope carries
// the canonical observation digest its receipt binds (the same digest the worker settles by); only the attester's opener
// recovers the review, and only against the slot's own durable facts.
void test('#574 launcher supervisor: the wire answers status only and the sealed envelope binds the receipt digest', async t => {
  const { ClaimedCliDispatch, cliObservation } = await import('../../src/persistence/telegram-planning-trusted.ts');
  const critic = criticTurn();
  const db: CliDb = { launched: false, fail: new Set(), calls: [] };
  const directory = mkdtempSync(join(tmpdir(), 'cli-wire-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const certs = brokerFixtureCertificates(directory);
  const path = join(directory, 'rpc.sock');
  // Output with keys out of order and a nested array: the supervisor's canonical JSON must survive the seal.
  const output = { summary: 'Ổn', findings: [{ severity: 'minor', note: 'Kiểm tra giờ mở cửa', refs: [2, 1] }], z: null, a: 1.5 };
  const supervisor = new ClaimedCliDispatch(cliDbPool(critic, db), environmentId, critic.tool.manifestId,
    ({ sessionId }) => Promise.resolve({ receipt: sessionReceipt(critic, sessionId), output }), memoryJournal().journal, sealers, () => uuid(11));
  const server = await listenPlannerAdapter({ ...certs.trust, ...certs.broker, workerUri, path }, supervisor);
  t.after(() => server.close());
  const client = createPlannerDispatchClient({ ...certs.trust, ...certs.worker, adapterUri, path });
  const answer = await client(critic, leaseId, 'Critique this plan', AbortSignal.timeout(10_000));
  assert.deepEqual(answer, { kind: 'observed', turnId: critic.turnId, sessionId: uuid(11) });
  assert.equal(JSON.stringify(answer).includes('Kiểm tra'), false);
  const expected = cliObservation(sessionReceipt(critic, uuid(11)), output);
  const envelope = JSON.parse(db.receipt!.sealed!) as { digest: string; ciphertext: string };
  assert.equal(envelope.digest, expected.envelope);
  assert.equal(db.receipt?.envelope, expected.envelope);
  assert.equal(Buffer.from(envelope.ciphertext, 'base64').toString('utf8').includes('Kiểm tra'), false);
  const opener = testCritiqueObservationOpener(observationRing, environmentId, claims.scope);
  const facts = { environment: environmentId, scope: claims.scope, attemptId: critic.attemptId, turnId: critic.turnId, slot: critic.slot,
    requestDigest: critic.requestDigest!, invocationId: critic.invocation.invocationId, sessionId: uuid(11) };
  const opened = await opener.open(envelope, facts);
  assert.equal(canonicalDigest(opened.observation), expected.envelope);
  assert.deepEqual(opened.observation.output, output);
  await assert.rejects(opener.open(envelope, { ...facts, sessionId: uuid(12) }), /critique_observation_binding/u);
});

// The worker's wire refuses a review shape it does not expect: `observed` needs a session UUID and nothing else.
void test('#574 planner wire: observed carries status and IDs only', async () => {
  const { PlannerDispatchReply } = await import('../../src/reasoning/planner-ipc-wire.ts');
  assert.equal(PlannerDispatchReply.safeParse({ kind: 'observed', turnId: 't', sessionId: uuid(1) }).success, true);
  assert.equal(PlannerDispatchReply.safeParse({ kind: 'observed', turnId: 't', sessionId: uuid(1), output: {} }).success, false);
  assert.equal(PlannerDispatchReply.safeParse({ kind: 'observed', turnId: 't', sessionId: 'not-a-session' }).success, false);
});

// The supervisor seals or records nothing it cannot bind: no sealer for the turn's environment and scope denies before
// the compare-and-set; a sealer that fails after the run parks the turn with no receipt and still proves the end.
void test('#574 launcher supervisor: unsealable runs record no receipt', async () => {
  const { ClaimedCliDispatch } = await import('../../src/persistence/telegram-planning-trusted.ts');
  const critic = criticTurn();
  const none: CliDb = { launched: false, fail: new Set(), calls: [] };
  await assert.rejects(new ClaimedCliDispatch(cliDbPool(critic, none), environmentId, critic.tool.manifestId, spawnFor(critic),
    memoryJournal().journal, [testCritiqueObservationSealer(observationRing, 'critique-observation-test-v1', 'tg-other', claims.scope)],
    () => uuid(1)).dispatch(critic, leaseId, 'Critique this plan'), /claimed_cli_sealer_missing/u);
  assert.deepEqual(none.calls, []);
  const failing: CliDb = { launched: false, fail: new Set(), calls: [] };
  const events: string[] = [];
  const broken = [{ ...sealers[0]!, seal: () => Promise.reject(new Error('box_down')) }];
  const journal = memoryJournal();
  assert.deepEqual(await new ClaimedCliDispatch(cliDbPool(critic, failing), environmentId, critic.tool.manifestId, spawnFor(critic),
    journal.journal, broken, () => uuid(2), event => events.push(event.code)).dispatch(critic, leaseId, 'Critique this plan'), { kind: 'parked' });
  assert.deepEqual([failing.receipt, failing.proof?.session, journal.records.size, events], [undefined, uuid(2), 0, ['claimed_cli_seal_failed']]);
  assert.equal(failing.calls.includes('record_telegram_planning_cli_observation'), false);
});

void test('#574 observed success requires billing on API and a non-null answer on Claude CLI', async () => {
  const { observedSettlement } = await import('../../src/persistence/telegram-planning-trusted.ts');
  const critic = criticTurn();
  const cli = { receipt: sessionReceipt(critic, uuid(1)), output: { findings: [] } };
  assert.equal(observedSettlement(critic, cli).outcome, 'succeeded');
  assert.equal(observedSettlement(critic, { ...cli, output: null }).outcome, 'failed');
  const api = { output: {}, receipt: { raw: { source: 'provider' as const, sourceVersion: 'openrouter-chat-v1',
    eventId: 'gen-1', usage: {} }, served: turn.invocation.requested, servedSource: 'provider_reported' as const, providerRequestId: 'gen-1' } };
  assert.equal(observedSettlement(turn, api).outcome, 'failed');
  assert.equal(observedSettlement(turn, { ...api, billedUsd: 0 }).outcome, 'succeeded');
});

void test('#574 committed CLI receipt replays across a UTC month boundary', async t => {
  const { ClaimedCliDispatch } = await import('../../src/persistence/telegram-planning-trusted.ts');
  const critic = criticTurn();
  const db: CliDb = { launched: false, fail: new Set(), calls: [] };
  const pool = cliDbPool(critic, db);
  const { journal, records } = memoryJournal();
  const exitedAt = '2026-12-31T23:59:59.999Z';
  t.mock.timers.enable({ apis: ['Date'], now: new Date(exitedAt) });
  const spawn = ({ sessionId }: { sessionId: string }) => {
    const receipt = sessionReceipt(critic, sessionId);
    return Promise.resolve({ receipt: { ...receipt, raw: { ...receipt.raw, total_cost_usd: '0.01' } }, output: {} });
  };
  await assert.rejects(new ClaimedCliDispatch(pool, environmentId, critic.tool.manifestId, spawn,
    { ...journal, remove: () => Promise.reject(new Error('remove_failed')) }, sealers, () => uuid(1)).dispatch(critic, leaseId, 'Critique'), /remove_failed/u);
  const original = db.receipt?.settlement;
  assert.ok(original && db.proof && records.size === 1);
  t.mock.timers.tick(1);
  const events: string[] = [];
  await new ClaimedCliDispatch(pool, environmentId, critic.tool.manifestId, () => assert.fail('respawned'), journal, sealers, () => uuid(9),
    event => events.push(event.code)).recover([gogo]);
  assert.deepEqual(events, ['claimed_cli_session_recovered']);
  assert.equal(records.size, 0);
  const facts = JSON.parse(original) as { recordedAt: string; cost: { billingPeriod: string } };
  assert.deepEqual([facts.recordedAt, facts.cost.billingPeriod], [exitedAt, '2026-12']);
});

void test('#574 journal rejects unsafe permissions, a foreign owner and a directory symlink', async t => {
  const { fileCliJournal } = await import('../../deploy/g5/host/g5-cli-supervisor.ts');
  const { chmodSync, symlinkSync } = await import('node:fs');
  const root = mkdtempSync(join(tmpdir(), 'cli-journal-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const directory = join(root, 'exits');
  await fileCliJournal(directory);
  chmodSync(directory, 0o750);
  await assert.rejects(fileCliJournal(directory), /claimed_cli_journal_directory_invalid/u);
  chmodSync(directory, 0o700);
  const link = join(root, 'link');
  symlinkSync(directory, link);
  await assert.rejects(fileCliJournal(`${link}/`), /claimed_cli_journal_directory_invalid/u);
  const otherUid = process.geteuid!() + 1;
  t.mock.method(process as NodeJS.Process & { geteuid(): number }, 'geteuid', () => otherUid);
  await assert.rejects(fileCliJournal(directory), /claimed_cli_journal_directory_invalid/u);
});

// I6d slice 3 (tgp1b-i6d-design.md row 3): the launcher supervisor's service entry over its own socket, reached by the
// worker's registered `criticDispatch` (built from the config's supervisor pin), with the real file journal, the
// sealed-box sealer (TEST DOUBLE codec: libsodium waits on #591) and recovery before listening.
async function supervisorService(t: { after: (fn: () => unknown) => void }) {
  const { realpathSync, mkdirSync, chmodSync, writeFileSync } = await import('node:fs');
  const directory = realpathSync(mkdtempSync(join(tmpdir(), 'cli-service-')));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const certs = brokerFixtureCertificates(directory);
  const custody = join(directory, 'custody');
  mkdirSync(custody, { mode: 0o700 });
  chmodSync(custody, 0o700);
  for (const [name, bytes] of [['ca.crt', certs.trust.ca], ['worker.crt', certs.worker.cert], ['worker.key', certs.worker.key]] as const) {
    writeFileSync(join(custody, name), bytes, { mode: 0o600 });
  }
  const socket = join(directory, 'supervisor.sock');
  const config = { forbiddenRoots: [join(directory, 'share')], claimedIpc: { supervisor: { caFile: join(custody, 'ca.crt'),
    caFingerprint: certs.trust.caFingerprint, certFile: join(custody, 'worker.crt'), keyFile: join(custody, 'worker.key'),
    peerUri: adapterUri, socket } } } as unknown as TelegramProductionConfig;
  return { certs, socket, config, exits: join(directory, 'exits'), pin: { ...certs.trust, ...certs.broker, workerUri, path: socket } };
}
const observationKey = testCritiqueObservationKey('critique-observation-v1', environmentId, claims.scope);
const boxSealer = () => sealedBoxCritiqueObservationSealer(testSealedBoxCodec, critiqueObservationPublicKey(observationKey));

void test('#574 I6d supervisor service: the worker critic port gets status and IDs; only the attester opener reads the run', { timeout: 20_000 }, async t => {
  const { startCliSupervisor, fileCliJournal } = await import('../../deploy/g5/host/g5-cli-supervisor.ts');
  const { telegramCriticDispatchAdapter, telegramProductionAdapters } = await import('../../src/entry/telegram-production-claimed-ports.ts')
    .then(async ports => ({ ...ports, ...await import('../../src/entry/telegram-production-deployment.mts') }));
  const critic = criticTurn();
  const service = await supervisorService(t);
  const db: CliDb = { launched: false, fail: new Set(), calls: [] };
  const base = { pin: service.pin, pool: cliDbPool(critic, db), environmentId, launcherManifestId: critic.tool.manifestId,
    spawn: spawnFor(critic), journalDirectory: service.exits, scopes: [gogo], report: () => undefined };
  // No sealer: the service stays down before recovery or listening.
  // (Should it start anyway, it is closed so a failed assertion leaves no listener behind.)
  await assert.rejects(startCliSupervisor({ ...base, sealers: [] }).then(async started => { await started.close(); return started; }),
    /claimed_cli_supervisor_sealer_required/u);
  const server = await startCliSupervisor({ ...base, sealers: [boxSealer()] });
  t.after(() => server.close());
  assert.equal(telegramProductionAdapters.criticDispatch, telegramCriticDispatchAdapter);
  const dispatch = await telegramCriticDispatchAdapter(service.config);
  const answer = await dispatch(critic, leaseId, 'Critique this plan', AbortSignal.timeout(10_000));
  assert.ok(answer.kind === 'observed' && answer.turnId === critic.turnId, JSON.stringify(answer));
  assert.deepEqual(Object.keys(answer).sort(), ['kind', 'sessionId', 'turnId']);
  assert.deepEqual(await (await fileCliJournal(service.exits)).list(), []);
  const opener = sealedBoxCritiqueObservationOpener(testSealedBoxCodec, { environment: environmentId, scope: claims.scope, keys: [observationKey] });
  const opened = await opener.open(JSON.parse(db.receipt!.sealed!), { environment: environmentId, scope: claims.scope, attemptId: critic.attemptId,
    turnId: critic.turnId, slot: critic.slot, requestDigest: critic.requestDigest!, invocationId: critic.invocation.invocationId,
    sessionId: answer.sessionId });
  assert.deepEqual(opened.observation.output, { findings: [] });
});

// Crash after the exit record is journaled (the 0133 transaction failed, so neither the receipt nor the end committed), or
// after that transaction committed both and before the record was removed: the restarted service replays the journaled
// envelope byte for byte before it listens, and the worker's retry over the socket is refused by the compare-and-set: one
// CLI session, one launch, one committed envelope, an empty journal.
for (const [label, crashAt] of [['the journal write', 'record_telegram_planning_cli_observation'],
  ['the DB commit', 'journal.remove']] as const) {
  void test(`#574 I6d supervisor service: a crash after ${label}, restart and retry give one session and one envelope`, { timeout: 20_000 }, async t => {
    const { ClaimedCliDispatch } = await import('../../src/persistence/telegram-planning-trusted.ts');
    const { startCliSupervisor, fileCliJournal } = await import('../../deploy/g5/host/g5-cli-supervisor.ts');
    const { telegramCriticDispatchAdapter } = await import('../../src/entry/telegram-production-claimed-ports.ts');
    const critic = criticTurn();
    const service = await supervisorService(t);
    const db: CliDb = { launched: false, fail: new Set([crashAt]), calls: [] };
    const sessions: string[] = [];
    const spawn = ({ sessionId }: { sessionId: string }) => {
      sessions.push(sessionId);
      return Promise.resolve({ receipt: sessionReceipt(critic, sessionId), output: { findings: [] } });
    };
    const journal = await fileCliJournal(service.exits);
    // The process dies after #finish returned, before the exit record is removed.
    const crashing = { ...journal, remove: async (sessionId: string) => {
      if (db.fail.delete('journal.remove')) throw new Error('journal.remove_db_down');
      await journal.remove(sessionId);
    } };
    await assert.rejects(new ClaimedCliDispatch(cliDbPool(critic, db), environmentId, critic.tool.manifestId, spawn, crashing, [boxSealer()],
      () => uuid(1)).dispatch(critic, leaseId, 'Critique this plan'), /_db_down/u);
    const [journaled] = await journal.list() as [{ observed: { envelope: unknown } }];
    assert.ok(journaled?.observed);
    if (crashAt === 'journal.remove') {
      // Both writes of the one transaction committed before the crash.
      assert.equal(db.receipt?.sealed, JSON.stringify(journaled.observed.envelope));
      assert.equal(db.proof?.session, uuid(1));
    } else assert.deepEqual([db.receipt, db.proof], [undefined, undefined]);
    const events: string[] = [];
    // The restart's sealer fails if called: the replay never reseals.
    const server = await startCliSupervisor({ pin: service.pin, pool: cliDbPool(critic, db), environmentId,
      launcherManifestId: critic.tool.manifestId, spawn, journalDirectory: service.exits, scopes: [gogo],
      sealers: [{ ...boxSealer(), seal: () => assert.fail('resealed') }], report: event => events.push(event.code) });
    t.after(() => server.close());
    assert.deepEqual(events, ['claimed_cli_session_recovered']);
    assert.equal(db.receipt?.sealed, JSON.stringify(journaled.observed.envelope));
    assert.deepEqual([db.receipt?.session, db.proof?.session], [uuid(1), uuid(1)]);
    assert.deepEqual(await journal.list(), []);
    const retry = await (await telegramCriticDispatchAdapter(service.config))(critic, leaseId, 'Critique this plan', AbortSignal.timeout(10_000));
    assert.deepEqual(retry, { kind: 'refused' });
    assert.deepEqual([sessions, db.bound, db.calls.filter(call => call === 'record_telegram_planning_cli_launch').length], [[uuid(1)], uuid(1), 1]);
  });
}

// Review F-02: a supervisor socket (pinned peer) that answers a valid planner `answered` frame never reaches the critic
// step through the registered critic port: refused with a code that carries no proposal or receipt.
void test('#574 I6d critic port: an answered frame from the supervisor socket is refused without its payload', { timeout: 20_000 }, async t => {
  const { telegramCriticDispatchAdapter } = await import('../../src/entry/telegram-production-claimed-ports.ts');
  const critic = criticTurn();
  const service = await supervisorService(t);
  const canary = 'tgp-canary-' + 'd'.repeat(16);
  const answered: ClaimedDispatchOutcome = { kind: 'answered', result: { ok: true, receipt: sessionReceipt(critic, uuid(5)),
    proposal: { findings: [{ note: canary }] }, billedMicros: 0 } };
  const server = await listenPlannerAdapter(service.pin, { dispatch: () => Promise.resolve(answered) });
  t.after(() => server.close());
  const dispatch = await telegramCriticDispatchAdapter(service.config);
  const failure = await dispatch(critic, leaseId, 'Critique this plan', AbortSignal.timeout(10_000)).then(
    outcome => assert.fail(`returned ${outcome.kind}`), (error: unknown) => error);
  assert.ok(failure instanceof DomainDenial && failure.message === 'claimed_critic_answer_refused', String(failure));
  assert.equal(JSON.stringify({ ...failure, message: failure.message, stack: failure.stack }).includes(canary), false);
});
