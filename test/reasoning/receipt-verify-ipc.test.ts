import assert from 'node:assert/strict';
import { mkdtempSync, realpathSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { connect } from 'node:tls';
import { listenPlannerAdapter } from '../../deploy/g5/host/g5-planner-adapter.ts';
import { listenReceiptVerifier, openRouterCorrelationReadback, openRouterGenerationReadback, receiptVerifyOutstandingCap }
  from '../../deploy/g5/host/g5-planner-verifier.ts';
import { frame, frameBody } from '../../src/brain/broker-ipc-wire.ts';
import { canonicalDigest, canonicalize, sha256 } from '../../src/contracts/digests.ts';
import { DomainDenial } from '../../src/contracts/scope.ts';
import type { Scope } from '../../src/contracts/scope.ts';
import { productionPlannerRoute } from '../../src/entry/production-planning.ts';
import type { PlannerResult } from '../../src/entry/production-planning.ts';
import { telegramPlannerDispatchAdapter, telegramReceiptsAdapter } from '../../src/entry/telegram-production-claimed-ports.ts';
import type { TelegramProductionConfig } from '../../src/entry/telegram-production-config.ts';
import { planningGrantBindings } from '../../src/persistence/telegram-planning-claim.ts';
import { telegramIntakeRouteId } from '../../src/persistence/telegram-intake.ts';
import { claimedDispatchCorrelation, ClaimedReceiptVerifier, ClaimedReconciler } from '../../src/persistence/telegram-planning-trusted.ts';
import type { ClaimedDispatchOutcome, ClaimedObservation } from '../../src/persistence/telegram-planning-trusted.ts';
import { buildClaimedTurn } from '../../src/persistence/telegram-planning-turns.ts';
import type { ClaimedTurn } from '../../src/persistence/telegram-planning-turns.ts';
import { receiptVerifyOpcode } from '../../src/reasoning/planner-ipc-wire.ts';
import { createReceiptVerifyClient } from '../../src/reasoning/receipt-verify-client.ts';
import { lost } from '../../src/reasoning/receipt.ts';
import { gogo } from '../contracts/fixtures.ts';
import { fakeOpenRouter } from '../fixtures/fake-openrouter.ts';
import { planningTestClaims, planningTestKey, planningTestTurnContext } from '../fixtures/telegram-planning-manifest.ts';
import { brokerFixtureCertificates } from '../integration/broker-ipc-fixture.ts';

// I6d slice 2 (tgp1b-i6d-design.md row 2): the worker's `claimedSteps.receipts` over the peer-pinned verifier IPC, served
// by the real `ClaimedReceiptVerifier` on the real OpenRouter generation readback (a fake provider and a fake database
// stand in for OpenRouter and PostgreSQL; the database's own binding of envelope and reservation is the PG-A case).
// Every refusal here records nothing: zero verified receipts.
const environmentId = 'tg-production';
const route = { routeId: telegramIntakeRouteId(environmentId, gogo, '1001', '-2001'), scope: gogo, botId: '1001', chatId: '-2001',
  ownerUserId: '4001', repository: 'GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2-sandbox', baseRef: 'main', allowedPaths: ['src', 'test'] };
const claims = planningTestClaims({ environmentId, scope: gogo, route, signerKeyId: planningTestKey().signerKeyId });
const pins = planningGrantBindings.map((name, index) => ({ binding: name,
  grantId: name === 'publish' ? 'tgp-publish-' + '3'.repeat(64) : 'tgp-grant-' + String(index).repeat(64),
  revision: 1 as const, revokeEpoch: 0 as const, resourceKind: name === 'publish' ? 'plan' as const : 'tool' as const,
  resourceId: name === 'publish' ? 'tgp-plan-' + '2'.repeat(64) : 'reasoning-launcher-openrouter',
  capabilityDigest: String(index).repeat(64), expiresAt: '2026-12-25T00:30:00.000Z' }));
const claimReceipt = { attemptId: 'tgp-attempt-' + '1'.repeat(64), planId: 'tgp-plan-' + '2'.repeat(64), planRevision: 1 as const,
  grant: { grantId: 'tgp-publish-' + '3'.repeat(64), revision: 1 as const, revokeEpoch: 0 as const }, grants: pins,
  grantSetDigest: canonicalDigest(pins), manifestRevision: 1, manifestDigest: 'e'.repeat(64), routeId: route.routeId,
  requestRevision: 1, requestDigest: 'd'.repeat(64), scopeEpoch: 1, membershipEpoch: 1,
  issuedAt: '2026-12-25T00:00:00.000Z', expiresAt: '2026-12-25T00:30:00.000Z' };
const files = claims.repositories[0]!.snapshotPaths.map((path, index) => {
  const digest = sha256(`file-${index}`);
  return { path, digest, evidence: { scope: gogo, brain: claims.providerGrantPolicy.brainId, ref: { evidenceId: `tgp-file-${index}`, revision: 1, digest } } };
});
const facts = { goalId: 'tg-' + 'a'.repeat(64), createCursor: { lineage: '00000000-0000-4000-8000-000000000001', sequence: 1, token: 'c'.repeat(64) },
  snapshot: { repositoryId: claims.repositories[0]!.repositoryId, commit: 'f'.repeat(40), files: files.map(({ path, digest }) => ({ path, digest })) },
  files, input: { scope: gogo, brain: 'telegram-intake', ref: { evidenceId: 'tg-' + 'a'.repeat(64), revision: 1, digest: '9'.repeat(64) } } };
const turn: ClaimedTurn = buildClaimedTurn({ receipt: claimReceipt, claims, facts, slot: 'synthesis', route: productionPlannerRoute,
  context: planningTestTurnContext() });
const leaseId = 'tgp-lease-' + '7'.repeat(64);
const verifierUri = 'urn:gogo:broker';
const workerUri = 'urn:gogo:worker';
const model = productionPlannerRoute.model;

// The fake database of the verifier's two calls: the request the adapter bound to the turn, and the receipt record.
// `record_telegram_planning_receipt` as 0124 decides it: only the stored reservation's invocation settles, and a repeat
// converges only on the same settlement apart from `recordedAt`.
function verifierPool(bound: () => string | null) {
  const records: unknown[][] = [];
  let stored: string | undefined;
  const decide = (values: unknown[]) => {
    const settled = JSON.parse(String(values[2])) as Record<string, unknown>;
    delete settled.recordedAt;
    if (canonicalDigest(settled.invocation) !== canonicalDigest(turn.invocation)) return false;
    stored ??= canonicalDigest(settled);
    return stored === canonicalDigest(settled);
  };
  const lookups: unknown[][] = [];
  const polls: string[] = [];
  const pool = { end: () => Promise.resolve(), connect: () => Promise.resolve({ release: () => undefined,
    query: (statement: string, values: unknown[] = []) => {
      if (statement.includes('v2.claimed_provider_request(')) { lookups.push(values); return Promise.resolve({ rows: [{ request: bound() }], rowCount: 1 }); }
      if (statement.includes('v2.record_telegram_planning_receipt(')) { records.push(values); return Promise.resolve({ rows: [{ ok: decide(values) }], rowCount: 1 }); }
      if (statement.includes('claimed_hold_alerts()')) { polls.push('alerts'); return Promise.resolve({ rows: [{ alerts: [] }], rowCount: 1 }); }
      if (statement.includes('claimed_reconcile_queue()')) { polls.push('queue'); return Promise.resolve({ rows: [{ q: [] }], rowCount: 1 }); }
      if (statement.includes('v2.recover_telegram_planning_provider_request(')) { records.push(values); return Promise.resolve({ rows: [{ ok: true }], rowCount: 1 }); }
      return Promise.resolve({ rows: [], rowCount: 0 });
    } }) };
  return { pool, records, lookups, polls };
}

async function harness(t: TestContext, readDelayMs = 0, scopes: readonly Scope[] = [gogo]) {
  const directory = mkdtempSync(join(tmpdir(), 'receipt-ipc-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const certs = brokerFixtureCertificates(directory);
  const path = join(directory, 'verifier.sock');
  const provider = fakeOpenRouter();
  provider.generations.set('gen-fake-1', { id: 'gen-fake-1', session_id: claimedDispatchCorrelation(turn.invocation.invocationId, leaseId),
    model, total_cost: 0.05, created_at: '2026-12-25T00:10:00.000Z', finish_reason: 'stop', tokens_prompt: 10, tokens_completion: 5 });
  provider.generations.set('gen-fake-2', { ...provider.generations.get('gen-fake-1')!, id: 'gen-fake-2' });
  let bound: string | null = 'gen-fake-1';
  const db = verifierPool(() => bound);
  // `readDelayMs`: the generation readback takes this long (to overlap concurrent verifications).
  const slow: typeof fetch = async (input, init) => {
    if (readDelayMs && String(input instanceof Request ? input.url : input).includes('/generation')) await new Promise(resolve => setTimeout(resolve, readDelayMs));
    return provider.fetcher(input, init);
  };
  const readback = openRouterGenerationReadback('read-key', slow);
  // The observation the worker sealed: the planner reply's receipt and billed amount, as the provider served them.
  const first = await readback('gen-fake-1', AbortSignal.timeout(5_000));
  assert.equal(first.kind, 'terminal');
  const observation: ClaimedObservation = { output: { candidate: {} }, receipt: first.kind === 'terminal' ? first.receipt : lost, billedUsd: 0.05 };
  const envelope = sha256(Buffer.from(canonicalize(1, observation)));
  let verifies = 0;
  const verifier = new ClaimedReceiptVerifier(db.pool, environmentId, readback);
  const listener = await listenReceiptVerifier({ ...certs.trust, ...certs.broker, workerUri, path },
    { verify: (...args) => { verifies += 1; return verifier.verify(...args); } }, scopes);
  t.after(() => listener.close());
  const client = createReceiptVerifyClient({ ...certs.trust, ...certs.worker, verifierUri, path });
  const reads = () => provider.calls.filter(call => call.startsWith('GET /api/v1/generation')).length - 1;
  return { certs, path, provider, db, observation, envelope, client, listener, reads, counts: () => ({ verifies, records: db.records.length }),
    bind: (id: string | null) => { bound = id; } };
}

const reconciliation = (error: unknown) => error instanceof DomainDenial && error.message === 'claimed_planning_reconciliation_required';

void test('provider-billed readback without a billing period requires reconciliation before any receipt write', async () => {
  const requestId = 'gen-fake-1';
  const db = verifierPool(() => requestId);
  const receipt = { raw: { source: 'provider', eventId: requestId, sourceVersion: 'openrouter-chat-v1', usage: { input_tokens: 10 } },
    served: turn.invocation.requested, servedSource: 'provider_reported', providerRequestId: requestId } as const;
  const observation = { output: { candidate: {} }, receipt, billedUsd: 0.05 };
  const verifier = new ClaimedReceiptVerifier(db.pool, environmentId, () => Promise.resolve({ kind: 'terminal', receipt, billedUsd: 0.05 }));
  await assert.rejects(verifier.verify(turn, canonicalDigest(observation), observation), reconciliation);
  assert.equal(db.records.length, 0);
});

void test('#574 I6d receipt verifier IPC: the commissioned worker gets one verified receipt for an agreeing generation', { timeout: 20_000 }, async t => {
  const h = await harness(t);
  await h.client.verify(turn, h.envelope, h.observation);
  assert.deepEqual(h.counts(), { verifies: 1, records: 1 });
  assert.equal(h.reads(), 1);
  // The record binds this turn, this envelope and the settlement of this turn's own invocation.
  assert.equal(h.db.records[0]![0], turn.turnId);
  assert.equal(h.db.records[0]![1], h.envelope);
  assert.deepEqual((JSON.parse(String(h.db.records[0]![2])) as { invocation: unknown }).invocation, turn.invocation);
});

void test('#574 I6d receipt verifier IPC: wrong peer on either side reaches no verification', { timeout: 20_000 }, async t => {
  const h = await harness(t);
  const call = (pin: Parameters<typeof createReceiptVerifyClient>[0]) => createReceiptVerifyClient(pin).verify(turn, h.envelope, h.observation);
  // Another workload under the same CA (an adapter-side identity, say), a worker certificate from another CA, two URIs.
  for (const identity of [h.certs.wrongWorkload, h.certs.wrongCa, h.certs.multiSan, h.certs.wrongSan]) {
    await assert.rejects(call({ ...h.certs.trust, ...identity, verifierUri, path: h.path }), reconciliation);
  }
  // The worker refuses a verifier with another identity.
  await assert.rejects(call({ ...h.certs.trust, ...h.certs.worker, verifierUri: 'urn:gogo:ingress', path: h.path }), reconciliation);
  assert.deepEqual(h.counts(), { verifies: 0, records: 0 });
  assert.equal(h.reads(), 0);
  // A verifier answering under another certificate's identity, on its own socket.
  const other = join(mkdtempSync(join(tmpdir(), 'receipt-ipc-other-')), 'verifier.sock');
  let impostor = 0;
  const wrong = await listenReceiptVerifier({ ...h.certs.trust, ...h.certs.wrongBroker, workerUri, path: other },
    { verify: () => { impostor += 1; return Promise.resolve(); } }, [gogo]);
  t.after(() => wrong.close());
  await assert.rejects(call({ ...h.certs.trust, ...h.certs.worker, verifierUri, path: other }), reconciliation);
  assert.equal(impostor, 0);
});

void test('#574 I6d receipt verifier IPC: wrong generation, model, cost, pending and 404 give zero verified receipts', { timeout: 20_000 }, async t => {
  const h = await harness(t);
  const base = h.provider.generations.get('gen-fake-1')!;
  const cases: [string, () => void][] = [
    // The adapter bound another generation than the one the sealed observation names.
    ['wrong generation', () => { h.bind('gen-fake-2'); }],
    ['model mismatch', () => { h.provider.generations.set('gen-fake-1', { ...base, model: 'openai/gpt-6.2-mini' }); }],
    ['cost mismatch', () => { h.provider.generations.set('gen-fake-1', { ...base, total_cost: 0.07 }); }],
    ['pending', () => { h.provider.generations.set('gen-fake-1', { ...base, finish_reason: null }); }],
    ['404', () => { h.provider.generations.delete('gen-fake-1'); }],
    ['nothing bound', () => { h.bind(null); }],
  ];
  for (const [label, arrange] of cases) {
    h.provider.generations.set('gen-fake-1', base);
    h.bind('gen-fake-1');
    arrange();
    await assert.rejects(h.client.verify(turn, h.envelope, h.observation), reconciliation, label);
  }
  // An observation that is not the sealed envelope: its own code, still nothing recorded.
  await assert.rejects(h.client.verify(turn, 'f'.repeat(64), h.observation),
    (error: unknown) => error instanceof DomainDenial && error.message === 'artifact_digest_mismatch');
  assert.equal(h.counts().records, 0);
});

void test('#574 I6d receipt verifier IPC: ambiguous correlation recovers no binding and verifies no receipt', { timeout: 20_000 }, async t => {
  const h = await harness(t);
  const correlation = claimedDispatchCorrelation(turn.invocation.invocationId, leaseId);
  // Two generations on the billing account carry the dispatch's correlation key.
  for (const id of ['gen-fake-1', 'gen-fake-2']) h.provider.generations.set(id, { ...h.provider.generations.get(id)!, session_id: correlation });
  const lookup = openRouterCorrelationReadback({ managementKey: 'management-key', readKey: 'read-key', plannerKeyHash: 'planner-key-hash',
    fetcher: h.provider.fetcher, now: () => Date.parse('2026-12-25T00:20:00.000Z') });
  const before = h.reads();
  assert.deepEqual(await lookup({ correlation, startedAt: '2026-12-25T00:05:00.000Z' }, AbortSignal.timeout(5_000)), { kind: 'ambiguous' });
  assert.equal(h.reads(), before);
  const reconciler = new ClaimedReconciler(h.db.pool, environmentId);
  await assert.rejects(reconciler.recoverHeld(gogo, { turnId: turn.turnId, invocationId: turn.invocation.invocationId, leaseId,
    startedAt: '2026-12-25T00:05:00.000Z' }, lookup), (error: unknown) => error instanceof DomainDenial && error.message === 'claimed_planning_correlation_unrecovered');
  // Still unbound: the worker's verification parks and records nothing.
  h.bind(null);
  await assert.rejects(h.client.verify(turn, h.envelope, h.observation), reconciliation);
  assert.equal(h.db.records.length, 0);
});

void test('#574 I6d receipt verifier IPC: duplicate verification converges, and a hung-up worker still gets its record', { timeout: 20_000 }, async t => {
  const h = await harness(t, 300);
  // Identical concurrent requests share one verification: one readback, one record, both answered ok.
  await Promise.all([h.client.verify(turn, h.envelope, h.observation), h.client.verify(turn, h.envelope, h.observation),
    h.client.verify(turn, h.envelope, h.observation)]);
  assert.deepEqual([h.reads(), h.db.records.length], [1, 1]);
  // A worker that sends its request and hangs up: the verifier finishes the readback and the record anyway.
  const json = JSON.stringify({ turn, envelopeDigest: h.envelope, observation: h.observation });
  const request = frame(1 + Buffer.byteLength(json));
  frameBody(request)[0] = receiptVerifyOpcode;
  frameBody(request).write(json, 1, 'utf8');
  const socket = connect({ ...h.certs.trust, ca: h.certs.trust.ca, cert: h.certs.worker.cert, key: h.certs.worker.key, path: h.path,
    minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', checkServerIdentity: () => undefined });
  await new Promise<void>((resolve, reject) => { socket.once('secureConnect', resolve); socket.once('error', reject); });
  socket.write(request, () => socket.destroy());
  for (let wait = 0; wait < 50 && h.db.records.length < 2; wait++) await new Promise(resolve => setTimeout(resolve, 50));
  assert.equal(h.db.records.length, 2);
  // The settlement is the same each time apart from `recordedAt`, which the 0124 definer ignores when it converges on the
  // stored receipt (PG-A).
  const settlementOf = (record: unknown[]) => ({ ...JSON.parse(String(record[2])) as Record<string, unknown>, recordedAt: undefined });
  assert.deepEqual([h.db.records[1]![0], h.db.records[1]![1], settlementOf(h.db.records[1]!)],
    [h.db.records[0]![0], h.db.records[0]![1], settlementOf(h.db.records[0]!)]);
  // No verifier on the socket is not a verification: the worker parks for reconciliation.
  await assert.rejects(createReceiptVerifyClient({ ...h.certs.trust, ...h.certs.worker, verifierUri, path: h.path + '.absent' })
    .verify(turn, h.envelope, h.observation), reconciliation);
});

// The concrete ports the managed loader registers (slice 2), built from the commissioned config's custody pins: the
// planner dispatch over the adapter wire, the receipts over the verifier wire. A lost dispatch ACK keeps the one start
// and its exact invocation; a replay never sends again.
void test('#574 I6d managed planner and receipt ports: built from custody pins; a lost dispatch ACK keeps the exact invocation', { timeout: 20_000 }, async t => {
  const directory = realpathSync(mkdtempSync(join(tmpdir(), 'claimed-ports-')));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const certs = brokerFixtureCertificates(directory);
  const { writeFileSync, mkdirSync, chmodSync } = await import('node:fs');
  const custody = join(directory, 'custody');
  mkdirSync(custody, { mode: 0o700 });
  chmodSync(custody, 0o700);
  for (const [name, bytes] of [['ca.crt', certs.trust.ca], ['worker.crt', certs.worker.cert], ['worker.key', certs.worker.key]] as const) {
    writeFileSync(join(custody, name), bytes, { mode: 0o600 });
  }
  const pinFiles = (peerUri: string, socket: string) => ({ caFile: join(custody, 'ca.crt'), caFingerprint: certs.trust.caFingerprint,
    certFile: join(custody, 'worker.crt'), keyFile: join(custody, 'worker.key'), peerUri, socket });
  const adapterPath = join(directory, 'adapter.sock');
  const config = { forbiddenRoots: [join(directory, 'share')], claimedIpc: { planner: pinFiles('urn:gogo:broker', adapterPath),
    verifier: pinFiles('urn:gogo:verifier', join(directory, 'verifier.sock')) } } as unknown as TelegramProductionConfig;
  // The adapter side: the compare-and-set lets one request through; the bind records the exact invocation and lease.
  const binds: { invocation: unknown; lease: string }[] = [];
  let posts = 0;
  let release!: () => void;
  const posted = new Promise<void>(resolve => { release = resolve; });
  let reached!: () => void;
  const inPost = new Promise<void>(resolve => { reached = resolve; });
  const answer: PlannerResult = { ok: true, receipt: { ...lost, providerRequestId: 'gen-1' }, proposal: { candidate: {} }, billedMicros: 50_000 };
  const adapter = await listenPlannerAdapter({ ...certs.trust, ...certs.broker, workerUri, path: adapterPath }, {
    dispatch: async (claimed: ClaimedTurn, lease: string): Promise<ClaimedDispatchOutcome> => {
      if (posts > 0) return { kind: 'refused' };
      posts += 1;
      reached();
      await posted;
      binds.push({ invocation: claimed.invocation, lease });
      return { kind: 'answered', result: answer };
    } });
  t.after(() => adapter.close());
  const dispatch = await telegramPlannerDispatchAdapter(config);
  const hangUp = new AbortController();
  const call = dispatch(turn, leaseId, 'Plan this objective', hangUp.signal);
  await inPost;
  hangUp.abort();
  await assert.rejects(call);
  release();
  for (let wait = 0; wait < 50 && binds.length < 1; wait++) await new Promise(resolve => setTimeout(resolve, 20));
  assert.equal(posts, 1);
  assert.deepEqual(binds, [{ invocation: turn.invocation, lease: leaseId }]);
  assert.deepEqual(await dispatch(turn, leaseId, 'Plan this objective', AbortSignal.timeout(5_000)), { kind: 'refused' });
  assert.equal(posts, 1);
  // The receipts port is the verifier client: with no verifier listening it parks, never verifies.
  const receipts = await telegramReceiptsAdapter(config);
  await assert.rejects(receipts.verify(turn, 'f'.repeat(64), { output: null, receipt: lost }), reconciliation);
  // The managed release module registers exactly these concrete ports (no stub) for the reasoning loader.
  const { telegramReasoningAdapters } = await import('../../src/entry/telegram-production-deployment.mts');
  assert.equal(telegramReasoningAdapters.plannerDispatch, telegramPlannerDispatchAdapter);
  assert.equal(telegramReasoningAdapters.receipts, telegramReceiptsAdapter);
  // A pin that does not hold (a fingerprint of another CA, a missing section, a group-readable key) refuses at load.
  for (const broken of [{ ...config, claimedIpc: { ...config.claimedIpc!, planner: { ...config.claimedIpc!.planner, caFingerprint: certs.otherTrust.caFingerprint } } },
    { ...config, claimedIpc: undefined }]) {
    await assert.rejects(telegramPlannerDispatchAdapter(broken), { message: 'telegram_production_claimed_ipc' });
  }
  chmodSync(join(custody, 'worker.key'), 0o640);
  await assert.rejects(telegramReceiptsAdapter(config), { message: 'telegram_production_claimed_ipc' });
});

// Review F-01: a request with the same turn ID but another invocation body never shares the stored invocation's answer;
// concurrently, only the stored invocation is verified.
void test('#574 I6d receipt verifier IPC: only the stored invocation is verified, even concurrently with another body', { timeout: 20_000 }, async t => {
  const h = await harness(t, 300);
  const other: ClaimedTurn = { ...turn, invocation: { ...turn.invocation, costCenterId: 'cost-center-2' } };
  const [stored, forged] = await Promise.allSettled([h.client.verify(turn, h.envelope, h.observation),
    h.client.verify(other, h.envelope, h.observation)]);
  assert.equal(stored.status, 'fulfilled');
  assert.ok(forged.status === 'rejected' && reconciliation(forged.reason), JSON.stringify(forged));
  assert.equal(h.reads(), 2);
});

// Review F-03: the commissioned scope allowlist applies before any lookup or readback.
void test('#574 I6d receipt verifier IPC: a valid turn outside the commissioned scopes reads nothing back', { timeout: 20_000 }, async t => {
  const h = await harness(t, 0, [{ ...gogo, productId: 'other-product' }]);
  await assert.rejects(h.client.verify(turn, h.envelope, h.observation), reconciliation);
  assert.deepEqual([h.reads(), h.db.lookups.length, h.counts().verifies, h.counts().records], [0, 0, 0, 0]);
  await assert.rejects(listenReceiptVerifier({ ...h.certs.trust, ...h.certs.broker, workerUri, path: h.path + '.none' },
    { verify: () => Promise.resolve() }, []), /claimed_reconciler_scopes_required/u);
});

// Review F-04: distinct outstanding verifications are capped apart from sockets. Workers that send and hang up again and
// again never start more than the cap; duplicates still join; accepted work finishes, and then new work is accepted.
void test('#574 I6d receipt verifier IPC: repeated disconnects cannot exceed the outstanding verification cap', { timeout: 30_000 }, async t => {
  const directory = mkdtempSync(join(tmpdir(), 'receipt-cap-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const certs = brokerFixtureCertificates(directory);
  const path = join(directory, 'verifier.sock');
  let started = 0;
  let finished = 0;
  let release!: () => void;
  const gate = new Promise<void>(resolve => { release = resolve; });
  const listener = await listenReceiptVerifier({ ...certs.trust, ...certs.broker, workerUri, path },
    { verify: async () => { started += 1; await gate; finished += 1; } }, [gogo]);
  t.after(() => listener.close());
  const observationOf = (n: number): ClaimedObservation => ({ output: { candidate: { n } }, receipt: lost });
  const sendAndHangUp = async (n: number) => {
    const json = JSON.stringify({ turn, envelopeDigest: 'a'.repeat(64), observation: observationOf(n) });
    const request = frame(1 + Buffer.byteLength(json));
    frameBody(request)[0] = receiptVerifyOpcode;
    frameBody(request).write(json, 1, 'utf8');
    const socket = connect({ ca: certs.trust.ca, cert: certs.worker.cert, key: certs.worker.key, path,
      minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', checkServerIdentity: () => undefined });
    await new Promise<void>((resolve, reject) => { socket.once('secureConnect', resolve); socket.once('error', reject); });
    await new Promise<void>(resolve => socket.write(request, () => { socket.destroy(); resolve(); }));
  };
  for (let round = 0; round < 3; round++) {
    for (let n = 0; n < receiptVerifyOutstandingCap; n++) await sendAndHangUp(round * 100 + n);
  }
  for (let wait = 0; wait < 40 && started < receiptVerifyOutstandingCap; wait++) await new Promise(resolve => setTimeout(resolve, 25));
  await new Promise(resolve => setTimeout(resolve, 200));
  assert.equal(started, receiptVerifyOutstandingCap);
  // A duplicate of accepted work joins it (no new start) and waits for its answer.
  const client = createReceiptVerifyClient({ ...certs.trust, ...certs.worker, verifierUri, path });
  const joined = client.verify(turn, 'a'.repeat(64), observationOf(0));
  // New distinct work while at the cap is refused for reconciliation, not queued.
  await assert.rejects(client.verify(turn, 'a'.repeat(64), observationOf(999)), reconciliation);
  assert.equal(started, receiptVerifyOutstandingCap);
  release();
  await joined;
  for (let wait = 0; wait < 40 && finished < receiptVerifyOutstandingCap; wait++) await new Promise(resolve => setTimeout(resolve, 25));
  assert.equal(finished, receiptVerifyOutstandingCap);
  await client.verify(turn, 'a'.repeat(64), observationOf(999));
  assert.equal(started, receiptVerifyOutstandingCap + 1);
});

// Review F-05: a duplicate verification after the UTC month turned settles on the generation's billing period and
// converges on the one stored receipt.
void test('#574 I6d receipt verifier IPC: a replay across a UTC month boundary converges on one receipt', { timeout: 20_000 }, async t => {
  const h = await harness(t);
  t.mock.timers.enable({ apis: ['Date'], now: Date.parse('2026-12-31T23:59:59.000Z') });
  await h.client.verify(turn, h.envelope, h.observation);
  t.mock.timers.setTime(Date.parse('2027-01-01T00:00:05.000Z'));
  await h.client.verify(turn, h.envelope, h.observation);
  t.mock.timers.reset();
  assert.equal(h.db.records.length, 2);
  const period = (record: unknown[]) => (JSON.parse(String(record[2])) as { cost: { billingPeriod: string } }).cost.billingPeriod;
  assert.deepEqual(h.db.records.map(period), ['2026-12', '2026-12']);
});

// Review F-06: the service entry. `startPlannerVerifier` serves the receipt endpoint while its reconciliation poll runs
// (custody-read verifier keys, the commissioned scopes, the Owner's sink); on abort the poll ends and the listener closes.
void test('#574 I6d planner verifier service: verifies through its socket while polling, and closes it on abort', { timeout: 30_000 }, async t => {
  const { writeFileSync, mkdirSync, chmodSync } = await import('node:fs');
  const { startPlannerVerifier } = await import('../../deploy/g5/host/g5-planner-verifier.ts');
  const directory = realpathSync(mkdtempSync(join(tmpdir(), 'verifier-service-')));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const certs = brokerFixtureCertificates(directory);
  const keys = join(directory, 'keys');
  mkdirSync(keys, { mode: 0o700 });
  chmodSync(keys, 0o700);
  for (const [name, value] of [['planner.key', 'planner-key'], ['management.key', 'management-key'], ['read.key', 'read-key']] as const) {
    writeFileSync(join(keys, name), value, { mode: 0o600 });
  }
  const providers = { planner: { keyFile: join(keys, 'planner.key'), capMicros: 1_000_000 }, privacyReviewId: 'review-1',
    verifier: { managementKeyFile: join(keys, 'management.key'), readKeyFile: join(keys, 'read.key'), plannerKeyHash: 'planner-key-hash' } };
  const provider = fakeOpenRouter();
  provider.generations.set('gen-fake-1', { id: 'gen-fake-1', session_id: claimedDispatchCorrelation(turn.invocation.invocationId, leaseId),
    model, total_cost: 0.05, created_at: '2026-12-25T00:10:00.000Z', finish_reason: 'stop', tokens_prompt: 10, tokens_completion: 5 });
  const db = verifierPool(() => 'gen-fake-1');
  const first = await openRouterGenerationReadback('read-key', provider.fetcher)('gen-fake-1', AbortSignal.timeout(5_000));
  assert.equal(first.kind, 'terminal');
  const observation: ClaimedObservation = { output: { candidate: {} }, receipt: first.kind === 'terminal' ? first.receipt : lost, billedUsd: 0.05 };
  const envelope = sha256(Buffer.from(canonicalize(1, observation)));
  const path = join(directory, 'verifier.sock');
  const stop = new AbortController();
  const events: string[] = [];
  const service = startPlannerVerifier({ pool: db.pool, environmentId, scopes: [gogo], providers, forbiddenKeyPaths: [join(directory, 'share')],
    sink: alert => Promise.resolve(alert.alertId), intervalMs: 50, signal: stop.signal, report: event => events.push(event.code),
    fetcher: provider.fetcher, receiptPin: { ...certs.trust, ...certs.broker, workerUri, path } });
  // However the test ends, the service is stopped (a failed assertion must not leave the poll running).
  t.after(() => { stop.abort(); return service.catch(() => undefined); });
  const client = createReceiptVerifyClient({ ...certs.trust, ...certs.worker, verifierUri, path });
  let verified = false;
  for (let attempt = 0; attempt < 40 && !verified; attempt++) {
    verified = await client.verify(turn, envelope, observation).then(() => true, () => false);
    if (!verified) await new Promise(resolve => setTimeout(resolve, 50));
  }
  assert.ok(verified);
  assert.equal(db.records.length, 1);
  for (let wait = 0; wait < 40 && db.polls.length < 2; wait++) await new Promise(resolve => setTimeout(resolve, 25));
  assert.ok(db.polls.length >= 2, 'the poll ran beside the endpoint');
  assert.deepEqual(events, []);
  stop.abort();
  await service;
  // Closed: nothing answers on the socket any more.
  await assert.rejects(client.verify(turn, envelope, observation), reconciliation);
  assert.equal(db.records.length, 1);
});
