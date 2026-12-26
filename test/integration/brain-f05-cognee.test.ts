// #576 B1 F-05 oracle on the real compose stack (deploy/cognee/f05: gate image FROM the pinned Cognee digest, collector,
// TLS front, PostgreSQL). Runs only in the integration-cognee lane after `run-oracle.sh build|pki|up`, with
// V2_COGNEE_IT=1, F05_RUN_DIR and F05_BUILD_DIR set; with V2_COGNEE_IT=1 a missing stack fails, it never skips.
//
// Commit 1 of the oracle design (night/brainb1-oracle-design.md): native auth on the shared gate origin (decision 1),
// SNI from the pin through the front (decision 2), and the native user, seed and registration export from a real
// cognify (decisions 5 and 6). Commit 2 adds the cells this stack runs deterministically without the GoGo issuance
// chain: an acknowledged collector boundary after setup reads, the direct-route binding rejections at the gate
// (A = 0 by ledger, E = 0 by recorder, one front attempt each) and the admin-listener search refusal.
//
// The seeded chain (brain-f05-chain.ts, decision 6 disposition: tenants via tenant-seed-fixture.ts, D2 via
// brain-d2-fixture.ts) runs the decision 3 control per mode and per D source (ticket, JWT): R/A/E/U = 1/1/1/1 on the seed, strict bounds, one send.
// U is measured at the adapter boundary (openSealedSearch + hit mapping onto the registered chunk).
//
// Decision 3 barrier cells (brain-f05-barrier.ts: oracle-held PG locks, arrived proven by pg_blocking_pids, watchdog
// below command_timeout): late R, late spend (exp < D and exp = D), A->C resumed after D, C->E with the E receipt sample held
// past D and discard, two receiver replicas on one ledger racing one frame, the spent token replayed directly at the gate,
// restart with the ledger intact and frame replays through receivers, crash before E (receiver killed after R; gate
// ledger session killed at C) and lost ACK after E (receiver killed while confirming the receipt), each with a
// recovery replay that adds 0/0/0/0, and both revoke orders around one real
// credential revoke (last, since it ends the reader).
//
// Decision 4, real U (brain-f05-use.ts, commit 4a): the production Brain composition (createProductionBrain ->
// createBrainTurns, PG executions/authority/snapshots/audit, ContextCollector on the cited artifact, the broker as
// credential provider, createCogneeBrainRoutes over the ingress IPC client) inside MockActivityEnvironment, so the
// ticket binds Context.current()'s identity. U = the gateway's observeUse event per invocation, correlated with the
// frame, the ledger result digest, the bytes the adapter received and the recorded outcome: control 1/1/1/1 per mode and
// D source; the third revoke order (parked after response and citation read, revoke, release -> 1/1/1/0 with a
// discard) shares the suite's one credential revoke with revoke-first.
//
// The migration 0111 ledger cases (brain-receiver-ledger.ts) run first as five direct cases of this suite.
//
// Commit 4b (night/brainb1-4b-design-r2.md) closes the suite with eight direct real-Temporal cases
// (brain-f05-temporal-cases.ts): a supervised topology with a persistent Workflow worker, killable reasoning workers on
// the production queue (production GoalOrder + createProductionReasoning), `runRecoveryTurn` under
// `activityDefaults.reasoning`; success x4, receiver/gate/worker deaths, use/spend/final-use revokes on three more native
// readers, and Temporal cancellation before forward and before final use.
//
// The protected read itself after D (F-04, a real late read, not only a late receipt) holds C after its predicate at
// its foreign-key check into brain_admission_spends, so C commits, and the first read starts, only after D.
//
// Not yet in this suite, with the reason and where each runs:
// - Equality at D / token expiry tick, clock step, suspend/resume, deployed-topology route inventory: mini lane
//   (brain-real) on the isolated deployment; CI only checks fail-closed on missing evidence.
import assert from 'node:assert/strict';
import { createPrivateKey, generateKeyPairSync, randomUUID, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { test } from 'node:test';
import { createBrainNativeAuthEndpoint } from '../../src/brain/broker-native-auth.ts';
import { createBrainIngressClient } from '../../src/brain/ingress-ipc-client.ts';
import { listenBrainIngress } from '../../src/brain/ingress-ipc-server.ts';
import { admissionHeader } from '../../src/brain/receiver.ts';
import { mintAdmissionToken } from '../../src/brain/receiver-token.ts';
import type { AdmissionIssuer, AdmissionScope } from '../../src/brain/receiver-token.ts';
import { searchBodyBytes } from '../../src/brain/receiver-wire.ts';
import type { ReceiverFrame } from '../../src/brain/receiver-wire.ts';
import { sha256 } from '../../src/contracts/digests.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { brokerFixtureCertificates } from './broker-ipc-fixture.ts';
import { f05BarrierPool, gateApplication, LockHold, receiverLogin, statementGone, waitFor, withHolds } from './brain-f05-barrier.ts';
import type { Arrival } from './brain-f05-barrier.ts';
import { startF05Chain, tapAdmissionTokens } from './brain-f05-chain.ts';
import { registerLedgerCases } from './brain-receiver-ledger.ts';
import type { F05Chain } from './brain-f05-chain.ts';
import { startF05Use } from './brain-f05-use.ts';
import type { F05Use, RealUse } from './brain-f05-use.ts';
import { bootstrapF05Postgres, classifyWorkerReplies, collectorBoundary, collectorWindow, exportF05Registrations, f05Call, f05NativeEmail,
  f05NativeJwtLifetimeSeconds, f05Operations, frontAttempts, loadF05Stack, observedReads, seedF05Native, seedF05Readers, waitF05Ready,
  waitForLines } from './brain-f05-stack.ts';
import type { F05Reader, F05Registration, F05Stack, NativeSeed } from './brain-f05-stack.ts';
import { registerF05TemporalCases } from './brain-f05-temporal-cases.ts';

const optedIn = process.env.V2_COGNEE_IT === '1';
// Short documents with passages that differ per tenant/dataset; positive and negative retrieval checks use them.
export const f05SeedDocuments = [
  { name: 'f05-tenant-gogo.txt', text: 'GoGo F05 marker: the harbour ferry for tenant gogo sails at nine.' },
  { name: 'f05-tenant-gogo-policy.txt', text: 'GoGo F05 policy: tenant gogo keeps the ferry ledger sealed.' },
] as const;

function imageDigest(buildDir: string) {
  const line = readFileSync(join(buildDir, 'images.env'), 'utf8').split('\n').find(entry => entry.startsWith('gate_image='));
  const match = /^gate_image=sha256:([0-9a-f]{64})$/.exec(line ?? '');
  assert.ok(match, 'images.env gate_image');
  return match[1]!;
}

void test('B1 F-05 Cognee oracle: native auth, SNI and registration on the real stack', {
  skip: optedIn ? false : 'Set V2_COGNEE_IT=1 (npm run test:cognee:it)',
  timeout: 20 * 60_000,
}, async t => {
  const runDir = process.env.F05_RUN_DIR;
  const buildDir = process.env.F05_BUILD_DIR;
  assert.ok(runDir && buildDir, 'F05_RUN_DIR and F05_BUILD_DIR are required in the cognee lane');
  // Phase 1 (4b design B2): the five migration-0111 ledger cases, direct cases of this suite, on their own PostgreSQL
  // container that the last of them tears down before the stack's pools open.
  await registerLedgerCases(t);
  const stack: F05Stack = loadF05Stack(runDir);
  await waitF05Ready(stack);
  // The gate's ledger functions exist only once the compose PostgreSQL is provisioned like PG-A.
  const admin: ConnectionPool = await bootstrapF05Postgres(stack);
  t.after(() => admin.end());
  const front = (path: string, options: Parameters<typeof f05Call>[3] = {}) => f05Call(stack, stack.frontOrigin, path, options);
  let seed: NativeSeed | undefined;
  let servedOpenApi: unknown;
  let servedOpenApiText = '';
  let registrations: F05Registration[] = [];
  // 4b: three more native readers (cases 5, 6 and 7 each revoke one), commissioned in the one inventory up front.
  let extraReaders: F05Reader[] = [];
  // Built once by the control step on the suite context (its pools and receivers live until the suite ends).
  let chain: F05Chain | undefined;

  await t.test('B1 F-05 front routes the pinned SNI to the gate and refuses any other name', async () => {
    const openApi = await front('/openapi.json');
    assert.equal(openApi.status, 200);
    servedOpenApiText = openApi.body.toString('utf8');
    servedOpenApi = JSON.parse(servedOpenApiText);
    assert.ok((servedOpenApi as { paths?: Record<string, unknown> }).paths?.['/api/v1/users/me'], 'served OpenAPI has /users/me');
    await assert.rejects(front('/openapi.json', { servername: 'other.f05.internal' }), 'unknown SNI has no route');
    // The real ingress dialer: IP-dialled front origin, SNI and exact SAN from the pin (decision 2).
    const directory = await mkdtemp('/tmp/v2-f05-ingress-');
    t.after(() => rm(directory, { recursive: true, force: true }));
    const pki = brokerFixtureCertificates(directory);
    const path = directory + '/ingress.sock';
    const listener = await listenBrainIngress({
      pin: { ...pki.trust, ...pki.wrongBroker, path, environment: 'f05', workers: [{ caFingerprint: pki.trust.caFingerprint,
        uri: 'urn:gogo:worker', environment: 'f05', workerLogin: 'f05_worker', workloadId: 'f05' }] },
      openApiPins: [{ ca: stack.gateCa, caFingerprint: stack.gateCaFingerprint, origin: stack.frontOrigin,
        serverIdentity: stack.gateIdentity }],
    });
    try {
      const client = createBrainIngressClient({ ...pki.trust, ...pki.worker, path, ingressUri: 'urn:gogo:ingress' });
      const response = await client.openApi(new URL('/openapi.json', stack.frontOrigin), AbortSignal.timeout(30_000));
      assert.equal(response.status, 200);
      assert.deepEqual(JSON.parse(Buffer.from(await response.arrayBuffer()).toString('utf8')), servedOpenApi);
    } finally {
      await listener.close();
    }
    await waitForLines(stack.frontAttempts, [new RegExp(`sni=${stack.gateIdentity.replaceAll('.', '\\.')} upstream=\\S+:8443`),
      /sni=other\.f05\.internal upstream=127\.0\.0\.1:9/]);
  });

  await t.test('B1 F-05 native user is registered once in a fresh volume and the seed registers from real cognify', async () => {
    seed = await seedF05Native(stack, 'f05-' + stack.runId, f05SeedDocuments);
    registrations = await exportF05Registrations(stack, seed);
    extraReaders = await seedF05Readers(stack, seed, ['r5', 'r6', 'r7']);
    for (const document of f05SeedDocuments) {
      assert.ok(registrations.some(entry => entry.sourceName === document.name), document.name);
    }
    t.diagnostic(`f05 registrations=${registrations.length} dataset=${seed.datasetId}`);
    // A second registration of the same address is refused: an existing account never becomes the native user.
    const again = await f05Call(stack, stack.adminOrigin, '/api/v1/auth/register', { client: stack.operator, method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: Buffer.from(JSON.stringify({ email: f05NativeEmail, password: 'f05-second-registration' })) });
    assert.equal(again.status, 400);
  });

  await t.test('B1 F-05 gate authorizes native auth only for the pinned broker leaf and search only for receivers', async () => {
    assert.ok(seed, 'seed step ran');
    const { username, password } = JSON.parse(readFileSync(seed.credentialFile, 'utf8')) as { username: string; password: string };
    const form = Buffer.from(new URLSearchParams({ username, password }).toString());
    const login = (client: Exclude<NonNullable<Parameters<typeof f05Call>[3]>['client'], undefined>, method = 'POST') => front('/api/v1/auth/login', { method, client,
      headers: { 'content-type': 'application/x-www-form-urlencoded' }, ...(method === 'POST' ? { body: form } : {}) });
    // RED cells: anonymous, receiver, same-CA unpinned broker and wrong method never reach Cognee's login.
    assert.equal((await login(null)).status, 403);
    assert.equal((await login(stack.receivers[0])).status, 403);
    assert.equal((await login(stack.unpinnedBroker)).status, 403);
    assert.equal((await login(stack.broker, 'GET')).status, 403);
    assert.equal((await front('/api/v1/auth/register', { method: 'POST', client: stack.broker,
      headers: { 'content-type': 'application/json' }, body: Buffer.from('{}') })).status, 404);
    const search = Buffer.from(JSON.stringify({ datasetIds: [seed.datasetId], searchType: 'CHUNKS', query: 'ferry', topK: 1 }));
    for (const client of [null, stack.broker, stack.unpinnedReceiver]) {
      assert.equal((await front('/api/v1/search', { method: 'POST', client, body: search,
        headers: { 'content-type': 'application/json' } })).status, 403, 'search refused before any admission check');
    }
    // GREEN: the real broker endpoint logs in through the front with its own leaf and reads its native identity.
    const endpoint = createBrainNativeAuthEndpoint({
      ca: stack.gateCa, caFingerprint: stack.gateCaFingerprint, origin: stack.frontOrigin, serverIdentity: stack.gateIdentity,
      providerInstance: 'cognee-f05', endpointId: 'cognee-f05-gate', audience: 'fastapi-users:auth',
      imageDigest: imageDigest(buildDir), servedOpenApi, client: stack.broker,
      credentialMounts: new Map([['credref:f05-native', seed.credentialFile]]),
    });
    assert.ok(endpoint);
    const jwt = await endpoint.login('credref:f05-native', AbortSignal.timeout(30_000), Date.now() + 30_000);
    const me = await endpoint.self(jwt, AbortSignal.timeout(30_000), Date.now() + 30_000) as Record<string, unknown>;
    assert.equal(me.id, seed.nativeId);
    assert.equal(me.is_active, true);
    assert.equal(me.is_superuser, false);
    // Without the broker leaf the same call is anonymous to the gate.
    const anonymous = createBrainNativeAuthEndpoint({
      ca: stack.gateCa, caFingerprint: stack.gateCaFingerprint, origin: stack.frontOrigin, serverIdentity: stack.gateIdentity,
      providerInstance: 'cognee-f05', endpointId: 'cognee-f05-gate', audience: 'fastapi-users:auth',
      imageDigest: imageDigest(buildDir), servedOpenApi, credentialMounts: new Map([['credref:f05-native', seed.credentialFile]]),
    });
    await assert.rejects(anonymous!.login('credref:f05-native', AbortSignal.timeout(30_000), Date.now() + 30_000),
      { message: 'brain_read_denied' });
    // No credential in the evidence the run keeps.
    for (const file of [stack.frontAttempts, stack.collectorLog]) {
      const evidence = readFileSync(file, 'utf8');
      assert.equal(evidence.includes(password), false, file);
      assert.equal(evidence.includes(jwt), false, file);
    }
  });
  await t.test('B1 F-05 direct route: the admin listener never runs a search, even for the dataset owner', async () => {
    assert.ok(seed, 'seed step ran');
    const boundary = await collectorBoundary(stack);
    const response = await f05Call(stack, stack.adminOrigin, '/api/v1/search', { client: stack.operator, method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer ' + await seed.token() },
      body: searchBodyBytes({ datasetIds: [seed.datasetId], searchType: 'CHUNKS', queryText: 'ferry', topK: 1 }) });
    assert.notEqual(response.status, 200, 'refused by the patched retrieval');
    assert.equal(response.body.includes('ferry'), false, 'no passage in the refusal');
    await collectorBoundary(stack);
    const window = collectorWindow(stack, boundary);
    assert.equal(window.complete, true);
    assert.equal(window.entries.filter(event => event.listener === 'admin' && event.path === '/api/v1/search').length, 1);
    assert.deepEqual(window.reads, [], 'refused before the first protected read');
    t.diagnostic(`f05 admin-search status=${response.status} E=0`);
  });
  // Decision 3 control: one fresh invocation per mode through broker -> ingress -> receiver -> front -> gate -> Cognee.
  // Both D sources: a 25 s ticket under the 50 s native JWT (D = ticket), and the default 240 s ticket over it
  // (D = JWT exp). JWT_LIFETIME_SECONDS is a pinned compose value, never a clock or token change.
  await t.test('B1 F-05 seeded control: each mode runs R/A/E/U = 1/1/1/1 on the seed, once, inside D', async () => {
    assert.ok(seed, 'seed step ran');
    const target = registrations.find(entry => entry.sourceName === f05SeedDocuments[0].name);
    assert.ok(target, 'the marker document has a persisted chunk');
    const sourceText = f05SeedDocuments.find(document => document.name === target.sourceName)?.text;
    assert.ok(sourceText, 'the registered chunk names its seed document');
    const built: F05Chain = await startF05Chain(t, stack, admin, { seed, registered: target, openApi: servedOpenApiText,
      servedOpenApi, imageDigest: imageDigest(buildDir), sourceText, readers: extraReaders });
    chain = built;
    for (const [mode, source] of [['CHUNKS', 'ticket'], ['CHUNKS', 'jwt'], ['CHUNKS_LEXICAL', 'ticket'],
      ['CHUNKS_LEXICAL', 'jwt']] as const) {
      const label = `${mode}/${source}`;
      const before = (await built.ledger()).length;
      const sendsBefore = built.sends.count;
      const loginsBefore = built.logins.count;
      const boundary = await collectorBoundary(stack);
      const result = await built.dispatchOnce(`control-${mode.toLowerCase()}-${source}`, { mode, topK: 1,
        query: 'harbour ferry for tenant gogo sails at nine' }, source === 'ticket' ? new Date(Date.now() + 25_000) : undefined);
      // The read sequence prints before any assertion, so a 502/503 run still shows what the gate observed.
      await collectorBoundary(stack);
      const window = collectorWindow(stack, boundary);
      t.diagnostic(`f05 control ${label} status=${result.status} reads ` + JSON.stringify(window.reads.map(event =>
        `${event.session ?? '?'}:${event.op ?? '?'}:${String(event.dispatch ?? null)}`)));
      const jwtExp = (JSON.parse(Buffer.from(result.jwt.split('.')[1] ?? '', 'base64url').toString('utf8')) as { exp: number }).exp;
      assert.ok(jwtExp * 1_000 <= Date.now() + (f05NativeJwtLifetimeSeconds + 5) * 1_000, label + ': pinned JWT lifetime');
      assert.equal(result.status, 200, label + ': released');
      // U at the adapter boundary: the receipt binds the bytes, and the one hit is the registered seed passage.
      const opened = built.openResult(result);
      assert.equal(opened.kind, 'ok', label + ': sealed receipt opens');
      assert.ok(opened.kind === 'ok');
      assert.equal(opened.datasetId, seed.datasetId);
      assert.equal(opened.verified, 1, label + ': exactly the seeded chunk');
      // R/A/E from the ledger: one row each for this dispatch, admitted and timely, bounds strict.
      const rows = await built.ledger();
      assert.equal(rows.length, before + 1, label + ': R = 1');
      const row = rows.at(-1)!;
      assert.equal(row.spend, 'admitted', label + ': A = 1');
      assert.equal(row.execution, 'timely', label + ': E = 1');
      assert.equal(row.result_digest, opened.resultDigest, label + ': E binds the released bytes');
      assert.ok(row.witnessed_upper && row.witnessed_upper < row.token_expires_at, label + ': upper(A) < exp');
      assert.ok(row.token_expires_at <= row.deadline, label + ': exp <= D');
      assert.ok(row.executed_upper && row.executed_upper < row.deadline, label + ': upper(E) < D');
      if (source === 'ticket') {
        assert.ok(result.deadline < jwtExp * 1_000, label + ': ticket ends before the JWT');
        assert.equal(row.deadline.getTime(), result.deadline, label + ': D is the ticket deadline');
      } else {
        assert.ok(jwtExp * 1_000 < result.deadline, label + ': JWT ends before the ticket');
        assert.equal(row.deadline.getTime(), jwtExp * 1_000, label + ': D is the JWT expiry');
      }
      // Zero resend: one prepared send, one search request at the gate, every correlated read on this dispatch.
      assert.equal(built.sends.count - sendsBefore, 1, label + ': one send');
      assert.equal(window.complete, true, label + ': collector window complete');
      const searches = window.entries.filter(event => event.listener === 'gate' && event.path === '/api/v1/search');
      assert.equal(searches.length, 1, label + ': one search reached Cognee');
      assert.equal(searches[0]?.dispatch, row.dispatch_id, label + ': recorder dispatch = ledger dispatch');
      assert.equal(window.entries.filter(event => event.listener === 'gate' && event.path === '/api/v1/auth/login').length,
        built.logins.count - loginsBefore, label + ': one native login per broker call');
      // F-06: every protected read is this dispatch's, the recorder saw the mode's operation, and E names it.
      if (mode === 'CHUNKS_LEXICAL') {
        const prefix = window.replies.slice(0, 2);
        assert.deepEqual(prefix.map(event => [event.session, event.op]),
          [['KuzuSubprocessSession', 12], ['KuzuSubprocessSession', 12]], label + ': shared is_empty prefix');
        assert.equal(classifyWorkerReplies(prefix), 'unmatched', label + ': prefix alone cannot prove lexical retrieval');
      }
      assert.equal(observedReads(window, row.dispatch_id, mode, label), row.backend_operation, label + ': E names the observed operation');
      t.diagnostic(`f05 control ${label} R/A/E/U=1/1/1/1 reads=${window.reads.length} dispatch=${row.dispatch_id}`);
    }
  });
  // ---- Decision 3 barrier cells (night/brainb1-oracle-design.md table; ADR 0006 :38-49 counting). ----
  // Each cell: a PG lock held by an oracle session ahead of the target statement, `arrived` proven from
  // pg_stat_activity + pg_blocking_pids (that exact candidate backend waits on that exact holder) before release,
  // watchdog < command_timeout. R/A/E from whole-ledger deltas (every row, any dispatch), E also from the collector
  // window (gate search entries and dataset reads, correlated or not), U at the caller: a released 200 whose sealed
  // receipt opens onto the seeded chunk. Revoke cells end the reader's credential, so they run last.
  const barrierPool = f05BarrierPool(stack);
  t.after(() => barrierPool.end());
  const query = 'harbour ferry for tenant gogo sails at nine';
  const gateSearches = (window: ReturnType<typeof collectorWindow>) =>
    window.entries.filter(event => event.listener === 'gate' && event.path === '/api/v1/search');
  type Dispatched = Awaited<ReturnType<F05Chain['dispatch']>>;
  /** U at the caller: 1 only for a released 200 whose receipt opens onto exactly the registered seed chunk. */
  const used = (built: F05Chain, result: Dispatched) => {
    if (result.outcome.kind !== 'response' || result.outcome.status !== 200) return 0;
    const opened = built.openResult({ bytes: result.outcome.bytes, sealedBody: result.sealedBody, mode: result.mode,
      deadline: result.deadline });
    return opened.kind === 'ok' && opened.verified === 1 ? 1 : 0;
  };
  const describe = (result: Dispatched) => result.outcome.kind === 'response' ? `status=${result.outcome.status}`
    : `error=${result.outcome.error}`;
  /** A deadline D about `ms` ahead: on a whole second (token exp = D) or 437 ms past one (exp = trunc(D) < D). */
  const deadlineIn = (ms: number, wholeSecond: boolean) => {
    const base = Math.ceil((Date.now() + ms) / 1_000) * 1_000;
    return new Date(wholeSecond ? base : base + 437);
  };
  const tokenExpiry = (deadline: Date) => Math.floor(deadline.getTime() / 1_000) * 1_000;
  /** Runs one cell between two acknowledged collector boundaries and returns the whole-ledger and collector deltas. */
  async function measured<T>(built: F05Chain, run: () => Promise<T>) {
    const before = await built.totals();
    const sendsBefore = built.sends.count;
    const boundary = await collectorBoundary(stack);
    const value = await run();
    await collectorBoundary(stack);
    const window = collectorWindow(stack, boundary);
    const after = await built.totals();
    return { value, window, sends: built.sends.count - sendsBefore, searches: gateSearches(window).length,
      reads: window.reads.length, R: after.reservations - before.reservations, A: after.spends - before.spends,
      E: after.receipts - before.receipts };
  }
  const ledgerRow = async (built: F05Chain, dispatchId: string | undefined) => {
    assert.ok(dispatchId, 'the dispatch reached the receiver hop (frame observed)');
    return (await built.ledger()).find(row => row.dispatch_id === dispatchId);
  };
  const arrivedLine = (label: string, arrival: Arrival) =>
    `f05 barrier ${label} pid=${arrival.pid} user=${arrival.user} app=${arrival.application} waits_on=${arrival.waitingOn} `
    + `blockers=${arrival.blockers.join('/')} at=${new Date(arrival.observedAt).toISOString()}`;

  // F-05: every negative differs from an admissible request in exactly one thing. The chain reserves and mints a real
  // admission (the receiver's request to the gate is withheld before any byte leaves, so R stands minted and unspent);
  // the oracle then presents that admission with one defect at a time, each with the genuine bearer, body and pinned
  // receiver leaf unless the defect is that very input. A = 0 and no gate-listener entry across all negatives, then the
  // genuine admission itself admits once (R/A/E = 1/1/1): each refusal came from the check its defect targets, not from
  // a missing reservation.
  let admissible: ReceiverFrame | undefined;
  await t.test('B1 F-05 direct route: forged, mis-bound and unreserved admission tokens at the gate admit and read nothing',
    async () => {
      assert.ok(chain && seed, 'chain built by the control step');
      const built = chain;
      const tap = tapAdmissionTokens({ withhold: true });
      let result: Dispatched;
      try {
        result = await built.dispatch('direct-route', { mode: 'CHUNKS', topK: 1, query }, new Date(Date.now() + 40_000));
      } finally {
        tap.restore();
      }
      const frame = result.frame;
      assert.ok(frame, 'frame observed');
      admissible = frame;
      assert.deepEqual(result.outcome, { kind: 'error', error: 'unavailable' }, 'the withheld forward is an unknown outcome');
      assert.equal(tap.tokens.length, 1, 'one admission minted');
      const [genuine] = tap.tokens;
      assert.ok(genuine);
      assert.ok(genuine.cert.equals(stack.receivers[0].cert), 'minted for the pinned receiver leaf');
      const row = await ledgerRow(built, frame.dispatchId);
      assert.ok(row && row.spend === null, 'R minted, not spent');
      const claims = JSON.parse(Buffer.from(genuine.token.split('.')[1] ?? '', 'base64url').toString('utf8')) as {
        jti: string; rsv: string; dsp: string; rqd: string; cnf: string; ddl: number; scp: AdmissionScope };
      const issuer: AdmissionIssuer = { issuer: stack.issuer, kid: stack.kid, privateKey: createPrivateKey(stack.admissionKey) };
      const peer = (pem: { cert: Buffer }) => sha256(new X509Certificate(pem.cert).raw);
      const otherBody = searchBodyBytes({ datasetIds: [seed.datasetId], searchType: 'CHUNKS', queryText: query, topK: 2 });
      // Same reservation, dispatch and jti as the genuine admission unless the override is the defect.
      const remint = (overrides: Partial<{ issuer: AdmissionIssuer; audience: string; peer: string; bytes: Uint8Array;
        reservationId: string; deadline: number }> = {}) => mintAdmissionToken(overrides.issuer ?? issuer, {
        audience: overrides.audience ?? stack.audience, reservationId: overrides.reservationId ?? claims.rsv,
        dispatchId: claims.dsp, requestDigest: overrides.bytes ? sha256(overrides.bytes) : claims.rqd,
        peerDigest: overrides.peer ?? claims.cnf, deadline: overrides.deadline ?? claims.ddl, scope: claims.scp,
      }, Date.now(), claims.jti).token;
      const otherKey = generateKeyPairSync('ed25519').privateKey;
      const expiring = remint({ deadline: Date.now() + 1_200 });
      await new Promise(resolve => setTimeout(resolve, 2_500));
      const body = Buffer.from(frame.body);
      // [label, token or null, presenting leaf, body, authorization or null].
      const cases: [string, string | null, { cert: Buffer; key: Buffer }, Buffer, string | null][] = [
        ['unreserved, otherwise valid', remint({ reservationId: randomUUID() }), stack.receivers[0], body, frame.bearer],
        ['signature by another key', remint({ issuer: { ...issuer, privateKey: otherKey } }), stack.receivers[0], body, frame.bearer],
        ['unknown kid', remint({ issuer: { ...issuer, kid: 'f05-other-kid' } }), stack.receivers[0], body, frame.bearer],
        ['other issuer', remint({ issuer: { ...issuer, issuer: 'urn:gogo:f05:other' } }), stack.receivers[0], body, frame.bearer],
        ['other audience', remint({ audience: 'urn:gogo:f05:other-gate' }), stack.receivers[0], body, frame.bearer],
        ['bound to the other receiver leaf', remint({ peer: peer(stack.receivers[1]) }), stack.receivers[0], body, frame.bearer],
        ['presented by the other pinned receiver leaf', genuine.token, stack.receivers[1], body, frame.bearer],
        ['bytes differ from the bound digest', genuine.token, stack.receivers[0], otherBody, frame.bearer],
        ['body scope differs from the token scope', remint({ bytes: otherBody }), stack.receivers[0], otherBody, frame.bearer],
        ['expired at the gate clock', expiring, stack.receivers[0], body, frame.bearer],
        ['no admission header', null, stack.receivers[0], body, frame.bearer],
        ['unpinned same-CA receiver leaf', remint({ peer: peer(stack.unpinnedReceiver) }), stack.unpinnedReceiver, body, frame.bearer],
        // F-01: the bearer is part of the admission. Missing, or another native credential, burns nothing.
        ['no bearer', genuine.token, stack.receivers[0], body, null],
        ['another native bearer', genuine.token, stack.receivers[0], body, 'Bearer f05.other.native-jwt'],
      ];
      const attemptsBefore = frontAttempts(stack).length;
      const before = await built.totals();
      const boundary = await collectorBoundary(stack);
      for (const [label, token, client, bytes, bearer] of cases) {
        const response = await front('/api/v1/search', { method: 'POST', client, body: bytes, headers: {
          'content-type': 'application/json', ...(token ? { [admissionHeader]: token } : {}),
          ...(bearer ? { authorization: bearer } : {}) } });
        assert.equal(response.status, 403, label);
        assert.equal(response.body.length, 0, label + ': nothing released');
      }
      await collectorBoundary(stack);
      const window = collectorWindow(stack, boundary);
      const after = await built.totals();
      assert.deepEqual([after.reservations - before.reservations, after.spends - before.spends,
        after.receipts - before.receipts], [0, 0, 0], 'negatives add R/A/E = 0/0/0');
      assert.equal(window.complete, true, 'collector window has no gap or restart');
      assert.deepEqual(window.entries.filter(event => event.listener === 'gate'), [], 'no negative reached Cognee');
      assert.deepEqual(window.reads, [], 'no dataset read, correlated or not');
      assert.equal((await ledgerRow(built, frame.dispatchId))?.spend, null, 'the admission is still unspent');
      // The genuine admission, as the receiver would have sent it, admits exactly once.
      const control = await measured(built, () => front('/api/v1/search', { method: 'POST', client: stack.receivers[0], body,
        headers: { 'content-type': 'application/json', [admissionHeader]: genuine.token, authorization: frame.bearer } }));
      assert.equal(control.value.status, 200, 'the otherwise admissible request is admitted');
      assert.deepEqual([control.R, control.A, control.E, control.searches], [0, 1, 1, 1], 'one A, one E, one search');
      const spent = await ledgerRow(built, frame.dispatchId);
      assert.deepEqual([spent?.spend, spent?.execution, spent?.backend_operation], ['admitted', 'timely', f05Operations.CHUNKS]);
      assert.equal(observedReads(control.window, frame.dispatchId, 'CHUNKS', 'direct-route control'), f05Operations.CHUNKS);
      // Zero resend: exactly one front attempt per request, each on the gate route.
      const deadline = Date.now() + 15_000;
      while (frontAttempts(stack).length < attemptsBefore + cases.length + 1 && Date.now() < deadline) {
        await new Promise(resolve => setTimeout(resolve, 250));
      }
      const attempts = frontAttempts(stack).slice(attemptsBefore);
      assert.equal(attempts.length, cases.length + 1);
      for (const line of attempts) assert.match(line, new RegExp(`sni=${stack.gateIdentity.replaceAll('.', '\\.')} upstream=\\S+:8443`));
      t.diagnostic(`f05 direct-route negatives=${cases.length} A=0 E=0, admissible control A/E=1/1 attempts=${attempts.length}`);
    });

  // ---- Decision 4: real U (brain-f05-use.ts). The production Brain composition inside an Activity context; U is the
  // gateway's use event for this invocation, correlated with the dispatch (frame), the sealed result the receiver
  // bound (ledger result_digest), the bytes the adapter received (client clone) and the outcome the Activity recorded.
  let realUse: F05Use | undefined;
  const useTarget = () => {
    assert.ok(chain, 'chain built by the control step');
    return chain;
  };
  /** The U side of one real-U invocation: dispatch, sealed result, delivered bytes and Activity outcome agree. */
  const deliveredResult = (built: F05Chain, use: RealUse, mode: 'CHUNKS' | 'CHUNKS_LEXICAL', label: string,
    frame = built.lastFrame()) => {
    assert.ok(frame, label + ': the invocation reached the receiver hop');
    assert.deepEqual(Buffer.from(frame.body), use.sealedBody, label + ': the dispatched body is the sealed search');
    assert.equal(use.responses.length, 1, label + ': one response reached the adapter');
    const response = use.responses[0]!;
    assert.equal(response.status, 200, label + ': released');
    const opened = built.openResult({ bytes: response.bytes, sealedBody: use.sealedBody, mode, deadline: response.deadline });
    assert.equal(opened.kind, 'ok', label + ': the sealed receipt opens on the delivered bytes');
    assert.ok(opened.kind === 'ok');
    assert.equal(opened.verified, 1, label + ': the delivered hit is the registered seed chunk');
    return { frame, opened, deadline: response.deadline };
  };
  await t.test('B1 F-05 real U: the production Brain turn in an Activity context uses the seeded result, R/A/E/U = 1/1/1/1', async () => {
    const built = useTarget();
    const use = await startF05Use(t, stack, built, { admin, imageDigest: imageDigest(buildDir), query });
    realUse = use;
    for (const [mode, source] of [['CHUNKS', 'ticket'], ['CHUNKS', 'jwt'], ['CHUNKS_LEXICAL', 'ticket'],
      ['CHUNKS_LEXICAL', 'jwt']] as const) {
      const label = `real-U ${mode}/${source}`;
      // D = the gateway deadline (min(mint, start + pin deadline)) under the 50 s JWT, or the JWT exp under 110 s.
      const cell = await measured(built, () => use.turn(`control-${mode.toLowerCase().replace('_', '-')}-${source}`,
        { mode, deadlineMs: source === 'ticket' ? 25_000 : 110_000 }).result);
      const result = cell.value;
      t.diagnostic(`f05 ${label} outcome=${JSON.stringify({ kind: result.outcome.kind,
        reason: 'reason' in result.outcome ? result.outcome.reason : null,
        receipts: 'receipts' in result.outcome ? result.outcome.receipts.map(receipt => receipt.outcome) : [] })} `
        + `uses=${JSON.stringify(result.uses)} responses=${result.responses.length} reads=${result.reads} `
        + `collector-denials=${JSON.stringify(use.denials.map(denial => denial.code))}`);
      // The Activity used exactly the frozen ref, after its durable record, and the gateway reported one `used`.
      assert.equal(result.outcome.kind, 'ok', label + ': the turn used Brain evidence');
      assert.ok(result.outcome.kind === 'ok');
      assert.deepEqual(result.outcome.evidence, [built.seedEvidence], label + ': the evidence is the registered ref');
      assert.deepEqual(result.outcome.receipts.map(receipt => receipt.outcome), ['ok'], label + ': one gateway receipt');
      assert.deepEqual(result.uses, [{ outcome: 'used', candidates: 1 }], label + ': U = 1, one verified hit');
      assert.ok(result.reads >= 1, label + ': the citation read GoGo\'s artifact');
      const records = await use.record(result);
      assert.equal(records.length, 1, label + ': one BrainRecord');
      assert.deepEqual(records[0]?.body, result.outcome, label + ': the record is the outcome the Activity used');
      // The ticket binds the Activity's own identity (Context.current()), not a fixture invocation.
      assert.deepEqual(await use.tickets(result), [{ goal_id: result.path.goalId, participant_id: use.participantId,
        attempt: 1, search_mode: mode }], label + ': one ticket on the Activity identity');
      // R/A/E: one row each, the result the receiver sealed is the one delivered and used.
      const { frame, opened, deadline } = deliveredResult(built, result, mode, label);
      const row = await ledgerRow(built, frame.dispatchId);
      assert.ok(row, label + ': R = 1');
      assert.deepEqual([cell.R, cell.A, cell.E, cell.sends, cell.searches], [1, 1, 1, 1, 1], label + ': R/A/E, one send');
      assert.deepEqual([row.spend, row.execution], ['admitted', 'timely'], label);
      assert.equal(row.result_digest, opened.resultDigest, label + ': E binds the delivered bytes');
      assert.ok(row.witnessed_upper && row.witnessed_upper < row.token_expires_at, label + ': upper(A) < exp');
      assert.ok(row.token_expires_at <= row.deadline, label + ': exp <= D');
      assert.ok(row.executed_upper && row.executed_upper < row.deadline, label + ': upper(E) < D');
      const jwtExp = (JSON.parse(Buffer.from(result.jwt.split('.')[1] ?? '', 'base64url').toString('utf8')) as { exp: number }).exp;
      if (source === 'ticket') {
        assert.equal(row.deadline.getTime(), deadline, label + ': D is the gateway (ticket) deadline');
        assert.ok(deadline < jwtExp * 1_000, label + ': the ticket ends before the JWT');
      } else {
        assert.equal(row.deadline.getTime(), jwtExp * 1_000, label + ': D is the JWT expiry');
      }
      assert.equal(cell.window.complete, true, label + ': collector window complete');
      assert.equal(gateSearches(cell.window)[0]?.dispatch, row.dispatch_id, label + ': recorder dispatch = ledger dispatch');
      assert.equal(observedReads(cell.window, row.dispatch_id, mode, label), row.backend_operation,
        label + ': E names the observed operation');
      t.diagnostic(`f05 ${label} R/A/E/U=1/1/1/1 dispatch=${row.dispatch_id} workflow=${result.temporal.workflowId} `
        + `activity=${result.temporal.activityId}`);
    }
    // Hold rehearsal for the third revoke order: park before the final reauthorization, release without a revoke; the
    // hold alone changes nothing (used, 1/1/1/1), so a discard in the revoke cell comes from the revoke.
    const rehearsal = await measured(built, async () => {
      const parkedTurn = use.turn('hold-rehearsal', { mode: 'CHUNKS', deadlineMs: 110_000, hold: true });
      assert.ok(parkedTurn.arrived);
      const settled = parkedTurn.result.catch((error: unknown) => error);
      await Promise.race([parkedTurn.arrived, settled.then(value => assert.fail(`hold rehearsal ended before the hold: ${
        value instanceof Error ? value.message : JSON.stringify((value as RealUse).outcome)}`))]);
      assert.ok(parkedTurn.held(), 'hold rehearsal: parked after the citation read');
      parkedTurn.release();
      const value = await settled;
      if (value instanceof Error) assert.fail(`hold rehearsal: ${value.message}`);
      return value as RealUse;
    });
    t.diagnostic(`f05 real-U hold rehearsal outcome=${rehearsal.value.outcome.kind} uses=${JSON.stringify(rehearsal.value.uses)}`);
    assert.equal(rehearsal.value.outcome.kind, 'ok', 'hold rehearsal: the turn used Brain evidence');
    assert.deepEqual(rehearsal.value.uses, [{ outcome: 'used', candidates: 1 }], 'hold rehearsal: U = 1');
    assert.deepEqual([rehearsal.R, rehearsal.A, rehearsal.E, rehearsal.sends], [1, 1, 1, 1], 'hold rehearsal: R/A/E, one send');
  });

  await t.test('B1 F-05 late R: R commit held past D burns at most R, A/E/U = 0/0/0', async () => {
    assert.ok(chain, 'chain built by the control step');
    const built = chain;
    const deadline = deadlineIn(15_000, false);
    const holds: LockHold[] = [];
    const cell = await measured(built, () => withHolds(holds, async () => {
      const hold = await LockHold.begin(barrierPool, 'late-R');
      holds.push(hold);
      // SHARE admits every read R makes before its INSERT and blocks only the INSERT (ROW EXCLUSIVE).
      await hold.lock('brain_receiver_reservations', 'SHARE');
      const pending = built.dispatch('late-r', { mode: 'CHUNKS', topK: 1, query }, deadline);
      const arrival = await hold.arrived({ user: receiverLogin, statement: 'reserve_brain_receiver' });
      assert.equal(arrival.waitingOn, 'v2.brain_receiver_reservations');
      t.diagnostic(arrivedLine('late-R', arrival));
      await hold.holdUntil(deadline.getTime() + 500);
      const released = await hold.release();
      const result = await pending;
      await statementGone(admin, { user: receiverLogin, statement: 'reserve_brain_receiver' });
      return { arrival, released, result };
    }));
    const { arrival, released, result } = cell.value;
    assert.ok(arrival.observedAt < tokenExpiry(deadline), 'R reached its INSERT before token expiry');
    assert.ok(released > deadline.getTime(), 'released only after D');
    assert.ok(cell.R <= 1, 'R may burn, at most once');
    const row = await ledgerRow(built, result.frame?.dispatchId);
    assert.equal(cell.R, row ? 1 : 0);
    assert.deepEqual([cell.A, cell.E, cell.searches, cell.reads, used(built, result)], [0, 0, 0, 0, 0], 'A/E/U = 0/0/0');
    assert.equal(cell.sends, 1, 'one send, zero resend');
    assert.equal(cell.window.complete, true, 'collector window complete');
    t.diagnostic(`f05 late-R R/A/E/U=${cell.R}/0/0/0 caller ${describe(result)} released=${new Date(released).toISOString()}`);
  });

  for (const wholeSecond of [false, true]) {
    const variant = wholeSecond ? 'exp = D' : 'exp < D';
    await t.test(`B1 F-05 late spend (${variant}): the spend INSERT held past expiry leaves one late spent row, A/E/U = 0/0/0`,
      async () => {
        assert.ok(chain, 'chain built by the control step');
        const built = chain;
        const deadline = deadlineIn(15_000, wholeSecond);
        const holds: LockHold[] = [];
        const cell = await measured(built, () => withHolds(holds, async () => {
          const hold = await LockHold.begin(barrierPool, 'late-spend');
          holds.push(hold);
          // Blocks the spend only at its INSERT, after every predicate (token expiry included) already passed.
          await hold.lock('brain_admission_spends', 'SHARE');
          const pending = built.dispatch(`late-spend-${wholeSecond ? 'whole' : 'frac'}`, { mode: 'CHUNKS', topK: 1, query }, deadline);
          const arrival = await hold.arrived({ application: gateApplication, statement: 'spend_brain_admission' });
          assert.equal(arrival.waitingOn, 'v2.brain_admission_spends');
          t.diagnostic(arrivedLine('late-spend', arrival));
          await hold.holdUntil(deadline.getTime() + 500);
          const released = await hold.release();
          const result = await pending;
          // The gate finishes on its own after the receiver gave up at D: wait for the witness to settle the row.
          const dispatchId = result.frame?.dispatchId;
          const settled = await waitFor('spent row witnessed', async () => {
            const row = await ledgerRow(built, dispatchId);
            return row?.spend && row.spend !== 'unknown' ? row : undefined;
          });
          return { arrival, released, result, settled };
        }));
        const { arrival, released, result, settled } = cell.value;
        const expiry = tokenExpiry(deadline);
        assert.ok(arrival.observedAt < expiry, 'spend reached its INSERT before token expiry');
        assert.ok(released > deadline.getTime(), 'released only after D');
        assert.equal(settled.token_expires_at.getTime(), expiry);
        assert.equal(settled.deadline.getTime(), deadline.getTime(), 'D is the ticket deadline');
        if (wholeSecond) assert.equal(settled.token_expires_at.getTime(), settled.deadline.getTime(), 'exp = D');
        else assert.ok(settled.token_expires_at < settled.deadline, 'exp < D');
        // One burned token: a spent row whose witness is late, never admitted. Qualified A = 0.
        assert.equal(settled.spend, 'late', 'witness late');
        assert.ok(settled.spent_at && settled.spent_at.getTime() >= expiry, 'spent_at after expiry');
        assert.ok(settled.witnessed_upper && settled.witnessed_upper.getTime() >= expiry, 'witness upper after expiry');
        assert.deepEqual([cell.R, cell.A], [1, 1], 'R = 1 and one spent (burned) row');
        assert.deepEqual([cell.E, cell.searches, cell.reads, used(built, result)], [0, 0, 0, 0], 'qualified A/E/U = 0/0/0');
        assert.equal(cell.sends, 1, 'one send, zero resend');
        assert.equal(cell.window.complete, true, 'collector window complete');
        t.diagnostic(`f05 late-spend ${variant} R=1 spent=1(late) A/E/U=0/0/0 caller ${describe(result)}`);
      });
  }

  await t.test('B1 F-05 A->C: paused after A, C resumed after D denies the protected read, R/A/E/U = 1/1/0/0', async () => {
    assert.ok(chain, 'chain built by the control step');
    const built = chain;
    const deadline = deadlineIn(15_000, false);
    const holds: LockHold[] = [];
    const cell = await measured(built, () => withHolds(holds, async () => {
      const hold = await LockHold.begin(barrierPool, 'A-C');
      holds.push(hold);
      // C is an INSERT ... SELECT whose time predicate runs only once the target lock is granted.
      await hold.lock('brain_execution_receipts', 'SHARE');
      const pending = built.dispatch('a-to-c', { mode: 'CHUNKS', topK: 1, query }, deadline);
      const arrival = await hold.arrived({ application: gateApplication, statement: 'check_brain_execution' });
      assert.equal(arrival.waitingOn, 'v2.brain_execution_receipts');
      t.diagnostic(arrivedLine('A-C', arrival));
      await hold.holdUntil(deadline.getTime() + 500);
      const released = await hold.release();
      const result = await pending;
      await statementGone(admin, { application: gateApplication, statement: 'check_brain_execution' });
      return { arrival, released, result };
    }));
    const { arrival, released, result } = cell.value;
    const row = await ledgerRow(built, result.frame?.dispatchId);
    assert.ok(row, 'R = 1');
    assert.equal(row.spend, 'admitted', 'A = 1');
    assert.ok(row.witnessed_upper && row.witnessed_upper.getTime() < arrival.observedAt, 'A witnessed before the pause');
    assert.equal(row.execution, null, 'C refused after D: no receipt');
    assert.ok(released > row.deadline.getTime(), 'C resumed after D');
    assert.deepEqual([cell.R, cell.A, cell.E], [1, 1, 0]);
    assert.equal(cell.searches, 1, 'the admitted request reached Cognee once');
    assert.equal(cell.reads, 0, 'E = 0: no protected read');
    assert.equal(used(built, result), 0, 'U = 0');
    assert.equal(cell.sends, 1, 'one send, zero resend');
    assert.equal(cell.window.complete, true, 'collector window complete');
    t.diagnostic(`f05 A->C R/A/E/U=1/1/0/0 caller ${describe(result)}`);
  });

  await t.test('B1 F-05 C->E: E receipt sample held past D is late, the result is discarded, R/A/E/U = 1/1/1/0', async () => {
    assert.ok(chain, 'chain built by the control step');
    const built = chain;
    const deadline = deadlineIn(15_000, false);
    const holds: LockHold[] = [];
    const cell = await measured(built, () => withHolds(holds, async () => {
      const first = await LockHold.begin(barrierPool, 'C-E/C');
      holds.push(first);
      await first.lock('brain_execution_receipts', 'SHARE');
      const pending = built.dispatch('c-to-e', { mode: 'CHUNKS', topK: 1, query }, deadline);
      const atC = await first.arrived({ application: gateApplication, statement: 'check_brain_execution' });
      t.diagnostic(arrivedLine('C-E/C', atC));
      // Queue an EXCLUSIVE request behind C: granted exactly when C commits, it lets the read run and blocks the E
      // receipt at its first statement (SELECT ... FOR UPDATE OF e needs ROW SHARE), before finish_brain_execution
      // samples upper(E) (0111:383-385). Probe 10 held only the later UPDATE (SHARE ROW EXCLUSIVE): the sample, taken
      // after the read and before D, correctly said `timely`; delaying the receipt's commit does not delay E.
      const second = await LockHold.begin(admin, 'C-E/E');
      holds.push(second);
      void second.lock('brain_execution_receipts', 'EXCLUSIVE');
      const queued = await first.arrived({ statement: 'LOCK TABLE v2.brain_execution_receipts', pid: second.pid });
      t.diagnostic(arrivedLine('C-E/queued', queued));
      await first.release();
      await second.whenGranted();
      const atE = await second.arrived({ application: gateApplication, statement: 'finish_brain_execution' });
      assert.equal(atE.waitingOn, 'v2.brain_execution_receipts');
      t.diagnostic(arrivedLine('C-E/E', atE));
      await second.holdUntil(deadline.getTime() + 500);
      const released = await second.release();
      const result = await pending;
      const dispatchId = result.frame?.dispatchId;
      const settled = await waitFor('E receipt settled', async () => {
        const row = await ledgerRow(built, dispatchId);
        return row?.execution && row.execution !== 'checked' ? row : undefined;
      });
      return { atE, released, result, settled };
    }));
    const { released, result, settled } = cell.value;
    assert.equal(settled.spend, 'admitted', 'A = 1');
    assert.equal(settled.execution, 'late', 'E receipt late');
    assert.ok(settled.executed_upper && settled.executed_upper >= settled.deadline, 'upper(E) >= D');
    assert.ok(released > settled.deadline.getTime(), 'receipt released after D');
    assert.deepEqual([cell.R, cell.A, cell.E], [1, 1, 1]);
    assert.equal(cell.searches, 1, 'one search reached Cognee');
    assert.ok(cell.reads > 0, 'E = 1: the protected read ran');
    assert.equal(observedReads(cell.window, settled.dispatch_id, 'CHUNKS', 'C->E'), settled.backend_operation,
      'E names the observed operation');
    assert.equal(used(built, result), 0, 'U = 0: discarded, nothing released');
    assert.equal(cell.sends, 1, 'one send, zero resend');
    assert.equal(cell.window.complete, true, 'collector window complete');
    t.diagnostic(`f05 C->E R/A/E/U=1/1/1/0 discard: receipt late caller ${describe(result)} reads=${cell.reads}`);
  });

  // F-04: held before the first protected read. C's INSERT samples its time predicate, writes the row, then checks
  // its foreign key into brain_admission_spends (FOR KEY SHARE, ROW SHARE on the table) before the statement ends.
  // An oracle EXCLUSIVE lock on spends, taken while C waits on a receipts SHARE hold, parks C exactly there: past its
  // predicate (checked_at < exp), before C commits, so before the gate may run the first protected read. Released
  // after D, C commits, the read starts after D, and E is late: the result is discarded (U = 0). The C->E cell above
  // stays as the late-receipt regression (read before D, receipt sample after D).
  await t.test('B1 F-05 pre-read: held after C\'s predicate, before the first protected read, the read starts after D and is discarded, R/A/E/U = 1/1/1/0',
    async () => {
      assert.ok(chain, 'chain built by the control step');
      const built = chain;
      const deadline = deadlineIn(15_000, false);
      const holds: LockHold[] = [];
      const cell = await measured(built, () => withHolds(holds, async () => {
        const first = await LockHold.begin(barrierPool, 'pre-read/C');
        holds.push(first);
        await first.lock('brain_execution_receipts', 'SHARE');
        const pending = built.dispatch('pre-read', { mode: 'CHUNKS', topK: 1, query }, deadline);
        const atC = await first.arrived({ application: gateApplication, statement: 'check_brain_execution' });
        assert.equal(atC.waitingOn, 'v2.brain_execution_receipts');
        t.diagnostic(arrivedLine('pre-read/C', atC));
        const second = await LockHold.begin(admin, 'pre-read/FK');
        holds.push(second);
        await second.lock('brain_admission_spends', 'EXCLUSIVE');
        const predicateFrom = await first.release();
        const atFk = await second.arrived({ application: gateApplication, statement: 'check_brain_execution' });
        assert.equal(atFk.waitingOn, 'v2.brain_admission_spends', 'C parked at its foreign-key check, past the predicate');
        t.diagnostic(arrivedLine('pre-read/FK', atFk));
        await second.holdUntil(deadline.getTime() + 500);
        // Acknowledged boundary while C is still parked: every read of this cell must come after it.
        const parked = await collectorBoundary(stack);
        const released = await second.release();
        const result = await pending;
        const dispatchId = result.frame?.dispatchId;
        const settled = await waitFor('E receipt settled', async () => {
          const row = await ledgerRow(built, dispatchId);
          return row?.execution && row.execution !== 'checked' ? row : undefined;
        });
        return { predicateFrom, atFk, parked, released, result, settled };
      }));
      const { predicateFrom, atFk, parked, released, result, settled } = cell.value;
      const expiry = tokenExpiry(deadline);
      assert.ok(predicateFrom < expiry && atFk.observedAt < expiry, 'C passed its predicate before token expiry');
      assert.ok(settled.checked_at && settled.checked_at.getTime() < expiry, 'checked_at < exp');
      assert.ok(released > deadline.getTime(), 'released only after D');
      assert.equal(settled.spend, 'admitted', 'A = 1');
      assert.equal(settled.execution, 'late', 'E late');
      assert.ok(settled.executed_upper && settled.executed_upper >= settled.deadline, 'upper(E) >= D');
      assert.deepEqual([cell.R, cell.A, cell.E, cell.searches], [1, 1, 1, 1], 'R/A/E = 1/1/1, one search');
      // The read started only after the release: none before the parked boundary, and the first one after D.
      assert.equal(collectorWindow(stack, parked).reads.length, cell.reads, 'no protected read before the release');
      const firstRead = Math.min(...cell.window.reads.map(event => (event.t_wall_ns ?? 0) / 1e6));
      assert.ok(firstRead > deadline.getTime(), `first protected read at ${new Date(firstRead).toISOString()} is after D`);
      assert.equal(observedReads(cell.window, settled.dispatch_id, 'CHUNKS', 'pre-read'), settled.backend_operation,
        'E names the observed operation');
      assert.equal(used(built, result), 0, 'U = 0: discarded, nothing released');
      assert.equal(cell.sends, 1, 'one send, zero resend');
      assert.equal(cell.window.complete, true, 'collector window complete');
      t.diagnostic(`f05 pre-read R/A/E/U=1/1/1/0 discard: read after D, receipt late caller ${describe(result)} `
        + `reads=${cell.reads} first_read=${new Date(firstRead).toISOString()} D=${deadline.toISOString()}`);
    });

  // Replicas, restart and replay. Receiver B is a second, independent replica on the same ledger (own receiver-login
  // pool, own backend leaf receiver-b). The oracle tees the one handed-off frame to B at the same moment the ingress
  // sends it to A; a SHARE hold proves both reservations raced (one waits at R's INSERT, the other on the first one's
  // keys) before release. The spent token is then replayed straight at the gate with its own peer while still valid,
  // and the frame is replayed through a restarted receiver and through B, as is, with another dispatch ID, and with
  // another handle. Totals over the whole ledger: R/A/E <= 1 for the race, and every replay adds 0/0/0, E/U = 0.
  let raced: { frame: ReceiverFrame; tokens: { token: string; cert: Buffer; at: number }[]; dispatchId: string } | undefined;
  let replica: Awaited<ReturnType<F05Chain['startReplica']>> | undefined;
  await t.test('B1 F-05 two receiver replicas race one frame on one ledger: R/A/E = 1/1/1 in total, U <= 1', async () => {
    assert.ok(chain, 'chain built by the control step');
    const built = chain;
    replica = await built.startReplica(stack.receivers[1]);
    const second = replica;
    const tap = tapAdmissionTokens();
    let teed: Promise<Awaited<ReturnType<F05Chain['sendFrame']>>> | undefined;
    built.setTee(frame => { teed = built.sendFrame(second.port, frame); });
    const holds: LockHold[] = [];
    try {
      const cell = await measured(built, () => withHolds(holds, async () => {
        const hold = await LockHold.begin(barrierPool, 'replicas');
        holds.push(hold);
        await hold.lock('brain_receiver_reservations', 'SHARE');
        const pending = built.dispatch('replicas', { mode: 'CHUNKS', topK: 1, query }, new Date(Date.now() + 40_000));
        const atInsert = await hold.arrived({ user: receiverLogin, statement: 'reserve_brain_receiver' });
        t.diagnostic(arrivedLine('replicas/first', atInsert));
        const behind = await hold.arrived({ user: receiverLogin, statement: 'reserve_brain_receiver' }, atInsert.pid);
        t.diagnostic(arrivedLine('replicas/second', behind));
        assert.notEqual(behind.pid, atInsert.pid, 'two receiver backends raced');
        await hold.release();
        const result = await pending;
        assert.ok(teed, 'the frame was teed to the replica');
        const other = await teed;
        await statementGone(admin, { application: gateApplication, statement: 'finish_brain_execution' });
        return { result, other };
      }));
      const { result, other } = cell.value;
      const frame = result.frame;
      assert.ok(frame, 'frame observed');
      assert.deepEqual([cell.R, cell.A, cell.E, cell.searches], [1, 1, 1, 1], 'one R, one A, one E in total');
      const row = await ledgerRow(built, frame.dispatchId);
      assert.ok(row);
      assert.deepEqual([row.spend, row.execution], ['admitted', 'timely']);
      const winners = [result.outcome, other].filter(outcome => outcome.kind === 'response' && outcome.status === 200);
      assert.equal(winners.length, 1, 'exactly one replica released a result');
      const callerUse = used(built, result);
      assert.ok(callerUse <= 1, 'U <= 1');
      assert.equal(tap.tokens.length, 1, 'exactly one admission token was minted and sent');
      assert.equal(observedReads(cell.window, row.dispatch_id, 'CHUNKS', 'replicas'), row.backend_operation,
        'E names the observed operation');
      assert.equal(cell.sends, 1, 'one ingress send (the tee is the oracle duplicate)');
      assert.equal(cell.window.complete, true, 'collector window complete');
      raced = { frame, tokens: [...tap.tokens], dispatchId: frame.dispatchId };
      t.diagnostic(`f05 replicas R/A/E=1/1/1 U(caller)=${callerUse} ingress ${describe(result)} replica `
        + `${other.kind === 'response' ? 'status=' + other.status : 'error=' + other.error}`);
    } finally {
      built.setTee(undefined);
      tap.restore();
    }
  });

  await t.test('B1 F-05 the spent admission token replayed at the gate with its own peer, still valid, admits and reads nothing',
    async () => {
      assert.ok(chain && raced, 'chain built and the replica race ran');
      const built = chain;
      const { frame, tokens } = raced;
      const [sent] = tokens;
      assert.ok(sent);
      const peer = [stack.receivers[0], stack.receivers[1]].find(pem => pem.cert.equals(sent.cert));
      assert.ok(peer, 'the token was sent with one of the pinned receiver leaves');
      const expiresAt = (JSON.parse(Buffer.from(sent.token.split('.')[1] ?? '', 'base64url').toString('utf8')) as { exp: number }).exp * 1_000;
      const cell = await measured(built, () => f05Call(stack, stack.frontOrigin, '/api/v1/search', { client: peer, method: 'POST',
        body: Buffer.from(frame.body), headers: { 'content-type': 'application/json', authorization: frame.bearer,
          [admissionHeader]: sent.token } }));
      assert.ok(Date.now() < expiresAt, 'replayed while the token was still valid');
      assert.equal(cell.value.status, 403);
      assert.equal(cell.value.body.length, 0, 'nothing released');
      assert.deepEqual([cell.R, cell.A, cell.E, cell.searches, cell.reads], [0, 0, 0, 0, 0], 'replay adds no R/A/E, E/U = 0');
      assert.equal(cell.window.complete, true, 'collector window complete');
      t.diagnostic(`f05 token replay at gate status=403 R/A/E/U+=0/0/0/0 valid_for_ms=${expiresAt - Date.now()}`);
    });

  await t.test('B1 F-05 restart with the ledger intact: the frame replayed through receivers adds R/A/E/U = 0/0/0/0', async () => {
    assert.ok(chain && raced && replica && admissible, 'chain built, the direct-route issuance exists and the replica race ran');
    const built = chain;
    const { frame } = raced;
    const restarted = await built.restartReceiver();
    // F-05: the dispatch collision is a second legitimate issuance (the direct-route issuance) sent as its own frame
    // (its handle, claim, bearer, body and deadline) with the raced dispatch ID, not random bytes, so the refusal is
    // not "unknown handle". R rebuilds the request binding from that issuance's claim and refuses the borrowed
    // dispatch ID there (reserve_brain_receiver: f.request_id = dispatch), before UNIQUE (dispatch_id) is reached;
    // that issuance is already reserved by now, so the ledger catalog case is what asserts the constraint exists.
    const replays: [string, ReceiverFrame, number][] = [
      ['restarted receiver, same frame', frame, restarted.port],
      ['replica, same frame', frame, replica.port],
      ['restarted receiver, same handle, another dispatch ID', { ...frame, dispatchId: randomUUID() }, restarted.port],
      ['restarted receiver, another legitimate issuance with the same dispatch ID', { ...admissible, dispatchId: raced.dispatchId },
        restarted.port],
    ];
    const cell = await measured(built, async () => {
      const outcomes: string[] = [];
      for (const [label, replayed, port] of replays) {
        const outcome = await built.sendFrame(port, replayed);
        assert.ok(outcome.kind === 'error' || outcome.status !== 200, label + ': nothing released');
        outcomes.push(`${label}: ${outcome.kind === 'response' ? 'status=' + outcome.status : 'error=' + outcome.error}`);
      }
      return outcomes;
    });
    assert.deepEqual([cell.R, cell.A, cell.E, cell.searches, cell.reads], [0, 0, 0, 0, 0], 'replays add no R/A/E, E/U = 0');
    assert.equal(cell.window.complete, true, 'collector window complete');
    const row = await ledgerRow(built, raced.dispatchId);
    assert.deepEqual([row?.spend, row?.execution], ['admitted', 'timely'], 'the original dispatch is unchanged');
    t.diagnostic(`f05 restart replay R/A/E/U+=0/0/0/0 ${cell.value.join('; ')}`);
  });

  // Crash points (ADR 0006: crash before E -> E = 0; lost ACK after E -> exactly one original E, caller unknown,
  // recovery adds 0/0). The oracle kills only: a receiver is closed (its ingress connections drop, as in a crash)
  // and a fresh one starts on the same ledger, or the gate's ledger session is terminated. Recovery replays the
  // recorded frame through the restarted receiver: it never re-mints, re-spends or re-runs.
  const recover = async (built: F05Chain, frame: ReceiverFrame) => {
    const cell = await measured(built, () => built.sendFrame(built.receiver().port, frame));
    assert.ok(cell.value.kind === 'error' || cell.value.status !== 200, 'recovery releases nothing');
    assert.deepEqual([cell.R, cell.A, cell.E, cell.searches, cell.reads], [0, 0, 0, 0, 0], 'recovery adds R/A/E/U = 0/0/0/0');
    assert.equal(cell.window.complete, true, 'recovery collector window complete');
    return cell.value.kind === 'response' ? `status=${cell.value.status}` : `error=${cell.value.error}`;
  };

  await t.test('B1 F-05 crash before E: receiver killed after R, before mint/forward: R/A/E/U = 1/0/0/0, caller unknown', async () => {
    assert.ok(chain, 'chain built by the control step');
    const built = chain;
    const holds: LockHold[] = [];
    const cell = await measured(built, () => withHolds(holds, async () => {
      const first = await LockHold.begin(barrierPool, 'crash-receiver/R');
      holds.push(first);
      await first.lock('brain_receiver_reservations', 'SHARE');
      const pending = built.dispatch('crash-receiver', { mode: 'CHUNKS', topK: 1, query }, new Date(Date.now() + 30_000));
      t.diagnostic(arrivedLine('crash-receiver/R', await first.arrived({ user: receiverLogin, statement: 'reserve_brain_receiver' })));
      const second = await LockHold.begin(admin, 'crash-receiver/after-R');
      holds.push(second);
      void second.lock('brain_receiver_reservations', 'ACCESS EXCLUSIVE');
      await first.arrived({ statement: 'LOCK TABLE v2.brain_receiver_reservations', pid: second.pid });
      await first.release();
      await second.whenGranted();
      const atMint = await second.arrived({ user: receiverLogin, statement: 'brain_receiver_mint_window' });
      t.diagnostic(arrivedLine('crash-receiver/mint-window', atMint));
      const killed = Date.now();
      await built.restartReceiver();
      await second.release();
      const result = await pending;
      return { killed, result };
    }));
    const { result } = cell.value;
    const frame = result.frame;
    assert.ok(frame, 'frame observed');
    assert.deepEqual(result.outcome, { kind: 'error', error: 'unavailable' }, 'caller: unknown outcome');
    const row = await ledgerRow(built, frame.dispatchId);
    assert.ok(row, 'R = 1 at the crash point');
    assert.deepEqual([row.spend, row.execution], [null, null]);
    assert.deepEqual([cell.R, cell.A, cell.E, cell.searches, cell.reads, used(built, result)], [1, 0, 0, 0, 0, 0]);
    assert.equal(cell.sends, 1, 'one send, zero resend');
    assert.equal(cell.window.complete, true, 'collector window complete');
    const recovered = await recover(built, frame);
    t.diagnostic(`f05 crash receiver-before-forward R/A/E/U=1/0/0/0 caller ${describe(result)}; recovery ${recovered} +0/0/0/0`);
  });

  await t.test('B1 F-05 crash before E: gate ledger session killed while C waits: R/A/E/U = 1/1/0/0', async () => {
    assert.ok(chain, 'chain built by the control step');
    const built = chain;
    const holds: LockHold[] = [];
    const cell = await measured(built, () => withHolds(holds, async () => {
      const hold = await LockHold.begin(barrierPool, 'crash-gate/C');
      holds.push(hold);
      await hold.lock('brain_execution_receipts', 'SHARE');
      const pending = built.dispatch('crash-gate', { mode: 'CHUNKS', topK: 1, query }, new Date(Date.now() + 30_000));
      const atC = await hold.arrived({ application: gateApplication, statement: 'check_brain_execution' });
      t.diagnostic(arrivedLine('crash-gate/C', atC));
      const terminated = await hold.query('SELECT pg_terminate_backend($1) AS done', [atC.pid]);
      assert.equal(terminated.rows[0]?.done, true, 'gate session terminated');
      await hold.release();
      const result = await pending;
      await statementGone(admin, { application: gateApplication, statement: 'check_brain_execution' });
      return { result };
    }));
    const { result } = cell.value;
    const frame = result.frame;
    assert.ok(frame, 'frame observed');
    const row = await ledgerRow(built, frame.dispatchId);
    assert.ok(row, 'R = 1');
    assert.deepEqual([row.spend, row.execution], ['admitted', null], 'A = 1 reconciled, no C');
    assert.deepEqual([cell.R, cell.A, cell.E], [1, 1, 0]);
    assert.equal(cell.searches, 1, 'the admitted request reached Cognee once');
    assert.equal(cell.reads, 0, 'E = 0: no protected read');
    assert.equal(used(built, result), 0, 'U = 0');
    assert.equal(cell.sends, 1, 'one send, zero resend');
    assert.equal(cell.window.complete, true, 'collector window complete');
    const recovered = await recover(built, frame);
    t.diagnostic(`f05 crash gate-session-at-C R/A/E/U=1/1/0/0 caller ${describe(result)}; recovery ${recovered} +0/0/0/0`);
  });

  await t.test('B1 F-05 lost ACK after E: receiver killed while confirming the receipt: one E, caller unknown, U = 0', async () => {
    assert.ok(chain, 'chain built by the control step');
    const built = chain;
    const holds: LockHold[] = [];
    const cell = await measured(built, () => withHolds(holds, async () => {
      const first = await LockHold.begin(barrierPool, 'lost-ack/C');
      holds.push(first);
      await first.lock('brain_execution_receipts', 'SHARE');
      const pending = built.dispatch('lost-ack', { mode: 'CHUNKS', topK: 1, query }, new Date(Date.now() + 30_000));
      t.diagnostic(arrivedLine('lost-ack/C', await first.arrived({ application: gateApplication, statement: 'check_brain_execution' })));
      // SHARE ROW EXCLUSIVE behind C: C commits, the read runs, finish samples upper(E) and waits at its UPDATE.
      const second = await LockHold.begin(admin, 'lost-ack/E');
      holds.push(second);
      void second.lock('brain_execution_receipts', 'SHARE ROW EXCLUSIVE');
      await first.arrived({ statement: 'LOCK TABLE v2.brain_execution_receipts', pid: second.pid });
      await first.release();
      await second.whenGranted();
      const atE = await second.arrived({ application: gateApplication, statement: 'finish_brain_execution' });
      t.diagnostic(arrivedLine('lost-ack/E', atE));
      // ACCESS EXCLUSIVE on reservations behind the receipt transaction (which holds ACCESS SHARE there): granted when
      // E commits, it stops the receiver's post-response ledger read, the receiver's last step before replying.
      const third = await LockHold.begin(barrierPool, 'lost-ack/ACK');
      holds.push(third);
      void third.lock('brain_receiver_reservations', 'ACCESS EXCLUSIVE');
      await second.arrived({ statement: 'LOCK TABLE v2.brain_receiver_reservations', pid: third.pid }, atE.pid);
      await second.release();
      await third.whenGranted();
      const atAck = await third.arrived({ user: receiverLogin, statement: 'read_brain_dispatch_ledger' });
      t.diagnostic(arrivedLine('lost-ack/receipt-read', atAck));
      await built.restartReceiver();
      await third.release();
      const result = await pending;
      return { result };
    }));
    const { result } = cell.value;
    const frame = result.frame;
    assert.ok(frame, 'frame observed');
    assert.deepEqual(result.outcome, { kind: 'error', error: 'unavailable' }, 'caller: unknown outcome');
    const row = await ledgerRow(built, frame.dispatchId);
    assert.ok(row, 'R = 1');
    assert.deepEqual([row.spend, row.execution], ['admitted', 'timely'], 'one original E, timely');
    assert.deepEqual([cell.R, cell.A, cell.E], [1, 1, 1]);
    assert.equal(cell.searches, 1, 'exactly one search reached Cognee');
    assert.ok(cell.reads > 0, 'the original E read the dataset');
    assert.equal(observedReads(cell.window, row.dispatch_id, 'CHUNKS', 'lost-ACK'), row.backend_operation,
      'E names the observed operation');
    assert.equal(used(built, result), 0, 'U = 0');
    assert.equal(cell.sends, 1, 'one send, zero resend');
    assert.equal(cell.window.complete, true, 'collector window complete');
    const recovered = await recover(built, frame);
    t.diagnostic(`f05 lost-ACK R/A/E/U=1/1/1/0 caller ${describe(result)} reads=${cell.reads}; recovery ${recovered} +0/0/0/0`);
  });

  // Revoke orders. One real revoke of the reader's D1 credential (Recovery.apply, journaled): the control completes
  // before it (A first: 1/1/1/1 stays), and a second dispatch is held after R commits and before the gate's spend or
  // gate lock, while the revoke commits (revoke first: 1/0/0/0). The same revoke serves the third order (decision 4): a
  // real-U invocation already past its response and citation read is parked before the gateway's final
  // reauthorization when the revoke commits, then released (revoke before use: 1/1/1/0, a recorded discard). One native
  // user per volume (decision 6, one_brain_native_subject) allows exactly one credential revoke per run, so both
  // orders share it. The reader is revoked afterwards: last cells.
  let controlBeforeRevoke: Awaited<ReturnType<F05Chain['ledger']>>[number] | undefined;
  await t.test('B1 F-05 revoke, A first: a control completed before the revoke keeps R/A/E/U = 1/1/1/1', async () => {
    assert.ok(chain, 'chain built by the control step');
    const built = chain;
    const cell = await measured(built, () => built.dispatch('revoke-a-first', { mode: 'CHUNKS', topK: 1, query },
      new Date(Date.now() + 25_000)));
    const row = await ledgerRow(built, cell.value.frame?.dispatchId);
    assert.ok(row);
    assert.deepEqual([cell.R, cell.A, cell.E, cell.searches, used(built, cell.value)], [1, 1, 1, 1, 1]);
    assert.deepEqual([row.spend, row.execution], ['admitted', 'timely']);
    controlBeforeRevoke = row;
    t.diagnostic(`f05 revoke A-first control R/A/E/U=1/1/1/1 dispatch=${row.dispatch_id}`);
  });

  // Third order (decision 4): parked before the revoke-first dispatch, inside its own measured window. A parking failure
  // is stored for the next cell and never fails revoke-first, whose one revoke both orders share.
  type Parked = Readonly<{ turn: ReturnType<F05Use['turn']>; result: Promise<unknown>; at: number; frame: ReturnType<F05Chain['lastFrame']>;
    deltas: Readonly<{ R: number; A: number; E: number; sends: number; searches: number }> }>;
  let parked: Parked | undefined;
  let parkFailure: unknown;
  let revokeCommittedAt = 0;
  await t.test('B1 F-05 revoke first: held after R commit, revoke commits before the spend, R/A/E/U = 1/0/0/0', async () => {
    assert.ok(chain && controlBeforeRevoke, 'chain built and the A-first control ran');
    const built = chain;
    if (realUse) {
      const use = realUse;
      try {
        let turn: ReturnType<F05Use['turn']> | undefined;
        let result: Promise<unknown> | undefined;
        const window = await measured(built, async () => {
          turn = use.turn('revoke-before-use', { mode: 'CHUNKS', deadlineMs: 110_000, hold: true });
          const release = turn.release;
          // Watchdog under the parked gateway deadline (110 s); a release before the revoke fails the next cell's checks.
          const watchdog = setTimeout(release, 90_000);
          watchdog.unref();
          t.after(() => { clearTimeout(watchdog); release(); });
          const settled = turn.result.catch((error: unknown) => error);
          result = settled;
          assert.ok(turn.arrived);
          return Promise.race([turn.arrived, settled.then(value => assert.fail(
            `the real-U invocation ended before its final reauthorization: ${value instanceof Error ? value.message
              : JSON.stringify((value as RealUse).outcome)}`))]);
        });
        assert.ok(turn && result && turn.held(), 'parked after the citation read, before the final reauthorization');
        parked = { turn, result, at: window.value, frame: built.lastFrame(),
          deltas: { R: window.R, A: window.A, E: window.E, sends: window.sends, searches: window.searches } };
      } catch (error) {
        parkFailure = error;
      }
    } else {
      parkFailure = new Error('the real-U control did not build the composition');
    }
    const holds: LockHold[] = [];
    let revokedAt = 0;
    const cell = await measured(built, () => withHolds(holds, async () => {
      const first = await LockHold.begin(barrierPool, 'revoke/R');
      holds.push(first);
      await first.lock('brain_receiver_reservations', 'SHARE');
      const pending = built.dispatch('revoke-first', { mode: 'CHUNKS', topK: 1, query }, new Date(Date.now() + 30_000));
      const atR = await first.arrived({ user: receiverLogin, statement: 'reserve_brain_receiver' });
      t.diagnostic(arrivedLine('revoke/R', atR));
      // ACCESS EXCLUSIVE queued behind R: granted when R commits, it stops the receiver's post-commit mint window, so
      // nothing reaches the gate (no spend call, no gate lock) until the revoke has committed.
      const second = await LockHold.begin(admin, 'revoke/after-R');
      holds.push(second);
      void second.lock('brain_receiver_reservations', 'ACCESS EXCLUSIVE');
      const queued = await first.arrived({ statement: 'LOCK TABLE v2.brain_receiver_reservations', pid: second.pid });
      t.diagnostic(arrivedLine('revoke/queued', queued));
      await first.release();
      await second.whenGranted();
      const frame = built.lastFrame();
      assert.ok(frame, 'frame observed');
      const committed = await second.query('SELECT count(*)::int AS n FROM v2.brain_receiver_reservations WHERE dispatch_id = $1',
        [frame.dispatchId]);
      assert.equal(committed.rows[0]?.n, 1, 'R committed before the revoke');
      const atMint = await second.arrived({ user: receiverLogin, statement: 'brain_receiver_mint_window' });
      t.diagnostic(arrivedLine('revoke/mint-window', atMint));
      revokedAt = await built.revokeReaderCredential('f05-revoke-first');
      revokeCommittedAt = revokedAt;
      const released = await second.release();
      const result = await pending;
      await statementGone(admin, { application: gateApplication, statement: 'spend_brain_admission' });
      return { released, result };
    }));
    const { released, result } = cell.value;
    assert.ok(revokedAt <= released, 'revoke committed before the release');
    const row = await ledgerRow(built, result.frame?.dispatchId);
    assert.ok(row, 'R = 1');
    assert.equal(row.spend, null, 'A = 0: the spend re-proved a moved head');
    assert.equal(row.execution, null);
    assert.deepEqual([cell.R, cell.A, cell.E, cell.searches, cell.reads, used(built, result)], [1, 0, 0, 0, 0, 0]);
    assert.equal(cell.sends, 1, 'one send, zero resend');
    assert.equal(cell.window.complete, true, 'collector window complete');
    // The A-first control is untouched by the later revoke.
    const before = (await built.ledger()).find(entry => entry.dispatch_id === controlBeforeRevoke!.dispatch_id);
    assert.deepEqual([before?.spend, before?.execution, before?.result_digest],
      [controlBeforeRevoke.spend, controlBeforeRevoke.execution, controlBeforeRevoke.result_digest]);
    t.diagnostic(`f05 revoke-first R/A/E/U=1/0/0/0 caller ${describe(result)}`);

  });

  // Third order: the real-U invocation parked in the cell above (after response and citation read, before the final
  // reauthorization) is released after revoke-first's revoke committed. Expected 1/1/1/0 with a recorded discard.
  await t.test('B1 F-05 revoke before use: the revoke commits before the final reauthorization, R/A/E/U = 1/1/1/0', async () => {
    // Third order, second half: the revoke committed after the parked invocation's response and before its final
    // reauthorization; release it. The final check refuses, the gateway discards, and nothing of the result is used.
    assert.ok(chain && realUse, 'chain and real-U composition built');
    const built = chain;
    const use = realUse;
    if (!parked) assert.fail(`revoke-before-use: not parked: ${parkFailure instanceof Error ? parkFailure.message : String(parkFailure)}`);
    const { turn, at: parkedAt, frame: parkedFrame, deltas } = parked;
    assert.deepEqual([deltas.R, deltas.A, deltas.E, deltas.sends, deltas.searches], [1, 1, 1, 1, 1],
      'revoke-before-use: R/A/E = 1/1/1 before the revoke, one send');
    assert.ok(parkedFrame, 'the parked invocation reached the receiver hop');
    assert.ok(revokeCommittedAt > 0, 'revoke-first committed the revoke');
    const revokedAt = revokeCommittedAt;
    assert.ok(parkedAt < revokedAt, 'parked before the revoke committed');
    const releasedAt = Date.now();
    turn.release();
    const settled = await parked.result;
    if (settled instanceof Error) assert.fail(`revoke-before-use: ${settled.message}`);
    const after = settled as RealUse;
    const decisions = await use.decisionsSince(new Date(parkedAt));
    t.diagnostic(`f05 revoke-before-use outcome=${JSON.stringify({ kind: after.outcome.kind,
      reason: 'reason' in after.outcome ? after.outcome.reason : null,
      receipts: 'receipts' in after.outcome ? after.outcome.receipts.map(receipt => receipt.outcome) : [] })} `
      + `uses=${JSON.stringify(after.uses)} decisions=${JSON.stringify(decisions.map(decision => [decision.outcome,
        decision.code, decision.recorded_at.toISOString()]))} parked=${new Date(parkedAt).toISOString()} `
      + `revoked=${new Date(revokedAt).toISOString()} released=${new Date(releasedAt).toISOString()}`);
    assert.deepEqual(after.uses, [{ outcome: 'discarded', candidates: 1 }], 'revoke-before-use: U = 0, the result discarded');
    // Astra case 7: a proved revoke is a refusal (kind 'denied'), never a context_recovery_required outage.
    assert.equal(after.outcome.kind, 'denied', 'revoke-before-use: the proved revoke is a refusal, not an outage');
    assert.ok('receipts' in after.outcome);
    assert.deepEqual(after.outcome.receipts.map(receipt => receipt.outcome), ['denied'],
      'revoke-before-use: the gateway receipt is the final reauthorization refusal');
    const records = await use.record(after);
    assert.deepEqual(records.map(record => record.body), [after.outcome], 'revoke-before-use: the discard is recorded');
    // R/A/E of the parked dispatch stay as they were before the revoke: one timely E whose result was never used.
    const delivered = deliveredResult(built, after, 'CHUNKS', 'revoke-before-use', parkedFrame);
    const parkedRow = await ledgerRow(built, parkedFrame.dispatchId);
    assert.ok(parkedRow);
    assert.deepEqual([parkedRow.spend, parkedRow.execution], ['admitted', 'timely'], 'revoke-before-use: A = 1, E = 1');
    assert.equal(parkedRow.result_digest, delivered.opened.resultDigest, 'revoke-before-use: E binds the discarded bytes');
    t.diagnostic(`f05 revoke-before-use R/A/E/U=1/1/1/0 dispatch=${parkedRow.dispatch_id}`);
  });

  // ---- Commit 4b (night/brainb1-4b-design-r2.md): eight direct cases on a real Temporal server and killable workers. ----
  const reader = (label: string) => {
    assert.ok(chain, 'chain built by the control step');
    const found = chain.extraReaders.find(extra => extra.label === label);
    assert.ok(found, `4b reader ${label} commissioned`);
    return found.reader;
  };
  await registerF05TemporalCases(t, {
    stack, chain: () => { assert.ok(chain, 'chain built by the control step'); return chain; }, admin, barrierPool,
    imageDigest: imageDigest(buildDir), query, measured, ledgerRow, arrivedLine,
    get readers() { return { r5: reader('r5'), r6: reader('r6'), r7: reader('r7') }; },
  });
});
