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
// Not yet in this suite, with the reason and where each runs:
// - Real U through a Temporal worker and Activity (decision 4): next commit on this chain; CI + mini.
// - Late R/spend, revoke orders, A->C, C->E late E, two replicas/restart/replay, crash/lost ACK: need the
//   arrived -> release barriers of decision 3 on this chain; next commits; CI + mini.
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
import { sha256 } from '../../src/contracts/digests.ts';
import { withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { brokerFixtureCertificates } from './broker-ipc-fixture.ts';
import { startF05Chain } from './brain-f05-chain.ts';
import type { F05Chain } from './brain-f05-chain.ts';
import { bootstrapF05Postgres, collectorBoundary, collectorWindow, exportF05Registrations, f05Call, f05NativeEmail,
  f05NativeJwtLifetimeSeconds, frontAttempts, loadF05Stack, seedF05Native, waitF05Ready, waitForLines } from './brain-f05-stack.ts';
import type { F05Registration, F05Stack, NativeSeed } from './brain-f05-stack.ts';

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
  await t.test('B1 F-05 direct route: forged, mis-bound and unreserved admission tokens at the gate admit and read nothing',
    async () => {
      assert.ok(seed, 'seed step ran');
      // Setup reads (register, cognify, export) end below an acknowledged boundary; only the window after it counts.
      const boundary = await collectorBoundary(stack);
      const attemptsBefore = frontAttempts(stack).length;
      const issuer: AdmissionIssuer = { issuer: stack.issuer, kid: stack.kid, privateKey: createPrivateKey(stack.admissionKey) };
      const peer = (pem: { cert: Buffer }) => sha256(new X509Certificate(pem.cert).raw);
      const scope = (topK = 1): AdmissionScope => ({ environmentId: 'dev-fixture', callerScopeId: 'f05/gogo/brain',
        brainScopeId: 'f05-brain-scope', brainId: 'f05-brain', datasetId: seed!.datasetId, action: 'search',
        actorId: 'f05-actor', principalId: 'f05-principal', role: 'service', scopeEpoch: 1, grantId: 'f05-grant',
        grantRevision: 1, grantEpoch: 1, credentialEpoch: 1, registryIncarnation: 1, searchMode: 'CHUNKS', topK });
      const body = (topK = 1) => searchBodyBytes({ datasetIds: [seed!.datasetId], searchType: 'CHUNKS', queryText: 'ferry', topK });
      const mint = (overrides: Partial<{ issuer: AdmissionIssuer; audience: string; peer: string; bytes: Buffer;
        scope: AdmissionScope; deadline: number }> = {}) => mintAdmissionToken(overrides.issuer ?? issuer, {
        audience: overrides.audience ?? stack.audience, reservationId: randomUUID(), dispatchId: randomUUID(),
        requestDigest: sha256(overrides.bytes ?? body()), peerDigest: overrides.peer ?? peer(stack.receivers[0]),
        deadline: overrides.deadline ?? Date.now() + 20_000, scope: overrides.scope ?? scope(),
      }, Date.now()).token;
      const otherKey = generateKeyPairSync('ed25519').privateKey;
      const expiring = mint({ deadline: Date.now() + 1_200 });
      await new Promise(resolve => setTimeout(resolve, 2_500));
      // [label, token or null, presenting receiver leaf, body]. Every case is one connection through the front.
      const cases: [string, string | null, { cert: Buffer; key: Buffer }, Buffer][] = [
        ['unreserved, otherwise valid', mint(), stack.receivers[0], body()],
        ['signature by another key', mint({ issuer: { ...issuer, privateKey: otherKey } }), stack.receivers[0], body()],
        ['unknown kid', mint({ issuer: { ...issuer, kid: 'f05-other-kid' } }), stack.receivers[0], body()],
        ['other issuer', mint({ issuer: { ...issuer, issuer: 'urn:gogo:f05:other' } }), stack.receivers[0], body()],
        ['other audience', mint({ audience: 'urn:gogo:f05:other-gate' }), stack.receivers[0], body()],
        ['bound to the other receiver leaf', mint({ peer: peer(stack.receivers[1]) }), stack.receivers[0], body()],
        ['bytes differ from the bound digest', mint(), stack.receivers[0], body(2)],
        ['body scope differs from the token scope', mint({ bytes: body(2) }), stack.receivers[0], body(2)],
        ['expired at the gate clock', expiring, stack.receivers[0], body()],
        ['no admission header', null, stack.receivers[0], body()],
        ['unpinned same-CA receiver leaf', mint({ peer: peer(stack.unpinnedReceiver) }), stack.unpinnedReceiver, body()],
      ];
      for (const [label, token, client, bytes] of cases) {
        const response = await front('/api/v1/search', { method: 'POST', client, body: bytes,
          headers: { 'content-type': 'application/json', ...(token ? { [admissionHeader]: token } : {}) } });
        assert.equal(response.status, 403, label);
        assert.equal(response.body.length, 0, label + ': nothing released');
      }
      // A = 0: no spend row. E = 0: no gate-listener request reached Cognee and no dataset read happened.
      const spends = await withConnection(admin, client => client.query('SELECT count(*)::int AS n FROM v2.brain_admission_spends'));
      assert.equal(spends.rows[0]?.n, 0);
      const end = await collectorBoundary(stack);
      const window = collectorWindow(stack, boundary);
      assert.equal(window.complete, true, 'collector window has no gap or restart');
      assert.deepEqual(window.entries.filter(event => event.listener === 'gate'), [], 'no request reached Cognee');
      assert.deepEqual(window.reads, [], 'no dataset read, correlated or not');
      assert.ok(end > boundary);
      // Zero resend: exactly one front attempt per request, each on the gate route.
      const deadline = Date.now() + 15_000;
      while (frontAttempts(stack).length < attemptsBefore + cases.length && Date.now() < deadline) {
        await new Promise(resolve => setTimeout(resolve, 250));
      }
      const attempts = frontAttempts(stack).slice(attemptsBefore);
      assert.equal(attempts.length, cases.length);
      for (const line of attempts) assert.match(line, new RegExp(`sni=${stack.gateIdentity.replaceAll('.', '\\.')} upstream=\\S+:8443`));
      t.diagnostic(`f05 direct-route cases=${cases.length} A=0 E=0 attempts=${attempts.length}`);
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
    const built: F05Chain = await startF05Chain(t, stack, admin, { seed, registered: target, openApi: servedOpenApiText,
      servedOpenApi, imageDigest: imageDigest(buildDir) });
    for (const [mode, source] of [['CHUNKS', 'ticket'], ['CHUNKS', 'jwt'], ['CHUNKS_LEXICAL', 'ticket'],
      ['CHUNKS_LEXICAL', 'jwt']] as const) {
      const label = `${mode}/${source}`;
      const before = (await built.ledger()).length;
      const sendsBefore = built.sends.count;
      const loginsBefore = built.logins.count;
      const boundary = await collectorBoundary(stack);
      const result = await built.dispatchOnce(`control-${mode.toLowerCase()}-${source}`, { mode, topK: 1,
        query: 'harbour ferry for tenant gogo sails at nine' }, source === 'ticket' ? new Date(Date.now() + 25_000) : undefined);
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
      await collectorBoundary(stack);
      const window = collectorWindow(stack, boundary);
      assert.equal(window.complete, true, label + ': collector window complete');
      const searches = window.entries.filter(event => event.listener === 'gate' && event.path === '/api/v1/search');
      assert.equal(searches.length, 1, label + ': one search reached Cognee');
      assert.equal(searches[0]?.dispatch, row.dispatch_id, label + ': recorder dispatch = ledger dispatch');
      assert.equal(window.entries.filter(event => event.listener === 'gate' && event.path === '/api/v1/auth/login').length,
        built.logins.count - loginsBefore, label + ': one native login per broker call');
      assert.ok(window.reads.length > 0, label + ': the search read the dataset');
      assert.deepEqual(window.reads.filter(event => event.dispatch && event.dispatch !== row.dispatch_id), [],
        label + ': no read attributed to another dispatch');
      t.diagnostic(`f05 control ${label} R/A/E/U=1/1/1/1 reads=${window.reads.length} dispatch=${row.dispatch_id}`);
    }
  });
});
