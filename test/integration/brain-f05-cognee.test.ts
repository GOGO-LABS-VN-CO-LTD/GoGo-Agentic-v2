// #576 B1 F-05 oracle on the real compose stack (deploy/cognee/f05: gate image FROM the pinned Cognee digest, collector,
// TLS front, PostgreSQL). Runs only in the integration-cognee lane after `run-oracle.sh build|pki|up`, with
// V2_COGNEE_IT=1, F05_RUN_DIR and F05_BUILD_DIR set; with V2_COGNEE_IT=1 a missing stack fails, it never skips.
//
// Commit 1 of the oracle design (night/brainb1-oracle-design.md): native auth on the shared gate origin (decision 1),
// SNI from the pin through the front (decision 2), and the native user, seed and registration export from a real
// cognify (decisions 5 and 6). The R/A/E/U cells are added by commit 2.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { test } from 'node:test';
import { createBrainNativeAuthEndpoint } from '../../src/brain/broker-native-auth.ts';
import { createBrainIngressClient } from '../../src/brain/ingress-ipc-client.ts';
import { listenBrainIngress } from '../../src/brain/ingress-ipc-server.ts';
import { brokerFixtureCertificates } from './broker-ipc-fixture.ts';
import { exportF05Registrations, f05Call, f05NativeEmail, loadF05Stack, seedF05Native } from './brain-f05-stack.ts';
import type { F05Stack, NativeSeed } from './brain-f05-stack.ts';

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
  const front = (path: string, options: Parameters<typeof f05Call>[3] = {}) => f05Call(stack, stack.frontOrigin, path, options);
  let seed: NativeSeed | undefined;
  let servedOpenApi: unknown;

  await t.test('B1 F-05 front routes the pinned SNI to the gate and refuses any other name', async () => {
    const openApi = await front('/openapi.json');
    assert.equal(openApi.status, 200);
    servedOpenApi = JSON.parse(openApi.body.toString('utf8'));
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
    const attempts = readFileSync(stack.frontAttempts, 'utf8');
    assert.match(attempts, new RegExp(`sni=${stack.gateIdentity.replaceAll('.', '\\.')} upstream=cognee-gate`));
    assert.match(attempts, /sni=other\.f05\.internal upstream=127\.0\.0\.1:9/);
  });

  await t.test('B1 F-05 native user is registered once in a fresh volume and the seed registers from real cognify', async () => {
    seed = await seedF05Native(stack, 'f05-' + stack.runId, f05SeedDocuments);
    const registrations = await exportF05Registrations(stack, seed);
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
});
