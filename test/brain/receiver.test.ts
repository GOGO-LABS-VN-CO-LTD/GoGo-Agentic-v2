import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import { createServer } from 'node:https';
import type { AddressInfo } from 'node:net';
import { connect, createSecureContext } from 'node:tls';
import type { TLSSocket } from 'node:tls';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { frame, frameBody } from '../../src/brain/broker-ipc-wire.ts';
import { createPreparedBrainForward } from '../../src/brain/prepared-brain-forward.ts';
import { createBrainNativeAuthEndpoint } from '../../src/brain/broker-native-auth.ts';
import { createBrainIngressClient } from '../../src/brain/ingress-ipc-client.ts';
import { listenBrainIngress } from '../../src/brain/ingress-ipc-server.ts';
import { listenBrainReceiver } from '../../src/brain/receiver.ts';
import { createReceiverAuthority } from '../../src/brain/receiver-authority.ts';
import type { ReceiverAuthority } from '../../src/brain/receiver-authority.ts';
import { FileDenialJournal } from '../../src/persistence/journal.ts';
import { postgresPool } from '../../src/persistence/postgres.ts';
import { decodeReceiverReply, encodeReceiverFrame, searchBodyBytes } from '../../src/brain/receiver-wire.ts';
import { brokerFixtureCertificates, f05GateIdentity } from '../integration/broker-ipc-fixture.ts';

const dataset = '40970bfd-337f-45e5-9844-5df537179e54';
const signer = generateKeyPairSync('ed25519');
const issuer = { issuer: 'urn:gogo:brain-receiver', kid: 'k1', privateKey: signer.privateKey };
const audience = 'urn:gogo:backend:fixture';
const sender = { senderId: '5d6f2a10-3c4b-4e5f-8a9b-0c1d2e3f4a5b', cgroup: '/gogo/ingress' };
const clock = { domain: 'CLOCK_MONOTONIC' as const, nowMs: () => performance.now() };
const body = searchBodyBytes({ datasetIds: [dataset], searchType: 'CHUNKS', queryText: 'seeded marker', topK: 1 });
const receiverFrame = (deadline = Date.now() + 30_000) => ({
  handle: Buffer.alloc(32, 5), claimId: '0f6c1c62-8d1a-4c7e-9f61-2a0e3c3b5e11', dispatchId: '9b1a8d0e-4b8f-4d2a-8e0c-6a5f1d2e3c4b',
  incarnation: 2n, deadline, bearer: 'Bearer provider.jwt.value', body,
});

// The real authority over a database that cannot be reached: any R attempt would surface as `unavailable`, so a
// `denied` reply and zero backend requests prove the refusal happened before R. R/A/E against PostgreSQL are
// covered by the B1 receiver authority case in test/integration/brain-provider-registry.ts.
async function fixture(t: TestContext) {
  const directory = await mkdtemp('/tmp/v2-receiver-');
  t.after(() => rm(directory, { recursive: true, force: true }));
  const pki = brokerFixtureCertificates(directory);
  const calls = { backend: 0 };
  const backend = createServer({ ...pki.upstream, ca: pki.trust.ca, requestCert: true, rejectUnauthorized: true }, (_req, res) => {
    calls.backend++;
    res.writeHead(500).end();
  });
  backend.listen(0, '127.0.0.1');
  await once(backend, 'listening');
  t.after(() => { backend.closeAllConnections(); return new Promise<void>(resolve => backend.close(() => resolve())); });
  const origin = 'https://127.0.0.1:' + (backend.address() as AddressInfo).port;
  const pool = postgresPool('postgres://v2_brain_receiver_fixture:unreachable@127.0.0.1:1/none', 1, { connectionTimeoutMillis: 1_000 });
  t.after(() => pool.end());
  const authority = createReceiverAuthority({ pool, inventoryDigest: '0'.repeat(64),
    denials: new FileDenialJournal(directory + '/ledger', directory + '/witness.json', randomBytes(32)) });
  const receiver = await listenBrainReceiver({ authority, issuer, pin: {
    ...pki.trust, ...pki.broker, host: '127.0.0.1', port: 0, ingressPeers: ['urn:gogo:worker'],
    backend: { ...pki.trust, endpointId: 'endpoint-a', origin, serverIdentity: '127.0.0.1', audience },
    backendClient: pki.worker,
  } });
  t.after(() => receiver.close());
  const port = (receiver.address() as AddressInfo).port;
  const forwardPin = { ...pki.trust, ...pki.worker, receiverUri: 'urn:gogo:broker', host: '127.0.0.1', port, origins: [origin],
    dispatchClock: clock };
  return { pki, calls, origin, port, forwardPin };
}

async function dispatch(pin: Parameters<typeof createPreparedBrainForward>[0], origin: string, signal: AbortSignal, deadline?: number) {
  const prepared = await createPreparedBrainForward(pin)(origin, '/api/v1/search', signal, sender);
  try {
    const now = clock.nowMs();
    const { response } = await prepared.handoff(receiverFrame(deadline), signal, Date.now() + 30_000,
      { domain: clock.domain, beforeMs: now, afterMs: now, remainingMicros: 30_000_000 });
    return await response;
  } finally {
    prepared.close();
  }
}

void test('B1 receiver refuses an unpinned ingress peer and any malformed or second frame before R', async t => {
  const { calls, pki, port, origin, forwardPin } = await fixture(t);
  await assert.rejects(dispatch({ ...forwardPin, ...pki.wrongSan }, origin, t.signal));
  const raw = async (bytes: Buffer) => {
    const socket = connect({ host: '127.0.0.1', port, ca: pki.trust.ca, ...pki.worker, checkServerIdentity: () => undefined,
      minVersion: 'TLSv1.3' });
    await once(socket, 'secureConnect');
    const chunks: Buffer[] = [];
    socket.on('data', (chunk: Buffer) => chunks.push(chunk));
    socket.on('error', () => undefined);
    // A dropped connection may arrive as a reset: `events.once` would reject on that 'error', so wait for close only.
    const closed = new Promise<void>(resolve => socket.once('close', () => resolve()));
    socket.end(bytes);
    await closed;
    return Buffer.concat(chunks);
  };
  const malformed = frame(100);
  frameBody(malformed).fill(1);
  const denied = await raw(malformed);
  assert.equal(decodeReceiverReply(denied.subarray(5)).status, 'denied');
  const one = encodeReceiverFrame(receiverFrame());
  assert.equal((await raw(Buffer.concat([one, one]))).length, 0, 'a second frame on the connection drops it');
  assert.equal(calls.backend, 0);
});

// #576 B1 decision 2. The front routes on SNI and the F-05 profile dials the front by IP, so every dialer to the gate
// origin (receiver -> backend, ingress OpenAPI, broker native auth) must announce the pinned DNS identity itself. This
// server answers an unknown or missing SNI with an IP-only certificate (what the front's unroutable default amounts to
// for the client) and the gate name with either the gate certificate or, in `impostor` mode, a same-CA certificate
// for another name. CA plus exact SAN still decide identity; SNI only selects the route.
void test('B1 dialers announce the pinned DNS identity as SNI when the origin dials an IP', async t => {
  const directory = await mkdtemp('/tmp/v2-receiver-sni-');
  t.after(() => rm(directory, { recursive: true, force: true }));
  const pki = brokerFixtureCertificates(directory);
  let impostor = false;
  const seen: { path: string; sni: string | false | null; peer: boolean }[] = [];
  const gate = createSecureContext({ ...pki.gate, ca: pki.trust.ca });
  const other = createSecureContext({ ...pki.otherGate, ca: pki.trust.ca });
  const server = createServer({
    ...pki.upstream, ca: pki.trust.ca, requestCert: true, rejectUnauthorized: false,
    SNICallback: (name, done) => { done(null, name === f05GateIdentity ? (impostor ? other : gate) : undefined); },
  }, (req, res) => {
    const socket = req.socket as TLSSocket;
    seen.push({ path: req.url ?? '', sni: socket.servername, peer: socket.authorized });
    if (req.url === '/openapi.json') res.end('{"paths":{}}');
    else if (req.url === '/api/v1/users/me') res.end('{"id":"fixture"}');
    else res.writeHead(500).end();
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => { server.closeAllConnections(); return new Promise<void>(resolve => server.close(() => resolve())); });
  const origin = 'https://127.0.0.1:' + (server.address() as AddressInfo).port;

  // Receiver -> backend, after a stub R win (the real authority is covered by the PG-A receiver case).
  const scope = { environmentId: 'env', callerScopeId: 'tenant/workspace/product', brainScopeId: 'brain-scope',
    brainId: 'brain', datasetId: dataset, action: 'search' as const, actorId: 'actor', principalId: 'principal',
    role: 'service' as const, scopeEpoch: 1, grantId: 'grant', grantRevision: 1, grantEpoch: 1, credentialEpoch: 1,
    registryIncarnation: 1, searchMode: 'CHUNKS' as const, topK: 1 };
  const authority: ReceiverAuthority = {
    reserve: input => Promise.resolve({ reservationId: '3f1b2c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d', deadline: input.deadline,
      tokenExpiresAt: Math.floor(input.deadline / 1_000) * 1_000, scopeDigest: '0'.repeat(64), endpointId: 'endpoint-a', scope }),
    mintWindow: () => Promise.resolve({ timely: true, upper: Date.now() }),
    ledger: () => assert.fail('a 500 reply reads no receipt'),
  };
  const receiverFor = async (serverIdentity: string) => {
    const receiver = await listenBrainReceiver({ authority, issuer, pin: {
      ...pki.trust, ...pki.broker, host: '127.0.0.1', port: 0, ingressPeers: ['urn:gogo:worker'],
      backend: { ...pki.trust, endpointId: 'endpoint-a', origin, serverIdentity, audience }, backendClient: pki.worker,
    } });
    t.after(() => receiver.close());
    return { ...pki.trust, ...pki.worker, receiverUri: 'urn:gogo:broker', host: '127.0.0.1',
      port: (receiver.address() as AddressInfo).port, origins: [origin], dispatchClock: clock };
  };
  const status = async (serverIdentity: string) => {
    const reply = await dispatch(await receiverFor(serverIdentity), origin, t.signal);
    return reply.status;
  };
  assert.equal(await status(f05GateIdentity), 500, 'right SNI reaches the backend');
  assert.deepEqual(seen.splice(0), [{ path: '/api/v1/search', sni: f05GateIdentity, peer: true }]);
  // The receiver never relays a failed forward: both refusals surface as `unavailable` (outcome unknown, no retry).
  impostor = true;
  await assert.rejects(status(f05GateIdentity), { message: 'brain_read_unavailable' }, 'right SNI, certificate for another name');
  impostor = false;
  await assert.rejects(status('other.f05.internal'), { message: 'brain_read_unavailable' }, 'wrong SNI gets no gate certificate');
  assert.deepEqual(seen, [], 'neither refusal reached the handler');

  // Ingress OpenAPI through the same IP-dialled origin.
  const path = directory + '/ingress.sock';
  const listener = await listenBrainIngress({
    pin: { ...pki.trust, ...pki.wrongBroker, path, environment: 'fixture', workers: [{ caFingerprint: pki.trust.caFingerprint,
      uri: 'urn:gogo:worker', environment: 'fixture', workerLogin: 'fixture_worker', workloadId: 'fixture' }] },
    openApiPins: [{ ...pki.trust, origin, serverIdentity: f05GateIdentity }],
  });
  t.after(() => listener.close());
  const ingress = createBrainIngressClient({ ...pki.trust, ...pki.worker, path, ingressUri: 'urn:gogo:ingress' });
  const openApi = await ingress.openApi(new URL('/openapi.json', origin), t.signal);
  assert.equal(openApi.status, 200);
  assert.deepEqual(seen.splice(0), [{ path: '/openapi.json', sni: f05GateIdentity, peer: false }]);
  impostor = true;
  await assert.rejects(ingress.openApi(new URL('/openapi.json', origin), t.signal));
  impostor = false;

  // Broker native auth: same origin, same SNI, and the broker presents its own client certificate.
  const nativePin = { ...pki.trust, origin, serverIdentity: f05GateIdentity, providerInstance: 'fixture',
    endpointId: 'fixture-endpoint', audience: 'fixture-audience', imageDigest: '1'.repeat(64),
    servedOpenApi: { paths: { '/api/v1/users/me': { get: {} } } }, credentialMounts: new Map<string, string>() };
  const native = createBrainNativeAuthEndpoint({ ...nativePin, client: pki.worker });
  assert.ok(native);
  assert.deepEqual(await native.self('fixture.jwt', t.signal, Date.now() + 5_000), { id: 'fixture' });
  assert.deepEqual(seen.splice(0), [{ path: '/api/v1/users/me', sni: f05GateIdentity, peer: true }]);
  const anonymous = createBrainNativeAuthEndpoint(nativePin);
  assert.ok(anonymous);
  await anonymous.self('fixture.jwt', t.signal, Date.now() + 5_000);
  assert.deepEqual(seen.splice(0), [{ path: '/api/v1/users/me', sni: f05GateIdentity, peer: false }],
    'without its certificate the broker is anonymous to the gate');
  impostor = true;
  await assert.rejects(native.self('fixture.jwt', t.signal, Date.now() + 5_000), { message: 'brain_read_denied' });
  impostor = false;
  assert.throws(() => createBrainNativeAuthEndpoint({ ...nativePin, origin: 'https://other.f05.internal:1' }),
    { message: 'brain_read_denied' }, 'a DNS origin must still name the pinned identity');
  assert.deepEqual(seen, []);
});
