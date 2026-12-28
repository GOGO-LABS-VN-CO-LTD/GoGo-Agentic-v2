import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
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
import { controlAlpn, controlChallengeBytes, encodeControlHello } from '../../src/brain/receiver-control.ts';
import { brokerFixtureCertificates, f05GateIdentity } from '../integration/broker-ipc-fixture.ts';
import { sha256 } from '../../src/contracts/digests.ts';

const dataset = '40970bfd-337f-45e5-9844-5df537179e54';
const signer = generateKeyPairSync('ed25519');
const issuer = { issuer: 'urn:gogo:brain-receiver', kid: 'k1', privateKey: signer.privateKey };
const audience = 'urn:gogo:backend:fixture';
// The deployment's mode -> observed backend operation binding (deploy/cognee/f05/entrypoints.json for the F-05 gate).
const operations = { CHUNKS: 'ladybug.is_empty:lancedb.vector_search',
  CHUNKS_LEXICAL: 'ladybug.is_empty:ladybug.get_filtered_graph_data' } as const;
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
    backend: { ...pki.trust, endpointId: 'endpoint-a', origin, serverIdentity: '127.0.0.1', audience, operations },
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
      backend: { ...pki.trust, endpointId: 'endpoint-a', origin, serverIdentity, audience, operations }, backendClient: pki.worker,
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

// #576 B1 (Astra case 8a): after R and a timely mint window, the receiver mints and forwards only once the still-live
// ingress answers a fresh control challenge bound to the peer, dispatch and reservation. Real mTLS, real sender; the
// authority is a stub that parks the mint window until the test releases it (the real authority is the PG-A case).
async function controlFixture(t: TestContext) {
  const directory = await mkdtemp('/tmp/v2-receiver-control-');
  t.after(() => rm(directory, { recursive: true, force: true }));
  const pki = brokerFixtureCertificates(directory);
  const calls = { backend: 0, mints: 0, reserved: 0 };
  const backend = createServer({ ...pki.upstream, ca: pki.trust.ca, requestCert: true, rejectUnauthorized: true }, (_req, res) => {
    calls.backend++;
    res.writeHead(500).end();
  });
  backend.listen(0, '127.0.0.1');
  await once(backend, 'listening');
  t.after(() => { backend.closeAllConnections(); return new Promise<void>(resolve => backend.close(() => resolve())); });
  const origin = 'https://127.0.0.1:' + (backend.address() as AddressInfo).port;
  const reservationId = '3f1b2c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d';
  const scope = { environmentId: 'env', callerScopeId: 'tenant/workspace/product', brainScopeId: 'brain-scope',
    brainId: 'brain', datasetId: dataset, action: 'search' as const, actorId: 'actor', principalId: 'principal',
    role: 'service' as const, scopeEpoch: 1, grantId: 'grant', grantRevision: 1, grantEpoch: 1, credentialEpoch: 1,
    registryIncarnation: 1, searchMode: 'CHUNKS' as const, topK: 1 };
  let reserved!: () => void;
  const parked = new Promise<void>(resolve => { reserved = resolve; });
  let release!: () => void;
  const released = new Promise<void>(resolve => { release = resolve; });
  const authority: ReceiverAuthority = {
    reserve: input => {
      calls.reserved++;
      reserved();
      return Promise.resolve({ reservationId, deadline: input.deadline, tokenExpiresAt: Math.floor(input.deadline / 1_000) * 1_000,
        scopeDigest: '0'.repeat(64), endpointId: 'endpoint-a', scope });
    },
    // Parked after R; the window is still timely when released (the authority's clock is not the cause).
    mintWindow: async () => {
      await released;
      return { timely: true, upper: Date.now() };
    },
    ledger: () => assert.fail('a 500 reply reads no receipt'),
  };
  const counting = { ...issuer, get kid() { calls.mints++; return issuer.kid; } };
  const observed: { dispatchId: string; outcome: string }[] = [];
  const receiver = await listenBrainReceiver({ authority, issuer: counting, observe: event => observed.push({ ...event }), pin: {
    ...pki.trust, ...pki.broker, host: '127.0.0.1', port: 0, ingressPeers: ['urn:gogo:worker'],
    backend: { ...pki.trust, endpointId: 'endpoint-a', origin, serverIdentity: '127.0.0.1', audience, operations },
    backendClient: pki.worker,
  } });
  t.after(() => receiver.close());
  const port = (receiver.address() as AddressInfo).port;
  const forwardPin = { ...pki.trust, ...pki.worker, receiverUri: 'urn:gogo:broker', host: '127.0.0.1', port, origins: [origin],
    dispatchClock: clock };
  // Settles when the receiver either reports a control outcome for the dispatch or answers the caller.
  const settled = async (dispatchId: string) => {
    for (let tries = 0; tries < 100 && !observed.some(event => event.dispatchId === dispatchId); tries++) {
      await new Promise(resolve => setTimeout(resolve, 50));
    }
    // Any forward would have started synchronously after the outcome; give the backend a moment to see it.
    await new Promise(resolve => setTimeout(resolve, 200));
  };
  return { pki, calls, origin, port, forwardPin, parked, release, observed, settled, reservationId };
}

async function handoff(pin: Parameters<typeof createPreparedBrainForward>[0], origin: string, signal: AbortSignal) {
  const prepared = await createPreparedBrainForward(pin)(origin, '/api/v1/search', signal, sender);
  const now = clock.nowMs();
  const frame = receiverFrame();
  const { response } = await prepared.handoff(frame, signal, Date.now() + 30_000,
    { domain: clock.domain, beforeMs: now, afterMs: now, remainingMicros: 30_000_000 });
  void response.catch(() => undefined);
  return { prepared, response, frame };
}

void test('B1 receiver: an ingress cancel after R, released while still timely, mints nothing and forwards nothing', async t => {
  const f = await controlFixture(t);
  const ingress = new AbortController();
  const { frame } = await handoff(f.forwardPin, f.origin, ingress.signal);
  await f.parked;
  ingress.abort();
  await new Promise(resolve => setTimeout(resolve, 100));
  f.release();
  await f.settled(frame.dispatchId);
  assert.deepEqual([f.calls.reserved, f.calls.mints, f.calls.backend], [1, 0, 0], 'R = 1, zero mints, zero backend requests');
  assert.equal(f.observed.length, 1);
  assert.equal(f.observed[0]?.dispatchId, frame.dispatchId);
  assert.notEqual(f.observed[0]?.outcome, 'proved', 'the control exchange failed or closed');
});

void test('B1 receiver: ingress death after R abandons the burned reservation', async t => {
  const f = await controlFixture(t);
  const { prepared, frame } = await handoff(f.forwardPin, f.origin, t.signal);
  await f.parked;
  prepared.close();
  await new Promise(resolve => setTimeout(resolve, 100));
  f.release();
  await f.settled(frame.dispatchId);
  assert.deepEqual([f.calls.reserved, f.calls.mints, f.calls.backend], [1, 0, 0]);
  assert.deepEqual(f.observed.map(event => event.outcome), ['closed']);
});

void test('B1 receiver: a stale, cross-dispatch or ambiguous control reply never mints', async t => {
  const answers: [string, (challenge: Buffer) => Buffer, string][] = [
    ['cross-dispatch reply', challenge => {
      const answer = Buffer.from(challenge);
      answer[1] = 0x13;
      answer.fill(7, 2, 18);
      return answer;
    }, 'mismatch'],
    ['other reservation', challenge => {
      const answer = Buffer.from(challenge);
      answer[1] = 0x13;
      answer.fill(7, 18, 34);
      return answer;
    }, 'mismatch'],
    ['stale nonce', challenge => {
      const answer = Buffer.from(challenge);
      answer[1] = 0x13;
      answer.fill(0, 34);
      return answer;
    }, 'mismatch'],
    ['echoed challenge opcode', challenge => Buffer.from(challenge), 'mismatch'],
  ];
  for (const [label, answer, outcome] of answers) {
    await t.test(label, async t => {
      const f = await controlFixture(t);
      const frame = receiverFrame();
      const control = await rawControl(f.pki, f.port, frame.dispatchId, frame.claimId, answer);
      const data = await rawData(f.pki, f.port, frame);
      await f.parked;
      f.release();
      await f.settled(frame.dispatchId);
      control.destroy();
      data.destroy();
      assert.deepEqual([f.calls.reserved, f.calls.mints, f.calls.backend], [1, 0, 0], label);
      assert.deepEqual(f.observed.map(event => event.outcome), [outcome], label);
    });
  }
  await t.test('two control channels for one dispatch', async t => {
    const f = await controlFixture(t);
    const frame = receiverFrame();
    const echo = (challenge: Buffer) => { const reply = Buffer.from(challenge); reply[1] = 0x13; return reply; };
    const first = await rawControl(f.pki, f.port, frame.dispatchId, frame.claimId, echo);
    const second = await rawControl(f.pki, f.port, frame.dispatchId, frame.claimId, echo);
    const data = await rawData(f.pki, f.port, frame);
    await f.parked;
    f.release();
    await f.settled(frame.dispatchId);
    for (const socket of [first, second, data]) socket.destroy();
    assert.deepEqual([f.calls.reserved, f.calls.mints, f.calls.backend], [1, 0, 0]);
    assert.deepEqual(f.observed.map(event => event.outcome), ['ambiguous']);
  });
});

void test('B1 receiver: a live control channel forwards exactly once', async t => {
  const f = await controlFixture(t);
  const { prepared, response, frame } = await handoff(f.forwardPin, f.origin, t.signal);
  await f.parked;
  f.release();
  assert.equal((await response).status, 500, 'the backend status is relayed without a body');
  prepared.close();
  await f.settled(frame.dispatchId);
  assert.deepEqual([f.calls.reserved, f.calls.mints, f.calls.backend], [1, 1, 1], 'one mint, one backend request');
  assert.deepEqual(f.observed, [{ dispatchId: frame.dispatchId, outcome: 'proved' }]);
});

// #576 B1 F-03: a 2xx result is released only when the E receipt names the backend operation pinned for the admitted
// mode. A receipt for another operation, or none, is work the gate did not observe for this mode: discard.
void test('B1 receiver: a timely receipt for an operation other than the mode\'s pinned one releases nothing', async t => {
  const directory = await mkdtemp('/tmp/v2-receiver-operation-');
  t.after(() => rm(directory, { recursive: true, force: true }));
  const pki = brokerFixtureCertificates(directory);
  const result = Buffer.from('{"results":["seeded"]}');
  const backend = createServer({ ...pki.upstream, ca: pki.trust.ca, requestCert: true, rejectUnauthorized: true }, (_req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' }).end(result);
  });
  backend.listen(0, '127.0.0.1');
  await once(backend, 'listening');
  t.after(() => { backend.closeAllConnections(); return new Promise<void>(resolve => backend.close(() => resolve())); });
  const origin = 'https://127.0.0.1:' + (backend.address() as AddressInfo).port;
  const scope = { environmentId: 'env', callerScopeId: 'tenant/workspace/product', brainScopeId: 'brain-scope',
    brainId: 'brain', datasetId: dataset, action: 'search' as const, actorId: 'actor', principalId: 'principal',
    role: 'service' as const, scopeEpoch: 1, grantId: 'grant', grantRevision: 1, grantEpoch: 1, credentialEpoch: 1,
    registryIncarnation: 1, searchMode: 'CHUNKS' as const, topK: 1 };
  let backendOperation: string | null = null;
  const reservationId = '3f1b2c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d';
  let deadline = 0;
  const authority: ReceiverAuthority = {
    reserve: input => {
      deadline = input.deadline;
      return Promise.resolve({ reservationId, deadline: input.deadline, tokenExpiresAt: Math.floor(input.deadline / 1_000) * 1_000,
        scopeDigest: '0'.repeat(64), endpointId: 'endpoint-a', scope });
    },
    mintWindow: () => Promise.resolve({ timely: true, upper: Date.now() }),
    ledger: () => Promise.resolve({ reservationId, spendOutcome: 'admitted', executionOutcome: 'timely', requestDigest: sha256(body),
      resultDigest: sha256(result), deadline, tokenExpiresAt: Math.floor(deadline / 1_000) * 1_000, spendSequence: 1,
      searchMode: 'CHUNKS', backendOperation, executedUpper: Date.now() }),
  };
  const pin = (backendPin: Record<string, unknown>) => ({ ...pki.trust, ...pki.broker, host: '127.0.0.1', port: 0,
    ingressPeers: ['urn:gogo:worker'], backendClient: pki.worker,
    backend: { ...pki.trust, endpointId: 'endpoint-a', origin, serverIdentity: '127.0.0.1', audience, ...backendPin } });
  const receiver = await listenBrainReceiver({ authority, issuer, pin: pin({ operations }) as never });
  t.after(() => receiver.close());
  const forwardPin = { ...pki.trust, ...pki.worker, receiverUri: 'urn:gogo:broker', host: '127.0.0.1',
    port: (receiver.address() as AddressInfo).port, origins: [origin], dispatchClock: clock };
  const call = async () => {
    const prepared = await createPreparedBrainForward(forwardPin)(origin, '/api/v1/search', t.signal, sender);
    try {
      const now = clock.nowMs();
      const { response } = await prepared.handoff({ ...receiverFrame(), dispatchId: randomUUID() }, t.signal, Date.now() + 30_000,
        { domain: clock.domain, beforeMs: now, afterMs: now, remainingMicros: 30_000_000 });
      return await response;
    } finally {
      prepared.close();
    }
  };
  for (const other of [operations.CHUNKS_LEXICAL, 'unmatched', null]) {
    backendOperation = other;
    await assert.rejects(call(), { message: 'brain_read_unavailable' }, `receipt operation ${String(other)} is discarded`);
  }
  backendOperation = operations.CHUNKS;
  assert.equal((await call()).status, 200, 'the pinned CHUNKS operation releases the sealed result');
  // No pinned mode/operation binding, or one that misses a mode or is malformed: the receiver refuses to listen.
  for (const backendPin of [{}, { operations: { CHUNKS: operations.CHUNKS } },
    { operations: { ...operations, CHUNKS_LEXICAL: 'Not An Operation' } }]) {
    let listening: Awaited<ReturnType<typeof listenBrainReceiver>>;
    try {
      listening = await listenBrainReceiver({ authority, issuer, pin: pin(backendPin) as never });
    } catch (error) {
      assert.equal((error as Error).message, 'brain_read_denied');
      continue;
    }
    await listening.close();
    assert.fail(`listened with operations ${JSON.stringify(backendPin)}`);
  }
});

// #576 B1 F-07: the listener allows half-open sockets, so a control peer that only ends its write side must still have
// its socket closed by the receiver; otherwise ended controls hold the 64-connection budget until the lifetime timer.
void test('B1 receiver: completed and cancelled calls return connection occupancy to baseline', async t => {
  const directory = await mkdtemp('/tmp/v2-receiver-occupancy-');
  t.after(() => rm(directory, { recursive: true, force: true }));
  const pki = brokerFixtureCertificates(directory);
  const backend = createServer({ ...pki.upstream, ca: pki.trust.ca, requestCert: true, rejectUnauthorized: true }, (_req, res) => {
    res.writeHead(500).end();
  });
  backend.listen(0, '127.0.0.1');
  await once(backend, 'listening');
  t.after(() => { backend.closeAllConnections(); return new Promise<void>(resolve => backend.close(() => resolve())); });
  const origin = 'https://127.0.0.1:' + (backend.address() as AddressInfo).port;
  const scope = { environmentId: 'env', callerScopeId: 'tenant/workspace/product', brainScopeId: 'brain-scope',
    brainId: 'brain', datasetId: dataset, action: 'search' as const, actorId: 'actor', principalId: 'principal',
    role: 'service' as const, scopeEpoch: 1, grantId: 'grant', grantRevision: 1, grantEpoch: 1, credentialEpoch: 1,
    registryIncarnation: 1, searchMode: 'CHUNKS' as const, topK: 1 };
  const authority: ReceiverAuthority = {
    reserve: input => Promise.resolve({ reservationId: randomUUID(), deadline: input.deadline,
      tokenExpiresAt: Math.floor(input.deadline / 1_000) * 1_000, scopeDigest: '0'.repeat(64), endpointId: 'endpoint-a', scope }),
    mintWindow: () => Promise.resolve({ timely: true, upper: Date.now() }),
    ledger: () => assert.fail('a 500 reply reads no receipt'),
  };
  const outcomes: string[] = [];
  const receiver = await listenBrainReceiver({ authority, issuer, observe: event => outcomes.push(event.outcome), pin: {
    ...pki.trust, ...pki.broker, host: '127.0.0.1', port: 0, ingressPeers: ['urn:gogo:worker'],
    backend: { ...pki.trust, endpointId: 'endpoint-a', origin, serverIdentity: '127.0.0.1', audience, operations },
    backendClient: pki.worker,
  } });
  t.after(() => receiver.close());
  const port = (receiver.address() as AddressInfo).port;
  const forwardPin = { ...pki.trust, ...pki.worker, receiverUri: 'urn:gogo:broker', host: '127.0.0.1', port, origins: [origin],
    dispatchClock: clock };
  const baseline = receiver.occupancy();
  const closed = (socket: TLSSocket) => new Promise<boolean>(resolve => {
    if (socket.destroyed) { resolve(true); return; }
    const timer = setTimeout(() => resolve(false), 3_000);
    socket.once('close', () => { clearTimeout(timer); resolve(true); });
  });
  for (let round = 0; round < 3; round++) {
    // Completed: the production sender, answered challenge, backend status relayed.
    const prepared = await createPreparedBrainForward(forwardPin)(origin, '/api/v1/search', t.signal, sender);
    const now = clock.nowMs();
    const { response } = await prepared.handoff({ ...receiverFrame(), dispatchId: randomUUID() }, t.signal, Date.now() + 30_000,
      { domain: clock.domain, beforeMs: now, afterMs: now, remainingMicros: 30_000_000 });
    assert.equal((await response).status, 500);
    prepared.close();
    // Cancelled: the control peer half-closes after its hello and keeps its socket; the data peer half-closes too.
    const frame = { ...receiverFrame(), dispatchId: randomUUID() };
    const control = connect({ host: '127.0.0.1', port, ca: pki.trust.ca, ...pki.worker, checkServerIdentity: () => undefined,
      minVersion: 'TLSv1.3', ALPNProtocols: [controlAlpn] });
    control.on('error', () => undefined);
    control.on('data', () => undefined);
    await once(control, 'secureConnect');
    control.end(encodeControlHello(frame.dispatchId, frame.claimId));
    const data = await rawData(pki, port, frame);
    data.on('data', () => undefined);
    assert.equal(await closed(control), true, `round ${round}: the receiver closed the ended control socket`);
    assert.equal(await closed(data), true, `round ${round}: the data socket closed after the reply`);
  }
  for (let tries = 0; tries < 40 && receiver.occupancy() !== baseline; tries++) await new Promise(resolve => setTimeout(resolve, 50));
  assert.equal(receiver.occupancy(), baseline, 'occupancy is back to baseline');
  assert.deepEqual(outcomes, ['proved', 'closed', 'proved', 'closed', 'proved', 'closed']);
});

async function rawControl(pki: ReturnType<typeof brokerFixtureCertificates>, port: number, dispatchId: string, claimId: string,
  answer: (challenge: Buffer) => Buffer) {
  const socket = connect({ host: '127.0.0.1', port, ca: pki.trust.ca, ...pki.worker, checkServerIdentity: () => undefined,
    minVersion: 'TLSv1.3', ALPNProtocols: [controlAlpn] });
  socket.on('error', () => undefined);
  await once(socket, 'secureConnect');
  socket.write(encodeControlHello(dispatchId, claimId));
  let buffered = Buffer.alloc(0);
  socket.on('data', (chunk: Buffer) => {
    buffered = Buffer.concat([buffered, chunk]);
    if (buffered.length === controlChallengeBytes) socket.write(answer(buffered));
  });
  return socket;
}

async function rawData(pki: ReturnType<typeof brokerFixtureCertificates>, port: number, input: ReturnType<typeof receiverFrame>) {
  const socket = connect({ host: '127.0.0.1', port, ca: pki.trust.ca, ...pki.worker, checkServerIdentity: () => undefined,
    minVersion: 'TLSv1.3' });
  socket.on('error', () => undefined);
  await once(socket, 'secureConnect');
  socket.end(encodeReceiverFrame(input));
  return socket;
}
