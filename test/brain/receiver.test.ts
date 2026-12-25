import assert from 'node:assert/strict';
import { generateKeyPairSync, X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import { createServer } from 'node:https';
import type { AddressInfo } from 'node:net';
import { connect } from 'node:tls';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { sha256 } from '../../src/contracts/digests.ts';
import { frame, frameBody } from '../../src/brain/broker-ipc-wire.ts';
import { createPreparedBrainForward } from '../../src/brain/prepared-brain-forward.ts';
import { admissionHeader, listenBrainReceiver } from '../../src/brain/receiver.ts';
import type { ReceiverAuthority, ReserveInput } from '../../src/brain/receiver-authority.ts';
import { verifyAdmissionToken } from '../../src/brain/receiver-token.ts';
import type { AdmissionScope } from '../../src/brain/receiver-token.ts';
import { decodeReceiverReply, encodeReceiverFrame, searchBodyBytes } from '../../src/brain/receiver-wire.ts';
import { brokerFixtureCertificates } from '../integration/broker-ipc-fixture.ts';

const dataset = '40970bfd-337f-45e5-9844-5df537179e54';
const signer = generateKeyPairSync('ed25519');
const issuer = { issuer: 'urn:gogo:brain-receiver', kid: 'k1', privateKey: signer.privateKey };
const audience = 'urn:gogo:backend:fixture';
const scope: AdmissionScope = {
  environmentId: 'env', callerScopeId: 'tenant', brainScopeId: 'brain-scope', brainId: 'brain', datasetId: dataset,
  action: 'search', actorId: 'actor', principalId: 'principal', role: 'specialist', scopeEpoch: 1, grantId: 'grant',
  grantRevision: 1, grantEpoch: 1, credentialEpoch: 1, registryIncarnation: 2, searchMode: 'CHUNKS', topK: 1,
};
const sender = { senderId: '5d6f2a10-3c4b-4e5f-8a9b-0c1d2e3f4a5b', cgroup: '/gogo/ingress' };
const clock = { domain: 'CLOCK_MONOTONIC' as const, nowMs: () => performance.now() };
const body = searchBodyBytes({ datasetIds: [dataset], searchType: 'CHUNKS', queryText: 'seeded marker', topK: 1 });
const receiverFrame = (deadline = Date.now() + 30_000) => ({
  handle: Buffer.alloc(32, 5), claimId: '0f6c1c62-8d1a-4c7e-9f61-2a0e3c3b5e11', dispatchId: '9b1a8d0e-4b8f-4d2a-8e0c-6a5f1d2e3c4b',
  incarnation: 2n, deadline, bearer: 'Bearer provider.jwt.value', body,
});

type Mode = 'win' | 'deny' | 'late';
async function fixture(t: TestContext, mode: { value: Mode }) {
  const directory = await mkdtemp('/tmp/v2-receiver-');
  t.after(() => rm(directory, { recursive: true, force: true }));
  const pki = brokerFixtureCertificates(directory);
  const calls = { reserve: [] as ReserveInput[], window: 0, backend: [] as { headers: Record<string, unknown>; body: Buffer; peer: string }[] };
  const backend = createServer({ ...pki.upstream, ca: pki.trust.ca, requestCert: true, rejectUnauthorized: true }, (req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => chunks.push(chunk));
    req.on('end', () => {
      const peer = (req.socket as import('node:tls').TLSSocket).getPeerX509Certificate();
      calls.backend.push({ headers: req.headers, body: Buffer.concat(chunks), peer: peer ? sha256(peer.raw) : '' });
      res.writeHead(200, { 'content-type': 'application/json' }).end('[{"dataset_id":"' + dataset + '"}]');
    });
  });
  backend.listen(0, '127.0.0.1');
  await once(backend, 'listening');
  t.after(() => { backend.closeAllConnections(); return new Promise<void>(resolve => backend.close(() => resolve())); });
  const origin = 'https://127.0.0.1:' + (backend.address() as AddressInfo).port;
  const authority: ReceiverAuthority = {
    reserve(input) {
      calls.reserve.push(input);
      if (mode.value === 'deny') return Promise.resolve(undefined);
      return Promise.resolve({ reservationId: 'f3a0c1d2-1111-4222-8333-944455556666', deadline: input.deadline,
        tokenExpiresAt: Math.floor(input.deadline / 1_000) * 1_000, scopeDigest: '0'.repeat(64), endpointId: 'endpoint-a', scope });
    },
    mintWindow() {
      calls.window++;
      return Promise.resolve({ timely: mode.value !== 'late', upper: Date.now() });
    },
  };
  const receiver = await listenBrainReceiver({ authority, issuer, pin: {
    ...pki.trust, ...pki.broker, host: '127.0.0.1', port: 0, ingressPeers: ['urn:gogo:worker'],
    backend: { ...pki.trust, endpointId: 'endpoint-a', origin, serverIdentity: '127.0.0.1', audience },
    backendClient: pki.worker,
  } });
  t.after(() => receiver.close());
  const port = (receiver.address() as AddressInfo).port;
  const forwardPin = { ...pki.trust, ...pki.worker, receiverUri: 'urn:gogo:broker', host: '127.0.0.1', port, origins: [origin],
    dispatchClock: clock };
  return { pki, calls, origin, port, forwardPin, peerDigest: sha256(new X509Certificate(pki.worker.cert).raw) };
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

void test('B1 receiver reserves once, mints one bound token and forwards the exact bytes once', async t => {
  const mode = { value: 'win' as Mode };
  const { calls, origin, forwardPin, peerDigest } = await fixture(t, mode);
  const response = await dispatch(forwardPin, origin, t.signal);
  assert.equal(response.status, 200);
  assert.match(await response.text(), new RegExp(dataset));
  assert.equal(calls.reserve.length, 1);
  const [input] = calls.reserve;
  assert.deepEqual([input?.requestDigest, input?.origin, input?.dispatchId, input?.queryDigest, input?.jwtFingerprint, input?.ingressPeer],
    [sha256(body), origin, receiverFrame().dispatchId, sha256('seeded marker'), sha256('provider.jwt.value'), 'urn:gogo:worker']);
  assert.equal(calls.window, 1);
  assert.equal(calls.backend.length, 1);
  const [seen] = calls.backend;
  assert.ok(seen);
  assert.deepEqual(seen.body, body);
  assert.equal(seen.headers.authorization, 'Bearer provider.jwt.value');
  assert.equal(seen.peer, peerDigest);
  const claims = verifyAdmissionToken({ issuer: issuer.issuer, kid: issuer.kid, publicKey: signer.publicKey, audience },
    String(seen.headers[admissionHeader]), { requestBytes: seen.body, peerDigest: seen.peer, now: Date.now() });
  assert.equal(claims.dsp, receiverFrame().dispatchId);
  assert.equal(sha256(claims.jti), input?.jtiDigest);
});

void test('B1 receiver forwards nothing when R is denied or the post-commit window is late', async t => {
  const mode = { value: 'deny' as Mode };
  const { calls, origin, forwardPin } = await fixture(t, mode);
  await assert.rejects(dispatch(forwardPin, origin, t.signal), { message: 'brain_read_denied' });
  assert.deepEqual([calls.reserve.length, calls.window, calls.backend.length], [1, 0, 0]);
  mode.value = 'late';
  await assert.rejects(dispatch(forwardPin, origin, t.signal), { message: 'brain_read_timeout' });
  assert.deepEqual([calls.reserve.length, calls.window, calls.backend.length], [2, 1, 0]);
});

void test('B1 receiver refuses an unpinned ingress peer and any malformed or second frame before R', async t => {
  const mode = { value: 'win' as Mode };
  const { calls, pki, port, origin, forwardPin } = await fixture(t, mode);
  await assert.rejects(dispatch({ ...forwardPin, ...pki.wrongSan }, origin, t.signal));
  const raw = async (bytes: Buffer) => {
    const socket = connect({ host: '127.0.0.1', port, ca: pki.trust.ca, ...pki.worker, checkServerIdentity: () => undefined,
      minVersion: 'TLSv1.3' });
    await once(socket, 'secureConnect');
    const chunks: Buffer[] = [];
    socket.on('data', (chunk: Buffer) => chunks.push(chunk));
    socket.on('error', () => undefined);
    socket.end(bytes);
    await once(socket, 'close');
    return Buffer.concat(chunks);
  };
  const malformed = frame(100);
  frameBody(malformed).fill(1);
  const denied = await raw(malformed);
  assert.equal(decodeReceiverReply(denied.subarray(5)).status, 'denied');
  const one = encodeReceiverFrame(receiverFrame());
  assert.equal((await raw(Buffer.concat([one, one]))).length, 0, 'a second frame on the connection drops it');
  assert.deepEqual([calls.reserve.length, calls.backend.length], [0, 0]);
});
