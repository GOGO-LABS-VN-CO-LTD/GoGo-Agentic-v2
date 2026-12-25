import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import { createServer } from 'node:https';
import type { AddressInfo } from 'node:net';
import { connect } from 'node:tls';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { frame, frameBody } from '../../src/brain/broker-ipc-wire.ts';
import { createPreparedBrainForward } from '../../src/brain/prepared-brain-forward.ts';
import { listenBrainReceiver } from '../../src/brain/receiver.ts';
import { createReceiverAuthority } from '../../src/brain/receiver-authority.ts';
import { FileDenialJournal } from '../../src/persistence/journal.ts';
import { postgresPool } from '../../src/persistence/postgres.ts';
import { decodeReceiverReply, encodeReceiverFrame, searchBodyBytes } from '../../src/brain/receiver-wire.ts';
import { brokerFixtureCertificates } from '../integration/broker-ipc-fixture.ts';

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
  assert.equal(calls.backend, 0);
});
