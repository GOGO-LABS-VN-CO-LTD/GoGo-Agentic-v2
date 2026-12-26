import assert from 'node:assert/strict';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import type { AddressInfo } from 'node:net';
import { createServer } from 'node:tls';
import type { TLSSocket } from 'node:tls';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { createPreparedBrainForward } from '../../src/brain/prepared-brain-forward.ts';
import { decodeReceiverFrame, encodeReceiverReply, searchBodyBytes } from '../../src/brain/receiver-wire.ts';
import { controlAlpn, controlHelloBytes, encodeControlHello } from '../../src/brain/receiver-control.ts';
import { brokerFixtureCertificates } from '../integration/broker-ipc-fixture.ts';

const sender = { senderId: '5d6f2a10-3c4b-4e5f-8a9b-0c1d2e3f4a5b', cgroup: '/gogo/ingress' };
const origin = 'https://cognee.internal:8000';
// A real monotonic clock for the transport seam; the kernel-domain pairing is covered by dispatch-clock.test.ts.
const clock = { domain: 'CLOCK_MONOTONIC' as const, nowMs: () => performance.now() };
const sample = (remainingMicros = 60_000_000) => {
  const now = clock.nowMs();
  return { domain: clock.domain, beforeMs: now, afterMs: now, remainingMicros };
};
const handoffFrame = () => ({
  handle: Buffer.alloc(32, 9), claimId: '0f6c1c62-8d1a-4c7e-9f61-2a0e3c3b5e11', dispatchId: '9b1a8d0e-4b8f-4d2a-8e0c-6a5f1d2e3c4b',
  incarnation: 2n, deadline: Date.now() + 60_000, bearer: 'Bearer aaa.bbb.ccc',
  body: searchBodyBytes({ datasetIds: ['40970bfd-337f-45e5-9844-5df537179e54'], searchType: 'CHUNKS', queryText: 'q', topK: 1 }),
});

type Reply = 'ok' | 'drop';
async function receiverFixture(t: TestContext) {
  const directory = await mkdtemp('/tmp/v2-forward-');
  t.after(() => rm(directory, { recursive: true, force: true }));
  const pki = brokerFixtureCertificates(directory);
  // Search connections (one frame, then FIN) and control connections (#576 case 8a) are counted apart.
  const seen = { connections: 0, bytes: 0, frames: [] as Buffer[], ended: 0, controls: 0, controlBytes: [] as Buffer[] };
  let reply: Reply = 'ok';
  const server = createServer({ ...pki.broker, ca: pki.trust.ca, requestCert: true, rejectUnauthorized: true,
    minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ALPNProtocols: [controlAlpn] }, (socket: TLSSocket) => {
    if (socket.alpnProtocol === controlAlpn) {
      seen.controls++;
      socket.on('data', (chunk: Buffer) => { seen.controlBytes.push(Buffer.from(chunk)); });
      socket.on('error', () => undefined);
      return;
    }
    seen.connections++;
    const chunks: Buffer[] = [];
    socket.on('data', (chunk: Buffer) => { seen.bytes += chunk.length; chunks.push(Buffer.from(chunk)); });
    socket.on('end', () => {
      const received = Buffer.concat(chunks);
      // A peer that closes before writing (a refused handoff, timing-dependent FIN vs RST) sent no frame.
      if (received.length === 0) return;
      seen.ended++;
      seen.frames.push(received);
      if (reply === 'drop') { socket.destroy(); return; }
      socket.end(encodeReceiverReply('ok', 200, Buffer.from('[{"seed":1}]')));
    });
    socket.on('error', () => undefined);
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise<void>(resolve => server.close(() => resolve())));
  const { port } = server.address() as AddressInfo;
  const pin = { ...pki.trust, ...pki.worker, receiverUri: 'urn:gogo:broker', host: '127.0.0.1', port, origins: [origin] };
  return { pki, pin, seen, setReply: (value: Reply) => { reply = value; } };
}

void test('B1 prepared forward sends no request bytes before handoff and exactly one frame at handoff', async t => {
  const { pin, seen } = await receiverFixture(t);
  const prepare = createPreparedBrainForward({ ...pin, dispatchClock: clock });
  const prepared = await prepare(origin, '/api/v1/search', t.signal, sender);
  await new Promise(resolve => setTimeout(resolve, 50));
  assert.deepEqual([seen.connections, seen.bytes, seen.controls, Buffer.concat(seen.controlBytes).length], [1, 0, 1, 0],
    'one search and one control connection, no byte on either before handoff');
  const frame = handoffFrame();
  const { response } = await prepared.handoff(frame, t.signal, Date.now() + 30_000, sample());
  const upstream = await response;
  assert.equal(upstream.status, 200);
  assert.equal(await upstream.text(), '[{"seed":1}]');
  assert.equal(seen.frames.length, 1);
  assert.equal(seen.ended, 1, 'write side is closed after the single frame');
  const decoded = decodeReceiverFrame(seen.frames[0]!.subarray(5));
  assert.equal(decoded.dispatchId, frame.dispatchId);
  assert.deepEqual(Buffer.from(decoded.body), Buffer.from(frame.body));
  assert.deepEqual(Buffer.concat(seen.controlBytes), encodeControlHello(frame.dispatchId, frame.claimId),
    'the control channel carried only the dispatch hello');
  assert.equal(Buffer.concat(seen.controlBytes).length, controlHelloBytes);
  await assert.rejects(prepared.handoff(handoffFrame(), t.signal, Date.now() + 30_000, sample()), { message: 'brain_read_denied' });
  prepared.close();
  prepared.close();
  assert.equal(seen.frames.length, 1);
});

void test('B1 prepared forward certifies zero bytes on every refusal before the write', async t => {
  const { pin, seen } = await receiverFixture(t);
  const prepare = createPreparedBrainForward({ ...pin, dispatchClock: clock });
  const aborted = AbortSignal.abort();
  for (const attempt of [
    (p: Awaited<ReturnType<typeof prepare>>) => p.handoff(handoffFrame(), aborted, Date.now() + 30_000, sample()),
    (p: Awaited<ReturnType<typeof prepare>>) => p.handoff(handoffFrame(), t.signal, Date.now() - 1, sample()),
    (p: Awaited<ReturnType<typeof prepare>>) => p.handoff(handoffFrame(), t.signal, Date.now() + 30_000, sample(0)),
    (p: Awaited<ReturnType<typeof prepare>>) => p.handoff(handoffFrame(), t.signal, Date.now() + 30_000,
      { ...sample(), domain: 'CLOCK_BOOTTIME' as const }),
  ]) {
    const prepared = await prepare(origin, '/api/v1/search', t.signal, sender);
    await assert.rejects(attempt(prepared), { message: 'brain_read_timeout' });
    prepared.close();
  }
  const closed = await prepare(origin, '/api/v1/search', t.signal, sender);
  closed.close();
  await assert.rejects(closed.handoff(handoffFrame(), t.signal, Date.now() + 30_000, sample()), { message: 'brain_read_timeout' });
  await new Promise(resolve => setTimeout(resolve, 50));
  assert.equal(seen.bytes, 0);
  assert.equal(seen.frames.length, 0);
  assert.equal(Buffer.concat(seen.controlBytes).length, 0, 'no control byte either');
});

void test('B1 prepared forward refuses an unpinned origin or receiver identity', async t => {
  const { pin, pki, seen } = await receiverFixture(t);
  const denied = { message: 'brain_read_denied' };
  await assert.rejects(createPreparedBrainForward({ ...pin, dispatchClock: clock })('https://other:8000', '/api/v1/search', t.signal, sender), denied);
  await assert.rejects(createPreparedBrainForward({ ...pin, dispatchClock: clock })(origin, '/api/v1/other', t.signal, sender), denied);
  assert.equal(seen.connections, 0);
  await assert.rejects(createPreparedBrainForward({ ...pin, receiverUri: 'urn:gogo:ingress', dispatchClock: clock })(
    origin, '/api/v1/search', t.signal, sender), denied);
  // TLS 1.3 reports a refused client certificate after the client handshake completes: the receiver still never
  // reads an application byte, and the caller ends with a failure instead of a response.
  const foreign = createPreparedBrainForward({ ...pin, ...pki.wrongCa, dispatchClock: clock });
  await assert.rejects((async () => {
    const prepared = await foreign(origin, '/api/v1/search', t.signal, sender);
    try {
      const { response } = await prepared.handoff(handoffFrame(), t.signal, Date.now() + 30_000, sample());
      await response;
    } finally {
      prepared.close();
    }
  })());
  assert.equal(seen.bytes, 0);
  assert.equal(seen.frames.length, 0);
});

void test('B1 prepared forward reports a lost reply after handoff as unavailable, never a resend', async t => {
  const { pin, seen, setReply } = await receiverFixture(t);
  setReply('drop');
  const prepared = await createPreparedBrainForward({ ...pin, dispatchClock: clock })(origin, '/api/v1/search', t.signal, sender);
  const { response } = await prepared.handoff(handoffFrame(), t.signal, Date.now() + 30_000, sample());
  await assert.rejects(response, { message: 'brain_read_unavailable' });
  prepared.close();
  assert.equal(seen.frames.length, 1);
  assert.equal(seen.connections, 1);
});
