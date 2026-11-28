import assert from 'node:assert/strict';
import { X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { syncBuiltinESMExports } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Duplex } from 'node:stream';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import tls from 'node:tls';
import { createBrainBrokerClient } from '../../src/brain/broker-ipc-client.ts';
import { frame, frameBody, statusCodes } from '../../src/brain/broker-ipc-wire.ts';
import { createBrainIngressClient } from '../../src/brain/ingress-ipc-client.ts';
import { listenBrainIngress } from '../../src/brain/ingress-ipc-server.ts';
import { handleBytes, responsePrefixBytes, searchOpcode } from '../../src/brain/ingress-ipc-wire.ts';
import { sha256 } from '../../src/contracts/digests.ts';
import { brokerFixtureCertificates } from '../integration/broker-ipc-fixture.ts';

function fixtureSocket(cert: Buffer, write: (bytes: Buffer) => void) {
  return Object.assign(new Duplex({
    read() {},
    write(bytes: Buffer, _encoding, done) {
      write(Buffer.from(bytes));
      done();
    },
  }), {
    authorized: true,
    getProtocol: () => 'TLSv1.3',
    isSessionReused: () => false,
    getPeerX509Certificate: () => new X509Certificate(cert),
  }) as unknown as tls.TLSSocket;
}

async function ipcFixture(t: TestContext) {
  const directory = await mkdtemp(join(tmpdir(), 'brain-ipc-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  return { ...brokerFixtureCertificates(directory), path: join(directory, 'rpc.sock') };
}

// Supply peer identity and wire bytes in memory so the production callers run without a socket listener.
function replyPeer(t: TestContext, cert: Buffer) {
  let reply: Buffer | undefined;
  t.mock.method(tls, 'connect', () => {
    const socket = fixtureSocket(cert, () => {
      assert.ok(reply, 'test must supply a reply');
      socket.push(Buffer.from(reply));
    });
    queueMicrotask(() => socket.emit('secureConnect'));
    return socket;
  });
  syncBuiltinESMExports();
  t.after(() => {
    t.mock.restoreAll();
    syncBuiltinESMExports();
  });
  return (bytes: Buffer) => { reply = bytes; };
}

void test('ingress server denies a schema-invalid search frame before invoking search', async t => {
  const pki = await ipcFixture(t);
  const { path } = pki;
  await writeFile(path, ''); // The stub listener leaves chmod to the real server startup path.
  const server = tls.createServer();
  let accept: ((socket: tls.TLSSocket) => void) | undefined;
  t.mock.method(tls, 'createServer', (_options: tls.TlsOptions, listener: NonNullable<typeof accept>) => {
    accept = listener;
    return server;
  });
  t.mock.method(server, 'listen', () => {
    queueMicrotask(() => server.emit('listening'));
    return server;
  });
  t.mock.method(server, 'close', (done: () => void) => { done(); return server; });
  syncBuiltinESMExports();
  t.after(() => {
    t.mock.restoreAll();
    syncBuiltinESMExports();
  });

  let calls = 0;
  const listener = await listenBrainIngress({
    pin: { ...pki.trust, ...pki.wrongBroker, path, environment: 'fixture', workers: [
      { caFingerprint: pki.trust.caFingerprint, uri: 'urn:gogo:worker', environment: 'fixture',
        workerLogin: 'fixture_worker', workloadId: 'fixture' },
    ] },
    openApiPins: [],
    search: () => { calls++; return Promise.resolve(new Response(null, { status: 204 })); },
  });
  try {
    const origin = 'https://provider.example.invalid';
    const request = { origin, method: 'POST', path: '/api/v1/search', deadline: Date.now() + 5_000,
      invocationDigest: sha256('fixture'), correlationId: 'fixture',
      body: { datasetIds: ['40970bfd-337f-45e5-9844-5df537179e54'], searchType: 'CHUNKS', queryText: 'fixture', topK: 1 } };
    for (const [topK, expectedStatus, expectedCalls] of [[1, 'ok', 1], ['1', 'denied', 1]] as const) {
      const json = Buffer.from(JSON.stringify({ request: { ...request, body: { ...request.body, topK } },
        bearer: 'Bearer test.jwt.fixture' }));
      const packet = frame(1 + handleBytes + json.length);
      const body = frameBody(packet);
      body[0] = searchOpcode;
      json.copy(body, 1 + handleBytes);
      const replies: Buffer[] = [];
      const socket = fixtureSocket(pki.worker.cert, bytes => replies.push(bytes));
      t.after(() => { socket.destroy(); });
      const finished = once(socket, 'finish', { signal: AbortSignal.timeout(2_000) });
      assert.ok(accept);
      accept(socket);
      socket.push(packet);
      await finished;
      assert.equal(replies.length, 1);
      const reply = frameBody(replies[0]!);
      assert.equal(statusCodes[reply[0]!], expectedStatus);
      assert.equal(reply.length, expectedStatus === 'ok' ? responsePrefixBytes : 1);
      assert.equal(calls, expectedCalls);
    }
  } finally {
    await listener.close();
  }
});

void test('ingress client rejects a truncated success prefix and unknown status', async t => {
  const pki = await ipcFixture(t);
  const reply = replyPeer(t, pki.wrongBroker.cert);
  const client = createBrainIngressClient({ ...pki.trust, ...pki.worker, path: pki.path, ingressUri: 'urn:gogo:ingress' });
  const url = new URL('https://provider.example.invalid/openapi.json');
  const response = frame(responsePrefixBytes + 2);
  frameBody(response).writeUInt16BE(200, 1);
  frameBody(response).write('{}', responsePrefixBytes);
  reply(response);
  assert.equal(await (await client.openApi(url, t.signal)).text(), '{}');
  const unknownStatus = Buffer.from(response);
  frameBody(unknownStatus)[0] = statusCodes.length;
  for (const invalid of [frame(1), unknownStatus]) {
    reply(invalid);
    await assert.rejects(client.openApi(url, t.signal), { message: 'brain_read_unavailable' });
  }
});

void test('broker client rejects an incomplete success reply and malformed JWT without returning credentials', async t => {
  const pki = await ipcFixture(t);
  const reply = replyPeer(t, pki.broker.cert);
  const issue = createBrainBrokerClient({ ...pki.trust, ...pki.worker, path: pki.path, brokerUri: 'urn:gogo:broker' });
  const call = () => issue(Buffer.alloc(32), sha256('fixture'), t.signal);
  const tokenFrame = (jwt: string) => {
    const response = frame(1 + handleBytes + Buffer.byteLength(jwt));
    frameBody(response).write(jwt, 1 + handleBytes);
    return response;
  };
  reply(tokenFrame('test.jwt.fixture'));
  assert.deepEqual(await call(), { jwt: 'test.jwt.fixture', handle: Buffer.alloc(handleBytes) });
  for (const invalid of [frame(1), frame(1 + handleBytes), tokenFrame('not-a-jwt')]) {
    reply(invalid);
    await assert.rejects(call(), { message: 'brain_read_unavailable' });
  }
});
