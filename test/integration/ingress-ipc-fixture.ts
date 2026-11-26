import assert from 'node:assert/strict';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import { createServer } from 'node:https';
import type { TestContext } from 'node:test';
import { createBrainIngressClient } from '../../src/brain/ingress-ipc-client.ts';
import { listenBrainIngress } from '../../src/brain/ingress-ipc-server.ts';
import { sha256 } from '../../src/contracts/digests.ts';
import { brokerFixtureCertificates } from './broker-ipc-fixture.ts';

export async function ingressOpenApiCases(t: TestContext) {
  const directory = await mkdtemp('/tmp/v2-ingress-');
  t.after(() => rm(directory, { recursive: true, force: true }));
  const pki = brokerFixtureCertificates(directory);
  const path = directory + '/rpc.sock';
  const bytes = Buffer.from(' { "marker": "ž" }\r\n');
  let calls = 0;
  let valid = true;
  let mode: 'ok' | 'too-large' | 'stall' = 'ok';
  let received!: () => void;
  let disconnected!: () => void;
  const stalled = new Promise<void>(resolve => { received = resolve; });
  const closed = new Promise<void>(resolve => { disconnected = resolve; });
  const upstream = createServer(pki.upstream, (req, res) => {
    calls++;
    valid &&= req.method === 'GET' && req.url === '/openapi.json'
      && req.headers.authorization === undefined && req.headers.cookie === undefined;
    if (mode === 'stall') {
      res.once('close', disconnected);
      res.writeHead(200).write('{');
      received();
    } else {
      res.end(mode === 'too-large' ? Buffer.alloc(1_048_577) : bytes);
    }
  });
  upstream.listen(0, '127.0.0.1');
  await once(upstream, 'listening', { signal: t.signal });
  t.after(async () => {
    upstream.closeAllConnections();
    await new Promise<void>(resolve => upstream.close(() => resolve()));
  });
  const addr = upstream.address();
  assert.ok(addr && typeof addr !== 'string');
  const origin = 'https://127.0.0.1:' + addr.port;
  const url = new URL('/openapi.json', origin);
  const worker = { ...pki.trust, path, ingressUri: 'urn:gogo:ingress' };
  const environment = 'fixture';
  const client = createBrainIngressClient({ ...worker, ...pki.worker });
  const listener = await listenBrainIngress({
    pin: { ...pki.trust, ...pki.wrongBroker, path, environment, workers: [
      { caFingerprint: pki.trust.caFingerprint, uri: 'urn:gogo:worker', environment,
        workerLogin: 'fixture_worker', workloadId: 'fixture' },
      { caFingerprint: pki.trust.caFingerprint, uri: 'urn:gogo:other-environment', environment: 'foreign',
        workerLogin: 'foreign_worker', workloadId: 'foreign' },
    ] },
    openApiPins: [{ ...pki.trust, origin, serverIdentity: '127.0.0.1' }],
  });
  try {
    for (const credentials of [pki.wrongCa, pki.wrongSan, pki.multiSan, pki.noClientUsage, pki.wrongEnvironment]) {
      await assert.rejects(createBrainIngressClient({ ...worker, ...credentials }).openApi(url, t.signal));
    }
    await assert.rejects(createBrainIngressClient({ ...worker, ...pki.worker, ingressUri: 'urn:gogo:broker' }).openApi(url, t.signal));
    await assert.rejects(client.openApi(new URL('/redirect-target', origin), t.signal));
    await assert.rejects(client.openApi(new URL('https://127.0.0.1:1/openapi.json'), t.signal));
    await assert.rejects(client.search({
      origin, method: 'POST', path: '/api/v1/search', deadline: Date.now() + 5_000, correlationId: 'fixture',
      invocationDigest: sha256('fixture'), body: { datasetIds: ['40970bfd-337f-45e5-9844-5df537179e54'],
        searchType: 'CHUNKS', queryText: 'fixture', topK: 1 },
    }, Buffer.alloc(32), 'Bearer test.jwt.fixture', t.signal), { message: 'brain_read_denied' });
    assert.equal(calls, 0);
    const response = await client.openApi(url, t.signal);
    assert.equal(response.status, 200);
    assert.deepEqual(Buffer.from(await response.arrayBuffer()), bytes);
    assert.equal(valid, true);
    assert.equal(calls, 1);
    mode = 'too-large';
    await assert.rejects(client.openApi(url, t.signal), { message: 'brain_read_unavailable' });
    mode = 'stall';
    const controller = new AbortController();
    const pending = client.openApi(url, AbortSignal.any([controller.signal, t.signal]));
    const rejected = assert.rejects(pending, { message: 'brain_read_unavailable' });
    void rejected.catch(() => undefined);
    await Promise.race([stalled, pending.then(() => assert.fail('stalled OpenAPI returned'))]);
    controller.abort();
    await rejected;
    await closed;
    assert.equal(calls, 3);
    assert.equal(valid, true);
  } finally {
    await listener.close();
  }
}
