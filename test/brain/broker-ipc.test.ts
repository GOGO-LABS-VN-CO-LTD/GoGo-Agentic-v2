import assert from 'node:assert/strict';
import { X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import { chmodSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { PassThrough } from 'node:stream';
import { test } from 'node:test';
import { createBrainBrokerClient } from '../../src/brain/broker-ipc-client.ts';
import { frame, frameBody, pinnedCa, pinnedPeerUri, readFrame, requestBytes } from '../../src/brain/broker-ipc-wire.ts';
import { createBrainNativeAuthEndpoint } from '../../src/brain/broker-native-auth.ts';
import { listenBrainCredentialBroker } from '../../src/brain/broker-ipc-server.ts';
import { brokerFixtureCertificates, forkBrokerFixtureChild } from '../integration/broker-ipc-fixture.ts';

void test('broker fixture child starts silently with the HTTPS proxy probe enabled', { timeout: 8_000 }, async t => {
  const child = forkBrokerFixtureChild();
  t.after(() => {
    if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
  });
  let outputBytes = 0;
  const statuses: unknown[] = [];
  child.on('message', (status: unknown) => statuses.push(status));
  for (const stream of [child.stdout, child.stderr]) stream?.on('data', (chunk: Buffer) => {
    outputBytes += chunk.length;
    chunk.fill(0);
  });
  const closed = once(child, 'close', { signal: t.signal });
  // An invalid pin reaches the real child startup and pool teardown without opening a socket.
  child.send({ pin: null, postgresUri: 'postgresql://127.0.0.1:1/test' });
  assert.deepEqual(await closed, [1, null]);
  assert.deepEqual(statuses, ['failed:pin']);
  assert.equal(outputBytes, 0);
});

void test('worker rejects a missing broker pin without returning material', async () => {
  const issue = createBrainBrokerClient(null);
  await assert.rejects(issue(Buffer.alloc(32), '0'.repeat(64), AbortSignal.timeout(1000)),
    { message: 'brain_read_denied' });
});

void test('broker v1 rejects wrong version, extra field, oversized body and a second RPC frame', async () => {
  const start = () => {
    const input = new PassThrough();
    const cancel = new AbortController();
    const result = readFrame(input, { signal: cancel.signal, stop: () => cancel.abort() }, requestBytes, requestBytes);
    return { input, result, signal: cancel.signal };
  };
  const malformed = frame(requestBytes);
  malformed[0] = 2;
  const oversized = frame(requestBytes);
  oversized.writeUInt32BE(0xffffffff, 1);
  const coalesced = Buffer.concat([frame(requestBytes), frame(requestBytes)]);
  for (const data of [malformed, frame(requestBytes + 1), oversized, coalesced]) {
    const { input, result } = start();
    input.end(data);
    await assert.rejects(result, { message: 'brain_read_unavailable' });
  }
  const { input, result, signal } = start();
  const fragmented = frame(requestBytes);
  frameBody(fragmented).fill(42);
  input.write(Buffer.from(fragmented.subarray(0, 4)));
  input.write(Buffer.from(fragmented.subarray(4)));
  const body = await result;
  try {
    assert.equal(body.every(value => value === 42), true);
    assert.equal(signal.aborted, false);
    input.end(frame(requestBytes));
    assert.equal(signal.aborted, true);
  } finally {
    body.fill(0);
    fragmented.fill(0);
  }
});

void test('peer and native pins fail closed before request or SQL', async t => {
  const directory = mkdtempSync(join(tmpdir(), 'broker-offline-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const { trust, otherTrust, worker, multiSan, noClientUsage, broker, noServerUsage } = brokerFixtureCertificates(directory);
  const peer = (cert: Buffer, authorized = true) => ({
    getPeerX509Certificate: () => new X509Certificate(cert),
    getProtocol: () => 'TLSv1.3',
    isSessionReused: () => false,
    authorized,
  });
  assert.equal(pinnedPeerUri(peer(worker.cert), 'client'), 'urn:gogo:worker');
  assert.equal(pinnedPeerUri(peer(broker.cert), 'server'), 'urn:gogo:broker');
  assert.equal(pinnedPeerUri(peer(worker.cert, false), 'client'), undefined);
  assert.equal(pinnedPeerUri(peer(multiSan.cert), 'client'), undefined);
  assert.equal(pinnedPeerUri(peer(noClientUsage.cert), 'client'), undefined);
  assert.equal(pinnedPeerUri(peer(noServerUsage.cert), 'server'), undefined);
  assert.throws(() => pinnedCa({ ...trust, caFingerprint: otherTrust.caFingerprint }), { message: 'brain_read_denied' });

  const pin = {
    ...trust, origin: 'https://127.0.0.1:1', serverIdentity: '127.0.0.1',
    providerInstance: 'fixture', endpointId: 'fixture-endpoint', audience: 'fixture-audience',
    imageDigest: '1'.repeat(64), servedOpenApi: { paths: { '/api/v1/users/me': { get: {} } } },
    credentialMounts: new Map([['fixture-ref', join(directory, 'absent')]]),
  };
  assert.equal(createBrainNativeAuthEndpoint({ ...pin, audience: null }), undefined);
  assert.equal(createBrainNativeAuthEndpoint({ ...pin, imageDigest: null }), undefined);
  assert.equal(createBrainNativeAuthEndpoint({ ...pin, servedOpenApi: {} }), undefined);
  const endpoint = createBrainNativeAuthEndpoint(pin);
  assert.ok(endpoint);
  await assert.rejects(endpoint.login('wrong-ref', t.signal, Date.now() + 1000), { message: 'brain_read_denied' });

  const credentialFile = join(directory, 'credential.json');
  writeFileSync(credentialFile, '{}', { mode: 0o644 });
  chmodSync(credentialFile, 0o644);
  const loginFrom = (path: string) => createBrainNativeAuthEndpoint({
    ...pin, credentialMounts: new Map([['fixture-ref', path]]),
  })!.login('fixture-ref', t.signal, Date.now() + 1000);
  await assert.rejects(loginFrom(credentialFile), { message: 'brain_read_denied' });
  chmodSync(credentialFile, 0o400);
  const link = join(directory, 'credential-link');
  symlinkSync(credentialFile, link);
  await assert.rejects(loginFrom(link), { code: 'ELOOP' });

  await assert.rejects(listenBrainCredentialBroker({
    pin: {
      ...trust, ...broker, path: join(directory, 'broker.sock'), environment: 'fixture',
      provisionedLogins: [{ environment: 'fixture', workerLogin: 'actual_worker', workloadId: 'worker' }],
      workers: [{ caFingerprint: trust.caFingerprint, environment: 'fixture', workerLogin: 'wrong_worker',
        workloadId: 'worker', uri: 'urn:gogo:worker' }],
    },
    endpoints: [pin], inventoryDigest: '1'.repeat(64),
    pool: { connect: () => assert.fail('invalid deployment tuple cannot reach SQL'), end: () => Promise.resolve() },
    denials: { head: () => assert.fail('invalid deployment tuple cannot access denial head') },
  }), { message: 'brain_read_denied' });
});
