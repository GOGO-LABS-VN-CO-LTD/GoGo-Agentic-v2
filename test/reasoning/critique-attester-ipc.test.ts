import assert from 'node:assert/strict';
import { once } from 'node:events';
import { mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import { connect } from 'node:tls';
import { frame, frameBody, readFrame, socketCall, statusCodes } from '../../src/brain/broker-ipc-wire.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import { brokerFixtureCertificates } from '../integration/broker-ipc-fixture.ts';

const workerUri = 'urn:gogo:worker';
const attesterUri = 'urn:gogo:broker';
const attemptId = 'tgp-attempt-' + 'a'.repeat(64);
const requestDigest = 'b'.repeat(64);
const entryDigest = 'c'.repeat(64);
const worker = { principal: { subject: { actorId: 'worker' } } } as unknown as TenantContext;

// TGP-P1b I6c slice 3: the attester wire takes lookup keys only, strictly; anything else (a verdict, a proof, another
// version or op) is refused by the schema the service parses with.
void test('#574 attester wire: strict v1 lookup keys, attested or parked only', async () => {
  const { CritiqueAttesterRequest, CritiqueAttesterReply } = await import('../../src/reasoning/critique-attester-wire.ts');
  const schedule = { version: 1, op: 'attestClaimedSchedule', attemptId };
  const critique = { version: 1, op: 'attestClaimedCritique', attemptId, slot: 'qa', requestDigest };
  assert.equal(CritiqueAttesterRequest.safeParse(schedule).success, true);
  assert.equal(CritiqueAttesterRequest.safeParse(critique).success, true);
  for (const bad of [{ ...schedule, version: 2 }, { ...schedule, op: 'attest' }, { ...schedule, slot: 'qa' }, { ...critique, verdict: 'clear' },
    { ...critique, proof: {} }, { ...critique, requestDigest: 'B'.repeat(64) }, { ...critique, slot: '' }, { ...critique, entry: {} },
    { ...schedule, context: worker }]) {
    assert.equal(CritiqueAttesterRequest.safeParse(bad).success, false, JSON.stringify(bad));
  }
  assert.equal(CritiqueAttesterReply.safeParse({ kind: 'attested', entryId: 'qa', entryDigest }).success, true);
  assert.equal(CritiqueAttesterReply.safeParse({ kind: 'parked', code: 'critique_schedule_required' }).success, true);
  for (const bad of [{ kind: 'attested', entryId: 'qa', entryDigest, entry: {} }, { kind: 'parked', code: 'Not a code' },
    { kind: 'reviewed' }, { kind: 'parked', code: 'x', review: {} }]) {
    assert.equal(CritiqueAttesterReply.safeParse(bad).success, false, JSON.stringify(bad));
  }
});

// Over the pinned socket: the client forwards only the keys and only for its own worker; the service answers for its
// commissioned worker context, whatever connects. A foreign peer, an unpinned server, a malformed or over-wide request,
// and a core failure each fail closed with no core call (or no answer).
void test('#574 attester socket: commissioned worker only, keys only, fail closed', async t => {
  const { listenCritiqueAttester } = await import('../../deploy/g5/host/g5-critique-attester.ts');
  const { createCritiqueAttesterClient } = await import('../../src/reasoning/critique-attester-client.ts');
  const directory = mkdtempSync('/tmp/v2-attester-');
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const certs = brokerFixtureCertificates(directory);
  const path = join(directory, 'rpc.sock');
  const calls: unknown[][] = [];
  let mode: 'ok' | 'throw' | 'bad' = 'ok';
  const core = {
    schedule: (context: TenantContext, attempt: string) => {
      calls.push(['schedule', context, attempt]);
      return Promise.resolve({ kind: 'attested' as const, entryId: 'schedule', entryDigest });
    },
    verdict: (context: TenantContext, attempt: string, slot: string, request: string) => {
      calls.push(['verdict', context, attempt, slot, request]);
      if (mode === 'throw') return Promise.reject(new Error('storage_down'));
      if (mode === 'bad') return Promise.resolve({ kind: 'parked' as const, code: 'Not a code' });
      return Promise.resolve({ kind: 'parked' as const, code: 'critique_schedule_required' });
    },
  };
  const server = await listenCritiqueAttester({ ...certs.trust, ...certs.broker, workerUri, path }, () => Promise.resolve(worker), core);
  t.after(() => server.close());
  const client = createCritiqueAttesterClient({ ...certs.trust, ...certs.worker, attesterUri, path }, worker);
  assert.deepEqual(await client.schedule(worker, attemptId), { kind: 'attested', entryId: 'schedule', entryDigest });
  assert.deepEqual(await client.verdict(worker, attemptId, 'qa', requestDigest), { kind: 'parked', code: 'critique_schedule_required' });
  assert.deepEqual(calls, [['schedule', worker, attemptId], ['verdict', worker, attemptId, 'qa', requestDigest]]);
  calls.length = 0;
  // Another context (even an equal copy) is refused before connecting.
  await assert.rejects(client.schedule({ ...worker }, attemptId), /claimed_attester_binding/u);
  // A foreign client identity, a foreign CA, or a server that is not the pinned attester.
  for (const credentials of [certs.wrongSan, certs.wrongCa]) {
    await assert.rejects(createCritiqueAttesterClient({ ...certs.trust, ...credentials, attesterUri, path }, worker).schedule(worker, attemptId));
  }
  await assert.rejects(createCritiqueAttesterClient({ ...certs.trust, ...certs.worker, attesterUri: 'urn:gogo:other', path }, worker)
    .schedule(worker, attemptId), /claimed_attester_denied/u);
  assert.deepEqual(calls, []);
  // Raw frames from the worker identity: a verdict or proof smuggled in, another opcode, broken JSON, an oversized frame.
  const raw = async (opcode: number, body: string) => {
    const socket = connect({ ca: certs.trust.ca, cert: certs.worker.cert, key: certs.worker.key, path, rejectUnauthorized: true,
      minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', checkServerIdentity: () => undefined });
    try {
      const call = socketCall(socket, AbortSignal.timeout(5_000));
      await once(socket, 'secureConnect');
      const request = frame(1 + Buffer.byteLength(body));
      frameBody(request)[0] = opcode;
      frameBody(request).write(body, 1, 'utf8');
      const response = readFrame(socket, call, 1, 1024);
      socket.write(request);
      return statusCodes[(await response)[0]!];
    } finally { socket.destroy(); }
  };
  const keys = { version: 1, op: 'attestClaimedCritique', attemptId, slot: 'qa', requestDigest };
  assert.equal(await raw(1, JSON.stringify({ ...keys, verdict: { kind: 'verdict' } })), 'denied');
  assert.equal(await raw(1, JSON.stringify({ ...keys, proof: { sessionId: 's' } })), 'denied');
  assert.equal(await raw(2, JSON.stringify(keys)), 'denied');
  assert.equal(await raw(1, '{'), 'denied');
  await assert.rejects(raw(1, JSON.stringify({ ...keys, pad: 'x'.repeat(2048) })));
  assert.deepEqual(calls, []);
  // A core failure, or a result outside the reply schema, is unavailable: the worker retries the same keys.
  for (const failing of ['throw', 'bad'] as const) {
    mode = failing;
    await assert.rejects(client.verdict(worker, attemptId, 'qa', requestDigest), /claimed_attester_unavailable/u);
  }
  assert.equal(calls.length, 2);
});

// TGP-P1b I6d slice 4 (tgp1b-i6d-design.md row 4): the commissioned attester. The worker's pin comes from its own
// `claimedIpc.attester` files and the release registers it; the client built from it reaches the attester on that
// socket and no other. The service refuses to start without a retained key version, without an admitted codec, or with a
// binding for another environment or Product; once started, every call resolves the commissioned worker again on the
// attester's own login, and nothing reaches the core unless it resolves. Review F-01: a confirmed refusal (no active
// binding or membership) parks with `claimed_attester_worker`; an indeterminate lookup (the login down, the denial gate
// not ready) stays `unavailable`, which the worker retries.
void test('#574 I6d attester service: own pin, registered; start guards; the worker is resolved on every call', { timeout: 20_000 }, async t => {
  const { realpathSync, mkdirSync, chmodSync, writeFileSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { listenCritiqueAttester, startCritiqueAttester } = await import('../../deploy/g5/host/g5-critique-attester.ts');
  const { createCritiqueAttesterClient } = await import('../../src/reasoning/critique-attester-client.ts');
  const { telegramAttesterAdapter } = await import('../../src/entry/telegram-production-claimed-ports.ts');
  const { telegramProductionAdapters } = await import('../../src/entry/telegram-production-deployment.mts');
  const { fixtureDeployment } = await import('../integration/pg-fixture.ts');
  const { gogo } = await import('../contracts/fixtures.ts');
  const { testCritiqueObservationKey, testSealedBoxCodec } = await import('../fixtures/sealed-box-test-codec.ts');
  const directory = realpathSync(mkdtempSync(join(tmpdir(), 'attester-service-')));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const certs = brokerFixtureCertificates(directory);
  const custody = join(directory, 'custody');
  mkdirSync(custody, { mode: 0o700 });
  chmodSync(custody, 0o700);
  for (const [name, bytes] of [['ca.crt', certs.trust.ca], ['worker.crt', certs.worker.cert], ['worker.key', certs.worker.key]] as const) {
    writeFileSync(join(custody, name), bytes, { mode: 0o600 });
  }
  const socket = join(directory, 'attester.sock');
  const config = { forbiddenRoots: [join(directory, 'share')], claimedIpc: { attester: { caFile: join(custody, 'ca.crt'),
    caFingerprint: certs.trust.caFingerprint, certFile: join(custody, 'worker.crt'), keyFile: join(custody, 'worker.key'),
    peerUri: attesterUri, socket } } } as unknown as Parameters<typeof telegramAttesterAdapter>[0];
  assert.equal(telegramProductionAdapters.attester, telegramAttesterAdapter);
  const pin = await telegramAttesterAdapter(config);
  assert.ok(Buffer.isBuffer(pin.ca));
  assert.deepEqual([pin.caFingerprint, pin.attesterUri, pin.path], [certs.trust.caFingerprint, attesterUri, socket]);
  const calls: string[] = [];
  const core = {
    schedule: (_context: TenantContext, attempt: string) => {
      calls.push(attempt);
      return Promise.resolve({ kind: 'attested' as const, entryId: 'schedule', entryDigest });
    },
    verdict: () => Promise.reject(new Error('unused')),
  };
  const server = await listenCritiqueAttester({ ...certs.trust, ...certs.broker, workerUri, path: socket }, () => Promise.resolve(worker), core);
  t.after(() => server.close().catch(() => undefined));
  assert.deepEqual(await createCritiqueAttesterClient(pin, worker).schedule(worker, attemptId),
    { kind: 'attested', entryId: 'schedule', entryDigest });
  assert.deepEqual(calls, [attemptId]);
  await server.close();

  // The commissioned composition. Its login's pool counts connections: down refuses each; `missing` finds no active
  // binding for the worker; `gate` finds the denial gate not ready.
  const { genesis } = await import('../../src/persistence/journal.ts');
  let connects = 0;
  let mode: 'down' | 'missing' | 'gate' = 'down';
  const rows = (statement: string) => statement.includes('lock_open_gate') ? [{ ready: mode !== 'gate' }] : [];
  const pool = { end: () => Promise.resolve(), connect: () => {
    connects += 1;
    if (mode === 'down') return Promise.reject(new Error('login_down'));
    return Promise.resolve({ release: () => undefined, query: (statement: string) => {
      const found = rows(statement);
      return Promise.resolve({ rows: found, rowCount: found.length });
    } });
  } };
  const denials = { head: () => Promise.resolve(genesis), append: () => Promise.reject(new Error('unused')) };
  const key = testCritiqueObservationKey('critique-observation-v1', fixtureDeployment.environmentId, gogo);
  const binding = { environmentId: fixtureDeployment.environmentId, scope: gogo };
  const base = { pin: { ...certs.trust, ...certs.broker, workerUri, path: socket }, pool, denials, deployment: fixtureDeployment,
    scope: gogo, worker: { externalId: 'planning-worker' }, binding: () => binding, observationKeys: [key], codec: testSealedBoxCodec } as
    unknown as Parameters<typeof startCritiqueAttester>[0];
  // (A service that starts anyway is closed, so a failed assertion leaves no listener behind.)
  const refused = (input: Parameters<typeof startCritiqueAttester>[0], code: string) => assert.rejects(
    startCritiqueAttester(input).then(async started => { await started.close(); return started; }), { message: code });
  await refused({ ...base, observationKeys: [] }, 'claimed_attester_opener_required');
  await refused({ ...base, codec: undefined }, 'critique_observation_codec_unavailable');
  await refused({ ...base, binding: () => ({ ...binding, environmentId: 'dev-other' }) } as never, 'claimed_attester_binding');
  await refused({ ...base, binding: () => ({ ...binding, scope: { ...gogo, productId: 'other' } }) } as never, 'claimed_attester_binding');
  assert.equal(connects, 0);
  const started = await startCritiqueAttester(base);
  t.after(() => started.close());
  const client = createCritiqueAttesterClient(pin, worker);
  await assert.rejects(client.schedule(worker, attemptId), /claimed_attester_unavailable/u);
  await assert.rejects(client.verdict(worker, attemptId, 'qa', requestDigest), /claimed_attester_unavailable/u);
  assert.equal(connects, 2);
  mode = 'missing';
  assert.deepEqual(await client.verdict(worker, attemptId, 'qa', requestDigest), { kind: 'parked', code: 'claimed_attester_worker' });
  assert.deepEqual(await client.schedule(worker, attemptId), { kind: 'parked', code: 'claimed_attester_worker' });
  mode = 'gate';
  await assert.rejects(client.verdict(worker, attemptId, 'qa', requestDigest), /claimed_attester_unavailable/u);
  assert.equal(connects, 5);
});
