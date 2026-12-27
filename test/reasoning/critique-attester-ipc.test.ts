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
