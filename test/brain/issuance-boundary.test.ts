import assert from 'node:assert/strict';
import { test } from 'node:test';
import { setTimeout } from 'node:timers/promises';
import { createBrainCredentialBroker } from '../../src/brain/credential-broker.ts';
import { createBrainIngress } from '../../src/brain/ingress.ts';
import type { PreparedBrainForward } from '../../src/brain/ingress.ts';
import { sha256 } from '../../src/contracts/digests.ts';
import type { ConnectionPool, Sql } from '../../src/persistence/postgres.ts';

const handle = Buffer.alloc(32, 1);
const dataset = '40970bfd-337f-45e5-9844-5df537179e54';
const claim = 'f021c9b3-467b-4fe6-a0cb-4221f8664566';
const subject = '4d654d78-4265-4dc9-8d86-95ae02b271c0';
const originA = 'https://a.example.invalid';
const originB = 'https://b.example.invalid';
const digest = sha256('synthetic');
const denials = { head: () => Promise.resolve({ sequence: 0, hash: '0'.repeat(64) }) };
const workload = () => Promise.resolve('workload');

function pool(query: Sql['query']): ConnectionPool {
  return { connect: () => Promise.resolve({ query, release() {} }), end: () => Promise.resolve() };
}
const result = (...rows: Record<string, unknown>[]) => Promise.resolve({ rows, rowCount: rows.length });

function ingressFixture(prepare: (origin: string) => Promise<PreparedBrainForward>, expiresAt: Date) {
  let claimed = false;
  const claimPool = pool(sql => {
    if (!sql.includes('claim_brain_forward') || claimed) return result();
    claimed = true;
    return result({ claim_id: claim, provider_instance: 'provider', endpoint_id: 'endpoint-a' });
  });
  const dispatchPool = pool(sql => sql.includes('pg_current_xact_id') ? result({ xid: '20' })
    : sql.includes('lock_brain_forward') ? result({ expires_at: expiresAt }) : result());
  const ingress = createBrainIngress({
    dispatchPool, claimPool, denials, inventoryDigest: digest,
    endpoints: [
      { providerInstance: 'provider', endpointId: 'endpoint-a', origin: originA },
      { providerInstance: 'provider', endpointId: 'endpoint-b', origin: originB },
    ],
    authenticate: workload, prepare,
  });
  const request = { method: 'POST', path: '/api/v1/search', origin: originA, deadline: Date.now() + 10_000,
    invocationDigest: digest, correlationId: 'correlation',
    body: { datasetIds: [dataset], searchType: 'CHUNKS', queryText: 'synthetic', topK: 1 } };
  return (origin = originA) => ingress(null, { ...request, origin }, handle, 'Bearer test.jwt.fixture', new AbortController().signal);
}

void test('F-02 checks the pinned endpoint tuple before preparing a transport', async () => {
  let prepared = 0;
  const prepare = (origin: string) => {
    prepared++;
    assert.equal(origin, originA);
    return Promise.resolve({ close() {}, handoff: () => Promise.resolve({ response: Promise.resolve(new Response(null, { status: 204 })) }) });
  };
  const wrong = ingressFixture(prepare, new Date(Date.now() + 5_000));
  await assert.rejects(wrong(originB), { message: 'brain_read_denied' });
  await assert.rejects(wrong(), { message: 'brain_read_denied' });
  assert.equal(prepared, 0);
  assert.equal((await ingressFixture(prepare, new Date(Date.now() + 5_000))()).status, 204);
  assert.equal(prepared, 1);
});

void test('F-04 send waits past the DB effective deadline and stays at zero', async () => {
  let sends = 0;
  let queued = 0;
  let passedDeadline: number | undefined;
  const expiresAt = new Date(Date.now() + 200);
  const forward = ingressFixture(() => Promise.resolve({
    close() {},
    async handoff(_bearer, _body, signal, deadline) {
      queued++;
      passedDeadline = deadline;
      // Simulate waiting for the write boundary. The transport checks both fences at that boundary.
      await setTimeout(Math.max(0, expiresAt.getTime() - Date.now()) + 20);
      signal.throwIfAborted();
      if (Date.now() >= deadline) return assert.fail('handoff deadline expired');
      sends++;
      return { response: Promise.resolve(new Response(null, { status: 204 })) };
    },
  }), expiresAt);
  await assert.rejects(forward(), { message: 'brain_read_timeout' });
  assert.equal(queued, 1, 'SQL permitted dispatch before expiry');
  assert.equal(passedDeadline, expiresAt.getTime());
  await setTimeout(50);
  assert.equal(sends, 0);
});

void test('F-08 broker filters denial, expiry and outage without reopening a consumed ticket', async () => {
  const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString('base64url');
  const expired = [encode({ alg: 'HS256' }), encode({ sub: subject, aud: 'fixture', exp: 1 }), 'test'].join('.');
  let consumed = false;
  let logins = 0;
  const login = () => { logins++; return Promise.resolve(expired); };
  const makeBroker = (brokerPool: ConnectionPool) => createBrainCredentialBroker({
    pool: brokerPool, denials, inventoryDigest: digest, authenticate: workload,
    endpoints: [{ providerInstance: 'provider', endpointId: 'endpoint-a', audience: 'fixture', login,
      self: () => assert.fail('no native self-read after expiry') }],
  });
  const broker = makeBroker(pool(sql => {
    if (!sql.includes('consume_brain_read_ticket') || consumed) return result();
    consumed = true;
    return result({ consume_id: claim, credential_ref: 'credref:test', cognee_user_id: subject, dataset_id: dataset,
      provider_instance: 'provider', endpoint_id: 'endpoint-a', deadline: new Date(Date.now() + 10_000) });
  }));
  const signal = new AbortController().signal;
  await assert.rejects(broker(null, handle, digest, signal), { message: 'brain_read_timeout' });
  await assert.rejects(broker(null, handle, digest, signal), { message: 'brain_read_denied' });
  const failed = makeBroker(pool(() => Promise.reject(new Error('private outage detail'))));
  await assert.rejects(failed(null, handle, digest, signal), { message: 'brain_read_unavailable' });
  assert.equal(logins, 1);
});

void test('broker withholds all material until the issuance COMMIT ACK', async () => {
  const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString('base64url');
  const jwt = [encode({ alg: 'HS256' }), encode({ sub: subject, aud: 'fixture',
    exp: Math.floor(Date.now() / 1000) + 30 }), 'signature'].join('.');
  let consume = 0;
  let issue = 0;
  let commits = 0;
  let calls = 0;
  const broker = createBrainCredentialBroker({
    denials, inventoryDigest: digest, authenticate: workload,
    pool: pool(sql => {
      if (sql.includes('consume_brain_read_ticket')) {
        if (++consume > 1) return result();
        return result({ consume_id: claim, credential_ref: 'fixture-ref', cognee_user_id: subject, dataset_id: dataset,
          provider_instance: 'provider', endpoint_id: 'endpoint-a', deadline: new Date(Date.now() + 10_000) });
      }
      if (sql.includes('commit_brain_jwt_issue')) {
        issue++;
        return result({ issuance_id: claim });
      }
      if (sql === 'COMMIT' && ++commits === 2) return Promise.reject(new Error('fixture_commit_ack_lost'));
      return result();
    }),
    endpoints: [{ providerInstance: 'provider', endpointId: 'endpoint-a', audience: 'fixture',
      login: () => { calls++; return Promise.resolve(jwt); },
      self: () => Promise.resolve({ id: subject, is_active: true, is_superuser: false }) }],
  });
  const signal = AbortSignal.timeout(1_000);
  for (const message of ['brain_read_unavailable', 'brain_read_denied']) {
    await assert.rejects(broker(null, handle, digest, signal), { message });
  }
  assert.deepEqual([consume, issue, commits, calls], [2, 1, 2, 1]);
});
