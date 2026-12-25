import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { createPreparedDispatch } from '../../src/brain/prepared-dispatch.ts';
import { test } from 'node:test';
import { setTimeout } from 'node:timers/promises';
import { createBrainCredentialBroker } from '../../src/brain/credential-broker.ts';
import { createBrainIngress } from '../../src/brain/ingress.ts';
import type { DispatchClockSample, PreparedBrainForward } from '../../src/brain/ingress.ts';
import { sha256 } from '../../src/contracts/digests.ts';
import type { Connection, ConnectionPool, Sql } from '../../src/persistence/postgres.ts';

const handle = Buffer.alloc(32, 1);
const dataset = '40970bfd-337f-45e5-9844-5df537179e54';
const claim = 'f021c9b3-467b-4fe6-a0cb-4221f8664566';
const subject = '4d654d78-4265-4dc9-8d86-95ae02b271c0';
const originA = 'https://a.example.invalid';
const originB = 'https://b.example.invalid';
const digest = sha256('synthetic');
const denials = { head: () => Promise.resolve({ sequence: 0, hash: '0'.repeat(64) }) };
const workerBinding = () => Promise.resolve({ workerLogin: 'worker_login', workloadId: 'workload' });

function pool(query: Sql['query']): ConnectionPool {
  return { connect: () => Promise.resolve({ query, release() {} }), end: () => Promise.resolve() };
}
const result = (...rows: Record<string, unknown>[]) => Promise.resolve({ rows, rowCount: rows.length });

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>(done => { resolve = done; });
  return { promise, resolve };
}

function ingressFixture(prepare: (origin: string) => Promise<PreparedBrainForward>, expiresAt: Date,
  dispatchClock = { domain: 'CLOCK_MONOTONIC' as const, nowMs: () => performance.now() }) {
  let claimed = false;
  const claimPool = pool(sql => {
    if (!sql.includes('claim_brain_forward') || claimed) return result();
    claimed = true;
    return result({ claim_id: claim, provider_instance: 'provider', endpoint_id: 'endpoint-a' });
  });
  const dispatchPool = pool(sql => sql.includes('pg_current_xact_id') ? result({ xid: '20', db: 'fixture', login: 'ingress', role: 'ingress', capacity: 8 })
    : sql.includes('pg_try_advisory_xact_lock') ? result({ reserved: true })
    : sql.includes('lock_brain_forward') ? result({ expires_at: expiresAt, incarnation: '1', remaining_us: String((expiresAt.getTime() - Date.now()) * 1_000) })
      : sql.startsWith('PREPARE TRANSACTION') ? Promise.resolve({ rows: [], rowCount: null, command: 'PREPARE' }) : result());
  const dispatch = createPreparedDispatch({
    pool: dispatchPool, maxInFlight: 1, scope: { deployId: randomUUID(), runId: randomUUID(), instanceId: randomUUID(),
      database: 'fixture', owner: 'ingress' },
    journal: { record: () => Promise.resolve(), read: () => Promise.resolve(undefined) },
    allocateSender: () => Promise.resolve({ senderId: randomUUID(), cgroup: '/fixture' }),
  });
  const ingress = createBrainIngress({
    dispatch, claimPool, denials, inventoryDigest: digest, dispatchClock,
    endpoints: [
      { providerInstance: 'provider', endpointId: 'endpoint-a', origin: originA },
      { providerInstance: 'provider', endpointId: 'endpoint-b', origin: originB },
    ],
    prepare,
  });
  const request = { method: 'POST', path: '/api/v1/search', origin: originA, deadline: Date.now() + 10_000,
    invocationDigest: digest, correlationId: 'correlation',
    body: { datasetIds: [dataset], searchType: 'CHUNKS', queryText: 'synthetic', topK: 1 } };
  return (origin = originA) => ingress({ workerLogin: 'worker_login', workloadId: 'workload' }, { ...request, origin }, handle, 'Bearer test.jwt.fixture', new AbortController().signal);
}

void test('direct ingress denies a malformed search or short handle before dispatch and claim', async t => {
  const claimPool = { connect: () => assert.fail('invalid search reached claim'), end: () => Promise.resolve() };
  const ingress = createBrainIngress({
    inventoryDigest: digest,
    endpoints: [{ providerInstance: 'provider', endpointId: 'endpoint-a', origin: originA }],
    dispatch: { pool: { ...claimPool }, run: () => assert.fail('invalid search reached dispatch') },
    claimPool,
    denials,
    dispatchClock: { domain: 'CLOCK_MONOTONIC', nowMs: () => performance.now() },
    prepare: () => assert.fail('invalid search reached forwarding'),
  });
  const peer = { workerLogin: 'worker_login', workloadId: 'workload' };
  const request = { method: 'POST', path: '/api/v1/search', origin: originA, deadline: Date.now() + 10_000,
    invocationDigest: digest, correlationId: 'correlation',
    body: { datasetIds: [dataset], searchType: 'CHUNKS', queryText: 'synthetic', topK: 1 } };
  const bearer = 'Bearer test.jwt.fixture';
  await t.test('malformed body', async sub => {
    await assert.rejects(ingress(peer, { ...request, body: { ...request.body, topK: '1' } }, handle, bearer, sub.signal),
      { message: 'brain_read_denied' });
  });
  await t.test('short handle', async sub => {
    await assert.rejects(ingress(peer, request, handle.subarray(1), bearer, sub.signal), { message: 'brain_read_denied' });
  });
});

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

void test('D2b-2 records K0 and K1 on the injected guard clock', async () => {
  const ticks = [123_456, 123_459, 123_460];
  let sample: DispatchClockSample | undefined;
  const forward = ingressFixture(() => Promise.resolve({
    close() {},
    handoff(_frame, _signal, _deadline, clock) {
      sample = clock;
      return Promise.resolve({ response: Promise.resolve(new Response(null, { status: 204 })) });
    },
  }), new Date(Date.now() + 5_000), { domain: 'CLOCK_MONOTONIC', nowMs: () => ticks.shift() ?? assert.fail('unexpected clock sample') });
  assert.equal((await forward()).status, 204);
  assert.deepEqual([sample?.domain, sample?.beforeMs, sample?.afterMs], ['CLOCK_MONOTONIC', 123_456, 123_459]);
  assert.deepEqual(ticks, []);
});

void test('F-04 send waits past the DB effective deadline and stays at zero', async () => {
  let sends = 0;
  let queued = 0;
  let passedDeadline: number | undefined;
  const expiresAt = new Date(Date.now() + 200);
  const forward = ingressFixture(() => Promise.resolve({
    close() {},
    async handoff(_frame, signal, deadline) {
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
  await assert.rejects(forward(), { message: 'brain_read_unavailable' });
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
    pool: brokerPool, denials, inventoryDigest: digest, authenticate: workerBinding,
    endpoints: [{ providerInstance: 'provider', endpointId: 'endpoint-a', audience: 'fixture', login,
      self: () => assert.fail('no native self-read after expiry') }],
  });
  const broker = makeBroker(pool(sql => {
    if (!sql.includes('consume_brain_read_ticket_v2') || consumed) return result();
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
  const consumeCalls: (unknown[] | undefined)[] = [];
  let issue = 0;
  let commits = 0;
  let calls = 0;
  const broker = createBrainCredentialBroker({
    denials, inventoryDigest: digest, authenticate: workerBinding,
    pool: pool((sql, params) => {
      if (sql.includes('consume_brain_read_ticket_v2')) {
        consumeCalls.push(params);
        if (consumeCalls.length > 1) return result();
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
  const expected = [sha256(handle), 'workload', 'worker_login', digest, {
    watermark: 0, head_hash: '0'.repeat(64), inventory_digest: digest,
  }];
  assert.deepEqual(consumeCalls, [expected, expected], 'consume carries the authenticated worker binding and current proof');
  assert.deepEqual([issue, commits, calls], [1, 2, 1]);
});

void test('broker aborts either queued checkout and returns a late connection without querying it', async t => {
  for (const pausedPhase of ['consume', 'issue'] as const) await t.test(pausedPhase, { timeout: 3_000 }, async () => {
    const controller = new AbortController();
    const queued = deferred<void>();
    const late = deferred<Connection>();
    const released = deferred<boolean | undefined>();
    const deadline = new Date(Date.now() + 10_000);
    const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString('base64url');
    const jwt = [encode({ alg: 'HS256' }), encode({ sub: subject, aud: 'fixture',
      exp: Math.floor(Date.now() / 1000) + 30 }), 'signature'].join('.');
    const consumePool = pool(sql => sql.includes('consume_brain_read_ticket_v2')
      ? result({ consume_id: claim, credential_ref: 'fixture-ref', cognee_user_id: subject, dataset_id: dataset,
        provider_instance: 'provider', endpoint_id: 'endpoint-a', deadline }) : result());
    let checkedOut = false;
    let logins = 0;
    let selfReads = 0;
    let lateQueries = 0;
    const broker = createBrainCredentialBroker({
      denials, inventoryDigest: digest, authenticate: workerBinding,
      pool: {
        connect() {
          if (pausedPhase === 'issue' && !checkedOut) {
            checkedOut = true;
            return consumePool.connect();
          }
          queued.resolve();
          return late.promise;
        },
        end: () => Promise.resolve(),
      },
      endpoints: [{
        providerInstance: 'provider', endpointId: 'endpoint-a', audience: 'fixture',
        login: () => { logins++; return Promise.resolve(jwt); },
        self: () => { selfReads++; return Promise.resolve({ id: subject, is_active: true, is_superuser: false }); },
      }],
    });
    const pending = broker(null, handle, digest, controller.signal);
    const rejected = assert.rejects(pending, { message: 'brain_read_unavailable' });
    try {
      await queued.promise;
      controller.abort();
      const watchdog = new AbortController();
      try {
        await Promise.race([rejected, setTimeout(500, undefined, { signal: watchdog.signal }).then(() => {
          assert.fail('broker must reject while checkout is still queued');
        })]);
      } finally {
        watchdog.abort();
      }
    } finally {
      late.resolve({
        query: () => { lateQueries++; return result(); },
        release: destroy => released.resolve(destroy),
      });
      await rejected;
    }
    assert.equal(await released.promise, undefined, 'late idle client is released healthy');
    assert.equal(lateQueries, 0);
    assert.deepEqual([logins, selfReads], pausedPhase === 'issue' ? [1, 1] : [0, 0]);
  });
});
