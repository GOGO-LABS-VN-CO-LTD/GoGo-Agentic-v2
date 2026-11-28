import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { BrainRoutes } from '../../src/brain/activity.ts';
import type { CredentialProvider } from '../../src/brain/adapter.ts';
import { providerNotBound } from '../../src/brain/closed-ports.ts';
import type { ClosedBrainRegistrations } from '../../src/brain/closed-ports.ts';
import { createActivityBrainCalls } from '../../src/brain/gateway.ts';
import type { ContextCollector } from '../../src/context/collection.ts';
import type { Capability, Grant } from '../../src/contracts/expansion.ts';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import type { BrainPorts } from '../../src/reasoning/root.ts';
import { epoch, gogo, owner, worker } from '../contracts/fixtures.ts';

// G4 R3.9 (e). Every case injects the clock: a case on the real clock would change verdict when the window closes.
const notAfter = '2026-12-31';
const inside = Date.parse('2026-12-01T00:00:00Z');
const lastMs = Date.parse('2026-12-31T23:59:59.999Z');
const end = Date.parse('2027-01-01T00:00:00Z');
const signal = new AbortController().signal;
const expired = { message: 'closed_ports_window_expired' };
const notBound = { message: 'brain_provider_not_bound' };
const context = createTrustedAdapter(() => ({
  version: 1, channel: 'worker', selectedPrincipal: { version: 1, subject: worker, scope: gogo, role: 'service' },
  authenticatedActorId: worker.actorId, boundScope: gogo, scopeEpoch: epoch, sessionId: 'closed-ports',
}))(undefined);
const verify: Parameters<BrainRoutes>[2] = () => Promise.resolve(false);
const resolveBound: Parameters<BrainRoutes>[1] = () => Promise.resolve(undefined);
const sql = { query: () => assert.fail('closed registrations must not query PostgreSQL') };
const binding = {} as Parameters<CredentialProvider>[1];

function clock(at: number) {
  const state = { at, reads: 0 };
  return { state, now: () => { state.reads++; return state.at; } };
}

async function assertAllExpired(ports: ReturnType<typeof providerNotBound>, label: string) {
  await assert.rejects(ports.routes([], resolveBound, verify, signal), expired, `${label}: routes`);
  await assert.rejects(ports.credentials(context, binding, signal), expired, `${label}: credentials`);
  await assert.rejects(ports.registrations(sql, context, gogo, 'brain-1', signal), expired, `${label}: registrations`);
}

void test('closed ports fit the production root and the PR-A registrations port by type', () => {
  const ports = providerNotBound({ id: 'C1-OD5', notAfter }, { now: () => inside });
  // A compile-time pin: the root's `routes`/`credentials` and PR-A's BrainRegistrations shape (mirrored locally until
  // PR-A merges) accept these ports without a cast.
  const fitted = { routes: ports.routes, credentials: ports.credentials } satisfies Pick<BrainPorts, 'routes' | 'credentials'>;
  const registrations: ClosedBrainRegistrations = ports.registrations;
  assert.equal(typeof fitted.routes, 'function');
  assert.equal(typeof registrations, 'function');
  assert.ok(Object.isFrozen(ports) && Object.isFrozen(ports.routes) && Object.isFrozen(ports.credentials)
    && Object.isFrozen(ports.registrations));
});

void test('inside the window: routes resolve no route; credentials and registrations refuse as not bound', async () => {
  const time = clock(inside);
  const ports = providerNotBound({ id: 'C1-OD5', notAfter }, time);
  const routes = await ports.routes([], resolveBound, verify, signal);
  assert.deepEqual(routes, []);
  assert.ok(Object.isFrozen(routes));
  await assert.rejects(ports.credentials(context, binding, signal), notBound);
  await assert.rejects(ports.registrations(sql, context, gogo, 'brain-1', signal), notBound);
  // The clock is read at construction and on each of the three calls.
  assert.equal(time.state.reads, 4);
});

void test('notAfter is an inclusive UTC calendar date: open on its last millisecond, closed at the next day', async () => {
  const time = clock(lastMs);
  const ports = providerNotBound({ id: 'C1-OD5', notAfter }, time);
  assert.deepEqual(await ports.routes([], resolveBound, verify, signal), []);
  await assert.rejects(ports.credentials(context, binding, signal), notBound);
  assert.throws(() => providerNotBound({ id: 'C1-OD5', notAfter }, { now: () => end }), expired);
});

void test('missing, unparsable or past notAfter refuses construction, so the worker does not start', () => {
  const now = () => inside;
  const invalid: [string, unknown][] = [
    ['missing', undefined],
    ['empty', ''],
    ['null', null],
    ['number', 20261231],
    ['words', 'end of pilot'],
    ['impossible day', '2026-02-30'],
    ['month 13', '2026-13-01'],
    ['short form', '2026-12-3'],
    ['timestamp', '2026-12-31T23:59:59Z'],
    ['padded', ' 2026-12-31'],
    ['two digit', '1'],
  ];
  for (const [label, value] of invalid) {
    assert.throws(() => providerNotBound({ id: 'C1-OD5', notAfter: value as string | undefined }, { now }), expired, label);
  }
  assert.throws(() => providerNotBound({ id: 'C1-OD5', notAfter: '2026-11-30' }, { now }), expired, 'past');
  assert.throws(() => providerNotBound({ id: 'C1-OD5', notAfter: '2026-12-31' }, { now: () => end }), expired, 'at the end');
  // The window has no default: the system clock alone never opens it.
  assert.throws(() => providerNotBound({ id: 'C1-OD5', notAfter: undefined }), expired, 'default clock, missing');
});

void test('every call re-checks the window: after expiry all three ports fail with the window error', async () => {
  const time = clock(inside);
  const ports = providerNotBound({ id: 'C1-OD5', notAfter }, time);
  assert.deepEqual(await ports.routes([], resolveBound, verify, signal), []);
  time.state.at = end;
  await assertAllExpired(ports, 'at the end');
  time.state.at = end + 30 * 86_400_000;
  await assertAllExpired(ports, 'a month later');
  // The check compares against the configured end only; it keeps no latch of its own.
  time.state.at = lastMs;
  assert.deepEqual(await ports.routes([], resolveBound, verify, signal), []);
});

void test('an unknown closed-ports identifier is refused', () => {
  assert.throws(() => providerNotBound({ id: 'C2' as 'C1-OD5', notAfter }, { now: () => inside }),
    { message: 'closed_ports_id_unknown' });
});

// Gateway level, not a provider witness: with the closed routes the gateway has no route for the Brain, so a minted
// call ends `unavailable` with zero attempts and never asks for a credential. The policy decision and the
// registrations are doubles (PR-A owns the real authority); the closed `registrations` would refuse before the mint.
void test('closed routes at the gateway: unavailable receipt, 0 attempts, 0 credential calls', async () => {
  const time = clock(inside);
  const ports = providerNotBound({ id: 'C1-OD5', notAfter }, time);
  const counts = { registrations: 0, credentials: 0, authorize: 0 };
  const registrationsDouble: ClosedBrainRegistrations = () => {
    counts.registrations++;
    return Promise.resolve({ generation: 2, sources: [] });
  };
  const grant = { grantId: 'brain-grant', revision: 1, revokeEpoch: 2 };
  const calls = createActivityBrainCalls({
    resolve: () => Promise.resolve({
      context, execution: { path: { scope: gogo, goalId: 'goal-1' }, participantId: 'builder', taskId: 'task-1', runId: 'run-1' },
      recordScopeDenial: () => assert.fail('unexpected scope denial'),
    }),
    async authorize(current: TenantContext, _execution, request, abort) {
      counts.authorize++;
      const facts = await registrationsDouble(sql, current, request.brainScope, request.brain, abort);
      const capability: Capability = { version: 1, capabilityId: 'brain-read', action: 'read', purpose: request.purpose,
        resource: { scope: request.brainScope, kind: 'brain', resourceId: request.brain }, exportAllowed: false };
      const issued: Grant = { version: 1, kind: 'direct', ...grant, grantee: current.principal.subject,
        granteeScope: current.principal.scope, capability, policyVersion: 'policy-1', issuedAt: '2026-11-01T00:00:00Z',
        expiresAt: '2027-02-01T00:00:00Z', grantor: owner, delegationAllowed: false };
      return {
        admission: { generation: facts.generation, grantEpoch: grant.revokeEpoch, sources: facts.sources, grant, capability },
        grants: { version: 1, policyVersion: 'policy-1', now: '2026-11-01T00:00:00Z', denyWatermark: 2,
          replayedDenyWatermark: 2, grants: [issued], revokedGrantIds: [] },
      };
    },
  }, time.now);
  const credentials: CredentialProvider = (...args) => {
    counts.credentials++;
    return ports.credentials(...args);
  };
  const routes = await ports.routes([], calls.resolveBound, calls.verifySearchAuthorization, signal);
  // The gateway reaches no collector method before the route lookup fails.
  const gateway = calls.createGateway({} as unknown as ContextCollector, credentials, routes);
  const call = await calls.mint({
    brain: 'brain-1', brainScope: gogo, operation: 'retrieve', purpose: 'reason-read', correlationId: 'correlation-1',
    budget: { requests: 4 }, deadline: inside + 10_000,
  }, signal);
  const result = await gateway.retrieve(call, { text: 'repo context', mode: 'citations', limit: 8 }, signal);
  assert.equal(result.kind, 'unavailable');
  assert.equal(result.receipt.outcome, 'unavailable');
  assert.equal(result.receipt.attempts, 0);
  assert.equal(result.receipt.retry, 'bounded');
  assert.equal(result.receipt.generation, 2);
  assert.deepEqual(result.receipt.usage, { status: 'unknown' });
  assert.equal(counts.credentials, 0);
  assert.ok(counts.registrations >= 1 && counts.registrations === counts.authorize);
});
