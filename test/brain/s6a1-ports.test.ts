import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { ExecutionBinding } from '../../src/brain/activity.ts';
import { createBrainAuthority } from '../../src/brain/authority.ts';
import type { BrainRegistrations } from '../../src/brain/authority.ts';
import type { BrainCallRequest } from '../../src/brain/call.ts';
import { createBrainExecutions, createWorkerCredentialIssuer, workerExternalId } from '../../src/brain/executions.ts';
import type { BrainAssignmentLookup, WorkerCredential } from '../../src/brain/executions.ts';
import type { Grant } from '../../src/contracts/expansion.ts';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import { deny, DomainDenial } from '../../src/contracts/scope.ts';
import type { GoalPath, Subject } from '../../src/contracts/scope.ts';
import { workflowKey } from '../../src/persistence/commands.ts';
import { PolicyDenied } from '../../src/persistence/policy.ts';
import type { PolicyGate } from '../../src/persistence/policy.ts';
import type { Sql } from '../../src/persistence/postgres.ts';
import { opaqueWorkflowId } from '../../src/temporal/wire.ts';
import { epoch, gogo, owner, reviewer, worker } from '../contracts/fixtures.ts';

// G4 S6a-1 units: the Brain authority on PolicyGate and the execution resolver, with doubles for the gate and broker.
// The PostgreSQL behaviour (receipts, identity bindings, revocation) is in test/integration/s6a1-brain.ts.
const environmentId = 'dev-fixture';
const path: GoalPath = { scope: gogo, goalId: 's6a1-goal' };
const signal = new AbortController().signal;
const brain = 's6a1-brain';
const workerContext = (subject: Subject, channel: 'worker' | 'cli' = 'worker',
  role: TenantContext['principal']['role'] = 'specialist'): TenantContext => createTrustedAdapter(() => ({
  version: 1, channel, scopeEpoch: epoch, sessionId: 's6a1-session', boundScope: gogo, authenticatedActorId: subject.actorId,
  selectedPrincipal: { version: 1, scope: gogo, role, subject },
}))(null);
const call: BrainCallRequest = { brain, brainScope: gogo, operation: 'retrieve', purpose: 'reason', deadline: Date.now() + 60_000,
  correlationId: 's6a1-correlation', budget: { requests: 1 } };
const ref = { grantId: 's6a1-grant', revision: 1, revokeEpoch: 2 };
const issued: Grant = { version: 1, kind: 'direct', ...ref, grantor: owner, grantee: worker, granteeScope: gogo,
  capability: { version: 1, capabilityId: 's6a1-read', action: 'read', purpose: 'reason', exportAllowed: false,
    resource: { scope: gogo, kind: 'brain', resourceId: brain } },
  policyVersion: 'role-policy-1', issuedAt: '2020-01-01T00:00:00Z', expiresAt: '2999-01-01T00:00:00Z', delegationAllowed: false };
const epochFacts = { version: 1, scopeEpoch: epoch, denyWatermark: 4, denyHead: '0'.repeat(64), rolePolicyDigest: '1'.repeat(64),
  environmentId };

function authorityWorld(outcome: 'allow' | 'deny' | 'outage' | 'unavailable' = 'allow') {
  const events: string[] = [];
  const requests: unknown[] = [];
  let transactionSql: Sql | undefined;
  let receivedSql: Sql | undefined;
  const gate: Pick<PolicyGate, 'authorize'> = {
    authorize(_context, request, binding, work) {
      events.push('gate');
      requests.push({ request, binding });
      if (outcome === 'deny') return Promise.reject(new PolicyDenied('decision'));
      if (outcome === 'outage') return Promise.reject(new Error('connection reset'));
      if (outcome === 'unavailable') return deny('denial_authority_unavailable');
      const sql: Sql = { query: () => Promise.resolve({ rows: [{ body: issued }], rowCount: 1 }) };
      transactionSql = sql;
      const decision = { epoch: epochFacts, decidedAt: '2026-11-22T00:00:00.000Z' };
      return work(sql, undefined as never, decision as never);
    },
  };
  let refusal: Error | undefined;
  const registrations: BrainRegistrations = sql => {
    receivedSql = sql;
    events.push('registrations');
    return refusal ? Promise.reject(refusal) : Promise.resolve({ generation: 7, sources: [] });
  };
  const authorize = createBrainAuthority({ gate, grant: () => Promise.resolve(ref), registrations });
  return { authorize, events, requests, sameTransaction: () => receivedSql === transactionSql, refuse: (error: Error) => { refusal = error; } };
}

void test('S6a-1 authority asks PolicyGate for evidence.read on the Brain, then reads registrations', async () => {
  const world = authorityWorld();
  const reply = await world.authorize(workerContext(worker), { path, participantId: 'builder:investigator' }, call, signal);
  assert.equal(world.sameTransaction(), true, 'registrations must use the PolicyGate transaction');
  assert.deepEqual(world.events, ['gate', 'registrations']);
  assert.deepEqual(world.requests, [{ binding: { kind: 'read' }, request: { version: 1, operation: 'evidence.read', purpose: 'reason',
    resource: { scope: gogo, kind: 'brain', resourceId: brain }, correlationId: call.correlationId, grant: ref } }]);
  assert.deepEqual(reply, {
    admission: { generation: 7, grantEpoch: ref.revokeEpoch, sources: [], grant: ref, capability: issued.capability },
    grants: { version: 1, now: '2026-11-22T00:00:00.000Z', policyVersion: 'role-policy-1', denyWatermark: 4,
      replayedDenyWatermark: 4, grants: [issued], revokedGrantIds: [] },
  });
});

void test('S6a-1 authority: a policy refusal is undefined with zero registration reads; an outage throws', async () => {
  for (const outcome of ['deny'] as const) {
    const world = authorityWorld(outcome);
    assert.equal(await world.authorize(workerContext(worker), { path, participantId: 'builder:investigator' }, call, signal), undefined);
    assert.deepEqual(world.events, ['gate']);
  }
  for (const outcome of ['outage', 'unavailable'] as const) {
    const world = authorityWorld(outcome);
    await assert.rejects(world.authorize(workerContext(worker), { path, participantId: 'builder:investigator' }, call, signal));
    assert.deepEqual(world.events, ['gate']);
  }
  for (const error of [new PolicyDenied('registration-policy-refusal'), new DomainDenial('grant_invalid_or_expired')]) {
    const refusing = authorityWorld();
    refusing.refuse(error);
    await assert.rejects(
      refusing.authorize(workerContext(worker), { path, participantId: 'builder:investigator' }, call, signal),
      /brain_registrations_unavailable/,
    );
    assert.deepEqual(refusing.events, ['gate', 'registrations']);
  }
});

const binding = (overrides: Partial<ExecutionBinding> = {}): ExecutionBinding => ({
  temporal: { workflowId: opaqueWorkflowId(workflowKey(environmentId, path)), runId: 'run-1', activityId: '1', attempt: 1 },
  path, participantId: 'builder:investigator', role: 'investigator', critiqueRequestDigest: null, deliveryAttemptId: 'delivery-1',
  ...overrides,
});
const critique = 'c'.repeat(64);
const criticBinding = (requestDigest = critique) => binding({
  role: 'challenger', participantId: `critic:${requestDigest}`, critiqueRequestDigest: requestDigest,
});

function executionWorld() {
  const credentials = createWorkerCredentialIssuer();
  const state = {
    assigned: new Map<string, Subject>([['builder:investigator', worker], [`critic:${critique}`, reviewer]]),
    authors: new Map<string, Subject>([[critique, worker]]),
    order: true, resolves: 0, assignments: [] as BrainAssignmentLookup[], identities: [] as unknown[], credentials: [] as WorkerCredential[],
    resolve: (subject: Subject): Promise<TenantContext> => Promise.resolve(workerContext(subject)),
  };
  const principals = {
    environmentId,
    recordBrainReadDenial: () => Promise.reject(new Error('unexpected denial receipt')),
    async resolve(credential: WorkerCredential) {
      state.resolves++;
      state.credentials.push(credential);
      const identity = await credentials.verify(credential);
      state.identities.push(identity);
      const subject = [...state.assigned.values()].find(item => workerExternalId(environmentId, item.principalId) === identity.externalId);
      return subject ? state.resolve(subject) : deny('invalid_principal_binding');
    },
  };
  const executions = createBrainExecutions({
    principals, credentials, workerContext: workerContext(worker),
    assignments: (goal, participant) => {
      state.assignments.push(participant);
      assert.deepEqual(goal, path);
      if (participant.kind === 'plan-author') return Promise.resolve(state.authors.get(participant.requestDigest));
      const key = participant.kind === 'critic' ? `critic:${participant.requestDigest}` : `builder:${participant.role}`;
      return Promise.resolve(state.assigned.get(key));
    },
    order: () => Promise.resolve(state.order),
  });
  return { executions, state, credentials };
}

void test('S6a-1 executions: builder and critic resolve separately through a branded worker credential', async () => {
  const { executions, state } = executionWorld();
  const builder = await executions.resolve(binding(), signal);
  const critic = await executions.resolve(criticBinding(), signal);
  assert.deepEqual(critic?.context.principal.subject, reviewer);
  assert.deepEqual(state.assignments, [{ kind: 'builder', role: 'investigator' }, { kind: 'critic', requestDigest: critique },
    { kind: 'plan-author', requestDigest: critique }]);
  assert.deepEqual(builder?.context.principal.subject, worker);
  assert.deepEqual(builder?.execution, { path, participantId: 'builder:investigator' });
  assert.deepEqual(state.identities.map(item => (item as { channel: string; externalId: string }).channel), ['worker', 'worker']);
  assert.deepEqual(state.identities.map(item => (item as { externalId: string }).externalId),
    [workerExternalId(environmentId, worker.principalId), workerExternalId(environmentId, reviewer.principalId)]);
  assert.deepEqual(state.identities.map(item => (item as { sessionId: string }).sessionId),
    [canonicalDigest(binding().temporal), canonicalDigest(binding().temporal)]);
  // Each call re-resolves; nothing is cached.
  await executions.resolve(binding(), signal);
  assert.equal(state.resolves, 3);
});

void test('S6a-1 executions: wrong workflow, participant, order, subject or channel gives no execution context', async () => {
  const cases: [string, (world: ReturnType<typeof executionWorld>) => ExecutionBinding][] = [
    ['foreign workflow', () => binding({ temporal: { ...binding().temporal, workflowId: opaqueWorkflowId('f'.repeat(64)) } })],
    ['participant not derived from the turn', () => binding({ participantId: 'builder:other' })],
    ['critic label on a builder turn', () => binding({ participantId: `critic:${critique}` })],
    ['no running reasoning segment', world => { world.state.order = false; return binding(); }],
    ['unassigned participant', world => { world.state.assigned.delete('builder:investigator'); return binding(); }],
    ['broker resolved another subject', world => { world.state.resolve = () => Promise.resolve(workerContext(reviewer)); return binding(); }],
    ['broker resolved a non-worker channel', world => { world.state.resolve = subject => Promise.resolve(workerContext(subject, 'cli')); return binding(); }],
    ['broker resolved an employee principal', world => {
      world.state.resolve = subject => Promise.resolve(workerContext(subject, 'worker', 'employee'));
      return binding();
    }],
    ['assigned principal has no live worker binding', world => {
      world.state.resolve = () => deny('invalid_principal_binding');
      return binding();
    }],
  ];
  for (const [label, arrange] of cases) {
    const world = executionWorld();
    assert.equal(await world.executions.resolve(arrange(world), signal), undefined, label);
  }
  const foreign = executionWorld();
  await foreign.executions.resolve(binding({ temporal: { ...binding().temporal, workflowId: 'goal-' + 'e'.repeat(64) } }), signal);
  assert.deepEqual([foreign.state.assignments.length, foreign.state.resolves], [0, 0]);
  const outage = executionWorld();
  outage.state.resolve = () => Promise.reject(new Error('connection reset'));
  await assert.rejects(outage.executions.resolve(binding(), signal), /connection reset/);
});

void test('S6a-1 executions: critic cannot share the builder principal', async () => {
  const world = executionWorld();
  world.state.assigned.set('builder:challenger', reviewer);
  world.state.assigned.set(`critic:${critique}`, worker);
  assert.equal(await world.executions.resolve(criticBinding(), signal), undefined);
  assert.equal(world.state.resolves, 0);
});

void test('S6a-1 executions: a different critique on the same Goal needs its own plan author', async () => {
  const { executions, state } = executionWorld();
  const other = 'd'.repeat(64);
  state.assigned.set(`critic:${other}`, reviewer);
  state.assigned.set('builder:challenger', worker);
  assert.equal(await executions.resolve(criticBinding(other), signal), undefined);
  state.authors.set(other, { ...reviewer, actorId: 'another-actor' });
  assert.equal(await executions.resolve(criticBinding(other), signal), undefined);
  assert.equal(state.resolves, 0);
  assert.deepEqual((await executions.resolve(criticBinding(), signal))?.context.principal.subject, reviewer);
});

void test('S6a-1 worker credential: only module-minted credentials verify and none serializes', async () => {
  const workerA = executionWorld();
  const workerB = executionWorld();
  const forged = Object.freeze({ toJSON: () => undefined }) as unknown as WorkerCredential;
  await assert.rejects(workerA.credentials.verify(forged), /worker_credential_invalid/);
  const forgedData = Object.freeze({ channel: 'worker', externalId: workerExternalId(environmentId, worker.principalId),
    sessionId: 'forged-session', toJSON: () => undefined }) as unknown as WorkerCredential;
  await assert.rejects(workerA.credentials.verify(forgedData), /worker_credential_invalid/);
  assert.ok(await workerA.executions.resolve(binding(), signal));
  const seen = workerA.state.credentials[0] ?? assert.fail('worker A credential was not minted');
  assert.throws(() => JSON.stringify(seen), /worker_credential_not_serializable/);
  await assert.rejects(workerB.credentials.verify(seen), /worker_credential_invalid/,
    'a credential minted for worker A must not verify in worker B');
  assert.ok(await workerB.executions.resolve(binding(), signal));
});
