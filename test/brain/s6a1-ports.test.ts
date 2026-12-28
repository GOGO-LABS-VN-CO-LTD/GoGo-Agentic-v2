import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { ExecutionBinding } from '../../src/brain/activity.ts';
import { createBrainAuthority } from '../../src/brain/authority.ts';
import type { BrainRegistrations } from '../../src/brain/authority.ts';
import type { BrainCallRequest, CredentialBinding } from '../../src/brain/call.ts';
import { createCallRegistry } from '../../src/brain/call.ts';
import { BrainRegistrationMissing } from '../../src/brain/registrations.ts';
import { createBrainExecutions, createWorkerCredentialIssuer, workerExternalId } from '../../src/brain/executions.ts';
import type { BrainAssignmentLookup, WorkerCredential } from '../../src/brain/executions.ts';
import type { Grant } from '../../src/contracts/expansion.ts';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import { createTrustedAdapter, requireContext } from '../../src/contracts/identity.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import { deny, DomainDenial } from '../../src/contracts/scope.ts';
import type { GoalPath, Scope, Subject } from '../../src/contracts/scope.ts';
import { workflowKey } from '../../src/persistence/commands.ts';
import { PolicyDenied } from '../../src/persistence/policy.ts';
import type { PolicyGate } from '../../src/persistence/policy.ts';
import { scopeKey } from '../../src/persistence/postgres.ts';
import type { Sql } from '../../src/persistence/postgres.ts';
import { opaqueWorkflowId } from '../../src/temporal/wire.ts';
import { epoch, gogo, owner, productB, reviewer, worker } from '../contracts/fixtures.ts';

// G4 S6a-1 units: the Brain authority on PolicyGate and the execution resolver, with doubles for the gate and broker.
// The PostgreSQL behaviour (receipts, identity bindings, revocation) is in test/integration/s6a1-brain.ts.
const environmentId = 'dev-fixture';
const path: GoalPath = { scope: gogo, goalId: 's6a1-goal' };
const signal = new AbortController().signal;
const brain = 's6a1-brain';
const workerContext = (subject: Subject, channel: 'worker' | 'cli' = 'worker',
  role: TenantContext['principal']['role'] = 'specialist', scope: Scope = gogo): TenantContext => createTrustedAdapter(() => ({
  version: 1, channel, scopeEpoch: epoch, sessionId: 's6a1-session', boundScope: scope, authenticatedActorId: subject.actorId,
  selectedPrincipal: { version: 1, scope, role, subject },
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

// #576 B1 (Astra case 7): a vanished projection of a minted call is a refusal only on a positive revoke proof, read in
// the same policy transaction with exactly the minted binding. Everything else stays an outage; abort wins.
const minted: CredentialBinding = { generation: 7, registryIncarnation: 3, credentialEpoch: 5, grant: ref };
function revokeWorld(options: { registration?: Error; proof?: boolean | Error; abortDuringProof?: AbortController } = {}) {
  const events: string[] = [];
  const proofArgs: unknown[][] = [];
  let rolledBack = false;
  const gate: Pick<PolicyGate, 'authorize'> = {
    async authorize(_context, _request, _binding, work) {
      events.push('gate');
      const sql: Sql = { query: (text: string, values?: unknown[]) => {
        if (!text.includes('brain_credential_revoke_proved')) return Promise.resolve({ rows: [{ body: issued }], rowCount: 1 });
        events.push('proof');
        proofArgs.push(values ?? []);
        options.abortDuringProof?.abort(new Error('activity cancelled'));
        const { proof = false } = options;
        return proof instanceof Error ? Promise.reject(proof) : Promise.resolve({ rows: [{ proved: proof }], rowCount: 1 });
      } };
      const decision = { epoch: epochFacts, decidedAt: '2026-11-22T00:00:00.000Z' };
      try {
        return await work(sql, undefined as never, decision as never);
      } catch (error) {
        rolledBack = true;
        throw error;
      }
    },
  };
  const registrations: BrainRegistrations = () => {
    events.push('registrations');
    return Promise.reject(options.registration ?? new BrainRegistrationMissing());
  };
  const authorize = createBrainAuthority({ gate, grant: () => Promise.resolve(ref), registrations });
  return { authorize, events, proofArgs, rolledBack: () => rolledBack };
}
const execution = { path, participantId: 'builder:investigator' };

void test('#576 B1 authority: a proved revoke of the minted credential is a refusal and rolls back the allow', async () => {
  const world = revokeWorld({ proof: true });
  assert.equal(await world.authorize(workerContext(worker), execution, call, signal, undefined, minted), undefined);
  assert.deepEqual(world.events, ['gate', 'registrations', 'proof']);
  assert.deepEqual(world.proofArgs, [[scopeKey(gogo), brain, 7, 5, ref.grantId, ref.revision, ref.revokeEpoch, 3]]);
  assert.equal(world.rolledBack(), true, 'the refusal is thrown inside the policy transaction');
});

void test('#576 B1 authority: an empty projection without proof, or without a minted binding, stays an outage', async () => {
  const unproved = revokeWorld({ proof: false });
  await assert.rejects(unproved.authorize(workerContext(worker), execution, call, signal, undefined, minted),
    /brain_registrations_unavailable/);
  assert.deepEqual(unproved.events, ['gate', 'registrations', 'proof']);
  const unminted = revokeWorld({ proof: true });
  await assert.rejects(unminted.authorize(workerContext(worker), execution, call, signal), /brain_registrations_unavailable/);
  assert.deepEqual(unminted.events, ['gate', 'registrations'], 'no binding, no proof query');
});

void test('#576 B1 authority: a duplicate or malformed projection is an outage and never asks for proof', async () => {
  for (const error of [new Error('brain_registration_route_unavailable'), new Error('brain_registration_projection_invalid')]) {
    const world = revokeWorld({ registration: error, proof: true });
    await assert.rejects(world.authorize(workerContext(worker), execution, call, signal, undefined, minted),
      /brain_registrations_unavailable/);
    assert.deepEqual(world.events, ['gate', 'registrations']);
  }
});

void test('#576 B1 authority: a failing proof query is an outage', async () => {
  const world = revokeWorld({ proof: new Error('permission denied for function brain_credential_revoke_proved') });
  await assert.rejects(world.authorize(workerContext(worker), execution, call, signal, undefined, minted),
    /brain_registrations_unavailable/);
});

void test('#576 B1 authority: an abort during the proof wins over a proved refusal', async () => {
  const controller = new AbortController();
  const world = revokeWorld({ proof: true, abortDuringProof: controller });
  await assert.rejects(world.authorize(workerContext(worker), execution, call, controller.signal, undefined, minted),
    /activity cancelled/);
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

function executionWorld(goalPath = path) {
  const credentials = createWorkerCredentialIssuer();
  const state = {
    assigned: new Map<string, Subject>([['builder:investigator', worker], [`critic:${critique}`, reviewer]]),
    authors: new Map<string, Subject>([[critique, worker]]),
    order: true, resolves: 0, assignments: [] as BrainAssignmentLookup[], identities: [] as unknown[], credentials: [] as WorkerCredential[],
    receiptAttempts: 0, writerUnavailable: false, receipts: [] as { scope: Scope; correlationId: string; deniedSubject: Subject | undefined }[],
    resolve: (subject: Subject): Promise<TenantContext> => Promise.resolve(workerContext(subject)),
  };
  const principals = {
    environmentId,
    recordBrainReadDenial(context: TenantContext, scope: Scope, request: BrainCallRequest,
      _code: string, _signal: AbortSignal, deniedSubject?: Subject) {
      state.receiptAttempts++;
      if (state.writerUnavailable) return Promise.reject(new Error('policy_receipt_unavailable'));
      try {
        requireContext(context, scope, epoch);
      } catch (cause) {
        return Promise.reject(new Error('policy_receipt_unavailable', { cause }));
      }
      state.receipts.push({ scope, correlationId: request.correlationId, deniedSubject });
      return Promise.resolve();
    },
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
    principals, credentials, workerContext: scope => workerContext(worker, 'worker', 'service', scope),
    assignments: (goal, participant) => {
      state.assignments.push(participant);
      assert.deepEqual(goal, goalPath);
      if (participant.kind === 'plan-author') return Promise.resolve(state.authors.get(participant.requestDigest));
      const key = participant.kind === 'critic' ? `critic:${participant.requestDigest}` : `builder:${participant.role}`;
      return Promise.resolve(state.assigned.get(key));
    },
    order: () => Promise.resolve(state.order),
  });
  return { executions, state, credentials };
}

function mint(world: ReturnType<typeof executionWorld>, execution: ExecutionBinding, request = call) {
  return createCallRegistry({
    resolve: (s, mintRequest) => world.executions.resolve(execution, s, mintRequest),
    authorize: () => assert.fail('execution denial must precede policy authorization'),
  }).mint(request, signal);
}

void test('S6a-1 mint: missing Product B binding records one refusal in Product B', async () => {
  const bPath = { ...path, scope: productB };
  const world = executionWorld(bPath);
  world.state.resolve = () => deny('invalid_principal_binding');
  await assert.rejects(mint(world, binding({ path: bPath, temporal: {
    ...binding().temporal, workflowId: opaqueWorkflowId(workflowKey(environmentId, bPath)),
  } }), { ...call, brainScope: productB }), /brain_call_denied/);
  assert.equal(world.state.receiptAttempts, 1);
  assert.deepEqual(world.state.receipts, [{ scope: productB, correlationId: call.correlationId, deniedSubject: worker }]);
});

void test('S6a-1 mint: execution denials record exactly one receipt', async t => {
  const cases: [string, (world: ReturnType<typeof executionWorld>) => ExecutionBinding, boolean][] = [
    ['foreign workflow', () => binding({ temporal: { ...binding().temporal, workflowId: opaqueWorkflowId('f'.repeat(64)) } }), false],
    ['invalid participant', () => binding({ participantId: 'builder:other' }), false],
    ['unassigned participant', world => { world.state.assigned.delete('builder:investigator'); return binding(); }, false],
    ['no running segment', world => { world.state.order = false; return binding(); }, true],
    ['wrong role', world => {
      world.state.resolve = subject => Promise.resolve(workerContext(subject, 'worker', 'employee'));
      return binding();
    }, true],
    ['wrong subject', world => { world.state.resolve = () => Promise.resolve(workerContext(reviewer)); return binding(); }, true],
  ];
  for (const [label, arrange, assigned] of cases) {
    await t.test(label, async () => {
      const world = executionWorld();
      await assert.rejects(mint(world, arrange(world)), /brain_call_denied/);
      assert.equal(world.state.receiptAttempts, 1);
      assert.deepEqual(world.state.receipts, [{ scope: gogo, correlationId: call.correlationId, deniedSubject: assigned ? worker : undefined }]);
    });
  }
});

void test('S6a-1 mint: missing binding and receipt writer failure fail closed without a second write', async () => {
  const world = executionWorld();
  world.state.resolve = () => deny('invalid_principal_binding');
  world.state.writerUnavailable = true;
  await assert.rejects(mint(world, binding()), /policy_receipt_unavailable/);
  assert.equal(world.state.receiptAttempts, 1);
  assert.deepEqual(world.state.receipts, []);
});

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
