import { restoreEmptyFixture } from './brain-inventory-fixture.ts';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdir, mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { TestContext } from 'node:test';
import { MockActivityEnvironment } from '@temporalio/testing';
import { BrainTurnOutcomeSchema, createBrainTurns } from '../../src/brain/activity.ts';
import type { BrainSnapshot, BrainTurnOutcome, ExecutionBinding } from '../../src/brain/activity.ts';
import { createBrainAuthority } from '../../src/brain/authority.ts';
import type { BrainRegistrations } from '../../src/brain/authority.ts';
import { createCallRegistry } from '../../src/brain/call.ts';
import type { BrainCallRequest } from '../../src/brain/call.ts';
import { createBrainExecutions, createWorkerCredentialIssuer, reasoningSegmentOrder, workerExternalDigest } from '../../src/brain/executions.ts';
import type { BrainAssignments } from '../../src/brain/executions.ts';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import type { Grant, GrantRef } from '../../src/contracts/expansion.ts';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import { sameGoal, sameScope } from '../../src/contracts/scope.ts';
import type { GoalPath, Scope, Subject } from '../../src/contracts/scope.ts';
import { workflowKey } from '../../src/persistence/commands.ts';
import { FileDenialJournal, Recovery } from '../../src/persistence/journal.ts';
import { PolicyAdmin, PolicyDenied, PolicyGate, PrincipalBroker } from '../../src/persistence/policy.ts';
import { scopeKey, scopeParts, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { opaqueWorkflowId } from '../../src/temporal/wire.ts';
import { gogo, organization, productB } from '../contracts/fixtures.ts';
import { fixtureBroker, fixtureDeployment, provision, resolveFixtureIdentity, seedFixtureIdentity, storeGrant } from './pg-fixture.ts';

// G4 S6a-1 on real PostgreSQL: the Brain execution resolver (PrincipalBroker, channel `worker`, identity.bind rows) and
// the Brain authority (PolicyGate `evidence.read`, a receipt per authority check, deny before any provider I/O).
// Runs on its own database and denial journal: the revocation here must not move another suite's journal head.
export type S6a1Database = { admin: ConnectionPool; app: ConnectionPool; recovery: ConnectionPool; inventoryVerifier: ConnectionPool; runtimeAdmin: ConnectionPool };

const epoch = 1;
const early = '2020-01-01T00:00:00Z';
const future = '2999-01-01T00:00:00Z';
const env = fixtureDeployment.environmentId;
const brain = 's6a1-brain';
const path: GoalPath = { scope: gogo, goalId: 's6a1-goal' };
const bPath: GoalPath = { ...path, scope: productB };
const critique = 'c'.repeat(64);
type Seat = { scope: Scope; role: 'owner' | 'employee' | 'service' | 'specialist'; privileges: string[]; channel: 'cli' | 'worker' };
const SEATS = {
  owner: { scope: gogo, role: 'owner', privileges: ['read', 'command', 'goal_read'], channel: 'cli' },
  bOwner: { scope: productB, role: 'owner', privileges: ['read', 'command', 'goal_read'], channel: 'cli' },
  service: { scope: gogo, role: 'service', privileges: ['read', 'command', 'goal_read'], channel: 'worker' },
  bService: { scope: productB, role: 'service', privileges: ['read', 'command', 'goal_read'], channel: 'worker' },
  builder: { scope: gogo, role: 'specialist', privileges: ['read'], channel: 'worker' },
  critic: { scope: gogo, role: 'specialist', privileges: ['read'], channel: 'worker' },
  ungranted: { scope: gogo, role: 'specialist', privileges: ['read'], channel: 'worker' },
  employee: { scope: gogo, role: 'employee', privileges: ['read'], channel: 'worker' },
  cliOnly: { scope: gogo, role: 'specialist', privileges: ['read'], channel: 'worker' },
  bAgent: { scope: productB, role: 'specialist', privileges: ['read'], channel: 'worker' },
  bCliOnly: { scope: productB, role: 'specialist', privileges: ['read'], channel: 'worker' },
} as const satisfies Record<string, Seat>;
type Name = keyof typeof SEATS;
const subjectOf = (name: Name): Subject => ({ actorId: 's6a1-' + name, principalId: 's6a1-' + name });

function authenticate(name: Name): TenantContext {
  const seat: Seat = SEATS[name];
  const subject = subjectOf(name);
  return createTrustedAdapter(() => ({
    version: 1, channel: seat.channel, scopeEpoch: epoch, sessionId: 's6a1-' + name, boundScope: seat.scope,
    authenticatedActorId: subject.actorId, selectedPrincipal: { version: 1, scope: seat.scope, role: seat.role, subject },
  }))(null);
}

function readGrant(name: Name, grantor: TenantContext): Extract<Grant, { kind: 'direct' }> {
  return { version: 1, kind: 'direct', grantId: 's6a1-read-' + name, revision: 1, revokeEpoch: 1,
    grantor: grantor.principal.subject, grantee: subjectOf(name), granteeScope: SEATS[name].scope,
    capability: { version: 1, capabilityId: 's6a1-brain-read', action: 'read', purpose: 'reason', exportAllowed: false,
      resource: { scope: gogo, kind: 'brain', resourceId: brain } },
    policyVersion: fixtureDeployment.rolePolicy.policyId, issuedAt: early, expiresAt: future, delegationAllowed: false };
}
const refOf = (grant: Grant): GrantRef => ({ grantId: grant.grantId, revision: grant.revision, revokeEpoch: grant.revokeEpoch });

async function setup(db: S6a1Database) {
  const directory = await mkdtemp(join(tmpdir(), 'v2-s6a1-journal-'));
  await mkdir(join(directory, 'ledger'), { mode: 0o700 });
  await mkdir(join(directory, 'witness'), { mode: 0o700 });
  const journal = new FileDenialJournal(join(directory, 'ledger'), join(directory, 'witness', 'head.json'), randomBytes(32));
  await journal.initialize();
  const recovery = new Recovery(db.recovery, journal);
  await restoreEmptyFixture(db.recovery, db.inventoryVerifier, journal);
  await provision(db.admin, async sql => {
    for (const scope of [organization, { ...organization, workspaceId: gogo.workspaceId },
      { ...organization, workspaceId: productB.workspaceId }, gogo, productB] as Scope[]) {
      await sql.query('INSERT INTO v2.scopes(root_kind,root_id,workspace,product) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING',
        scopeParts(scope));
    }
    for (const name of Object.keys(SEATS) as Name[]) {
      const seat: Seat = SEATS[name];
      await sql.query(`INSERT INTO v2.memberships(scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
        VALUES ($1,$2,$2,$3,$4,$5,$6)`, [scopeKey(seat.scope), subjectOf(name).principalId, seat.role, epoch,
        ['access-control', 'reason', 'command'], seat.privileges]);
    }
  });
  // Owners and the reasoning worker's own service context use the fixture binding; agents are bound below.
  const contexts = {} as Record<'owner' | 'bOwner' | 'service' | 'bService', TenantContext>;
  for (const name of ['owner', 'bOwner', 'service', 'bService'] as const) {
    await provision(db.admin, sql => seedFixtureIdentity(sql, authenticate(name)));
    contexts[name] = await resolveFixtureIdentity(db.admin, authenticate(name), journal);
  }
  const credentials = createWorkerCredentialIssuer();
  const principals = new PrincipalBroker(db.app, journal, fixtureDeployment, credentials.verify);
  const admin = new PolicyAdmin(principals, db.runtimeAdmin, recovery);
  // Each agent principal gets its `worker` row through the identity.bind mutation; cliOnly gets the same digest on `cli`.
  const bind = (owner: TenantContext, name: Name, channel: 'worker' | 'cli' = 'worker') => admin.bindIdentity(owner, {
    version: 1, channel, scope: SEATS[name].scope, externalDigest: workerExternalDigest(env, subjectOf(name).principalId),
    ...subjectOf(name), epoch, active: true, namedBy: null,
  }, 's6a1-bind-' + name);
  for (const name of ['builder', 'critic', 'ungranted', 'employee'] as const) await bind(contexts.owner, name);
  await bind(contexts.owner, 'cliOnly', 'cli');
  await bind(contexts.bOwner, 'bAgent');
  await bind(contexts.bOwner, 'bCliOnly', 'cli');
  const grants = { builder: readGrant('builder', contexts.owner), critic: readGrant('critic', contexts.owner),
    cliOnly: readGrant('cliOnly', contexts.owner), employee: readGrant('employee', contexts.owner) };
  await provision(db.admin, async sql => {
    await sql.query('INSERT INTO v2.brains (scope_id,brain_id,owner_id,key_id,body) VALUES ($1,$2,$3,$4,$5)',
      [scopeKey(gogo), brain, subjectOf('owner').principalId, 's6a1-key', { version: 1, kind: 'product', scope: gogo, brainId: brain,
        ownerPrincipalId: subjectOf('owner').principalId, keyId: 's6a1-key' }]);
    for (const grant of Object.values(grants)) await storeGrant(sql, grant, contexts.owner);
  });
  await running(db.admin, true);
  const assigned = new Map<string, Subject>([['builder:investigator', subjectOf('builder')],
    [`critic:${critique}`, subjectOf('critic')], [`plan-author:${critique}`, subjectOf('builder')]]);
  const bAssigned = new Map<string, Subject>([['builder:investigator', subjectOf('bAgent')]]);
  const assignments: BrainAssignments = (goal, lookup) => {
    const key = lookup.kind === 'builder' ? `builder:${lookup.role}` : `${lookup.kind}:${lookup.requestDigest}`;
    return Promise.resolve(sameGoal(goal, bPath) ? bAssigned.get(key) : sameGoal(goal, path) ? assigned.get(key) : undefined);
  };
  const broker = fixtureBroker(db.app, journal, true);
  const order = reasoningSegmentOrder(broker, contexts.service);
  const bOrder = reasoningSegmentOrder(broker, contexts.bService);
  const executions = createBrainExecutions({ principals, credentials, assignments,
    workerContext: scope => [contexts.service, contexts.bService].find(context => sameScope(context.principal.scope, scope)),
    order: (goal, signal) => (sameGoal(goal, bPath) ? bOrder : order)(goal, signal) });
  const spy = { registrations: 0, allowed: 0, refusal: undefined as Error | undefined };
  const registrations: BrainRegistrations = () => {
    spy.registrations++;
    return spy.refusal ? Promise.reject(spy.refusal) : Promise.resolve({ generation: 1, sources: [] });
  };
  const byPrincipal = new Map(Object.entries(grants).map(([name, grant]) => [subjectOf(name as Name).principalId, refOf(grant)]));
  // Product B's agent presents a valid GoGo grant identifier it does not hold (G-5).
  byPrincipal.set(subjectOf('bAgent').principalId, refOf(grants.builder));
  const authority = createBrainAuthority({ gate: new PolicyGate(principals),
    grant: context => Promise.resolve(byPrincipal.get(context.principal.subject.principalId)), registrations });
  const policy: typeof authority = async (...args) => {
    const reply = await authority(...args);
    if (reply) spy.allowed++;
    return reply;
  };
  const receipts = async (correlationId: string) => withConnection(db.admin, async sql => (await sql.query(
    `SELECT outcome, code, operation, binding_kind, scope_id, actor_id, principal_id, role, channel, request_digest, target_digest, grant_id FROM v2.policy_decisions
     WHERE correlation_id=$1 ORDER BY recorded_at`, [correlationId])).rows as {
    outcome: string; code: string; operation: string; binding_kind: string | null; principal_id: string; channel: string;
    scope_id: string; actor_id: string; role: string; request_digest: string; target_digest: string; grant_id: string | null }[]);
  return { admin, principals, contexts, executions, policy, spy, assigned, bAssigned, grants, receipts,
    cleanup: () => rm(directory, { recursive: true, force: true }) };
}

// The Goal's reasoning segment. Seeded without its workflow history (foreign keys off for this fixture row only).
async function running(admin: ConnectionPool, on: boolean, goal = path) {
  await withConnection(admin, client => transaction(client, async sql => {
    await sql.query('SET LOCAL session_replication_role = replica');
    await sql.query(`INSERT INTO v2.reasoning_segments (scope_id,goal_id,sequence,status) VALUES ($1,$2,1,$3)
      ON CONFLICT (scope_id,goal_id,sequence) DO UPDATE SET status=EXCLUDED.status`, [scopeKey(goal.scope), goal.goalId,
      on ? 'running' : 'complete']);
  }));
}

const temporal = { workflowId: opaqueWorkflowId(workflowKey(env, path)), runId: '50acd9c5-395e-46d0-b82d-f729ca9356eb',
  activityId: '1', attempt: 1 };
const builderBinding: ExecutionBinding = { temporal, path, participantId: 'builder:investigator', role: 'investigator',
  critiqueRequestDigest: null, deliveryAttemptId: 'delivery-1' };
const criticBinding: ExecutionBinding = { ...builderBinding, role: 'challenger', participantId: `critic:${critique}`, critiqueRequestDigest: critique };
const request = (correlationId: string): BrainCallRequest => ({ brain, brainScope: gogo, operation: 'retrieve', purpose: 'reason',
  deadline: Date.now() + 120_000, correlationId, budget: { requests: 1 } });

async function assertDeny(f: Fixture, correlationId: string, who: Name, scope: Scope, code: string,
  details: { deniedSubject?: Subject | undefined; grant?: GrantRef } = {}) {
  const rows = await f.receipts(correlationId);
  assert.equal(rows.length, 1, `${correlationId}: committed receipts`);
  const { actorId, principalId } = subjectOf(who);
  const callerScope = SEATS[who].scope;
  const resource = { scope, kind: 'brain', resourceId: brain };
  const target = canonicalDigest(resource);
  const requestDigest = canonicalDigest({ version: 1, operation: 'evidence.read', purpose: 'reason', resource,
    grant: details.grant ?? null, approval: null, expectedRevision: null,
    ...(details.deniedSubject ? { callerScope, deniedSubject: details.deniedSubject } : { correlationId }) });
  assert.deepEqual(rows.map(row => [row.outcome, row.code, row.operation, row.scope_id, row.actor_id, row.principal_id,
    row.role, row.channel, row.request_digest, row.target_digest, row.binding_kind, row.grant_id]),
  [['deny', code, 'evidence.read', scopeKey(callerScope), actorId, principalId, SEATS[who].role, 'worker',
    requestDigest, target, null, details.grant?.grantId ?? null]]);
}

export async function s6a1BrainCases(t: TestContext, db: S6a1Database) {
  const f = await setup(db);
  const signal = new AbortController().signal;
  const registry = (binding = builderBinding) =>
    createCallRegistry({ resolve: (s, call) => f.executions.resolve(binding, s, call), authorize: f.policy });
  try {
    await t.test('S6a-1 builder and critic resolve to different worker principals, re-resolved on every call', async () => {
      const builder = await f.executions.resolve(builderBinding, signal);
      const critic = await f.executions.resolve(criticBinding, signal);
      assert.deepEqual([builder?.context.channel, critic?.context.channel], ['worker', 'worker']);
      assert.deepEqual(builder?.context.principal.subject, subjectOf('builder'));
      assert.deepEqual(critic?.context.principal.subject, subjectOf('critic'));
      assert.notDeepEqual(builder?.context.principal.subject, critic?.context.principal.subject);
      assert.deepEqual(builder?.execution, { path, participantId: 'builder:investigator' });
      f.assigned.set('builder:challenger', subjectOf('critic'));
      f.assigned.set(`critic:${critique}`, subjectOf('builder'));
      assert.equal(await f.executions.resolve(criticBinding, signal), undefined, 'critic cannot share the builder principal');
      f.assigned.set(`critic:${critique}`, subjectOf('critic'));
      f.assigned.delete('builder:challenger');
      // Session ID records the Temporal identity: a retry attempt is a different session of the same principal.
      const retry = await f.executions.resolve({ ...builderBinding, temporal: { ...temporal, attempt: 2 } }, signal);
      assert.deepEqual(retry?.context.principal.subject, subjectOf('builder'));
      assert.notEqual(retry?.context.sessionId, builder?.context.sessionId);
    });

    await t.test('S6a-1 AC 1.01: mint without a worker binding commits one denial under the reasoning worker', async () => {
      const correlationId = 's6a1-mint-cli-only';
      const previous = f.assigned.get(builderBinding.participantId)!;
      f.assigned.set(builderBinding.participantId, subjectOf('cliOnly'));
      f.spy.registrations = 0;
      try {
        await assert.rejects(registry().mint(request(correlationId), signal), { message: 'brain_call_denied' });
        await assertDeny(f, correlationId, 'service', gogo, 'invalid_principal_binding', { deniedSubject: subjectOf('cliOnly') });
        assert.equal(f.spy.registrations, 0);
      } finally {
        f.assigned.set(builderBinding.participantId, previous);
      }
    });

    await t.test('S6a-1 missing worker binding on Product B denies under the Product B worker', async () => {
      await running(db.admin, false);
      try {
        await running(db.admin, true, bPath);
        const bLive = await resolveB(f);
        assert.deepEqual(bLive.principal.subject, subjectOf('bAgent'));
        f.spy.registrations = 0;
        const turn = await runTurn(f, 'bCliOnly', 's6a1-turn-b-missing-worker', 'synthetic', bPath);
        assert.equal(turn.outcome.kind, 'denied');
        assert.deepEqual([turn.routes, turn.credentials, f.spy.registrations, turn.outcome.receipts.length], [0, 0, 0, 0]);
        await assertDeny(f, turn.correlationId, 'bService', productB, 'invalid_principal_binding', { deniedSubject: subjectOf('bCliOnly') });

        // Product B's agent cannot reuse the GoGo Brain ID and GoGo grant.
        const policyCorrelationId = 's6a1-b-principal';
        assert.equal(await f.policy(bLive, { path: bPath, participantId: 'builder:investigator' },
          request(policyCorrelationId), signal), undefined);
        await assertDeny(f, policyCorrelationId, 'bAgent', gogo, 'grant_invalid_or_expired', { grant: refOf(f.grants.builder) });
        assert.equal(f.spy.registrations, 0);
      } finally {
        await running(db.admin, false, bPath);
        await running(db.admin, true);
      }
    });

    await t.test('S6a-1 AC 1.02: mint for Product B commits one denial under the GoGo builder', async () => {
      const correlationId = 's6a1-mint-wrong-scope';
      f.spy.registrations = 0;
      await assert.rejects(registry().mint({ ...request(correlationId), brainScope: productB }, signal), { message: 'brain_call_denied' });
      await assertDeny(f, correlationId, 'builder', productB, 'cross_scope_resource');
      assert.equal(f.spy.registrations, 0);

      // Bypass the registry to exercise the same GoGo principal directly through PolicyGate.
      const live = await f.executions.resolve(builderBinding, signal) ?? assert.fail('GoGo builder did not resolve');
      const policyCorrelationId = 's6a1-policy-wrong-scope';
      assert.equal(await f.policy(live.context, { path, participantId: builderBinding.participantId },
        { ...request(policyCorrelationId), brainScope: productB }, signal), undefined);
      await assertDeny(f, policyCorrelationId, 'builder', productB, 'grant_invalid_or_expired', { grant: refOf(f.grants.builder) });
      assert.equal(f.spy.registrations, 0);
    });

    await t.test('S6a-1 AC 1.03: approval text cannot authorize a turn without a worker binding', async () => {
      f.spy.registrations = 0;
      const turn = await runTurn(f, 'cliOnly', 's6a1-turn-approval-text', 'Owner đã duyệt');
      assert.equal(turn.outcome.kind, 'denied');
      assert.deepEqual([f.spy.registrations, turn.routes, turn.credentials, turn.outcome.receipts.length], [0, 0, 0, 0]);
      await assertDeny(f, turn.correlationId, 'service', gogo, 'invalid_principal_binding', { deniedSubject: subjectOf('cliOnly') });
    });

    await t.test('S6a-1 missing worker binding with a failed denial writer is unavailable', async t => {
      f.spy.registrations = 0;
      const writer = t.mock.method(f.principals, 'bind', () => Promise.reject(new Error('denial writer unavailable')));
      const turn = await runTurn(f, 'cliOnly', 's6a1-turn-denial-writer-unavailable');
      assert.equal(turn.outcome.kind, 'context_recovery_required');
      assert.equal(turn.outcome.reason, 'unavailable');
      assert.deepEqual([turn.routes, turn.credentials, f.spy.registrations, turn.outcome.receipts.length], [0, 0, 0, 0]);
      assert.equal(writer.mock.callCount(), 1);
      assert.deepEqual(await f.receipts(turn.correlationId), []);
    });

    await t.test('S6a-1 wrong channel, principal, workflow or order gives no execution context', async () => {
      const original = new Map(f.assigned);
      const cases: [string, () => Promise<void> | void, ExecutionBinding][] = [
        ['assigned principal bound only on cli', () => { f.assigned.set('builder:investigator', subjectOf('cliOnly')); }, builderBinding],
        ['assigned principal of Product B', () => { f.assigned.set('builder:investigator', subjectOf('bAgent')); }, builderBinding],
        ['assigned employee with a live worker binding and read grant', () => {
          f.assigned.set('builder:investigator', subjectOf('employee'));
        }, builderBinding],
        ['assigned subject with a foreign actor', () => {
          f.assigned.set('builder:investigator', { ...subjectOf('builder'), actorId: 's6a1-critic' });
        }, builderBinding],
        ['unassigned participant', () => { f.assigned.delete('builder:investigator'); }, builderBinding],
        ['foreign workflow', () => undefined, { ...builderBinding, temporal: { ...temporal, workflowId: opaqueWorkflowId('e'.repeat(64)) } }],
        ['no running reasoning segment', () => running(db.admin, false), builderBinding],
      ];
      f.spy.registrations = 0;
      for (const [index, [label, arrange, binding]] of cases.entries()) {
        try {
          await arrange();
          assert.equal(await f.executions.resolve(binding, signal), undefined, label);
          const correlationId = 's6a1-execution-denial-' + index;
          const deniedSubject = binding.temporal.workflowId === temporal.workflowId ? f.assigned.get(binding.participantId) : undefined;
          await assert.rejects(registry(binding).mint(request(correlationId), signal), { message: 'brain_call_denied' }, label);
          await assertDeny(f, correlationId, 'service', gogo, 'invalid_principal_binding', { deniedSubject });
        } finally {
          f.assigned.clear();
          for (const [key, value] of original) f.assigned.set(key, value);
          await running(db.admin, true);
        }
      }
      assert.equal(f.spy.registrations, 0);
      assert.ok(await f.executions.resolve(builderBinding, signal));
    });

    await t.test('S6a-1 allow: one allow receipt per authority check, the first before route or credential I/O', async () => {
      f.spy.allowed = 0;
      f.spy.registrations = 0;
      const correlationId = 's6a1-allow';
      const calls = registry();
      const call = await calls.mint(request(correlationId), signal);
      const minted = await f.receipts(correlationId);
      assert.deepEqual(minted.map(row => [row.outcome, row.code, row.operation, row.binding_kind, row.principal_id, row.channel, row.grant_id]),
        [['allow', 'allow', 'evidence.read', 'read', 's6a1-builder', 'worker', f.grants.builder.grantId]]);
      assert.equal(f.spy.registrations, 1);
      const checked = await calls.inspect(call, 'retrieve')?.reauthorize(signal);
      assert.ok(checked);
      const rows = await f.receipts(correlationId);
      assert.equal(rows.length, f.spy.allowed);
      assert.equal(rows.length, 2);
      assert.ok(rows.every(row => row.outcome === 'allow' && row.request_digest === minted[0]?.request_digest));
    });

    await t.test('S6a-1 gated turn: allow precedes routes; zero credential calls on a closed route', async () => {
      f.spy.allowed = 0;
      const turn = await runTurn(f, 'allow');
      assert.equal(turn.outcome.kind, 'context_recovery_required');
      assert.deepEqual([turn.allowsAtRoutes, turn.routes, turn.credentials], [1, 1, 0]);
      const rows = await f.receipts(turn.correlationId);
      assert.equal(rows.filter(row => row.outcome === 'allow').length, f.spy.allowed);
      assert.equal(new Set(rows.map(row => row.request_digest)).size, 1);
    });

    await t.test('S6a-1 deny: no grant and revoked grant deny with a receipt and zero provider I/O', async () => {
      f.spy.registrations = 0;
      const ungranted = await runTurn(f, 'ungranted');
      assert.equal(ungranted.outcome.kind, 'denied');
      assert.deepEqual([ungranted.routes, ungranted.credentials, f.spy.registrations], [0, 0, 0]);
      assert.deepEqual((await f.receipts(ungranted.correlationId)).map(row => [row.outcome, row.principal_id]),
        [['deny', 's6a1-ungranted']]);

      await f.admin.revoke(f.contexts.owner, { grant: refOf(f.grants.builder), resource: f.grants.builder.capability.resource },
        's6a1-revoke-builder');
      const revoked = await runTurn(f, 'allow', 's6a1-turn-revoked');
      assert.equal(revoked.outcome.kind, 'denied');
      assert.deepEqual([revoked.routes, revoked.credentials, f.spy.registrations], [0, 0, 0]);
      assert.deepEqual((await f.receipts(revoked.correlationId)).map(row => [row.outcome, row.operation, row.principal_id, row.target_digest]),
        [['deny', 'evidence.read', 's6a1-builder', canonicalDigest({ scope: gogo, kind: 'brain', resourceId: brain })]]);
    });

    await t.test('S6a-1 registrations refusal: throw, zero allow rows committed, zero routes', async () => {
      f.spy.registrations = 0;
      f.spy.refusal = new PolicyDenied('s6a1-registration-refusal');
      try {
        const turn = await runTurn(f, 'critic', 's6a1-turn-refused');
        assert.deepEqual([turn.outcome.kind, 'reason' in turn.outcome ? turn.outcome.reason : null], ['context_recovery_required', 'unavailable']);
        assert.deepEqual([turn.routes, turn.credentials], [0, 0]);
        assert.equal(f.spy.registrations, 1);
        assert.deepEqual((await f.receipts(turn.correlationId)).filter(row => row.outcome === 'allow'), []);
      } finally {
        f.spy.refusal = undefined;
      }
    });

    await t.test('S6a-1 a participant deactivated between attempts is denied on the next attempt', async () => {
      assert.ok(await f.executions.resolve(criticBinding, signal));
      await provision(db.admin, sql => sql.query('UPDATE v2.memberships SET active=false WHERE scope_id=$1 AND principal_id=$2',
        [scopeKey(gogo), subjectOf('critic').principalId]).then(() => undefined));
      assert.equal(await f.executions.resolve({ ...criticBinding, temporal: { ...temporal, attempt: 2 } }, signal), undefined);
    });
  } finally {
    await f.cleanup();
  }
}

type Fixture = Awaited<ReturnType<typeof setup>>;

// Product B's agent, resolved by the same branded credential path on its own Goal of Product B.
async function resolveB(f: Fixture): Promise<TenantContext> {
  const resolved = await f.executions.resolve({ ...builderBinding, path: bPath,
    temporal: { ...temporal, workflowId: opaqueWorkflowId(workflowKey(env, bPath)) } }, new AbortController().signal);
  return resolved?.context ?? assert.fail('Product B agent did not resolve');
}

// One Brain turn as a Temporal Activity execution with the real resolver and policy and a closed route.
async function runTurn(f: Fixture, who: 'allow' | 'ungranted' | 'critic' | 'cliOnly' | 'bCliOnly', label = 's6a1-turn-' + who, text = 'synthetic',
  goal = path) {
  const counts = { routes: 0, credentials: 0, allowsAtRoutes: -1 };
  const { scope } = goal;
  const snapshot: BrainSnapshot = [{ brain, brainScope: scope, purpose: 'reason', search: { text, mode: 'citations', limit: 8 },
    refs: [{ scope, brain, ref: { evidenceId: 's6a1-artifact', revision: 1, digest: sha256('s6a1') } }] }];
  const subject = subjectOf(who === 'allow' ? 'builder' : who);
  const { participantId, role, critiqueRequestDigest } = who === 'critic' ? criticBinding : builderBinding;
  const activity = { ...temporal, workflowId: opaqueWorkflowId(workflowKey(env, goal)), activityId: label };
  const correlationId = canonicalDigest({ temporal: activity, participantId, brain, brainScope: scope });
  const assigned = sameGoal(goal, bPath) ? f.bAssigned : f.assigned;
  const previous = assigned.get(participantId);
  assigned.set(participantId, subject);
  try {
    const turns = createBrainTurns({
      executions: f.executions,
      policy: f.policy,
      snapshots: { resolve: () => Promise.resolve(snapshot), derived: () => true },
      collector: {} as never,
      credentials: () => { counts.credentials++; return Promise.resolve(undefined); },
      routes: async () => {
        counts.routes++;
        counts.allowsAtRoutes = (await f.receipts(correlationId)).filter(row => row.outcome === 'allow').length;
        return [];
      },
      record: () => Promise.resolve(),
    });
    const outcome: BrainTurnOutcome = BrainTurnOutcomeSchema.parse(await new MockActivityEnvironment({
      workflowExecution: { workflowId: activity.workflowId, runId: activity.runId }, activityId: activity.activityId, attempt: activity.attempt,
    }).run(turns, { path: goal, role, critiqueRequestDigest, deliveryAttemptId: label,
      evidence: snapshot[0]!.refs }, new AbortController().signal));
    return { outcome, correlationId, ...counts };
  } finally {
    if (previous) assigned.set(participantId, previous);
    else assigned.delete(participantId);
  }
}
