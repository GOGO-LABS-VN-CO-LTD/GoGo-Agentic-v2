import { emptyGoalIntake } from '../fixtures/goal-artifacts.ts';
import assert from 'node:assert/strict';
import type { TestContext } from 'node:test';
import { sha256 } from '../../src/contracts/digests.ts';
import type { Event, Goal, PlanVersion } from '../../src/contracts/domain.ts';
import { sameResource } from '../../src/contracts/expansion.ts';
import type { Grant, Resource } from '../../src/contracts/expansion.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import type { Product } from '../../src/contracts/scope.ts';
import type { UsageLedgerRecord, UsageSettlement } from '../../src/contracts/usage.ts';
import { Commands } from '../../src/persistence/commands.ts';
import type { CommandAuthority } from '../../src/persistence/commands.ts';
import { goalResource, operationRegistry } from '../../src/persistence/ingress-policy.ts';
import type { IngressPolicy } from '../../src/persistence/ingress-policy.ts';
import { PolicyDenied, PolicyGate, PrincipalBroker } from '../../src/persistence/policy.ts';
import { scopeKey, scopeParts, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, DenialAuthority } from '../../src/persistence/postgres.ts';
import { readTrace } from '../../src/persistence/trace-readback.ts';
import { callback, gogo, model, organization, planAuthority, planningMetadata, productB, start, workspace } from '../contracts/fixtures.ts';
import { fixtureReviewFor, seedPlanCritique } from '../fixtures/critique.ts';
import { fixtureDeployment, provision, storeGrant } from './pg-fixture.ts';

const environment = fixtureDeployment.environmentId;
const expiresAt = '2999-01-01T00:00:00Z';
const epoch = planAuthority().scopeEpoch;
const canary = 'SYNTHETIC-TRACE-CANARY-24';
const decisionCorrelation = 'trace-decision';
const failureCorrelation = 'trace-failure';

function journalEntry(event: Event) {
  return { sequence: event.sequence, commandId: event.commandId, kind: event.kind };
}

function linkedEntry(event: Event) {
  return { ...journalEntry(event), eventId: event.eventId, referenceId: event.reference.evidenceId };
}

function assertOutput(actual: unknown, expected: unknown) {
  const output = JSON.stringify(actual);
  assert.ok(!output.includes(canary), 'operator received a persisted canary');
  assert.deepEqual(JSON.parse(output), expected, 'operator output differs from the receipt-derived allowlist');
  return output;
}

export async function traceReadbackCases(t: TestContext, admin: ConnectionPool, app: ConnectionPool, journal: DenialAuthority) {
  const principals = new PrincipalBroker(app, journal, fixtureDeployment, (name: string) => Promise.resolve({
    channel: name === 'trace-worker' ? 'worker' as const : 'cli' as const, sessionId: name, externalId: name,
  }));
  const identities = [
    ['trace-owner', gogo, 'owner', ['command', 'goal_read']],
    ['trace-worker', gogo, 'service', ['command', 'finance']],
    ['trace-operator', gogo, 'employee', ['goal_read', 'command', 'finance']],
    ['trace-auditor', gogo, 'employee', ['goal_read']],
    ['trace-outside', productB, 'employee', ['goal_read', 'command', 'finance']],
  ] as const;
  await provision(admin, async sql => {
    for (const scope of [organization, workspace, { ...organization, workspaceId: productB.workspaceId }, gogo, productB]) {
      await sql.query(`INSERT INTO v2.scopes(root_kind,root_id,workspace,product)
        VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`, scopeParts(scope));
    }
    for (const [name, scope, role, privileges] of identities) {
      await sql.query(`INSERT INTO v2.memberships(scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
        VALUES ($1,$2,$2,$3,$4,$5,$6)`, [scopeKey(scope), name, role, epoch,
        ['planning', 'owner-review', 'metering', 'access-control'], privileges]);
      await sql.query(`INSERT INTO v2.identity_bindings(channel,external_digest,actor_id,scope_id,principal_id,epoch,active)
        VALUES ($1,$2,$3,$4,$3,$5,true)`, [name === 'trace-worker' ? 'worker' : 'cli',
        sha256(name), name, scopeKey(scope), epoch]);
    }
  });
  const resolve = (name: string, scope: Product = gogo) => principals.resolve(name, scope);
  const owner = await resolve('trace-owner');
  const worker = await resolve('trace-worker');
  const operator = await resolve('trace-operator');
  const auditor = await resolve('trace-auditor');
  const outsider = await resolve('trace-outside', productB);

  const target = { scope: gogo, goalId: 'trace-goal' };
  const sibling = { ...target, goalId: 'trace-sibling' };
  const planPath = { ...target, planId: 'trace-plan' };
  const draft = planAuthority().plan;
  const bound = { ...draft, requestedBy: worker.principal.subject,
    tasks: draft.tasks.map(task => ({ ...task, path: { ...planPath, taskId: task.path.taskId } })) };
  const plan: PlanVersion = { ...bound, path: planPath, revision: 2,
    planning: planningMetadata(bound, environment) };

  function grant(grantId: string, grantee: TenantContext, action: string, purpose: string, resource: Resource,
    capabilityId = grantId): Extract<Grant, { kind: 'direct' }> {
    return { version: 1, kind: 'direct', grantId, grantor: owner.principal.subject, grantee: grantee.principal.subject,
      granteeScope: grantee.principal.scope, revision: 1, revokeEpoch: 0, policyVersion: 'trace-policy',
      issuedAt: start, expiresAt, delegationAllowed: false,
      capability: { version: 1, capabilityId, action, purpose, resource, exportAllowed: false } };
  }
  const approval = grant(canary, owner, 'approve', 'owner-review',
    { ...planPath, kind: 'approval', resourceId: planPath.planId, taskId: null }, plan.approvalCapabilityId);
  const grants = [
    grant('trace-create', owner, 'create', 'planning', goalResource(target)),
    grant('trace-create-sibling', owner, 'create', 'planning', goalResource(sibling)),
    grant('trace-publish', worker, 'publish', 'planning', { scope: gogo, kind: 'plan', resourceId: planPath.planId }),
    grant('trace-append', worker, 'append', 'metering', { scope: gogo, kind: 'usage', resourceId: target.goalId }),
    grant('trace-read-owner', owner, 'read', 'planning', goalResource(target)),
    grant('trace-read-operator', operator, 'read', 'planning', goalResource(target)),
    grant('trace-read-auditor', auditor, 'read', 'planning', goalResource(target)),
    approval,
  ];
  await provision(admin, async sql => {
    for (const entry of grants) await storeGrant(sql, entry, owner);
  });
  const ref = ({ grantId, revision, revokeEpoch }: typeof approval) => ({ grantId, revision, revokeEpoch });
  const policy: IngressPolicy = {
    gate: new PolicyGate(principals),
    grant: (context, request) => {
      const entry = grants.find(item => item.grantee.principalId === context.principal.subject.principalId
        && item.capability.action === operationRegistry.get(request.operation)?.action
        && item.capability.purpose === request.purpose && sameResource(item.capability.resource, request.resource));
      return Promise.resolve(entry && ref(entry));
    },
  };
  const authority: CommandAuthority = {
    resolvePlanDigests: () => Promise.resolve({
      effectiveConfigDigest: plan.effectiveConfigDigest, grantSnapshotDigest: plan.grantSnapshotDigest,
      budgetPolicyDigest: plan.budgetPolicyDigest, review: fixtureReviewFor(plan),
    }),
    async resolveDecision(context, callbackId, live) {
      const { sequence } = await journal.head();
      return {
        version: 1, live, expected: { ...callback(live, context.principal.subject), callbackId, sessionId: context.sessionId, expiresAt },
        grants: { version: 1, now: start, policyVersion: approval.policyVersion, denyWatermark: sequence,
          replayedDenyWatermark: sequence, grants: [approval], revokedGrantIds: [] },
        authorization: { capability: approval.capability, grant: ref(approval) },
        approvalId: callbackId, commandId: callbackId,
      };
    },
    resolveReplan: () => assert.fail('trace fixture requested replan'),
    reviewExecution: () => Promise.resolve('eligible'),
  };
  const commands = new Commands(principals.transactions, policy, emptyGoalIntake, authority);
  function fields(label: string, expectedRevision: number, correlationId: string, path = target) {
    return { path, commandId: label, eventId: label + '-event', expectedRevision, correlationId };
  }
  async function create(path: typeof target) {
    const goal: Goal = { version: 1, path, environmentId: environment, owner: owner.principal.subject,
      phase: 'intake', workflowSequence: 0, projectionLag: 0, objective: 'Verify readback', createdAt: start };
    return commands.execute(owner, { ...fields(path.goalId + '-create', 0, decisionCorrelation, path), kind: 'create_goal', goal });
  }
  const created = await create(target);
  await create(sibling);
  await seedPlanCritique(admin, owner, plan);
  const published = await commands.execute(worker, { ...fields('trace-publish-plan', 1, decisionCorrelation), kind: 'publish_plan', plan });
  const decided = await commands.execute(owner, { ...fields('trace-decision-command', 2, decisionCorrelation), kind: 'record_decision',
    callback: { ...callback({ ...planAuthority(), plan, revision: 2 }, owner.principal.subject), callbackId: 'trace-decision-command',
      sessionId: owner.sessionId, expiresAt } });
  const reservation = {
    version: 1, kind: 'reservation', recordId: 'trace-reservation', recordedAt: start,
    invocation: { version: 1, scope: gogo, invocationId: 'trace-invocation', costCenterId: canary, brainId: null,
      work: { kind: 'planning', planningWorkId: 'trace-planning-work', goalId: target.goalId }, issueId: '24',
      agentRole: 'planner', phase: 'plan', traceId: failureCorrelation, correlationId: failureCorrelation,
      requested: model, route: 'codex_cli', billingAccountId: 'trace-account', reservedAt: start },
  } as const satisfies UsageLedgerRecord;
  const unknown = { status: 'unknown', reason: 'unavailable' } as const;
  const settlement: UsageSettlement = {
    ...reservation, recordId: 'trace-settlement', kind: 'settlement', outcome: 'failed',
    failure: { class: 'timeout', exitCode: 124, stderrTail: 'timed out' }, served: null, providerRequestId: null,
    raw: [{ source: 'unavailable', reason: 'unavailable' }],
    units: { inputTokens: unknown, outputTokens: unknown, cacheReadTokens: unknown, cacheWriteTokens: unknown,
      reasoningTokens: unknown, cliMilliseconds: unknown, inputAccounting: 'unknown', outputAccounting: 'unknown' },
    cost: { kind: 'unknown', reason: 'unavailable' },
  };
  const reserved = await commands.execute(worker, { ...fields('trace-reserve', 3, failureCorrelation),
    kind: 'append_usage', record: reservation });
  const failed = await commands.execute(worker, { ...fields('trace-settle', 4, failureCorrelation), kind: 'append_usage', record: settlement });
  await commands.execute(worker, { ...fields('trace-other-invocation', 5, 'trace-unrelated'), kind: 'append_usage',
    record: { ...reservation, recordId: 'trace-other-record', invocation: { ...reservation.invocation,
      invocationId: 'trace-unrelated-invocation', work: { ...reservation.invocation.work, planningWorkId: 'other-planning-work' } } } });

  await principals.transactions.run(operator, { purpose: 'planning', action: 'read' }, async sql => {
    const { rows } = await sql.query('SELECT current_user AS role');
    assert.deepEqual(rows, [{ role: 'v2_app' }]);
  });
  await withConnection(admin, async sql => {
    const forced = await sql.query(`SELECT count(*)::int AS count FROM pg_class WHERE relnamespace='v2'::regnamespace
      AND relname IN ('audit','outbox','approvals','usage_ledger','usage_reservations') AND relrowsecurity AND relforcerowsecurity`);
    assert.equal(forced.rows[0]?.count, 5);
    const source = await sql.query(`SELECT (SELECT body #>> '{authorization,grantId}' FROM v2.approvals WHERE
      (scope_id,goal_id,approval_id)=($1,$2,$3)) AS decision, (SELECT body #>> '{invocation,costCenterId}' FROM v2.usage_ledger WHERE
      (scope_id,invocation_id,record_id)=($1,$4,$5)) AS usage`,
    [scopeKey(gogo), target.goalId, decided.reference.evidenceId, settlement.invocation.invocationId, settlement.recordId]);
    assert.deepEqual(source.rows, [{ decision: canary, usage: canary }]);
  });

  const decision = { approvalId: decided.reference.evidenceId, planId: planPath.planId, outcome: 'approve' };
  await t.test('#24/1.01 decision and linked events', async subtest => {
    const result = await readTrace(policy, operator, environment, target, decisionCorrelation);
    subtest.diagnostic(assertOutput(result, { events: [
      linkedEntry(created),
      linkedEntry(published),
      { ...linkedEntry(decided), decision },
    ] }));
  });
  await t.test('#24/1.02 persisted failure and exact usage linkage', async subtest => {
    const result = await readTrace(policy, operator, environment, target, failureCorrelation);
    const usage = { invocationId: settlement.invocation.invocationId, phase: settlement.invocation.phase };
    subtest.diagnostic(assertOutput(result, { events: [
      { ...linkedEntry(reserved), usage: { ...usage, recordId: reserved.reference.evidenceId, kind: 'reservation' } },
      { ...linkedEntry(failed), usage: { ...usage, recordId: failed.reference.evidenceId, kind: 'settlement',
        outcome: settlement.outcome, code: settlement.failure?.class } },
    ] }));
  });
  await t.test('#24/1.03 partial and denied traces', async () => {
    assertOutput(await readTrace(policy, owner, environment, target, failureCorrelation),
      { events: [linkedEntry(reserved), linkedEntry(failed)] });
    assertOutput(await readTrace(policy, auditor, environment, target, decisionCorrelation),
      { events: [journalEntry(created), journalEntry(published), { ...journalEntry(decided), decision }] });
    assertOutput(await readTrace(policy, auditor, environment, target, failureCorrelation),
      { events: [journalEntry(reserved), journalEntry(failed)] });
    await assert.rejects(readTrace(policy, operator, 'wrong-environment', target, failureCorrelation), /goal_unavailable/);
    await assert.rejects(readTrace(policy, operator, environment, sibling, decisionCorrelation), PolicyDenied);
    await assert.rejects(readTrace(policy, outsider, environment, target, failureCorrelation), PolicyDenied);
  });
}
