import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import type { TestContext } from 'node:test';
import { canonicalDigest, planBytes, planDigest } from '../../src/contracts/digests.ts';
import { PlanVersionSchema } from '../../src/contracts/domain.ts';
import type { Approval, Goal } from '../../src/contracts/domain.ts';
import type { ToolManifest } from '../../src/contracts/expansion.ts';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import type { VerifiedSession } from '../../src/contracts/identity.ts';
import { workflowKey } from '../../src/persistence/commands.ts';
import { Effects } from '../../src/persistence/effects.ts';
import type { ConnectionPool, DenialAuthority } from '../../src/persistence/postgres.ts';
import { scopeKey, scopeParts, withConnection } from '../../src/persistence/postgres.ts';
import { appendUsage } from '../../src/persistence/usage.ts';
import {
  authenticate, authRevision, effectAuthority, epoch, gogo, grant, grantAuthority, grantRef, isolation, model, organization, owner,
  ownerCapability, planAuthority, planningMetadata, productB, session, task, tool, worker,
} from '../contracts/fixtures.ts';
import { fixtureReviewFor, seedPlanCritique } from '../fixtures/critique.ts';
import {
  assertPolicyDenial, fixtureBroker, fixtureDispatchCheck, fixtureEffectsPolicy, provision, resolveFixtureIdentity, seedFixtureIdentity,
  storeEffectGrant, storeGrant,
} from './pg-fixture.ts';

const early = '2020-01-01T00:00:00Z';
const future = '2999-01-01T00:00:00Z';
const feature = 'refs/heads/feature/github-effect-guard';
const expectedSha = 'a'.repeat(40);
const installations = {
  gogo: 'github-installation-gogo',
  productB: 'github-installation-product-b',
};
const productBPath = { scope: productB, goalId: 'github-effect-guard-product-b', planId: 'plan-1' };
const productBPlanKey = [scopeKey(productB), productBPath.goalId, productBPath.planId];
const productBRepositoryId = 'product-b-repo';
const push = { repositoryId: task.repositoryId, installationId: installations.gogo,
  refspec: `${feature}:${feature}`, expectedSha, force: false };
const cases = [
  ['#31/3.04 denies Product B installation on GoGo', { installationId: installations.productB }, 'github_installation_mismatch'],
  ['#20/1.03 denies force push to feature', { force: true }, 'github_unsafe_push'],
  ['#20/1.05 denies feature push to refs/heads/master', { refspec: `${feature}:refs/heads/master` }, 'github_master_push_denied'],
] as const;

function directGrant(...input: Parameters<typeof grant>) {
  const binding = grant(...input);
  assert.equal(binding.kind, 'direct');
  return { ...binding, issuedAt: early, expiresAt: future };
}

export async function githubEffectGuardCases(t: TestContext, admin: ConnectionPool, app: ConnectionPool, journal: DenialAuthority) {
  const contexts = createTrustedAdapter((role: 'owner' | 'service'): VerifiedSession => {
    const identity = session(role === 'owner' ? owner : worker, gogo, role);
    return { ...identity, channel: role === 'owner' ? 'api' : 'worker', sessionId: 'github-guard-' + role };
  });
  const ownerIdentity = contexts('owner');
  const workerIdentity = contexts('service');
  const productBOwnerIdentity = authenticate('b');
  const scope = scopeKey(gogo);
  const environmentId = 'dev-fixture';
  const manifest: ToolManifest = { ...tool, manifestId: 'github-push', destination: 'github', argumentSchemaVersion: 'github-push-v1',
    capability: { ...tool.capability, capabilityId: 'github-push', action: 'push', purpose: 'execution',
      resource: { kind: 'tool', scope: gogo, resourceId: 'github-push' } } };
  const business = directGrant(worker, manifest.capability, 'github-push-business');

  await provision(admin, async sql => {
    for (const product of [organization, { ...organization, workspaceId: gogo.workspaceId }, gogo,
      { ...organization, workspaceId: productB.workspaceId }, productB]) {
      await sql.query('INSERT INTO v2.scopes(root_kind,root_id,workspace,product) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING',
        scopeParts(product));
    }
    for (const identity of [ownerIdentity, workerIdentity, productBOwnerIdentity]) {
      const { subject, role, scope: memberScope } = identity.principal;
      await sql.query(`INSERT INTO v2.memberships (scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
        VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING`, [scopeKey(memberScope), subject.principalId, subject.actorId, role, epoch,
        ['command', 'owner-review', 'execution'], role === 'owner' ? ['command', 'goal_read', 'read', 'finance'] : ['command', 'dispatch', 'read']]);
      await seedFixtureIdentity(sql, identity);
    }
    await storeGrant(sql, business, ownerIdentity);
    await storeEffectGrant(sql, ownerIdentity, workerIdentity, 'effect.dispatch', manifest.capability.resource, 'execution');
    const toolKey = [scope, manifest.manifestId, manifest.manifestVersion];
    await sql.query('INSERT INTO v2.tool_manifests VALUES ($1,$2,$3,$4,$5)', [...toolKey, canonicalDigest(manifest), manifest]);
    await sql.query('INSERT INTO v2.tool_enablement VALUES ($1,$2,$3,true)', toolKey);
  });
  const ownerContext = await resolveFixtureIdentity(admin, ownerIdentity, journal);
  const workerContext = await resolveFixtureIdentity(admin, workerIdentity, journal);
  const productBOwnerContext = await resolveFixtureIdentity(admin, productBOwnerIdentity, journal);
  const broker = fixtureBroker(app, journal);
  const policy = fixtureEffectsPolicy(admin, journal);
  const rls = await withConnection(app, sql => sql.query(
    "SELECT current_user AS role, row_security_active('v2.delivery_attempts') AS rls"));
  assert.deepEqual(rls.rows, [{ role: 'v2_app_fixture', rls: true }]);

  const productBOwner = productBOwnerContext.principal.subject;
  const productBGoal: Goal = { version: 1, path: { scope: productB, goalId: productBPath.goalId }, environmentId,
    owner: productBOwner, phase: 'intake', workflowSequence: 0, projectionLag: 0,
    objective: 'Pin the Product B GitHub installation', createdAt: early };
  const { plan: productBBase } = planAuthority([{ ...task, path: { ...productBPath, taskId: task.path.taskId },
    repositoryId: productBRepositoryId, allowedActions: [] }]);
  const productBPlanDraft = { ...productBBase, path: productBPath, requestedBy: productBOwner };
  const productBPlan = PlanVersionSchema.parse({ ...productBPlanDraft, planning: {
    ...planningMetadata(productBPlanDraft, environmentId),
    repositories: [{ repositoryId: productBRepositoryId, installationId: installations.productB }],
  } });
  await broker.run(productBOwnerContext, { purpose: 'command', action: 'read' }, async sql => {
    await sql.query('INSERT INTO v2.goals VALUES ($1,$2,$3,$4,$5)',
      [scopeKey(productB), productBPath.goalId, productBOwner.principalId, productBOwner.actorId, productBGoal]);
    await sql.query(`INSERT INTO v2.plan_versions (scope_id,goal_id,plan_id,revision,digest,body,canonical_bytes)
      VALUES ($1,$2,$3,$4,$5,$6,$7)`, [...productBPlanKey, productBPlan.revision, planDigest(productBPlan), productBPlan, planBytes(productBPlan)]);
    await sql.query('INSERT INTO v2.plan_tasks VALUES ($1,$2,$3,$4)', [...productBPlanKey, task.path.taskId]);
  });

  for (const [index, [name, change, code]] of cases.entries()) await t.test(name, async subtest => {
    const label = 'github-effect-guard-' + index;
    const boundArgs = { ...push, ...change };
    if ('installationId' in change) {
      const { rows: [binding] } = await withConnection(admin, sql => sql.query(
        `SELECT repository->>'installationId' AS installation_id FROM v2.plan_versions
        CROSS JOIN LATERAL jsonb_array_elements(body#>'{planning,repositories}') AS repository
        WHERE (scope_id,goal_id,plan_id)=($1,$2,$3)
          AND repository->>'installationId'=$4 AND repository->>'repositoryId'=$5`,
        [...productBPlanKey, change.installationId, productBRepositoryId]));
      assert.ok(typeof binding?.installation_id === 'string', 'Product B installation must be pinned in its stored plan');
      boundArgs.installationId = binding.installation_id;
    }
    const path = { scope: gogo, goalId: label, planId: 'plan-1' };
    const taskPath = { ...path, taskId: task.path.taskId };
    const run = { ...taskPath, executionRunId: 'run-1' };
    const capability = { ...ownerCapability,
      resource: { ...path, kind: 'approval', resourceId: path.planId, taskId: null } } as const;
    const approvalGrant = directGrant(owner, capability, label + '-approval');
    const action = { capability: manifest.capability, grant: grantRef(business.grantId), argumentsDigest: canonicalDigest(boundArgs),
      tool: { manifestId: manifest.manifestId, manifestVersion: manifest.manifestVersion, manifestHash: canonicalDigest(manifest),
        destination: manifest.destination, argumentSchemaVersion: manifest.argumentSchemaVersion } };
    const base = planAuthority([{ ...task, path: taskPath, baseRevision: expectedSha,
      allowedActions: [action] }]);
    const plan = { ...base.plan, path, requestedBy: owner, planning: { ...planningMetadata(base.plan, environmentId),
      repositories: [{ repositoryId: task.repositoryId, installationId: installations.gogo }] } };
    const digest = planDigest(plan);
    const goalPath = { scope: gogo, goalId: path.goalId };
    const workflow = workflowKey(environmentId, goalPath);
    const lineage = randomUUID();
    const order = { lineage, sequence: authRevision, token: digest };
    const goal: Goal = { version: 1, path: goalPath, environmentId, owner, phase: 'intake', workflowSequence: 0,
      projectionLag: 0, objective: 'Verify GitHub push admission', createdAt: early };
    const approval: Approval = { version: 1, canonicalizationVersion: 1, approvalId: label, path, taskId: null, owner,
      authorization: grantRef(approvalGrant.grantId), decision: 'approve', planDigest: digest, effectiveConfigDigest: plan.effectiveConfigDigest,
      grantSnapshotDigest: plan.grantSnapshotDigest, scopeEpoch: epoch, planRevision: plan.revision, decidedAt: early, commandId: label };
    const fixture = effectAuthority({ ...base, plan }, approval);
    const intent = { ...fixture.recordedIntent, path: run,
      approvedAction: plan.tasks[0]!.allowedActions[0]!, correlationId: label };
    const attempt = { version: 1 as const, path: run, logicalActionId: intent.logicalActionId, deliveryAttemptId: label,
      sequence: 1, recordedAt: early };
    const binding = { ...isolation, worktreeId: label, leaseId: label };
    const execution = { ...fixture.execution, path: run, isolation: binding, invocationId: label };
    const lease = { ...fixture.lease, path: run, leaseId: binding.leaseId, worktreeId: binding.worktreeId,
      acquiredAt: early, expiresAt: future };
    const invocation = { version: 1 as const, invocationId: label, scope: gogo, costCenterId: gogo.productId, brainId: null,
      work: { kind: 'execution' as const, run, deliveryAttemptId: attempt.deliveryAttemptId, fixRoundId: intent.fixRoundId },
      issueId: null, agentRole: 'planner', phase: 'plan' as const, traceId: label, correlationId: label, requested: model,
      route: 'local' as const, billingAccountId: 'fixture', reservedAt: early };
    const goalKey = [scope, path.goalId];
    const planKey = [...goalKey, path.planId];
    const taskKey = [...planKey, run.taskId];
    const runKey = [...taskKey, run.executionRunId];

    await provision(admin, async sql => {
      await storeGrant(sql, approvalGrant, ownerContext);
      await sql.query('INSERT INTO v2.execution_bindings VALUES ($1,$2,$3,$4,$5,$6,$7)',
        [scope, binding.queueId, binding.credentialId, binding.repositoryId, binding.worktreeId, binding.leaseId, binding]);
    });
    await broker.run(ownerContext, { purpose: 'command', action: 'read' }, async sql => {
      await sql.query('INSERT INTO v2.goals VALUES ($1,$2,$3,$4,$5)', [...goalKey, owner.principalId, owner.actorId, goal]);
      await sql.query(`INSERT INTO v2.plan_versions (scope_id,goal_id,plan_id,revision,digest,body,canonical_bytes)
        VALUES ($1,$2,$3,$4,$5,$6,$7)`, [...planKey, plan.revision, digest, plan, planBytes(plan)]);
      await sql.query('INSERT INTO v2.plan_tasks VALUES ($1,$2,$3,$4)', taskKey);
      await sql.query(`INSERT INTO v2.goal_heads (scope_id,goal_id,plan_id,revision,scope_epoch,sequence,
        workflow_key,workflow_lineage,workflow_sequence,workflow_token,workflow_phase,workflow_approval_requested)
        VALUES ($1,$2,$3,$4,$5,$4,$6,$7,$4,$8,'executing',true)`, [...planKey, authRevision, epoch, workflow, lineage, order.token]);
      const event = { version: 1, path: goalPath, kind: 'approval', sequence: authRevision, commandId: label, eventId: label,
        correlationId: label, scopeEpoch: epoch, occurredAt: early, reference: { evidenceId: label, revision: 1, digest } };
      await sql.query('INSERT INTO v2.inbox VALUES ($1,$2,$3,$3,$4,$5,$6,$7)',
        [...goalKey, label, owner.actorId, owner.principalId, canonicalDigest(event), event]);
      await sql.query('INSERT INTO v2.outbox VALUES ($1,$2,$3,$4,$4,$5)', [...goalKey, authRevision, label, event]);
      await sql.query('INSERT INTO v2.approvals VALUES ($1,$2,$3,NULL,$4,$4,$4,$5,$6,$7)',
        [...planKey, label, digest, authRevision, approval]);
      await sql.query('INSERT INTO v2.executions VALUES ($1,$2,$3,$4,$5,$6)', [...runKey, execution]);
      await sql.query('INSERT INTO v2.leases VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)',
        [...runKey, lease.worktreeId, lease.leaseId, lease.epoch, epoch, lease.state, lease.expiresAt, lease]);
      await appendUsage(sql, { version: 1, kind: 'reservation', recordId: label, recordedAt: early, invocation });
      await sql.query('INSERT INTO v2.action_intents VALUES ($1,$2,$3,$4,$5,$6,$7,$8)',
        [...runKey, intent.logicalActionId, invocation.invocationId, intent]);
    });
    await seedPlanCritique(admin, ownerContext, plan);
    const opened = await broker.run(workerContext, { purpose: 'command', action: 'read', order }, sql =>
      sql.query('UPDATE v2.goal_heads SET admission_open=true WHERE (scope_id,goal_id)=($1,$2)', goalKey));
    assert.equal(opened.rowCount, 1);

    const watermark = (await journal.head()).sequence;
    const effects = new Effects(broker, () => Promise.resolve({ budgetAuthorized: true, currentRisk: 'low',
      currentRepositoryRevision: expectedSha, grants: { ...grantAuthority([business, approvalGrant]),
        denyWatermark: watermark, replayedDenyWatermark: watermark } }),
      () => Promise.resolve({ effectiveConfigDigest: plan.effectiveConfigDigest, grantSnapshotDigest: plan.grantSnapshotDigest,
        budgetPolicyDigest: plan.budgetPolicyDigest, review: fixtureReviewFor(plan) }), policy,
      fixtureDispatchCheck({ goal: workflow, lineage, cursor: { sequence: order.sequence, token: order.token },
        phase: 'executing', reasoningQueue: isolation.queueId, wait: null, admission: false, reasoning: false,
        pausedFrom: null, fence: false, pending: null, wake: 0 }));
    let callbacks = 0;
    const [outcome] = await Promise.allSettled([effects.dispatch(workerContext, intent, attempt, boundArgs, () => {
      callbacks++;
      return Promise.resolve({ kind: 'response_lost' });
    })]);
    const { rows: [counts] } = await withConnection(admin, sql => sql.query(`SELECT count(*)::int AS reserved,
      count(started_at)::int AS started FROM v2.delivery_attempts
      WHERE (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id)=($1,$2,$3,$4,$5,$6,$7)`,
    [...runKey, intent.logicalActionId, attempt.deliveryAttemptId]));
    subtest.diagnostic(JSON.stringify({ ...counts, callbacks }));
    await assertPolicyDenial(admin, Promise.resolve().then(() => {
      if (outcome.status === 'rejected') throw outcome.reason;
      return outcome.value;
    }), code);
    assert.deepEqual(counts, { reserved: 0, started: 0 });
    assert.equal(callbacks, 0);
  });
}
