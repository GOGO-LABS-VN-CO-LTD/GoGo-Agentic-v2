import { emptyGoalIntake } from '../fixtures/goal-artifacts.ts';
import assert from 'node:assert/strict';
import type { TestContext } from 'node:test';
import { defaultPayloadConverter } from '@temporalio/common';
import type { Client, WorkflowHandle } from '@temporalio/client';
import { provenanceManifest } from '../../src/context/collection.ts';
import { planDigest } from '../../src/contracts/digests.ts';
import { ApprovalSchema } from '../../src/contracts/domain.ts';
import type { PlanVersion, ReplanDecision } from '../../src/contracts/domain.ts';
import type { Grant, Resource } from '../../src/contracts/expansion.ts';
import type { OperationId } from '../../src/contracts/policy.ts';
import { Commands, goalKey, workflowKey } from '../../src/persistence/commands.ts';
import type { CommandAuthority } from '../../src/persistence/commands.ts';
import { goalResource } from '../../src/persistence/ingress-policy.ts';
import type { IngressPolicy } from '../../src/persistence/ingress-policy.ts';
import { genesis } from '../../src/persistence/journal.ts';
import { PolicyGate, PrincipalBroker } from '../../src/persistence/policy.ts';
import { withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { pendingTriggers, requireReplanReconciliation } from '../../src/persistence/replan.ts';
import { critiqueEvidenceReader } from '../../src/planning/critique-ledger.ts';
import { gogoGoal, OwnerReview } from '../../src/planning/review-ingress.ts';
import { GoalIngress } from '../../src/temporal/ingress.ts';
import { GoalOrder } from '../../src/temporal/store.ts';
import { opaqueWorkflowId } from '../../src/temporal/wire.ts';
import { WAKE_SIGNAL } from '../../src/temporal/workflows/protocol.ts';
import type { Snapshot } from '../../src/temporal/workflows/protocol.ts';
import { gogo, grant, grantAuthority, ownerGrant, planAuthority, planningMetadata } from '../contracts/fixtures.ts';
import { fixtureReview, seedPlanCritique } from '../fixtures/critique.ts';
import { sourceBytes, successorDraft, successorPlanning } from '../fixtures/plan-source.ts';
import { assertPolicyDenial, fixtureDeployment, provision, storeGrant } from './pg-fixture.ts';
import { provisionPlanSources } from './plan-source.ts';
import { seedReasoningScope } from './reasoning-fixture.ts';
import { fields, goalFor, namespace } from './temporal-fixture.ts';

type WaitFor = <T>(signal: AbortSignal, description: string, read: () => Promise<T | null>) => Promise<T>;

type StateAt = (run: WorkflowHandle, match: (state: Snapshot) => boolean, description: string) => Promise<Snapshot>;

type HistoryEvents = NonNullable<Awaited<ReturnType<WorkflowHandle['fetchHistory']>>['events']>;

export function processedDuplicateWake(events: HistoryEvents): boolean {
  const wake = events.findIndex(event => event.workflowExecutionSignaledEventAttributes?.signalName === WAKE_SIGNAL);
  if (wake < 0) return false;
  const polls = new Set<number>();
  let idleEventId = Infinity;
  for (const event of events.slice(wake + 1)) {
    if (event.activityTaskScheduledEventAttributes?.activityType?.name === 'poll') polls.add(Number(event.eventId));
    const completion = event.activityTaskCompletedEventAttributes;
    if (completion && polls.has(Number(completion.scheduledEventId))) {
      const payload = completion.result?.payloads?.[0];
      if (payload && defaultPayloadConverter.fromPayload<{ kind: string }>(payload).kind === 'idle') {
        idleEventId = Number(event.eventId);
      }
    }
    if (Number(event.workflowTaskCompletedEventAttributes?.startedEventId) > idleEventId) return true;
  }
  return false;
}

export async function replanWorkerCase(t: TestContext, admin: ConnectionPool, app: ConnectionPool, client: Client, address: string,
  stateAt: StateAt, waitFor: WaitFor) {
  const [{ NativeConnection, Worker }, { createGoalWorker, workflowsPath }] = await Promise.all([
    import('@temporalio/worker'), import('../../src/temporal/worker.ts'),
  ]);
  const scope = { ...gogo, productId: 'replan-worker' };
  const path = { scope, goalId: 'owner-replan' };
  const parentPath = { ...path, planId: 'plan-a' };
  const successorPath = { ...path, planId: 'plan-b' };
  const journal = { head: () => Promise.resolve(genesis) };
  const { environmentId } = fixtureDeployment;
  const { ownerContext, workerContext } = await seedReasoningScope(admin, scope, journal);
  const owner = ownerContext.principal.subject;
  const service = workerContext.principal.subject;
  const principals = new PrincipalBroker(app, journal, fixtureDeployment, () => assert.fail('verified fixture context'));
  const broker = principals.transactions;
  const keys = [...goalKey(path)];
  const base = planAuthority().plan;
  const planResource = { scope, kind: 'plan', resourceId: parentPath.planId } as const;
  const approvalResource = (plan: typeof parentPath) => ({ ...plan, kind: 'approval', resourceId: plan.planId, taskId: null } as const);
  const directGrant = (context: typeof ownerContext, operation: OperationId, action: string, purpose: string, resource: Resource) => {
    const grantId = `${operation}/${resource.resourceId}`;
    return { ...grant(context.principal.subject, { version: 1, capabilityId: grantId, action, purpose, resource,
      exportAllowed: false }, grantId, scope), kind: 'direct' as const, expiresAt: '2999-01-01T00:00:00Z' };
  };
  const publishGrant = directGrant(workerContext, 'plan.publish', 'publish', 'planning', planResource);
  const replanGrant = directGrant(workerContext, 'replan.apply', 'apply_replan', 'planning', planResource);
  const callerGrants = [
    directGrant(ownerContext, 'goal.create', 'create', 'planning', goalResource(path)),
    directGrant(ownerContext, 'goal.read', 'read', 'owner-review', goalResource(path)),
    publishGrant, replanGrant,
    ...[parentPath, successorPath].flatMap(plan => [
      directGrant(ownerContext, 'owner_review.open', 'open', 'owner-review', approvalResource(plan)),
      directGrant(ownerContext, 'owner_review.respond', 'respond', 'owner-review', approvalResource(plan)),
    ]),
  ];
  const decisionGrant = (plan: typeof parentPath, action: 'approve' | 'reject') => ({
    ...grant(owner, { ...ownerGrant.capability, action, resource: approvalResource(plan) },
    'replan-worker-' + plan.planId + '-' + action, scope), kind: 'direct' as const, expiresAt: '2999-01-01T00:00:00Z',
  });
  const rejectGrant = decisionGrant(parentPath, 'reject');
  const approveGrant = decisionGrant(successorPath, 'approve');
  await provision(admin, async sql => {
    await sql.query(`UPDATE v2.memberships SET purposes=purposes || ARRAY['planning','owner-review']::v2.id[] WHERE scope_id=$1`, [keys[0]]);
    for (const entry of [...callerGrants, rejectGrant, approveGrant]) await storeGrant(sql, entry, ownerContext);
  });
  const grantReference = ({ grantId, revision, revokeEpoch }: Grant) => ({ grantId, revision, revokeEpoch });
  const policy: IngressPolicy = {
    gate: new PolicyGate(principals),
    grant: (_context, { operation, resource }) => {
      const entry = callerGrants.find(candidate => candidate.grantId === `${operation}/${resource.resourceId}`);
      return Promise.resolve(entry && grantReference(entry));
    },
  };
  const permissions = (entry: Grant) => ({
    grants: { ...grantAuthority([entry]), denyWatermark: 0, replayedDenyWatermark: 0 },
    authorization: { capability: entry.capability, grant: grantReference(entry) },
  });

  let decision: ReplanDecision | undefined;
  let sources: Awaited<ReturnType<typeof provisionPlanSources>> | undefined;
  let workerCritiqueReads = 0;
  let workerReconciliations = 0;
  const authority: CommandAuthority = {
    resolvePlanDigests: (_context, plan) => {
      const review = fixtureReview(plan);
      return Promise.resolve({
        effectiveConfigDigest: base.effectiveConfigDigest, grantSnapshotDigest: base.grantSnapshotDigest,
        budgetPolicyDigest: base.budgetPolicyDigest, ...(review && { review }),
      });
    },
    resolveDecision: () => assert.fail('expected Owner review'),
    authorizeReviewDecision: (_context, callback) => {
      const entry = callback.action === 'reject' ? rejectGrant : approveGrant;
      return Promise.resolve(permissions(entry));
    },
    authorizeAdmission: () => Promise.resolve(approveGrant),
    reviewExecution: () => Promise.resolve('eligible'),
    reconcileAdmission: async context => {
      assert.equal(context, workerContext);
      await withConnection(admin, sql => requireReplanReconciliation(sql, path));
      workerReconciliations++;
      return true;
    },
    resolveReplan: (_context, id, live) => {
      assert.ok(decision);
      assert.equal(id, decision.decisionId);
      return Promise.resolve({ version: 1, live, trustedDecision: decision, findings: [], priorApproval: null,
        provenEquivalent: [], ...permissions(replanGrant) });
    },
    resolveSuccessor: (_context, live, id) => {
      assert.deepEqual(live.plan.path, parentPath);
      assert.equal(id, successorPath.planId);
      assert.ok(sources);
      return Promise.resolve({ planning: successorPlanning(), artifactAccess: sources.artifactAccess, decrypt: sources.decrypt });
    },
    validateReplanEvidence: async (context, candidate) => {
      assert.ok(sources);
      const verified = await sources.collector.use(context, path, sources.refs, 'citation', t.signal, provenanceManifest);
      assert.deepEqual(candidate.planning.provenance, verified);
    },
  };
  const commands = new Commands(broker, policy, emptyGoalIntake, authority);
  const ingress = new GoalIngress(broker, commands, client, environmentId, policy);
  const reviews = new OwnerReview(broker, ingress, policy);
  const run = client.workflow.getHandle(opaqueWorkflowId(workflowKey(environmentId, path)));
  const readHead = () => withConnection(admin, async sql => {
    const { rows: [head] } = await sql.query(`SELECT plan_id,scope_epoch,admission_open,workflow_sequence,workflow_phase
      FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2)`, keys);
    return head;
  });
  const approvals = () => withConnection(admin, async sql => {
    const { rows } = await sql.query('SELECT body FROM v2.approvals WHERE (scope_id,goal_id)=($1,$2) ORDER BY decision_sequence', keys);
    return rows.map(row => ApprovalSchema.parse(row.body));
  });
  const admitted = () => withConnection(admin, async sql => {
    const { rows } = await sql.query(`SELECT workflow_control FROM v2.outbox
      WHERE (scope_id,goal_id)=($1,$2) AND workflow_control->>'kind'='admitted'`, keys);
    return rows.map(row => row.workflow_control);
  });
  const assertClosed = async () => {
    assert.equal((await readHead())?.admission_open, false);
    assert.deepEqual(await admitted(), []);
  };
  const signed = async (action: 'approve' | 'reject', reviewId: string, digest: string) => {
    const result = await gogoGoal(reviews, ownerContext, [action, path.goalId, reviewId, digest]);
    assert.ok('event' in result);
    assert.equal(result.delivery, 'sent');
    return result.event;
  };

  const connection = await NativeConnection.connect({ address });
  try {
    const order = new GoalOrder(broker, workerContext, scope, commands);
    const worker = await createGoalWorker({ connection, namespace, environmentId, scope, order,
      buildId: 'replan-worker', notifyWorkflow: () => Promise.resolve() });
    await worker.runUntil(async () => {
      const created = await ingress.submit(ownerContext, { ...fields(path, 'create', 0), kind: 'create_goal',
        goal: { ...goalFor(path), environmentId } });
      assert.equal(created.delivery, 'sent');
      sources = await provisionPlanSources(admin, app, journal, ownerContext,
        [{ path, evidenceId: 'export-source', bytes: sourceBytes }], workerContext);
      const [input] = sources.refs;
      assert.ok(input);
      const provenance = await sources.collector.use(ownerContext, path, [input], 'citation', t.signal, provenanceManifest);
      const readEvidence = critiqueEvidenceReader(sources.collector);
      const seedCritique = async (plan: PlanVersion) => {
        await seedPlanCritique(admin, ownerContext, plan);
        const review = fixtureReview(plan.path);
        assert.ok(review);
        review.readEvidence = async (...args) => {
          const observed = await readEvidence(...args);
          if (args[0] === workerContext && plan.path.planId === successorPath.planId) workerCritiqueReads++;
          return observed;
        };
      };
      const tasks = base.tasks.map(task => ({ ...task, path: { ...parentPath, taskId: task.path.taskId },
        allowedActions: [], evidence: [input.ref] }));
      const draftA = { ...base, path: parentPath, requestedBy: service, revision: created.event.sequence + 1, tasks, evidence: [input.ref] };
      const planA: PlanVersion = { ...draftA, planning: { ...planningMetadata(draftA, environmentId), provenance } };
      const hashA = planDigest(planA);
      await seedCritique(planA);
      const published = await ingress.submit(workerContext, { ...fields(path, 'publish-a', created.event.sequence),
        kind: 'publish_plan', plan: planA });
      assert.equal(published.delivery, 'sent');
      await stateAt(run, state => state.cursor.sequence === published.event.sequence, 'publish A');
      const reviewA = await reviews.open(ownerContext, path);
      const rejected = await signed('reject', reviewA.reviewId, hashA);
      const replan = await stateAt(run, state => state.cursor.sequence === rejected.sequence, 'reject A');
      t.diagnostic(`reject A workflowSequence=${replan.cursor.sequence} phase=${replan.phase} head=${JSON.stringify(await readHead())}`);
      assert.equal(replan.phase, 'replanning');
      const [rejection, ...unexpected] = await approvals();
      assert.deepEqual(unexpected, []);
      assert.ok(rejection);
      assert.equal(rejection.decision, 'reject');
      assert.equal(rejection.planDigest, hashA);
      assert.equal(rejection.approvalId, rejected.reference.evidenceId);
      await assertClosed();

      const [trigger] = await withConnection(admin, sql => pendingTriggers(sql, parentPath));
      assert.equal(trigger?.kind, 'rejected_approval');
      assert.equal(trigger.source.evidenceId, rejection.approvalId);
      assert.equal(trigger.planDigest, hashA);
      decision = { version: 1, decisionId: 'material-successor', path: parentPath, beforeDigest: hashA,
        expectedRevision: rejected.sequence, scopeEpoch: planA.scopeEpoch, affectedTaskIds: [],
        evidence: [trigger.source], previousApprovalId: rejection.approvalId, findingIds: [],
        impact: 'material', reason: 'dod', replacementPlanId: successorPath.planId };
      const apply = { ...fields(path, 'apply-b', rejected.sequence), kind: 'apply_replan', decision, replacement: null };
      const planB = await commands.prepareReplan(workerContext, apply, { draft: successorDraft(input.ref), refs: [input], signal: t.signal });
      const hashB = planDigest(planB);
      assert.deepEqual(planB.path, successorPath);
      assert.deepEqual(planB.planning.parent, { planId: parentPath.planId, revision: planA.revision, digest: hashA });
      assert.deepEqual(planB.planning.provenance, provenance);
      assert.equal(planB.scopeEpoch, planA.scopeEpoch + 1);
      await seedCritique(planB);
      const applied = await ingress.submit(workerContext, { ...apply, replacement: planB });
      assert.equal(applied.delivery, 'sent');
      await stateAt(run, state => state.cursor.sequence === applied.event.sequence, 'apply B');
      const head = await readHead();
      assert.equal(head?.plan_id, successorPath.planId);
      assert.equal(Number(head?.scope_epoch), planB.scopeEpoch);
      await assertClosed();

      const reviewB = await reviews.open(ownerContext, path);
      assert.notEqual(reviewB.reviewId, reviewA.reviewId);
      assert.equal(reviewB.confirmationDigest, hashB);
      await assertPolicyDenial(admin, signed('approve', reviewB.reviewId, hashA), 'policy_sql_recheck_denied');
      assert.deepEqual(await approvals(), [rejection]);
      await assertClosed();

      const critiqueReadsBeforeApproval = workerCritiqueReads;
      const approved = await signed('approve', reviewB.reviewId, hashB);
      const [, approval, ...extra] = await approvals();
      assert.deepEqual(extra, []);
      assert.ok(approval);
      assert.equal(approval.decision, 'approve');
      assert.equal(approval.approvalId, approved.reference.evidenceId);
      assert.deepEqual(approval.owner, owner);
      assert.deepEqual(approval.path, planB.path);
      assert.equal(approval.planRevision, planB.revision);
      assert.equal(approval.planDigest, hashB);
      assert.equal(approval.scopeEpoch, planB.scopeEpoch);

      let last: Snapshot | undefined;
      const expectedAdmission = [{ kind: 'admitted', approvalId: approval.approvalId }];
      try {
        await stateAt(run, state => {
          last = state;
          return state.cursor.sequence >= approved.sequence && !state.admission;
        }, 'worker admission after approval B');
        assert.deepEqual(await admitted(), expectedAdmission);
        assert.equal(last?.phase, 'executing');
        assert.equal((await readHead())?.admission_open, true);
      } finally {
        t.diagnostic(`approve B sequence=${approved.sequence} workflowSequence=${last?.cursor.sequence} phase=${last?.phase}`
          + ` approvalId=${approval.approvalId} admitted=${(await admitted()).length} head=${JSON.stringify(await readHead())}`);
      }
      assert.ok(workerCritiqueReads > critiqueReadsBeforeApproval, 'service worker reread critique evidence during admission');
      assert.ok(workerReconciliations > 0, 'service worker reconciled before admission');
      const { rows: receipts } = await withConnection(admin, sql => sql.query(`SELECT operation, principal_id, channel, role, grant_id
        FROM v2.policy_decisions WHERE (scope_id,goal_id)=($1,$2) AND outcome='allow'
          AND operation IN ('plan.publish','replan.apply','plan.admit') ORDER BY operation`, keys));
      assert.deepEqual(receipts, [
        { operation: 'plan.admit', principal_id: service.principalId, channel: 'worker', role: 'service', grant_id: null },
        { operation: 'plan.publish', principal_id: service.principalId, channel: 'worker', role: 'service', grant_id: publishGrant.grantId },
        { operation: 'replan.apply', principal_id: service.principalId, channel: 'worker', role: 'service', grant_id: replanGrant.grantId },
      ]);

      const fetchHistory = () => client.connection.withDeadline(Date.now() + 5_000, () => run.fetchHistory());
      const eventCount = (await fetchHistory()).events?.length ?? 0;
      await run.signal(WAKE_SIGNAL, approved.sequence);
      const replay = await waitFor(t.signal, 'Workflow Task consuming idle poll after duplicate approval wake', async () => {
        const history = await fetchHistory();
        const events = history.events ?? [];
        return processedDuplicateWake(events.slice(eventCount)) ? history : null;
      });
      const extraAdmissions = (replay.events ?? []).slice(eventCount).flatMap(event => {
        const activity = event.activityTaskScheduledEventAttributes?.activityType?.name;
        return activity === 'admit' || activity === 'recoveryAdmit' ? [activity] : [];
      });
      assert.deepEqual(extraAdmissions, [], 'duplicate wake scheduled ordered admission');
      assert.deepEqual(await admitted(), expectedAdmission);
      assert.equal((await readHead())?.admission_open, true);
      await Worker.runReplayHistory({ workflowsPath }, replay);
      await run.terminate();
    });
  } finally { await connection.close(); }
}
