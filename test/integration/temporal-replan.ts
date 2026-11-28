import assert from 'node:assert/strict';
import type { TestContext } from 'node:test';
import type { Client, WorkflowHandle } from '@temporalio/client';
import { provenanceManifest } from '../../src/context/collection.ts';
import { planDigest } from '../../src/contracts/digests.ts';
import { ApprovalSchema } from '../../src/contracts/domain.ts';
import type { PlanVersion, ReplanDecision } from '../../src/contracts/domain.ts';
import type { Grant } from '../../src/contracts/expansion.ts';
import { Commands, goalKey, workflowKey } from '../../src/persistence/commands.ts';
import type { CommandAuthority } from '../../src/persistence/commands.ts';
import { genesis } from '../../src/persistence/journal.ts';
import { withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { pendingTriggers, requireReplanReconciliation } from '../../src/persistence/replan.ts';
import { critiqueEvidenceReader } from '../../src/planning/critique-ledger.ts';
import { gogoGoal } from '../../src/planning/review-ingress.ts';
import { GoalOrder } from '../../src/temporal/store.ts';
import { opaqueWorkflowId } from '../../src/temporal/wire.ts';
import { WAKE_SIGNAL } from '../../src/temporal/workflows/protocol.ts';
import type { Snapshot } from '../../src/temporal/workflows/protocol.ts';
import { gogo, grant, grantAuthority, ownerGrant, planAuthority, planningMetadata } from '../contracts/fixtures.ts';
import { fixtureReview, seedPlanCritique } from '../fixtures/critique.ts';
import { LegacyCommandsFixture, LegacyGoalIngressFixture, LegacyOwnerReviewFixture } from '../fixtures/legacy-ingress.ts';
import { sourceBytes, successorDraft, successorPlanning } from '../fixtures/plan-source.ts';
import { fixtureBroker, provision, storeGrant } from './pg-fixture.ts';
import { provisionPlanSources } from './plan-source.ts';
import { seedReasoningScope } from './reasoning-fixture.ts';
import { environmentId, fields, goalFor, namespace } from './temporal-fixture.ts';

type WaitFor = <T>(signal: AbortSignal, description: string, read: () => Promise<T | null>) => Promise<T>;

type StateAt = (run: WorkflowHandle, match: (state: Snapshot) => boolean, description: string) => Promise<Snapshot>;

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
  const { ownerContext, workerContext } = await seedReasoningScope(admin, scope, journal);
  const owner = ownerContext.principal.subject;
  const broker = fixtureBroker(app, journal);
  const keys = [...goalKey(path)];
  const base = planAuthority().plan;
  const replanGrant = { ...grant(owner, {
    version: 1, capabilityId: 'prepare-successor', action: 'apply_replan', purpose: 'planning', exportAllowed: false,
    resource: { scope, kind: 'plan', resourceId: parentPath.planId },
  }, 'replan-worker-material', scope), kind: 'direct' as const, expiresAt: '2999-01-01T00:00:00Z' };
  const decisionGrant = (plan: typeof parentPath, action: 'approve' | 'reject') => ({
    ...grant(owner, { ...ownerGrant.capability, action,
      resource: { ...plan, kind: 'approval', resourceId: plan.planId, taskId: null } },
    'replan-worker-' + plan.planId + '-' + action, scope), kind: 'direct' as const, expiresAt: '2999-01-01T00:00:00Z',
  });
  const rejectGrant = decisionGrant(parentPath, 'reject');
  const approveGrant = decisionGrant(successorPath, 'approve');
  await provision(admin, async sql => {
    for (const entry of [replanGrant, rejectGrant, approveGrant]) await storeGrant(sql, entry, ownerContext);
  });
  const permissions = (entry: Grant) => ({
    grants: { ...grantAuthority([entry]), denyWatermark: 0, replayedDenyWatermark: 0 },
    authorization: { capability: entry.capability, grant: {
      grantId: entry.grantId, revision: entry.revision, revokeEpoch: entry.revokeEpoch,
    } },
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
  // Use the lifecycle lane's fixture policy adapters around the real ingress, Commands and Owner review handlers.
  const commands = new LegacyCommandsFixture(broker, authority);
  const ingress = new LegacyGoalIngressFixture(broker, commands, client, environmentId);
  const reviews = new LegacyOwnerReviewFixture(broker, ingress);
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
      const created = await ingress.submit(ownerContext, { ...fields(path, 'create', 0), kind: 'create_goal', goal: goalFor(path) });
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
      const draftA = { ...base, path: parentPath, revision: created.event.sequence + 1, tasks, evidence: [input.ref] };
      const planA: PlanVersion = { ...draftA, planning: { ...planningMetadata(draftA, environmentId), provenance } };
      const hashA = planDigest(planA);
      await seedCritique(planA);
      const published = await ingress.submit(ownerContext, { ...fields(path, 'publish-a', created.event.sequence),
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
      const prepare = new Commands(broker, sources.artifactAccess.policy, authority);
      const planB = await prepare.prepareReplan(ownerContext, apply, { draft: successorDraft(input.ref), refs: [input], signal: t.signal });
      const hashB = planDigest(planB);
      assert.deepEqual(planB.path, successorPath);
      assert.deepEqual(planB.planning.parent, { planId: parentPath.planId, revision: planA.revision, digest: hashA });
      assert.deepEqual(planB.planning.provenance, provenance);
      assert.equal(planB.scopeEpoch, planA.scopeEpoch + 1);
      await seedCritique(planB);
      const applied = await ingress.submit(ownerContext, { ...apply, replacement: planB });
      assert.equal(applied.delivery, 'sent');
      await stateAt(run, state => state.cursor.sequence === applied.event.sequence, 'apply B');
      const head = await readHead();
      assert.equal(head?.plan_id, successorPath.planId);
      assert.equal(Number(head?.scope_epoch), planB.scopeEpoch);
      await assertClosed();

      const reviewB = await reviews.open(ownerContext, path);
      assert.notEqual(reviewB.reviewId, reviewA.reviewId);
      assert.equal(reviewB.confirmationDigest, hashB);
      await assert.rejects(() => signed('approve', reviewB.reviewId, hashA), /owner_review_binding_mismatch/);
      assert.deepEqual(await approvals(), [rejection]);
      await assertClosed();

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
      assert.ok(workerCritiqueReads > 0, 'service worker reread critique evidence');
      assert.equal(workerReconciliations, 1);

      const fetchHistory = () => client.connection.withDeadline(Date.now() + 5_000, () => run.fetchHistory());
      const eventCount = (await fetchHistory()).events?.length ?? 0;
      await run.signal(WAKE_SIGNAL, approved.sequence);
      const replay = await waitFor(t.signal, 'Workflow Task after duplicate approval wake', async () => {
        const history = await fetchHistory();
        const events = history.events ?? [];
        const wake = events.slice(eventCount).find(event => event.workflowExecutionSignaledEventAttributes?.signalName === WAKE_SIGNAL);
        return wake && events.some(event => event.workflowTaskCompletedEventAttributes
          && Number(event.workflowTaskCompletedEventAttributes.startedEventId) > Number(wake.eventId)) ? history : null;
      });
      assert.deepEqual(await admitted(), expectedAdmission);
      assert.equal((await readHead())?.admission_open, true);
      await Worker.runReplayHistory({ workflowsPath }, replay);
      await run.terminate();
    });
  } finally { await connection.close(); }
}
