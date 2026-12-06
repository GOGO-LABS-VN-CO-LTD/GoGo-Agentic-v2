import { emptyGoalIntake } from '../fixtures/goal-artifacts.ts';
import assert from 'node:assert/strict';
import type { TestContext } from 'node:test';
import { execFileSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { copyFile, mkdtemp, rm, symlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { defaultPayloadConverter } from '@temporalio/common';
import { Client } from '@temporalio/client';
import type { WorkflowHandle } from '@temporalio/client';
import { provenanceManifest } from '../../src/context/collection.ts';
import { canonicalDigest, canonicalize, planDigest } from '../../src/contracts/digests.ts';
import { ApprovalSchema } from '../../src/contracts/domain.ts';
import type { PlanVersion, ReplanDecision } from '../../src/contracts/domain.ts';
import { GrantSchema } from '../../src/contracts/expansion.ts';
import type { Grant, Resource } from '../../src/contracts/expansion.ts';
import type { EvidenceRef, GoalPath } from '../../src/contracts/scope.ts';
import type { OperationId } from '../../src/contracts/policy.ts';
import type { OwnerControl } from '../../src/contracts/lifecycle.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import { Commands, databaseTime, goalKey, workflowKey } from '../../src/persistence/commands.ts';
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
import { REASONING_RECONCILIATION_REQUIRED, WAKE_SIGNAL } from '../../src/temporal/workflows/protocol.ts';
import type { Snapshot } from '../../src/temporal/workflows/protocol.ts';
import * as ciShards from '../../tools/ci-shards.ts';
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
type PlanSources = Awaited<ReturnType<typeof provisionPlanSources>>;
type Abandon = Extract<OwnerControl, { kind: 'abandon' }>;
type Scenario = 'replan-worker' | 'pending-admission' | 'expired-authorization' | 'expiry-cancel-race'
  | 'terminal-completion' | 'readback-abandon' | 'baseline-history';

function callerGrantId(operation: string, resource: Resource, purpose: string) {
  return `${operation}/${resource.resourceId}/${purpose}`;
}

function directGrant(subject: TenantContext['principal']['subject'], operation: OperationId, action: string,
  purpose: string, resource: Resource) {
  const grantId = callerGrantId(operation, resource, purpose);
  return { ...grant(subject, { version: 1, capabilityId: grantId, action, purpose, resource,
    exportAllowed: false }, grantId, resource.scope), kind: 'direct' as const, expiresAt: '2999-01-01T00:00:00Z' };
}

export function goalReadGrants(owner: TenantContext['principal']['subject'], path: GoalPath) {
  return ['owner-review', 'planning'].map(purpose => directGrant(owner, 'goal.read', 'read', purpose, goalResource(path)));
}

export function findCallerGrant(grants: readonly Grant[], operation: string, resource: Resource, purpose: string) {
  return grants.find(candidate => candidate.grantId === callerGrantId(operation, resource, purpose));
}

export function terminalFailureDecision(path: GoalPath, owner: TenantContext['principal']['subject'], incidentId: string,
  disposition: EvidenceRef) {
  return { kind: 'terminal_failure', path, owner, incidentId, disposition };
}

export function verifyTerminalFailure(context: TenantContext, path: GoalPath, incidentId: string, control: Abandon,
  sources: PlanSources, signal: AbortSignal) {
  const brain = sources.refs[0]?.brain ?? assert.fail('missing Goal evidence registry');
  if (control.reason.evidenceId === control.evidence.evidenceId) return Promise.resolve(false);
  const refs = [control.reason, control.evidence].map(ref => ({ scope: path.scope, brain, ref }));
  return sources.collector.use(context, path, refs, 'citation', signal, ([reason, disposition]) => Boolean(reason && disposition
    && Buffer.from(reason.bytes).toString() === canonicalize(1, terminalFailureDecision(path, context.principal.subject, incidentId, control.evidence))
    && Buffer.from(disposition.bytes).toString() === canonicalize(1, { kind: 'no_effects_applied', path })));
}

async function replayBaseline(t: TestContext, admin: ConnectionPool, app: ConnectionPool, client: Client, address: string,
  stateAt: StateAt, waitFor: WaitFor) {
  const baselineSha = ciShards.temporalLifecycleReplayBase;
  const history = await (async () => {
    const directory = await mkdtemp(join(tmpdir(), 'lc-t2-baseline-'));
    try {
      const archive = join(directory, 'base.tar');
      execFileSync('git', ['--no-replace-objects', 'archive', '--output', archive, baselineSha]);
      execFileSync('tar', ['-xf', archive, '-C', directory]);
      await symlink(fileURLToPath(new URL('../../node_modules', import.meta.url)), join(directory, 'node_modules'), 'dir');
      // Use the same caller and test scenario against the original runtime.
      const fixture = join(directory, 'test/integration/temporal-replan.ts');
      await copyFile(fileURLToPath(import.meta.url), fixture);
      const baseline = await import(pathToFileURL(fixture).href) as { replanWorkerCase: typeof replanWorkerCase };
      const recorded = await baseline.replanWorkerCase(t, admin, app, client, address, stateAt, waitFor, 'baseline-history');
      assert.ok(recorded, 'missing history from ' + baselineSha);
      return recorded;
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  })();
  const committed = (history.events ?? []).flatMap(event => {
    const activity = event.activityTaskScheduledEventAttributes;
    const payload = activity?.activityType?.name === 'commit' && activity.input?.payloads?.[0];
    return payload ? [defaultPayloadConverter.fromPayload<{ pending: { control: { kind: string } } }>(payload)
      .pending.control.kind] : [];
  });
  assert.deepEqual(committed.filter(kind => kind !== 'other'), ['create', 'plan', 'approve', 'stop', 'resume']);
  const { Worker } = await import('@temporalio/worker');
  const { workflowsPath } = await import('../../src/temporal/worker.ts');
  await Worker.runReplayHistory({ workflowsPath }, history);
  t.diagnostic('Replayed approve → stop → resume history from ' + baselineSha);
}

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
  stateAt: StateAt, waitFor: WaitFor, scenario: Scenario = 'replan-worker'): Promise<Awaited<ReturnType<WorkflowHandle['fetchHistory']>> | undefined> {
  const [{ bundleWorkflowCode, NativeConnection, Worker }, { goalWorkerOptions, workflowsPath }] = await Promise.all([
    import('@temporalio/worker'), import('../../src/temporal/worker.ts'),
  ]);
  const captureBaseline = scenario === 'baseline-history';
  if (scenario === 'pending-admission') await replayBaseline(t, admin, app, client, address, stateAt, waitFor);
  const pauseBeforeAdmission = scenario === 'pending-admission' || captureBaseline;
  const cancelAtExpiry = scenario === 'expiry-cancel-race';
  const expireBeforeAdmission = scenario === 'expired-authorization' || cancelAtExpiry;
  const abandonReadback = scenario === 'readback-abandon';
  const lifecycle = scenario !== 'replan-worker';
  const scope = { ...gogo, productId: scenario };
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
  const publishGrant = directGrant(service, 'plan.publish', 'publish', 'planning', planResource);
  const replanGrant = directGrant(service, 'replan.apply', 'apply_replan', 'planning', planResource);
  const callerGrants = [
    directGrant(owner, 'goal.create', 'create', 'planning', goalResource(path)),
    ...goalReadGrants(owner, path),
    publishGrant, replanGrant,
    ...(lifecycle ? [directGrant(owner, 'goal.control.owner', 'control', 'execution', goalResource(path))] : []),
    ...[parentPath, successorPath].flatMap(plan => [
      directGrant(owner, 'owner_review.open', 'open', 'owner-review', approvalResource(plan)),
      directGrant(owner, 'owner_review.respond', 'respond', 'owner-review', approvalResource(plan)),
    ]),
  ];
  const decisionGrant = (plan: typeof parentPath, action: 'approve' | 'reject') => ({
    ...grant(owner, { ...ownerGrant.capability, action, resource: approvalResource(plan) },
    'replan-worker-' + plan.planId + '-' + action, scope), kind: 'direct' as const, expiresAt: '2999-01-01T00:00:00Z',
  });
  const rejectGrant = decisionGrant(parentPath, 'reject');
  let approveGrant = decisionGrant(lifecycle ? parentPath : successorPath, 'approve');
  await provision(admin, async sql => {
    await sql.query(`UPDATE v2.memberships SET purposes=purposes || ARRAY['planning','owner-review']::v2.id[] WHERE scope_id=$1`, [keys[0]]);
    const decisionGrants = expireBeforeAdmission ? [rejectGrant] : [rejectGrant, approveGrant];
    for (const entry of [...callerGrants, ...decisionGrants]) await storeGrant(sql, entry, ownerContext);
  });
  const grantReference = ({ grantId, revision, revokeEpoch }: Grant) => ({ grantId, revision, revokeEpoch });
  const policy: IngressPolicy = {
    gate: new PolicyGate(principals),
    grant: (_context, { operation, resource, purpose }) => {
      const entry = findCallerGrant(callerGrants, operation, resource, purpose);
      return Promise.resolve(entry && grantReference(entry));
    },
  };
  const permissions = (entry: Grant) => ({
    grants: { ...grantAuthority([entry]), denyWatermark: 0, replayedDenyWatermark: 0 },
    authorization: { capability: entry.capability, grant: grantReference(entry) },
  });
  const storedGrant = (id: string) => withConnection(admin, async sql => {
    const { rows } = await sql.query(`SELECT g.body FROM v2.grants g JOIN v2.grant_epochs e
      USING (scope_id,grant_id,revision,revoke_epoch,policy_version) WHERE (g.scope_id,g.grant_id)=($1,$2)`, [keys[0], id]);
    return GrantSchema.parse(rows[0]?.body);
  });

  let decision: ReplanDecision | undefined;
  let sources: PlanSources | undefined;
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
    authorizeReviewDecision: async (_context, callback) => {
      const entry = callback.action === 'reject' ? rejectGrant : approveGrant;
      return permissions(await storedGrant(entry.grantId));
    },
    authorizeAdmission: async (_context, approvalId, live) => {
      const approval = (await approvals()).find(entry => entry.approvalId === approvalId);
      assert.ok(approval && approval.decision === 'approve' && approval.planDigest === planDigest(live.plan));
      const grant = await storedGrant(approval.authorization.grantId);
      assert.deepEqual(grantReference(grant), approval.authorization);
      return grant;
    },
    ...(lifecycle && { async reconcileLifecycle(context, target, control) {
      if (!sources || canonicalDigest(target) !== canonicalDigest(path)) return false;
      if (control.kind === 'abandon') {
        const head = await readHead();
        if (typeof head?.recovery_readback !== 'string'
            || !await verifyTerminalFailure(context, target, head.recovery_readback, control, sources, t.signal)) return false;
      } else if (canonicalDigest(control.evidence) !== canonicalDigest(sources.refs[0]?.ref)) return false;
      await withConnection(admin, sql => requireReplanReconciliation(sql, target));
      return true;
    } }),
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
    const { rows: [head] } = await sql.query(`SELECT plan_id,scope_epoch,admission_open,workflow_sequence,workflow_phase,
      recovery_readback,workflow_resume_sequence,workflow_fenced,workflow_block,sequence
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
    let baselineHistory: Awaited<ReturnType<WorkflowHandle['fetchHistory']>> | undefined;
    const order = new GoalOrder(broker, workerContext, scope, commands);
    let admissionReached = false;
    let releaseAdmission = () => {};
    const admissionGate = new Promise<void>(resolve => { releaseAdmission = resolve; });
    if (pauseBeforeAdmission || expireBeforeAdmission) {
      const admit = order.recoveryAdmit.bind(order);
      order.recoveryAdmit = async anchor => {
        admissionReached = true;
        await admissionGate;
        return admit(anchor);
      };
    }
    let expiryHoldReached = false;
    let releaseHold = () => {};
    const holdGate = new Promise<void>(resolve => { releaseHold = resolve; });
    if (cancelAtExpiry) {
      const hold = order.holdRecovery.bind(order);
      order.holdRecovery = async (ref, incident) => {
        if (incident.reason === 'GOAL_AUTHORIZATION_EXPIRED') {
          expiryHoldReached = true;
          await holdGate;
        }
        return hold(ref, incident);
      };
    }
    const config = { connection, namespace, environmentId, scope, order, buildId: 'replan-worker',
      notifyWorkflow: () => Promise.resolve() };
    const options = goalWorkerOptions(config);
    const workflowBundle = expireBeforeAdmission && !cancelAtExpiry ? await bundleWorkflowCode({ workflowsPath,
      workflowInterceptorModules: [fileURLToPath(new URL('../temporal/force-rollover.ts', import.meta.url))] }) : undefined;
    if (workflowBundle) delete options.workflowsPath;
    const workerOptions = { ...options, ...(workflowBundle && { workflowBundle }) };
    const worker = await Worker.create(workerOptions);
    const afterRestart = async (verify: () => Promise<void>) => {
      worker.shutdown();
      await waitFor(t.signal, 'first control worker stops', () => Promise.resolve(worker.getState() === 'STOPPED' || null));
      const replacement = await Worker.create({ ...workerOptions, buildId: 'replan-worker-restarted' });
      await replacement.runUntil(verify);
    };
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
      if (expireBeforeAdmission) {
        await provision(admin, async sql => {
          const now = Date.parse(await databaseTime(sql));
          approveGrant = { ...approveGrant, expiresAt: new Date(now + 10_000).toISOString() };
          await storeGrant(sql, approveGrant, ownerContext);
        });
        const approved = await signed('approve', reviewA.reviewId, hashA);
        try {
          await waitFor(t.signal, 'PG clock passes the granted expiry', () => withConnection(admin, async sql =>
            Date.parse(await databaseTime(sql)) >= Date.parse(approveGrant.expiresAt) || null));
        } finally {
          releaseAdmission();
        }
        if (cancelAtExpiry) {
          let cancelled;
          try {
            await waitFor(t.signal, 'hold reached after PG confirms expiry', () => Promise.resolve(expiryHoldReached || null));
            cancelled = await ingress.submit(ownerContext, { ...fields(path, 'cancel-before-hold', approved.sequence),
              kind: 'goal_control', control: { kind: 'cancel', confirmed: true, reason: input.ref } });
            assert.equal(cancelled.delivery, 'sent');
            await assertClosed();
          } finally {
            releaseHold();
          }
          await stateAt(run, state => state.phase === 'cancelling' && state.cursor.sequence === cancelled.event.sequence,
            'project the committed cancel without an expiry disposition');
          const head = await readHead();
          assert.equal(head?.workflow_fenced, false);
          assert.equal(head?.workflow_block, null);
          await ingress.submit(ownerContext, { ...fields(path, 'finish-expiry-race-cancel', cancelled.event.sequence),
            kind: 'goal_control', control: { kind: 'finish_cancel', evidence: input.ref } });
          await client.connection.withDeadline(Date.now() + 45_000, () => run.result());
          assert.equal((await ingress.status(ownerContext, path)).phase, 'cancelled');
          await assertClosed();
          return;
        }
        const reason = 'GOAL_AUTHORIZATION_EXPIRED';
        const wait = await stateAt(run, state => state.recovery?.incident?.reason === reason && !!state.recovery.incident.notice,
          'authority-confirmed expiry wait');
        const status = await ingress.status(ownerContext, path);
        const generation = status.authorizationWait?.generation ?? assert.fail('missing committed wait generation');
        const incidentId = wait.recovery?.incident?.id ?? assert.fail('missing incident');
        assert.equal(generation, wait.recovery?.generation);
        const beforeRollover = await run.describe();
        await run.signal(WAKE_SIGNAL, -1);
        const afterRollover = await waitFor(t.signal, 'continue-as-new while waiting for authorization', async () => {
          const runInfo = await run.describe();
          return runInfo.runId === beforeRollover.runId ? null : runInfo;
        });
        assert.equal(afterRollover.workflowId, beforeRollover.workflowId);
        const carried = await stateAt(run, state => state.recovery?.incident?.id === incidentId, 'restore the same wait');
        assert.deepEqual(carried.cursor, wait.cursor);
        assert.equal(carried.recovery?.generation, generation);
        assert.deepEqual((await ingress.status(ownerContext, path)).authorizationWait, status.authorizationWait);
        assert.ok(workflowBundle);
        await Worker.runReplayHistory({ workflowBundle }, await client.workflow.getHandle(run.workflowId, beforeRollover.runId).fetchHistory());
        assert.equal(status.admissionOpen, false);
        await run.signal(WAKE_SIGNAL, status.commandRevision + 1);
        await assertClosed();

        const resume = (id: string, expectedGeneration = generation) => ({
          ...fields(path, id, status.commandRevision), kind: 'goal_control',
          control: { kind: 'resume_blocked', blockId: incidentId, expectedGeneration, evidence: input.ref },
        });
        await assert.rejects(ingress.submit(ownerContext, resume('stale-generation', generation + 1)), /stale_goal_recovery_generation/);
        const lostWake = new Client({ connection: client.connection, namespace, interceptors: { workflow: [{
          signalWithStart() { return Promise.reject(new Error('injected failure after command commit')); },
        }] } });
        const withoutWake = new GoalIngress(broker, commands, lostWake, environmentId, policy);
        const contenders = [resume('renew-a'), resume('renew-b')];
        const settled = await Promise.allSettled(contenders.map(command => withoutWake.submit(ownerContext, command)));
        const winners = settled.flatMap((result, index) => result.status === 'fulfilled' ? [{ result: result.value, index }] : []);
        assert.equal(winners.length, 1);
        const loser = settled.find(result => result.status === 'rejected');
        assert.match(String(loser?.reason), /revision_conflict|stale_goal_recovery_generation|workflow_block_mismatch/);
        const { result, index } = winners[0]!;
        assert.equal(result.delivery, 'pending');
        const command = contenders[index]!;
        const replayed = await ingress.submit(ownerContext, command);
        assert.deepEqual(replayed.event, result.event);
        await assert.rejects(ingress.submit(ownerContext, { ...command,
          control: { ...command.control, expectedGeneration: generation + 1 } }));
        const { rows } = await withConnection(admin, sql => sql.query(`
          SELECT i.command_id, o.sequence, a.reference_digest
          FROM v2.inbox i JOIN v2.outbox o USING (scope_id,goal_id,command_id)
          JOIN v2.audit a USING (scope_id,goal_id,command_id,sequence)
          WHERE (i.scope_id,i.goal_id)=($1,$2) AND o.workflow_control->>'kind'='resume_blocked'`, keys));
        assert.equal(rows.length, 1);
        assert.equal(rows[0]?.command_id, command.commandId);
        assert.equal(Number(rows[0]?.sequence), result.event.sequence);
        assert.equal(rows[0]?.reference_digest, result.event.reference.digest);

        const waitingAgain = await stateAt(run, state => state.recovery?.incident?.reason === reason
          && state.recovery.generation > generation && !!state.recovery.incident.notice, 'revalidate the still expired grant');
        assert.equal(waitingAgain.admission, false);
        assert.deepEqual((await ingress.submit(ownerContext, command)).event, result.event);
        await assertClosed();
        const [approval, ...extra] = await approvals();
        assert.deepEqual(extra, []);
        assert.equal(approval?.approvalId, approved.reference.evidenceId);
        assert.equal(approval?.planDigest, hashA);
        const waitingStatus = await ingress.status(ownerContext, path);
        const cancelCommand = { ...fields(path, 'cancel-while-waiting', waitingStatus.commandRevision),
          kind: 'goal_control', control: { kind: 'cancel', confirmed: true, reason: input.ref } };
        const cancelled = await withoutWake.submit(ownerContext, cancelCommand);
        assert.equal(cancelled.delivery, 'pending');
        assert.equal((await ingress.status(ownerContext, path)).admissionOpen, false);
        await afterRestart(async () => {
          assert.deepEqual((await ingress.submit(ownerContext, cancelCommand)).event, cancelled.event);
          await run.signal(WAKE_SIGNAL, cancelled.event.sequence);
          await stateAt(run, state => state.phase === 'cancelling', 'cancel an authorization wait');
          const finish = { ...fields(path, 'finish-cancel', cancelled.event.sequence), kind: 'goal_control',
            control: { kind: 'finish_cancel', evidence: input.ref } };
          const finished = await ingress.submit(ownerContext, finish);
          await run.result();
          assert.equal(await ingress.wake(ownerContext, path), 'closed');
          await assert.rejects(ingress.submit(ownerContext, {
            ...resume('late-resume'), expectedRevision: finished.event.sequence,
          }), /goal_terminal/);
          await assertClosed();
        });
        return;
      }
      if (pauseBeforeAdmission) {
        // Shorten the issued ticket's deadline during the offline window.
        await withConnection(admin, sql => sql.query(`UPDATE v2.owner_reviews
          SET body=jsonb_set(body,'{expiresAt}',to_jsonb(to_char(clock_timestamp() AT TIME ZONE 'UTC' - interval '1 second', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')))
          WHERE (scope_id,goal_id,review_id)=($1,$2,$3)`, [...keys, reviewA.reviewId]));
        await afterRestart(async () => {
          let stopped;
          const previouslyWaiting = await ingress.status(ownerContext, path);
          await stateAt(run, state => state.cursor.sequence === previouslyWaiting.commandRevision, 'restore the existing Owner wait');
          await assertPolicyDenial(admin, signed('approve', reviewA.reviewId, hashA), 'policy_sql_recheck_denied');
          assert.deepEqual(await approvals(), []);
          await assertClosed();
          const freshReview = await reviews.open(ownerContext, path);
          assert.notEqual(freshReview.reviewId, reviewA.reviewId);
          assert.equal(freshReview.confirmationDigest, hashA);
          const approved = await signed('approve', freshReview.reviewId, hashA);
          try {
            await waitFor(t.signal, 'worker reaches ordered admission', () => Promise.resolve(admissionReached || null));
            stopped = await ingress.submit(ownerContext, { ...fields(path, 'stop-before-admission', approved.sequence),
              kind: 'goal_control', control: { kind: 'stop' } });
            await assertClosed();
          } finally {
            releaseAdmission();
          }
          await stateAt(run, state => state.phase === 'paused' && state.cursor.sequence === stopped.event.sequence, 'project stop');
          const command = { ...fields(path, 'resume-pending-admission', stopped.event.sequence), kind: 'goal_control',
            control: { kind: 'resume', evidence: input.ref } };
          const resumed = await ingress.submit(ownerContext, command);
          await stateAt(run, state => state.cursor.sequence >= resumed.event.sequence && !state.admission,
            'consume pending admission after resume');
          const history = await run.fetchHistory();
          if (captureBaseline) {
            assert.deepEqual(await admitted(), [], 'baseline must lose the pending admission after resume');
            baselineHistory = history;
            await run.terminate();
            return;
          }
          const [approval, ...extra] = await approvals();
          assert.deepEqual(extra, []);
          assert.equal(approval?.approvalId, approved.reference.evidenceId);
          assert.equal(approval?.planDigest, hashA);
          assert.deepEqual(await admitted(), [{ kind: 'admitted', approvalId: approval.approvalId }]);
          assert.deepEqual((await ingress.submit(ownerContext, command)).event, resumed.event);
          const execution = await ingress.status(ownerContext, path);
          assert.equal(execution.phase, 'executing');
          assert.equal(execution.admissionOpen, true);
          const markers = (history.events ?? []).flatMap(event => {
            const marker = event.markerRecordedEventAttributes;
            const payload = marker?.markerName === 'core_patch' && marker.details?.['patch-data']?.payloads?.[0];
            return payload ? [defaultPayloadConverter.fromPayload<{ id: string }>(payload).id] : [];
          });
          assert.ok(markers.includes('v2-resume-pending-admission'));
          await Worker.runReplayHistory({ workflowsPath }, history);
          await run.terminate();
        });
        return;
      }
      if (abandonReadback) {
        const approved = await signed('approve', reviewA.reviewId, hashA);
        const executing = await stateAt(run, state => state.phase === 'executing' && state.cursor.sequence > approved.sequence,
          'admit before inducing readback');
        const reasoningWorker = await Worker.create(goalWorkerOptions(config,
          () => Promise.reject(new Error('reasoning_effect_reconciliation_required'))));
        const paused = await reasoningWorker.runUntil(async () => {
          await ingress.submit(ownerContext, { ...fields(path, 'start-approved-reasoning', executing.cursor.sequence),
            kind: 'goal_control', control: { kind: 'start_approved_reasoning' } });
          return stateAt(run, state => state.phase === 'paused' && state.recovery?.incident?.mode === 'readback'
            && state.recovery.incident.reason === REASONING_RECONCILIATION_REQUIRED && !!state.recovery.incident.notice,
          'project the real recovery notice');
        });
        const incident = paused.recovery?.incident ?? assert.fail('missing readback incident');
        const headBefore = await readHead();
        assert.equal(headBefore?.recovery_readback, incident.id);
        const abandon = (id: string, reason: EvidenceRef, evidence: EvidenceRef) => ({
          ...fields(path, id, paused.cursor.sequence), kind: 'goal_control', control: { kind: 'abandon', reason, evidence },
        });
        await assert.rejects(ingress.submit(ownerContext, abandon('missing-terminal-decision', input.ref, input.ref)), /reconciliation_required/);
        assert.deepEqual(await readHead(), headBefore);

        const [effectDisposition] = await sources.addSources([{ path, evidenceId: 'effects-absent',
          bytes: Buffer.from(canonicalize(1, { kind: 'no_effects_applied', path })) }]);
        assert.ok(effectDisposition);
        await assert.rejects(ingress.submit(ownerContext,
          abandon('settled-effects-only', input.ref, effectDisposition.ref)), /reconciliation_required/);
        assert.deepEqual(await readHead(), headBefore);
        const [terminalReason] = await sources.addSources([{ path, evidenceId: 'terminal-failure-decision',
          bytes: Buffer.from(canonicalize(1, terminalFailureDecision(path, owner, incident.id, effectDisposition.ref))) }]);
        assert.ok(terminalReason);
        const command = abandon('abandon-readback', terminalReason.ref, effectDisposition.ref);
        const abandoned = await ingress.submit(ownerContext, command);
        assert.equal(Number((await readHead())?.workflow_resume_sequence), abandoned.event.sequence);
        await client.connection.withDeadline(Date.now() + 45_000, () => run.result());
        const { rows: [terminal] } = await withConnection(admin, sql => sql.query(`
          SELECT workflow_control FROM v2.outbox WHERE (scope_id,goal_id,sequence)=($1,$2,$3)`, [...keys, abandoned.event.sequence]));
        assert.deepEqual(terminal?.workflow_control, command.control);
        assert.equal((await readHead())?.recovery_readback, null);
        assert.equal((await ingress.status(ownerContext, path)).phase, 'abandoned');
        assert.equal((await ingress.status(ownerContext, path)).admissionOpen, false);
        await assert.rejects(ingress.submit(ownerContext, { ...fields(path, 'late-resume', abandoned.event.sequence),
          kind: 'goal_control', control: { kind: 'resume', evidence: effectDisposition.ref } }), /goal_terminal/);
        assert.equal(await ingress.wake(ownerContext, path), 'closed');
        return;
      }
      if (scenario === 'terminal-completion') {
        const approved = await signed('approve', reviewA.reviewId, hashA);
        const executing = await stateAt(run, state => state.phase === 'executing' && state.cursor.sequence > approved.sequence,
          'admit before completion');
        const verified = await ingress.submit(ownerContext, { ...fields(path, 'verify', executing.cursor.sequence),
          kind: 'goal_control', control: { kind: 'verify' } });
        await stateAt(run, state => state.phase === 'verifying', 'project verify');
        const completed = await ingress.submit(ownerContext, { ...fields(path, 'complete', verified.event.sequence),
          kind: 'goal_control', control: { kind: 'complete', evidence: input.ref } });
        await run.result();
        await assert.rejects(ingress.submit(ownerContext, { ...fields(path, 'late-resume', completed.event.sequence),
          kind: 'goal_control', control: { kind: 'resume', evidence: input.ref } }), /goal_terminal/);
        assert.equal(await ingress.wake(ownerContext, path), 'closed');
        assert.equal((await ingress.status(ownerContext, path)).phase, 'completed');
        assert.deepEqual(await admitted(), [{ kind: 'admitted', approvalId: approved.reference.evidenceId }]);
        return;
      }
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
    }, { promiseCompletionTimeout: '210 seconds' });
    return baselineHistory;
  } finally { await connection.close(); }
}
