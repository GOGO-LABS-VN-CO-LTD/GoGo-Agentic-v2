import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import type { TestContext } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { canonicalDigest, planBytes, planDigest } from '../../src/contracts/digests.ts';
import type { AgentExecution, Approval, Goal, Lease, PlanVersion, ReplanDecision } from '../../src/contracts/domain.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import type { ReplanEvidence } from '../../src/contracts/replan.ts';
import type { GoalPath, TaskPath } from '../../src/contracts/scope.ts';
import { Commands, goalKey, lockGoal } from '../../src/persistence/commands.ts';
import { PolicyGate, PrincipalBroker } from '../../src/persistence/policy.ts';
import { scopeKey, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, DenialAuthority, Sql } from '../../src/persistence/postgres.ts';
import { Scheduler } from '../../src/scheduler/claim.ts';
import { epoch, gogo, grant, grantAuthority, grantRef, isolation, model, ownerGrant, planAuthority, planningMetadata, task } from '../contracts/fixtures.ts';
import { fixtureReview, seedPlanCritique } from '../fixtures/critique.ts';
import { emptyGoalIntake } from '../fixtures/goal-artifacts.ts';
import { fields } from './temporal-fixture.ts';
import { fixtureBroker, fixtureDeployment, provision, storeGrant } from './pg-fixture.ts';
import { seedReasoningScope } from './reasoning-fixture.ts';

const command = { purpose: 'command', action: 'read' } as const;
const dispatch = { purpose: 'dispatch', action: 'read' } as const;
const token = canonicalDigest('scheduler-projection');
const decidedAt = '2026-01-01T00:00:00Z';

export async function verifyWithLag<Credential>(principals: PrincipalBroker<Credential>, ownerContext: TenantContext,
  workerContext: TenantContext, path: GoalPath, controlGrantId: string) {
  const commands = new Commands(principals.transactions, {
    gate: new PolicyGate(principals),
    grant: () => Promise.resolve(grantRef(controlGrantId)),
  }, emptyGoalIntake);
  const event = await commands.execute(ownerContext, { ...fields(path, 'verify', 1),
    kind: 'goal_control', control: { kind: 'verify' } });
  const head = await principals.transactions.run(workerContext, dispatch, sql => lockGoal(sql, path));
  assert.equal(head.sequence, event.sequence);
  assert.equal(head.workflow_sequence, event.sequence - 1);
  assert.equal(head.workflow_phase, 'executing');
  assert.equal(head.admission_open, true);
}

export async function assertVerifyBlocksScheduler(scheduler: Scheduler, workerContext: TenantContext,
  claim: NonNullable<Awaited<ReturnType<Scheduler['claim']>>>) {
  const { scope, goalId, planId } = claim.path;
  const queues = [{ path: { scope, goalId, planId }, planDigest: claim.planDigest, scopeEpoch: claim.scopeEpoch }];
  assert.equal(await scheduler.admit(workerContext, claim), false);
  assert.equal(await scheduler.claim(workerContext, { queues }, claim.requestId), null);
  assert.equal(await scheduler.claim(workerContext, { queues }, 'after-verify'), null);
}

export async function recordCompletedTask(sql: Sql, path: TaskPath, completion: Pick<AgentExecution, 'planDigest' | 'scopeEpoch'>) {
  const execution: AgentExecution = {
    version: 1, path: { ...path, executionRunId: randomUUID() }, agentId: 'agent',
    planDigest: completion.planDigest, scopeEpoch: completion.scopeEpoch,
    state: 'succeeded', leaseEpoch: 1, sessionId: 'session',
    isolation: { ...isolation, scope: path.scope }, invocationId: 'invocation',
    fixRoundId: null, requestedModel: model, servedModel: model,
  };
  await sql.query(`INSERT INTO v2.executions (scope_id,goal_id,plan_id,task_id,run_id,body)
    VALUES ($1,$2,$3,$4,$5,$6)`, [...goalKey(path), path.planId, path.taskId, execution.path.executionRunId, execution]);
}

async function writePlan(sql: Sql, plan: PlanVersion) {
  const key = [...goalKey(plan.path), plan.path.planId];
  await sql.query(`INSERT INTO v2.plan_versions
    (scope_id,goal_id,plan_id,revision,digest,body,canonical_bytes) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
  [...key, plan.revision, planDigest(plan), plan, planBytes(plan)]);
  await sql.query(`INSERT INTO v2.plan_tasks (scope_id,goal_id,plan_id,task_id)
    SELECT $1,$2,$3,unnest($4::text[])`, [...key, plan.tasks.map(task => task.path.taskId)]);
}

export async function schedulerFixture(admin: ConnectionPool, app: ConnectionPool, journal: DenialAuthority, productId: string) {
  const scope = { ...gogo, productId };
  const { ownerContext, workerContext } = await seedReasoningScope(admin, scope, journal);
  const { subject: owner } = ownerContext.principal;
  const broker = fixtureBroker(app, journal);
  const scheduler = new Scheduler(broker);

  async function queue(goalId: string, dependencies: string[][]) {
    const goalPath = { scope, goalId };
    const path = { ...goalPath, planId: 'original' };
    const tasks = dependencies.map((dependsOn, i) => ({
      ...task, path: { ...path, taskId: 'task-' + i }, dependencies: dependsOn, allowedActions: [],
    }));
    const base = planAuthority(tasks).plan;
    const plan = { ...base, path, requestedBy: owner };
    const key = [...goalKey(path)];
    const lineage = randomUUID();
    const planBinding = { path, planDigest: planDigest(plan), scopeEpoch: plan.scopeEpoch };
    const approveGrant = { ...ownerGrant, kind: 'direct' as const, grantId: goalId + '-grant', grantor: owner, grantee: owner, granteeScope: scope,
      expiresAt: '2999-01-01T00:00:00Z',
      capability: { ...ownerGrant.capability, resource: { ...path, kind: 'approval' as const, resourceId: path.planId, taskId: null } } };
    await provision(admin, sql => storeGrant(sql, approveGrant, ownerContext));
    const goal: Goal = { version: 1, path: goalPath, environmentId: fixtureDeployment.environmentId, owner,
      phase: 'awaiting_approval', workflowSequence: 0, projectionLag: 0, objective: 'Verify scheduled plan', createdAt: decidedAt };
    await broker.run(ownerContext, command, async sql => {
      await sql.query(`INSERT INTO v2.goals (scope_id,goal_id,owner_id,owner_actor,body)
        VALUES ($1,$2,$3,$4,$5)`, [...key, owner.principalId, owner.actorId, goal]);
      await writePlan(sql, plan);
      await sql.query(`INSERT INTO v2.goal_heads (scope_id,goal_id,plan_id,scope_epoch,revision,sequence,
        workflow_lineage,workflow_sequence,workflow_token,workflow_phase,workflow_approval_requested)
        VALUES ($1,$2,$3,$4,1,1,$5,1,$6,'awaiting_approval',true)`, [...key, path.planId, plan.scopeEpoch, lineage, token]);
    });

    async function approve() {
      const approval: Approval = { version: 1, canonicalizationVersion: 1, path, taskId: null, owner,
        authorization: grantRef(approveGrant.grantId), decision: 'approve', approvalId: goalId + '-approval',
        commandId: goalId + '-approve', planDigest: planBinding.planDigest, scopeEpoch: plan.scopeEpoch, planRevision: plan.revision,
        effectiveConfigDigest: plan.effectiveConfigDigest, grantSnapshotDigest: plan.grantSnapshotDigest, decidedAt };
      const eventId = goalId + '-approved';
      await broker.run(ownerContext, command, async sql => {
        await sql.query(`INSERT INTO v2.inbox (scope_id,goal_id,command_id,event_id,actor_id,principal_id,request_hash,body)
          VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, [...key, approval.commandId, eventId, owner.actorId, owner.principalId, token, {}]);
        await sql.query(`INSERT INTO v2.outbox(scope_id,goal_id,sequence,command_id,event_id,body) VALUES ($1,$2,1,$3,$4,$5)`,
          [...key, approval.commandId, eventId, { path: goalPath, sequence: 1, commandId: approval.commandId, eventId }]);
        await sql.query(`INSERT INTO v2.approvals(scope_id,goal_id,plan_id,approval_id,callback_id,command_id,plan_digest,decision_sequence,body)
          VALUES ($1,$2,$3,$4,$4,$5,$6,1,$7)`, [...key, path.planId, approval.approvalId, approval.commandId, approval.planDigest, approval]);
      });
      await broker.run(workerContext, { ...command, order: { lineage, sequence: 1, token } }, async sql => {
        await sql.query(`UPDATE v2.goal_heads SET admission_open=true,workflow_phase='executing'
          WHERE (scope_id,goal_id)=($1,$2)`, key);
      });
    }

    async function prepareReplacement() {
      const replacementPath = { ...goalPath, planId: 'replacement' };
      const resource = { scope, kind: 'plan' as const, resourceId: path.planId };
      const authorityGrant = (action: string) => ({
        ...grant(workerContext.principal.subject, { version: 1, capabilityId: action, action, purpose: 'planning',
          resource, exportAllowed: false }, goalId + '-' + action, scope),
        kind: 'direct' as const, expiresAt: '2999-01-01T00:00:00Z',
      });
      const recordGrant = authorityGrant('record');
      const replanGrant = authorityGrant('apply_replan');
      await provision(admin, async sql => {
        await sql.query(`UPDATE v2.memberships SET purposes=purposes || ARRAY['planning']::v2.id[]
          WHERE scope_id=$1 AND role='service' AND NOT ('planning'=ANY(purposes))`, [key[0]]);
        await storeGrant(sql, recordGrant, ownerContext);
        await storeGrant(sql, replanGrant, ownerContext);
      });
      const taskIds = [plan.tasks[0]!.path.taskId];
      const trigger: ReplanEvidence = { kind: 'failed_verification', path, planDigest: planBinding.planDigest,
        taskIds, source: { evidenceId: goalId + '-failure', revision: 1, digest: canonicalDigest({ goalId, taskIds }) } };
      const decision: ReplanDecision = {
        version: 1, impact: 'material', reason: 'dod', path, beforeDigest: planBinding.planDigest,
        scopeEpoch: epoch, expectedRevision: 2, decisionId: goalId + '-change', replacementPlanId: replacementPath.planId,
        affectedTaskIds: taskIds, evidence: [trigger.source], previousApprovalId: goalId + '-approval', findingIds: [],
      };
      const principals = new PrincipalBroker(app, journal, fixtureDeployment, () => assert.fail('verified worker fixture'));
      const commands = new Commands(broker, {
        gate: new PolicyGate(principals),
        grant: (_context, { operation }) => Promise.resolve(operation === 'replan.record_evidence'
          ? grantRef(recordGrant.grantId) : grantRef(replanGrant.grantId)),
      }, emptyGoalIntake, {
        resolvePlanDigests: (_context, target) => {
          const review = fixtureReview(target);
          return Promise.resolve({ effectiveConfigDigest: plan.effectiveConfigDigest, grantSnapshotDigest: plan.grantSnapshotDigest,
            budgetPolicyDigest: plan.budgetPolicyDigest, ...(review && { review }) });
        },
        resolveDecision: () => assert.fail('approval already recorded'),
        readReplanEvidence: () => Promise.resolve(trigger),
        resolveReplan: (_context, _id, live) => Promise.resolve({
          version: 1, live, trustedDecision: decision, findings: [], priorApproval: null, provenEquivalent: [],
          grants: { ...grantAuthority([replanGrant]), denyWatermark: 0, replayedDenyWatermark: 0 },
          authorization: { capability: replanGrant.capability, grant: grantRef(replanGrant.grantId) },
        }),
        validateReplanEvidence: () => Promise.resolve(),
      });
      await seedPlanCritique(admin, ownerContext, plan);
      const tasks = plan.tasks.map(task => ({ ...task, path: { ...replacementPath, taskId: task.path.taskId } }));
      const draft = { ...plan, path: replacementPath, tasks, revision: 3, scopeEpoch: epoch + 1,
        planning: { ...planningMetadata({ ...plan, tasks }), parent: { planId: path.planId, revision: plan.revision,
          digest: planBinding.planDigest } } };
      const apply = { ...fields(goalPath, goalId + '-apply', 2), kind: 'apply_replan', decision, replacement: draft };
      const prepare = async () => {
        await commands.execute(workerContext, { ...fields(goalPath, goalId + '-record', 1),
          kind: 'record_replan_evidence', source: trigger.source });
        const replacement = await commands.prepareReplan(workerContext, apply);
        await seedPlanCritique(admin, ownerContext, replacement);
        return async () => {
          await commands.execute(workerContext, { ...apply, replacement });
          return replacement;
        };
      };
      return prepare;
    }

    async function verify() {
      const controlGrant = { ...approveGrant, grantId: goalId + '-control', capability: {
        ...approveGrant.capability, action: 'control', purpose: 'execution',
        resource: { scope, kind: 'goal' as const, resourceId: goalId },
      } };
      await provision(admin, sql => storeGrant(sql, controlGrant, ownerContext));
      const principals = new PrincipalBroker(app, journal, fixtureDeployment, () => assert.fail('verified owner fixture'));
      await verifyWithLag(principals, ownerContext, workerContext, goalPath, controlGrant.grantId);
    }

    async function complete(taskId: string, completion: Pick<AgentExecution, 'planDigest' | 'scopeEpoch'> = planBinding) {
      await broker.run(workerContext, command, sql => recordCompletedTask(sql, { ...path, taskId }, completion));
    }

    return { planBinding, approve, prepareReplacement, verify, complete };
  }

  const claim = (queues: (Awaited<ReturnType<typeof queue>>['planBinding'])[], requestId: string) =>
    scheduler.claim(workerContext, { queues }, requestId);
  const rows = () => broker.run(workerContext, dispatch, async sql => (await sql.query(`SELECT goal_id,plan_id,task_id,request_id
    FROM v2.scheduler_claims WHERE scope_id=$1 ORDER BY goal_id,plan_id,task_id`, [scopeKey(scope)])).rows);
  assert.equal(workerContext.scopeEpoch, epoch);
  return { scheduler, ownerContext, workerContext, queue, claim, rows };
}

type Fixture = Awaited<ReturnType<typeof schedulerFixture>>;

// Observe the server's lock graph so the test releases the barrier only after both sessions arrive.
export async function blockedSessions(sql: Sql, expected: number) {
  const deadline = Date.now() + 5_000;
  let count: number;
  do {
    await sql.query('SELECT pg_stat_clear_snapshot()');
    const { rows } = await sql.query(`WITH RECURSIVE waiting(pid) AS (
      SELECT pg_backend_pid()
      UNION
      SELECT activity.pid FROM pg_stat_activity activity JOIN waiting
        ON waiting.pid = ANY(pg_blocking_pids(activity.pid))
      WHERE activity.datname=current_database() AND activity.wait_event_type='Lock'
    ) SELECT count(*)::int - 1 AS count FROM waiting`);
    count = Number(rows[0]?.count);
    if (count === expected) return;
    await delay(20);
  } while (Date.now() < deadline);
  assert.fail(`expected ${expected} blocked PostgreSQL sessions, observed ${count}`);
}

async function raceCases(t: TestContext, admin: ConnectionPool, f: Fixture) {
  for (const first of ['replan', 'claim']) {
    await t.test('#21/1.01 concurrent Goal lock, ' + first + ' wins', async () => {
      const queue = await f.queue('race-' + first, [[]]);
      await queue.approve();
      const claim = () => f.claim([queue.planBinding], 'race-' + first);
      const prepare = await queue.prepareReplacement();
      const replan = first === 'replan' ? await prepare() : async () => (await prepare())();
      let pendingClaim: ReturnType<typeof claim> | undefined;
      let pendingReplan: ReturnType<typeof replan> | undefined;
      try {
        await withConnection(admin, client => transaction(client, async sql => {
          await lockGoal(sql, queue.planBinding.path);
          if (first === 'claim') pendingClaim = claim();
          else pendingReplan = replan();
          await blockedSessions(sql, 1);
          if (first === 'claim') pendingReplan = replan();
          else pendingClaim = claim();
          await blockedSessions(sql, 2);
        }));
      } finally {
        await Promise.allSettled([pendingClaim, pendingReplan]);
      }
      const replacement = await pendingReplan;
      const result = await pendingClaim;
      assert.equal(replacement?.tasks[0]?.path.taskId, 'task-0');
      if (first === 'replan') assert.equal(result, null);
      else {
        assert.ok(result);
        assert.equal(await f.scheduler.admit(f.workerContext, result), false);
      }
    });
  }
  await t.test('#21/1.04 two PostgreSQL workers race for a single durable claim', async sub => {
    const queue = await f.queue('single-task', [[]]);
    await queue.approve();
    const contenders: ReturnType<Fixture['claim']>[] = [];
    try {
      await withConnection(admin, client => transaction(client, async sql => {
        await lockGoal(sql, queue.planBinding.path);
        contenders.push(f.claim([queue.planBinding], 'parallel-1'), f.claim([queue.planBinding], 'parallel-2'));
        await blockedSessions(sql, 2);
      }));
    } finally {
      await Promise.allSettled(contenders);
    }
    const winners = (await Promise.all(contenders)).filter(claim => claim !== null);
    assert.equal(winners.length, 1);
    const winner = winners[0]!;
    assert.deepEqual(await f.claim([queue.planBinding], winner.requestId), winner);
    const durable = (await f.rows()).filter(row => row.goal_id === queue.planBinding.path.goalId);
    assert.deepEqual(durable, [{ goal_id: 'single-task', plan_id: 'original', task_id: 'task-0', request_id: winner.requestId }]);
    sub.diagnostic(JSON.stringify(durable));
  });
}

export async function schedulerExpiryCase(admin: ConnectionPool, app: ConnectionPool, journal: DenialAuthority,
  independentSessions: boolean) {
  const f = await schedulerFixture(admin, app, journal, 'scheduler-expiry');
  const queue = await f.queue('lost-before-lease', [[]]);
  await queue.approve();
  const original = await f.claim([queue.planBinding], 'lost-worker');
  assert.ok(original);
  await withConnection(admin, sql => sql.query(
    "UPDATE v2.scheduler_claims SET expires_at=clock_timestamp()-interval '1 second' WHERE (scope_id,request_id)=($1,$2)",
    [scopeKey(original.path.scope), original.requestId]));

  const claim = (requestId: string) => f.claim([queue.planBinding], requestId);
  assert.equal(await f.scheduler.admit(f.workerContext, original), false);
  assert.equal(await claim(original.requestId), null);
  const contenders: ReturnType<typeof claim>[] = [];
  if (independentSessions) {
    const barrier = await admin.connect();
    try {
      await transaction(barrier, async sql => {
        await lockGoal(sql, queue.planBinding.path);
        contenders.push(claim('contender-b'), claim('contender-c'));
        await blockedSessions(sql, 2);
      });
    } finally {
      barrier.release(true);
      await Promise.allSettled(contenders);
    }
  } else {
    const first = await claim('contender-b');
    contenders.push(Promise.resolve(first), claim('contender-c'));
  }
  const winners = (await Promise.all(contenders)).filter(result => result !== null);
  assert.equal(winners.length, 1, 'expired pre-lease claim left the task unavailable');
  const winner = winners[0]!;
  assert.deepEqual(winner.path, original.path);
  assert.deepEqual(await claim(winner.requestId), winner);
  const other = await f.queue('available-on-replay', [[]]);
  await other.approve();
  const both = [queue.planBinding, other.planBinding];
  assert.equal(await f.claim(both, original.requestId), null);
  assert.equal((await f.claim(both, 'fresh-request'))?.path.goalId, other.planBinding.path.goalId);
  assert.equal(await f.scheduler.admit(f.workerContext, original), false);
  const { rows } = await withConnection(admin, sql => sql.query(
    "SELECT disposition FROM v2.scheduler_claims WHERE scope_id=$1 AND request_id=$2",
    [scopeKey(original.path.scope), original.requestId]));
  assert.deepEqual(rows, [{ disposition: 'abandoned' }]);
}

async function schedulerReclaimAuthorityCase(admin: ConnectionPool, app: ConnectionPool, journal: DenialAuthority) {
  const target = await schedulerFixture(admin, app, journal, 'scheduler-reclaim-target');
  const outsider = await schedulerFixture(admin, app, journal, 'scheduler-reclaim-outsider');
  const queue = await target.queue('reclaim-authority', [[]]);
  await queue.approve();
  const claim = await target.claim([queue.planBinding], 'authority-original');
  assert.ok(claim);
  const key = goalKey(claim.path);
  await withConnection(admin, sql => sql.query(
    "UPDATE v2.scheduler_claims SET expires_at=clock_timestamp()-interval '1 second' WHERE (scope_id,request_id)=($1,$2)",
    [key[0], claim.requestId]));
  const broker = fixtureBroker(app, journal);
  const reassign = (sql: Sql) => sql.query('SELECT v2.reassign_scheduler_claim($1,$2,$3,$4,$5,$6,$7,$8,$9)',
    [...key, claim.path.planId, claim.path.taskId, claim.planDigest, claim.scopeEpoch, claim.approvalId, claim.requestId, 'authority-next']);
  await assert.rejects(broker.run(outsider.workerContext, dispatch, reassign), { code: '42501' });
  await assert.rejects(broker.run(target.ownerContext, dispatch, reassign), { code: '42501' });
  await assert.rejects(broker.run(target.workerContext, dispatch, async sql => {
    await sql.query("SELECT set_config('v2.channel','cli',true)");
    return reassign(sql);
  }), { code: '42501' });
  assert.deepEqual(await target.claim([queue.planBinding], 'authority-next'), { ...claim, requestId: 'authority-next' });
}

export async function schedulerClaimCases(t: TestContext, admin: ConnectionPool, app: ConnectionPool, journal: DenialAuthority,
  independentSessions = true) {
  const f = await schedulerFixture(admin, app, journal, 'scheduler-pg');
  await t.test('#21/1.01 approval gates claim and replacement invalidates admission', async () => {
    const queue = await f.queue('approval-gate', [[]]);
    assert.equal(await f.claim([queue.planBinding], 'before-approval'), null);
    await queue.approve();
    const claim = await f.claim([queue.planBinding], 'after-approval');
    assert.ok(claim);
    assert.equal(await f.scheduler.admit(f.workerContext, claim), true);
    const prepare = await queue.prepareReplacement();
    const apply = await prepare();
    const run = { ...claim.path, executionRunId: randomUUID() };
    const leaseId = 'replan-held-lease';
    const lease: Lease = { version: 1, path: run, leaseId, holder: f.workerContext.principal.subject,
      worktreeId: isolation.worktreeId, epoch: 1, scopeEpoch: claim.scopeEpoch, state: 'held',
      acquiredAt: decidedAt, expiresAt: '2999-01-01T00:00:00Z' };
    const execution: AgentExecution = { version: 1, path: run, agentId: 'agent', planDigest: claim.planDigest,
      scopeEpoch: claim.scopeEpoch, state: 'running', leaseEpoch: lease.epoch, sessionId: f.workerContext.sessionId,
      isolation: { ...isolation, scope: run.scope, leaseId }, invocationId: 'replan-held-invocation',
      fixRoundId: null, requestedModel: model, servedModel: null };
    const readHistory = () => withConnection(admin, sql => sql.query(
      'SELECT disposition FROM v2.scheduler_claims WHERE (scope_id,request_id)=($1,$2)',
      [scopeKey(claim.path.scope), claim.requestId]));
    const keys = [...goalKey(run), run.planId, run.taskId, run.executionRunId];
    // Model a persisted 0056 attempt with no exact claim binding. Commands still has to reconcile it.
    await withConnection(admin, client => transaction(client, async sql => {
      await sql.query('INSERT INTO v2.executions(scope_id,goal_id,plan_id,task_id,run_id,body) VALUES ($1,$2,$3,$4,$5,$6)',
        [...keys, execution]);
      await sql.query(`INSERT INTO v2.leases
        (scope_id,goal_id,plan_id,task_id,run_id,worktree_id,lease_id,epoch,scope_epoch,state,expires_at,body)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
      [...keys, lease.worktreeId, leaseId, lease.epoch, lease.scopeEpoch, lease.state, lease.expiresAt, lease]);
    }));
    await assert.rejects(apply(), /replan_effect_reconciliation_required/);
    assert.deepEqual((await readHistory()).rows, [{ disposition: 'active' }]);
    await withConnection(admin, sql => sql.query("UPDATE v2.leases SET state='released',body=$3 WHERE (scope_id,lease_id)=($1,$2)",
      [keys[0], leaseId, { ...lease, state: 'released' }]));
    const replacement = await apply();
    assert.equal(replacement.tasks[0]?.path.taskId, claim.path.taskId);
    assert.equal(await f.claim([queue.planBinding], 'after-replace'), null);
    assert.equal(await f.scheduler.admit(f.workerContext, claim), false, 'admitted the old claim after material replacement');
    assert.deepEqual((await readHistory()).rows, [{ disposition: 'superseded' }]);
    await apply();
    assert.deepEqual((await readHistory()).rows, [{ disposition: 'superseded' }]);
  });
  await t.test('F-01 committed verify blocks claim and admission while the projection lags', async () => {
    const queue = await f.queue('verify-pending', [[], []]);
    await queue.approve();
    const existing = await f.claim([queue.planBinding], 'before-verify');
    assert.ok(existing);
    assert.equal(await f.scheduler.admit(f.workerContext, existing), true);
    await queue.verify();
    await assertVerifyBlocksScheduler(f.scheduler, f.workerContext, existing);
  });
  await t.test('#21/1.02 claimed dependency waits until same-plan success', async () => {
    const queue = await f.queue('dependencies', [[], ['task-0']]);
    await queue.approve();
    const a = await f.claim([queue.planBinding], 'claim-a');
    assert.ok(a);
    assert.equal(a.path.taskId, 'task-0');
    await queue.complete('task-0', { planDigest: canonicalDigest('stale-plan'), scopeEpoch: a.scopeEpoch });
    await queue.complete('task-0', { planDigest: a.planDigest, scopeEpoch: a.scopeEpoch - 1 });
    assert.equal(await f.scheduler.admit(f.workerContext, a), true);
    assert.equal(await f.claim([queue.planBinding], 'before-completion'), null);
    await queue.complete('task-0');
    const b = await f.claim([queue.planBinding], 'claim-b');
    assert.ok(b);
    assert.equal(b.path.taskId, 'task-1');
    assert.equal(await f.scheduler.admit(f.workerContext, b), true);
    assert.equal(await f.scheduler.admit(f.workerContext, a), false, 'F-03 completed task admitted again');
  });
  await t.test('#21/1.03 round robin while both queues retain eligible backlog', async sub => {
    const a = await f.queue('queue-a', [[], [], [], []]);
    const b = await f.queue('queue-b', [[], [], [], []]);
    await a.approve();
    await b.approve();
    const trace = [];
    for (let turn = 0; turn < 6; turn++) {
      const claim = await f.claim([b.planBinding, a.planBinding], 'turn-' + turn);
      assert.ok(claim);
      assert.equal(await f.scheduler.admit(f.workerContext, claim), true);
      trace.push(claim.path.goalId);
    }
    sub.diagnostic(JSON.stringify(trace));
    assert.deepEqual(trace, ['queue-a', 'queue-b', 'queue-a', 'queue-b', 'queue-a', 'queue-b']);
  });
  await t.test('#290 expired pre-lease claim yields exactly one replacement', () =>
    schedulerExpiryCase(admin, app, journal, independentSessions));
  await t.test('#290 the reclaim function requires same-tenant worker service authority', () =>
    schedulerReclaimAuthorityCase(admin, app, journal));
  if (independentSessions) await raceCases(t, admin, f);
}
