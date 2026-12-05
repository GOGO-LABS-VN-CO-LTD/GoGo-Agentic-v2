import { z } from 'zod';
import { planDigest } from '../contracts/digests.ts';
import { AgentExecutionSchema } from '../contracts/domain.ts';
import type { PlanVersion } from '../contracts/domain.ts';
import { requireContext } from '../contracts/identity.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { deny, digest, id, PlanPathSchema, revision, samePlan, sameSubject, sameTask, TaskPathSchema } from '../contracts/scope.ts';
import { goalKey, latestPlanDecision, loadPlan, lockGoal } from '../persistence/commands.ts';
import { scopeKey } from '../persistence/postgres.ts';
import type { ConnectionBroker, Sql } from '../persistence/postgres.ts';

const binding = { planDigest: digest, scopeEpoch: revision };
const QueueSchema = z.strictObject({ path: PlanPathSchema, ...binding });
export const SchedulerRequestSchema = z.strictObject({
  queues: z.array(QueueSchema).min(1).max(128),
}).refine(({ queues }) => new Set(queues.map(queue => queue.path.goalId)).size === queues.length, 'duplicate_goal_queue');
const ClaimSchema = z.strictObject({ path: TaskPathSchema, ...binding, approvalId: id, requestId: id });
export type SchedulerRequest = z.infer<typeof SchedulerRequestSchema>;
export type SchedulerClaim = z.infer<typeof ClaimSchema>;
type Queue = z.infer<typeof QueueSchema>;

const dispatch = { purpose: 'dispatch', action: 'read' } as const;

function requireWorker(context: TenantContext) {
  if (context.channel !== 'worker' || context.principal.role !== 'service') return deny('scheduler_worker_required');
}

export function isDispatchableGoalHead(head: Awaited<ReturnType<typeof lockGoal>>, planId: string, scopeEpoch: number): boolean {
  return head.plan_id === planId && head.scope_epoch === scopeEpoch && head.admission_open
    && head.sequence === head.workflow_sequence && head.workflow_phase === 'executing'
    && !head.workflow_fenced && !head.workflow_needs_reconciliation
    && !head.workflow_terminal_pending && !head.recovery_readback
    && (head.workflow_resume_sequence ?? 0) <= head.workflow_sequence;
}

async function currentPlan(sql: Sql, context: TenantContext, queue: Queue) {
  const { path } = queue;
  const head = await lockGoal(sql, path);
  if (!isDispatchableGoalHead(head, path.planId, queue.scopeEpoch)) return null;
  const { plan, owner } = await loadPlan(sql, context, path, head);
  if (!samePlan(plan.path, path) || plan.scopeEpoch !== queue.scopeEpoch || planDigest(plan) !== queue.planDigest) return null;
  const approval = await latestPlanDecision(sql, path);
  if (approval?.decision !== 'approve' || !samePlan(approval.path, path) || !sameSubject(approval.owner, owner)
      || approval.planDigest !== queue.planDigest || approval.scopeEpoch !== queue.scopeEpoch
      || approval.planRevision !== plan.revision || approval.effectiveConfigDigest !== plan.effectiveConfigDigest
      || approval.grantSnapshotDigest !== plan.grantSnapshotDigest) return null;
  return { plan, approvalId: approval.approvalId };
}

export async function completedTasks(sql: Sql, plan: PlanVersion, expectedDigest: string) {
  const completed = new Set(plan.planning.replan?.carried.map(item => item.path.taskId));
  // A pre-0060 database has no authoritative local completions.
  const { rows: [schema] } = await sql.query("SELECT to_regclass('v2.g5_readback_attestations') IS NOT NULL AS ready");
  if (schema?.ready !== true) return completed;
  const executions = await sql.query(`SELECT e.body FROM v2.executions e
    JOIN v2.scheduler_claims c ON
      (e.scope_id,e.goal_id,e.plan_id,e.task_id)=(c.scope_id,c.goal_id,c.plan_id,c.task_id)
      AND c.disposition='succeeded'
    JOIN v2.g5_readback_attestations a ON
      (a.proof_version,a.environment_id,a.scope_id,a.request_id,a.request_digest,a.attempt_id)=
      (1,v2.setting('environment'),c.scope_id,c.request_id,c.request_digest,c.attempt_id)
      AND c.completion=jsonb_build_object('environment',a.environment_id,'request',a.request_digest,
        'attempt',a.attempt_id,'action',a.action_id,'receipt',a.receipt_digest,'readback',a.readback_digest)
      AND e.exit_receipt->>'digest'=a.receipt_digest
    WHERE (e.scope_id,e.goal_id,e.plan_id)=($1,$2,$3) AND e.body->>'state'='succeeded'
      AND (e.run_id,e.body->>'sessionId',e.body->>'leaseEpoch',e.body#>>'{isolation,leaseId}',e.body#>>'{isolation,worktreeId}') =
        (c.run_id,c.session_id,c.lease_epoch::text,c.lease_id,c.worktree_id)`, [...goalKey(plan.path), plan.path.planId]);
  for (const row of executions.rows) {
    const run = AgentExecutionSchema.parse(row.body);
    if (samePlan(run.path, plan.path) && run.planDigest === expectedDigest && run.scopeEpoch === plan.scopeEpoch) {
      completed.add(run.path.taskId);
    }
  }
  return completed;
}

export async function taskReady(sql: Sql, plan: PlanVersion, expectedDigest: string, taskId: string) {
  const task = plan.tasks.find(item => item.path.taskId === taskId);
  if (!task) return false;
  const completed = await completedTasks(sql, plan, expectedDigest);
  return !completed.has(taskId) && task.dependencies.every(dependency => completed.has(dependency));
}

async function nextTask(sql: Sql, plan: PlanVersion, expectedDigest: string) {
  const claims = await sql.query(`SELECT c.task_id, c.request_id,
    c.disposition='active' AND c.expires_at <= clock_timestamp() AND NOT EXISTS (
      SELECT 1 FROM v2.leases l WHERE (l.scope_id,l.goal_id,l.plan_id,l.task_id)=(c.scope_id,c.goal_id,c.plan_id,c.task_id)
    ) AS reclaimable
    FROM v2.scheduler_claims c WHERE (c.scope_id,c.goal_id,c.plan_id)=($1,$2,$3) AND c.disposition<>'abandoned'`,
    [...goalKey(plan.path), plan.path.planId]);
  const claimed = new Map(claims.rows.map(row => [id.parse(row.task_id), {
    requestId: id.parse(row.request_id), reclaimable: row.reclaimable === true,
  }]));
  const completed = await completedTasks(sql, plan, expectedDigest);
  const task = plan.tasks.find(({ path, dependencies }) =>
    (!claimed.has(path.taskId) || claimed.get(path.taskId)?.reclaimable === true)
    && !completed.has(path.taskId) && dependencies.every(dep => completed.has(dep)));
  return task && { task, priorRequestId: claimed.get(task.path.taskId)?.requestId };
}

async function findClaim(sql: Sql, scope: Queue['path']['scope'], requestId: string) {
  const { rows: [row] } = await sql.query(`SELECT goal_id,plan_id,task_id,plan_digest,scope_epoch,approval_id,
    c.disposition='active' AND expires_at > clock_timestamp() AND NOT EXISTS (
      SELECT 1 FROM v2.leases l WHERE (l.scope_id,l.goal_id,l.plan_id,l.task_id)=(c.scope_id,c.goal_id,c.plan_id,c.task_id)
    ) AS pre_lease
    FROM v2.scheduler_claims c WHERE (scope_id,request_id)=($1,$2)`, [scopeKey(scope), requestId]);
  return row ? { preLease: row.pre_lease === true, claim: ClaimSchema.parse({
    path: { scope, goalId: row.goal_id, planId: row.plan_id, taskId: row.task_id },
    requestId, planDigest: row.plan_digest, scopeEpoch: Number(row.scope_epoch), approvalId: row.approval_id,
  }) } : null;
}

export class Scheduler {
  constructor(private readonly broker: ConnectionBroker,
    private readonly checkClaim?: (sql: Sql) => Promise<void>,
    private readonly canAllocate?: (sql: Sql, path: PlanVersion['path']) => Promise<boolean>) {}

  claim(context: TenantContext, input: SchedulerRequest, requestId: string): Promise<SchedulerClaim | null> {
    requireWorker(context);
    const { queues } = SchedulerRequestSchema.parse(input);
    const scope = queues[0]!.path.scope;
    for (const { path } of queues) requireContext(context, path.scope, context.scopeEpoch);
    id.parse(requestId);
    const key = scopeKey(scope);
    return this.broker.run(context, dispatch, async sql => {
      // Serialize turns inside one product, then take Goal locks in canonical order.
      // Replan only locks its Goal and never acquires the scheduler turn lock.
      await sql.query('INSERT INTO v2.scheduler_turns(scope_id) VALUES ($1) ON CONFLICT DO NOTHING', [key]);
      const turn = await sql.query('SELECT last_goal_id FROM v2.scheduler_turns WHERE scope_id=$1 FOR UPDATE', [key]);
      if (turn.rows.length !== 1) return deny('scheduler_turn_unavailable');

      const found = await findClaim(sql, scope, requestId);
      if (found) {
        const { claim: prior } = found;
        const queue = queues.find(queue => samePlan(queue.path, prior.path)
          && queue.planDigest === prior.planDigest && queue.scopeEpoch === prior.scopeEpoch);
        if (!queue || !found.preLease) return null;
        const current = await currentPlan(sql, context, queue);
        if (current?.approvalId !== prior.approvalId || !await taskReady(sql, current.plan, prior.planDigest, prior.path.taskId)) return null;
        await this.checkClaim?.(sql);
        return prior;
      }

      const ordered = queues.toSorted((a, b) => a.path.goalId < b.path.goalId ? -1 : 1);
      const candidates = new Map<string, NonNullable<Awaited<ReturnType<typeof currentPlan>>>>();
      for (const queue of ordered) {
        const current = await currentPlan(sql, context, queue);
        if (current) candidates.set(queue.path.goalId, current);
      }
      const last = turn.rows[0]?.last_goal_id;
      const cursor = typeof last === 'string' ? ordered.findIndex(queue => queue.path.goalId > last) : 0;
      const start = cursor === -1 ? 0 : cursor;
      for (const { path, planDigest, scopeEpoch } of [...ordered.slice(start), ...ordered.slice(0, start)]) {
        const candidate = candidates.get(path.goalId);
        if (!candidate) continue;
        const next = await nextTask(sql, candidate.plan, planDigest);
        if (!next) continue;
        const { task, priorRequestId } = next;
        await this.checkClaim?.(sql);
        if (this.canAllocate && !await this.canAllocate(sql, path)) continue;
        const fields = [...goalKey(path), path.planId, task.path.taskId, planDigest, scopeEpoch, candidate.approvalId];
        if (priorRequestId) {
          const { rows: [result] } = await sql.query(
            'SELECT v2.reassign_scheduler_claim($1,$2,$3,$4,$5,$6,$7,$8,$9) AS replaced',
            [...fields, priorRequestId, requestId]);
          if (result?.replaced !== true) continue;
        } else {
          await sql.query(`INSERT INTO v2.scheduler_claims
            (scope_id,goal_id,plan_id,task_id,plan_digest,scope_epoch,approval_id,request_id)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, [...fields, requestId]);
        }
        await sql.query('UPDATE v2.scheduler_turns SET last_goal_id=$2 WHERE scope_id=$1', [key, path.goalId]);
        return { path: task.path, planDigest, scopeEpoch, approvalId: candidate.approvalId, requestId };
      }
      return null;
    });
  }

  admit(context: TenantContext, input: SchedulerClaim): Promise<boolean> {
    requireWorker(context);
    const claim = ClaimSchema.parse(input);
    requireContext(context, claim.path.scope, context.scopeEpoch);
    return this.broker.run(context, dispatch, async sql => {
      const current = await currentPlan(sql, context, claim);
      if (current?.approvalId !== claim.approvalId) return false;
      const found = await findClaim(sql, claim.path.scope, claim.requestId);
      if (!found?.preLease) return false;
      const { claim: saved } = found;
      if (!sameTask(saved.path, claim.path) || saved.planDigest !== claim.planDigest
          || saved.scopeEpoch !== claim.scopeEpoch || saved.approvalId !== claim.approvalId) return false;
      if (!await taskReady(sql, current.plan, claim.planDigest, claim.path.taskId)) return false;
      await this.checkClaim?.(sql);
      return true;
    });
  }
}
