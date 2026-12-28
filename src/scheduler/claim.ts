import { z } from 'zod';
import { canonicalDigest, planDigest } from '../contracts/digests.ts';
import { AgentExecutionSchema } from '../contracts/domain.ts';
import type { PlanVersion } from '../contracts/domain.ts';
import { requireContext } from '../contracts/identity.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { deny, digest, id, PlanPathSchema, revision, samePlan, sameSubject, sameTask, TaskPathSchema } from '../contracts/scope.ts';
import { goalKey, HeadSchema, latestPlanDecision, loadPlan, lockGoal, requestGoalClosed } from '../persistence/commands.ts';
import { scopeKey } from '../persistence/postgres.ts';
import type { ConnectionBroker, Sql } from '../persistence/postgres.ts';
import { proveRenewalContinuity, renewalTips } from '../persistence/renewal-continuity.ts';
import { checkClaimCheckpoint } from '../persistence/run-checkpoint.ts';
import type { GoalHeadContinuity } from '../persistence/run-checkpoint.ts';

const binding = { planDigest: digest, scopeEpoch: revision };
const QueueSchema = z.strictObject({ path: PlanPathSchema, ...binding });
export const SchedulerRequestSchema = z.strictObject({
  queues: z.array(QueueSchema).min(1).max(128),
}).refine(({ queues }) => new Set(queues.map(queue => queue.path.goalId)).size === queues.length, 'duplicate_goal_queue');
const ClaimSchema = z.strictObject({ path: TaskPathSchema, ...binding, approvalId: id, requestId: id });
export type SchedulerRequest = z.infer<typeof SchedulerRequestSchema>;
export type SchedulerClaim = z.infer<typeof ClaimSchema>;
type Queue = z.infer<typeof QueueSchema>;
export const ResumeClaimSchema = ClaimSchema.omit({ approvalId: true, requestId: true }).extend({
  predecessorRequestId: id, checkpointDigest: digest, expectedGeneration: revision, commandId: id,
});
export type ResumeClaim = z.infer<typeof ResumeClaimSchema>;
const successionSchema = z.object({
  predecessor_request_id: id, successor_request_id: id, checkpoint_digest: digest, command_id: id,
  generation: z.coerce.number().pipe(revision), logical_run_id: id, request_revision: z.coerce.number().pipe(revision.min(1)),
  successor_lease_epoch: z.coerce.number().pipe(revision.min(1)).nullish(),
});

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

async function currentPlan(sql: Sql, context: TenantContext, queue: Queue, locked?: Awaited<ReturnType<typeof lockGoal>>) {
  const { path } = queue;
  const head = locked ?? await lockGoal(sql, path);
  if (!isDispatchableGoalHead(head, path.planId, queue.scopeEpoch)) return null;
  const { plan, owner } = await loadPlan(sql, context, path, head);
  if (!samePlan(plan.path, path) || plan.scopeEpoch !== queue.scopeEpoch || planDigest(plan) !== queue.planDigest) return null;
  const approval = await latestPlanDecision(sql, path);
  if (approval?.decision !== 'approve' || !samePlan(approval.path, path) || !sameSubject(approval.owner, owner)
      || approval.planDigest !== queue.planDigest || approval.scopeEpoch !== queue.scopeEpoch
      || approval.planRevision !== plan.revision || approval.effectiveConfigDigest !== plan.effectiveConfigDigest
      || approval.grantSnapshotDigest !== plan.grantSnapshotDigest) return null;
  return { plan, approval, approvalId: approval.approvalId };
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
  return !completed.has(taskId) && predecessorsComplete(plan, task, completed);
}

function predecessorsComplete(plan: PlanVersion, task: PlanVersion['tasks'][number], completed: Set<string>) {
  return task.dependencies.every(dependency => completed.has(dependency))
    && plan.planning.contracts.every(edge => !edge.consumers.includes(task.path.taskId) || completed.has(edge.producer));
}

async function nextTask(sql: Sql, plan: PlanVersion, expectedDigest: string) {
  const claims = await sql.query(`SELECT c.task_id, c.request_id,
    c.disposition='active' AND c.expires_at <= clock_timestamp() AND NOT EXISTS (
      SELECT 1 FROM v2.leases l WHERE (l.scope_id,l.goal_id,l.plan_id,l.task_id)=(c.scope_id,c.goal_id,c.plan_id,c.task_id)
    ) AS reclaimable
    FROM v2.scheduler_claims c WHERE (c.scope_id,c.goal_id,c.plan_id)=($1,$2,$3) AND c.disposition NOT IN ('abandoned','stopped_for_successor')`,
    [...goalKey(plan.path), plan.path.planId]);
  const claimed = new Map(claims.rows.map(row => [id.parse(row.task_id), {
    requestId: id.parse(row.request_id), reclaimable: row.reclaimable === true,
  }]));
  const completed = await completedTasks(sql, plan, expectedDigest);
  const task = plan.tasks.find(task => {
    const { taskId } = task.path;
    return (!claimed.has(taskId) || claimed.get(taskId)?.reclaimable === true)
      && !completed.has(taskId) && predecessorsComplete(plan, task, completed);
  });
  return task && { task, priorRequestId: claimed.get(task.path.taskId)?.requestId };
}

export async function readSchedulerClaim(sql: Sql, scope: Queue['path']['scope'], requestId: string) {
  const { rows: [row] } = await sql.query(`SELECT goal_id,plan_id,task_id,plan_digest,scope_epoch,approval_id,disposition,
    c.expires_at <= clock_timestamp() AS expired,
    c.disposition='active' AND expires_at > clock_timestamp() AND NOT EXISTS (
      SELECT 1 FROM v2.leases l WHERE (l.scope_id,l.goal_id,l.plan_id,l.task_id)=(c.scope_id,c.goal_id,c.plan_id,c.task_id)
        AND NOT (l.state='released' AND EXISTS (SELECT 1 FROM v2.scheduler_claims stopped
          WHERE (stopped.scope_id,stopped.goal_id,stopped.plan_id,stopped.task_id)=
            (l.scope_id,l.goal_id,l.plan_id,l.task_id) AND stopped.disposition='stopped_for_successor'
            AND to_jsonb(stopped)->>'lease_id'=l.lease_id AND to_jsonb(stopped)->>'lease_epoch'=l.epoch::text))
    ) AS pre_lease
    FROM v2.scheduler_claims c WHERE (scope_id,request_id)=($1,$2)`, [scopeKey(scope), requestId]);
  return row ? { preLease: row.pre_lease === true, expired: row.expired === true, disposition: row.disposition, claim: ClaimSchema.parse({
    path: { scope, goalId: row.goal_id, planId: row.plan_id, taskId: row.task_id },
    requestId, planDigest: row.plan_digest, scopeEpoch: Number(row.scope_epoch), approvalId: row.approval_id,
  }) } : null;
}

async function lockTurn(sql: Sql, scope: string) {
  await sql.query('INSERT INTO v2.scheduler_turns(scope_id) VALUES ($1) ON CONFLICT DO NOTHING', [scope]);
  const turn = await sql.query('SELECT last_goal_id FROM v2.scheduler_turns WHERE scope_id=$1 FOR UPDATE', [scope]);
  if (turn.rows.length !== 1) return deny('scheduler_turn_unavailable');
  return turn.rows[0]?.last_goal_id;
}

export async function readClaimSuccession(sql: Sql, path: SchedulerClaim['path'], requestId: string,
  by: 'predecessor' | 'successor') {
  const column = by === 'predecessor' ? 'predecessor_request_id' : 'successor_request_id';
  const { rows: [row] } = await sql.query(`SELECT predecessor_request_id,successor_request_id,checkpoint_digest,command_id,
    generation,logical_run_id,request_revision,to_jsonb(s)->>'successor_lease_epoch' AS successor_lease_epoch
    FROM v2.scheduler_claim_successions s
    WHERE (scope_id,goal_id,plan_id,task_id,${column})=($1,$2,$3,$4,$5)`,
  [...goalKey(path), path.planId, path.taskId, requestId]);
  if (!row) return null;
  const saved = successionSchema.parse(row);
  return { predecessorRequestId: saved.predecessor_request_id, requestId: saved.successor_request_id,
    checkpointDigest: saved.checkpoint_digest, expectedGeneration: saved.generation, commandId: saved.command_id,
    logicalRunId: saved.logical_run_id, requestRevision: saved.request_revision,
    ...(saved.successor_lease_epoch != null && { leaseEpoch: saved.successor_lease_epoch }) };
}

async function hasExecutionEvidence(sql: Sql, path: SchedulerClaim['path'], predecessorRequestId: string) {
  const { rows: [row] } = await sql.query(`SELECT
    EXISTS (SELECT FROM v2.leases WHERE (scope_id,goal_id,plan_id,task_id)=($1,$2,$3,$4))
    OR EXISTS (SELECT FROM v2.executions WHERE (scope_id,goal_id,plan_id,task_id)=($1,$2,$3,$4))
    OR EXISTS (SELECT FROM v2.action_intents WHERE (scope_id,goal_id,plan_id,task_id)=($1,$2,$3,$4))
    OR EXISTS (SELECT FROM v2.delivery_attempts WHERE (scope_id,goal_id,plan_id,task_id)=($1,$2,$3,$4))
    OR EXISTS (SELECT FROM v2.effect_receipts WHERE (scope_id,goal_id,plan_id,task_id)=($1,$2,$3,$4))
    OR EXISTS (SELECT FROM v2.task_fences WHERE (scope_id,goal_id,plan_id,task_id)=($1,$2,$3,$4))
    OR EXISTS (SELECT FROM v2.g5_attempt_cancellations
      WHERE (scope_id,goal_id,plan_id,task_id,claim_request_id)=($1,$2,$3,$4,$5))
    AS needs_reconcile`, [...goalKey(path), path.planId, path.taskId, predecessorRequestId]);
  return row?.needs_reconcile !== false;
}

// The checkpointed head may have moved by run renewals alone since CP2 (#587). Every other ref stays full-digest.
function renewalContinuity(sql: Sql, request: ResumeClaim, current: NonNullable<Awaited<ReturnType<typeof currentPlan>>>,
  steps?: { count: number }): GoalHeadContinuity {
  return async (head, original, checkpoint) => {
    const edges = await proveRenewalContinuity(sql, { path: request.path, environmentId: checkpoint.environmentId,
      logicalRunId: checkpoint.logicalRunId, requestRevision: checkpoint.requestRevision, scopeEpoch: request.scopeEpoch,
      generation: request.expectedGeneration, plan: current.plan, approval: current.approval }, head, original);
    if (steps && edges) steps.count = edges.length;
    return edges !== null;
  };
}

const sameResumeBinding = (receipt: NonNullable<Awaited<ReturnType<typeof readClaimSuccession>>>, request: ResumeClaim) =>
  receipt.checkpointDigest === request.checkpointDigest && receipt.expectedGeneration === request.expectedGeneration
    && receipt.commandId === request.commandId;

export type ResumeClassification = { status: 'committed' | 'ready' | 'needs_renew' | 'drift'; reasons: string[];
  checkpoint: 'exact' | 'renewed' | null; renewalSteps: number;
  successor: { requestId: string; commandId: string; leaseEpoch?: number } | null;
  renewals: { kind: string; root: { grantId: string; revision: number; revokeEpoch: number };
    tip: { grantId: string; revision: number; revokeEpoch: number } | null; expiresAt: string | null; live: boolean }[];
  observedAt: string };

export class Scheduler {
  constructor(private readonly broker: ConnectionBroker,
    private readonly checkClaim?: (sql: Sql) => Promise<void>,
    private readonly canAllocate?: (sql: Sql, path: PlanVersion['path']) => Promise<boolean>) {}

  claim(context: TenantContext, input: SchedulerRequest, requestId: string,
    { allowReassignment = true }: { allowReassignment?: boolean } = {}): Promise<SchedulerClaim | null> {
    requireWorker(context);
    const { queues } = SchedulerRequestSchema.parse(input);
    const scope = queues[0]!.path.scope;
    for (const { path } of queues) requireContext(context, path.scope, context.scopeEpoch);
    id.parse(requestId);
    const key = scopeKey(scope);
    return this.broker.run(context, dispatch, async sql => {
      // Serialize turns inside one product, then take Goal locks in canonical order.
      // Replan only locks its Goal and never acquires the scheduler turn lock.
      const last = await lockTurn(sql, key);

      const found = await readSchedulerClaim(sql, scope, requestId);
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
      const cursor = typeof last === 'string' ? ordered.findIndex(queue => queue.path.goalId > last) : 0;
      const start = cursor === -1 ? 0 : cursor;
      for (const { path, planDigest, scopeEpoch } of [...ordered.slice(start), ...ordered.slice(0, start)]) {
        const candidate = candidates.get(path.goalId);
        if (!candidate) continue;
        const next = await nextTask(sql, candidate.plan, planDigest);
        if (!next || (!allowReassignment && next.priorRequestId)) continue;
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

  resume(context: TenantContext, input: ResumeClaim, verifyLocalAbsence?: () => Promise<boolean>, verifiedPostLease = false,
    verifyPostLease?: (sql: Sql, logicalRunId: string) => Promise<boolean>) {
    requireWorker(context);
    const request = ResumeClaimSchema.parse(input);
    const { path, planDigest, scopeEpoch, predecessorRequestId, checkpointDigest, expectedGeneration, commandId } = request;
    // Membership epoch authenticates the worker. The locked Goal head authenticates the plan epoch.
    requireContext(context, path.scope, context.scopeEpoch);
    const key = scopeKey(path.scope);
    return this.broker.run(context, dispatch, async sql => {
      const { rows: [authority] } = await sql.query('SELECT v2.claim_successor_dispatch($1,$2) AS allowed', [...goalKey(path)]);
      if (authority?.allowed !== true) return deny('scheduler_resume_denied');
      await lockTurn(sql, key);
      const prior = await readSchedulerClaim(sql, path.scope, predecessorRequestId);
      if (!prior || !sameTask(prior.claim.path, path) || prior.claim.planDigest !== planDigest
          || prior.claim.scopeEpoch !== scopeEpoch) return { status: 'stale_checkpoint' } as const;
      const head = await lockGoal(sql, path);
      if (await requestGoalClosed(sql, path, head)) return { status: 'terminal' } as const;
      if (head.plan_id !== path.planId || head.scope_epoch !== scopeEpoch) return { status: 'stale_checkpoint' } as const;
      const receipt = await readClaimSuccession(sql, path, predecessorRequestId, 'predecessor');
      if (receipt) {
        if (receipt.checkpointDigest !== checkpointDigest || receipt.expectedGeneration !== expectedGeneration) {
          return { status: 'stale_checkpoint' } as const;
        }
        // A lost ACK replays only the same tuple: checkpoint, generation and command ID (#587).
        if (!sameResumeBinding(receipt, request)) return deny('command_id_conflict');
        const claim = { ...prior.claim, requestId: receipt.requestId };
        return { ...receipt, status: 'resumed', resumeFrom: 'claim_successor', claim } as const;
      }

      const postLease = prior.disposition === 'leased' && verifiedPostLease;
      if (head.recovery_readback || head.workflow_needs_reconciliation || prior.disposition === 'succeeded'
        || !postLease && (prior.disposition === 'leased' || await hasExecutionEvidence(sql, path, predecessorRequestId))) {
        return { status: 'reconcile_required' } as const;
      }
      if (head.recovery_generation !== expectedGeneration || !postLease && prior.disposition !== 'active') {
        return { status: 'stale_checkpoint' } as const;
      }
      if (!postLease && !prior.expired) return { status: 'claim_not_expired' } as const;
      const current = await currentPlan(sql, context, request, head);
      if (current?.approvalId !== prior.claim.approvalId || !await taskReady(sql, current.plan, planDigest, path.taskId)) {
        return { status: 'stale_checkpoint' } as const;
      }
      await this.checkClaim?.(sql);
      const checkpoint = await checkClaimCheckpoint(sql, path, checkpointDigest, prior.claim,
        renewalContinuity(sql, request, current));
      if (!checkpoint) return { status: 'stale_checkpoint' } as const;
      const { reconcileRequired, logicalRunId, requestRevision } = checkpoint;
      if (postLease && verifyPostLease && !await verifyPostLease(sql, logicalRunId)) {
        return { status: 'reconcile_required' } as const;
      }
      if (!postLease && (reconcileRequired || !verifyLocalAbsence || !await verifyLocalAbsence())) {
        return { status: 'reconcile_required' } as const;
      }
      if (this.canAllocate && !await this.canAllocate(sql, path)) return { status: 'route_busy' } as const;
      const existingCommand = await sql.query('SELECT 1 FROM v2.scheduler_claim_successions WHERE (scope_id,command_id)=($1,$2)',
        [key, commandId]);
      if (existingCommand.rowCount) return deny('command_id_conflict');

      const requestId = canonicalDigest({ kind: 'claim_successor', path, predecessorRequestId, checkpointDigest, expectedGeneration });
      const fields = [...goalKey(path), path.planId, path.taskId, planDigest, scopeEpoch, current.approvalId];
      const { rows: [replacement] } = await sql.query(postLease
        ? 'SELECT v2.reassign_stopped_claim($1,$2,$3,$4,$5,$6,$7,$8,$9) AS lease_epoch'
        : 'SELECT v2.reassign_scheduler_claim($1,$2,$3,$4,$5,$6,$7,$8,$9) AS replaced', [...fields, predecessorRequestId, requestId]);
      const leaseEpoch = postLease ? z.coerce.number().pipe(revision.min(1)).safeParse(replacement?.lease_epoch).data : undefined;
      if (postLease ? leaseEpoch === undefined : replacement?.replaced !== true) return { status: 'stale_checkpoint' } as const;
      const { actorId, principalId } = context.principal.subject;
      await sql.query(`INSERT INTO v2.scheduler_claim_successions
        (scope_id,goal_id,plan_id,task_id,predecessor_request_id,successor_request_id,checkpoint_digest,generation,
          command_id,logical_run_id,request_revision,actor_id,principal_id${postLease ? ',successor_lease_epoch' : ''})
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13${postLease ? ',$14' : ''})`,
      [...fields.slice(0, 4), predecessorRequestId, requestId, checkpointDigest, expectedGeneration, commandId,
        logicalRunId, requestRevision, actorId, principalId, ...(postLease ? [leaseEpoch] : [])]);
      await sql.query('UPDATE v2.scheduler_turns SET last_goal_id=$2 WHERE scope_id=$1', [key, path.goalId]);
      return { logicalRunId, requestRevision, predecessorRequestId, requestId, checkpointDigest, expectedGeneration, commandId,
        ...(leaseEpoch !== undefined && { leaseEpoch }),
        status: 'resumed', resumeFrom: 'claim_successor', claim: { ...prior.claim, requestId } } as const;
    });
  }

  // The #544 legacy-proof verifier's CP2 check (#587 F-01): the same tuple, plan and checkpoint check as `resume`,
  // renewal continuity included. Its caller already holds the Goal row FOR UPDATE in the absence writer and waits for this
  // answer, so this reads the head without a row lock: a FOR UPDATE from the verifier's own connection would wait on that
  // writer, which waits on the verifier. The writer's lock keeps the head fixed for the duration of this read.
  // Writes nothing; the claim decision stays with `resume`.
  verifyResumeCheckpoint(context: TenantContext, input: ResumeClaim): Promise<boolean> {
    requireWorker(context);
    const request = ResumeClaimSchema.parse(input);
    const { path, planDigest, scopeEpoch, predecessorRequestId, checkpointDigest, expectedGeneration } = request;
    requireContext(context, path.scope, context.scopeEpoch);
    return this.broker.run(context, dispatch, async sql => {
      const { rows: [authority] } = await sql.query('SELECT v2.claim_successor_dispatch($1,$2) AS allowed', [...goalKey(path)]);
      if (authority?.allowed !== true) return deny('scheduler_resume_denied');
      const prior = await readSchedulerClaim(sql, path.scope, predecessorRequestId);
      if (!prior || !sameTask(prior.claim.path, path) || prior.claim.planDigest !== planDigest
          || prior.claim.scopeEpoch !== scopeEpoch) return false;
      const { rows: heads } = await sql.query('SELECT * FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2)', [...goalKey(path)]);
      if (heads.length !== 1) return false;
      const head = HeadSchema.parse(heads[0]);
      if (head.plan_id !== path.planId || head.scope_epoch !== scopeEpoch || head.recovery_generation !== expectedGeneration) return false;
      const current = await currentPlan(sql, context, request, head);
      if (!current || current.approvalId !== prior.claim.approvalId) return false;
      return !!await checkClaimCheckpoint(sql, path, checkpointDigest, prior.claim, renewalContinuity(sql, request, current));
    });
  }

  // Read-only twin of `resume` for the host kit (#587): the same tuple, receipt, head, plan and checkpoint checks
  // (including renewal continuity) plus the three renewal tips, in one READ ONLY snapshot with no turn lock, no Goal
  // lock and no write. `committed`: the receipt for exactly this tuple exists, resume replays it. `ready`: no receipt,
  // the checkpoint holds and every tip is live. `needs_renew`: the same, but a tip has expired. `drift`: anything else.
  // Claim expiry, lease, execution evidence and local absence remain `resume`'s own checks.
  classifyResume(context: TenantContext, input: ResumeClaim): Promise<ResumeClassification> {
    requireWorker(context);
    const request = ResumeClaimSchema.parse(input);
    const { path, planDigest, scopeEpoch, predecessorRequestId, checkpointDigest, expectedGeneration } = request;
    requireContext(context, path.scope, context.scopeEpoch);
    return this.broker.run(context, { ...dispatch, readOnly: true }, async sql => {
      const { rows: [authority] } = await sql.query('SELECT v2.claim_successor_dispatch($1,$2) AS allowed', [...goalKey(path)]);
      if (authority?.allowed !== true) return deny('scheduler_resume_denied');
      const observedAt = z.date().parse((await sql.query('SELECT clock_timestamp() AS now')).rows[0]?.now);
      const report = (status: ResumeClassification['status'], reasons: string[],
        extra: Partial<Omit<ResumeClassification, 'status' | 'reasons' | 'observedAt'>> = {}): ResumeClassification =>
        ({ status, reasons, checkpoint: null, renewalSteps: 0, successor: null, renewals: [], ...extra,
          observedAt: observedAt.toISOString() });
      const prior = await readSchedulerClaim(sql, path.scope, predecessorRequestId);
      if (!prior || !sameTask(prior.claim.path, path) || prior.claim.planDigest !== planDigest
          || prior.claim.scopeEpoch !== scopeEpoch) return report('drift', ['predecessor_claim']);
      const { rows: heads } = await sql.query('SELECT * FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2)', [...goalKey(path)]);
      const head = heads.length === 1 ? HeadSchema.parse(heads[0]) : deny('goal_unavailable');
      if (await requestGoalClosed(sql, path, head)) return report('drift', ['terminal']);
      if (head.plan_id !== path.planId || head.scope_epoch !== scopeEpoch) return report('drift', ['goal_head_binding']);
      const receipt = await readClaimSuccession(sql, path, predecessorRequestId, 'predecessor');
      if (receipt) {
        if (!sameResumeBinding(receipt, request)) return report('drift', ['receipt_binding']);
        return report('committed', [], { successor: { requestId: receipt.requestId, commandId: receipt.commandId,
          ...(receipt.leaseEpoch !== undefined && { leaseEpoch: receipt.leaseEpoch }) } });
      }
      if (head.recovery_generation !== expectedGeneration) return report('drift', ['recovery_generation']);
      const current = await currentPlan(sql, context, request, head);
      if (!current || current.approvalId !== prior.claim.approvalId) return report('drift', ['plan_binding']);
      const steps = { count: 0 };
      if (!await checkClaimCheckpoint(sql, path, checkpointDigest, prior.claim, renewalContinuity(sql, request, current, steps))) {
        return report('drift', ['checkpoint']);
      }
      const checkpoint = steps.count ? 'renewed' : 'exact';
      const renewals = (await renewalTips(sql, { path, plan: current.plan, approval: current.approval })).map(({ kind, root, tip }) => ({
        kind, root: { grantId: root.grantId, revision: root.revision, revokeEpoch: root.revokeEpoch },
        tip: tip ? { grantId: tip.grantId, revision: tip.revision, revokeEpoch: tip.revokeEpoch } : null,
        expiresAt: tip?.expiresAt ?? null, live: tip !== undefined && Date.parse(tip.expiresAt) > observedAt.getTime() }));
      const extra = { checkpoint, renewalSteps: steps.count, renewals } as const;
      const broken = renewals.filter(renewal => !renewal.tip);
      if (broken.length) return report('drift', broken.map(renewal => 'renewal_chain:' + renewal.kind), extra);
      const expired = renewals.filter(renewal => !renewal.live);
      return report(expired.length ? 'needs_renew' : 'ready', expired.map(renewal => 'renewal_expired:' + renewal.kind), extra);
    });
  }

  admit(context: TenantContext, input: SchedulerClaim): Promise<boolean> {
    requireWorker(context);
    const claim = ClaimSchema.parse(input);
    requireContext(context, claim.path.scope, context.scopeEpoch);
    return this.broker.run(context, dispatch, async sql => {
      const current = await currentPlan(sql, context, claim);
      if (current?.approvalId !== claim.approvalId) return false;
      const found = await readSchedulerClaim(sql, claim.path.scope, claim.requestId);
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
