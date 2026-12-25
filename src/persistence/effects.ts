import { preLeaseFenceBound, readPilotFence } from '../temporal/pilot-fence.ts';
import { RouteBinding } from '../reasoning/routes.ts';
import { requirePlanCritique } from '../planning/critique-ledger.ts';
import { z } from 'zod';
import { apiReserveMicros } from './benchmark.ts';
import { g5EffectiveBase, requireReplanReconciliation, verifiedBase } from './replan.ts';
import type { PlanVersion } from '../contracts/domain.ts';
import { requireEffect, EffectAuthoritySchema } from '../contracts/admission.ts';
import type { EffectAuthority } from '../contracts/admission.ts';
import { ActionIntentSchema, AgentExecutionSchema, ApprovalSchema, DeliveryAttemptSchema, LeaseSchema,
  RiskSchema } from '../contracts/domain.ts';
import type { ActionIntent, DeliveryAttempt } from '../contracts/domain.ts';
import { canonicalDigest, canonicalize } from '../contracts/digests.ts';
import { GrantSchema, ToolManifestSchema } from '../contracts/expansion.ts';
import type { Grant, GrantRef, Resource, ToolManifest } from '../contracts/expansion.ts';
import { deny, DomainDenial, EvidenceRefSchema, ExecutionIsolationSchema, id, sameRun } from '../contracts/scope.ts';
import type { TaskPath } from '../contracts/scope.ts';
import type { PolicyBinding } from '../contracts/policy.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { requireContext } from '../contracts/identity.ts';
import { RemoteObservationSchema, transitionAction } from '../contracts/transitions.ts';
import { requireUsageRun, UsageInvocationSchema } from '../contracts/usage.ts';
import type { UsageInvocation } from '../contracts/usage.ts';
import { transactionIO, withTimeout } from './postgres.ts';
import type { ConnectionBroker, Sql } from './postgres.ts';
import { assertControlGrant, databaseTime, goalKey, HeadSchema, loadPlan, lockGoal, reasoningTrigger, resolvePlanBindings } from './commands.ts';
import type { PlanState, ResolvePlanDigests } from './commands.ts';
import { requireGitHubEffect } from './github-effect-guard.ts';
import { ingressRequest } from './ingress-policy.ts';
import type { IngressPolicy } from './ingress-policy.ts';
import { PolicyProofDenied } from './policy.ts';
import type { PolicyGate } from './policy.ts';
import type { PilotFenceQuery, PilotFenceResult } from '../temporal/ingress.ts';
import type { DispatchPhase, GoalRef, Turn } from '../temporal/workflows/protocol.ts';

type Observation = Exclude<z.infer<typeof RemoteObservationSchema>, { kind: 'dispatch' }>;
type DispatchObservation = Extract<Observation, { kind: 'single_match' | 'response_lost' }>;
export type EffectFenceToken = Readonly<{ leaseId: string; leaseEpoch: number; attemptId: string }>;
export async function dispatchResponse<T>(invoke: () => Promise<T>): Promise<{ kind: 'received'; value: T } | { kind: 'response_lost' }> {
  try { return { kind: 'received', value: await invoke() }; }
  catch { return { kind: 'response_lost' }; }
}

const invokeTimeoutSchema = z.int().positive().max(2_147_483_647);
const attemptKey = (attempt: DeliveryAttempt) => [...goalKey(attempt.path), attempt.path.planId, attempt.path.taskId,
  attempt.path.executionRunId, attempt.logicalActionId, attempt.deliveryAttemptId];
const reconcileRequest = { purpose: 'execution', action: 'read' } as const;

export function reconcileTaskResource({ scope, goalId, planId, taskId }: TaskPath): Resource {
  return { kind: 'task', scope, resourceId: canonicalDigest({ goalId, planId, taskId }) };
}

type EffectFacts = Pick<EffectAuthority, 'currentRepositoryRevision' | 'currentRisk' | 'grants'> & {
  budgetAuthorized: boolean;
  reasoning?: { triggerRevision: number; prePlan: boolean; expiresAt: Date; turn?: Turn };
};
export type EffectReadout = {
  sql: Sql; head: Awaited<ReturnType<typeof lockGoal>>; attempt: DeliveryAttempt;
  invocation: UsageInvocation; manifest: ToolManifest | null;
};
type EffectState = { head: EffectReadout['head']; plan: PlanState; prePlan: boolean };
// The resolver runs inside each #43 authority check with the Goal and denial gate locked.
export type ResolveEffect = (context: TenantContext, intent: ActionIntent, args: unknown, state: PlanState,
  readout: EffectReadout) => Promise<EffectFacts>;
export type CheckWorkflowDispatch = (ref: GoalRef, phase?: DispatchPhase, turn?: Turn) => Promise<boolean>;
export type EffectsPolicy = Pick<IngressPolicy, 'grant'> & {
  gate: Pick<PolicyGate, 'authorizeIn' | 'checkIn' | 'withAuthorizedIn' | 'requireAuthorizedOperation'>;
};

export function requireEffectsPolicy(policy: EffectsPolicy): void {
  if (!policy?.gate || typeof policy.grant !== 'function' || typeof policy.gate.authorizeIn !== 'function'
      || typeof policy.gate.checkIn !== 'function' || typeof policy.gate.withAuthorizedIn !== 'function'
      || typeof policy.gate.requireAuthorizedOperation !== 'function') return deny('effect_policy_required');
}

function reconcileBinding(row: Record<string, unknown>):
  Extract<PolicyBinding, { kind: 'attempt' | 'legacy_attempt' }> {
  const attemptId = id.parse(row.attempt_id);
  if (row.lease_id === null && row.lease_epoch === null) return { kind: 'legacy_attempt', attemptId };
  if (typeof row.lease_id !== 'string' || row.lease_epoch === null) return deny('effect_reconciliation_required');
  return { kind: 'attempt', attemptId, leaseId: row.lease_id, leaseEpoch: Number(row.lease_epoch) };
}

async function effectPolicyProof<T>(load: () => Promise<T>): Promise<T> {
  try {
    return await load();
  } catch (error) {
    if (error instanceof DomainDenial) throw new PolicyProofDenied(error.message);
    throw error;
  }
}

export class Effects {
  constructor(private readonly broker: ConnectionBroker, private readonly resolve: ResolveEffect,
    private readonly resolvePlanDigests: ResolvePlanDigests, private readonly policy: EffectsPolicy,
    private readonly checkWorkflowDispatch?: CheckWorkflowDispatch) {
    requireEffectsPolicy(policy);
  }

  async dispatch(context: TenantContext, requested: ActionIntent, attemptInput: DeliveryAttempt, args: unknown,
    invoke: (attempt: DeliveryAttempt, token: EffectFenceToken, signal: AbortSignal,
      checkLease: (signal: AbortSignal) => Promise<void>) => Promise<DispatchObservation>,
    options: { invokeTimeoutMs?: number; prePlan?: boolean; recoveryShared?: boolean } = {}): Promise<'confirmed' | 'unknown'> {
    const intent = ActionIntentSchema.parse(requested);
    const attempt = DeliveryAttemptSchema.parse(attemptInput);
    requireContext(context, attempt.path.scope, context.scopeEpoch);
    if (!sameRun(attempt.path, intent.path) || attempt.logicalActionId !== intent.logicalActionId) return deny('attempt_binding_mismatch');
    const boundArgs = z.json().parse(JSON.parse(canonicalize(1, args)));
    const invokeTimeoutMs = invokeTimeoutSchema.parse(options.invokeTimeoutMs ?? 30_000);
    const keys = attemptKey(attempt);
    const capability = intent.approvedAction.capability;
    const prePlan = options.prePlan === true;
    const operation = prePlan ? 'effect.preplan_read' : 'effect.dispatch';
    const purpose = capability.purpose === 'verify' ? 'verify' : prePlan ? 'reason' : 'execution';
    const brokerRequest: { purpose: typeof purpose; action: 'read'; recoveryShared?: true } = options.recoveryShared === true
      ? { purpose, action: 'read', recoveryShared: true } : { purpose, action: 'read' };
    const gate: EffectsPolicy['gate'] = this.policy.gate;
    const { scope, goalId, planId, taskId } = intent.path;
    const buildRequest = () => ingressRequest(this.policy, context, operation, capability.resource, purpose, {
      correlationId: attempt.deliveryAttemptId, expectedRevision: intent.expectedRevision,
      approval: { path: { scope, goalId, planId }, taskId, planDigest: intent.planDigest },
    }, capability.purpose === purpose && capability.action === (operation === 'effect.dispatch' ? 'dispatch' : 'read')
      ? intent.approvedAction.grant : undefined);
    const proof = async (sql: Sql, state: EffectState, prior: Record<string, unknown> | undefined, now: string) => {
      // The route only selects the registry operation. The locked Goal decides which mode is valid.
      if (state.prePlan !== prePlan) return deny('current_owner_approval_required');
      const authorized = await this.#authorize(sql, context, intent, attempt, boundArgs, state, prior, now);
      return { ...authorized, head: state.head };
    };
    const approval = (authorized: Awaited<ReturnType<typeof proof>>) => ({ approval: {
      kind: 'effect' as const, effect: authorized.authority, arguments: boundArgs,
      ...(authorized.verifiedBaseRevision && { verifiedBaseRevision: authorized.verifiedBaseRevision }),
    } });
    const claim = await this.broker.run(context, brokerRequest, async sql => {
      let prior: Record<string, unknown> | undefined;
      let authorized: Awaited<ReturnType<typeof proof>> | undefined;
      const request = await buildRequest();
      await gate.checkIn(sql, context, request, { kind: 'explain' }, { load: (_sql, _request, snapshot) => effectPolicyProof(async () => {
        const state = await this.#state(sql, context, intent);
        prior = await this.#latest(sql, attempt);
        const expected = prior ? Number(prior.sequence) + 1 : 1;
        if (expected !== attempt.sequence || (prior && prior.status !== 'absent')) return deny('effect_reconciliation_required');
        authorized = await proof(sql, state, prior, snapshot.now);
        return approval(authorized);
      }) });
      if (!authorized) return deny('operation_not_authorized');
      const token: EffectFenceToken = Object.freeze({ ...authorized.lease, attemptId: attempt.deliveryAttemptId });
      await sql.query(`INSERT INTO v2.delivery_attempts
        (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id,sequence,invocation_id,body,lease_id,lease_epoch)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
      [...keys, attempt.sequence, authorized.invocation, attempt, token.leaseId, token.leaseEpoch]);
      return { prior, invocation: authorized.invocation, reasoning: authorized.reasoning, token };
    });

    const binding = { kind: 'attempt', ...claim.token } as const;
    const pendingProof = async (sql: Sql, now: string) => {
      const state = await this.#state(sql, context, intent);
      const authorized = await proof(sql, state, claim.prior, now);
      this.#requireClaim(authorized, claim);
      await this.#requirePending(sql, attempt, claim.token, false);
      return authorized;
    };
    const checkPending = (sql: Sql, request: Awaited<ReturnType<typeof buildRequest>>) =>
      gate.checkIn(sql, context, request, binding, {
        load: (_sql, _request, snapshot) => effectPolicyProof(async () => approval(await pendingProof(sql, snapshot.now))),
      });
    await this.broker.run(context, brokerRequest, async sql => checkPending(sql, await buildRequest()));

    const input = structuredClone(attempt);
    const launchBy = await this.broker.run(context, brokerRequest, async sql => {
      const request = await buildRequest();
      let start: Awaited<ReturnType<typeof pendingProof>> | undefined;
      const decision = await gate.authorizeIn(sql, context, request, binding, {
        load: (_sql, _request, snapshot) => effectPolicyProof(async () => {
          start = await pendingProof(sql, snapshot.now);
          return approval(start);
        }),
      });
      if (!start || !decision.epoch || !decision.grant) return deny('operation_not_authorized');
      const { expiresAt, head, reasoning, businessGrant } = start;
      const windowDeadline = expiresAt && !reasoning ? new Date(expiresAt.getTime() - invokeTimeoutMs) : expiresAt;
      const epoch = decision.epoch;
      const registryGrant = decision.grant;
      return gate.withAuthorizedIn(sql, operation, decision, async token => {
        gate.requireAuthorizedOperation(token, operation, capability.resource, epoch);
        await this.#requireWorkflowDispatch(head, reasoning);
        const deadline = await this.#start(sql, attempt, claim.token, invokeTimeoutMs, windowDeadline, operation, registryGrant, businessGrant);
        if (deadline !== null) return deadline;
        // A grant that expired during workflow I/O needs its denial recorded after the start transaction rolls back.
        await checkPending(sql, request);
        return deny('stale_lease_or_execution');
      });
    });
    const response = await dispatchResponse(async () => {
      if (performance.now() > launchBy) return undefined;
      const checkLease = (signal: AbortSignal) => this.broker.run(context, brokerRequest, async sql => {
        const lease = await this.#lockLease(sql, attempt, claim.token.leaseId);
        if (!await this.#leaseCurrent(sql, lease, claim.token.leaseEpoch)) return deny('stale_lease_or_execution');
        await this.#requirePending(sql, attempt, claim.token, true);
      }, signal);
      return RemoteObservationSchema.parse(await withTimeout(signal => invoke(input, claim.token, signal, checkLease),
        invokeTimeoutMs, 'effect_invoke_timeout'));
    });
    const observation: DispatchObservation = response.kind === 'received' && response.value?.kind === 'single_match'
      ? response.value : { kind: 'response_lost' };

    return this.broker.run(context, brokerRequest, async sql => {
      const head = await lockGoal(sql, attempt.path);
      if (head.scope_epoch !== intent.scopeEpoch
          || (claim.reasoning?.prePlan ? !await reasoningTrigger(sql, attempt.path, intent.expectedRevision, head)
            : head.plan_id !== attempt.path.planId)) return deny('effect_reconciliation_required');
      await this.#lockLease(sql, attempt, claim.token.leaseId);
      await this.#requirePending(sql, attempt, claim.token, true);
      return this.#receipt(sql, attempt, 'dispatched', observation, 1,
        observation.kind === 'single_match' ? claim.token : undefined);
    });
  }

  #reconcileRequest(context: TenantContext, path: TaskPath) {
    requireContext(context, path.scope, context.scopeEpoch);
    return ingressRequest(this.policy, context, 'effect.reconcile', reconcileTaskResource(path), reconcileRequest.purpose);
  }

  async checkReconcile(context: TenantContext, path: TaskPath, work?: (sql: Sql) => Promise<void>): Promise<void> {
    await this.broker.run(context, reconcileRequest, async sql => {
      const request = await this.#reconcileRequest(context, path);
      await this.policy.gate.checkIn(sql, context, request, { kind: 'explain' });
      await work?.(sql);
    });
  }

  async reconcile(context: TenantContext, attemptInput: DeliveryAttempt,
    readback: (attempt: DeliveryAttempt) => Promise<Observation>,
    commitReadback?: (sql: Sql, observation: Observation) => Promise<void>): Promise<string> {
    const attempt = DeliveryAttemptSchema.parse(attemptInput);
    const pending = await this.broker.run(context, reconcileRequest, async sql => {
      const request = await this.#reconcileRequest(context, attempt.path);
      await this.policy.gate.checkIn(sql, context, request, { kind: 'explain' });
      // Dispatch and reconciliation serialize on the Goal row before reading the attempt.
      await lockGoal(sql, attempt.path);
      const latest = await this.#reconcilable(sql, attempt);
      const binding = reconcileBinding(latest);
      await this.policy.gate.authorizeIn(sql, context, request, binding);
      return { binding, request };
    });
    const observation = RemoteObservationSchema.parse(await readback(structuredClone(attempt)));
    if (observation.kind === 'dispatch' || observation.kind === 'response_lost') return deny('readback_unavailable');
    return this.broker.run(context, reconcileRequest, async sql => {
      await this.policy.gate.checkIn(sql, context, pending.request, pending.binding);
      await lockGoal(sql, attempt.path);
      if (pending.binding.kind === 'attempt') await this.#lockLease(sql, attempt, pending.binding.leaseId);
      const latest = await this.#reconcilable(sql, attempt);
      if (canonicalDigest(reconcileBinding(latest)) !== canonicalDigest(pending.binding)) {
        return deny('effect_reconciliation_required');
      }
      await commitReadback?.(sql, observation);
      if (latest.status === null) await this.#receipt(sql, attempt, 'dispatched', { kind: 'response_lost' }, 1);
      if (latest.status === 'quarantined' && observation.kind === 'ambiguous') return 'quarantined';
      return this.#receipt(sql, attempt, latest.status === 'quarantined' ? 'quarantined' : 'unknown', observation,
        latest.receipt_sequence ? Number(latest.receipt_sequence) + 1 : 2);
    });
  }

  async #requireWorkflowDispatch(head: EffectReadout['head'], reasoning: EffectFacts['reasoning']) {
    const { workflow_phase, workflow_lineage, workflow_key } = head;
    if (!workflow_phase && !workflow_lineage && !workflow_key) return;
    const check = this.checkWorkflowDispatch;
    const phase = reasoning?.prePlan ? 'reasoning' : 'executing';
    const dispatchPhase = reasoning && phase === 'executing' ? 'approved_reasoning' : phase;
    if (workflow_phase !== phase || !workflow_lineage || !workflow_key || !check
        || !await transactionIO(() => check({ goal: workflow_key, lineage: workflow_lineage }, dispatchPhase, reasoning?.turn))) {
      return deny('workflow_recovery_required');
    }
  }

  #requireClaim(authorized: { invocation: string; reasoning?: EffectFacts['reasoning']; lease: Pick<EffectFenceToken, 'leaseId' | 'leaseEpoch'> },
    claim: { invocation: string; token: EffectFenceToken; reasoning?: EffectFacts['reasoning'] }) {
    if (authorized.invocation !== claim.invocation || authorized.reasoning?.prePlan !== claim.reasoning?.prePlan
        || authorized.reasoning?.triggerRevision !== claim.reasoning?.triggerRevision
        || authorized.reasoning?.expiresAt.getTime() !== claim.reasoning?.expiresAt.getTime()
        || authorized.reasoning?.turn?.generation !== claim.reasoning?.turn?.generation
        || authorized.reasoning?.turn?.incidentId !== claim.reasoning?.turn?.incidentId
        || authorized.reasoning?.turn?.trigger.token !== claim.reasoning?.turn?.trigger.token) return deny('budget_reservation_unavailable');
    if (authorized.lease.leaseId !== claim.token.leaseId || authorized.lease.leaseEpoch !== claim.token.leaseEpoch) {
      return deny('stale_lease_or_execution');
    }
  }

  async #requirePending(sql: Sql, attempt: DeliveryAttempt, token: EffectFenceToken, started: boolean) {
    const latest = await this.#latest(sql, attempt);
    if (latest?.attempt_id !== token.attemptId || latest.status !== null || latest.lease_id !== token.leaseId
        || Number(latest.lease_epoch) !== token.leaseEpoch || (latest.started_at !== null) !== started) {
      return deny('effect_reconciliation_required');
    }
  }

  async #start(sql: Sql, attempt: DeliveryAttempt, token: EffectFenceToken, timeoutMs: number, expiresAt: Date | null,
    operation: 'effect.dispatch' | 'effect.preplan_read', registry: GrantRef, business: Grant) {
    // Both grant proofs use the UPDATE's statement time, after workflow I/O. Carry the
    // earliest launch deadline through commit along with the remaining lease budget.
    const { resource, action, purpose, capabilityId } = business.capability;
    const beforeUpdate = performance.now();
    const result = await sql.query(`WITH registry AS (
        SELECT min((body->>'expiresAt')::timestamptz) AS expires_at
        FROM v2.policy_caller_grants($1,$12,$13,$14,$15,$16,$17) HAVING count(*) > 0
      ), instant AS (SELECT clock_timestamp() AS now,
        LEAST(registry.expires_at, $18::timestamptz, $11::timestamptz) AS deadline FROM registry)
      UPDATE v2.delivery_attempts a SET started_at=instant.now FROM v2.leases l CROSS JOIN instant
      WHERE (a.scope_id,a.goal_id,a.plan_id,a.task_id,a.run_id,a.action_id,a.attempt_id)=($1,$2,$3,$4,$5,$6,$7)
        AND a.started_at IS NULL AND a.lease_id=$8 AND a.lease_epoch=$9
        AND (l.scope_id,l.goal_id,l.plan_id,l.task_id,l.run_id,l.lease_id,l.epoch)=($1,$2,$3,$4,$5,$8,$9)
        AND l.state='held' AND l.expires_at >= instant.now + $10::integer * interval '1 millisecond'
        AND instant.now < instant.deadline
        AND v2.control_grant($1,$19,$20,$21,$22,$23,$15,$16,$24,$25,$26,$27,NULL,NULL,NULL)
      RETURNING (extract(epoch FROM LEAST(l.expires_at - $10::integer * interval '1 millisecond',
        instant.deadline) - instant.now) * 1000)::double precision AS remaining_ms`,
    [...attemptKey(attempt), token.leaseId, token.leaseEpoch, timeoutMs, expiresAt, registry.grantId, registry.revision,
      registry.revokeEpoch, resource.kind, resource.resourceId, operation, business.expiresAt, business.grantId, business.revision,
      business.revokeEpoch, business.grantee.actorId, business.grantee.principalId, action, purpose, capabilityId, business.policyVersion]);
    if (result.rowCount !== 1) return null;
    // Charge elapsed commit/transport time conservatively without comparing host and database clocks.
    return beforeUpdate + z.number().parse(result.rows[0]?.remaining_ms);
  }

  async #reconcilable(sql: Sql, attempt: DeliveryAttempt) {
    const latest = await this.#latest(sql, attempt);
    if (latest?.attempt_id !== attempt.deliveryAttemptId || canonicalDigest(latest.body) !== canonicalDigest(attempt)
        || (latest.status !== null && latest.status !== 'unknown' && latest.status !== 'quarantined')) return deny('effect_reconciliation_required');
    return latest;
  }

  async #lockLease(sql: Sql, attempt: DeliveryAttempt, leaseId: string) {
    return (await sql.query(`SELECT epoch, state, expires_at FROM v2.leases
      WHERE (scope_id,goal_id,plan_id,task_id,run_id,lease_id) = ($1,$2,$3,$4,$5,$6) FOR SHARE`,
    [...attemptKey(attempt).slice(0, 5), leaseId])).rows[0];
  }

  async #leaseCurrent(sql: Sql, row: Record<string, unknown> | undefined, epoch: number) {
    return row?.state === 'held' && Number(row.epoch) === epoch
      && z.date().parse(row.expires_at).getTime() > Date.parse(await databaseTime(sql));
  }

  async #state(sql: Sql, context: TenantContext, intent: ActionIntent) {
    const head = await lockGoal(sql, intent.path);
    if (head.workflow_fenced || head.recovery_readback || (head.workflow_resume_sequence != null
        && head.workflow_resume_sequence > head.workflow_sequence)) return deny('workflow_recovery_required');
    const prePlan = head.workflow_phase === 'reasoning' && !head.admission_open && head.plan_id !== intent.path.planId;
    if (!head.admission_open && !prePlan) return deny('current_owner_approval_required');
    return { head, prePlan, plan: await loadPlan(sql, context, intent.path, head, prePlan ? intent.path.planId : head.plan_id) };
  }

  async #latest(sql: Sql, attempt: DeliveryAttempt) {
    const result = await sql.query(`SELECT a.attempt_id, a.sequence, a.body, a.lease_id, a.lease_epoch, a.started_at,
      r.status, r.sequence AS receipt_sequence, r.evidence_id, r.evidence_revision, r.evidence_digest
      FROM v2.delivery_attempts a LEFT JOIN LATERAL (
        SELECT status,sequence,evidence_id,evidence_revision,evidence_digest FROM v2.effect_receipts r
        WHERE (r.scope_id,r.goal_id,r.plan_id,r.task_id,r.run_id,r.action_id,r.attempt_id) =
          (a.scope_id,a.goal_id,a.plan_id,a.task_id,a.run_id,a.action_id,a.attempt_id)
        ORDER BY r.sequence DESC LIMIT 1
      ) r ON true
      WHERE (a.scope_id,a.goal_id,a.plan_id,a.task_id,a.run_id,a.action_id) = ($1,$2,$3,$4,$5,$6)
      ORDER BY a.sequence DESC LIMIT 1`, attemptKey(attempt).slice(0, 6));
    return result.rows[0];
  }

  async #authorize(sql: Sql, context: TenantContext, intent: ActionIntent, attempt: DeliveryAttempt,
    args: unknown, state: EffectState, prior: Record<string, unknown> | undefined,
    policyTime: string) {
    const keys = attemptKey(attempt).slice(0, 6);
    if ((await sql.query(`SELECT 1 FROM v2.task_fences WHERE (scope_id,goal_id,plan_id,task_id)=($1,$2,$3,$4)`,
      keys.slice(0, 4))).rowCount) return deny('superseded_task_fenced');
    const row = (await sql.query(`SELECT i.body AS intent,i.invocation_id,e.body AS execution,l.body AS lease,b.body AS isolation,
      l.epoch AS lease_epoch,l.state AS lease_state,l.expires_at AS lease_expiry,to_jsonb(l)->>'launch_intent' IS NOT NULL AS g5_launch
      FROM v2.action_intents i JOIN v2.executions e USING (scope_id,goal_id,plan_id,task_id,run_id)
      JOIN v2.leases l ON (l.scope_id,l.goal_id,l.plan_id,l.task_id,l.run_id,l.lease_id) =
        (i.scope_id,i.goal_id,i.plan_id,i.task_id,i.run_id,e.body#>>'{isolation,leaseId}')
      JOIN v2.execution_bindings b ON (b.scope_id,b.worktree_id,b.lease_id) = (l.scope_id,l.worktree_id,l.lease_id)
      WHERE (i.scope_id,i.goal_id,i.plan_id,i.task_id,i.run_id,i.action_id) = ($1,$2,$3,$4,$5,$6)`, keys)).rows[0];
    if (!row) return deny('missing_effect_artifact_or_lease');
    const recorded = ActionIntentSchema.parse(row.intent);
    const execution = AgentExecutionSchema.parse(row.execution);
    const isolation = ExecutionIsolationSchema.parse(row.isolation);
    const lease = LeaseSchema.parse(row.lease);
    const leaseExpiry = z.date().parse(row.lease_expiry).getTime();
    if (row.lease_state !== 'held' || Number(row.lease_epoch) !== lease.epoch
      || leaseExpiry <= Date.parse(await databaseTime(sql))) return deny('stale_lease_or_execution');
    const checkedIntent: ActionIntent = prior ? { ...recorded, state: 'absent', remoteObservation: EvidenceRefSchema.parse({
      evidenceId: prior.evidence_id, revision: Number(prior.evidence_revision), digest: prior.evidence_digest,
    }) } : recorded;
    if (canonicalDigest(intent) !== canonicalDigest(checkedIntent)) return deny('intent_binding_mismatch');

    const approvals = (await sql.query(`SELECT DISTINCT ON (a.task_id) a.body FROM v2.approvals a
      WHERE (a.scope_id,a.goal_id,a.plan_id) = ($1,$2,$3) AND (a.task_id IS NULL OR a.task_id=$4)
        AND a.body->>'decision' IN ('approve','reject')
      ORDER BY a.task_id, a.decision_sequence DESC`, keys.slice(0, 4))).rows.map(row => ApprovalSchema.parse(row.body));
    const approval = approvals.find(a => a.taskId === null) ?? null;
    const taskApproval = approvals.find(a => a.taskId === intent.path.taskId) ?? null;
    const pin = intent.approvedAction.tool;
    const manifest = pin && (await sql.query(`SELECT t.body FROM v2.tool_manifests t JOIN v2.tool_enablement e
      USING (scope_id,manifest_id,manifest_version) WHERE t.scope_id=$1 AND t.manifest_id=$2 AND t.manifest_version=$3
      AND e.enabled AND t.digest=$4`, [keys[0], pin.manifestId, pin.manifestVersion, pin.manifestHash])).rows[0];
    const reserved = (await sql.query(`SELECT r.body FROM v2.usage_reservations r JOIN v2.usage_ledger l
      USING (scope_id,invocation_id,account_id)
      WHERE (r.scope_id,r.goal_id,r.plan_id,r.task_id,r.run_id)=($1,$2,$3,$4,$5)
        AND r.body#>>'{work,deliveryAttemptId}'=$6 AND l.kind='reservation'
        AND NOT EXISTS (SELECT 1 FROM v2.usage_ledger s WHERE (s.scope_id,s.invocation_id,s.kind)=(r.scope_id,r.invocation_id,'settlement'))`,
    [...keys.slice(0, 5), attempt.deliveryAttemptId])).rows;
    if (reserved.length !== 1) return deny('budget_reservation_unavailable');
    const invocation = UsageInvocationSchema.parse(reserved[0]?.body);
    requireUsageRun(invocation, intent.path);
    if ((!prior && (row.invocation_id !== invocation.invocationId || execution.invocationId !== invocation.invocationId))
      || invocation.work.kind !== 'execution' || invocation.work.fixRoundId !== intent.fixRoundId) {
      return deny('budget_reservation_unavailable');
    }
    const registeredTool = manifest ? ToolManifestSchema.parse(manifest.body) : null;
    const g3Judge = invocation.agentRole === 'benchmark-judge' || intent.approvedAction.capability.purpose === 'benchmark-judge';
    let apiWindowExpiry: Date | null = null;
    if (g3Judge || invocation.route === 'api') {
      const prepared = g3Judge ? undefined : (await sql.query(`SELECT body->'routeBinding' AS route_binding FROM v2.reasoning_turns
        WHERE (scope_id,goal_id,sequence,stage,invocation_id)=($1,$2,$3,'prepared',$4)`,
      [...keys.slice(0, 2), intent.expectedRevision, invocation.invocationId])).rows[0];
      const route = prepared && RouteBinding.optional().parse(prepared.route_binding ?? undefined)?.route;
      const reserve = apiReserveMicros(invocation, route);
      if (reserve === null || g3Judge !== (invocation.phase === 'evaluate')
          || intent.approvedAction.tool?.destination !== 'openrouter' || !intent.approvedAction.capability.exportAllowed) {
        return deny('invalid_g3_reservation_route');
      }
      const g3 = await sql.query(`SELECT v2.lock_g2_window(w.window_id) AS ends_at FROM v2.g3_reservations r JOIN v2.reasoning_windows w
        USING (scope_id,window_id) WHERE r.scope_id=v2.selected_scope() AND r.invocation_id=$1
        AND r.micros = $2 AND w.lane='g3' AND clock_timestamp() < w.ends_at
        AND clock_timestamp() >= w.starts_at`, [invocation.invocationId, reserve]);
      if (!g3.rows[0]?.ends_at) return deny('g3_window_unavailable');
      apiWindowExpiry = z.date().parse(g3.rows[0]?.ends_at);
    }
    const effectFacts = await transactionIO(() => this.resolve(context, intent, args, state.plan,
      { sql, head: state.head, attempt, invocation, manifest: registeredTool }));
    const { budgetAuthorized, reasoning, ...facts } = effectFacts;
    if (budgetAuthorized !== true) return deny('budget_policy_denied');
    if (state.prePlan !== (reasoning?.prePlan === true) || (!state.head.admission_open && !state.prePlan)) {
      return deny('current_owner_approval_required');
    }
    const { review, digests } = await resolvePlanBindings(context, state.plan.plan.path, this.resolvePlanDigests);
    const live = { ...state.plan, ...digests, revision: reasoning?.triggerRevision ?? state.plan.revision };
    const now = await databaseTime(sql);
    if (leaseExpiry <= Date.parse(now)) return deny('stale_lease_or_execution');
    const authority = EffectAuthoritySchema.parse({
      ...facts, version: 1, currentRisk: RiskSchema.parse(facts.currentRisk),
      grants: { ...facts.grants, now: policyTime }, live, approval, taskApproval, recordedIntent: checkedIntent, execution, lease, isolation,
      registeredTool, admissionOpen: state.head.admission_open, budgetReserved: true,
    });
    const task = live.plan.tasks.find(item => item.path.taskId === intent.path.taskId);
    let refresh: string | undefined;
    if (!state.prePlan) {
      // Only the sandbox adapter binds the execution lease to a launch intent.
      if (row.g5_launch === true && task) {
        refresh = await g5EffectiveBase(sql, task);
        if (refresh !== authority.currentRepositoryRevision) return deny('g5_unverified_base_refresh');
      } else {
        refresh = await verifiedBase(sql, intent.path, intent.path.taskId);
      }
    }
    requireEffect(context, intent, args, authority, reasoning?.prePlan === true, refresh);
    if (!state.prePlan) await requirePlanCritique(sql, context, live.plan, review);
    const findGrant = (id: string) => authority.grants.grants.find(g => g.grantId === id);
    const businessGrant = findGrant(intent.approvedAction.grant.grantId);
    if (!businessGrant) return deny('grant_unavailable');
    await assertControlGrant(sql, businessGrant);
    if (approval && !reasoning?.prePlan) await assertControlGrant(sql, findGrant(approval.authorization.grantId), approval);
    if (taskApproval && [facts.currentRisk, live.plan.risk, live.plan.tasks.find(t => t.path.taskId === intent.path.taskId)?.risk]
      .some(risk => risk === 'high' || risk === 'critical')) {
      await assertControlGrant(sql, findGrant(taskApproval.authorization.grantId), taskApproval);
    }
    const lockedLease = await this.#lockLease(sql, attempt, lease.leaseId);
    if (!await this.#leaseCurrent(sql, lockedLease, lease.epoch)) return deny('stale_lease_or_execution');
    requireGitHubEffect(context, checkedIntent, live.plan, args, authority.currentRepositoryRevision);
    return { invocation: invocation.invocationId, businessGrant, reasoning, expiresAt: reasoning?.expiresAt ?? apiWindowExpiry,
      lease: { leaseId: lease.leaseId, leaseEpoch: lease.epoch }, authority, verifiedBaseRevision: refresh };
  }

  #receipt(sql: Sql, attempt: DeliveryAttempt, current: 'dispatched', observation: DispatchObservation,
    sequence: 1, token?: EffectFenceToken): Promise<'confirmed' | 'unknown'>;
  #receipt(sql: Sql, attempt: DeliveryAttempt, current: 'unknown' | 'quarantined', observation: Observation, sequence: number): Promise<string>;
  async #receipt(sql: Sql, attempt: DeliveryAttempt, current: 'dispatched' | 'unknown' | 'quarantined', observation: Observation,
    sequence: number, token?: EffectFenceToken) {
    const status = transitionAction(current, observation);
    const receipt = 'receipt' in observation ? observation.receipt : {
      evidenceId: attempt.deliveryAttemptId, revision: sequence, digest: canonicalDigest({ attempt, status }),
    };
    const fence = token ? `WHERE EXISTS (SELECT 1 FROM v2.leases
      WHERE (scope_id,goal_id,plan_id,task_id,run_id,lease_id,epoch) =
        ($1::text,$2::text,$3::text,$4::text,$5::text,$13::text,$14::bigint)
        AND state='held' AND expires_at > clock_timestamp())` : '';
    const result = await sql.query(`INSERT INTO v2.effect_receipts
      (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id,sequence,status,evidence_id,evidence_revision,evidence_digest)
      SELECT $1::text,$2::text,$3::text,$4::text,$5::text,$6::text,$7::text,
        $8::bigint,$9::text,$10::text,$11::bigint,$12::text ${fence}`,
    [...attemptKey(attempt), sequence, status, receipt.evidenceId, receipt.revision, receipt.digest,
      ...(token ? [token.leaseId, token.leaseEpoch] : [])]);
    if (result.rowCount !== 1) {
      if (token) return this.#receipt(sql, attempt, 'dispatched', { kind: 'response_lost' }, 1);
      return deny('effect_reconciliation_required');
    }
    return status;
  }
}

// A grant is committed before I/O. A second transaction consumes it at the dispatch boundary.
type PilotStart = {
  broker: Pick<ConnectionBroker, 'run'>; policy: EffectsPolicy; context: TenantContext;
  path: import('../contracts/scope.ts').PlanPath; taskId: string; revision: number; envelopeDigest: string;
  manifestDigest: string; invocation: UsageInvocation; window: string; signal: AbortSignal;
  projectionDeadline?: number | undefined;
  check: (head: EffectReadout['head'], bound: PilotFenceQuery) => Promise<PilotFenceResult>;
  recheck: (sql: Sql, signal: AbortSignal, window: string) => Promise<void>;
  beforeStart?: (signal: AbortSignal) => Promise<void>;
  parent?: PlanVersion['planning']['parent'];
  parentScopeEpoch?: number;
};
type PilotCriticBinding = { planDigest: string; turnId: string; slot: string; requestDigest: string;
  route?: import('../reasoning/routes.ts').CriticModel };

export class PilotFenceIndeterminate extends DomainDenial {
  constructor() { super('pilot_planning_fence'); }
}

export class PilotTurnInProgress extends DomainDenial {
  constructor(readonly retryAfterMs: number) {
    super('pilot_planning_in_progress');
  }
}

export function pilotAttemptInvocation(seed: string, attempt: number) {
  return attempt === 1 ? seed : canonicalDigest({ seed, attempt });
}

export function startPilotPlanner(input: PilotStart) {
  return startPilotRead(input);
}

export function startPilotCritic(input: PilotStart, critic: PilotCriticBinding) {
  return startPilotRead(input, critic);
}

async function startPilotRead(input: PilotStart, critic?: PilotCriticBinding) {
  const { broker, policy, context, path, taskId, revision, envelopeDigest, manifestDigest, signal } = input;
  const { invocation: seed } = input;
  requireEffectsPolicy(policy);
  requireContext(context, path.scope, context.scopeEpoch);
  const { launcherTool, ROUTES, LAUNCH_MS } = await import('../reasoning/routes.ts');
  const { reserveG3 } = await import('./benchmark.ts');
  const { appendUsage } = await import('./usage.ts');
  const { lost, settlement } = await import('../reasoning/receipt.ts');
  const route = critic ? ROUTES.challenger : ROUTES.synthesis;
  const phase = critic ? 'critique' : 'plan';
  const role = critic ? 'challenger' : 'synthesis';
  const tool = launcherTool(route.provider, input.window);
  const requested = critic?.route ?? { provider: route.provider, model: route.model, family: route.family };
  if (seed.phase !== phase || seed.agentRole !== role || seed.work.kind !== 'planning'
      || seed.work.goalId !== path.goalId || seed.work.planningWorkId !== path.planId
      || canonicalDigest(seed.requested) !== canonicalDigest(requested)
      || seed.route !== route.ledger || canonicalDigest(seed.scope) !== canonicalDigest(path.scope)) {
    return deny('pilot_planner_turn_mismatch');
  }
  const reserve = critic ? 0 : apiReserveMicros(seed) ?? deny('budget_reservation_unavailable');
  const keys = goalKey(path);
  const operation = 'effect.preplan_read';
  const resource = { kind: 'tool', scope: path.scope, resourceId: tool.manifestId } as const;
  const purpose = 'reason';
  const access = { purpose, action: 'read' } as const;
  const table = critic ? 'v2.pilot_critic_turns' : 'v2.pilot_planner_turns';
  const gate: EffectsPolicy['gate'] = policy.gate;
  const fence = (head: EffectReadout['head']) => {
    const parent = input.parent;
    if (head.revision !== revision || head.sequence !== revision || head.scope_epoch !== (input.parentScopeEpoch ?? context.scopeEpoch)
        || head.plan_id !== (parent?.planId ?? null) || head.admission_open || head.intake_digest || head.workflow_fenced || head.workflow_block
        || head.recovery_readback || head.workflow_resume_sequence != null || (!parent && head.workflow_needs_reconciliation)
        || head.workflow_terminal_pending || head.workflow_phase !== (parent ? 'replanning' : 'intake') || head.workflow_sequence !== revision
        || !head.workflow_lineage || !head.workflow_key || !head.workflow_token) return deny('pilot_planning_fence');
    return canonicalDigest({ key: head.workflow_key, lineage: head.workflow_lineage,
      sequence: head.workflow_sequence, token: head.workflow_token });
  };
  const checkWorkflow = async (bound: PilotFenceQuery, expected?: { digest: string; generation: number }) => {
    const result = await readPilotFence(() => broker.run(context, access, async sql => {
      const row = await sql.query('SELECT * FROM v2.goal_heads WHERE scope_id=$1 AND goal_id=$2', [...keys]);
      const head = HeadSchema.parse({ ...row.rows[0], workflow_wait: null });
      const digest = fence(head);
      if (expected && (digest !== expected.digest || head.recovery_generation !== expected.generation)) return deny('pilot_planning_fence');
      return head;
    }, bound.signal), input.check, bound);
    if (result.result === 'indeterminate') throw new PilotFenceIndeterminate();
    if (result.result === 'moved') return deny('pilot_planning_fence');
    return { digest: fence(result.head), generation: result.head.recovery_generation };
  };
  const lookup = await ingressRequest(policy, context, operation, resource, purpose, {
    correlationId: seed.invocationId, expectedRevision: revision, approval: { path, taskId, planDigest: envelopeDigest },
  });
  const readGrant = async (sql: Sql) => {
    const grant = lookup.grant;
    const stored = grant && (await sql.query('SELECT body FROM v2.policy_caller_grants($1,$2,$3,$4,$5,$6,$7)',
      [keys[0], grant.grantId, grant.revision, grant.revokeEpoch, resource.kind, resource.resourceId, operation])).rows[0]?.body;
    const live = GrantSchema.safeParse(stored).data;
    if (!live || live.kind !== 'direct' || live.capability.capabilityId !== tool.capabilityId
        || !live.capability.exportAllowed || live.capability.action !== 'read' || live.capability.purpose !== purpose) {
      return deny('pilot_planner_grant');
    }
    await assertControlGrant(sql, live);
    return live;
  };
  await input.beforeStart?.(signal);
  const { digest: fenceDigest, generation } = await checkWorkflow(preLeaseFenceBound(signal, input.projectionDeadline));
  const lockFence = async (sql: Sql) => {
    const head = await lockGoal(sql, path);
    if (fence(head) !== fenceDigest || head.recovery_generation !== generation) return deny('pilot_planning_fence');
    if (input.parent) {
      const { planId, digest } = input.parent;
      const saved = await sql.query(`SELECT 1 FROM v2.plan_versions WHERE (scope_id,goal_id,plan_id,digest)=($1,$2,$3,$4)`,
        [...keys, planId, digest]);
      if (saved.rowCount !== 1) return deny('pilot_planning_fence');
      await requireReplanReconciliation(sql, path);
    }
  };
  const lease = await broker.run(context, access, async sql => {
    await lockFence(sql);
    const pinned = await sql.query(`SELECT 1 FROM v2.pilot_planning_envelopes
      WHERE (scope_id,goal_id,revision,envelope_digest,manifest_digest)=($1,$2,$3,$4,$5)`,
    [...keys, revision, envelopeDigest, manifestDigest]);
    if (pinned.rowCount !== 1) return deny('pilot_planner_envelope_changed');
    const previous = (await sql.query(`SELECT p.*, r.body AS invocation,
        GREATEST(0, ceil(extract(epoch FROM (p.lease_expires_at - clock_timestamp())) * 1000))::float8 AS lease_remaining_ms
      FROM ${table} p JOIN v2.usage_reservations r USING (scope_id,invocation_id)
      WHERE (p.scope_id,p.goal_id)=($1,$2)${critic ? ' AND p.plan_digest=$3 AND p.slot=$4' : ' AND p.revision=$3'}
      ORDER BY p.attempt DESC NULLS LAST LIMIT 1 FOR UPDATE OF p`,
    critic ? [...keys, critic.planDigest, critic.slot] : [...keys, revision])).rows[0];
    let attempt = 1;
    if (previous) {
      if (previous.fence_digest !== fenceDigest || (critic && (previous.turn_id !== critic.turnId
          || previous.request_digest !== critic.requestDigest || previous.plan_digest !== critic.planDigest))) {
        return deny('pilot_planning_reconciliation_required');
      }
      const prior = UsageInvocationSchema.parse(previous.invocation);
      const attemptNumber = Number(previous.attempt ?? 1);
      if (prior.invocationId !== pilotAttemptInvocation(seed.invocationId, attemptNumber)) {
        return deny('pilot_planner_turn_mismatch');
      }
      if (previous.dispatch_state !== 'absent') {
        if (previous.observation !== null) throw new PilotTurnInProgress(0);
        if (previous.dispatch_state == null || (critic && previous.lease_closed)) {
          return deny('pilot_planning_reconciliation_required');
        }
        const remaining = z.number().nonnegative().parse(previous.lease_remaining_ms);
        if (remaining > 0) throw new PilotTurnInProgress(remaining);
        if (previous.dispatch_state !== 'pending') return deny('pilot_planning_reconciliation_required');
        await sql.query(`UPDATE ${table} SET dispatch_state='absent' WHERE (scope_id,invocation_id)=($1,$2)`,
          [keys[0], prior.invocationId]);
        const absent = settlement(prior, { ...lost, raw: { source: 'unavailable', reason: 'not_reported' } });
        await appendUsage(sql, { ...absent, outcome: 'failed' }, path);
      }
      attempt = attemptNumber + 1;
    }
    if (critic) {
      const author = await sql.query(`SELECT 1 FROM v2.pilot_critique_runs c
        JOIN v2.pilot_planner_turns p USING (scope_id,goal_id)
        JOIN v2.usage_ledger u ON (u.scope_id,u.invocation_id,u.kind)=(p.scope_id,p.invocation_id,'settlement')
        WHERE (c.scope_id,c.goal_id,c.revision,c.envelope_digest,c.manifest_digest,c.plan_digest)=($1,$2,$3,$4,$5,$6)
          AND p.revision=c.revision AND p.author->>'planDigest'=c.plan_digest AND p.fence_digest=$7 AND p.observation IS NOT NULL
          AND u.body->>'outcome'='succeeded' AND u.body->'invocation'->>'phase'='plan'
          AND u.body->'invocation'->>'agentRole'='synthesis'`,
      [...keys, revision, envelopeDigest, manifestDigest, critic.planDigest, fenceDigest]);
      if (author.rowCount !== 1) return deny('pilot_planner_author_mismatch');
      const previous = await sql.query(`SELECT c.slot,c.lease_closed,c.session_id,u.body->>'outcome' AS outcome
        FROM v2.pilot_critic_turns c LEFT JOIN v2.usage_ledger u
          ON (u.scope_id,u.invocation_id,u.kind)=(c.scope_id,c.invocation_id,'settlement')
        WHERE (c.scope_id,c.goal_id,c.plan_digest)=($1,$2,$3) AND c.slot<>$4 AND c.dispatch_state IS DISTINCT FROM 'absent'
        ORDER BY c.granted_at NULLS FIRST, c.started_at`, [...keys, critic.planDigest, critic.slot]);
      const slots = ['ba', 'architecture', 'qa', 'security'];
      if (slots[previous.rows.length] !== critic.slot || previous.rows.some((turn, index) =>
        turn.slot !== slots[index] || !turn.lease_closed || !turn.session_id || turn.outcome !== 'succeeded')) {
        return deny('pilot_planning_reconciliation_required');
      }
    }
    const invocationId = pilotAttemptInvocation(seed.invocationId, attempt);
    const invocation = { ...seed, invocationId,
      ...(attempt > 1 && { traceId: invocationId, correlationId: invocationId }) };
    const leaseId = canonicalDigest({ invocation: invocationId, envelopeDigest, manifestDigest });
    const request = { ...lookup, correlationId: invocationId, expectedRevision: revision,
      approval: { path, taskId, planDigest: envelopeDigest } };
    await input.recheck(sql, signal, input.window);
    const manifest = await sql.query(`SELECT t.body, t.digest FROM v2.tool_manifests t JOIN v2.tool_enablement e
      USING (scope_id,manifest_id,manifest_version) WHERE t.scope_id=$1 AND t.manifest_id=$2 AND t.manifest_version=$3 AND e.enabled`,
    [keys[0], tool.manifestId, tool.manifestVersion]);
    const registered = ToolManifestSchema.safeParse(manifest.rows[0]?.body).data;
    if (!registered || registered.approvalClass !== 'read_only' || !registered.enabled || registered.destination !== tool.destination
        || registered.budgetScopeId !== input.window || canonicalDigest(registered.workspace) !== canonicalDigest(path.scope)
        || canonicalDigest(registered.capability.resource) !== canonicalDigest(resource)
        || registered.capability.action !== 'read' || !registered.capability.exportAllowed
        || registered.argumentSchemaVersion !== tool.argumentSchemaVersion || registered.capability.capabilityId !== tool.capabilityId
        || canonicalDigest(registered) !== manifest.rows[0]?.digest) return deny('reasoning_launcher_binding_mismatch');
    await reserveG3(sql, input.window, invocation, reserve);
    const live = await readGrant(sql);
    if (canonicalDigest(live.capability) !== canonicalDigest(registered.capability)) return deny('pilot_planner_grant');
    const decision = await gate.authorizeIn(sql, context, request,
      { kind: 'attempt', attemptId: invocationId, leaseId, leaseEpoch: 1 }, {
        load: () => Promise.resolve({ approval: { kind: 'pilot_preplan', path, taskId, revision, scopeEpoch: context.scopeEpoch,
          envelopeDigest, phase, role } }),
      });
    if (!decision.epoch || !decision.grant) return deny('operation_not_authorized');
    const epoch = decision.epoch;
    const expiresAt = live.expiresAt;
    return gate.withAuthorizedIn(sql, operation, decision, async token => {
      gate.requireAuthorizedOperation(token, operation, resource, epoch);
      signal.throwIfAborted();
      const window = (await sql.query('SELECT v2.lock_g2_window($1) AS ends_at', [input.window])).rows[0];
      const windowEnd = z.date().safeParse(window?.ends_at).data;
      if (!windowEnd) return deny('pilot_planning_deadline');
      const before = performance.now();
      const result = await sql.query(`WITH timing AS MATERIALIZED (
        SELECT clock_timestamp() AS granted
      ), bounds AS (
        SELECT granted, LEAST($10::timestamptz, $11::timestamptz, granted + interval '180 seconds',
          granted + $12::integer * interval '1 millisecond') AS expires FROM timing
      )
      ${critic ? `INSERT INTO v2.pilot_critic_turns (scope_id,goal_id,invocation_id,actor_id,principal_id,
        plan_digest,turn_id,slot,fence_digest,lease_id,started_at,lease_expires_at,request_digest,attempt,granted_at,dispatch_state)
      SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$13,granted,expires,$15,$14,granted,'pending' FROM bounds WHERE expires > granted` :
      `INSERT INTO v2.pilot_planner_turns (scope_id,goal_id,invocation_id,actor_id,principal_id,revision,envelope_digest,
        manifest_digest,fence_digest,lease_id,started_at,lease_expires_at,attempt,granted_at,dispatch_state)
      SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$13,granted,expires,$14,granted,'pending' FROM bounds WHERE expires > granted`}
      RETURNING (extract(epoch FROM (lease_expires_at - granted_at)) * 1000)::double precision AS remaining`,
      [...keys, invocationId, context.principal.subject.actorId, context.principal.subject.principalId,
        ...(critic ? [critic.planDigest, critic.turnId, critic.slot] : [revision, envelopeDigest, manifestDigest]),
        fenceDigest, windowEnd, expiresAt, critic ? LAUNCH_MS : 180_000, leaseId, attempt,
        ...(critic ? [critic.requestDigest] : [])]);
      if (result.rowCount !== 1) return deny('pilot_planning_deadline');
      return { deadline: before + z.number().parse(result.rows[0]?.remaining), leaseId, leaseEpoch: 1,
        attemptId: invocationId, invocation };
    });
  }, signal);

  const checkLeaseState = async (lifetime: AbortSignal, dispatch = false, onDispatchWrite?: () => void) => {
    lifetime.throwIfAborted();
    if (dispatch) await input.beforeStart?.(lifetime);
    await broker.run(context, access, async sql => {
      if (dispatch) {
        await lockFence(sql);
        await input.recheck(sql, lifetime, input.window);
      }
      const grant = await readGrant(sql);
      const bindings = [keys[0], lease.attemptId, lease.leaseId, fenceDigest, input.window, grant.expiresAt];
      const live = `WHERE (scope_id,invocation_id,lease_id,fence_digest)=($1,$2,$3,$4)
        AND LEAST(lease_expires_at, $6::timestamptz) > clock_timestamp()
        AND EXISTS (SELECT 1 FROM v2.reasoning_windows w JOIN v2.g3_reservations r USING (scope_id,window_id)
          WHERE (w.scope_id,w.window_id,r.invocation_id)=($1,$5,$2)
            AND w.lane='g3' AND clock_timestamp() >= w.starts_at AND clock_timestamp() < w.ends_at)`;
      lifetime.throwIfAborted();
      if (performance.now() >= lease.deadline) return deny('pilot_planning_deadline');
      if (dispatch) onDispatchWrite?.();
      const result = await sql.query(dispatch
        ? `UPDATE ${table} SET dispatch_state='dispatched' ${live} AND dispatch_state='pending' RETURNING 1`
        : `SELECT 1 FROM ${table} ${live} AND dispatch_state IN ('pending','dispatched')`, bindings);
      if (result.rowCount !== 1) return deny('pilot_planning_deadline');
    }, lifetime);
    lifetime.throwIfAborted();
    if (performance.now() >= lease.deadline) return deny('pilot_planning_deadline');
  };
  const checkLeaseWorkflow = (signal: AbortSignal) =>
    checkWorkflow({ signal, deadline: lease.deadline }, { digest: fenceDigest, generation });
  const checkLease = async (signal: AbortSignal, dispatch = false, onDispatchWrite?: () => void) => {
    await checkLeaseWorkflow(signal);
    await checkLeaseState(signal, dispatch, onDispatchWrite);
  };
  return { ...lease, fenceDigest, checkLease, checkLeaseState: (signal: AbortSignal) => checkLeaseState(signal), checkLeaseWorkflow };
}
