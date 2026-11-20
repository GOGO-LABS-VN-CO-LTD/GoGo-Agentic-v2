import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import { OwnerControlSchema, WorkerControlSchema } from '../contracts/lifecycle.ts';
import type { LifecycleRecord, OwnerControl, WorkerControl } from '../contracts/lifecycle.ts';
import {
  ApprovalSchema, CallbackSchema, EventSchema, FindingSchema, GoalSchema, PlanVersionSchema, ReasoningOutputSchema, ReplanDecisionSchema,
} from '../contracts/domain.ts';
import type { Event, Goal, PlanVersion } from '../contracts/domain.ts';
import { DecisionAuthoritySchema, PlanDigestsSchema, recordOwnerDecision, ReasoningAuthoritySchema, requireLivePlan,
  validateReasoningOutput } from '../contracts/admission.ts';
import type { DecisionAuthority, PlanAuthority, PlanDigests } from '../contracts/admission.ts';
import { applyReplan, ReplanAuthoritySchema } from '../contracts/transitions.ts';
import { canonicalDigest, planDigest } from '../contracts/digests.ts';
import { matchesApprovalResource } from '../contracts/expansion.ts';
import type { Grant } from '../contracts/expansion.ts';
import { requireContext, sameGrant } from '../contracts/identity.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { deny, EvidenceRefSchema, GoalPathSchema, id, ModelIdentitySchema, digest, revision, sameGoal, samePlan, sameSubject } from '../contracts/scope.ts';
import type { GoalPath, PlanPath } from '../contracts/scope.ts';
import { scopeKey, transactionIO } from './postgres.ts';
import type { ConnectionBroker, Sql } from './postgres.ts';
import { readArtifact } from './brain.ts';
import type { ArtifactDecryptor } from './brain.ts';
import { appendUsage } from './usage.ts';
import { LaunchFailure } from '../contracts/cli.ts';
import { UsageLedgerRecordSchema } from '../contracts/usage.ts';
import { readbackSchema } from '../temporal/wire.ts';
import { blockReasons, REASONING_RECONCILIATION_REQUIRED } from '../temporal/workflows/protocol.ts';
import type { WorkflowBlock } from '../temporal/workflows/protocol.ts';

type ReplanAuthority = z.infer<typeof ReplanAuthoritySchema>;

const commandFields = { path: GoalPathSchema, commandId: id, eventId: id, correlationId: id, expectedRevision: revision };
export const CommandSchema = z.discriminatedUnion('kind', [
  z.strictObject({ ...commandFields, kind: z.literal('create_goal'), goal: GoalSchema }),
  z.strictObject({ ...commandFields, kind: z.literal('publish_plan'), plan: PlanVersionSchema }),
  z.strictObject({ ...commandFields, kind: z.literal('record_decision'), callback: CallbackSchema }),
  z.strictObject({ ...commandFields, kind: z.literal('apply_replan'), decision: ReplanDecisionSchema, replacement: PlanVersionSchema.nullable() }),
  z.strictObject({ ...commandFields, kind: z.literal('admit_plan'), approvalId: id }),
  z.strictObject({ ...commandFields, kind: z.literal('checkpoint'), checkpointId: id, graphVersion: id,
    inputDigest: digest, servedIdentity: ModelIdentitySchema, output: ReasoningOutputSchema }),
  z.strictObject({ ...commandFields, kind: z.literal('goal_control'), control: z.union([OwnerControlSchema, WorkerControlSchema]) }),
  z.strictObject({ ...commandFields, kind: z.literal('reasoning_notice'), sequence: revision, attempt: id,
    provider: z.enum(['codex','claude']), code: id, failure: LaunchFailure.optional(), recoveryIncident: z.uuid().optional() }),
  z.strictObject({ ...commandFields, kind: z.literal('append_usage'), record: UsageLedgerRecordSchema }),
]);
export type Command = z.infer<typeof CommandSchema>;
export const BlockReasonSchema = z.enum(blockReasons);
export const WorkflowBlockSchema = z.strictObject({ id: z.uuid(), reason: BlockReasonSchema, generation: revision.optional(),
  mode: z.enum(['hard', 'readback', 'restore', 'cancellation']).optional(), retained: readbackSchema.optional(),
  inspectRequired: z.boolean().optional(), legacyReceipt: z.literal(true).optional() });
type InternalCommand = Command | (Pick<Command, keyof typeof commandFields> & { kind: 'workflow_block'; block: WorkflowBlock });
// The composition root supplies these from the current configuration, grant and budget authorities.
export type ResolvePlanDigests = (context: TenantContext, path: PlanPath) => Promise<PlanDigests>;
export type PlanState = Omit<PlanAuthority, keyof PlanDigests>;
export type CommandAuthority = {
  resolvePlanDigests: ResolvePlanDigests;
  resolveDecision(context: TenantContext, callbackId: string, live: PlanAuthority): Promise<DecisionAuthority>;
  authorizeAdmission?(context: TenantContext, approvalId: string, live: PlanAuthority): Promise<Grant>;
  resolveCheckpoint?(context: TenantContext, checkpointId: string, live: PlanAuthority): Promise<{
    state: z.infer<typeof ReasoningAuthoritySchema>;
    artifactBrainId: string;
    decrypt: ArtifactDecryptor;
  }>;
  bindAnswer?(context: TenantContext, path: GoalPath, control: Extract<OwnerControl, { kind: 'answer' }>): Promise<boolean>;
  bindHandoffReassignment?(context: TenantContext, path: GoalPath,
    control: Extract<OwnerControl, { kind: 'reassign_handoff' }>): Promise<boolean>;
  reconcileAdmission?(context: TenantContext, path: GoalPath, live: PlanAuthority): Promise<boolean>;
  reconcileLifecycle?(context: TenantContext, path: GoalPath, control: Extract<OwnerControl, {
    kind: 'resume' | 'resume_blocked' | 'finish_cancel' | 'complete'
  }>): Promise<boolean>;
  resolveReplan(context: TenantContext, decisionId: string, live: PlanAuthority): Promise<ReplanAuthority>;
};
const OrderedProofSchema = z.strictObject({ lineage: z.uuid(), sequence: revision, token: digest });
type OrderedProof = z.infer<typeof OrderedProofSchema>;

const HeadSchema = z.object({
  revision: z.coerce.number().pipe(revision), sequence: z.coerce.number().pipe(revision),
  scope_epoch: z.coerce.number().pipe(revision), plan_id: id.nullable(), admission_open: z.boolean(),
  workflow_key: digest.nullish(), workflow_lineage: z.uuid().nullish(), workflow_phase: z.string().nullish(),
  workflow_sequence: z.coerce.number().pipe(revision).default(0), workflow_token: digest.nullish(),
  workflow_fenced: z.boolean().default(false),
  workflow_block: WorkflowBlockSchema.nullish(),
  recovery_generation: z.coerce.number().pipe(revision).default(0),
  recovery_readback: z.uuid().nullish(),
  workflow_resume_sequence: z.coerce.number().pipe(revision).nullable().optional(),
  workflow_terminal_pending: z.boolean().default(false),
  workflow_needs_reconciliation: z.boolean().default(false),
  workflow_approval_requested: z.boolean().default(false),
  workflow_wake_sequence: z.coerce.number().pipe(revision).default(0),
  workflow_wait: z.strictObject({
    kind: z.enum(['question', 'handoff', 'approval', 'timer']), digest, epoch: revision, deadlineMs: revision, recipientDigest: digest.optional(),
  }).nullish(),
});

export const workflowKey = (environmentId: string, path: GoalPath) => canonicalDigest({ environmentId, path });
export const goalKey = (path: GoalPath) => [scopeKey(path.scope), path.goalId] as const;

export async function lockGoal(sql: Sql, path: GoalPath, read: 'projection' | 'metadata' = 'projection') {
  const result = await sql.query('SELECT * FROM v2.goal_heads WHERE scope_id=$1 AND goal_id=$2 FOR UPDATE', [...goalKey(path)]);
  if (result.rows.length !== 1) return deny('goal_unavailable');
  // A malformed persisted wait can itself be the cause of a fence.
  return HeadSchema.parse(read === 'metadata' ? { ...result.rows[0], workflow_wait: null } : result.rows[0]);
}

export async function databaseTime(sql: Sql): Promise<string> {
  const result = await sql.query('SELECT clock_timestamp() AS now');
  return z.date().parse(result.rows[0]?.now).toISOString();
}

export async function loadPlan(sql: Sql, context: TenantContext, path: GoalPath,
  head: Awaited<ReturnType<typeof lockGoal>>, planId = head.plan_id): Promise<PlanState> {
  const result = await sql.query(`SELECT p.body AS plan, g.body AS goal, p.digest FROM v2.plan_versions p
    JOIN v2.goals g USING (scope_id, goal_id) WHERE p.scope_id=$1 AND p.goal_id=$2 AND p.plan_id=$3`,
  [...goalKey(path), planId]);
  const row = result.rows[0];
  if (!row) return deny('plan_unavailable');
  const plan = PlanVersionSchema.parse(row.plan);
  const goal = GoalSchema.parse(row.goal);
  if (planDigest(plan) !== row.digest) return deny('plan_digest_mismatch');
  return { version: 1, plan, owner: goal.owner, revision: head.revision, scopeEpoch: head.scope_epoch,
    membershipEpoch: context.scopeEpoch };
}

export async function resolvePlanAuthority(context: TenantContext, state: PlanState, resolve: ResolvePlanDigests): Promise<PlanAuthority> {
  const current = PlanDigestsSchema.parse(await transactionIO(() => resolve(context, state.plan.path)));
  return { ...state, ...current };
}

export async function assertControlGrant(sql: Sql, grant: Grant | undefined,
  approvalTarget?: { path: PlanPath; taskId: string | null }): Promise<void> {
  if (!grant) return deny('grant_unavailable');
  const { capability, grantee, grantId, revokeEpoch, revision, policyVersion } = grant;
  const result = await sql.query('SELECT v2.control_grant($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) AS allowed', [
    scopeKey(capability.resource.scope), grantId, revision, revokeEpoch, grantee.actorId, grantee.principalId,
    capability.resource.kind, capability.resource.resourceId, capability.action, capability.purpose,
    capability.capabilityId, policyVersion, approvalTarget?.path.goalId ?? null, approvalTarget?.path.planId ?? null,
    approvalTarget?.taskId ?? null,
  ]);
  if (result.rows[0]?.allowed !== true) deny('grant_unavailable');
}

async function insertGoal(sql: Sql, goal: Goal, epoch: number) {
  const keys = [...goalKey(goal.path)];
  await sql.query(`INSERT INTO v2.goals (scope_id,goal_id,owner_id,owner_actor,body)
    VALUES ($1,$2,$3,$4,$5) ON CONFLICT (scope_id,goal_id) DO NOTHING`, [
    ...keys, goal.owner.principalId, goal.owner.actorId, goal,
  ]);
  await sql.query(`INSERT INTO v2.goal_heads (scope_id,goal_id,scope_epoch,workflow_key)
    VALUES ($1,$2,$3,$4) ON CONFLICT (scope_id,goal_id) DO NOTHING`, [...keys, epoch, workflowKey(goal.environmentId, goal.path)]);
}

async function insertPlan(sql: Sql, plan: PlanVersion) {
  const keys = [...goalKey(plan.path), plan.path.planId];
  await sql.query(`INSERT INTO v2.plan_versions (scope_id,goal_id,plan_id,revision,digest,body)
    VALUES ($1,$2,$3,$4,$5,$6)`, [...keys, plan.revision, planDigest(plan), plan]);
  await sql.query(`INSERT INTO v2.plan_tasks (scope_id,goal_id,plan_id,task_id)
    SELECT $1,$2,$3,unnest($4::text[])`, [...keys, plan.tasks.map(task => task.path.taskId)]);
}

type Mutation = {
  kind: Event['kind']; reference: Event['reference']; planId: string | null; scopeEpoch: number; admissionOpen: boolean; control?: LifecycleRecord; needsReconciliation?: boolean;
};

export class Commands {
  constructor(private readonly broker: ConnectionBroker, private readonly authority?: CommandAuthority) {}

  async #livePlan(sql: Sql, context: TenantContext, path: GoalPath, head: Awaited<ReturnType<typeof lockGoal>>,
    authority: CommandAuthority): Promise<PlanAuthority> {
    const state = await loadPlan(sql, context, path, head);
    return resolvePlanAuthority(context, state, authority.resolvePlanDigests.bind(authority));
  }

  async execute(context: TenantContext, input: unknown): Promise<Event> {
    const command = CommandSchema.parse(input);
    requireContext(context, command.path.scope, context.scopeEpoch);
    return this.broker.run(context, { purpose: 'command', action: 'read' }, sql => this.#execute(sql, context, command));
  }

  async ordered(context: TenantContext, input: unknown, claim: unknown): Promise<Event> {
    const command = CommandSchema.parse(input);
    const proof = OrderedProofSchema.parse(claim);
    requireContext(context, command.path.scope, context.scopeEpoch);
    return this.broker.run(context, { purpose: 'command', action: 'read' }, sql => this.#execute(sql, context, command, proof));
  }

  recordReasoningNotice(context: TenantContext, path: GoalPath, fields: {
    sequence: number; attempt: string; provider: 'codex' | 'claude'; code: string; failure?: LaunchFailure; recoveryIncident?: string;
  }) {
    requireContext(context, path.scope, context.scopeEpoch);
    return this.broker.run(context, { purpose: 'command', action: 'read' }, async sql => {
      const head = await lockGoal(sql, path);
      const key = canonicalDigest({ path, ...fields });
      const existing = await sql.query(`SELECT 1 FROM v2.reasoning_notices WHERE scope_id=$1 AND goal_id=$2
        AND sequence=$3 AND attempt=$4 AND code=$5 AND event_id IS NOT NULL`, [...goalKey(path), fields.sequence, fields.attempt, fields.code]);
      if (existing.rowCount) return;
      await this.#execute(sql, context, CommandSchema.parse({ ...fields, path, kind: 'reasoning_notice',
        commandId: key, eventId: key, correlationId: key, expectedRevision: head.revision }));
    });
  }

  // Called under the Goal lock by GoalOrder after the dispatch hold commits.
  async recordWorkflowBlock(sql: Sql, context: TenantContext, path: GoalPath, block: WorkflowBlock, revision: number) {
    requireContext(context, path.scope, context.scopeEpoch);
    if (context.channel !== 'worker') return deny('workflow_worker_required');
    const key = workflowBlockKey(path, block);
    const prior = await workflowBlockRecorded(sql, path, block);
    if (prior) return prior;

    return this.#execute(sql, context, { kind: 'workflow_block', block, path, commandId: key, eventId: key,
      correlationId: key, expectedRevision: revision });
  }

  // A reasoning result and its slot release are one transaction.
  async finishReasoning(context: TenantContext, path: GoalPath, proof: OrderedProof,
    control: Extract<WorkerControl, { kind: 'reasoned' }>, generation?: number): Promise<boolean> {
    requireContext(context, path.scope, context.scopeEpoch);
    return this.broker.run(context, { purpose: 'command', action: 'read' }, async sql => {
      const head = await lockGoal(sql, path);
      if (context.channel !== 'worker' || head.workflow_fenced || head.recovery_readback || !['reasoning', 'executing'].includes(head.workflow_phase ?? '')
          || (head.workflow_phase === 'executing' && !head.admission_open)
          || head.workflow_lineage !== proof.lineage || head.workflow_sequence < proof.sequence) return false;
      const keys = [...goalKey(path), proof.sequence];
      const source = await sql.query(`SELECT 1 FROM v2.workflow_steps WHERE scope_id=$1 AND goal_id=$2
        AND sequence=$3 AND lineage=$4 AND token=$5 AND phase IN ('reasoning','executing')`, [...keys, proof.lineage, proof.token]);
      if (source.rowCount !== 1) return false;
      if (!await reasoningTrigger(sql, path, proof.sequence, head)) return false;
      const released = await sql.query(`UPDATE v2.reasoning_segments SET status='complete'
        WHERE scope_id=$1 AND goal_id=$2 AND sequence=$3 AND status='running'
          AND claim_generation IS NOT DISTINCT FROM $4::bigint`, [...keys, generation ?? null]);
      if (released.rowCount !== 1) return false;
      const commandId = canonicalDigest({ goal: head.workflow_key, proof, ...(generation === undefined ? {} : { generation }), operation: 'reasoned' });
      const normalized = { ...control, wait: control.wait && { ...control.wait, epoch: proof.sequence } };
      await this.#execute(sql, context, CommandSchema.parse({ kind: 'goal_control', control: normalized, path, commandId,
        eventId: commandId, correlationId: commandId, expectedRevision: head.revision }), proof, true);
      return true;
    });
  }

  async #execute(sql: Sql, context: TenantContext, command: InternalCommand, proof?: OrderedProof, finishingReasoning = false): Promise<Event> {
    const keys = [...goalKey(command.path)];
    if (command.kind === 'create_goal') {
      if (!sameGoal(command.path, command.goal.path) || command.expectedRevision !== 0
          || !sameSubject(context.principal.subject, command.goal.owner) || context.principal.role !== 'owner') {
        return deny('invalid_goal_binding');
      }
      await insertGoal(sql, command.goal, context.scopeEpoch);
    }
    const head = await lockGoal(sql, command.path, command.kind === 'workflow_block' ? 'metadata' : 'projection');
    const requestHash = canonicalDigest(command);
    const existing = await sql.query(`SELECT request_hash, body FROM v2.inbox
      WHERE scope_id=$1 AND command_id=$2`, [keys[0], command.commandId]);
    const saved = existing.rows[0];
    if (saved) {
      if (saved.request_hash !== requestHash) return deny('command_id_conflict');
      return EventSchema.parse(saved.body);
    }
    const resuming = command.kind === 'goal_control' && command.control.kind === 'resume_blocked';
    if (head.workflow_fenced && !resuming && command.kind !== 'workflow_block') return deny('workflow_recovery_required');
    if ((head.workflow_terminal_pending || ['cancelled', 'completed', 'abandoned'].includes(head.workflow_phase ?? ''))
        && command.kind !== 'append_usage' && command.kind !== 'workflow_block' && !resuming) {
      return deny('goal_terminal');
    }
    if (head.revision !== command.expectedRevision) return deny('revision_conflict');
    const mutation = await this.#apply(sql, context, command, head, proof, finishingReasoning);
    const event = EventSchema.parse({
      version: 1, path: command.path, eventId: command.eventId, commandId: command.commandId, kind: mutation.kind,
      sequence: head.sequence + 1, scopeEpoch: mutation.scopeEpoch, correlationId: command.correlationId,
      occurredAt: await databaseTime(sql), reference: EvidenceRefSchema.parse(mutation.reference),
    });
    const { actorId, principalId } = context.principal.subject;
    await sql.query(`INSERT INTO v2.inbox (scope_id,goal_id,command_id,event_id,actor_id,principal_id,request_hash,body)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, [...keys, command.commandId, event.eventId, actorId, principalId, requestHash, event]);
    const incidentId = command.kind === 'workflow_block' && command.block.generation !== undefined ? command.block.id
      : command.kind === 'reasoning_notice' && command.code === 'reconciliation_required' ? command.recoveryIncident : undefined;
    const canonical = incidentId ? await recoveryNotice(sql, command.path, incidentId,
      command.kind === 'workflow_block' && command.block.retained?.generation === null ? command.block.retained.sequence : undefined) : null;
    const channel = incidentId ? canonical ? 'events' : 'workflow-notice' : await deliveryChannel(sql, command);
    await sql.query(`INSERT INTO v2.outbox (scope_id,goal_id,sequence,command_id,event_id,body,workflow_control,delivery_channel,recovery_incident,recovery_notice_event_id)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, [...keys, event.sequence, event.commandId, event.eventId, event, mutation.control ?? null,
      channel, canonical ? null : incidentId ?? null, canonical?.eventId ?? null]);
    await sql.query(`INSERT INTO v2.audit
      (scope_id,goal_id,sequence,command_id,actor_id,principal_id,purpose,correlation_id,event_kind,reference_digest)
      VALUES ($1,$2,$3,$4,$5,$6,'command',$7,$8,$9)`,
    [...keys, event.sequence, event.commandId, actorId, principalId, event.correlationId, event.kind, event.reference.digest]);
    const updated = await sql.query(`UPDATE v2.goal_heads SET revision=$3,sequence=$4,scope_epoch=$5,plan_id=$6,admission_open=$7,
      workflow_needs_reconciliation=$9,workflow_terminal_pending=$10,workflow_fenced=$11,workflow_block=$12,
      workflow_resume_sequence=$13 WHERE scope_id=$1 AND goal_id=$2 AND revision=$8`, [
      ...keys, head.revision + 1, event.sequence, mutation.scopeEpoch, mutation.planId, mutation.admissionOpen, head.revision,
      mutation.needsReconciliation ?? head.workflow_needs_reconciliation,
      head.workflow_terminal_pending || mutation.control?.kind === 'complete' || mutation.control?.kind === 'finish_cancel',
      head.workflow_fenced || (command.kind === 'workflow_block' && command.block.mode !== 'readback'),
      command.kind === 'workflow_block' ? command.block : head.workflow_block ?? null,
      command.kind === 'workflow_block' ? null : resuming || (head.recovery_readback && (mutation.control?.kind === 'resume' || mutation.control?.kind === 'finish_cancel')) ? event.sequence : head.workflow_resume_sequence ?? null,
    ]);
    if (updated.rowCount !== 1) return deny('revision_conflict');
    return event;
  }

  async #apply(sql: Sql, context: TenantContext, command: InternalCommand, head: Awaited<ReturnType<typeof lockGoal>>,
    proof: OrderedProof | undefined, finishingReasoning: boolean): Promise<Mutation> {
    const keys = [...goalKey(command.path)];
    const state = { planId: head.plan_id, scopeEpoch: head.scope_epoch, admissionOpen: head.admission_open };
    const reference = (evidenceId: string, body: unknown) => ({ evidenceId, revision: head.revision + 1, digest: canonicalDigest(body) });
    switch (command.kind) {
      case 'create_goal':
        return { ...state, kind: 'goal_phase', control: { kind: 'create' }, reference: reference(command.path.goalId, command.goal) };
      case 'publish_plan':
        if (!sameGoal(command.path, command.plan.path) || command.plan.scopeEpoch !== head.scope_epoch
            || command.plan.revision !== head.revision + 1 || head.plan_id !== null
            || !sameSubject(command.plan.requestedBy, context.principal.subject)) return deny('invalid_plan_binding');
        await insertPlan(sql, command.plan);
        return { ...state, planId: command.plan.path.planId, admissionOpen: false, kind: 'goal_phase',
          control: { kind: 'plan' }, reference: reference(command.plan.path.planId, command.plan) };
      case 'record_decision': {
        if (!this.authority) return deny('decision_authority_unavailable');
        const live = await this.#livePlan(sql, context, command.path, head, this.authority);
        const authority = DecisionAuthoritySchema.parse(await transactionIO(
          this.authority.resolveDecision.bind(this.authority, context, command.callback.callbackId, live)));
        const approval = recordOwnerDecision(context, command.callback, {
          ...authority, live, commandId: command.commandId, grants: { ...authority.grants, now: await databaseTime(sql) },
        });
        await assertControlGrant(sql, authority.grants.grants.find(g => g.grantId === approval.authorization.grantId), approval);
        await sql.query(`INSERT INTO v2.approvals
          (scope_id,goal_id,plan_id,task_id,approval_id,callback_id,command_id,plan_digest,decision_sequence,body)
          VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
        [...keys, approval.path.planId, approval.taskId, approval.approvalId, command.callback.callbackId,
          approval.commandId, approval.planDigest, head.sequence + 1, approval]);
        return { ...state, kind: 'approval', admissionOpen: approval.decision === 'reject' ? false : state.admissionOpen,
          needsReconciliation: head.workflow_needs_reconciliation || approval.decision === 'reject',
          control: approval.taskId !== null ? { kind: 'other' } : approval.decision === 'approve'
            ? { kind: 'approve', approvalId: approval.approvalId }
            : approval.decision === 'reject' ? { kind: 'reject' } : { kind: 'other' },
          reference: reference(approval.approvalId, approval) };
      }
      case 'apply_replan': {
        if (!this.authority) return deny('replan_authority_unavailable');
        const live = await this.#livePlan(sql, context, command.path, head, this.authority);
        const resolved = ReplanAuthoritySchema.parse(await transactionIO(
          this.authority.resolveReplan.bind(this.authority, context, command.decision.decisionId, live)));
        const saved = await sql.query(`SELECT body FROM v2.approvals WHERE scope_id=$1 AND goal_id=$2 AND approval_id=$3`,
          [...keys, command.decision.previousApprovalId]);
        const findings = await sql.query(`SELECT DISTINCT ON (finding_id) body FROM v2.findings
          WHERE scope_id=$1 AND goal_id=$2 AND plan_id=$3 ORDER BY finding_id, revision DESC`, [...keys, live.plan.path.planId]);
        const result = applyReplan(context, command.decision, {
          ...resolved, live, priorApproval: ApprovalSchema.parse(saved.rows[0]?.body),
          findings: findings.rows.map(row => FindingSchema.parse(row.body)),
          grants: { ...resolved.grants, now: await databaseTime(sql) },
        });
        await assertControlGrant(sql, resolved.grants.grants.find(g => g.grantId === resolved.authorization.grant.grantId));
        const replacement = command.replacement;
        if (result.decision.impact === 'material') {
          if (!replacement || !sameGoal(replacement.path, live.plan.path)
            || replacement.path.planId !== result.decision.replacementPlanId
            || replacement.revision !== head.revision + 1 || replacement.scopeEpoch !== head.scope_epoch + 1) {
            return deny('replacement_plan_binding_mismatch');
          }
          await insertPlan(sql, replacement);
        } else if (replacement || !samePlan(result.decision.path, live.plan.path)) return deny('invalid_neutral_replan');
        await sql.query(`INSERT INTO v2.replan_decisions (scope_id,goal_id,plan_id,previous_approval_id,decision_id,body)
          VALUES ($1,$2,$3,$4,$5,$6)`, [...keys, live.plan.path.planId,
          result.decision.previousApprovalId, result.decision.decisionId, result.decision]);
        for (const taskId of result.fenceTaskIds) {
          await sql.query(`INSERT INTO v2.task_fences (scope_id,goal_id,plan_id,task_id,decision_id)
            VALUES ($1,$2,$3,$4,$5)`, [...keys, live.plan.path.planId, taskId, result.decision.decisionId]);
        }
        return { ...state, ...(replacement && { planId: replacement.path.planId, scopeEpoch: replacement.scopeEpoch, admissionOpen: false }),
          kind: 'replan', needsReconciliation: head.workflow_needs_reconciliation || Boolean(replacement), control: { kind: replacement ? 'material_replan' : 'other' }, reference: reference(result.decision.decisionId, result.decision) };
      }
      case 'admit_plan': {
        if (!this.authority?.authorizeAdmission) return deny('workflow_admission_unavailable');
        const live = await this.#livePlan(sql, context, command.path, head, this.authority);
        const plan = requireLivePlan(context, live);
        const result = await sql.query(`SELECT body FROM v2.approvals WHERE scope_id=$1 AND goal_id=$2 AND plan_id=$3
          AND task_id IS NULL AND body->>'decision' IN ('approve','reject') ORDER BY decision_sequence DESC LIMIT 1`,
        [...keys, live.plan.path.planId]);
        if (!result.rows[0]) return deny('current_owner_approval_required');
        const approval = ApprovalSchema.parse(result.rows[0].body);
        if (approval.approvalId !== command.approvalId || approval.decision !== 'approve'
          || approval.scopeEpoch !== head.scope_epoch || !sameSubject(approval.owner, live.owner)
          || !samePlan(approval.path, plan.path) || approval.planDigest !== planDigest(plan)
          || approval.planRevision !== plan.revision || approval.effectiveConfigDigest !== live.effectiveConfigDigest
          || approval.grantSnapshotDigest !== live.grantSnapshotDigest) {
          return deny('current_owner_approval_required');
        }
        if (context.channel !== 'worker' || !proof || !currentOrder(head, proof)) return deny('workflow_order_required');
        const reauthorizeAnswer = head.workflow_phase === 'executing' && !head.admission_open
          && await pendingAnswer(sql, command.path, head);
        const reauthorizeBlock = !head.admission_open && ['executing', 'verifying'].includes(head.workflow_phase ?? '')
          && head.workflow_resume_sequence != null && head.workflow_resume_sequence <= head.workflow_sequence;
        if (!reauthorizeAnswer && !reauthorizeBlock && !['awaiting_approval', 'replanning'].includes(head.workflow_phase ?? '')) {
          return deny('workflow_order_required');
        }
        if (!head.workflow_approval_requested) return deny('workflow_order_required');
        if (head.workflow_needs_reconciliation) {
          const reconcile = this.authority.reconcileAdmission?.bind(this.authority);
          if (!reconcile || !await transactionIO(() => reconcile(context, command.path, live))) return deny('reconciliation_required');
          const retained = head.workflow_block?.retained;
          await sql.query(`UPDATE v2.reasoning_segments SET status='reconciled'
            WHERE scope_id=$1 AND goal_id=$2 AND status='running'
              AND ($3::bigint IS NULL OR sequence=$3) AND claim_generation IS NOT DISTINCT FROM $4::bigint`,
          [...keys, retained?.sequence ?? null, retained?.generation ?? null]);
        }
        const grant = await transactionIO(this.authority.authorizeAdmission.bind(this.authority, context, approval.approvalId, live));
        if (!sameGrant(grant, approval.authorization) || !sameSubject(grant.grantee, live.owner)
          || grant.capability.action !== 'approve' || grant.capability.capabilityId !== plan.approvalCapabilityId
          || !matchesApprovalResource(grant.capability.resource, plan.path, null)) return deny('current_owner_approval_required');
        await assertControlGrant(sql, grant, approval);
        return { ...state, admissionOpen: true, needsReconciliation: false, kind: 'goal_phase', control: { kind: 'admitted', approvalId: approval.approvalId },
          reference: reference(approval.approvalId, approval) };
      }
      case 'checkpoint': {
        if (!this.authority?.resolveCheckpoint) return deny('checkpoint_authority_unavailable');
        const live = await this.#livePlan(sql, context, command.path, head, this.authority);
        const resolved = await transactionIO(this.authority.resolveCheckpoint.bind(this.authority, context, command.checkpointId, live));
        const authority = ReasoningAuthoritySchema.parse({ ...resolved.state, live, now: await databaseTime(sql) });
        const output = validateReasoningOutput(context, command.output, authority);
        for (const ref of [...output.evidence, ...(output.artifact ? [output.artifact] : [])]) {
          await readArtifact(sql, command.path.scope, resolved.artifactBrainId, ref, resolved.decrypt);
        }
        await sql.query(`INSERT INTO v2.checkpoints
          (scope_id,goal_id,plan_id,task_id,checkpoint_id,scope_epoch,graph_version,input_digest,served_identity,artifact_brain_id,body)
          VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
        [...keys, live.plan.path.planId, authority.checkpoint.taskId, command.checkpointId,
          head.scope_epoch, command.graphVersion, command.inputDigest, command.servedIdentity, resolved.artifactBrainId, {
            version: output.version, outcome: output.outcome, evidence: output.evidence,
            artifact: output.artifact ?? null, questionId: output.question?.questionId ?? null,
          }]);
        return { ...state, kind: 'goal_phase', reference: reference(command.checkpointId, output) };
      }
      case 'goal_control': {
        const control = command.control;
        const owner = OwnerControlSchema.safeParse(control).success;
        if (owner && !(control.kind === 'answer' && head.workflow_wait?.kind === 'handoff'
            && head.workflow_wait.recipientDigest)) {
          const goal = await sql.query('SELECT owner_id,owner_actor FROM v2.goals WHERE scope_id=$1 AND goal_id=$2', keys);
          if (context.principal.role !== 'owner' || context.channel === 'worker'
              || goal.rows[0]?.owner_id !== context.principal.subject.principalId
              || goal.rows[0]?.owner_actor !== context.principal.subject.actorId) return deny('goal_owner_required');
        } else if (!owner && (context.channel !== 'worker' || !proof
            || (control.kind === 'reasoned' ? !finishingReasoning : !currentOrder(head, proof)))) {
          return deny('workflow_order_required');
        }
        if (control.kind === 'resume_blocked') {
          if ((!head.workflow_fenced && !head.recovery_readback) || head.workflow_block?.id !== control.blockId
              || head.workflow_block.reason === 'GOAL_WORKFLOW_CANCELLED' || head.workflow_block.mode === 'restore'
              || head.workflow_block.inspectRequired || head.workflow_resume_sequence != null
              || !await workflowBlockRecorded(sql, command.path, head.workflow_block)) {
            return deny('workflow_block_mismatch');
          }
          const reconcile = this.authority?.reconcileLifecycle?.bind(this.authority);
          if (!reconcile || !await transactionIO(() => reconcile(context, command.path, control))) return deny('reconciliation_required');
          // Only after the resolver proves exit and effect disposition may the immutable turn retry.
          const { retained, generation } = head.workflow_block;
          if (retained) {
            await sql.query(`UPDATE v2.reasoning_segments SET status='queued'
              WHERE scope_id=$1 AND goal_id=$2 AND sequence=$3 AND status IN ('running','exhausted')
                AND claim_generation IS NOT DISTINCT FROM $4::bigint`, [...keys, retained.sequence, retained.generation]);
          } else if (generation === undefined) {
            await sql.query(`UPDATE v2.reasoning_segments SET status='queued' WHERE scope_id=$1 AND goal_id=$2
              AND claim_generation IS NULL AND status IN ('running','exhausted')`, keys);
          }
          return { ...state, control, kind: 'goal_phase', reference: reference(command.commandId, control) };
        }
        if (control.kind === 'start_approved_reasoning' && (head.workflow_phase !== 'executing' || !head.admission_open
            || head.sequence !== head.workflow_sequence || head.workflow_needs_reconciliation
            || (await sql.query("SELECT 1 FROM v2.reasoning_segments WHERE scope_id=$1 AND goal_id=$2 AND status='running'", keys)).rowCount)) {
          return deny('approved_reasoning_unavailable');
        }
        if (control.kind === 'answer' || control.kind === 'expire' || control.kind === 'reassign_handoff') {
          const wait = head.workflow_wait;
          if (head.workflow_phase !== 'waiting_input' || head.sequence !== head.workflow_sequence || wait?.digest !== canonicalDigest(control.wait)
              || wait.epoch !== control.epoch) return deny('stale_goal_wait');
          const now = Date.parse(await databaseTime(sql));
          if (control.kind === 'reassign_handoff') {
            const reassign = this.authority?.bindHandoffReassignment?.bind(this.authority);
            if (wait.kind !== 'handoff' || !wait.recipientDigest || now >= wait.deadlineMs || !reassign
                || !await transactionIO(() => reassign(context, command.path, control))) return deny('invalid_handoff_reassignment');
          }
          if (control.kind === 'answer') {
            if (wait.kind === 'handoff' && wait.recipientDigest
                && canonicalDigest(context.principal.subject) !== wait.recipientDigest) return deny('stale_handoff_recipient');
            if (now >= wait.deadlineMs) return deny('expired_goal_wait');
            const bindAnswer = this.authority?.bindAnswer?.bind(this.authority);
            if (!bindAnswer || !await transactionIO(() => bindAnswer(context, command.path, control))) return deny('goal_answer_unavailable');
          }
          if (control.kind === 'expire' && now < wait.deadlineMs) return deny('goal_wait_not_due');
        }
        if (control.kind === 'resume' || control.kind === 'finish_cancel' || control.kind === 'complete') {
          if (head.recovery_readback) {
            const block = head.workflow_block;
            if (!block || block.inspectRequired || !await workflowBlockRecorded(sql, command.path, block)) {
              return deny('reconciliation_required');
            }
            if (!block.retained && (await sql.query(
              "SELECT 1 FROM v2.reasoning_segments WHERE scope_id=$1 AND goal_id=$2 AND status='running'", keys)).rowCount) {
              return deny('reconciliation_required');
            }
          }
          const phase = { resume: 'paused', finish_cancel: 'cancelling', complete: 'verifying' }[control.kind];
          const reconcile = this.authority?.reconcileLifecycle?.bind(this.authority);
          if (head.workflow_phase !== phase || head.sequence !== head.workflow_sequence
              || !reconcile || !await transactionIO(() => reconcile(context, command.path, control))) return deny('reconciliation_required');
          // The trusted resolver verifies physical exit/readback and the immutable evidence ref.
          const retained = head.workflow_block?.retained;
          await sql.query(`UPDATE v2.reasoning_segments SET status='reconciled'
            WHERE scope_id=$1 AND goal_id=$2 AND status='running'
              AND ($3::bigint IS NULL OR sequence=$3) AND claim_generation IS NOT DISTINCT FROM $4::bigint`,
          [...keys, retained?.sequence ?? null, retained?.generation ?? null]);
        }
        const closesAdmission = ['stop', 'cancel', 'expire', 'stall', 'complete'].includes(control.kind);
        return { ...state, control, kind: 'goal_phase', admissionOpen: closesAdmission ? false : state.admissionOpen,
          needsReconciliation: control.kind === 'resume' ? false : head.workflow_needs_reconciliation || closesAdmission,
          reference: reference(control.kind === 'stall' ? control.reason ?? 'GOAL_REASONING_FENCED' : command.commandId, control) };
      }
      case 'reasoning_notice': {
        if (context.channel !== 'worker') return deny('workflow_worker_required');
        await sql.query(`INSERT INTO v2.reasoning_notices (scope_id,goal_id,sequence,attempt,provider,code,event_id,failure)
          VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
          ON CONFLICT (scope_id,goal_id,sequence,attempt,code) DO UPDATE SET event_id=excluded.event_id
          WHERE v2.reasoning_notices.event_id IS NULL`,
        [...keys, command.sequence, command.attempt, command.provider, command.code, command.eventId, command.failure ?? null]);
        return { ...state, kind: 'goal_phase', reference: reference(command.recoveryIncident ? REASONING_RECONCILIATION_REQUIRED : command.eventId, command) };
      }
      case 'workflow_block':
        return { ...state, admissionOpen: false, ...(command.block.mode === 'readback' && {
          needsReconciliation: true, control: { kind: 'stall' as const, reason: REASONING_RECONCILIATION_REQUIRED,
            ...(command.block.retained && { reasoningSequence: command.block.retained.sequence }) },
        }), kind: 'goal_phase', reference: reference(command.block.reason, command.block) };
      case 'append_usage':
        await appendUsage(sql, command.record, command.path);
        return { ...state, kind: 'usage', reference: reference(command.record.recordId, command.record) };
    }
  }
}

// The previous wire contracts identify recovery notices by the retained trigger sequence.
async function legacyRecoveryNotice(sql: Sql, path: GoalPath, sequence: number): Promise<Event | null> {
  const result = await sql.query(`SELECT o.body FROM v2.outbox o
    LEFT JOIN v2.reasoning_notices n USING (scope_id,goal_id,event_id)
    WHERE o.scope_id=$1 AND o.goal_id=$2 AND (
      (o.delivery_channel='reasoning-notice' AND n.sequence=$3 AND n.code='reconciliation_required') OR
      (o.delivery_channel='workflow-notice' AND o.workflow_control @> $4::jsonb))
    ORDER BY o.sequence LIMIT 1`, [...goalKey(path), sequence,
    { kind: 'stall', reason: REASONING_RECONCILIATION_REQUIRED, reasoningSequence: sequence }]);
  return result.rows[0] ? EventSchema.parse(result.rows[0].body) : null;
}

async function deliveryChannel(sql: Sql, command: InternalCommand): Promise<DeliveryChannel> {
  if (command.kind === 'workflow_block') return 'workflow-notice';
  if (command.kind === 'goal_control' && command.control.kind === 'stall') {
    const { reason, reasoningSequence } = command.control;
    if (reason === REASONING_RECONCILIATION_REQUIRED && reasoningSequence !== undefined
        && await legacyRecoveryNotice(sql, command.path, reasoningSequence)) return 'events';
    return 'workflow-notice';
  }
  if (command.kind === 'reasoning_notice') {
    if (command.code === 'reconciliation_required' && await legacyRecoveryNotice(sql, command.path, command.sequence)) return 'events';
    return 'reasoning-notice';
  }
  return 'events';
}

export async function recoveryNotice(sql: Sql, path: GoalPath, incidentId: string, legacySequence?: number): Promise<Event | null> {
  const result = await sql.query(`SELECT body FROM v2.outbox WHERE scope_id=$1 AND goal_id=$2
    AND recovery_incident=$3`, [...goalKey(path), incidentId]);
  if (result.rows[0]) return EventSchema.parse(result.rows[0].body);
  return legacySequence === undefined ? null : legacyRecoveryNotice(sql, path, legacySequence);
}

function workflowBlockKey(path: GoalPath, block: WorkflowBlock) {
  if (block.legacyReceipt) return canonicalDigest({ path, block: { id: block.id, reason: block.reason } });
  return block.generation === undefined ? canonicalDigest({ path, block })
    : canonicalDigest({ path, incidentId: block.id, operation: 'record' });
}

export async function workflowBlockRecorded(sql: Sql, path: GoalPath, block: WorkflowBlock): Promise<Event | null> {
  const result = await sql.query(`SELECT body FROM v2.outbox WHERE scope_id=$1 AND goal_id=$2 AND event_id=$3`, [...goalKey(path), workflowBlockKey(path, block)]);
  return result.rows[0] ? EventSchema.parse(result.rows[0].body) : null;
}

// A turn retains its trigger while usage, checkpoint metadata and ordered answer
// reauthorization advance the Goal. All other controls supersede it.
export async function reasoningTrigger(sql: Sql, path: GoalPath, sequence: number,
  head: Awaited<ReturnType<typeof lockGoal>>) {
  if (head.workflow_fenced || head.recovery_readback || sequence > head.workflow_sequence
      || (head.workflow_resume_sequence != null && head.workflow_resume_sequence > head.workflow_sequence)) return null;
  const row = (await sql.query(`SELECT o.workflow_control->>'kind' AS kind,s.token,s.phase
    FROM v2.outbox o JOIN v2.workflow_steps s USING(scope_id,goal_id,sequence)
    WHERE o.scope_id=$1 AND o.goal_id=$2 AND o.sequence=$3 AND s.lineage=$4
      AND NOT EXISTS (SELECT 1 FROM v2.outbox later
        WHERE (later.scope_id,later.goal_id)=(o.scope_id,o.goal_id) AND later.sequence>o.sequence
          AND NOT ((later.workflow_control IS NULL AND later.body->>'kind' IN ('goal_phase','usage'))
            OR COALESCE(later.workflow_control->>'kind'='resume_blocked', false)
            OR COALESCE(later.workflow_control->>'kind'='admitted' AND later.sequence>$5
              AND o.workflow_control->>'kind'='start_approved_reasoning', false)
            OR COALESCE(later.workflow_control->>'kind'='admitted' AND o.workflow_control->>'kind'='answer', false)))`,
  [...goalKey(path), sequence, head.workflow_lineage, head.workflow_resume_sequence ?? null])).rows[0];
  if (!row || row.phase !== head.workflow_phase
      || (row.phase === 'reasoning' ? !['start_reasoning','answer','resume'].includes(String(row.kind))
        : row.phase !== 'executing' || !['start_approved_reasoning','answer'].includes(String(row.kind)))) return null;
  return { kind: row.kind, token: row.token };
}

async function pendingAnswer(sql: Sql, path: GoalPath, head: Awaited<ReturnType<typeof lockGoal>>) {
  const row = (await sql.query(`SELECT sequence FROM v2.outbox WHERE scope_id=$1 AND goal_id=$2
    AND workflow_control->>'kind'='answer' ORDER BY sequence DESC LIMIT 1`, [...goalKey(path)])).rows[0];
  return Boolean(row && (await reasoningTrigger(sql, path, Number(row.sequence), head))?.kind === 'answer');
}

export function currentOrder(head: z.infer<typeof HeadSchema>, proof: OrderedProof): boolean {
  return !head.workflow_fenced && !head.recovery_readback && head.workflow_lineage === proof.lineage
    && head.workflow_sequence === proof.sequence && head.sequence === proof.sequence && head.workflow_token === proof.token;
}

export type OutboxClaim = { event: Event; workerId: string; fencingToken: string };
type DeliveryChannel = 'events' | 'reasoning-notice' | 'workflow-notice';
type DeliveryAck = { eventId: string; workerId: string; fencingToken: string };
const outboxRequest = { purpose: 'jobs', action: 'read' } as const;
export const recoveryDelivery = `(delivery_channel='workflow-notice' OR (delivery_channel='reasoning-notice' AND EXISTS (
  SELECT 1 FROM v2.reasoning_notices n WHERE (n.scope_id,n.goal_id,n.event_id)=(outbox.scope_id,outbox.goal_id,outbox.event_id)
    AND n.code='reconciliation_required')))`;

// Only the earliest unacknowledged event can be locked or reclaimed for a Goal.
export async function claimNext(broker: ConnectionBroker, context: TenantContext, path: GoalPath,
  options: { workerId: string; leaseMs: number; channel?: DeliveryChannel }): Promise<OutboxClaim | null> {
  requireContext(context, path.scope, context.scopeEpoch);
  const workerId = id.parse(options.workerId);
  const leaseMs = z.int().positive().max(2_147_483_647).parse(options.leaseMs);
  const fencingToken = randomUUID();
  const channel = options.channel === 'workflow-notice'
    ? `(${recoveryDelivery} AND $6='workflow-notice')` : 'delivery_channel=$6';
  return broker.run(context, outboxRequest, async sql => {
    const result = await sql.query(`WITH candidate AS (
      SELECT scope_id, goal_id, sequence FROM v2.outbox WHERE scope_id=$1 AND goal_id=$2 AND ${channel}
        AND sequence=(SELECT min(sequence) FROM v2.outbox WHERE scope_id=$1 AND goal_id=$2
          AND ${channel} AND delivered_at IS NULL)
        AND delivered_at IS NULL AND (claim_expires_at IS NULL OR claim_expires_at <= clock_timestamp())
      FOR UPDATE SKIP LOCKED
    ) UPDATE v2.outbox o SET claimant_id=$3, claim_token=$4,
      claim_expires_at=clock_timestamp() + $5::integer * interval '1 millisecond'
    FROM candidate c WHERE (o.scope_id,o.goal_id,o.sequence) = (c.scope_id,c.goal_id,c.sequence)
    RETURNING o.body`, [...goalKey(path), workerId, fencingToken, leaseMs, options.channel ?? 'events']);
    const row = result.rows[0];
    return row ? { event: EventSchema.parse(row.body), workerId, fencingToken } : null;
  });
}

async function finishClaim(broker: ConnectionBroker, context: TenantContext, path: GoalPath, ack: DeliveryAck,
  delivered: boolean): Promise<boolean> {
  requireContext(context, path.scope, context.scopeEpoch);
  const keys = [...goalKey(path), id.parse(ack.eventId), id.parse(ack.workerId), z.uuid().parse(ack.fencingToken)];
  return broker.run(context, outboxRequest, async sql => {
    // Acquire the row first so expiry is evaluated even after waiting for another writer.
    const match = `scope_id=$1 AND goal_id=$2 AND event_id=$3 AND claimant_id=$4 AND claim_token=$5 AND delivered_at IS NULL`;
    if (!(await sql.query(`SELECT 1 FROM v2.outbox WHERE ${match} FOR UPDATE`, keys)).rowCount) return false;
    const result = await sql.query(`UPDATE v2.outbox SET delivered_at=CASE WHEN $6 THEN clock_timestamp() ELSE NULL END,
      claimant_id=NULL, claim_token=NULL, claim_expires_at=NULL WHERE ${match} AND claim_expires_at > clock_timestamp()`,
    [...keys, delivered]);
    return result.rowCount === 1;
  });
}

export function ackDelivery(broker: ConnectionBroker, context: TenantContext, path: GoalPath, ack: DeliveryAck): Promise<boolean> {
  return finishClaim(broker, context, path, ack, true);
}

// The receiver deduplicates by the committed event ID, including after a lost reply.
export async function deliverNext(broker: ConnectionBroker, context: TenantContext, path: GoalPath,
  deliver: (event: Event) => Promise<void>, channel: DeliveryChannel = 'events'): Promise<boolean> {
  const claim = await claimNext(broker, context, path, { workerId: randomUUID(), leaseMs: 30_000, channel });
  if (!claim) return false;
  const ack = { eventId: claim.event.eventId, workerId: claim.workerId, fencingToken: claim.fencingToken };
  try {
    await deliver(claim.event);
  } catch (error) {
    await finishClaim(broker, context, path, ack, false).catch(() => false);
    throw error;
  }
  return ackDelivery(broker, context, path, ack);
}
