import { randomUUID } from 'node:crypto';
import { z } from 'zod';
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
import { UsageLedgerRecordSchema } from '../contracts/usage.ts';

type ReplanAuthority = z.infer<typeof ReplanAuthoritySchema>;

const commandFields = { path: GoalPathSchema, commandId: id, eventId: id, correlationId: id, expectedRevision: revision };
const CommandSchema = z.discriminatedUnion('kind', [
  z.strictObject({ ...commandFields, kind: z.literal('create_goal'), goal: GoalSchema }),
  z.strictObject({ ...commandFields, kind: z.literal('publish_plan'), plan: PlanVersionSchema }),
  z.strictObject({ ...commandFields, kind: z.literal('record_decision'), callback: CallbackSchema }),
  z.strictObject({ ...commandFields, kind: z.literal('apply_replan'), decision: ReplanDecisionSchema, replacement: PlanVersionSchema.nullable() }),
  z.strictObject({ ...commandFields, kind: z.literal('admit_plan'), approvalId: id }),
  z.strictObject({ ...commandFields, kind: z.literal('checkpoint'), checkpointId: id, graphVersion: id,
    inputDigest: digest, servedIdentity: ModelIdentitySchema, output: ReasoningOutputSchema }),
  z.strictObject({ ...commandFields, kind: z.literal('append_usage'), record: UsageLedgerRecordSchema }),
]);
export type Command = z.infer<typeof CommandSchema>;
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
  resolveReplan(context: TenantContext, decisionId: string, live: PlanAuthority): Promise<ReplanAuthority>;
};
const HeadSchema = z.object({
  revision: z.coerce.number().pipe(revision), sequence: z.coerce.number().pipe(revision),
  scope_epoch: z.coerce.number().pipe(revision), plan_id: id.nullable(), admission_open: z.boolean(),
});

export const goalKey = (path: GoalPath) => [scopeKey(path.scope), path.goalId] as const;

export async function lockGoal(sql: Sql, path: GoalPath) {
  const result = await sql.query('SELECT * FROM v2.goal_heads WHERE scope_id=$1 AND goal_id=$2 FOR UPDATE', [...goalKey(path)]);
  if (result.rows.length !== 1) return deny('goal_unavailable');
  return HeadSchema.parse(result.rows[0]);
}

export async function databaseTime(sql: Sql): Promise<string> {
  const result = await sql.query('SELECT clock_timestamp() AS now');
  return z.date().parse(result.rows[0]?.now).toISOString();
}

export async function loadPlan(sql: Sql, context: TenantContext, path: GoalPath,
  head: Awaited<ReturnType<typeof lockGoal>>): Promise<PlanState> {
  const result = await sql.query(`SELECT p.body AS plan, g.body AS goal, p.digest FROM v2.plan_versions p
    JOIN v2.goals g USING (scope_id, goal_id) WHERE p.scope_id=$1 AND p.goal_id=$2 AND p.plan_id=$3`,
  [...goalKey(path), head.plan_id]);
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
  await sql.query(`INSERT INTO v2.goal_heads (scope_id,goal_id,scope_epoch)
    VALUES ($1,$2,$3) ON CONFLICT (scope_id,goal_id) DO NOTHING`, [...keys, epoch]);
}

async function insertPlan(sql: Sql, plan: PlanVersion) {
  const keys = [...goalKey(plan.path), plan.path.planId];
  await sql.query(`INSERT INTO v2.plan_versions (scope_id,goal_id,plan_id,revision,digest,body)
    VALUES ($1,$2,$3,$4,$5,$6)`, [...keys, plan.revision, planDigest(plan), plan]);
  await sql.query(`INSERT INTO v2.plan_tasks (scope_id,goal_id,plan_id,task_id)
    SELECT $1,$2,$3,unnest($4::text[])`, [...keys, plan.tasks.map(task => task.path.taskId)]);
}

type Mutation = {
  kind: Event['kind']; reference: Event['reference']; planId: string | null; scopeEpoch: number; admissionOpen: boolean;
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
    return this.broker.run(context, { purpose: 'command', action: 'read' }, async sql => {
      const keys = [...goalKey(command.path)];
      if (command.kind === 'create_goal') {
        if (!sameGoal(command.path, command.goal.path) || command.expectedRevision !== 0
            || !sameSubject(context.principal.subject, command.goal.owner) || context.principal.role !== 'owner') {
          return deny('invalid_goal_binding');
        }
        await insertGoal(sql, command.goal, context.scopeEpoch);
      }
      const head = await lockGoal(sql, command.path);
      const requestHash = canonicalDigest(command);
      const existing = await sql.query(`SELECT request_hash, body FROM v2.inbox
        WHERE scope_id=$1 AND command_id=$2`, [keys[0], command.commandId]);
      const saved = existing.rows[0];
      if (saved) {
        if (saved.request_hash !== requestHash) return deny('command_id_conflict');
        return EventSchema.parse(saved.body);
      }
      if (head.revision !== command.expectedRevision) return deny('revision_conflict');
      const mutation = await this.#apply(sql, context, command, head);
      const event = EventSchema.parse({
        version: 1, path: command.path, eventId: command.eventId, commandId: command.commandId, kind: mutation.kind,
        sequence: head.sequence + 1, scopeEpoch: mutation.scopeEpoch, correlationId: command.correlationId,
        occurredAt: await databaseTime(sql), reference: EvidenceRefSchema.parse(mutation.reference),
      });
      const { actorId, principalId } = context.principal.subject;
      await sql.query(`INSERT INTO v2.inbox (scope_id,goal_id,command_id,event_id,actor_id,principal_id,request_hash,body)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, [...keys, command.commandId, event.eventId, actorId, principalId, requestHash, event]);
      await sql.query(`INSERT INTO v2.outbox (scope_id,goal_id,sequence,command_id,event_id,body)
        VALUES ($1,$2,$3,$4,$5,$6)`, [...keys, event.sequence, event.commandId, event.eventId, event]);
      await sql.query(`INSERT INTO v2.audit
        (scope_id,goal_id,sequence,command_id,actor_id,principal_id,purpose,correlation_id,event_kind,reference_digest)
        VALUES ($1,$2,$3,$4,$5,$6,'command',$7,$8,$9)`,
      [...keys, event.sequence, event.commandId, actorId, principalId, event.correlationId, event.kind, event.reference.digest]);
      const updated = await sql.query(`UPDATE v2.goal_heads SET revision=$3,sequence=$4,scope_epoch=$5,plan_id=$6,admission_open=$7
        WHERE scope_id=$1 AND goal_id=$2 AND revision=$8`, [
        ...keys, head.revision + 1, event.sequence, mutation.scopeEpoch, mutation.planId, mutation.admissionOpen, head.revision,
      ]);
      if (updated.rowCount !== 1) return deny('revision_conflict');
      return event;
    });
  }

  async #apply(sql: Sql, context: TenantContext, command: Command, head: Awaited<ReturnType<typeof lockGoal>>): Promise<Mutation> {
    const keys = [...goalKey(command.path)];
    const state = { planId: head.plan_id, scopeEpoch: head.scope_epoch, admissionOpen: head.admission_open };
    const reference = (evidenceId: string, body: unknown) => ({ evidenceId, revision: head.revision + 1, digest: canonicalDigest(body) });
    switch (command.kind) {
      case 'create_goal':
        return { ...state, kind: 'goal_phase', reference: reference(command.path.goalId, command.goal) };
      case 'publish_plan':
        if (!sameGoal(command.path, command.plan.path) || command.plan.scopeEpoch !== head.scope_epoch
            || command.plan.revision !== head.revision + 1 || head.plan_id !== null
            || !sameSubject(command.plan.requestedBy, context.principal.subject)) return deny('invalid_plan_binding');
        await insertPlan(sql, command.plan);
        return { ...state, planId: command.plan.path.planId, admissionOpen: false, kind: 'goal_phase',
          reference: reference(command.plan.path.planId, command.plan) };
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
          kind: 'replan', reference: reference(result.decision.decisionId, result.decision) };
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
        // This resolver verifies an ordered workflow claim and resolves the approval's current grant.
        const grant = await transactionIO(this.authority.authorizeAdmission.bind(this.authority, context, approval.approvalId, live));
        if (!sameGrant(grant, approval.authorization) || !sameSubject(grant.grantee, live.owner)
          || grant.capability.action !== 'approve' || grant.capability.capabilityId !== plan.approvalCapabilityId
          || !matchesApprovalResource(grant.capability.resource, plan.path, null)) return deny('current_owner_approval_required');
        await assertControlGrant(sql, grant, approval);
        return { ...state, admissionOpen: true, kind: 'goal_phase', reference: reference(approval.approvalId, approval) };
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
      case 'append_usage':
        await appendUsage(sql, command.record, command.path);
        return { ...state, kind: 'usage', reference: reference(command.record.recordId, command.record) };
    }
  }
}

export type OutboxClaim = { event: Event; workerId: string; fencingToken: string };
type DeliveryAck = { eventId: string; workerId: string; fencingToken: string };
const outboxRequest = { purpose: 'jobs', action: 'read' } as const;

// Only the earliest unacknowledged event can be locked or reclaimed for a Goal.
export async function claimNext(broker: ConnectionBroker, context: TenantContext, path: GoalPath,
  options: { workerId: string; leaseMs: number }): Promise<OutboxClaim | null> {
  requireContext(context, path.scope, context.scopeEpoch);
  const workerId = id.parse(options.workerId);
  const leaseMs = z.int().positive().max(2_147_483_647).parse(options.leaseMs);
  const fencingToken = randomUUID();
  return broker.run(context, outboxRequest, async sql => {
    const result = await sql.query(`WITH candidate AS (
      SELECT scope_id, goal_id, sequence FROM v2.outbox WHERE scope_id=$1 AND goal_id=$2
        AND sequence=(SELECT min(sequence) FROM v2.outbox WHERE scope_id=$1 AND goal_id=$2 AND delivered_at IS NULL)
        AND delivered_at IS NULL AND (claim_expires_at IS NULL OR claim_expires_at <= clock_timestamp())
      FOR UPDATE SKIP LOCKED
    ) UPDATE v2.outbox o SET claimant_id=$3, claim_token=$4,
      claim_expires_at=clock_timestamp() + $5::integer * interval '1 millisecond'
    FROM candidate c WHERE (o.scope_id,o.goal_id,o.sequence) = (c.scope_id,c.goal_id,c.sequence)
    RETURNING o.body`, [...goalKey(path), workerId, fencingToken, leaseMs]);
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
  deliver: (event: Event) => Promise<void>): Promise<boolean> {
  const claim = await claimNext(broker, context, path, { workerId: randomUUID(), leaseMs: 30_000 });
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
