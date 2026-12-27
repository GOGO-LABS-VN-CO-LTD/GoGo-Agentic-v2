import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import { bindHandoffReassignment } from './handoff-reassignment.ts';
import type { ResolveHandoffReassignment } from './handoff-reassignment.ts';
import { bindExistingGoalArtifact, checkCompanyArtifactIntake, goalArtifactCollector, provisionGoalArtifact } from '../context/artifacts.ts';
import type { ExistingGoalArtifact, GoalArtifact, GoalArtifactAccess } from '../context/artifacts.ts';
import { LifecycleRecordSchema, OwnerControlSchema, WorkerControlSchema } from '../contracts/lifecycle.ts';
import type { LifecycleRecord, OwnerControl, WorkerControl } from '../contracts/lifecycle.ts';
import {
  ApprovalSchema, CallbackSchema, EventSchema, FindingSchema, GoalSchema, GoalStateSchema, PlanVersionSchema, QuestionSchema, ReasoningOutputSchema, ReplanDecisionSchema,
} from '../contracts/domain.ts';
import type { Approval, Callback, Event, Goal, PlanVersion, Question } from '../contracts/domain.ts';
import { ReplanEvidenceSchema } from '../contracts/replan.ts';
import type { ReplanCompletion, ReplanEvidence } from '../contracts/replan.ts';
import { DecisionAuthoritySchema, PlanDigestsSchema, recordOwnerDecision, ReasoningAuthoritySchema, requireLivePlan,
  validateReasoningOutput } from '../contracts/admission.ts';
import type { DecisionAuthority, PlanAuthority, PlanDigests } from '../contracts/admission.ts';
import { goalEdges } from '../temporal/workflows/goal-edges.ts';
import { applyReplan, ReplanAuthoritySchema } from '../contracts/transitions.ts';
import { canonicalDigest, planBytes, planDigest, sha256 } from '../contracts/digests.ts';
import { verifyG5RunRenewalSignature } from './g5-owner-key.ts';
import { RenewRunAuthorizationSchema, SignedRunRenewalSchema } from '../contracts/run-renewal.ts';
import { opaqueWorkflowId } from '../temporal/wire.ts';
import { GrantSchema, matchesApprovalResource } from '../contracts/expansion.ts';
import type { Grant } from '../contracts/expansion.ts';
import { requireContext, sameGrant } from '../contracts/identity.ts';
import type { TelegramAddress, TenantContext } from '../contracts/identity.ts';
import { commandOperation } from '../contracts/policy.ts';
import type { PolicyRequest } from '../contracts/policy.ts';
import type { EvidenceRef } from '../contracts/scope.ts';
import { DomainDenial, deny, EvidenceRefSchema, GoalPathSchema, id, ModelIdentitySchema, digest, revision, sameGoal, samePlan, sameScope, sameSubject } from '../contracts/scope.ts';
import type { GoalPath, PlanPath, Product } from '../contracts/scope.ts';
import { bindTenantSettings, rollbackWith, scopeKey, tenantBinding, transactionIO } from './postgres.ts';
import type { ConnectionBroker, ConnectionPool, Sql } from './postgres.ts';
import { goalResource, ingressRequest, operationRegistry } from './ingress-policy.ts';
import type { IngressPolicy } from './ingress-policy.ts';
import { readArtifact } from './brain.ts';
import type { ArtifactDecryptor, ArtifactEncryption } from './brain.ts';
import type { PlanReviewAuthority } from '../planning/critique-ledger.ts';
import { followsCritiqueAncestor, readPlanCritique, requirePlanCritique } from '../planning/critique-ledger.ts';
import { planQuestion, planQuestionReference, reviewButtons, reviewDeadline, ReviewResponse, ReviewTicket,
  ReviewToken, sameResponse } from '../planning/owner-review.ts';
import { PolicyDenied } from './policy.ts';
import { telegramIntakeRequestNamespace } from './telegram-intake.ts';
import { recordTelegramUpdate, TelegramTicketDenied } from './telegram-poll.ts';
import type { TelegramPollUpdate } from './telegram-poll.ts';
import { appendUsage } from './usage.ts';
import { LaunchFailure } from '../contracts/cli.ts';
import { UsageLedgerRecordSchema } from '../contracts/usage.ts';
import { analyzeReplan, isMaterial, replacementUsesInvalidatedEvidence, triggerReferences } from '../planning/replan.ts';
import { assembleSuccessor } from '../planning/successor.ts';
import type { SuccessorPlanning, SuccessorSource } from '../planning/successor.ts';
import { openReplanEscalation, pendingTriggers, recordTrigger, replanBudgetReached, replanEscalated, requireReplanReconciliation,
  retainedFindingReferences, verifiedBase, verifiedCompletions } from './replan.ts';

import type { CompletionReadback } from './replan.ts';
import { WorkflowBlockSchema } from '../temporal/workflows/schema.ts';
import { REASONING_RECONCILIATION_REQUIRED } from '../temporal/workflows/protocol.ts';
import type { WorkflowBlock } from '../temporal/workflows/protocol.ts';

type ReplanAuthority = z.infer<typeof ReplanAuthoritySchema>;

function parseGeneratedValue<T>(schema: z.ZodType<T>, input: unknown, code: string): T {
  const result = schema.safeParse(input);
  if (!result.success) throw Object.assign(new Error(code, { cause: result.error }), { code });
  return result.data;
}

const commandFields = { path: GoalPathSchema, commandId: id, eventId: id, correlationId: id, expectedRevision: revision };
const requestKeyFields = { requestNamespace: id, requestId: id };
const initialRequest = z.strictObject({ ...requestKeyFields, requestRevision: z.literal(1), inputDigest: digest.optional() });
const followUpRequest = z.strictObject({ ...requestKeyFields, path: GoalPathSchema, commandId: id,
  expectedRequestRevision: revision.min(1).max(Number.MAX_SAFE_INTEGER - 1), parentDigest: digest,
  objective: GoalSchema.shape.objective, inputDigest: digest.optional() });
export const pilotRequestNamespace = 'g5-pilot';
type RequestKey = { requestNamespace: string; requestId: string };

function requestKey(environmentId: string, path: GoalPath, request: RequestKey) {
  return [environmentId, scopeKey(path.scope), request.requestNamespace, request.requestId] as const;
}

function businessDigest(objective: string) {
  return canonicalDigest({ objective });
}

function requestReceipt(request: RequestKey, requestRevision: number, inputDigest: string, parentDigest: string | null, commandId: string) {
  const { requestNamespace, requestId } = request;
  return { requestNamespace, requestId, requestRevision, inputDigest, parentDigest, commandId };
}

const savedRequest = z.object({ request_revision: z.coerce.number().pipe(revision.min(1)),
  input_digest: digest, parent_digest: digest.nullable(), command_id: id });
const savedCreate = z.object({ goal_id: id, request_hash: digest, body: EventSchema });

async function requestCreate(sql: Sql, key: ReturnType<typeof requestKey>) {
  const row = (await sql.query(`SELECT b.goal_id, i.request_hash, i.body FROM v2.request_bindings b
    LEFT JOIN v2.inbox i ON (i.scope_id,i.goal_id,i.command_id)=(b.scope_id,b.goal_id,b.create_command_id)
    WHERE (b.environment_id,b.scope_id,b.request_namespace,b.request_id)=($1,$2,$3,$4)`, [...key])).rows[0];
  if (row && row.body === null) return deny('goal_unavailable');
  return row ? savedCreate.parse(row) : undefined;
}

async function lockRequest(sql: Sql, key: ReturnType<typeof requestKey>) {
  await sql.query('SELECT pg_advisory_xact_lock(hashtextextended($1,63))', [canonicalDigest(key)]);
}

async function saveInitialRequest(sql: Sql, key: ReturnType<typeof requestKey>, event: Event, inputDigest: string) {
  const inserted = await sql.query(`INSERT INTO v2.request_bindings
    (environment_id,scope_id,request_namespace,request_id,goal_id,create_command_id)
    VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING`, [...key, event.path.goalId, event.commandId]);
  if (inserted.rowCount !== 1) return deny('idempotency_conflict');
  await sql.query(`INSERT INTO v2.request_revisions
    (environment_id,scope_id,request_namespace,request_id,request_revision,input_digest,command_id)
    VALUES ($1,$2,$3,$4,1,$5,$6)`, [...key, inputDigest, event.commandId]);
}

export const CommandSchema = z.discriminatedUnion('kind', [
  z.strictObject({ ...commandFields, kind: z.literal('create_goal'), goal: GoalSchema, request: initialRequest.optional() }),
  z.strictObject({ ...commandFields, kind: z.literal('publish_plan'), plan: PlanVersionSchema }),
  z.strictObject({ ...commandFields, kind: z.literal('record_decision'), callback: CallbackSchema }),
  z.strictObject({ ...commandFields, kind: z.literal('open_owner_review'), reviewId: z.uuid(), taskId: id.nullable(), sourceSequence: revision.optional(), replacesReview: z.uuid().optional() }),
  z.strictObject({ ...commandFields, kind: z.literal('respond_owner_review'), reviewId: z.uuid(), token: ReviewToken,
    planDigest: digest.nullable(), response: ReviewResponse }),
  z.strictObject({ ...commandFields, kind: z.literal('answer_plan_question'), reviewId: z.uuid(), planDigest: digest,
    answer: EvidenceRefSchema }),
  z.strictObject({ ...commandFields, kind: z.literal('resolve_replan_exhaustion'), triggerDigest: digest,
    planDigest: digest, decision: z.enum(['repair', 'end']) }),
  z.strictObject({ ...commandFields, kind: z.literal('apply_replan'), decision: ReplanDecisionSchema, replacement: PlanVersionSchema.nullable() }),
  z.strictObject({ ...commandFields, kind: z.literal('record_replan_evidence'), source: EvidenceRefSchema }),
  z.strictObject({ ...commandFields, kind: z.literal('admit_plan'), approvalId: id }),
  z.strictObject({ ...commandFields, kind: z.literal('checkpoint'), checkpointId: id, graphVersion: id,
    inputDigest: digest, servedIdentity: ModelIdentitySchema, output: ReasoningOutputSchema }),
  z.strictObject({ ...commandFields, kind: z.literal('goal_control'), control: z.union([OwnerControlSchema, WorkerControlSchema]) }),
  z.strictObject({ ...commandFields, kind: z.literal('reasoning_notice'), sequence: revision, attempt: id,
    provider: z.enum(['codex','claude','openrouter']), code: id, failure: LaunchFailure.optional(), recoveryIncident: z.uuid().optional() }),
  z.strictObject({ ...commandFields, kind: z.literal('append_usage'), record: UsageLedgerRecordSchema }),
]);
export type Command = z.infer<typeof CommandSchema>;
type OwnerRenewal = Pick<Command, keyof typeof commandFields> & {
  kind: 'renew_run_authorization'; proof: z.infer<typeof SignedRunRenewalSchema>;
};
type IngressCommand = Command | OwnerRenewal;
export { BlockReasonSchema, WorkflowBlockSchema } from '../temporal/workflows/schema.ts';
type InternalCommand = IngressCommand | (Pick<Command, keyof typeof commandFields> & { kind: 'workflow_block'; block: WorkflowBlock });
// The composition root supplies these from the current configuration, grant and budget authorities.
export type ResolvePlanDigests = (context: TenantContext, path: PlanPath) => Promise<PlanDigests & { review?: PlanReviewAuthority }>;
// `snapshot` is passed only by the read-only renewal probe: resolve in that exported snapshot, read only, no lock.
export type ResolveRenewalDigests = (context: TenantContext, path: PlanPath, snapshot?: { importSnapshot: string })
  => ReturnType<ResolvePlanDigests>;
export type PlanState = Omit<PlanAuthority, keyof PlanDigests>;
export type GoalArtifactIntake = {
  pool: ConnectionPool;
  encryption: Pick<ArtifactEncryption, 'seal'>;
  resolve(context: TenantContext, goal: Goal): Promise<readonly (Omit<GoalArtifact, 'path'> | ExistingGoalArtifact)[]>;
  // A trusted provisioner that writes the artifact's own lineage too (TGP-P1b direct intake evidence); absent, the
  // artifact links to sources and documents that already exist.
  provision?: (artifact: GoalArtifact) => Promise<void>;
};
type ResolvedGoalIntake = { artifacts: Awaited<ReturnType<GoalArtifactIntake['resolve']>>; manifest: string };
type StageIntake = (sql: Sql, replay: Event | undefined) => Promise<void>;
// Claimed plan IDs are derived by the Telegram planning claim (0115); one never resolves through the generic authority.
export const claimedPlanId = /^tgp-plan-[0-9a-f]{64}$/u;

export type CommandAuthority = {
  resolvePlanDigests: ResolvePlanDigests;
  // TGP-P1b slice B §2: a claimed attempt's live plan bindings, resolved on the publish transaction itself before the
  // plan row exists. undefined: the plan is not a claimed attempt's, and resolvePlanDigests applies.
  resolveClaimedPlanBindings?(sql: Sql, context: TenantContext, path: PlanPath):
    Promise<(PlanDigests & { review?: PlanReviewAuthority }) | undefined>;
  resolveRenewalDigests?: ResolveRenewalDigests;
  resolveDecision(context: TenantContext, callbackId: string, live: PlanAuthority): Promise<DecisionAuthority>;
  authorizeReviewDecision?(context: TenantContext, callback: Callback, live: PlanAuthority):
    Promise<Pick<DecisionAuthority, 'grants' | 'authorization'>>;
  verifyReviewTopic?(context: TenantContext, path: GoalPath, address: TelegramAddress): Promise<boolean>;
  reviewTelegramProduct?: Product;
  resolveReviewQuestion?(context: TenantContext, path: GoalPath, wait: EvidenceRef): Promise<Question>;
  verifyPlanQuestionAnswer?(context: TenantContext, path: GoalPath, input: {
    question: EvidenceRef; answer: EvidenceRef; planDigest: string;
  }): Promise<boolean>;
  captureReviewInput?(context: TenantContext, path: GoalPath, input: {
    wait: EvidenceRef | null; question: Question | null; planDigest: string | null; response: ReviewResponse; responseId: string;
  }): Promise<EvidenceRef>;
  authorizeAdmission?(context: TenantContext, approvalId: string, live: PlanAuthority): Promise<Grant>;
  resolveAdmissionAncestors?(context: TenantContext, grant: Extract<Grant, { kind: 'delegated' }>, live: PlanAuthority): Promise<readonly Grant[]>;
  // Trusted scheduler/readback owns the headless cap, slot and Goal-topic facts.
  reviewExecution?(path: GoalPath, plan: PlanVersion, approval: Approval): Promise<'eligible' | 'queued' | 'confirm_run' | 'blocked'>;
  // Approval and its live grant were checked inside the decision transaction.
  reviewExecutionAtDecision?: NonNullable<CommandAuthority['reviewExecution']>;
  resolveCheckpoint?(context: TenantContext, checkpointId: string, live: PlanAuthority): Promise<{
    state: z.infer<typeof ReasoningAuthoritySchema>;
    artifactBrainId: string;
    decrypt: ArtifactDecryptor;
  }>;
  bindAnswer?(context: TenantContext, path: GoalPath, control: Extract<OwnerControl, { kind: 'answer' }>): Promise<boolean>;
  resolveHandoffReassignment?: ResolveHandoffReassignment;
  reconcileAdmission?(context: TenantContext, path: GoalPath, live: PlanAuthority): Promise<boolean>;
  verifyLifecycleCompletion?(context: TenantContext, path: GoalPath): Promise<boolean>;
  // #376 A2: a trusted Telegram intake lane supplies the caller grant for the exact Goal it claimed.
  resolveCreateGrant?: (context: TenantContext, command: Extract<Command, { kind: 'create_goal' }>,
    transaction: { sql: Sql; replay: boolean }) => Promise<PolicyRequest['grant']>;
  resolvePreplanCloseGrant?: (context: TenantContext, command: Extract<Command, { kind: 'goal_control' }>,
    transaction: { sql: Sql; original: PolicyRequest['grant']; replay: boolean }) => Promise<{
    grant: NonNullable<PolicyRequest['grant']>; cancelGuardDone?: true;
  } | undefined>;
  authorizePreplanCancel?(context: TenantContext, path: GoalPath,
    control: Extract<OwnerControl, { kind: 'cancel' }>, transaction: { sql: Sql; commandId: string }): Promise<boolean>;
  reconcileLifecycle?(context: TenantContext, path: GoalPath, control: Extract<OwnerControl, {
    kind: 'resume' | 'resume_blocked' | 'finish_cancel' | 'complete' | 'abandon'
  }>, transaction: { sql: Sql; commandId: string }): Promise<boolean>;
  resolveReplan(context: TenantContext, decisionId: string, live: PlanAuthority): Promise<ReplanAuthority>;
  // The server resolves the successor catalog and author independently of the PM draft.
  resolveSuccessor?(context: TenantContext, live: PlanAuthority, replacementPlanId: string): Promise<{
    planning: SuccessorPlanning; decrypt: ArtifactDecryptor; artifactAccess: GoalArtifactAccess;
  }>;
  // Server-side readback of an existing verifier, Owner input, revocation or source receipt.
  // The command and model output carry only the reference, never the interpreted receipt.
  readReplanEvidence?(context: TenantContext, source: EvidenceRef, plan: PlanVersion): Promise<ReplanEvidence | null>;
  // Recheck V2-007 provenance, freshness and live authorization. Completion
  // checks also establish that the result still holds at the successor revision.
  validateReplanEvidence?(context: TenantContext, candidate: PlanVersion, carried: readonly ReplanCompletion[]): Promise<void>;
  readReplanCompletionProof?(context: TenantContext, successor: PlanVersion, proof: ReplanCompletion):
    Promise<z.infer<typeof CompletionReadback> | null>;
  readReplanCompletions?(context: TenantContext, parent: PlanVersion, candidate: PlanVersion,
    eligible: readonly string[]): Promise<ReplanCompletion[]>;
};
const OrderedProofSchema = z.strictObject({ lineage: z.uuid(), sequence: revision, token: digest });
type OrderedProof = z.infer<typeof OrderedProofSchema>;
const ProjectedWait = z.strictObject({
  kind: z.enum(['question', 'handoff', 'approval', 'timer']), digest, epoch: revision, deadlineMs: revision, recipientDigest: digest.optional(),
});

export const HeadSchema = z.object({
  revision: z.coerce.number().pipe(revision), sequence: z.coerce.number().pipe(revision),
  scope_epoch: z.coerce.number().pipe(revision), plan_id: id.nullable(), admission_open: z.boolean(),
  workflow_key: digest.nullish(), workflow_lineage: z.uuid().nullish(), workflow_phase: z.string().nullish(),
  workflow_sequence: z.coerce.number().pipe(revision).default(0), workflow_token: digest.nullish(),
  workflow_fenced: z.boolean().default(false),
  intake_digest: digest.nullish(),
  preplan_close_digest: digest.nullish(),
  workflow_block: WorkflowBlockSchema.nullish(),
  recovery_generation: z.coerce.number().pipe(revision).default(0),
  recovery_readback: z.uuid().nullish(),
  workflow_resume_sequence: z.coerce.number().pipe(revision).nullable().optional(),
  workflow_terminal_pending: z.boolean().default(false),
  workflow_needs_reconciliation: z.boolean().default(false),
  workflow_approval_requested: z.boolean().default(false),
  workflow_wake_sequence: z.coerce.number().pipe(revision).default(0),
  workflow_wait: ProjectedWait.nullish(),
});

// Intake cancellation is terminal before Temporal has produced a projection.
export function intakeCancelled(head: z.infer<typeof HeadSchema>) {
  return head.workflow_terminal_pending && head.workflow_sequence === 0;
}

async function withArtifactPurpose(sql: Sql, purpose: string, work: () => Promise<void>) {
  const bound = tenantBinding(sql) ?? deny('evidence_denied');
  const { context, request, head, deployment } = bound;
  await bindTenantSettings(sql, context, { purpose, action: 'read' }, head, deployment);
  await work();
  await bindTenantSettings(sql, context, request, head, deployment);
}

type PreparedCommand = {
  preplanCancelGuardDone?: true;
  responseTicket?: () => Promise<ReviewTicket>;
  decision?: { live: PlanAuthority; decision: DecisionAuthority };
  replan?: { plan: PlanVersion; evidence: ReplanEvidence } | undefined;
};

export function reservedRequestNamespace(namespace: string) {
  return namespace === pilotRequestNamespace || namespace === telegramIntakeRequestNamespace;
}

function validGoalCreation(context: TenantContext, command: Extract<Command, { kind: 'create_goal' }>) {
  return sameGoal(command.path, command.goal.path) && command.expectedRevision === 0
    && context.principal.role === 'owner' && sameSubject(context.principal.subject, command.goal.owner);
}

function ownerReplanEvidence(evidence: ReplanEvidence) {
  return evidence.kind === 'owner_constraint' || evidence.kind === 'scope_change';
}

function reviewTicketMatches(context: TenantContext, ticket: z.infer<typeof ReviewTicket>,
  command: Extract<Command, { kind: 'respond_owner_review' }>, scopeEpoch: number, now: string) {
  return sameSubject(ticket.owner, context.principal.subject) && ticket.sessionId === context.sessionId
    && ticket.membershipEpoch === context.scopeEpoch && ticket.scopeEpoch === scopeEpoch
    && Date.parse(ticket.expiresAt) > Date.parse(now)
    && canonicalDigest(ticket.telegram) === canonicalDigest(context.telegram ?? null)
    && (ticket.plan?.digest ?? null) === command.planDigest
    && ticket.buttons.some(button => button.token === command.token && sameResponse(button, command.response));
}

export const workflowKey = (environmentId: string, { scope, goalId }: GoalPath) => canonicalDigest({ environmentId, path: { scope, goalId } });
export const goalKey = (path: GoalPath) => [scopeKey(path.scope), path.goalId] as const;

export async function lockGoal(sql: Sql, path: GoalPath, read: 'projection' | 'metadata' = 'projection') {
  return await findGoalHead(sql, path, read) ?? deny('goal_unavailable');
}

export async function readGoalHead(sql: Sql, path: GoalPath, environmentId: string, read: 'projection' | 'metadata' = 'metadata') {
  const { rows } = await sql.query(`SELECT h.* FROM v2.goal_heads h JOIN v2.goals g USING (scope_id,goal_id)
    WHERE (h.scope_id,h.goal_id)=($1,$2) AND g.body->>'environmentId'=$3`, [...goalKey(path), environmentId]);
  if (rows.length !== 1) return deny('goal_unavailable');
  const head = HeadSchema.parse(read === 'metadata' ? { ...rows[0], workflow_wait: null } : rows[0]);
  if (head.workflow_key && head.workflow_key !== workflowKey(environmentId, path)) return deny('workflow_identity_mismatch');
  return head;
}

export async function findGoalHead(sql: Sql, path: GoalPath, read: 'projection' | 'metadata' = 'projection') {
  const result = await sql.query('SELECT * FROM v2.goal_heads WHERE scope_id=$1 AND goal_id=$2 FOR UPDATE', [...goalKey(path)]);
  if (result.rows.length !== 1) return undefined;
  // A malformed persisted wait can itself be the cause of a fence.
  return HeadSchema.parse(read === 'metadata' ? { ...result.rows[0], workflow_wait: null } : result.rows[0]);
}

export async function requestGoalClosed(sql: Sql, path: GoalPath, head: z.infer<typeof HeadSchema>) {
  if (head.workflow_terminal_pending || ['cancelling', 'cancelled', 'completed', 'abandoned'].includes(head.workflow_phase ?? '')) {
    return true;
  }
  if (head.sequence === head.workflow_sequence) return false;
  const pendingCancel = await sql.query(`SELECT 1 FROM v2.outbox WHERE (scope_id,goal_id)=($1,$2)
    AND sequence > $3 AND workflow_control->>'kind' = 'cancel' LIMIT 1`, [...goalKey(path), head.workflow_sequence]);
  return pendingCancel.rowCount === 1;
}

export async function databaseTime(sql: Sql): Promise<string> {
  const result = await sql.query('SELECT clock_timestamp() AS now');
  return z.date().parse(result.rows[0]?.now).toISOString();
}

export async function loadPlan(sql: Sql, context: TenantContext, path: GoalPath,
  head: Awaited<ReturnType<typeof lockGoal>>, planId = head.plan_id): Promise<PlanState> {
  const result = await sql.query(`SELECT p.body AS plan, g.body AS goal, p.digest, p.canonical_bytes FROM v2.plan_versions p
    JOIN v2.goals g USING (scope_id, goal_id) WHERE p.scope_id=$1 AND p.goal_id=$2 AND p.plan_id=$3`,
  [...goalKey(path), planId]);
  const row = result.rows[0];
  if (!row) return deny('plan_unavailable');
  const plan = PlanVersionSchema.parse(row.plan);
  const goal = GoalSchema.parse(row.goal);
  const bytes = planBytes(plan);
  if (sha256(bytes) !== row.digest || bytes !== row.canonical_bytes) return deny('plan_digest_mismatch');
  return { version: 1, plan, owner: goal.owner, revision: head.revision, scopeEpoch: head.scope_epoch,
    membershipEpoch: context.scopeEpoch };
}

export async function resolvePlanBindings(context: TenantContext, path: PlanPath, resolve: ResolvePlanDigests) {
  const { review, ...bindings } = await transactionIO(() => resolve(context, path));
  return { review, digests: PlanDigestsSchema.parse(bindings) };
}

const pinnedPlanDigests = ['effectiveConfigDigest', 'grantSnapshotDigest', 'budgetPolicyDigest'] as const;

// Shared by renew_run_authorization and its read-only probe. Never fall back to the planning resolver: it carries
// planning authority that a committed renewal does not need.
export async function renewalPlanBindings(context: TenantContext, plan: PlanVersion,
  authority: Pick<CommandAuthority, 'resolveRenewalDigests'> | undefined, snapshot?: { importSnapshot: string }) {
  const resolve = authority?.resolveRenewalDigests ?? deny('renewal_authority_unavailable');
  const { digests } = await resolvePlanBindings(context, plan.path,
    snapshot ? (caller, path) => resolve(caller, path, snapshot) : resolve);
  return { digests, stale: pinnedPlanDigests.filter(key => digests[key] !== plan[key]) };
}

export async function resolvePlanAuthority(context: TenantContext, state: PlanState, resolve: ResolvePlanDigests): Promise<PlanAuthority> {
  return { ...state, ...(await resolvePlanBindings(context, state.plan.path, resolve)).digests };
}

export async function checkPlanReview(sql: Sql, context: TenantContext, plan: PlanVersion, resolve: ResolvePlanDigests,
  publishing = false) {
  const { review, digests: current } = await resolvePlanBindings(context, plan.path, resolve);
  if (plan.effectiveConfigDigest !== current.effectiveConfigDigest || plan.grantSnapshotDigest !== current.grantSnapshotDigest
      || plan.budgetPolicyDigest !== current.budgetPolicyDigest) return deny('stale_plan_binding');
  return requirePlanCritique(sql, context, plan, review, publishing);
}

export async function assertControlGrant(sql: Sql, grant: Grant | undefined,
  approvalTarget?: { path: PlanPath; taskId: string | null }): Promise<void> {
  if (!grant || !await controlGrantCurrent(sql, grant, approvalTarget)) return deny('grant_unavailable');
}

export async function controlGrantCurrent(sql: Sql, grant: Grant, approvalTarget?: { path: PlanPath; taskId: string | null }) {
  const { capability, grantee, grantId, revokeEpoch, revision, policyVersion } = grant;
  if (grantId.startsWith('g5-preplan-close-')) return false;
  const result = await sql.query('SELECT v2.control_grant($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) AS allowed', [
    scopeKey(capability.resource.scope), grantId, revision, revokeEpoch, grantee.actorId, grantee.principalId,
    capability.resource.kind, capability.resource.resourceId, capability.action, capability.purpose,
    capability.capabilityId, policyVersion, approvalTarget?.path.goalId ?? null, approvalTarget?.path.planId ?? null,
    approvalTarget?.taskId ?? null,
  ]);
  return result.rows[0]?.allowed === true;
}

async function renewalDecision(sql: Sql, context: TenantContext, path: GoalPath, head: z.infer<typeof HeadSchema>) {
  if (head.workflow_fenced || head.recovery_readback || head.workflow_needs_reconciliation || head.workflow_terminal_pending
      || head.intake_digest || head.scope_epoch !== context.scopeEpoch || !head.plan_id
      || !head.admission_open || head.workflow_phase !== 'executing' || head.sequence !== head.workflow_sequence) {
    return deny('renewal_admission');
  }
  const { plan, owner } = await loadPlan(sql, context, path, head);
  const approval = await latestPlanDecision(sql, plan.path);
  if (!approval || approval.decision !== 'approve' || approval.taskId !== null
      || !sameSubject(owner, context.principal.subject) || !sameSubject(owner, approval.owner)
      || approval.scopeEpoch !== plan.scopeEpoch || plan.scopeEpoch !== head.scope_epoch
      || approval.planDigest !== planDigest(plan) || approval.planRevision !== plan.revision
      || approval.grantSnapshotDigest !== plan.grantSnapshotDigest
      || approval.effectiveConfigDigest !== plan.effectiveConfigDigest) return deny('renewal_binding');
  return { plan, owner, approval, roots: runRenewalRoots(plan, approval) };
}

export function runRenewalRoots(plan: PlanVersion, approval: Approval) {
  return [{ kind: 'approval', ref: approval.authorization }, ...plan.tasks.flatMap(task => task.allowedActions
    .filter(({ capability: c }) => c.purpose === 'execution'
      && ((c.resource.kind === 'agent' && c.action === 'use') || (c.resource.kind === 'repository' && c.action === 'dispatch')))
    .map(({ capability, grant }) => ({ kind: capability.resource.kind, ref: grant })))];
}

async function renewalRequestRevision(sql: Sql, environmentId: string, path: GoalPath) {
  const { rows: [row] } = await sql.query(`SELECT max(request_revision)::text AS revision FROM v2.request_bindings b
    JOIN v2.request_revisions r USING(environment_id,scope_id,request_namespace,request_id)
    WHERE (b.environment_id,b.scope_id,b.goal_id)=($1,$2,$3)`, [environmentId, ...goalKey(path)]);
  if (row?.revision == null) return deny('renewal_request_revision');
  return revision.parse(Number(row.revision));
}

async function renewalTip(sql: Sql, path: GoalPath, approval: Approval, root: Approval['authorization']) {
  const { rows } = await sql.query('SELECT v2.run_renewal_tip($1,$2,$3,$4,$5,$6,$7) AS body',
    [...goalKey(path), approval.planDigest, approval.approvalId, root.grantId, root.revision, root.revokeEpoch]);
  return GrantSchema.safeParse(rows[0]?.body).data;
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

// Which claimed-planning publish objects this database has. A database before 0114 has no claimed attempt table, so no
// plan ID can belong to a claimed attempt and the generic publish path is complete there (historical upgrade cuts run
// current Commands on such a schema). A database with attempts but without the 0126 gate could hold a claimed plan the
// gate must see: publishing there fails closed instead of skipping the gate.
async function claimedPublishSchema(sql: Sql): Promise<'absent' | 'ready'> {
  const { rows: [schema] } = await sql.query(`SELECT to_regclass('v2.telegram_planning_attempts') IS NOT NULL AS attempts,
    to_regprocedure('v2.telegram_planning_publish_lock(text)') IS NOT NULL
      AND to_regprocedure('v2.telegram_planning_publish_gate(text,text,text,bigint,text)') IS NOT NULL AS gate`);
  if (schema?.gate === true) return 'ready';
  if (schema?.attempts === false) return 'absent';
  return deny('claimed_publish_unavailable');
}

// The claimed Telegram planning gate (0126), on the publishing transaction right before the plan row: a plan ID that
// belongs to a claimed attempt publishes only through that attempt's bound command, the sealed candidate's digest and a
// live attempt fence for the calling worker. Any other plan ID answers 'none' and takes the generic path unchanged.
async function claimedPublishGate(sql: Sql, command: Extract<InternalCommand, { kind: 'publish_plan' }>) {
  if (await claimedPublishSchema(sql) === 'absent') return;
  const { rows } = await sql.query('SELECT v2.telegram_planning_publish_gate($1,$2,$3,$4,$5) AS gate',
    [command.plan.path.planId, command.commandId, canonicalDigest(command), command.expectedRevision, planDigest(command.plan)]);
  const gate = z.string().parse(rows[0]?.gate);
  if (gate !== 'none' && gate !== 'live') return deny(gate === 'publish_unbound' || gate === 'publish_binding_mismatch'
    ? 'claimed_publish_binding' : 'claimed_publish_fenced');
}

async function insertPlan(sql: Sql, plan: PlanVersion) {
  const keys = [...goalKey(plan.path), plan.path.planId];
  const bytes = planBytes(plan);
  await sql.query(`INSERT INTO v2.plan_versions (scope_id,goal_id,plan_id,revision,digest,body,canonical_bytes)
    VALUES ($1,$2,$3,$4,$5,$6,$7)`, [...keys, plan.revision, sha256(bytes), plan, bytes]);
  await sql.query(`INSERT INTO v2.plan_tasks (scope_id,goal_id,plan_id,task_id)
    SELECT $1,$2,$3,unnest($4::text[])`, [...keys, plan.tasks.map(task => task.path.taskId)]);
}

type Mutation = {
  kind: Event['kind']; reference: Event['reference']; planId: string | null; scopeEpoch: number; admissionOpen: boolean; control?: LifecycleRecord; needsReconciliation?: boolean;
  deliveryChannel?: DeliveryChannel;
};

async function planControl(sql: Sql, plan: PlanVersion, sequence: number, kind: 'plan' | 'material_replan'): Promise<LifecycleRecord> {
  const question = planQuestion(plan);
  if (!question) return { kind };
  return { kind, wait: { kind: 'question', reference: planQuestionReference(plan, question), epoch: sequence,
    deadline: reviewDeadline(await databaseTime(sql)) } };
}

async function currentWait(sql: Sql, path: GoalPath, head: Awaited<ReturnType<typeof lockGoal>>) {
  const wait = head.workflow_wait;
  if (head.workflow_phase !== 'waiting_input' || wait?.kind !== 'question') return deny('stale_goal_wait');
  const row = (await sql.query(`SELECT workflow_control FROM v2.outbox WHERE scope_id=$1 AND goal_id=$2
    AND sequence <= $3 AND workflow_control->>'kind' IN ('reasoned','plan','material_replan')
    AND workflow_control->'wait'->>'kind' IS NOT NULL ORDER BY sequence DESC LIMIT 1`,
  [...goalKey(path), head.workflow_sequence])).rows[0];
  const record = LifecycleRecordSchema.parse(row?.workflow_control);
  if ((record.kind !== 'reasoned' && record.kind !== 'plan' && record.kind !== 'material_replan')
      || !record.wait || record.wait.epoch !== wait.epoch
      || canonicalDigest(record.wait.reference) !== wait.digest) return deny('stale_goal_wait');
  return { wait: record.wait, source: record.kind === 'reasoned' ? 'reasoning' as const : 'plan' as const };
}

export async function readGoalOwner(sql: Sql, path: GoalPath) {
  const row = (await sql.query('SELECT body FROM v2.goals WHERE scope_id=$1 AND goal_id=$2', [...goalKey(path)])).rows[0];
  return GoalSchema.parse(row?.body);
}

function reviewOwner(context: TenantContext, goal: Goal) {
  if (context.channel === 'worker' || context.principal.role !== 'owner'
      || !sameSubject(context.principal.subject, goal.owner)) return deny('goal_owner_required');
}

export async function reviewRevisionCurrent(sql: Sql, path: GoalPath, issued: number, current: number) {
  if (issued > current) return false;
  const result = await sql.query(`SELECT 1 FROM v2.outbox WHERE (scope_id,goal_id)=($1,$2)
    AND sequence > $3 AND sequence <= $4 AND body->>'kind' <> 'usage' LIMIT 1`, [...goalKey(path), issued, current]);
  return result.rowCount === 0;
}

export async function reviewSourceCurrent(sql: Sql, path: GoalPath, head: Awaited<ReturnType<typeof lockGoal>>,
  sequence: number, plan: PlanVersion | undefined) {
  const row = (await sql.query(`SELECT body, workflow_control FROM v2.outbox
    WHERE (scope_id,goal_id,sequence)=($1,$2,$3) AND delivery_channel='owner-review'`, [...goalKey(path), sequence])).rows[0];
  if (!row || head.workflow_terminal_pending || ['cancelled', 'cancelling', 'completed', 'abandoned'].includes(head.workflow_phase ?? '')) return false;
  const control = LifecycleRecordSchema.safeParse(row.workflow_control).data;
  if (control?.kind === 'reasoned' || control?.kind === 'plan' || control?.kind === 'material_replan') {
    if (control.wait) return head.workflow_wait?.digest === canonicalDigest(control.wait.reference)
      && head.workflow_wait.epoch === control.wait.epoch && head.workflow_wait.deadlineMs > Date.parse(await databaseTime(sql));
    if (!plan || control.kind === 'reasoned' || head.admission_open || (await pendingTriggers(sql, plan.path)).some(isMaterial)) return false;
    const event = EventSchema.parse(row.body);
    if (control.kind === 'plan') return event.reference.digest === planDigest(plan) && !(await latestPlanDecision(sql, plan.path));
    const report = (await sql.query(`SELECT body FROM v2.replan_decisions WHERE (scope_id,goal_id,decision_id)=($1,$2,$3)`,
      [...goalKey(path), event.reference.evidenceId])).rows[0]?.body;
    return z.object({ replacementDigest: digest }).safeParse(report).data?.replacementDigest === planDigest(plan)
      && !(await latestPlanDecision(sql, plan.path));
  }
  return false;
}

export async function latestPlanDecision(sql: Sql, path: PlanPath) {
  const row = (await sql.query(`SELECT body FROM v2.approvals
    WHERE (scope_id,goal_id,plan_id)=($1,$2,$3) AND task_id IS NULL AND body->>'decision' IN ('approve','reject')
    ORDER BY decision_sequence DESC LIMIT 1`, [...goalKey(path), path.planId])).rows[0];
  return row ? ApprovalSchema.parse(row.body) : null;
}

export async function runConfirmation(sql: Sql, approval: Approval) {
  const { rows } = await sql.query(`SELECT body->>'kind' AS kind, body->>'runRequired' AS required
    FROM v2.owner_review_responses WHERE (scope_id,goal_id)=($1,$2) AND body->>'approvalId'=$3
    UNION ALL SELECT 'approval', 'true' FROM v2.owner_run_requirements WHERE (scope_id,goal_id,approval_id)=($1,$2,$3)`,
  [...goalKey(approval.path), approval.approvalId]);
  return { required: rows.some(row => row.required === 'true'),
    confirmed: rows.some(row => row.kind === 'run') };
}

export class Commands {
  constructor(broker: ConnectionBroker, policy: IngressPolicy, intake: undefined,
    authority: CommandAuthority & Required<Pick<CommandAuthority, 'authorizePreplanCancel' | 'reconcileLifecycle'>>);
  constructor(broker: ConnectionBroker, policy: IngressPolicy, intake: GoalArtifactIntake, authority?: CommandAuthority,
    verifiedAnswerBroker?: ConnectionBroker);
  constructor(private readonly broker: ConnectionBroker, private readonly policy: IngressPolicy,
    private readonly intake: GoalArtifactIntake | undefined, private readonly authority?: CommandAuthority,
    private readonly verifiedAnswerBroker?: ConnectionBroker) {
    if (!(intake === undefined && authority?.authorizePreplanCancel)
        && (typeof intake?.resolve !== 'function' || typeof intake.pool?.connect !== 'function' || typeof intake.encryption?.seal !== 'function')) {
      throw new Error('goal_artifact_intake_required');
    }
  }

  #commandBroker(context: TenantContext, command: IngressCommand) {
    return command.kind === 'answer_plan_question' && context.channel === 'worker' && this.verifiedAnswerBroker
      ? this.verifiedAnswerBroker : this.broker;
  }

  async #livePlan(sql: Sql, context: TenantContext, path: GoalPath, head: Awaited<ReturnType<typeof lockGoal>>,
    authority: CommandAuthority): Promise<PlanAuthority> {
    const state = await loadPlan(sql, context, path, head);
    return resolvePlanAuthority(context, state, authority.resolvePlanDigests.bind(authority));
  }

  async #reviewTopicMatches(context: TenantContext, path: GoalPath) {
    if (context.channel !== 'gogo_telegram') return true;
    const product = this.authority?.reviewTelegramProduct;
    const verify = this.authority?.verifyReviewTopic?.bind(this.authority);
    const address = context.telegram;
    return Boolean(product && sameScope(product, path.scope) && verify && address
      && await transactionIO(() => verify(context, path, address)));
  }

  async #verifyReviewTopic(context: TenantContext, path: GoalPath) {
    if (!await this.#reviewTopicMatches(context, path)) return deny('review_topic_mismatch');
  }

  async #replanEvidence(sql: Sql, context: TenantContext, command: Extract<Command, { kind: 'record_replan_evidence' }>,
    head: z.infer<typeof HeadSchema>) {
    const read = this.authority?.readReplanEvidence?.bind(this.authority);
    if (!read || !head.plan_id || ['cancelling', 'cancelled', 'completed', 'abandoned'].includes(head.workflow_phase ?? '')) return;
    const { plan } = await loadPlan(sql, context, command.path, head);
    const evidence = ReplanEvidenceSchema.safeParse(await transactionIO(() => read(context, command.source, plan))).data;
    if (evidence && evidence.kind !== 'rejected_approval' && samePlan(evidence.path, plan.path)
        && evidence.planDigest === planDigest(plan) && canonicalDigest(evidence.source) === canonicalDigest(command.source)) {
      return { plan, evidence };
    }
  }

  #reviewNotice(path: GoalPath): Pick<Mutation, 'deliveryChannel'> {
    const product = this.authority?.reviewTelegramProduct;
    return product && sameScope(product, path.scope) ? { deliveryChannel: 'owner-review' } : {};
  }

  async #reviewExecution(path: GoalPath, plan: PlanVersion, approval: Approval, atDecision = false) {
    const authority = this.authority;
    const atWrite = atDecision ? authority?.reviewExecutionAtDecision?.bind(authority) : undefined;
    const policy = atWrite ?? authority?.reviewExecution?.bind(authority);
    return policy ? transactionIO(() => policy(path, plan, approval)) : 'blocked';
  }

  async #canConfirmRun(sql: Sql, path: GoalPath, plan: PlanVersion, approval: Approval) {
    const execution = await this.#reviewExecution(path, plan, approval);
    const run = await runConfirmation(sql, approval);
    return !run.confirmed && (execution === 'confirm_run' || (execution === 'eligible' && run.required));
  }

  async #saveDecision(sql: Sql, context: TenantContext, live: PlanAuthority, callback: Callback, authority: DecisionAuthority,
    command: Command, head: Awaited<ReturnType<typeof lockGoal>>, manifestDigest?: string) {
    const approval = recordOwnerDecision(context, callback, {
      ...authority, live, commandId: command.commandId, grants: { ...authority.grants, now: await databaseTime(sql) },
    });
    const keys = [...goalKey(command.path)];
    if (approval.decision === 'approve') {
      if (planQuestion(live.plan) || head.workflow_phase === 'waiting_input') return deny('goal_question_unanswered');
      const schedule = await checkPlanReview(sql, context, live.plan, this.authority?.resolvePlanDigests ?? deny('candidate_authority_unavailable'));
      if (manifestDigest && manifestDigest !== schedule.manifestDigest) return deny('review_manifest_mismatch');
      const prior = await latestPlanDecision(sql, live.plan.path);
      if (prior?.decision === 'reject') return deny('rejected_plan_requires_successor');
      await this.#requireNoMaterialReplan(sql, live.plan.path);
      if (prior?.decision === 'approve' && approval.taskId === null && !head.admission_open) {
        const run = await runConfirmation(sql, prior);
        if (run.required) return deny('queued_plan_requires_run_confirmation');
      }
    }
    await assertControlGrant(sql, authority.grants.grants.find(g => g.grantId === approval.authorization.grantId), approval);
    const result = await sql.query(`INSERT INTO v2.approvals
      (scope_id,goal_id,plan_id,task_id,approval_id,callback_id,command_id,plan_digest,decision_sequence,body)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT (scope_id,callback_id) DO NOTHING`,
    [...keys, approval.path.planId, approval.taskId, approval.approvalId, callback.callbackId,
      approval.commandId, approval.planDigest, head.sequence + 1, approval]);
    if (result.rowCount !== 1) return deny('decision_callback_replayed');
    if (approval.decision === 'approve' && approval.taskId === null) {
      const execution = await this.#reviewExecution(command.path, live.plan, approval, true);
      if (execution !== 'eligible') {
        await sql.query('INSERT INTO v2.owner_run_requirements VALUES ($1,$2,$3)', [...keys, approval.approvalId]);
      }
    }
    return approval;
  }

  async #requireNoMaterialReplan(sql: Sql, path: PlanPath) {
    if (await replanEscalated(sql, path)) return deny('replan_budget_exhausted');
    if ((await pendingTriggers(sql, path)).some(isMaterial)) return deny('material_replan_pending');
  }

  async #replanInputs(sql: Sql, context: TenantContext, command: Extract<Command, { kind: 'apply_replan' }>,
    head: Awaited<ReturnType<typeof lockGoal>>) {
    if (!this.authority) return deny('replan_authority_unavailable');
    if (['cancelling', 'cancelled', 'completed', 'abandoned'].includes(head.workflow_phase ?? '') || head.workflow_terminal_pending) {
      return deny('replan_unavailable');
    }
    if (await replanEscalated(sql, command.path)) return deny('replan_budget_exhausted');
    const live = await this.#livePlan(sql, context, command.path, head, this.authority);
    const material = command.decision.impact === 'material';
    const pending = await pendingTriggers(sql, live.plan.path);
    const requested = new Set(command.decision.evidence.map(canonicalDigest));
    const triggers = material ? pending : pending.filter(trigger => requested.has(canonicalDigest(trigger.source)));
    const evidenceKeys = (refs: EvidenceRef[]) => refs.map(canonicalDigest).sort();
    if (!triggers.length || material !== pending.some(isMaterial)
        || canonicalDigest(evidenceKeys(command.decision.evidence)) !== canonicalDigest(evidenceKeys(triggerReferences(triggers)))) {
      return deny('recorded_replan_evidence_required');
    }
    const priorApproval = await latestPlanDecision(sql, live.plan.path);
    const findings = await sql.query(`SELECT DISTINCT ON (finding_id) body FROM v2.findings
      WHERE (scope_id,goal_id,plan_id)=($1,$2,$3) ORDER BY finding_id,revision DESC`,
    [...goalKey(command.path), live.plan.path.planId]);
    const resolved = ReplanAuthoritySchema.parse(await transactionIO(
      this.authority.resolveReplan.bind(this.authority, context, command.decision.decisionId, live)));
    const result = applyReplan(context, command.decision, {
      ...resolved, live, priorApproval,
      ownerRequested: triggers.some(trigger => trigger.kind === 'rejected_approval' && trigger.source.evidenceId === priorApproval?.approvalId),
      findings: findings.rows.map(row => FindingSchema.parse(row.body)),
      grants: { ...resolved.grants, now: await databaseTime(sql) },
    });
    await assertControlGrant(sql, resolved.grants.grants.find(g => g.grantId === resolved.authorization.grant.grantId));
    return { live, pending, triggers, result };
  }

  async #materialCandidate(sql: Sql, context: TenantContext, candidate: PlanVersion | null, parent: PlanVersion,
    decision: Extract<z.infer<typeof ReplanDecisionSchema>, { impact: 'material' }>, head: Awaited<ReturnType<typeof lockGoal>>,
    triggers: ReplanEvidence[], fenced: readonly string[]) {
    if (!candidate || !sameGoal(candidate.path, parent.path) || candidate.path.planId !== decision.replacementPlanId
        || candidate.revision <= parent.revision || candidate.revision > head.revision + 1 || candidate.scopeEpoch !== head.scope_epoch + 1
        || !sameSubject(candidate.requestedBy, parent.requestedBy) || !await followsCritiqueAncestor(sql, candidate, parent)) {
      return deny('replacement_plan_binding_mismatch');
    }
    if (await replanBudgetReached(sql, candidate.path)) return deny('replan_budget_exhausted');
    // Strip caller-supplied impact data before reading any completion proof.
    const planning = { ...candidate.planning };
    delete planning.replan;
    const draft = { ...candidate, planning };
    if (triggers.some(trigger => replacementUsesInvalidatedEvidence(draft, trigger)
      || (trigger.kind === 'invalidated_grant' && draft.tasks.some(task => task.allowedActions
        .some(action => action.grant.grantId === trigger.grantId))))) return deny('invalidated_replan_binding');
    const unresolved = parent.planning.ownerQuestions.filter(question =>
      !draft.planning.ownerQuestions.some(next => canonicalDigest(next) === canonicalDigest(question)));
    for (const question of unresolved) {
      const answered = await sql.query(`SELECT 1 FROM v2.owner_replan_requests r JOIN v2.approvals a USING (scope_id,goal_id,approval_id)
        WHERE (r.scope_id,r.goal_id,a.plan_id,a.plan_digest)=($1,$2,$3,$4)
          AND a.body->>'decision'='answer' AND r.body->'question'=$5::jsonb`,
      [...goalKey(parent.path), parent.path.planId, planDigest(parent), planQuestionReference(parent, question)]);
      if (!answered.rowCount) return deny('unbound_plan_question');
    }
    const { diff, affected, expand } = analyzeReplan(parent, draft, triggers, fenced);
    const eligible = parent.tasks.map(task => task.path.taskId).filter(taskId => !affected.includes(taskId));
    const read = this.authority?.readReplanCompletions?.bind(this.authority);
    const proofs = read && eligible.length ? await transactionIO(() => read(context, parent, draft, eligible)) : [];
    const verify = this.authority?.readReplanCompletionProof?.bind(this.authority);
    const carried = await verifiedCompletions(sql, parent, draft, eligible, proofs, expand,
      proof => verify ? transactionIO(() => verify(context, draft, proof)) : Promise.resolve(null),
      grant => assertControlGrant(sql, grant));
    const replacement = parseGeneratedValue(PlanVersionSchema, { ...draft, planning: { ...planning, replan: {
      triggers, rationale: decision.reason, diff, affected, carried, findings: await retainedFindingReferences(sql, parent.path),
    } } }, 'invalid_replacement_plan');
    if (triggers.some(trigger => replacementUsesInvalidatedEvidence(replacement, trigger))) return deny('invalidated_replan_binding');
    const validate = this.authority?.validateReplanEvidence?.bind(this.authority) ?? deny('replan_evidence_authority_unavailable');
    await transactionIO(() => validate(context, replacement, carried));
    return replacement;
  }

  // Bind the trusted impact report into the bytes before independent critique.
  async prepareReplan(context: TenantContext, input: unknown, source?: SuccessorSource) {
    const command = CommandSchema.parse(input);
    if (command.kind !== 'apply_replan' || command.decision.impact !== 'material') return deny('material_replan_required');
    const decision = command.decision;
    requireContext(context, command.path.scope, context.scopeEpoch);
    const read = { purpose: 'command', action: 'read' } as const;
    const replan = async (sql: Sql) => {
      const head = await lockGoal(sql, command.path);
      if (head.workflow_fenced) return deny('workflow_recovery_required');
      if (head.revision !== command.expectedRevision) return deny('revision_conflict');
      const { live, triggers, result } = await this.#replanInputs(sql, context, command, head);
      return { head, live, triggers, result };
    };

    let replacement = command.replacement;
    if (source) {
      if (replacement) return deny('ambiguous_replacement_plan');
      const { live } = await this.broker.run(context, read, replan);
      const resolve = this.authority?.resolveSuccessor?.bind(this.authority) ?? deny('successor_authority_unavailable');
      const { planning, artifactAccess, decrypt } = await resolve(context, live, decision.replacementPlanId);
      const collector = goalArtifactCollector(this.broker, decrypt, artifactAccess);
      replacement = await assembleSuccessor(context, live, decision.replacementPlanId, planning, source, collector);
    }
    // Re-read the locked head and reauthorize the decision after evidence collection.
    return this.broker.run(context, read, async sql => {
      const { head, live, triggers, result } = await replan(sql);
      return this.#materialCandidate(sql, context, replacement, live.plan, decision, head, triggers, result.fenceTaskIds);
    });
  }

  async #responseTicket(sql: Sql, context: TenantContext, command: Extract<Command, { kind: 'respond_owner_review' }>,
    head: z.infer<typeof HeadSchema>, ticket: ReviewTicket | undefined, consumed: boolean, replay: boolean) {
    if (!ticket || (!replay && consumed)) return deny('owner_review_unavailable_or_consumed');
    await this.#verifyReviewTopic(context, command.path);
    if ((ticket.plan?.path.planId ?? null) !== head.plan_id
        || !reviewTicketMatches(context, ticket, command, head.scope_epoch, await databaseTime(sql))
        || (!replay && !await reviewRevisionCurrent(sql, command.path, ticket.commandRevision, head.revision))) {
      return deny('owner_review_binding_mismatch');
    }
    return ticket;
  }

  async #reviewQuestion(sql: Sql, context: TenantContext, path: GoalPath, head: Awaited<ReturnType<typeof lockGoal>>,
    plan: PlanVersion | undefined) {
    const { wait, source } = await currentWait(sql, path, head);
    if (Date.parse(wait.deadline) <= Date.parse(await databaseTime(sql))) return deny('expired_goal_wait');
    if (source === 'plan') {
      const question = plan && planQuestion(plan);
      if (!plan || !question || canonicalDigest(planQuestionReference(plan, question)) !== canonicalDigest(wait.reference)) {
        return deny('stale_goal_wait');
      }
      return { wait, source, question };
    }
    if (wait.recipientDigest && wait.recipientDigest !== canonicalDigest(context.principal.subject)) return deny('goal_owner_required');
    const resolve = this.authority?.resolveReviewQuestion?.bind(this.authority);
    if (!resolve) return deny('goal_question_unavailable');
    const question = QuestionSchema.parse(await transactionIO(() => resolve(context, path, wait.reference)));
    return { wait, source, question };
  }

  async execute(context: TenantContext, input: unknown, environmentId?: string): Promise<Event> {
    return this.#submit(context, CommandSchema.parse(input), undefined, environmentId);
  }

  async exportRunRenewal(context: TenantContext, path: GoalPath, environmentId: string,
    terms: { kind: 'approval' | 'agent' | 'repository'; successorId: string; commandId: string; nonce: string; ttlSeconds: number }) {
    if (context.channel !== 'cli' || context.principal.role !== 'owner') return deny('goal_owner_required');
    const target = GoalPathSchema.parse(path);
    return this.broker.run(context, { purpose: 'command', action: 'read' }, async sql => {
      const head = await readGoalHead(sql, target, environmentId);
      const { plan, approval, roots } = await renewalDecision(sql, context, target, head);
      const refs = roots.filter(root => root.kind === terms.kind).map(root => root.ref);
      const unique = [...new Map(refs.map(ref => [canonicalDigest(ref), ref])).values()];
      const root = unique.length === 1 ? unique[0] : undefined;
      if (!root) return deny('renewal_binding');
      const previous = await renewalTip(sql, target, approval, root);
      const now = await databaseTime(sql);
      if (!previous || Date.parse(previous.expiresAt) > Date.parse(now)
          || !Number.isSafeInteger(terms.ttlSeconds) || terms.ttlSeconds < 1 || terms.ttlSeconds > 86_400) return deny('renewal_binding');
      const requestRevision = await renewalRequestRevision(sql, environmentId, target);
      const { rows: [gate] } = await sql.query("SELECT v2.setting('watermark') AS watermark");
      return RenewRunAuthorizationSchema.parse({
        version: 1, environmentId, scopeId: scopeKey(target.scope), logicalRunId: opaqueWorkflowId(workflowKey(environmentId, target)),
        requestRevision, planDigest: approval.planDigest, approvalId: approval.approvalId,
        predecessorGrantRef: { grantId: previous.grantId, revision: previous.revision, revokeEpoch: previous.revokeEpoch },
        successorGrantRef: { grantId: terms.successorId, revision: 1, revokeEpoch: 0 }, grantee: previous.grantee,
        capabilityDigest: canonicalDigest(previous.capability), resourceDigest: canonicalDigest(previous.capability.resource),
        allowedActionsDigest: canonicalDigest(plan.tasks.map(task => task.allowedActions)), policyVersion: previous.policyVersion,
        scopeEpoch: head.scope_epoch, denyWatermark: Number(gate?.watermark), budgetLimitRef: plan.budgetPolicyDigest,
        notBefore: now, expiresAt: new Date(Date.parse(now) + terms.ttlSeconds * 1000).toISOString(),
        nonce: terms.nonce, commandId: terms.commandId, expectedGeneration: head.recovery_generation,
      });
    });
  }

  // Read-only twin of renew_run_authorization for a check before a release change: the same admission, plan, approval,
  // renewal roots and renewal resolver, in a read-only transaction that takes no Goal lock and records nothing.
  async probeRunRenewal(context: TenantContext, path: GoalPath, environmentId: string) {
    if (context.channel !== 'cli' || context.principal.role !== 'owner') return deny('goal_owner_required');
    const target = GoalPathSchema.parse(path);
    // One read-only REPEATABLE READ snapshot, exported to the Owner resolver's own login: the goal head, the decision,
    // the three tips, the request revision and the three digests are all read at the same instant, without a row lock.
    return this.broker.run(context, { purpose: 'command', action: 'read', readOnly: true }, async sql => {
      const exported = z.string().parse((await sql.query('SELECT pg_export_snapshot() AS id')).rows[0]?.id);
      const head = await readGoalHead(sql, target, environmentId);
      const { plan, approval, roots } = await renewalDecision(sql, context, target, head);
      const { digests, stale } = await renewalPlanBindings(context, plan, this.authority, { importSnapshot: exported });
      const renewals: Record<string, unknown> = {};
      for (const kind of ['approval', 'agent', 'repository'] as const) {
        const refs = roots.filter(root => root.kind === kind).map(root => root.ref);
        const unique = [...new Map(refs.map(ref => [canonicalDigest(ref), ref])).values()];
        const root = unique.length === 1 ? unique[0] : undefined;
        const tip = root && await renewalTip(sql, target, approval, root);
        if (!root || !tip) return deny('renewal_binding');
        renewals[kind] = { root, tip: { grantId: tip.grantId, revision: tip.revision, revokeEpoch: tip.revokeEpoch },
          expiresAt: tip.expiresAt };
      }
      const requestRevision = await renewalRequestRevision(sql, environmentId, target);
      return {
        environmentId, scopeId: scopeKey(target.scope), goalId: target.goalId,
        logicalRunId: opaqueWorkflowId(workflowKey(environmentId, target)), planId: plan.path.planId, planRevision: plan.revision,
        planDigest: approval.planDigest, approvalId: approval.approvalId, scopeEpoch: head.scope_epoch,
        recoveryGeneration: head.recovery_generation, requestRevision,
        allowedActionsDigest: canonicalDigest(plan.tasks.map(task => task.allowedActions)), budgetLimitRef: plan.budgetPolicyDigest,
        digests: { pinned: Object.fromEntries(pinnedPlanDigests.map(key => [key, plan[key]])), resolved: digests }, stale,
        renewals, observedAt: await databaseTime(sql),
      };
    });
  }

  async renewRunAuthorization(context: TenantContext, path: GoalPath, input: unknown, environmentId: string) {
    const proof = SignedRunRenewalSchema.parse(input);
    const commandId = proof.claims.commandId;
    return this.#runCommand(context, { kind: 'renew_run_authorization', path: GoalPathSchema.parse(path), commandId,
      eventId: commandId, correlationId: commandId, expectedRevision: 0, proof }, undefined, environmentId);
  }

  // `bound` runs inside the create transaction on every path that returns the Goal: first create, exact retry
  // and request-identity hit. A refusal there rolls the whole create back.
  async executeCreateRequest(context: TenantContext, command: Extract<Command, { kind: 'create_goal' }>, environmentId: string,
    bound?: (sql: Sql, path: GoalPath) => Promise<void>) {
    const event = await this.#submit(context, CommandSchema.parse(command), undefined, environmentId, bound);
    const request = command.request;
    return { event, ...(request && { requestReceipt: requestReceipt(request, 1, businessDigest(command.goal.objective), null, event.commandId) }) };
  }

  // Only a trusted pilot configuration can associate a historical Goal with an alias.
  async bindLegacyPilotRequest(context: TenantContext, path: GoalPath, environmentId: string, runId: string) {
    const { event, intake } = await this.broker.run(context, { purpose: 'planning', action: 'read' }, async sql => {
      const request = { requestNamespace: pilotRequestNamespace, requestId: id.parse(runId) };
      const key = requestKey(environmentId, path, request);
      requireContext(context, path.scope, context.scopeEpoch);
      if (path.goalId !== 'g5-' + canonicalDigest({ scope: path.scope, runId })) return deny('goal_unavailable');
      await lockRequest(sql, key);
      const bound = await requestCreate(sql, key);
      const goal = await readGoalOwner(sql, path);
      if (goal.environmentId !== environmentId) return deny('goal_unavailable');
      const saved = bound ?? savedCreate.parse((await sql.query(`SELECT goal_id, request_hash, body FROM v2.inbox
        WHERE (scope_id,goal_id)=($1,$2) AND body->>'sequence'='1'`, [...goalKey(path)])).rows[0]);
      if (!sameGoal(saved.body.path, path)) return deny('goal_unavailable');
      await this.#authorizeRequestReceipt(sql, context, goal, saved, 'planning', true);
      if (!bound) await saveInitialRequest(sql, key, saved.body, businessDigest(goal.objective));
      const head = await lockGoal(sql, saved.body.path, 'metadata');
      const intake = head.intake_digest && !await requestGoalClosed(sql, saved.body.path, head)
        ? await this.#resolveIntake(context, goal) : undefined;
      if (intake && intake.manifest !== head.intake_digest) return deny('incomplete_goal_intake');
      return { event: saved.body, intake };
    });
    if (intake) await this.#finishIntake(context, event.path, intake);
    return event;
  }

  // TGP-P1b (#574): a host restart after a create committed resumes at its ACK without replaying the create. If that
  // create's artifact intake is still pending (the process stopped before the provisioner committed), the Goal's own
  // Owner finishes it here with the same manifest; otherwise this is a no-op. Nothing is authorized again.
  async resumeGoalIntake(context: TenantContext, path: GoalPath) {
    const target = GoalPathSchema.parse(path);
    requireContext(context, target.scope, context.scopeEpoch);
    const intake = await this.broker.run(context, { purpose: operationRegistry.get('goal.create')!.purposes[0]!, action: 'read' }, async sql => {
      const head = await lockGoal(sql, target, 'metadata');
      if (!head.intake_digest || intakeCancelled(head) || await requestGoalClosed(sql, target, head)) return undefined;
      const goal = await readGoalOwner(sql, target);
      if (!sameSubject(context.principal.subject, goal.owner)) return deny('goal_owner_required');
      const resolved = await this.#resolveIntake(context, goal);
      if (resolved.manifest !== head.intake_digest) return deny('incomplete_goal_intake');
      return resolved;
    });
    if (intake) await this.#finishIntake(context, target, intake);
  }

  async reviseRequest(context: TenantContext, input: unknown, environmentId: string) {
    const request = followUpRequest.parse(input);
    const { path, parentDigest, expectedRequestRevision, commandId } = request;
    if (context.channel !== 'cli' || reservedRequestNamespace(request.requestNamespace)) return deny('invalid_goal_cli_command');
    requireContext(context, path.scope, context.scopeEpoch);
    const key = requestKey(environmentId, path, request);
    return this.broker.run(context, { purpose: 'planning', action: 'read' }, async sql => {
      await lockRequest(sql, key);
      const saved = await requestCreate(sql, key);
      if (!saved || !sameGoal(saved.body.path, path)) return deny('goal_unavailable');
      await this.#authorizeRequestReceipt(sql, context, await readGoalOwner(sql, path), saved, 'planning');
      const inputDigest = businessDigest(request.objective);
      if (request.inputDigest !== undefined && request.inputDigest !== inputDigest) return deny('input_digest_mismatch');
      const nextRevision = expectedRequestRevision + 1;
      const prior = savedRequest.parse((await sql.query(`SELECT request_revision,input_digest,parent_digest,command_id
        FROM v2.request_revisions WHERE (environment_id,scope_id,request_namespace,request_id)=($1,$2,$3,$4)
        AND request_revision <= $5 ORDER BY request_revision DESC LIMIT 1`, [...key, nextRevision])).rows[0]);
      if (prior.request_revision === nextRevision) {
        if (prior.input_digest !== inputDigest || prior.parent_digest !== parentDigest) return deny('idempotency_conflict');
        return { event: saved.body, requestReceipt: requestReceipt(request, nextRevision, inputDigest, parentDigest, prior.command_id) };
      }
      const head = await lockGoal(sql, path);
      if (await requestGoalClosed(sql, path, head)) return deny('goal_terminal');
      const current = await sql.query(`SELECT 1 FROM v2.request_revisions
        WHERE (environment_id,scope_id,request_namespace,request_id)=($1,$2,$3,$4) AND request_revision > $5 LIMIT 1`,
      [...key, expectedRequestRevision]);
      if (prior.request_revision !== expectedRequestRevision || prior.input_digest !== parentDigest || current.rowCount) {
        return deny('request_revision_conflict');
      }
      if (inputDigest === parentDigest) return deny('request_payload_unchanged');
      await sql.query(`INSERT INTO v2.request_revisions
        (environment_id,scope_id,request_namespace,request_id,request_revision,input_digest,parent_digest,command_id)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, [...key, nextRevision, inputDigest, parentDigest, commandId]);
      return { event: saved.body, requestReceipt: requestReceipt(request, nextRevision, inputDigest, parentDigest, commandId) };
    });
  }

  async #authorizeRequestReceipt(sql: Sql, context: TenantContext, goal: Goal, saved: z.infer<typeof savedCreate>, purpose: string,
    legacyPilotBind = false) {
    const { body: event, request_hash: requestHash } = saved;
    await this.#authorizeCommand(sql, context, {
      kind: 'create_goal', path: event.path, goal, expectedRevision: 0, commandId: event.commandId,
      eventId: event.eventId, correlationId: event.correlationId,
    }, purpose, undefined, undefined, false, event, requestHash, undefined, undefined, legacyPilotBind);
  }

  async executeTelegramReview(context: TenantContext, input: unknown, update: TelegramPollUpdate, environmentId?: string) {
    const command = CommandSchema.parse(input);
    if (context.channel !== 'gogo_telegram' || !['open_owner_review', 'respond_owner_review'].includes(command.kind)) {
      return deny('telegram_poll_binding_mismatch');
    }
    return this.#runCommand(context, command, undefined, environmentId, undefined, update);
  }

  async ordered(context: TenantContext, input: unknown, claim: unknown): Promise<Event> {
    return this.#submit(context, CommandSchema.parse(input), OrderedProofSchema.parse(claim));
  }

  async #submit(context: TenantContext, command: Command, proof?: OrderedProof, environmentId?: string,
    bound?: (sql: Sql, path: GoalPath) => Promise<void>): Promise<Event> {
    if (command.kind !== 'create_goal') return this.#runCommand(context, command, proof, environmentId);
    let intake: ResolvedGoalIntake | undefined;
    const stage: StageIntake = async (sql, replay) => {
      const head = replay ? await lockGoal(sql, replay.path, 'metadata') : undefined;
      const target = replay?.path ?? command.path;
      if (head && command.request && await requestGoalClosed(sql, target, head)) return;
      if (head && intakeCancelled(head)) return deny('goal_terminal');
      if (head && !head.intake_digest) return;
      const goal = replay && command.request ? await readGoalOwner(sql, target) : command.goal;
      intake = await this.#resolveIntake(context, goal);
      const { artifacts, manifest } = intake;
      if (head && head.intake_digest !== manifest) return deny('incomplete_goal_intake');
      if (!replay && artifacts.length) {
        for (const artifact of artifacts) {
          if ('bytes' in artifact) {
            if (!sameScope(artifact.evidence.scope, command.path.scope)) return deny('evidence_denied');
          } else {
            await withArtifactPurpose(sql, artifact.purpose, () => checkCompanyArtifactIntake(sql, command.path, artifact));
          }
        }
        const updated = await sql.query('UPDATE v2.goal_heads SET intake_digest=$3 WHERE scope_id=$1 AND goal_id=$2', [...goalKey(target), manifest]);
        if (updated.rowCount !== 1) return deny('incomplete_goal_intake');
      }
    };
    const event = await this.#runCommand(context, command, proof, environmentId, !bound ? stage : async (sql, replay) => {
      await stage(sql, replay);
      await bound(sql, replay?.path ?? command.path);
    });
    if (intake) await this.#finishIntake(context, event.path, intake);
    return event;
  }

  async #resolveIntake(context: TenantContext, goal: Goal): Promise<ResolvedGoalIntake> {
    const intake = this.intake ?? deny('goal_artifact_intake_required');
    const artifacts = await transactionIO(() => intake.resolve(context, goal));
    // The reference authenticates bytes at seal time. Pin every binding and its lineage across retries.
    const manifest = canonicalDigest(artifacts.map(artifact => canonicalDigest('bytes' in artifact
      ? { evidence: artifact.evidence, origin: artifact.origin, keyId: artifact.keyId,
        documents: artifact.documents.map(document => canonicalDigest(document)).sort() }
      : artifact)).sort());
    return { artifacts, manifest };
  }

  async #finishIntake(context: TenantContext, target: GoalPath, { artifacts, manifest }: ResolvedGoalIntake) {
    if (!artifacts.length) return;
    const intake = this.intake ?? deny('goal_artifact_intake_required');
    for (const artifact of artifacts) {
      if ('bytes' in artifact) {
        if (intake.provision) await intake.provision({ ...artifact, path: target });
        else await provisionGoalArtifact(intake.pool, intake.encryption, { ...artifact, path: target });
      } else {
        await this.broker.run(context, { purpose: artifact.purpose, action: 'read' },
          sql => bindExistingGoalArtifact(intake.pool, sql, target, artifact.evidence, artifact.origin));
      }
    }
    // A concurrent retry or cancellation can finish while the provisioner writes the bindings.
    await this.broker.run(context, { purpose: operationRegistry.get('goal.create')!.purposes[0]!, action: 'read' }, async sql => {
      const head = await lockGoal(sql, target, 'metadata');
      if (intakeCancelled(head)) return deny('goal_terminal');
      if (!head.intake_digest) return;
      if (head.intake_digest !== manifest) return deny('incomplete_goal_intake');
      const updated = await sql.query('UPDATE v2.goal_heads SET intake_digest=NULL WHERE scope_id=$1 AND goal_id=$2', [...goalKey(target)]);
      if (updated.rowCount !== 1) return deny('incomplete_goal_intake');
    });
  }

  #runCommand(context: TenantContext, command: IngressCommand, proof?: OrderedProof, environmentId?: string, stageIntake?: StageIntake, telegramUpdate?: TelegramPollUpdate) {
    const operation = commandOperation(command);
    const purpose = operationRegistry.get(operation ?? '')?.purposes[0] ?? 'access-control';
    const preplanCloseIssuance = command.kind === 'goal_control' && command.control.kind === 'cancel'
      && Boolean(this.authority?.resolvePreplanCloseGrant);
    // A publish may target a claimed Telegram planning attempt (0126): its fence keys follow the shared recovery lock.
    return this.#commandBroker(context, command).run(context, { purpose, action: 'read', ...(proof && { order: proof }),
      ...(preplanCloseIssuance && { preplanCloseIssuance: true }), ...(command.kind === 'publish_plan' && { recoveryShared: true as const }) },
      sql => this.#execute(sql, context, command, proof, false, purpose, environmentId, stageIntake, telegramUpdate));
  }

  async #authorizeCommand(sql: Sql, context: TenantContext, command: IngressCommand, purpose: string,
    head: z.infer<typeof HeadSchema> | undefined, proof: OrderedProof | undefined, finishingReasoning: boolean,
    replay: Event | undefined, requestHash: string, telegramUpdate?: TelegramPollUpdate, checkCommandId?: () => Promise<void>,
    legacyPilotBind = false) {
    const { path, expectedRevision, correlationId } = command;
    const prepared: PreparedCommand = {};
    const answer = command.kind === 'goal_control' && command.control.kind === 'answer' ? command.control : undefined;
    let wait = head?.workflow_wait;
    if (replay && answer) {
      const prior = (await sql.query(`SELECT wait FROM v2.workflow_steps WHERE (scope_id,goal_id,sequence)=($1,$2,$3)`,
        [...goalKey(path), replay.sequence - 1])).rows[0];
      wait = ProjectedWait.safeParse(prior?.wait).data;
    }
    let replayedTrigger: ReplanEvidence | undefined;
    if (command.kind === 'record_replan_evidence' && head) {
      if (replay) {
        const { rows: [row] } = await sql.query(`SELECT body FROM v2.replan_triggers
          WHERE (scope_id,goal_id,sequence,trigger_digest)=($1,$2,$3,$4)`, [...goalKey(path), replay.sequence, command.source.digest]);
        const saved = ReplanEvidenceSchema.safeParse(row?.body).data;
        if (saved && canonicalDigest(saved.source) === canonicalDigest(command.source)) replayedTrigger = saved;
      } else prepared.replan = await this.#replanEvidence(sql, context, command, head);
    }
    const trigger = replayedTrigger ?? prepared.replan?.evidence;
    const operation = trigger && ownerReplanEvidence(trigger) ? 'replan.record_owner_evidence'
      : commandOperation(command, wait ? { wait } : undefined) ?? 'unregistered-command';
    const row = operationRegistry.get(operation);
    let resource = goalResource(path);
    let approval: PolicyRequest['approval'];
    const review = command.kind === 'respond_owner_review' && head ? (await sql.query(
      `SELECT r.body, s.review_id AS consumed FROM v2.owner_reviews r LEFT JOIN v2.owner_review_responses s USING (scope_id,goal_id,review_id)
       WHERE (r.scope_id,r.goal_id,r.review_id)=($1,$2,$3)`, [...goalKey(path), command.reviewId],
    )).rows[0] : undefined;
    const ticket = review && ReviewTicket.parse(review.body);
    if (command.kind === 'respond_owner_review' && head) {
      let checked: Promise<ReviewTicket> | undefined;
      prepared.responseTicket = () => checked ??= this.#responseTicket(sql, context, command, head, ticket, Boolean(review?.consumed), Boolean(replay));
    }
    const planId = command.kind === 'publish_plan' ? command.plan.path.planId
      : command.kind === 'record_decision' ? command.callback.path.planId
        : replay && command.kind === 'apply_replan' ? command.decision.path.planId
          : replayedTrigger?.path.planId ?? ticket?.plan?.path.planId ?? head?.plan_id ?? path.goalId;
    if (row?.resourceKinds.includes('approval')) {
      const taskId = command.kind === 'record_decision' ? command.callback.taskId
        : command.kind === 'open_owner_review' ? command.taskId : ticket?.plan?.taskId ?? null;
      resource = { scope: path.scope, kind: 'approval', goalId: path.goalId, planId, taskId, resourceId: taskId ?? planId };
    } else if (row?.resourceKinds.includes('plan')) {
      resource = { scope: path.scope, kind: 'plan', resourceId: planId };
    } else if (row?.resourceKinds.includes('usage')) {
      resource = { scope: path.scope, kind: 'usage', resourceId: path.goalId };
    }
    if (command.kind === 'admit_plan' && head?.plan_id) {
      const saved = await latestPlanDecision(sql, { ...path, planId });
      if (saved?.approvalId === command.approvalId) approval = { path: { ...path, planId }, taskId: null, planDigest: saved.planDigest };
    }
    const request = await ingressRequest(this.policy, context, operation, resource, purpose,
      { expectedRevision, correlationId, ...(approval && { approval }) });
    if (command.kind === 'create_goal' && this.authority?.resolveCreateGrant) {
      const resolve = this.authority.resolveCreateGrant.bind(this.authority);
      const grant = await transactionIO(() => resolve(context, command, { sql, replay: Boolean(replay) }));
      if (grant) request.grant = grant;
    }
    if (head && command.kind === 'goal_control' && this.authority?.resolvePreplanCloseGrant) {
      const resolved = await transactionIO(() => this.authority!.resolvePreplanCloseGrant!(context, command,
        { sql, original: request.grant, replay: Boolean(replay) }));
      if (resolved) {
        request.grant = resolved.grant;
        if (resolved.cancelGuardDone) prepared.preplanCancelGuardDone = true;
      }
    }
    let staleTicket: DomainDenial | undefined;
    await this.policy.gate.authorizeIn(sql, context, request, { kind: 'command', goalId: path.goalId, commandId: command.commandId }, {
      ...(request.grant?.grantId.startsWith('g5-preplan-close-') && { commandRequestHash: requestHash }),
      ...(replay && { commandReplay: { requestHash, legacyPilotBind } }),
      ...(checkCommandId && { beforeCommandReceipt: checkCommandId }),
      recheck: async (_, decision) => {
        if (command.kind === 'answer_plan_question') return false;
        if (answer && (context.channel === 'gogo_telegram' || (replay
            && (wait?.epoch !== answer.epoch || wait.digest !== canonicalDigest(answer.wait))))) return false;
        if (command.kind === 'create_goal') return validGoalCreation(context, command);
        if (command.kind === 'record_replan_evidence') {
          return Boolean(trigger && (!ownerReplanEvidence(trigger) || await this.#reviewTopicMatches(context, path)));
        }
        if (command.kind === 'respond_owner_review') {
          if (!prepared.responseTicket || !this.authority) return false;
          try {
            await prepared.responseTicket();
            return true;
          } catch (error) {
            if (error instanceof DomainDenial && ['owner_review_unavailable_or_consumed', 'review_topic_mismatch',
              'owner_review_binding_mismatch'].includes(error.message)) {
              if (error.message !== 'review_topic_mismatch') staleTicket = error;
              return false;
            }
            throw error;
          }
        }
        if (command.kind !== 'record_decision') return true;
        if (!head || !this.authority || context.channel === 'gogo_telegram') return false;
        // The command itself advanced the revision. Replay still checks the live plan and callback authority.
        const live = await this.#livePlan(sql, context, path, replay ? { ...head, revision: expectedRevision } : head, this.authority);
        const resolve = this.authority.resolveDecision.bind(this.authority);
        const authority = DecisionAuthoritySchema.safeParse(await transactionIO(() => resolve(context, command.callback.callbackId, live))).data;
        if (!authority || !decision.grant || !sameGrant(decision.grant, authority.authorization.grant)) return false;
        const now = await databaseTime(sql);
        try {
          recordOwnerDecision(context, command.callback, { ...authority, live, commandId: command.commandId,
            grants: { ...authority.grants, now } });
        } catch (error) {
          if (error instanceof Error && ['callback_binding_mismatch', 'current_owner_required', 'stale_plan_binding', 'grant_invalid_or_expired',
            'grant_subject_action_resource_mismatch', 'delegation_not_attenuated'].includes(error.message)) return false;
          throw error;
        }
        prepared.decision = { live, decision: authority };
        return true;
      },
      load: async (_sql, _request, snapshot) => {
        const goalOwner = row?.approvalClass === 'owner_signature' && head ? (await readGoalOwner(sql, path)).owner : undefined;
        const handoffWait = wait?.kind === 'handoff' && wait.recipientDigest ? { recipientDigest: wait.recipientDigest } : undefined;
        const replayedOrder = replay && proof && proof.sequence === replay.sequence - 1
          ? (await sql.query(`SELECT 1 FROM v2.workflow_steps WHERE (scope_id,goal_id,sequence,lineage,token)=($1,$2,$3,$4,$5)`,
            [...goalKey(path), proof.sequence, proof.lineage, proof.token])).rowCount === 1 : false;
        const workflowOrder = { current: Boolean(head && proof && (finishingReasoning || currentOrder(head, proof) || replayedOrder)) };
        if (command.kind !== 'admit_plan' || !head?.plan_id || !approval || !this.authority?.authorizeAdmission || !workflowOrder.current) {
          return { goalOwner, handoffWait, workflowOrder };
        }
        const live = await this.#livePlan(sql, context, path, head, this.authority);
        const saved = await latestPlanDecision(sql, live.plan.path);
        if (!saved || saved.approvalId !== command.approvalId) return { workflowOrder };
        const authorize = this.authority.authorizeAdmission.bind(this.authority);
        const grant = await transactionIO(() => authorize(context, saved.approvalId, live));
        if (!await controlGrantCurrent(sql, grant, saved)) {
          const { grantId, revision, revokeEpoch, grantee, capability, policyVersion } = grant;
          if (!replay && head.workflow_approval_requested
              && saved.decision === 'approve' && sameGrant(grant, saved.authorization)
              && saved.taskId === null && samePlan(saved.path, live.plan.path) && sameSubject(saved.owner, live.owner)
              && sameSubject(grantee, live.owner)
              && sameScope(grant.granteeScope, path.scope) && saved.scopeEpoch === head.scope_epoch
              && saved.planDigest === planDigest(live.plan) && saved.planRevision === live.plan.revision
              && saved.effectiveConfigDigest === live.effectiveConfigDigest && saved.grantSnapshotDigest === live.grantSnapshotDigest
              && capability.capabilityId === live.plan.approvalCapabilityId
              && capability.action === 'approve' && capability.purpose === 'owner-review'
              && matchesApprovalResource(capability.resource, live.plan.path, null)) {
            const { rows } = await sql.query(
              'SELECT v2.expired_approval_grant($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) AS expired',
              [...goalKey(path), live.plan.path.planId, grantId, revision, revokeEpoch, grantee.actorId, grantee.principalId,
                capability.capabilityId, policyVersion]);
            if (rows[0]?.expired === true) return deny('workflow_approval_grant_expired');
          }
          return { workflowOrder };
        }
        const ancestors = this.authority.resolveAdmissionAncestors?.bind(this.authority);
        const chain = grant.kind === 'delegated' && ancestors ? await transactionIO(() => ancestors(context, grant, live)) : [];
        return { workflowOrder, approval: { kind: 'plan', live: replay ? { ...live, revision: expectedRevision } : live, approval: saved }, approvalGrants: {
          version: 1, now: snapshot.now, policyVersion: grant.policyVersion, denyWatermark: snapshot.epoch.denyWatermark,
          replayedDenyWatermark: snapshot.epoch.denyWatermark, grants: [grant, ...chain], revokedGrantIds: [],
        } };
      },
    }).catch((error: unknown) => {
      if (telegramUpdate && !telegramUpdate.redelivery && staleTicket
          && error instanceof PolicyDenied && error.code === 'policy_sql_recheck_denied') {
        throw new TelegramTicketDenied(staleTicket.message);
      }
      throw error;
    });
    return prepared;
  }

  recordReasoningNotice(context: TenantContext, path: GoalPath, fields: {
    sequence: number; attempt: string; provider: 'codex' | 'claude' | 'openrouter'; code: string; failure?: LaunchFailure; recoveryIncident?: string;
  }) {
    requireContext(context, path.scope, context.scopeEpoch);
    const purpose = 'reason';
    return this.broker.run(context, { purpose, action: 'read' }, async sql => {
      const head = await lockGoal(sql, path);
      const key = canonicalDigest({ path, ...fields });
      const existing = await sql.query(`SELECT 1 FROM v2.reasoning_notices WHERE scope_id=$1 AND goal_id=$2
        AND sequence=$3 AND attempt=$4 AND code=$5 AND event_id IS NOT NULL`, [...goalKey(path), fields.sequence, fields.attempt, fields.code]);
      if (existing.rowCount) return;
      await this.#execute(sql, context, CommandSchema.parse({ ...fields, path, kind: 'reasoning_notice',
        commandId: key, eventId: key, correlationId: key, expectedRevision: head.revision }), undefined, false, purpose);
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
    const purpose = 'execution';
    return this.broker.run(context, { purpose, action: 'read', order: proof }, async sql => {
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
        eventId: commandId, correlationId: commandId, expectedRevision: head.revision }), proof, true, purpose);
      return true;
    });
  }

  async #execute(sql: Sql, context: TenantContext, command: InternalCommand, proof?: OrderedProof, finishingReasoning = false,
    purpose = 'command', environmentId?: string, stageIntake?: StageIntake, telegramUpdate?: TelegramPollUpdate): Promise<Event> {
    const keys = [...goalKey(command.path)];
    const sameTenant = sameScope(context.principal.scope, command.path.scope);
    const requestHash = canonicalDigest(command);
    const request = command.kind === 'create_goal' ? command.request : undefined;
    const identityKey = request && command.kind === 'create_goal' && environmentId
      ? requestKey(environmentId, command.path, request) : undefined;
    if (request && command.kind === 'create_goal') {
      requireContext(context, command.path.scope, context.scopeEpoch);
      if (!identityKey || command.goal.environmentId !== environmentId || !validGoalCreation(context, command)
          || command.goal.phase !== 'intake' || command.goal.workflowSequence !== 0 || command.goal.projectionLag !== 0
          || (request.requestNamespace === pilotRequestNamespace
            && command.path.goalId !== 'g5-' + canonicalDigest({ scope: command.path.scope, runId: request.requestId }))
          // A Telegram intake request names its own Goal and comes only from the Owner's Telegram session.
          || (request.requestNamespace === telegramIntakeRequestNamespace
            && (context.channel !== 'gogo_telegram' || command.path.goalId !== request.requestId))) {
        return deny('invalid_goal_binding');
      }
      await lockRequest(sql, identityKey);
    }
    if (sameTenant && command.kind === 'create_goal') {
      // There is no Goal head to lock on the first create. Serialize an exact command retry before recording its receipt.
      await sql.query('SELECT pg_advisory_xact_lock(hashtextextended($1,0))', [canonicalDigest({ scope: keys[0], commandId: command.commandId })]);
    }
    // Any publish of a claimed attempt's plan ID shares that attempt's fence keys before the Goal head lock (0126), whether
    // or not the caller names the claim; the gate before insertPlan then reads a fence that cannot move under it.
    if (sameTenant && command.kind === 'publish_plan' && await claimedPublishSchema(sql) === 'ready') {
      await sql.query('SELECT v2.telegram_planning_publish_lock($1) AS claimed', [command.plan.path.planId]);
    }
    let head = sameTenant && command.kind !== 'create_goal'
      ? await findGoalHead(sql, command.path, command.kind === 'workflow_block' ? 'metadata' : 'projection') : undefined;
    const existing = sameTenant ? await sql.query(`SELECT request_hash, body, actor_id, principal_id FROM v2.inbox
      WHERE scope_id=$1 AND command_id=$2`, [keys[0], command.commandId]) : undefined;
    // A proof-bound close may commit after the admission activity formed its candidate.
    // Report the lost cursor so GoalOrder delivers the committed cancel instead of fencing the workflow.
    if (command.kind === 'admit_plan' && proof && head?.preplan_close_digest && head.sequence > proof.sequence
        && head.workflow_lineage === proof.lineage) return deny('workflow_order_required');
    const saved = existing?.rows[0];
    const subject = context.principal.subject;
    const replay = saved?.request_hash === requestHash && saved.actor_id === subject.actorId && saved.principal_id === subject.principalId
      ? EventSchema.parse(saved.body) : undefined;
    const checkCommandId = async () => {
      if (!sameTenant || replay) return;
      if (saved) return deny('command_id_conflict');
      // Every committed command has an outbox row, including workflow blocks. Its scope-wide
      // command index is visible under existing RLS. Only the inbox can supply a replay receipt.
      const { rows } = await sql.query(`SELECT EXISTS (SELECT 1 FROM v2.outbox WHERE (scope_id,command_id)=($1,$2)
        AND v2.owned(scope_id,'command')) AS used`, [keys[0], command.commandId]);
      if (rows[0]?.used === true) return deny('command_id_conflict');
    };
    if (command.kind === 'renew_run_authorization') {
      // Authenticate every submission before anything that depends on the command ID. A proof that is not the
      // Owner's gets the same refusal whether the ID is new, this principal's or another principal's.
      requireContext(context, command.path.scope, context.scopeEpoch);
      if (!environmentId || context.channel !== 'cli' || context.principal.role !== 'owner') return deny('goal_owner_required');
      // Read the existing control-login-only pin under the same transaction.
      await sql.query('SET LOCAL ROLE NONE');
      const claims = await verifyG5RunRenewalSignature(sql, environmentId, command.proof);
      await sql.query('SET LOCAL ROLE v2_app');
      if (claims.commandId !== command.commandId || claims.scopeId !== keys[0]
          || claims.logicalRunId !== opaqueWorkflowId(workflowKey(environmentId, command.path))) return deny('renewal_binding');
    }
    // The policy gate validates callback, ticket and order proofs before allowing the ID check.
    const requiresOrder = operationRegistry.get(commandOperation(command) ?? '')?.order === 'workflow';
    const checkInGate = !replay && (requiresOrder || proof !== undefined
      || command.kind === 'record_decision' || command.kind === 'respond_owner_review');
    if (!checkInGate && (command.kind !== 'create_goal' || validGoalCreation(context, command))) await checkCommandId();
    if (request && identityKey && command.kind === 'create_goal' && !replay) {
      const bound = await requestCreate(sql, identityKey);
      const inputDigest = businessDigest(command.goal.objective);
      if (bound) {
        const goal = await readGoalOwner(sql, bound.body.path);
        await this.#authorizeRequestReceipt(sql, context, goal, bound, purpose);
        if (inputDigest !== businessDigest(goal.objective)) return deny('idempotency_conflict');
        if (request.inputDigest !== undefined && request.inputDigest !== inputDigest) return deny('input_digest_mismatch');
        await stageIntake?.(sql, bound.body);
        return bound.body;
      }
      if (request.inputDigest !== undefined && request.inputDigest !== inputDigest) return deny('input_digest_mismatch');
    }
    const prepared = command.kind === 'workflow_block' ? undefined
      : await this.#authorizeCommand(sql, context, command, purpose, head, proof, finishingReasoning, replay, requestHash,
        telegramUpdate, checkInGate ? checkCommandId : undefined);
    requireContext(context, command.path.scope, context.scopeEpoch);
    if (environmentId && (command.kind === 'create_goal' ? command.goal.environmentId !== environmentId
      : (await sql.query(`SELECT 1 FROM v2.goals WHERE (scope_id,goal_id)=($1,$2) AND body->>'environmentId'=$3`,
        [...keys, environmentId])).rowCount !== 1)) return deny('workflow_environment_mismatch');
    if (environmentId && head?.workflow_key && head.workflow_key !== workflowKey(environmentId, command.path)) {
      return deny('workflow_identity_mismatch');
    }
    if (replay) {
      await stageIntake?.(sql, replay);
      if (telegramUpdate) await recordTelegramUpdate(sql, context, telegramUpdate, replay);
      return replay;
    }
    if (command.kind === 'create_goal') {
      if (!validGoalCreation(context, command)) return deny('invalid_goal_binding');
      if (identityKey && (await sql.query('SELECT 1 FROM v2.goals WHERE (scope_id,goal_id)=($1,$2)', keys)).rowCount) {
        return deny('idempotency_conflict');
      }
      await insertGoal(sql, command.goal, context.scopeEpoch);
      head = await lockGoal(sql, command.path);
    }
    if (!head) return deny('goal_unavailable');
    if (head.preplan_close_digest && command.kind !== 'workflow_block'
        && !(command.kind === 'goal_control' && command.control.kind === 'finish_cancel'
          && this.authority?.authorizePreplanCancel && command.correlationId === head.preplan_close_digest)) {
      return deny('goal_terminal');
    }
    const cancellingIntake = Boolean(head.intake_digest) && command.kind === 'goal_control' && command.control.kind === 'cancel';
    if (head.intake_digest && !cancellingIntake) return deny('incomplete_goal_intake');
    if (context.channel === 'gogo_telegram' && command.kind === 'goal_control' && command.control.kind === 'answer') return deny('owner_review_required');
    if (command.kind === 'renew_run_authorization' && head.workflow_fenced
        && head.workflow_block?.reason === 'GOAL_AUTHORIZATION_EXPIRED') return deny('renewal_admission');
    const resuming = command.kind === 'goal_control' && command.control.kind === 'resume_blocked';
    const cancellingAuthorizationWait = command.kind === 'goal_control' && command.control.kind === 'cancel'
      && head.workflow_fenced && head.workflow_block?.reason === 'GOAL_AUTHORIZATION_EXPIRED'
      && head.workflow_resume_sequence == null && Boolean(await workflowBlockRecorded(sql, command.path, head.workflow_block));
    if ((head.workflow_terminal_pending || ['cancelled', 'completed', 'abandoned'].includes(head.workflow_phase ?? ''))
        && command.kind !== 'append_usage' && command.kind !== 'workflow_block') {
      return deny('goal_terminal');
    }
    if (head.workflow_fenced && !resuming && !cancellingAuthorizationWait && command.kind !== 'workflow_block') {
      return deny('workflow_recovery_required');
    }
    if (command.kind !== 'renew_run_authorization' && head.revision !== command.expectedRevision) return deny('revision_conflict');
    const mutation = await this.#apply(sql, context, command, head, proof, finishingReasoning, prepared);
    const event = EventSchema.parse({
      version: 1, path: command.path, eventId: command.eventId, commandId: command.commandId, kind: mutation.kind,
      sequence: head.sequence + 1, scopeEpoch: mutation.scopeEpoch, correlationId: command.correlationId,
      occurredAt: await databaseTime(sql), reference: EvidenceRefSchema.parse(mutation.reference),
    });
    const { actorId, principalId } = context.principal.subject;
    try {
      await sql.query(`INSERT INTO v2.inbox (scope_id,goal_id,command_id,event_id,actor_id,principal_id,request_hash,body)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, [...keys, command.commandId, event.eventId, actorId, principalId, requestHash, event]);
    } catch (error) {
      if (error instanceof Error && 'code' in error && error.code === '23505'
          && 'constraint' in error && error.constraint === 'inbox_pkey') {
        return rollbackWith(sql, new DomainDenial('command_id_conflict'));
      }
      throw error;
    }
    const incidentId = command.kind === 'workflow_block' && command.block.generation !== undefined ? command.block.id
      : command.kind === 'reasoning_notice' && command.code === 'reconciliation_required' ? command.recoveryIncident : undefined;
    const canonical = incidentId ? await recoveryNotice(sql, command.path, incidentId,
      command.kind === 'workflow_block' && command.block.retained?.generation === null ? command.block.retained.sequence : undefined) : null;
    const channel = incidentId ? canonical ? 'events' : 'workflow-notice' : mutation.deliveryChannel ?? await deliveryChannel(sql, command);
    await sql.query(`INSERT INTO v2.outbox (scope_id,goal_id,sequence,command_id,event_id,body,workflow_control,delivery_channel,recovery_incident,recovery_notice_event_id)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, [...keys, event.sequence, event.commandId, event.eventId, event, mutation.control ?? null,
      channel, canonical ? null : incidentId ?? null, canonical?.eventId ?? null]);
    await sql.query(`INSERT INTO v2.audit
      (scope_id,goal_id,sequence,command_id,actor_id,principal_id,purpose,correlation_id,event_kind,reference_digest)
      VALUES ($1,$2,$3,$4,$5,$6,'command',$7,$8,$9)`,
    [...keys, event.sequence, event.commandId, actorId, principalId, event.correlationId, event.kind, event.reference.digest]);
    const controlKind = mutation.control?.kind;
    const terminalPending = cancellingIntake || head.workflow_terminal_pending
      || controlKind === 'complete' || controlKind === 'finish_cancel' || controlKind === 'abandon';
    const resolvesRecovery = resuming || cancellingAuthorizationWait
      || (head.recovery_readback && (controlKind === 'resume' || controlKind === 'resume_admission'
        || controlKind === 'finish_cancel' || controlKind === 'abandon'));
    const updated = await sql.query(`UPDATE v2.goal_heads SET revision=$3,sequence=$4,scope_epoch=$5,plan_id=$6,admission_open=$7,
      workflow_needs_reconciliation=$9,workflow_terminal_pending=$10,workflow_fenced=$11,workflow_block=$12,
      workflow_resume_sequence=$13 WHERE scope_id=$1 AND goal_id=$2 AND revision=$8`, [
      ...keys, head.revision + 1, event.sequence, mutation.scopeEpoch, mutation.planId, mutation.admissionOpen, head.revision,
      !cancellingIntake && (mutation.needsReconciliation ?? head.workflow_needs_reconciliation),
      terminalPending,
      head.workflow_fenced || (command.kind === 'workflow_block' && command.block.mode !== 'readback'),
      command.kind === 'workflow_block' ? command.block : head.workflow_block ?? null,
      command.kind === 'workflow_block' ? null : resolvesRecovery ? event.sequence : head.workflow_resume_sequence ?? null,
    ]);
    if (updated.rowCount !== 1) return deny('revision_conflict');
    if (cancellingIntake) {
      const cleared = await sql.query('UPDATE v2.goal_heads SET intake_digest=NULL WHERE scope_id=$1 AND goal_id=$2', keys);
      if (cleared.rowCount !== 1) return deny('incomplete_goal_intake');
    }
    if (identityKey && command.kind === 'create_goal') await saveInitialRequest(sql, identityKey, event, businessDigest(command.goal.objective));
    await stageIntake?.(sql, undefined);
    if (telegramUpdate) await recordTelegramUpdate(sql, context, telegramUpdate, event);
    return event;
  }

  async #apply(sql: Sql, context: TenantContext, command: InternalCommand, head: Awaited<ReturnType<typeof lockGoal>>,
    proof: OrderedProof | undefined, finishingReasoning: boolean, prepared?: PreparedCommand): Promise<Mutation> {
    const keys = [...goalKey(command.path)];
    const state = { planId: head.plan_id, scopeEpoch: head.scope_epoch, admissionOpen: head.admission_open };
    const reference = (evidenceId: string, body: unknown) => ({ evidenceId, revision: head.revision + 1, digest: canonicalDigest(body) });
    switch (command.kind) {
      case 'renew_run_authorization': {
        const c = command.proof.claims;
        if (head.recovery_generation !== c.expectedGeneration) return deny('stale_goal_recovery_generation');
        const { plan, owner, approval, roots } = await renewalDecision(sql, context, command.path, head);
        if (approval.approvalId !== c.approvalId || approval.planDigest !== c.planDigest
            || plan.scopeEpoch !== c.scopeEpoch || plan.budgetPolicyDigest !== c.budgetLimitRef
            || canonicalDigest(plan.tasks.map(task => task.allowedActions)) !== c.allowedActionsDigest) return deny('renewal_binding');
        if ((await renewalPlanBindings(context, plan, this.authority)).stale.length) return deny('stale_plan_binding');
        if (await renewalRequestRevision(sql, c.environmentId, command.path) !== c.requestRevision) return deny('renewal_request_revision');
        let root: typeof approval.authorization | undefined;
        for (const candidate of roots) {
          const previous = await renewalTip(sql, command.path, approval, candidate.ref);
          if (!previous || !sameGrant(previous, c.predecessorGrantRef)) continue;
          if (previous.kind !== 'direct' || !sameSubject(previous.grantor, owner) || !sameSubject(previous.grantee, c.grantee)
              || previous.policyVersion !== c.policyVersion || previous.capability.resource.kind !== candidate.kind
              || (candidate.kind === 'approval' && (!sameSubject(previous.grantee, owner)
                || !matchesApprovalResource(previous.capability.resource, plan.path, null)
                || previous.capability.capabilityId !== plan.approvalCapabilityId))
              || canonicalDigest(previous.capability) !== c.capabilityDigest
              || canonicalDigest(previous.capability.resource) !== c.resourceDigest
              || Date.parse(c.expiresAt) - Date.parse(c.notBefore) > 86_400_000) return deny('renewal_binding');
          root = candidate.ref;
          break;
        }
        if (!root) return deny('renewal_binding');
        await sql.query('SELECT v2.record_run_renewal($1,$2,$3)', [command.path.goalId, root, command.proof]);
        return { ...state, kind: 'goal_phase', reference: reference(command.commandId, command.proof) };
      }
      case 'create_goal':
        return { ...state, kind: 'goal_phase', control: { kind: 'create' }, reference: reference(command.path.goalId, command.goal) };
      case 'publish_plan':
        if (!sameGoal(command.path, command.plan.path) || command.plan.scopeEpoch !== head.scope_epoch
            || command.plan.revision < 2 || command.plan.revision > head.revision + 1 || head.plan_id !== null
            || command.plan.planning.replan
            || !sameSubject(command.plan.requestedBy, context.principal.subject)) return deny('invalid_plan_binding');
        // A claimed plan ID resolves only through the claimed resolver: without one it denies, never the generic authority.
        if (claimedPlanId.test(command.plan.path.planId) && typeof this.authority?.resolveClaimedPlanBindings !== 'function') {
          return deny('claimed_plan_resolver_required');
        }
        const claimed = await this.authority?.resolveClaimedPlanBindings?.(sql, context, command.plan.path);
        await checkPlanReview(sql, context, command.plan, claimed ? () => Promise.resolve(claimed)
          : this.authority?.resolvePlanDigests ?? deny('candidate_authority_unavailable'), true);
        await claimedPublishGate(sql, command);
        await insertPlan(sql, command.plan);
        return { ...state, ...this.#reviewNotice(command.path), planId: command.plan.path.planId, admissionOpen: false, kind: 'goal_phase',
          control: await planControl(sql, command.plan, head.sequence + 1, 'plan'), reference: reference(command.plan.path.planId, command.plan) };
      case 'record_decision': {
        if (!this.authority) return deny('decision_authority_unavailable');
        if (context.channel === 'gogo_telegram') return deny('owner_review_required');
        const live = prepared?.decision?.live ?? await this.#livePlan(sql, context, command.path, head, this.authority);
        const authority = prepared?.decision?.decision ?? DecisionAuthoritySchema.parse(await transactionIO(
          this.authority.resolveDecision.bind(this.authority, context, command.callback.callbackId, live)));
        const approval = await this.#saveDecision(sql, context, live, command.callback, authority, command, head);
        let escalated = false;
        if (approval.decision === 'reject') {
          await sql.query('INSERT INTO v2.owner_replan_requests VALUES ($1,$2,$3,$4)',
            [...keys, approval.approvalId, { kind: 'reject', planDigest: approval.planDigest }]);
          escalated = await recordTrigger(sql, live.plan, { kind: 'rejected_approval', path: live.plan.path,
            planDigest: approval.planDigest, source: reference(approval.approvalId, approval),
            taskIds: approval.taskId ? [approval.taskId] : [] }, head.sequence + 1);
        }
        return { ...state, ...(escalated && this.#reviewNotice(command.path)), kind: 'approval', admissionOpen: approval.decision === 'reject' ? false : state.admissionOpen,
          needsReconciliation: head.workflow_needs_reconciliation || approval.decision === 'reject',
          control: approval.decision === 'reject' ? { kind: 'reject' }
            : approval.taskId === null && approval.decision === 'approve' ? { kind: 'approve', approvalId: approval.approvalId } : { kind: 'other' },
          reference: reference(approval.approvalId, approval) };
      }
      case 'open_owner_review': {
        if (!this.authority) return deny('decision_authority_unavailable');
        reviewOwner(context, await readGoalOwner(sql, command.path));
        await this.#verifyReviewTopic(context, command.path);
        if (head.sequence !== head.workflow_sequence) return deny('workflow_order_required');
        const live = head.plan_id ? await this.#livePlan(sql, context, command.path, head, this.authority) : null;
        const plan = live ? requireLivePlan(context, live) : undefined;
        if (command.sourceSequence !== undefined
            && !await reviewSourceCurrent(sql, command.path, head, command.sourceSequence, plan)) {
          return deny('owner_review_source_superseded');
        }
        const question = head.workflow_phase === 'waiting_input'
          ? await this.#reviewQuestion(sql, context, command.path, head, plan) : null;
        if (command.replacesReview) {
          const prior = (await sql.query(`SELECT r.body, r.source_sequence FROM v2.owner_reviews r
            WHERE (r.scope_id,r.goal_id,r.review_id)=($1,$2,$3)
              AND (r.body->>'expiresAt')::timestamptz <= clock_timestamp()
              AND NOT EXISTS (SELECT 1 FROM v2.owner_review_responses s WHERE (s.scope_id,s.goal_id,s.review_id)=(r.scope_id,r.goal_id,r.review_id))
              AND NOT EXISTS (SELECT 1 FROM v2.owner_reviews n WHERE (n.scope_id,n.goal_id,n.replaces_review)=(r.scope_id,r.goal_id,r.review_id))`,
          [...keys, command.replacesReview])).rows[0];
          const old = prior && ReviewTicket.parse(prior.body);
          if (!prior || !old || (prior.source_sequence === null ? undefined : Number(prior.source_sequence)) !== command.sourceSequence
              || old.scopeEpoch !== head.scope_epoch || old.membershipEpoch !== context.scopeEpoch
              || canonicalDigest(old.telegram) !== canonicalDigest(context.telegram ?? null)
              || (old.plan?.digest ?? null) !== (plan ? planDigest(plan) : null)
              || (old.plan?.taskId ?? null) !== command.taskId
              || (old.question?.digest ?? null) !== (question ? canonicalDigest(question.question) : null)
              || (command.sourceSequence === undefined && !await reviewRevisionCurrent(sql, command.path, old.commandRevision, head.revision))) {
            return deny('owner_review_source_superseded');
          }
        }
        const planBlocked = Boolean(plan && planQuestion(plan));
        if (!question && (!plan || (!['awaiting_approval', 'replanning', 'executing', 'verifying'].includes(head.workflow_phase ?? '')
            && !(planBlocked && head.workflow_phase === 'paused')))) {
          return deny('owner_review_unavailable');
        }
        if (plan) await this.#requireNoMaterialReplan(sql, plan.path);
        const task = command.taskId ? plan?.tasks.find(task => task.path.taskId === command.taskId) : null;
        if (command.taskId && (question || !task || ![plan?.risk, task.risk].some(risk => risk === 'high' || risk === 'critical'))) {
          return deny('owner_review_task_unavailable');
        }
        const manifestDigest = plan && (await readPlanCritique(sql, plan)).schedule?.manifestDigest;
        const approval = plan && !question && !task && !head.admission_open ? await latestPlanDecision(sql, plan.path) : null;
        const runApprovalId = plan && approval?.decision === 'approve'
          && await this.#canConfirmRun(sql, command.path, plan, approval) ? approval.approvalId : null;
        const ticket = ReviewTicket.parse({ reviewId: command.reviewId, owner: context.principal.subject, sessionId: context.sessionId,
          membershipEpoch: context.scopeEpoch, telegram: context.telegram ?? null, commandRevision: head.revision + 1,
          scopeEpoch: head.scope_epoch, expiresAt: question?.wait.deadline ?? reviewDeadline(await databaseTime(sql)),
          plan: plan ? { path: plan.path, digest: planDigest(plan), revision: plan.revision, manifestDigest, taskId: command.taskId,
            confirmationDigest: task ? canonicalDigest({ planDigest: planDigest(plan), task }) : planDigest(plan) } : null,
          question: question && { wait: question.wait, source: question.source, digest: canonicalDigest(question.question) },
          runApprovalId, buttons: reviewButtons(question?.question, command.taskId, runApprovalId, planBlocked) });
        await sql.query(`INSERT INTO v2.owner_reviews (scope_id,goal_id,review_id,sequence,body,source_sequence,replaces_review)
          VALUES ($1,$2,$3,$4,$5,$6,$7)`, [...keys, ticket.reviewId, head.sequence + 1, ticket, command.sourceSequence ?? null, command.replacesReview ?? null]);
        return { ...state, kind: 'goal_phase', ...(ticket.telegram && { deliveryChannel: 'owner-review' }),
          reference: reference(ticket.reviewId, ticket) };
      }
      case 'respond_owner_review': {
        if (!this.authority) return deny('decision_authority_unavailable');
        reviewOwner(context, await readGoalOwner(sql, command.path));
        const ticket = await prepared?.responseTicket?.() ?? deny('owner_review_unavailable_or_consumed');
        const live = head.plan_id ? await this.#livePlan(sql, context, command.path, head, this.authority) : null;
        const plan = live ? requireLivePlan(context, live) : undefined;
        if (plan ? !ticket.plan || !samePlan(ticket.plan.path, plan.path)
            || ticket.plan.digest !== planDigest(plan) || ticket.plan.revision !== plan.revision : ticket.plan !== null) {
          return deny('owner_review_binding_mismatch');
        }
        if (plan && (await readPlanCritique(sql, plan)).schedule?.manifestDigest !== ticket.plan?.manifestDigest) {
          return deny('review_manifest_mismatch');
        }
        const response = command.response;
        const answer = response.kind === 'answer' || response.kind === 'answer_text' ? response : null;
        const question = answer && await this.#reviewQuestion(sql, context, command.path, head, plan);
        if (answer && (!question || !ticket.question || canonicalDigest(question.wait) !== canonicalDigest(ticket.question.wait)
            || canonicalDigest(question.question) !== ticket.question.digest || question.source !== ticket.question.source
            || (answer.kind === 'answer' && !question.question.options.some(option => option.optionId === answer.optionId)))) {
          return deny('owner_review_binding_mismatch');
        }
        let outcome: Mutation;
        let responseRecord: object;
        const capture = async () => {
          const store = this.authority?.captureReviewInput?.bind(this.authority);
          if (!store) return deny('goal_answer_unavailable');
          return EvidenceRefSchema.parse(await transactionIO(() => store(context, command.path, {
            wait: question ? question.wait.reference : null, question: question ? question.question : null,
            planDigest: ticket.plan?.digest ?? null, response,
            responseId: canonicalDigest({ reviewId: ticket.reviewId, token: command.token, response }),
          })));
        };
        if (response.kind === 'run') {
          const approval = plan && await latestPlanDecision(sql, plan.path);
          if (!plan || !approval || approval.decision !== 'approve' || approval.approvalId !== ticket.runApprovalId
              || !await this.#canConfirmRun(sql, command.path, plan, approval)) return deny('run_confirmation_unavailable');
          await this.#requireNoMaterialReplan(sql, plan.path);
          responseRecord = { kind: 'run', approvalId: approval.approvalId };
          outcome = { ...state, kind: 'goal_phase', control: { kind: 'other' }, reference: reference(command.commandId, responseRecord) };
        } else if (response.kind === 'question') {
          if (!plan || !ticket.plan) return deny('owner_review_binding_mismatch');
          responseRecord = { kind: 'question', planDigest: ticket.plan.digest, questionRef: await capture() };
          outcome = { ...state, kind: 'goal_phase', control: { kind: 'other' }, reference: reference(command.commandId, responseRecord) };
        } else if (response.kind === 'request_changes') {
          if (!plan || !ticket.plan) return deny('owner_review_binding_mismatch');
          const input = await capture();
          responseRecord = { kind: 'request_changes', planDigest: ticket.plan.digest, input };
          await recordTrigger(sql, plan, { kind: 'owner_constraint', path: plan.path, planDigest: ticket.plan.digest,
            source: input, taskIds: [] }, head.sequence + 1);
          outcome = { ...state, kind: 'replan', control: { kind: 'material_replan' }, admissionOpen: false,
            needsReconciliation: true, reference: reference(command.commandId, responseRecord) };
        } else if (answer && question && question.source === 'reasoning') {
          if (head.sequence !== head.workflow_sequence) return deny('stale_goal_wait');
          const answerRef = await capture();
          outcome = await this.#apply(sql, context, { ...command, kind: 'goal_control',
            control: { kind: 'answer', wait: question.wait.reference, epoch: question.wait.epoch, answer: answerRef } }, head, proof, finishingReasoning);
          responseRecord = { kind: 'answer', answerRef };
        } else {
          const authorize = this.authority.authorizeReviewDecision?.bind(this.authority);
          if (!authorize || !live || !ticket.plan) return deny('decision_authority_unavailable');
          const action = answer ? 'answer' : response.kind === 'approve' ? 'approve' : 'reject';
          const callback: Callback = { version: 1, path: ticket.plan.path, callbackId: `${ticket.reviewId}.${command.token}`, taskId: ticket.plan.taskId,
            executionRunId: null, subject: ticket.owner, sessionId: ticket.sessionId, expiresAt: ticket.expiresAt, action,
            planDigest: ticket.plan.digest, scopeEpoch: ticket.scopeEpoch, expectedRevision: head.revision };
          const permission = await transactionIO(() => authorize(context, callback, live));
          const authority = parseGeneratedValue(DecisionAuthoritySchema, { ...permission, version: 1, live, expected: callback,
            approvalId: command.commandId, commandId: command.commandId }, 'invalid_owner_review_decision_authority');
          const approval = await this.#saveDecision(sql, context, live, callback, authority, command, head, ticket.plan.manifestDigest);
          responseRecord = { kind: response.kind, approvalId: approval.approvalId };
          if (action !== 'approve') {
            const input = 'text' in response ? { kind: response.kind, input: await capture() } : response;
            await sql.query('INSERT INTO v2.owner_replan_requests VALUES ($1,$2,$3,$4)', [...keys, approval.approvalId,
              { response: input, planDigest: approval.planDigest, question: question ? question.wait.reference : null }]);
            await recordTrigger(sql, live.plan, {
              kind: action === 'answer' ? 'owner_constraint' : 'rejected_approval', path: live.plan.path,
              planDigest: approval.planDigest, source: reference(approval.approvalId, approval), taskIds: [] }, head.sequence + 1);
          }
          outcome = { ...state, kind: 'approval', admissionOpen: action === 'approve' && state.admissionOpen,
            needsReconciliation: head.workflow_needs_reconciliation || action !== 'approve',
            control: action === 'answer' ? { kind: 'material_replan' } : action === 'reject' ? { kind: 'reject' } : approval.taskId === null
              ? { kind: 'approve', approvalId: approval.approvalId } : { kind: 'other' },
            reference: reference(approval.approvalId, approval) };
        }
        await sql.query('INSERT INTO v2.owner_review_responses VALUES ($1,$2,$3,$4,$5)',
          [...keys, ticket.reviewId, head.sequence + 1, responseRecord]);
        return { ...outcome, ...this.#reviewNotice(command.path) };
      }
      case 'answer_plan_question': {
        const verify = this.authority?.verifyPlanQuestionAnswer?.bind(this.authority);
        if (context.channel !== 'worker' || !verify || !this.verifiedAnswerBroker) return deny('plan_question_answer_authority_unavailable');
        const row = (await sql.query(`SELECT body FROM v2.owner_review_responses
          WHERE (scope_id,goal_id,review_id)=($1,$2,$3)`, [...keys, command.reviewId])).rows[0];
        const request = z.object({ kind: z.literal('question'), planDigest: digest, questionRef: EvidenceRefSchema }).safeParse(row?.body);
        if (!request.success || request.data.planDigest !== command.planDigest
            || !await transactionIO(() => verify(context, command.path, { question: request.data.questionRef,
              planDigest: command.planDigest, answer: command.answer }))) return deny('plan_question_answer_binding_mismatch');
        const body = { reviewId: command.reviewId, question: request.data.questionRef, planDigest: command.planDigest, answer: command.answer };
        await sql.query('SET LOCAL ROLE v2_runtime_admin');
        await sql.query('INSERT INTO v2.owner_question_answers VALUES ($1,$2,$3,$4,$5,true)',
          [...keys, command.reviewId, head.sequence + 1, body]);
        await sql.query('SET LOCAL ROLE v2_app');
        return { ...state, ...this.#reviewNotice(command.path), kind: 'goal_phase', reference: reference(command.reviewId, body) };
      }
      case 'resolve_replan_exhaustion': {
        reviewOwner(context, await readGoalOwner(sql, command.path));
        await this.#verifyReviewTopic(context, command.path);
        const { plan } = await loadPlan(sql, context, command.path, head);
        const escalation = await openReplanEscalation(sql, command.path);
        if (!escalation || escalation.resolved || escalation.planId !== plan.path.planId || escalation.triggerDigest !== command.triggerDigest
            || planDigest(plan) !== command.planDigest) return deny('replan_resolution_binding_mismatch');
        await sql.query('INSERT INTO v2.replan_resolutions VALUES ($1,$2,$3,$4,$5,$6)',
          [...keys, escalation.planId, escalation.triggerDigest, command.decision, head.sequence + 1]);
        const end = command.decision === 'end';
        return { ...state, admissionOpen: false, kind: 'replan',
          control: end ? { kind: 'cancel', reason: reference(command.commandId, command), confirmed: true } : { kind: 'other' },
          needsReconciliation: head.workflow_needs_reconciliation || end, reference: reference(command.commandId, command) };
      }
      case 'record_replan_evidence': {
        if (!this.authority?.readReplanEvidence || ['cancelling', 'cancelled', 'completed', 'abandoned'].includes(head.workflow_phase ?? '')) {
          return deny('replan_evidence_authority_unavailable');
        }
        const { plan, evidence } = prepared?.replan ?? deny('recorded_replan_evidence_required');
        if (ownerReplanEvidence(evidence)) {
          reviewOwner(context, await readGoalOwner(sql, command.path));
          await this.#verifyReviewTopic(context, command.path);
        } else if (context.channel !== 'worker') return deny('replan_worker_required');
        if (evidence.kind === 'base_movement') {
          if (!evidence.taskIds.length || evidence.from === evidence.to) return deny('base_refresh_binding_mismatch');
          for (const taskId of evidence.taskIds) {
            const task = plan.tasks.find(item => item.path.taskId === taskId);
            if (!task || task.repositoryId !== evidence.repositoryId
                || evidence.from !== ((await verifiedBase(sql, plan.path, taskId, true)) ?? task.baseRevision)) {
              return deny('base_refresh_binding_mismatch');
            }
          }
        }
        const escalated = await recordTrigger(sql, plan, evidence, head.sequence + 1);
        const material = isMaterial(evidence);
        return { ...state, ...((material || escalated) && this.#reviewNotice(command.path)), kind: 'replan',
          control: material ? { kind: 'material_replan' } : { kind: 'other' },
          admissionOpen: state.admissionOpen && !material,
          needsReconciliation: head.workflow_needs_reconciliation || material,
          reference: reference(command.commandId, evidence) };
      }
      case 'apply_replan': {
        const { live, pending, triggers, result } = await this.#replanInputs(sql, context, command, head);
        const decision = result.decision;
        let consumed = triggers;
        let replacement: PlanVersion | null = null;
        if (decision.impact === 'material') {
          if (head.recovery_readback || (head.workflow_resume_sequence ?? 0) > head.workflow_sequence) {
            return deny('workflow_recovery_required');
          }
          replacement = await this.#materialCandidate(sql, context, command.replacement, live.plan, decision, head,
            triggers, result.fenceTaskIds);
          if (!command.replacement || planDigest(replacement) !== planDigest(command.replacement)) {
            return deny('replan_report_binding_mismatch');
          }
          await checkPlanReview(sql, context, replacement, this.authority?.resolvePlanDigests ?? deny('candidate_authority_unavailable'), true);
          await requireReplanReconciliation(sql, command.path);
        } else {
          const [base] = triggers;
          if (command.replacement || !samePlan(decision.path, live.plan.path) || triggers.length !== 1
              || base?.kind !== 'base_movement' || !base.unrelated || base.to !== decision.refreshedRevision
              || canonicalDigest([...base.taskIds].sort()) !== canonicalDigest([...decision.affectedTaskIds].sort())) {
            return deny('invalid_neutral_replan');
          }
          const read = this.authority?.readReplanEvidence?.bind(this.authority) ?? deny('replan_evidence_authority_unavailable');
          if (canonicalDigest(await transactionIO(() => read(context, base.source, live.plan))) !== canonicalDigest(base)) {
            return deny('base_refresh_binding_mismatch');
          }
          for (const taskId of base.taskIds) {
            const task = live.plan.tasks.find(item => item.path.taskId === taskId);
            if (base.from !== ((await verifiedBase(sql, live.plan.path, taskId, true)) ?? task?.baseRevision)) {
              return deny('base_refresh_binding_mismatch');
            }
          }
          // One exact fresh observation subsumes older observations of the same
          // base and tasks. Disjoint repositories can be refreshed independently.
          consumed = pending.filter(trigger => trigger.kind === 'base_movement' && trigger.repositoryId === base.repositoryId
            && trigger.from === base.from && trigger.taskIds.every(taskId => base.taskIds.includes(taskId)));
        }
        const report = { ...decision, triggerDigests: consumed.map(trigger => trigger.source.digest),
          replacementDigest: replacement ? planDigest(replacement) : null };
        await sql.query(`INSERT INTO v2.replan_decisions (scope_id,goal_id,plan_id,previous_approval_id,decision_id,body)
          VALUES ($1,$2,$3,$4,$5,$6)`, [...keys, live.plan.path.planId, decision.previousApprovalId, decision.decisionId, report]);
        if (replacement) {
          // These task fences and the new epoch become visible together. The first
          // material trigger already closed admission before reconciliation.
          const affected = new Set(replacement.planning.replan?.affected ?? []);
          for (const task of live.plan.tasks.filter(task => affected.has(task.path.taskId))) {
            await sql.query(`INSERT INTO v2.task_fences (scope_id,goal_id,plan_id,task_id,decision_id)
              VALUES ($1,$2,$3,$4,$5)`, [...keys, live.plan.path.planId, task.path.taskId, decision.decisionId]);
          }
          await insertPlan(sql, replacement);
        }
        return { ...state, ...(replacement && { ...this.#reviewNotice(command.path),
          planId: replacement.path.planId, scopeEpoch: replacement.scopeEpoch, admissionOpen: false }),
          kind: 'replan', needsReconciliation: head.workflow_needs_reconciliation || Boolean(replacement),
          control: replacement ? await planControl(sql, replacement, head.sequence + 1, 'material_replan') : { kind: 'other' },
          reference: reference(decision.decisionId, report) };
      }
      case 'admit_plan': {
        if (!this.authority?.authorizeAdmission) return deny('workflow_admission_unavailable');
        const live = await this.#livePlan(sql, context, command.path, head, this.authority);
        const plan = requireLivePlan(context, live);
        if (planQuestion(plan)) return deny('goal_question_unanswered');
        await checkPlanReview(sql, context, plan, this.authority.resolvePlanDigests);
        const approval = await latestPlanDecision(sql, plan.path);
        if (!approval || approval.approvalId !== command.approvalId || approval.decision !== 'approve'
          || approval.scopeEpoch !== head.scope_epoch || !sameSubject(approval.owner, live.owner)
          || !samePlan(approval.path, plan.path) || approval.planDigest !== planDigest(plan)
          || approval.planRevision !== plan.revision || approval.effectiveConfigDigest !== live.effectiveConfigDigest
          || approval.grantSnapshotDigest !== live.grantSnapshotDigest) {
          return deny('current_owner_approval_required');
        }
        await this.#requireNoMaterialReplan(sql, plan.path);
        if (context.channel !== 'worker' || !proof || !currentOrder(head, proof)) return deny('workflow_order_required');
        // Only the service worker consumes the Owner's approval; deny here so the refusal is a known code, not a raw 42501.
        if (context.principal.role !== 'service') return deny('admission_worker_required');
        const reauthorizeAnswer = head.workflow_phase === 'executing' && !head.admission_open
          && await pendingAnswer(sql, command.path, head);
        const reauthorizeBlock = !head.admission_open && ['executing', 'verifying'].includes(head.workflow_phase ?? '')
          && head.workflow_resume_sequence != null && head.workflow_resume_sequence <= head.workflow_sequence;
        if (!reauthorizeAnswer && !reauthorizeBlock && !['awaiting_approval', 'replanning'].includes(head.workflow_phase ?? '')) {
          return deny('workflow_order_required');
        }
        if (!head.workflow_approval_requested) return deny('workflow_order_required');
        const run = await runConfirmation(sql, approval);
        const execution = await this.#reviewExecution(command.path, plan, approval);
        if ((execution !== 'eligible' && execution !== 'confirm_run')
            || ((run.required || execution === 'confirm_run') && !run.confirmed)) return deny('review_execution_blocked');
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
        if (control.kind === 'cancel' && this.authority?.authorizePreplanCancel && !prepared?.preplanCancelGuardDone
            && !await transactionIO(() => this.authority!.authorizePreplanCancel!(context, command.path, control,
              { sql, commandId: command.commandId }))) return deny('preplan_cancel_unavailable');
        if (control.kind === 'start_reasoning' && await requestGoalClosed(sql, command.path, head)) return deny('goal_terminal');
        if ((control.kind === 'start_reasoning' || control.kind === 'start_approved_reasoning')
            && await replanEscalated(sql, command.path)) return deny('replan_budget_exhausted');
        if (control.kind === 'resume_blocked') {
          if ((!head.workflow_fenced && !head.recovery_readback) || head.workflow_block?.id !== control.blockId
              || head.workflow_block.reason === 'GOAL_WORKFLOW_CANCELLED' || head.workflow_block.mode === 'restore'
              || head.workflow_block.inspectRequired || head.workflow_resume_sequence != null
              || !await workflowBlockRecorded(sql, command.path, head.workflow_block)) {
            return deny('workflow_block_mismatch');
          }
          if ((control.expectedGeneration !== undefined || head.workflow_block.reason === 'GOAL_AUTHORIZATION_EXPIRED')
              && control.expectedGeneration !== head.recovery_generation) return deny('stale_goal_recovery_generation');
          const reconcile = this.authority?.reconcileLifecycle?.bind(this.authority);
          if (!reconcile || !await transactionIO(() => reconcile(context, command.path, control, { sql, commandId: command.commandId }))) return deny('reconciliation_required');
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
            const authority = this.authority;
            if (wait.kind !== 'handoff' || !wait.recipientDigest || now >= wait.deadlineMs || !authority
                || !await bindHandoffReassignment(sql, context, command.path, head, control,
                  authority.resolvePlanDigests.bind(authority), authority.resolveHandoffReassignment?.bind(authority))) {
              return deny('invalid_handoff_reassignment');
            }
          }
          if (control.kind === 'answer') {
            if (wait.kind === 'question' && (await currentWait(sql, command.path, head)).source === 'plan') {
              return deny('owner_review_required');
            }
            if (wait.kind === 'handoff' && wait.recipientDigest
                && canonicalDigest(context.principal.subject) !== wait.recipientDigest) return deny('stale_handoff_recipient');
            if (now >= wait.deadlineMs) return deny('expired_goal_wait');
            const bindAnswer = this.authority?.bindAnswer?.bind(this.authority);
            if (!bindAnswer || !await transactionIO(() => bindAnswer(context, command.path, control))) return deny('goal_answer_unavailable');
          }
          if (control.kind === 'expire' && now < wait.deadlineMs) return deny('goal_wait_not_due');
        }
        if (control.kind === 'verify' && this.authority?.verifyLifecycleCompletion
            && (head.workflow_phase !== 'executing' || head.sequence !== head.workflow_sequence
              || !await transactionIO(() => this.authority!.verifyLifecycleCompletion!(context, command.path)))) {
          return deny('reconciliation_required');
        }
        if (control.kind === 'resume' || control.kind === 'finish_cancel' || control.kind === 'complete' || control.kind === 'abandon') {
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
          const phase = head.workflow_phase ?? 'intake';
          const currentPhase = GoalStateSchema.safeParse(phase);
          const eligible = control.kind === 'abandon' ? currentPhase.success && goalEdges[currentPhase.data].includes('abandoned')
            : phase === { resume: 'paused', finish_cancel: 'cancelling', complete: 'verifying' }[control.kind];
          const reconcile = this.authority?.reconcileLifecycle?.bind(this.authority);
          if (!eligible || head.sequence !== head.workflow_sequence
              || !reconcile || !await transactionIO(() => reconcile(context, command.path, control, { sql, commandId: command.commandId }))) return deny('reconciliation_required');
          // The trusted resolver verifies physical exit/readback and the immutable evidence ref.
          const retained = head.workflow_block?.retained;
          await sql.query(`UPDATE v2.reasoning_segments SET status='reconciled'
            WHERE scope_id=$1 AND goal_id=$2 AND status='running'
              AND ($3::bigint IS NULL OR sequence=$3) AND claim_generation IS NOT DISTINCT FROM $4::bigint`,
          [...keys, retained?.sequence ?? null, retained?.generation ?? null]);
        }
        const closesAdmission = ['stop', 'cancel', 'expire', 'stall', 'complete', 'abandon'].includes(control.kind);
        // Recover an already-paused run whose old history did not retain the admission bit.
        const resumeAdmission = control.kind === 'resume' && !head.workflow_wait && (await sql.query(`
          SELECT previous.phase, previous.approval_requested
          FROM v2.workflow_steps paused JOIN v2.workflow_steps previous
            ON (previous.scope_id,previous.goal_id,previous.sequence)=(paused.scope_id,paused.goal_id,paused.sequence-1)
          JOIN v2.outbox o ON (o.scope_id,o.goal_id,o.sequence)=(paused.scope_id,paused.goal_id,paused.sequence)
          WHERE (paused.scope_id,paused.goal_id)=($1,$2) AND paused.sequence <= $3
            AND paused.phase='paused' AND previous.phase<>'paused' AND o.workflow_control->>'kind' IN ('stop','stall')
            AND NOT EXISTS (SELECT 1 FROM v2.outbox newer WHERE (newer.scope_id,newer.goal_id)=($1,$2)
              AND newer.sequence>paused.sequence AND newer.sequence<=$3
              AND newer.workflow_control->>'kind' IN ('plan','material_replan','reject'))
          ORDER BY paused.sequence DESC LIMIT 1`, [...keys, head.workflow_sequence])).rows[0];
        return { ...state, ...(control.kind === 'reasoned' && control.wait?.kind === 'question'
          && this.#reviewNotice(command.path)),
          control: control.kind === 'resume' && resumeAdmission && resumeAdmission.phase === 'awaiting_approval' && resumeAdmission.approval_requested
            ? { ...control, kind: 'resume_admission' as const } : control,
          kind: 'goal_phase', admissionOpen: closesAdmission ? false : state.admissionOpen,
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
type DeliveryChannel = 'events' | 'reasoning-notice' | 'workflow-notice' | 'owner-review';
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
