import { z } from 'zod';
import { ApplicationFailure, patched } from '@temporalio/workflow';
import { GoalStateSchema } from '../../contracts/domain.ts';
import { digest, id, revision } from '../../contracts/scope.ts';
import { blockReasons } from './protocol.ts';
import { claimedRetryExhausted } from './claimed-planning.ts';
import type { ClaimedCritiqueReply, ClaimedPark, ClaimedPlanning, ClaimedReadbackAsk, ClaimedReadbackReply, ClaimedSealed, ClaimedStepAsk, ClaimedSynthesisRef,
  ClaimedStepReply } from './claimed-planning.ts';
import type { ClaimedActivities, ControlActivities, GoalRef, Incident, Operation, ReasoningActivities, Recovery, RecoveryActivities, Snapshot } from './protocol.ts';

export const cursorSchema = z.strictObject({ sequence: revision, token: digest.nullable() }).refine(
  cursor => (cursor.sequence === 0) === (cursor.token === null), 'invalid_cursor');
export const goalRefSchema = z.strictObject({ goal: digest, lineage: z.uuid() });
export const anchorSchema = z.strictObject({ ref: goalRefSchema, cursor: cursorSchema });
export const turnSchema = z.strictObject({ trigger: cursorSchema, generation: revision.min(1), incidentId: z.uuid() });
export const readbackSchema = z.strictObject({ sequence: revision, generation: revision.nullable() });
export const reasoningAnchorSchema = anchorSchema.extend({ trigger: cursorSchema.optional(), turn: turnSchema.optional() }).refine(
  ({ cursor, trigger, turn }) => !turn || (turn.trigger.sequence === (trigger ?? cursor).sequence
    && turn.trigger.token === (trigger ?? cursor).token), 'reasoning_trigger_mismatch');
export const waitRefSchema = z.strictObject({
  kind: z.enum(['question', 'handoff', 'approval', 'timer']), digest, epoch: revision, deadlineMs: revision, recipientDigest: digest.optional(),
});
const simpleKinds = z.enum(['create', 'approve', 'admitted', 'reject', 'other',
  'start_reasoning', 'start_approved_reasoning', 'stop', 'cancel', 'resume', 'resume_admission', 'resume_blocked', 'finish_cancel', 'critique', 'verify', 'complete', 'abandon', 'stall']);
const controlSchema = z.union([
  z.strictObject({ kind: simpleKinds }),
  z.strictObject({ kind: z.literal('reasoned'), wait: waitRefSchema.nullable() }),
  z.strictObject({ kind: z.enum(['plan', 'material_replan']), wait: waitRefSchema.optional() }),
  z.strictObject({ kind: z.literal('reassign_handoff'), digest, epoch: revision, recipientDigest: digest }),
  z.strictObject({ kind: z.enum(['answer', 'expire']), digest, epoch: revision }),
]);
export const pendingSchema = z.strictObject({ kind: z.literal('event'), sequence: revision, fingerprint: digest, control: controlSchema });
export const stepSchema = z.strictObject({ ref: goalRefSchema, before: cursorSchema, pending: pendingSchema, phase: GoalStateSchema,
  wait: waitRefSchema.nullable(), admission: z.boolean() });

export const BlockReasonSchema = z.enum(blockReasons);
export const WorkflowBlockSchema = z.strictObject({ id: z.uuid(), reason: BlockReasonSchema, generation: revision.optional(),
  mode: z.enum(['hard', 'readback', 'restore', 'cancellation']).optional(), retained: readbackSchema.optional(),
  inspectRequired: z.boolean().optional(), legacyReceipt: z.literal(true).optional() });

const operationKinds = ['poll', 'admit', 'commit', 'timer', 'reason', 'cleanup', 'inspect',
  'hold', 'record', 'lookup', 'restoreCancellation'] as const;
export const incidentSchema = WorkflowBlockSchema.required({ generation: true, mode: true }).extend({
  operation: z.enum(operationKinds), turn: turnSchema.optional(), hold: z.boolean(), notice: z.string().nullable(),
}) satisfies z.ZodType<Incident>;

const reasonOperationSchema = z.strictObject({ kind: z.literal('reason'), anchor: anchorSchema, turn: turnSchema });
const operationSchema = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.enum(['poll', 'admit']), anchor: anchorSchema }),
  z.strictObject({ kind: z.literal('commit'), step: stepSchema }),
  z.strictObject({ kind: z.literal('timer'), anchor: anchorSchema, wait: waitRefSchema }),
  reasonOperationSchema,
  z.strictObject({ kind: z.literal('cleanup'), anchor: anchorSchema, turn: turnSchema }),
  z.strictObject({ kind: z.literal('inspect'), anchor: anchorSchema, turn: turnSchema, seal: z.boolean() }),
  z.strictObject({ kind: z.enum(['hold', 'record', 'lookup']), ref: goalRefSchema, incident: incidentSchema }),
  z.strictObject({ kind: z.literal('restoreCancellation'), ref: goalRefSchema }),
]) satisfies z.ZodType<Operation>;
const budgetSchema = z.strictObject({ failures: revision, warned: z.boolean(), eligibleAt: revision, probeUsed: z.boolean() });
const failureSchema = z.strictObject({
  kind: z.enum(['transient', 'permanent', 'uncertain', 'cancelled']), reason: BlockReasonSchema,
});
const progressSchema = z.strictObject({
  generation: revision, parkGeneration: revision, turn: turnSchema.exactOptional(), incident: incidentSchema.exactOptional(),
  priorIncident: incidentSchema.exactOptional(), cancelIntent: z.boolean().exactOptional(), through: revision.exactOptional(),
  readback: turnSchema.exactOptional(), nextTurnAt: revision.exactOptional(), afterNotice: revision.exactOptional(),
  cleanup: z.strictObject({ anchor: anchorSchema, turn: turnSchema }).exactOptional(),
  inspection: z.strictObject({
    source: operationSchema.exactOptional(), reason: BlockReasonSchema, abandoned: z.boolean(),
    retry: z.strictObject({ operation: operationSchema, budget: budgetSchema }).exactOptional(),
  }).exactOptional(),
  reasonBudget: budgetSchema.exactOptional(), reasonOperation: reasonOperationSchema.exactOptional(), fenceProbeUsed: z.boolean().exactOptional(),
  afterRecording: z.strictObject({ operation: operationSchema, failure: failureSchema }).exactOptional(),
});
const recoverySchema = z.discriminatedUnion('kind', [
  progressSchema.extend({ kind: z.enum(['Active', 'CatchingUp', 'ClosingCancellation']) }),
  progressSchema.extend({ kind: z.literal('Retrying'), operation: operationSchema, budget: budgetSchema }),
  progressSchema.extend({ kind: z.enum(['InspectingTurn', 'Recording']), operation: operationSchema }),
  progressSchema.extend({
    kind: z.literal('Parked'), operation: operationSchema, failure: failureSchema,
    action: z.enum(['redrive', 'disposition', 'joint_restore']), probeAt: revision.exactOptional(), redriven: z.boolean().exactOptional(),
  }),
]).refine(recovery => recovery.kind !== 'Parked' || recovery.action !== 'redrive' || recovery.incident !== undefined,
  { path: ['incident'], message: 'missing_redrive_incident' }) satisfies z.ZodType<Recovery>;

function operationRef(operation: Operation): GoalRef {
  if ('anchor' in operation) return operation.anchor.ref;
  if ('step' in operation) return operation.step.ref;
  return operation.ref;
}

function recoveryMatchesSnapshot({ goal, lineage, recovery }: Snapshot): boolean {
  if (!recovery) return true;
  const operations = [
    'operation' in recovery ? recovery.operation : undefined,
    recovery.inspection?.source,
    recovery.inspection?.retry?.operation,
    recovery.reasonOperation,
    recovery.afterRecording?.operation,
  ];
  const refs = [recovery.cleanup?.anchor.ref, ...operations.map(operation => operation && operationRef(operation))];
  return refs.every(ref => !ref || (ref.goal === goal && ref.lineage === lineage));
}

// TGP-P1b slice 4 (claimed-planning.ts): the claimed planning attempt's state carried in the snapshot, and the worker's
// critique activity reply (status, IDs and digests only: a review or receipt field is rejected).
const claimedCode = z.string().regex(/^[a-z][a-z0-9_]{0,127}$/u);
const claimedSlot = z.string().min(1).max(64);
const claimedSlotPark = { code: claimedCode, slot: claimedSlot, requestDigest: digest };
const claimedSlotless = z.enum(['handoff', 'schedule', 'review', 'publish']);
export const claimedParkSchema = z.discriminatedUnion('stage', [
  z.strictObject({ stage: claimedSlotless, code: claimedCode }),
  z.strictObject({ stage: z.enum(['critic', 'verdict']), ...claimedSlotPark }),
]) satisfies z.ZodType<ClaimedPark>;
export const claimedCritiqueReplySchema = z.union([
  z.strictObject({ kind: z.literal('reviewed') }),
  z.strictObject({ kind: z.literal('parked'), stage: claimedSlotless, code: claimedCode }),
  z.strictObject({ kind: z.literal('parked'), stage: z.enum(['critic', 'verdict']), ...claimedSlotPark }),
  z.strictObject({ kind: z.literal('invalid_input'), code: claimedCode }),
]) satisfies z.ZodType<ClaimedCritiqueReply>;
// I6c-3 step 1: the trusted readback's ask and reply (resolved names the slot it attested; nothing else is carried).
export const claimedReadbackAskSchema = z.strictObject({ attemptId: id, slot: claimedSlot, requestDigest: digest }) satisfies z.ZodType<ClaimedReadbackAsk>;
export const claimedReadbackReplySchema = z.union([
  z.strictObject({ kind: z.literal('resolved'), slot: claimedSlot, requestDigest: digest }),
  z.strictObject({ kind: z.literal('parked'), stage: z.enum(['critic', 'verdict']), ...claimedSlotPark }),
  z.strictObject({ kind: z.literal('invalid_input'), code: claimedCode }),
]) satisfies z.ZodType<ClaimedReadbackReply>;
// I6c-3 step 2: the seal activity's record (claimed-planning.ts ClaimedSealed).
export const claimedSealedSchema = z.strictObject({
  claim: z.strictObject({ attemptId: id, planId: id, grantId: id, grantSetDigest: digest }),
  candidateDigest: digest, candidateRevision: revision.min(1), requestDigests: z.array(digest).min(1).max(8),
  publish: z.strictObject({ commandId: id, requestHash: digest, expectedRevision: revision }),
}) satisfies z.ZodType<ClaimedSealed>;
// I6c-3 step 3: the attempt's step state (claimed-planning.ts ClaimedPlanning), and the claimed step activity's ask and
// reply. Older snapshots carry `{ attemptId, park }` only.
const claimedPublicationFields = { commandId: id, eventId: id, receiptDigest: digest };
// I6c-3 step 4: the uncertain synthesis invocation's identity, the lease check and the step's retry budget.
export const claimedSynthesisRefSchema = z.strictObject({ attemptId: id, planId: id, grantId: id, grantSetDigest: digest, turnId: id,
  invocationId: id }) satisfies z.ZodType<ClaimedSynthesisRef>;
const claimedRetrySchema = z.strictObject({ ask: z.string().min(1).max(1024), failures: z.int().min(1).max(4),
  eligibleAt: z.int().nonnegative(), exhausted: z.literal(true).exactOptional(), incident: z.literal(claimedRetryExhausted).exactOptional() })
  .refine(retry => !retry.incident || (retry.exhausted && retry.failures === 4), 'invalid_claimed_retry_incident');
export const claimedPlanningSchema = z.strictObject({ attemptId: id.nullable(), park: claimedParkSchema.nullable(),
  create: cursorSchema.exactOptional(), sealed: claimedSealedSchema.exactOptional(), reviewed: z.literal(true).exactOptional(),
  published: z.strictObject(claimedPublicationFields).exactOptional(), ended: z.strictObject({ code: claimedCode }).exactOptional(),
  synthesis: claimedSynthesisRefSchema.exactOptional(), checkAt: z.int().nonnegative().exactOptional(), retry: claimedRetrySchema.transform(() => undefined).exactOptional(),
}) satisfies z.ZodType<ClaimedPlanning>;
const claimedCreate = cursorSchema.refine(cursor => cursor.token !== null, 'claimed_create_token_required');
export const claimedStepAskSchema = z.union([
  z.strictObject({ kind: z.enum(['synthesize', 'seal']), create: claimedCreate }),
  z.strictObject({ kind: z.enum(['critique', 'publish']), create: claimedCreate, sealed: claimedSealedSchema }),
  z.strictObject({ kind: z.literal('readback'), create: claimedCreate, sealed: claimedSealedSchema, ask: claimedReadbackAskSchema }),
  z.strictObject({ kind: z.literal('synthesis_readback'), create: claimedCreate, synthesis: claimedSynthesisRefSchema }),
]) satisfies z.ZodType<ClaimedStepAsk>;
export const claimedStepReplySchema = z.union([
  z.strictObject({ kind: z.literal('synthesized'), attemptId: id }),
  z.strictObject({ kind: z.literal('sealed'), sealed: claimedSealedSchema }),
  z.strictObject({ kind: z.literal('reviewed') }),
  z.strictObject({ kind: z.literal('resolved'), slot: claimedSlot, requestDigest: digest }),
  z.strictObject({ kind: z.literal('published'), ...claimedPublicationFields }),
  z.strictObject({ kind: z.literal('parked'), stage: claimedSlotless, code: claimedCode }),
  z.strictObject({ kind: z.literal('parked'), stage: z.enum(['critic', 'verdict']), ...claimedSlotPark }),
  z.strictObject({ kind: z.literal('invalid_input'), code: claimedCode }),
  // A live lease answers when to check again: within the 180 s synthesis lease.
  z.strictObject({ kind: z.literal('unsettled'), state: z.literal('in_progress'), retryAfterMs: z.int().min(1).max(180_000),
    synthesis: claimedSynthesisRefSchema }),
  z.strictObject({ kind: z.literal('unsettled'), state: z.literal('reconciliation'), synthesis: claimedSynthesisRefSchema }),
]) satisfies z.ZodType<ClaimedStepReply>;

const reasoningQueueSchema = z.string().min(1);
// Older runs omit the recovery driver state and newer bookkeeping fields.
export const snapshotSchema = z.strictObject({
  goal: digest, reasoningQueue: reasoningQueueSchema, lineage: z.uuid().nullable(),
  cursor: cursorSchema, phase: GoalStateSchema, wait: waitRefSchema.nullable(),
  admission: z.boolean(), reasoning: z.boolean(), approvedReasoning: z.boolean().exactOptional(),
  reauthorizeAnswer: z.boolean().exactOptional(), reasoningTrigger: cursorSchema.nullable().exactOptional(),
  pausedFrom: GoalStateSchema.nullable(), pausedAdmission: z.boolean().exactOptional(), fence: z.boolean(), blocked: WorkflowBlockSchema.nullable().exactOptional(),
  blockRecorded: z.boolean().exactOptional(), blockRetryAt: revision.nullable().exactOptional(),
  blockWriteFailure: BlockReasonSchema.exactOptional(), recoveryThrough: revision.exactOptional(),
  reasoningRetry: z.strictObject({ failures: revision, retryAt: revision, reason: BlockReasonSchema.exactOptional() }).exactOptional(),
  reconciliationPending: z.boolean().exactOptional(), stallPending: z.boolean().exactOptional(), recovery: recoverySchema.exactOptional(),
  claimedPlanning: claimedPlanningSchema.exactOptional(), planning: z.literal('claimed').exactOptional(),
  pending: pendingSchema.nullable(), wake: revision,
}).refine(recoveryMatchesSnapshot, { path: ['recovery'], message: 'invalid_recovery_goal_ref' }) satisfies z.ZodType<Snapshot>;

export const goalStartSchema = z.object({
  goal: digest, reasoningQueue: reasoningQueueSchema, cancelling: z.boolean().optional(),
  // I6c-3 step 3: set only by the production Telegram lane's relay (GoalIngress planning option); pinned in the snapshot.
  planning: z.literal('claimed').optional(),
  // Validate without rewriting the serialized state carried into replay and continue-as-new.
  continuation: z.custom<Snapshot>(value => snapshotSchema.safeParse(value).success, 'invalid_goal_snapshot').optional(),
}).refine(({ goal, reasoningQueue, continuation }) =>
  !continuation || (continuation.goal === goal && continuation.reasoningQueue === reasoningQueue),
'invalid_goal_continuation_binding');

type Activities = ControlActivities & ReasoningActivities & RecoveryActivities & ClaimedActivities;
type Reply<K extends keyof Activities> = Awaited<ReturnType<Activities[K]>>;
const blockedReply = z.enum(['ok', 'blocked']);
const fencedReply = z.strictObject({ kind: z.literal('fenced') });
const voidReply = z.undefined();
const orderedProgress = z.strictObject({ kind: z.enum(['applied', 'advanced']), sequence: revision });
const dispositionRequired = z.strictObject({ kind: z.literal('disposition_required') });
const integrityFailure = z.strictObject({ kind: z.literal('integrity_failure') });
const replySchemas: { [K in keyof Activities]: z.ZodType<Reply<K>> } = {
  poll: z.union([pendingSchema, z.strictObject({ kind: z.literal('idle') }), fencedReply]),
  commit: z.union([z.strictObject({ kind: z.literal('ok'), cursor: cursorSchema }), fencedReply]),
  admit: blockedReply,
  timer: blockedReply,
  stall: voidReply,
  pauseForReconciliation: blockedReply,
  readReasoningClaim: z.enum(['running', 'finished', 'unclaimed']),
  block: z.enum(['recorded', 'fenced']),
  resumeBlocked: revision.nullable(),
  restoreCancellation: voidReply,
  cancelWaiter: voidReply,
  reason: z.enum(['complete', 'superseded', 'queued']),
  recoveryAdmit: z.union([
    orderedProgress,
    z.strictObject({ kind: z.literal('awaiting_authorization') }),
    z.strictObject({ kind: z.literal('authorization_expired') }),
    dispositionRequired.extend({
      reason: z.enum(['GOAL_ADMISSION_RECONCILIATION_REQUIRED', 'GOAL_PLAN_REVIEW_REQUIRED', 'GOAL_AUTHORITY_REVOKED']).exactOptional(),
    }),
    integrityFailure,
  ]),
  recoveryTimer: z.union([
    orderedProgress, z.strictObject({ kind: z.literal('not_due'), eligibleAt: revision }), dispositionRequired, integrityFailure,
  ]),
  inspectTurn: z.union([
    z.strictObject({ kind: z.literal('unclaimed') }),
    z.strictObject({ kind: z.literal('completed'), sequence: revision }),
    z.strictObject({ kind: z.literal('readback'), retained: readbackSchema.exactOptional() }),
  ]),
  holdRecovery: z.union([z.enum(['held', 'stale', 'conflict']),
    z.strictObject({ kind: z.literal('advanced'), sequence: revision })]),
  recordRecovery: z.union([
    z.strictObject({ kind: z.literal('recorded'), eventId: id, sequence: revision }),
    z.strictObject({ kind: z.literal('conflict') }),
  ]),
  lookupRecovery: z.union([revision.nullable(), z.literal('conflict')]),
  cleanupRecovery: voidReply,
  runRecoveryTurn: z.enum(['complete', 'superseded', 'queued', 'deferred']),
  claimedPlanningStep: claimedStepReplySchema,
};

function checkedReply<T>(schema: z.ZodType<T>, reply: Promise<T>): Promise<T> {
  // Preserve the original promise on unmarked replay to keep concurrent activity ordering.
  if (!patched('v2-goal-activity-reply-validation')) return reply;
  return reply.then(value => {
    const parsed = schema.safeParse(value);
    if (!parsed.success) throw ApplicationFailure.nonRetryable('Invalid Goal activity reply', 'GOAL_SCHEMA_MISMATCH');
    return parsed.data;
  });
}

export function validateActivityReply<K extends Exclude<keyof Activities, 'commit'>>(activity: K, reply: Promise<Reply<K>>): Promise<Reply<K>> {
  return checkedReply(replySchemas[activity], reply);
}

export function validateCommitReply(reply: Promise<Reply<'commit'>>, pendingSequence: number): Promise<Reply<'commit'>> {
  return checkedReply(replySchemas.commit.refine(result => result.kind === 'fenced' || result.cursor.sequence === pendingSequence), reply);
}
