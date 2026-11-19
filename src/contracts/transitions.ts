import { z } from 'zod';
import {
  ActionStateSchema, ApprovalSchema, CritiqueSchema, ExecutionStateSchema, FindingSchema, FindingStateSchema,
  GoalStateSchema, HandoffSchema, HandoffStateSchema, LeaseStateSchema, ReplanDecisionSchema, TaskStateSchema,
} from './domain.ts';
import type { Finding, Handoff, ReplanDecision } from './domain.ts';
import { PlanAuthoritySchema, requireLivePlan } from './admission.ts';
import { canonicalDigest, planDigest } from './digests.ts';
import { CapabilitySchema, GrantRefSchema } from './expansion.ts';
import { GrantAuthoritySchema, requireGrant } from './identity.ts';
import type { TenantContext } from './identity.ts';
import { deny, EvidenceRefSchema, id, ModelIdentitySchema, revision, samePlan, sameSubject, SubjectSchema, version } from './scope.ts';

function rules<T extends string>(schema: z.ZodType<T>, edges: Record<T, readonly T[]>) {
  return (current: unknown, next: unknown): T => {
    const from = schema.parse(current);
    const to = schema.parse(next);
    return edges[from].includes(to) ? to : deny('invalid_transition');
  };
}

export const transitionGoal = rules(GoalStateSchema, {
  intake: ['reasoning', 'cancelling'], reasoning: ['waiting_input', 'planning', 'paused', 'cancelling'],
  waiting_input: ['reasoning', 'replanning', 'paused', 'cancelling'],
  planning: ['critiquing', 'waiting_input', 'paused', 'cancelling'],
  critiquing: ['planning', 'awaiting_approval', 'waiting_input', 'paused', 'cancelling'],
  awaiting_approval: ['executing', 'replanning', 'waiting_input', 'paused', 'cancelling'],
  executing: ['verifying', 'waiting_input', 'replanning', 'paused', 'cancelling', 'abandoned'],
  verifying: ['executing', 'completed', 'replanning', 'waiting_input', 'paused', 'cancelling', 'abandoned'],
  replanning: ['reasoning', 'critiquing', 'executing', 'waiting_input', 'paused', 'cancelling'],
  paused: ['reasoning', 'waiting_input', 'planning', 'critiquing', 'awaiting_approval', 'executing', 'verifying', 'replanning', 'cancelling', 'abandoned'],
  cancelling: ['cancelled', 'abandoned'], cancelled: [], completed: [], abandoned: [],
});
export const transitionTask = rules(TaskStateSchema, {
  pending: ['ready', 'fenced', 'cancelled'], ready: ['running', 'fenced', 'cancelled'],
  running: ['verifying', 'failed', 'fenced', 'cancelled'], verifying: ['succeeded', 'failed', 'fenced', 'cancelled'],
  failed: ['ready', 'fenced', 'cancelled'], fenced: ['ready', 'cancelled'], succeeded: [], cancelled: [],
});
const executionEdge = rules(ExecutionStateSchema, {
  queued: ['running', 'cancelled'], running: ['verifying', 'failed', 'stopping', 'unconfirmed'],
  verifying: ['succeeded', 'failed', 'stopping', 'unconfirmed'],
  stopping: ['failed', 'cancelled', 'unconfirmed'], unconfirmed: ['failed', 'cancelled'],
  succeeded: [], failed: [], cancelled: [],
});
const handoffEdge = rules(HandoffStateSchema, {
  pending: ['accepted', 'expired', 'cancelled'], accepted: ['answered', 'expired', 'cancelled'],
  answered: [], expired: [], cancelled: [],
});
const findingEdge = rules(FindingStateSchema, {
  open: ['awaiting_owner', 'fixing', 'recorded'], awaiting_owner: ['fixing', 'debt_pending'],
  fixing: ['verifying'], verifying: ['fixing', 'resolved'], debt_pending: ['debt_confirmed'],
  resolved: [], debt_confirmed: [], recorded: [],
});
const actionEdge = rules(ActionStateSchema, {
  recorded: ['dispatched'], dispatched: ['confirmed', 'unknown'],
  unknown: ['confirmed', 'absent', 'quarantined'], quarantined: ['confirmed', 'absent'],
  absent: ['dispatched'], confirmed: [],
});
const leaseEdge = rules(LeaseStateSchema, {
  held: ['stop_unconfirmed', 'released'], stop_unconfirmed: ['released'], released: [],
});

export const RemoteObservationSchema = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('single_match'), receipt: EvidenceRefSchema }),
  z.strictObject({ kind: z.literal('proven_absence'), receipt: EvidenceRefSchema }),
  z.strictObject({ kind: z.literal('ambiguous') }),
  z.strictObject({ kind: z.literal('response_lost') }),
  z.strictObject({ kind: z.literal('dispatch') }),
]);
export function transitionAction(current: unknown, observation: unknown): z.infer<typeof ActionStateSchema> {
  const disposition = RemoteObservationSchema.parse(observation);
  const next = {
    single_match: 'confirmed', proven_absence: 'absent', ambiguous: 'quarantined',
    response_lost: 'unknown', dispatch: 'dispatched',
  } as const;
  return actionEdge(current, next[disposition.kind]);
}

export function transitionExecution(current: unknown, next: unknown, exitReceipt?: unknown): z.infer<typeof ExecutionStateSchema> {
  const state = executionEdge(current, next);
  if (state === 'succeeded' || state === 'failed' || (state === 'cancelled' && current !== 'queued')) {
    EvidenceRefSchema.parse(exitReceipt);
  }
  return state;
}

export function transitionLease(current: unknown, next: unknown, stopReceipt?: unknown): z.infer<typeof LeaseStateSchema> {
  const state = leaseEdge(current, next);
  if (state === 'released') EvidenceRefSchema.parse(stopReceipt);
  return state;
}

export const HandoffAuthoritySchema = z.strictObject({
  version, live: PlanAuthoritySchema, grants: GrantAuthoritySchema,
  capability: CapabilitySchema,
  handoff: HandoffSchema,
});
export function receiveHandoff(
  context: TenantContext, authorityInput: unknown, expectedEpoch: unknown, next: 'accepted' | 'answered',
): Handoff {
  const { live, grants, capability, handoff } = HandoffAuthoritySchema.parse(authorityInput);
  const now = Date.parse(grants.now);
  requireLivePlan(context, live);
  if (!samePlan(handoff.path, live.plan.path) || !live.plan.tasks.some(task => task.path.taskId === handoff.path.taskId)
      || handoff.planDigest !== planDigest(live.plan) || handoff.scopeEpoch !== live.scopeEpoch
      || handoff.epoch !== revision.parse(expectedEpoch) || !sameSubject(context.principal.subject, handoff.recipient)
      || capability.action !== 'receive_handoff'
      || capability.resource.kind !== 'task' || capability.resource.resourceId !== handoff.path.taskId
      || now >= Date.parse(handoff.deadline)) return deny('stale_handoff');
  requireGrant(context, handoff.path.scope, live.membershipEpoch, grants, handoff.grant, capability);
  return { ...handoff, state: handoffEdge(handoff.state, next) };
}

const ReassignmentSchema = z.strictObject({
  version, expectedEpoch: revision, recipient: SubjectSchema, grant: GrantRefSchema, authorization: GrantRefSchema,
});
export function reassignHandoff(context: TenantContext, recipientContext: TenantContext, input: unknown, authority: unknown): Handoff {
  const { live, grants, capability, handoff } = HandoffAuthoritySchema.parse(authority);
  requireLivePlan(context, live);
  const change = ReassignmentSchema.parse(input);
  if (!samePlan(handoff.path, live.plan.path) || !live.plan.tasks.some(task => task.path.taskId === handoff.path.taskId)
      || handoff.planDigest !== planDigest(live.plan) || handoff.scopeEpoch !== live.scopeEpoch
      || handoff.epoch !== change.expectedEpoch || !sameSubject(recipientContext.principal.subject, change.recipient)
      || !['pending', 'accepted'].includes(handoff.state) || Date.parse(grants.now) >= Date.parse(handoff.deadline)
      || capability.action !== 'reassign_handoff' || capability.resource.kind !== 'task'
      || capability.resource.resourceId !== handoff.path.taskId) return deny('invalid_handoff_reassignment');
  requireGrant(context, handoff.path.scope, live.membershipEpoch, grants, change.authorization, capability);
  requireGrant(recipientContext, handoff.path.scope, live.membershipEpoch, grants, change.grant,
    { ...capability, action: 'receive_handoff' });
  return HandoffSchema.parse({ ...handoff, recipient: change.recipient, grant: change.grant, epoch: handoff.epoch + 1, state: 'pending' });
}

export function endHandoff(current: unknown, outcome: 'expired' | 'cancelled', now: unknown): Handoff {
  const handoff = HandoffSchema.parse(current);
  if (outcome === 'expired' && Date.parse(HandoffSchema.shape.deadline.parse(now)) < Date.parse(handoff.deadline)) {
    return deny('handoff_deadline_pending');
  }
  return { ...handoff, state: handoffEdge(handoff.state, outcome) };
}

export function validateCritique(
  context: TenantContext, input: unknown, liveInput: unknown, authorServedInput: unknown, reviewerServedInput: unknown,
  evidenceInput: unknown,
): z.infer<typeof CritiqueSchema> {
  const live = PlanAuthoritySchema.parse(liveInput);
  const plan = requireLivePlan(context, live);
  const authorServed = ModelIdentitySchema.parse(authorServedInput);
  const reviewerServed = ModelIdentitySchema.parse(reviewerServedInput);
  const critique = CritiqueSchema.parse(input);
  const allowed = new Set(z.array(EvidenceRefSchema).max(512).parse(evidenceInput).map(canonicalDigest));
  if (authorServed.family === reviewerServed.family || !sameSubject(critique.reviewer, context.principal.subject)
      || canonicalDigest(reviewerServed) !== canonicalDigest(critique.servedModel)
      || ![authorServed, reviewerServed].every(served =>
        plan.pinnedModels.some(pinned => canonicalDigest(pinned) === canonicalDigest(served)))
      || !samePlan(critique.path, plan.path) || critique.planDigest !== planDigest(plan)
      || new Set(critique.disciplines).size !== critique.disciplines.length
      || new Set(critique.findings.map(f => f.findingId)).size !== critique.findings.length
      || critique.findings.some(f => !samePlan(f.path, plan.path) || f.planDigest !== critique.planDigest
        || !sameSubject(f.objector, critique.reviewer) || canonicalDigest(f.servedModel) !== canonicalDigest(reviewerServed)
        || f.state !== 'open' || !critique.disciplines.includes(f.discipline)
        || !f.evidence.every(ref => allowed.has(canonicalDigest(ref))) || f.previousFindingRevision !== null
        || (f.taskId !== null && !plan.tasks.some(task => task.path.taskId === f.taskId)))) return deny('invalid_or_dependent_critique');
  return critique;
}

export function independentCritiqueFamilies(author: z.infer<typeof ModelIdentitySchema>, validated: readonly z.infer<typeof CritiqueSchema>[]): string[] {
  return [...new Set(validated.map(critique => critique.servedModel.family).filter(family => family !== author.family))];
}

const FindingVerificationSchema = z.strictObject({
  version, findingId: id, planDigest: FindingSchema.shape.planDigest, exactRevision: id,
  verifiedBy: FindingSchema.shape.objector, result: z.enum(['pass', 'fail']), evidence: EvidenceRefSchema,
});

export function transitionFinding(
  context: TenantContext, input: unknown, next: unknown, liveInput: unknown, exactRevisionInput: unknown,
  verificationInput?: unknown,
): Finding {
  const live = PlanAuthoritySchema.parse(liveInput);
  const finding = FindingSchema.parse(input);
  const state = findingEdge(finding.state, next);
  requireLivePlan(context, live);
  if (!samePlan(finding.path, live.plan.path) || finding.planDigest !== planDigest(live.plan)) return deny('stale_finding');
  if ((finding.severity === 'P3' && state !== 'recorded') || (finding.severity !== 'P3' && state === 'recorded')
      || (finding.severity === 'P2' && finding.state === 'open' && state !== 'awaiting_owner')
      || (finding.severity !== 'P2' && ['awaiting_owner', 'debt_pending', 'debt_confirmed'].includes(state))) {
    return deny('invalid_severity_disposition');
  }
  if (finding.state === 'awaiting_owner'
      && (context.principal.role !== 'owner' || !sameSubject(context.principal.subject, live.owner))) return deny('current_owner_required');
  if (state === 'debt_confirmed') {
    return { ...finding, state, resolution: { kind: 'debt', receipt: EvidenceRefSchema.parse(verificationInput) } };
  }
  if (state !== 'resolved') return { ...finding, state };

  const verification = FindingVerificationSchema.parse(verificationInput);
  const exactRevision = id.parse(exactRevisionInput);
  if (!sameSubject(finding.objector, context.principal.subject) || !sameSubject(finding.objector, verification.verifiedBy)
      || verification.result !== 'pass' || verification.findingId !== finding.findingId
      || verification.planDigest !== finding.planDigest || verification.exactRevision !== exactRevision) {
    return deny('objector_verification_required');
  }
  return { ...finding, state, resolution: { kind: 'verified', exactRevision, receipt: verification.evidence } };
}

export const ReplanAuthoritySchema = z.strictObject({
  version, live: PlanAuthoritySchema, priorApproval: ApprovalSchema,
  findings: z.array(FindingSchema), provenEquivalent: z.array(id), trustedDecision: ReplanDecisionSchema,
  grants: GrantAuthoritySchema, authorization: z.strictObject({ grant: GrantRefSchema, capability: CapabilitySchema }),
});
export function applyReplan(context: TenantContext, input: unknown, authorityInput: unknown): {
  decision: ReplanDecision;
  fenceTaskIds: readonly string[];
  recheckTaskIds: readonly string[];
  retainedApproval: z.infer<typeof ApprovalSchema>;
  retainedFindings: readonly Finding[];
  replacementApprovalRequired: boolean;
} {
  const authority = ReplanAuthoritySchema.parse(authorityInput);
  const { live, priorApproval, findings } = authority;
  const decision = ReplanDecisionSchema.parse(input);
  const plan = live.plan;
  const { grant, capability } = authority.authorization;
  requireGrant(context, plan.path.scope, live.membershipEpoch, authority.grants, grant, capability);
  if (capability.action !== 'apply_replan' || capability.resource.kind !== 'plan'
      || capability.resource.resourceId !== plan.path.planId) return deny('replan_capability_required');
  const taskIds = new Set(plan.tasks.map(task => task.path.taskId));
  if (!samePlan(decision.path, plan.path) || decision.beforeDigest !== planDigest(plan)
      || decision.scopeEpoch !== live.scopeEpoch || decision.expectedRevision !== live.revision
      || canonicalDigest(decision) !== canonicalDigest(authority.trustedDecision)
      || !samePlan(priorApproval.path, plan.path) || priorApproval.approvalId !== decision.previousApprovalId
      || priorApproval.planDigest !== decision.beforeDigest || priorApproval.decision !== 'approve' || priorApproval.taskId !== null
      || new Set(decision.findingIds).size !== decision.findingIds.length || decision.findingIds.length !== findings.length
      || findings.some(f => !samePlan(f.path, plan.path) || !decision.findingIds.includes(f.findingId))
      || decision.affectedTaskIds.some(task => !taskIds.has(task))) return deny('replan_binding_mismatch');
  const material = decision.impact === 'material';
  if (!material) requireLivePlan(context, live);
  if (material && decision.replacementPlanId === plan.path.planId) return deny('immutable_plan_replacement_required');
  const affected = new Set(decision.affectedTaskIds);
  if (material) {
    const equivalent = new Set(authority.provenEquivalent);
    for (const taskId of taskIds) if (!equivalent.has(taskId)) affected.add(taskId);
    let priorSize: number;
    do {
      priorSize = affected.size;
      for (const task of plan.tasks) {
        if (task.dependencies.some(dep => affected.has(dep))) affected.add(task.path.taskId);
      }
    } while (affected.size !== priorSize);
  }
  return {
    decision, fenceTaskIds: material ? [...affected] : [],
    recheckTaskIds: material ? [] : [...affected],
    retainedApproval: priorApproval, retainedFindings: findings, replacementApprovalRequired: material,
  };
}
