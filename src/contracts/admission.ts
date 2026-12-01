import { z } from 'zod';
import {
  ActionIntentSchema, AgentExecutionSchema, ApprovalSchema, CallbackSchema, LeaseSchema, PlanVersionSchema,
  ReasoningOutputSchema, RiskSchema,
} from './domain.ts';
import type { ActionIntent, Approval, Callback, PlanVersion, ReasoningOutput } from './domain.ts';
import { canonicalDigest, planDigest } from './digests.ts';
import { CapabilitySchema, GrantRefSchema, matchesApprovalResource, ToolManifestSchema } from './expansion.ts';
import { checkApprovalGrant, GrantAuthoritySchema, requireContext, requireGrant, sameCapability, sameGrant } from './identity.ts';
import type { TenantContext } from './identity.ts';
import { requireToolEntitlement } from './tool-entitlement.ts';
import { deny, digest, EvidenceRefSchema, ExecutionIsolationSchema, id, revision, samePlan, sameRun, sameScope, sameSubject,
  SubjectSchema, timestamp, version } from './scope.ts';

export const PlanDigestsSchema = z.strictObject({
  effectiveConfigDigest: digest, grantSnapshotDigest: digest, budgetPolicyDigest: digest,
});
export type PlanDigests = z.infer<typeof PlanDigestsSchema>;
export const PlanAuthoritySchema = PlanDigestsSchema.extend({
  version, plan: PlanVersionSchema, owner: SubjectSchema, membershipEpoch: revision, scopeEpoch: revision, revision,
});
export type PlanAuthority = z.infer<typeof PlanAuthoritySchema>;

export function requireLivePlan(context: TenantContext, live: PlanAuthority): PlanVersion {
  const plan = live.plan;
  requireContext(context, plan.path.scope, live.membershipEpoch);
  if (plan.scopeEpoch !== live.scopeEpoch || plan.effectiveConfigDigest !== live.effectiveConfigDigest
      || plan.grantSnapshotDigest !== live.grantSnapshotDigest || plan.budgetPolicyDigest !== live.budgetPolicyDigest) {
    return deny('stale_plan_binding');
  }
  return plan;
}

export function requireCallback(
  context: TenantContext, input: unknown, expectedInput: unknown, liveInput: unknown, now: unknown,
): Callback {
  const live = PlanAuthoritySchema.parse(liveInput);
  const plan = requireLivePlan(context, live);
  const callback = CallbackSchema.parse(input);
  const expected = CallbackSchema.parse(expectedInput);
  if (!samePlan(callback.path, plan.path)
      || !sameSubject(context.principal.subject, callback.subject)
      || callback.sessionId !== context.sessionId || Date.parse(callback.expiresAt) <= Date.parse(timestamp.parse(now))
      || callback.scopeEpoch !== live.scopeEpoch || callback.expectedRevision !== live.revision
      || callback.planDigest !== planDigest(plan)
      || (callback.taskId !== null && !plan.tasks.some(task => task.path.taskId === callback.taskId))
      || canonicalDigest(callback) !== canonicalDigest(expected)) return deny('callback_binding_mismatch');
  return callback;
}

export const DecisionAuthoritySchema = z.strictObject({
  version, live: PlanAuthoritySchema, expected: CallbackSchema, grants: GrantAuthoritySchema,
  authorization: z.strictObject({ capability: CapabilitySchema, grant: GrantRefSchema }),
  approvalId: id, commandId: id,
});
export type DecisionAuthority = z.infer<typeof DecisionAuthoritySchema>;

export function recordOwnerDecision(context: TenantContext, input: unknown, authorityInput: unknown): Approval {
  const authority = DecisionAuthoritySchema.parse(authorityInput);
  const { live, authorization } = authority;
  const callback = requireCallback(context, input, authority.expected, live, authority.grants.now);
  const decision = ApprovalSchema.shape.decision.parse(callback.action);
  const { capability, grant } = authorization;
  if (context.channel === 'worker' || context.principal.role !== 'owner' || !sameSubject(context.principal.subject, live.owner)
      || callback.executionRunId !== null || capability.action !== decision
      || capability.capabilityId !== live.plan.approvalCapabilityId
      || !matchesApprovalResource(capability.resource, callback.path, callback.taskId)) return deny('current_owner_required');
  requireGrant(context, callback.path.scope, live.membershipEpoch, authority.grants, grant, capability);
  return ApprovalSchema.parse({
    version: 1, canonicalizationVersion: live.plan.canonicalizationVersion, path: callback.path,
    approvalId: authority.approvalId, commandId: authority.commandId, decidedAt: authority.grants.now,
    taskId: callback.taskId, authorization: grant,
    owner: context.principal.subject, decision, planDigest: callback.planDigest, planRevision: live.plan.revision,
    scopeEpoch: live.scopeEpoch, effectiveConfigDigest: live.effectiveConfigDigest,
    grantSnapshotDigest: live.grantSnapshotDigest,
  });
}

export const EffectAuthoritySchema = z.strictObject({
  version, live: PlanAuthoritySchema, grants: GrantAuthoritySchema, approval: ApprovalSchema.nullable(),
  taskApproval: ApprovalSchema.nullable(), currentRisk: RiskSchema,
  admissionOpen: z.boolean(), budgetReserved: z.boolean(), execution: AgentExecutionSchema, lease: LeaseSchema,
  isolation: ExecutionIsolationSchema, currentRepositoryRevision: id, registeredTool: ToolManifestSchema.nullable(),
  recordedIntent: ActionIntentSchema,
});
export type EffectAuthority = z.infer<typeof EffectAuthoritySchema>;

function requireApproval(
  context: TenantContext, authority: EffectAuthority, approval: Approval | null, taskId: string | null, approvedDigest: string,
): void {
  const { live, grants } = authority;
  const plan = live.plan;
  if (!approval || approval.decision !== 'approve' || approval.taskId !== taskId
      || !sameSubject(approval.owner, live.owner) || !samePlan(approval.path, plan.path)
      || approval.planDigest !== approvedDigest || approval.planRevision !== plan.revision
      || approval.scopeEpoch !== live.scopeEpoch || approval.effectiveConfigDigest !== plan.effectiveConfigDigest
      || approval.grantSnapshotDigest !== plan.grantSnapshotDigest
      || Date.parse(approval.decidedAt) > Date.parse(grants.now)) return deny('current_owner_approval_required');
  checkApprovalGrant(context, plan.path, live.membershipEpoch, grants, approval.authorization,
    live.owner, plan.approvalCapabilityId, taskId);
}

export function requireEffect(context: TenantContext, input: unknown, actualArguments: unknown, authorityInput: unknown,
  prePlanReadOnly = false, verifiedBaseRevision?: string): ActionIntent {
  const authority = EffectAuthoritySchema.parse(authorityInput);
  const intent = ActionIntentSchema.parse(input);
  const { live, approval, execution, lease, registeredTool, isolation } = authority;
  const plan = requireLivePlan(context, live);
  if (!samePlan(intent.path, plan.path) || !sameSubject(intent.subject, context.principal.subject)
      || intent.scopeEpoch !== live.scopeEpoch || intent.expectedRevision !== live.revision
      || intent.planDigest !== planDigest(plan) || (intent.state !== 'recorded' && intent.state !== 'absent')
      || (intent.state === 'absent' && !intent.remoteObservation)
      || canonicalDigest(intent) !== canonicalDigest(authority.recordedIntent)) {
    return deny('intent_binding_mismatch');
  }
  if ((!authority.admissionOpen && !prePlanReadOnly) || !authority.budgetReserved) return deny('current_owner_approval_required');
  if (!prePlanReadOnly) requireApproval(context, authority, approval, null, intent.planDigest);
  const task = plan.tasks.find(task => task.path.taskId === intent.path.taskId);
  const requested = intent.approvedAction;
  if (!task || (verifiedBaseRevision ?? task.baseRevision) !== authority.currentRepositoryRevision || task.repositoryId !== isolation.repositoryId
      || requested.argumentsDigest !== canonicalDigest(actualArguments) || !task.allowedActions.some(action =>
    sameCapability(action.capability, requested.capability) && sameGrant(action.grant, requested.grant)
    && action.argumentsDigest === requested.argumentsDigest
    && canonicalDigest(action.tool) === canonicalDigest(requested.tool))) return deny('outside_approved_plan');
  if (prePlanReadOnly && (requested.capability.action !== 'read' || registeredTool?.approvalClass !== 'read_only'
      || [authority.currentRisk, task.risk, plan.risk].some(risk => risk !== 'low'))) return deny('preplan_read_only_required');
  if ([authority.currentRisk, task.risk, plan.risk].some(risk => risk === 'high' || risk === 'critical')) {
    requireApproval(context, authority, authority.taskApproval, task.path.taskId, intent.planDigest);
  }
  if (!sameRun(execution.path, intent.path) || !sameRun(lease.path, intent.path)
      || execution.planDigest !== intent.planDigest || execution.fixRoundId !== intent.fixRoundId
      || execution.scopeEpoch !== live.scopeEpoch || lease.scopeEpoch !== live.scopeEpoch
      || execution.leaseEpoch !== lease.epoch || canonicalDigest(execution.isolation) !== canonicalDigest(isolation)
      || !sameScope(isolation.scope, intent.path.scope) || isolation.leaseId !== lease.leaseId || isolation.worktreeId !== lease.worktreeId
      || !sameSubject(lease.holder, intent.subject) || lease.state !== 'held'
      || (execution.state !== 'running' && execution.state !== 'verifying')
      || Date.parse(lease.acquiredAt) > Date.parse(authority.grants.now)
      || Date.parse(lease.expiresAt) <= Date.parse(authority.grants.now)) return deny('stale_lease_or_execution');
  if (requested.tool || requested.capability.resource.kind === 'tool') {
    const pin = requested.tool;
    if (!pin || !registeredTool?.enabled || !sameScope(registeredTool.workspace, plan.path.scope)
        || !sameCapability(registeredTool.capability, requested.capability)
        || registeredTool.manifestId !== pin.manifestId || registeredTool.manifestVersion !== pin.manifestVersion
        || registeredTool.destination !== pin.destination || registeredTool.argumentSchemaVersion !== pin.argumentSchemaVersion
        || canonicalDigest(registeredTool) !== pin.manifestHash) return deny('tool_manifest_mismatch');
    requireToolEntitlement(registeredTool, task.repositoryId, actualArguments);
  }
  requireGrant(context, plan.path.scope, live.membershipEpoch, authority.grants, requested.grant, requested.capability);
  return intent;
}

export const ReasoningAuthoritySchema = z.strictObject({
  version, live: PlanAuthoritySchema, checkpoint: CallbackSchema, expected: CallbackSchema,
  now: timestamp,
  authorizedEvidence: z.array(EvidenceRefSchema).max(512), allowedArtifacts: z.array(EvidenceRefSchema).max(128),
});
export type ReasoningAuthority = z.infer<typeof ReasoningAuthoritySchema>;

export function validateReasoningOutput(context: TenantContext, input: unknown, authorityInput: unknown): ReasoningOutput {
  const state = ReasoningAuthoritySchema.parse(authorityInput);
  requireCallback(context, state.checkpoint, state.expected, state.live, state.now);
  const output = ReasoningOutputSchema.parse(input);
  const allowed = new Set(state.authorizedEvidence.map(canonicalDigest));
  if (!output.evidence.every(ref => allowed.has(canonicalDigest(ref)))
      || (output.artifact && !state.allowedArtifacts.some(ref => canonicalDigest(ref) === canonicalDigest(output.artifact)))) {
    return deny('unknown_or_stale_evidence');
  }
  return output;
}
