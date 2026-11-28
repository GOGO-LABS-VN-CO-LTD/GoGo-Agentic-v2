import { z } from 'zod';
import {
  digest, EvidenceRefSchema, ExecutionIsolationSchema, expiresAfter, GoalPathSchema, id, ModelIdentitySchema, PlanPathSchema,
  revision, RunPathSchema, sameScope, sameTask, SubjectSchema, TaskPathSchema, text, timestamp, version,
} from './scope.ts';
import { CapabilitySchema, GrantRefSchema, ToolBindingSchema } from './expansion.ts';
import type { EvidenceRef } from './scope.ts';
import { ReplanRecordSchema } from './replan.ts';

export const canonicalizationVersion = z.literal(1);
export const runtimeDigestVersion = z.union([z.literal(1), z.literal(2)]);
const evidence = z.array(EvidenceRefSchema).max(128);
const severity = z.enum(['P0', 'P1', 'P2', 'P3']);
export const RiskSchema = z.enum(['low', 'medium', 'high', 'critical']);
export const QuestionSchema = z.strictObject({ questionId: id, wording: text,
  options: z.array(z.strictObject({ optionId: id, wording: text })).max(20),
}).refine(q => new Set(q.options.map(o => o.optionId)).size === q.options.length, 'duplicate_option');
export type Question = z.infer<typeof QuestionSchema>;
export const AssumptionSchema = z.strictObject({
  kind: z.literal('assumption'), statement: text.trim().min(1), validationMethod: text.trim().min(1),
});
export const EvidenceManifestSchema = z.array(z.strictObject({
  ref: EvidenceRefSchema, provenanceDigest: digest, kind: z.enum([
    'source', 'architecture', 'acceptance', 'decision', 'input', 'contract', 'issue', 'file', 'pr', 'ci',
  ]), collectedAt: timestamp, freshUntil: timestamp,
})).max(64);
export const GoalStateSchema = z.enum(['intake', 'reasoning', 'waiting_input', 'planning', 'critiquing',
  'awaiting_approval', 'executing', 'verifying', 'replanning', 'paused', 'cancelling', 'cancelled', 'completed', 'abandoned']);
export const TaskStateSchema = z.enum(['pending', 'ready', 'running', 'verifying', 'succeeded', 'failed', 'fenced', 'cancelled']);
export const ExecutionStateSchema = z.enum(['queued', 'running', 'verifying', 'stopping', 'unconfirmed', 'succeeded', 'failed', 'cancelled']);
export const HandoffStateSchema = z.enum(['pending', 'accepted', 'answered', 'expired', 'cancelled']);
export const FindingStateSchema = z.enum(['open', 'awaiting_owner', 'fixing', 'verifying', 'resolved', 'debt_pending', 'debt_confirmed', 'recorded']);
export const ActionStateSchema = z.enum(['recorded', 'dispatched', 'unknown', 'quarantined', 'absent', 'confirmed']);
export const LeaseStateSchema = z.enum(['held', 'stop_unconfirmed', 'released']);

export const GoalSchema = z.strictObject({
  version, path: GoalPathSchema, environmentId: id, owner: SubjectSchema, phase: GoalStateSchema,
  workflowSequence: revision, projectionLag: revision, objective: text, createdAt: timestamp,
});
export type Goal = z.infer<typeof GoalSchema>;

export const DoDSchema = z.strictObject({
  version, dodId: id, assertion: text, verificationCheckId: id, evidenceRequired: z.boolean(),
});
export type DoD = z.infer<typeof DoDSchema>;

export const ApprovedActionSchema = z.strictObject({
  capability: CapabilitySchema, grant: GrantRefSchema, argumentsDigest: digest, tool: ToolBindingSchema.nullable(),
});
export type ApprovedAction = z.infer<typeof ApprovedActionSchema>;
export const PlanTaskSchema = z.strictObject({
  version, path: TaskPathSchema, title: text, repositoryId: id, baseRevision: id,
  risk: RiskSchema,
  dependencies: z.array(id).max(128), allowedPaths: z.array(z.string().min(1).max(512)).min(1).max(128),
  commands: z.array(z.strictObject({ commandId: id, argv: z.array(z.string().max(512)).min(1).max(32) })).max(128),
  dod: z.array(DoDSchema).min(1).max(128), allowedActions: z.array(ApprovedActionSchema).max(128), evidence,
});
export type PlanTask = z.infer<typeof PlanTaskSchema>;
export const PlanEstimateSchema = z.strictObject({ minutes: z.int().positive(), costMicrodollars: revision });
export const PlanParentSchema = z.strictObject({ planId: id, revision, digest });
export const PlanCheckBindingSchema = z.strictObject({
  dodId: id, commandId: id, owner: SubjectSchema, environmentId: id,
  acceptance: z.array(z.strictObject({ assertionId: z.string().min(1).max(180), evidence: EvidenceRefSchema })).max(128),
});
export const PlanContractBindingSchema = z.strictObject({
  contractId: id, version: id, producer: id, consumers: z.array(id).min(1).max(128), evidence: evidence.min(2),
});
const PlanMetadataSchema = z.strictObject({
  parent: PlanParentSchema.nullable(), author: z.strictObject({ subject: SubjectSchema, servedModel: ModelIdentitySchema }),
  replan: ReplanRecordSchema.optional(),
  interpretation: text.trim().min(1), estimate: PlanEstimateSchema, runtimeDigestVersion,
  assumptions: z.array(AssumptionSchema).max(32), ownerQuestions: z.array(QuestionSchema).max(32),
  riskNotes: z.array(text.trim().min(1)).max(32), provenance: EvidenceManifestSchema,
  verifiedFacts: z.array(z.strictObject({ citation: EvidenceRefSchema, start: revision, end: revision })
    .refine(({ start, end }) => start < end, 'invalid_fact_range')).min(1).max(32).optional(),
  repositories: z.array(z.strictObject({ repositoryId: id, installationId: id })).min(1).max(128),
  rollback: text.trim().min(1),
  checks: z.array(z.strictObject({
    taskId: id, bindings: z.array(PlanCheckBindingSchema).min(1).max(128),
  })).min(1).max(128),
  contracts: z.array(PlanContractBindingSchema).max(32),
  alternatives: z.array(z.strictObject({
    ...PlanParentSchema.shape, estimate: PlanEstimateSchema, reason: text.trim().min(1),
  })).max(8),
});
export const PlanVersionSchema = z.strictObject({
  version, canonicalizationVersion, path: PlanPathSchema, revision, scopeEpoch: revision,
  requestedBy: SubjectSchema, approvalCapabilityId: id, effectiveConfigDigest: digest, grantSnapshotDigest: digest,
  budgetPolicyDigest: digest, risk: RiskSchema,
  pinnedModels: z.array(ModelIdentitySchema).max(128), skillDigests: z.array(digest).max(128),
  tasks: z.array(PlanTaskSchema).min(1).max(128), evidence, planning: PlanMetadataSchema,
}).superRefine((plan, ctx) => {
  const tasks = new Map(plan.tasks.map(task => [task.path.taskId, task]));
  const checking = new Set<string>();
  const checked = new Set<string>();
  function validDependencies(taskId: string): boolean {
    if (checked.has(taskId)) return true;
    const task = tasks.get(taskId);
    if (!task || checking.has(taskId)) return false;
    checking.add(taskId);
    if (!task.dependencies.every(validDependencies)) return false;
    checking.delete(taskId);
    checked.add(taskId);
    return true;
  }
  if (tasks.size !== plan.tasks.length || plan.tasks.some(task =>
    !sameTask(task.path, { ...plan.path, taskId: task.path.taskId }) || !validDependencies(task.path.taskId))) {
    ctx.addIssue({ code: 'custom', path: ['tasks'], message: 'wrong_task_parent_or_invalid_dag' });
    return;
  }
  const { planning } = plan;
  const manifest = new Map(planning.provenance.map(item => [item.ref.evidenceId, item.ref]));
  const bound = (ref: EvidenceRef) => {
    const match = manifest.get(ref.evidenceId);
    return match?.digest === ref.digest && match.revision === ref.revision;
  };
  const checks = new Map(planning.checks.map(check => [check.taskId, check.bindings]));
  const repos = new Set(plan.tasks.map(task => task.repositoryId));
  const coveredRepos = new Set(planning.repositories.map(repo => repo.repositoryId));
  if (manifest.size !== planning.provenance.length || plan.evidence.length !== manifest.size
      || new Set(plan.evidence.map(ref => ref.evidenceId)).size !== manifest.size || !plan.evidence.every(bound)
      || planning.verifiedFacts?.some(({ citation }) => !bound(citation))
      || coveredRepos.size !== planning.repositories.length || coveredRepos.size !== repos.size
      || [...repos].some(repo => !coveredRepos.has(repo))
      || checks.size !== planning.checks.length || checks.size !== tasks.size
      || plan.tasks.some(task => {
        const bindings = checks.get(task.path.taskId);
        const dod = new Map(task.dod.map(item => [item.dodId, item]));
        return !bindings || bindings.length !== task.dod.length || dod.size !== task.dod.length
          || new Set(bindings.map(item => item.dodId)).size !== dod.size || !task.evidence.every(bound)
          || bindings.some(item => !dod.get(item.dodId)?.evidenceRequired
            || !task.commands.some(command => command.commandId === item.commandId && !!command.argv[0]?.trim())
            || !item.acceptance.every(acceptance => bound(acceptance.evidence)));
      })
      || planning.contracts.some(contract => !tasks.has(contract.producer)
        || !contract.consumers.every(consumer => tasks.has(consumer) && consumer !== contract.producer)
        || !contract.evidence.every(bound))) {
    ctx.addIssue({ code: 'custom', path: ['planning'], message: 'invalid_plan_metadata_binding' });
  }
});
export type PlanVersion = z.infer<typeof PlanVersionSchema>;

export const AgentSchema = z.strictObject({
  version, path: GoalPathSchema, agentId: id, subject: SubjectSchema, role: id, routeId: id,
  requestedModel: ModelIdentitySchema, skillDigests: z.array(digest).max(128),
});
export type Agent = z.infer<typeof AgentSchema>;
export const AgentExecutionSchema = z.strictObject({
  version, path: RunPathSchema, agentId: id, planDigest: digest, scopeEpoch: revision, leaseEpoch: revision,
  state: ExecutionStateSchema, sessionId: id, isolation: ExecutionIsolationSchema, invocationId: id, fixRoundId: id.nullable(),
  requestedModel: ModelIdentitySchema, servedModel: ModelIdentitySchema.nullable(),
}).refine(run => sameScope(run.path.scope, run.isolation.scope), 'wrong_isolation_parent');
export type AgentExecution = z.infer<typeof AgentExecutionSchema>;

export const ApprovalSchema = z.strictObject({
  version, canonicalizationVersion, approvalId: id, path: PlanPathSchema, taskId: id.nullable(), owner: SubjectSchema,
  authorization: GrantRefSchema,
  decision: z.enum(['approve', 'reject', 'answer']), planDigest: digest, effectiveConfigDigest: digest,
  grantSnapshotDigest: digest, scopeEpoch: revision, planRevision: revision, decidedAt: timestamp,
  commandId: id,
});
export type Approval = z.infer<typeof ApprovalSchema>;
export const CallbackSchema = z.strictObject({
  version, callbackId: id, path: PlanPathSchema, taskId: id.nullable(), executionRunId: id.nullable(),
  subject: SubjectSchema, sessionId: id, expiresAt: timestamp,
  action: id, planDigest: digest, scopeEpoch: revision, expectedRevision: revision,
}).refine(callback => callback.executionRunId === null || callback.taskId !== null, 'missing_run_parent');
export type Callback = z.infer<typeof CallbackSchema>;

export const FindingSchema = z.strictObject({
  version, path: PlanPathSchema, taskId: id.nullable(), findingId: id, severity, state: FindingStateSchema,
  discipline: z.enum(['ba', 'architecture', 'qa', 'security', 'review']),
  objector: SubjectSchema, servedModel: ModelIdentitySchema, planDigest: digest, exactRevision: id,
  dod: DoDSchema, evidence, previousFindingRevision: EvidenceRefSchema.nullable(),
  resolution: z.discriminatedUnion('kind', [
    z.strictObject({ kind: z.literal('verified'), exactRevision: id, receipt: EvidenceRefSchema }),
    z.strictObject({ kind: z.literal('debt'), receipt: EvidenceRefSchema }),
  ]).nullable(),
}).refine(finding => finding.state === 'resolved' ? finding.resolution?.kind === 'verified'
  : finding.state === 'debt_confirmed' ? finding.resolution?.kind === 'debt' : finding.resolution === null,
'invalid_finding_resolution');
export type Finding = z.infer<typeof FindingSchema>;
export const CritiqueSchema = z.strictObject({
  version, path: PlanPathSchema, planDigest: digest, reviewer: SubjectSchema, servedModel: ModelIdentitySchema,
  disciplines: z.array(FindingSchema.shape.discipline).min(1).max(5),
  findings: z.array(FindingSchema).max(128),
});
export type Critique = z.infer<typeof CritiqueSchema>;

const replanBase = {
  version, decisionId: id, path: PlanPathSchema, beforeDigest: digest, scopeEpoch: revision,
  expectedRevision: revision, affectedTaskIds: z.array(id).max(128),
  evidence: z.array(EvidenceRefSchema).min(1).max(128),
  previousApprovalId: id.nullable(), findingIds: z.array(id).max(128),
};
export const ReplanDecisionSchema = z.discriminatedUnion('impact', [
  z.strictObject({ ...replanBase, impact: z.literal('neutral'), reason: z.literal('outside_paths_and_contracts'),
    refreshedRevision: id }),
  z.strictObject({ ...replanBase, impact: z.literal('material'),
    reason: z.enum(['paths', 'contracts', 'conflict', 'capability', 'dod', 'ambiguous']),
    replacementPlanId: id }),
]);
export type ReplanDecision = z.infer<typeof ReplanDecisionSchema>;

export const HandoffSchema = z.strictObject({
  version, path: TaskPathSchema, handoffId: id, from: SubjectSchema, recipient: SubjectSchema,
  grant: GrantRefSchema, epoch: revision, scopeEpoch: revision, planDigest: digest,
  state: HandoffStateSchema, correlationId: id, question: QuestionSchema.nullable(), evidence, deadline: timestamp,
});
export type Handoff = z.infer<typeof HandoffSchema>;

export const ActionIntentSchema = z.strictObject({
  version, path: RunPathSchema, logicalActionId: id, fixRoundId: id.nullable(), subject: SubjectSchema,
  approvedAction: ApprovedActionSchema, planDigest: digest, scopeEpoch: revision, expectedRevision: revision,
  correlationId: id, state: ActionStateSchema, remoteObservation: EvidenceRefSchema.nullable(),
});
export type ActionIntent = z.infer<typeof ActionIntentSchema>;
export const DeliveryAttemptSchema = z.strictObject({
  version, path: RunPathSchema, logicalActionId: id, deliveryAttemptId: id,
  sequence: z.int().positive(), recordedAt: timestamp,
});
export type DeliveryAttempt = z.infer<typeof DeliveryAttemptSchema>;

export const LeaseSchema = z.strictObject({
  version, path: RunPathSchema, leaseId: id, holder: SubjectSchema, worktreeId: id, epoch: revision,
  scopeEpoch: revision, state: LeaseStateSchema, acquiredAt: timestamp, expiresAt: timestamp,
}).refine(lease => expiresAfter(lease.acquiredAt, lease.expiresAt), 'invalid_lease_lifetime');
export type Lease = z.infer<typeof LeaseSchema>;

const EventKindSchema = z.enum(['goal_phase', 'approval', 'handoff', 'action', 'lease', 'finding', 'replan', 'usage']);
export const EventSchema = z.strictObject({
  version, eventId: id, path: GoalPathSchema, kind: EventKindSchema, commandId: id, sequence: revision,
  correlationId: id, scopeEpoch: revision, occurredAt: timestamp, reference: EvidenceRefSchema,
}).refine(event => new TextEncoder().encode(JSON.stringify(event)).length <= 4096, 'reference_envelope_too_large');
export type Event = z.infer<typeof EventSchema>;

export const ReasoningOutputSchema = z.strictObject({
  version, outcome: z.enum(['candidate', 'question', 'handoff', 'wait', 'abstain']),
  evidence, question: QuestionSchema.optional(), artifact: EvidenceRefSchema.optional(),
}).refine(output => (output.outcome === 'question') === (output.question !== undefined)
  && (output.outcome !== 'candidate' || output.artifact !== undefined), 'invalid_reasoning_outcome');
export type ReasoningOutput = z.infer<typeof ReasoningOutputSchema>;
