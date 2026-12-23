import { z } from 'zod';
import { EffectAuthoritySchema, PlanAuthoritySchema, requireEffect, requireLivePlan } from './admission.ts';
import { canonicalDigest, planDigest } from './digests.ts';
import { ApprovalSchema } from './domain.ts';
import { GrantRefSchema, matchesApprovalResource, ResourceSchema, sameResource } from './expansion.ts';
import type { Resource } from './expansion.ts';
import {
  checkApprovalGrant, GrantAuthoritySchema, requireContext, requireGrant, TelegramAddressSchema, VerifiedSessionSchema,
} from './identity.ts';
import type { TenantContext } from './identity.ts';
import { OwnerControlSchema, WorkerControlSchema } from './lifecycle.ts';
import {
  deny, digest, id, PlanPathSchema, PrincipalSchema, revision, samePlan, sameScope, sameSubject, ScopeSchema,
  SubjectSchema, timestamp, version,
} from './scope.ts';

const channel = VerifiedSessionSchema.shape.channel;
const role = PrincipalSchema.shape.role;
const privilege = z.enum(['read', 'export', 'brain_write', 'goal_read', 'command', 'jobs', 'dispatch', 'finance', 'telegram_poll']);
const resourceKind = z.enum([...ResourceSchema.options[1].shape.kind.options, ResourceSchema.options[0].shape.kind.value]);

// Signing an approval, signing as the scope Owner and consuming a signed approval are separate authority classes.
export const OperationSchema = z.strictObject({
  version, operationId: id, channels: z.array(channel), roles: z.array(role), resourceKinds: z.array(resourceKind),
  action: id, purposes: z.array(id), privilege,
  approvalClass: z.enum(['none', 'read_only', 'owner_signature', 'scope_owner_signature', 'consumes_owner_approval',
    'telegram_owner_callback']),
  grantSubject: z.enum(['caller', 'approval_owner', 'none']), order: z.enum(['none', 'workflow']), sharedRead: z.boolean(),
});
export type Operation = z.infer<typeof OperationSchema>;

const human = ['cli', 'api', 'gogo_telegram'] as const;
const worker = ['worker'] as const;
const allChannels = [...human, ...worker] as const;
const provisioning = ['cli', 'api'] as const;
const owner = ['owner'] as const;
const members = ['owner', 'admin', 'employee'] as const;
export const AGENT_ROLES = ['specialist', 'service', 'external_agent'] as const;
const agents = AGENT_ROLES;
const allRoles = [...members, ...agents] as const;
const evidenceKinds = ['brain', 'source', 'document', 'memory'] as const;
const delegableKinds = ['agent', 'task', 'tool', ...evidenceKinds] as const;
const scopeKinds = ['organization', 'personal_domain', 'workspace', 'product'] as const;
const rootKinds = [...delegableKinds, 'repository', 'approval'] as const;

type OperationOptions = Partial<Pick<Operation, 'approvalClass' | 'grantSubject' | 'order' | 'sharedRead'>>;

function operation<const Id extends string>(
  operationId: Id, action: string, resourceKinds: readonly Resource['kind'][],
  channels: readonly Operation['channels'][number][], roles: readonly Operation['roles'][number][],
  privilege: Operation['privilege'], purposes: readonly string[],
  { approvalClass = 'none', grantSubject = 'caller', order = 'none', sharedRead = false }: OperationOptions = {},
) {
  return Object.freeze({
    version: 1, operationId, action, resourceKinds: Object.freeze([...resourceKinds]), channels: Object.freeze([...channels]),
    roles: Object.freeze([...roles]), privilege, purposes: Object.freeze([...purposes]), approvalClass,
    grantSubject, order, sharedRead,
  } as const);
}

const readOnly = { approvalClass: 'read_only' } as const;
const signed = { approvalClass: 'owner_signature' } as const;
const scopeSigned = { approvalClass: 'scope_owner_signature', grantSubject: 'none' } as const;

function telegram<const Id extends string>(name: Id, action: string, kind: 'read' | 'open' | 'sign') {
  return operation(`telegram.command.${name}`, action, ['goal'], ['gogo_telegram'], kind === 'read' ? members : owner,
    kind === 'read' ? 'goal_read' : 'command', ['owner-review'],
    kind === 'read' ? readOnly : kind === 'sign' ? signed : {});
}

export const OPERATION_REGISTRY = Object.freeze([
  operation('goal.create', 'create', ['goal'], human, members, 'command', ['planning']),
  operation('goal.read', 'read', ['goal'], allChannels, allRoles, 'goal_read', ['planning', 'owner-review'], readOnly),
  operation('goal.redrive', 'control', ['goal'], ['cli'], owner, 'command', ['execution'], signed),
  operation('goal.control.owner', 'control', ['goal'], human, owner, 'command', ['execution'], signed),
  operation('goal.control.worker', 'control', ['goal'], worker, ['service'], 'command', ['execution'], { order: 'workflow' }),
  // The recipient of a handoff answers it; decide() binds the caller to the wait's recipient digest.
  operation('goal.control.handoff_answer', 'control', ['goal'], allChannels, allRoles, 'command', ['execution'],
    { grantSubject: 'none' }),
  operation('plan.publish', 'publish', ['plan'], worker, ['service'], 'command', ['planning']),
  // The Owner's decision grant carries the decision as its action (`recordOwnerDecision`), so each decision is its own row.
  operation('plan.decide', 'approve', ['approval'], human, owner, 'command', ['owner-review'], signed),
  operation('plan.decide.reject', 'reject', ['approval'], human, owner, 'command', ['owner-review'], signed),
  operation('plan.decide.answer', 'answer', ['approval'], human, owner, 'command', ['owner-review'], signed),
  operation('plan.admit', 'admit', ['approval'], worker, ['service'], 'command', ['execution'],
    { approvalClass: 'consumes_owner_approval', grantSubject: 'approval_owner', order: 'workflow' }),
  operation('owner_review.open', 'open', ['approval'], allChannels, ['owner', 'service'], 'command', ['owner-review']),
  operation('owner_review.respond', 'respond', ['approval'], human, owner, 'command', ['owner-review'], signed),
  operation('plan.answer', 'answer', ['plan'], human, owner, 'command', ['owner-review'], signed),
  operation('replan.resolve_exhaustion', 'resolve', ['plan'], human, owner, 'command', ['owner-review'], signed),
  operation('replan.apply', 'apply_replan', ['plan'], worker, ['service'], 'command', ['planning']),
  operation('replan.record_evidence', 'record', ['plan'], worker, ['service'], 'command', ['planning']),
  operation('replan.record_owner_evidence', 'record', ['plan'], human, owner, 'command', ['planning'], signed),
  operation('reasoning.checkpoint', 'checkpoint', ['goal'], worker, ['service'], 'command', ['reason']),
  operation('reasoning.notice', 'record', ['goal'], worker, ['service'], 'command', ['reason']),
  operation('usage.append', 'append', ['usage'], worker, ['service'], 'finance', ['metering']),
  operation('effect.dispatch', 'dispatch', ['tool', 'repository', 'task'], worker, ['owner', ...agents],
    'dispatch', ['execution', 'verify'], { approvalClass: 'consumes_owner_approval', grantSubject: 'caller' }),
  operation('effect.preplan_read', 'read', ['tool', 'repository'], worker, ['owner', ...agents],
    'dispatch', ['reason', 'verify'], readOnly),
  operation('effect.reconcile', 'read', ['task'], worker, ['service'], 'dispatch', ['execution'], readOnly),
  operation('evidence.read', 'read', evidenceKinds, allChannels, allRoles, 'read', ['reason', 'verify'],
    { ...readOnly, sharedRead: true }),
  operation('evidence.export', 'export', evidenceKinds, ['cli', 'api', 'worker'], ['owner', 'admin', ...agents],
    'export', ['verify'], { sharedRead: true }),
  operation('scope.read', 'read', scopeKinds, provisioning, members, 'goal_read', ['planning'], readOnly),
  operation('agent.use', 'use', ['agent'], worker, allRoles, 'dispatch', ['reason', 'execution']),
  operation('connector.read', 'read', ['tool'], allChannels, allRoles, 'read', ['reason', 'verify'], readOnly),
  operation('cli.read', 'read', ['tool'], ['cli', 'worker'], allRoles, 'read', ['reason', 'verify'], readOnly),
  operation('repository.read', 'read', ['repository'], allChannels, allRoles, 'read', ['reason', 'verify'], readOnly),
  operation('model.dispatch', 'dispatch', ['tool'], worker, ['owner', ...agents], 'dispatch', ['reason']),
  operation('handoff.send', 'send', ['task'], allChannels, allRoles, 'command', ['execution']),
  operation('handoff.accept', 'accept', ['task'], allChannels, allRoles, 'command', ['execution']),
  operation('handoff.reassign', 'reassign', ['task'], allChannels, allRoles, 'command', ['execution']),
  operation('handoff.complete', 'complete', ['task'], allChannels, allRoles, 'command', ['execution']),
  operation('objection.close', 'close', ['task'], allChannels, allRoles, 'command', ['execution']),
  operation('grant.delegate', 'delegate', delegableKinds, ['cli', 'api', 'worker'], allRoles, 'command', ['access-control']),
  // The grantor or the scope Owner may revoke; decide() applies that rule using the trusted revocation fact.
  operation('grant.revoke', 'revoke', rootKinds, ['cli', 'api', 'worker'], allRoles, 'command', ['access-control'],
    { grantSubject: 'none' }),
  operation('grant.issue_root', 'issue', [...rootKinds, 'usage'], provisioning, owner, 'command',
    ['access-control'], scopeSigned),
  operation('identity.bind', 'bind', scopeKinds, provisioning, owner, 'command', ['access-control'], scopeSigned),
  telegram('goal-status', 'read', 'read'),
  telegram('goal-review', 'open', 'open'),
  telegram('goal-review-node', 'open', 'open'),
  telegram('goal-repair', 'resolve', 'sign'),
  telegram('goal-end', 'resolve', 'sign'),
  telegram('goal-approve', 'approve', 'sign'),
  telegram('goal-reject', 'reject', 'sign'),
  telegram('goal-request-changes', 'request_changes', 'sign'),
  telegram('goal-question', 'question', 'open'),
  telegram('goal-answer', 'answer', 'sign'),
  telegram('goal-run', 'run', 'sign'),
]);

// Issues #12/#356 (decision 2026-12-22): the Owner decides a whole plan with a Telegram button. Only these four
// commands, and one Telegram-only write that fronts `respond_owner_review`, drop the `owner_signature` class. Their
// class requires the Goal Owner plus server-read evidence of the active binding and poll update (`telegramCallback`).
export const TELEGRAM_CALLBACK_COMMANDS = Object.freeze(['telegram.command.goal-approve', 'telegram.command.goal-reject',
  'telegram.command.goal-request-changes', 'telegram.command.goal-run'] as const);
export const TELEGRAM_RESPOND_OPERATION = 'owner_review.respond_telegram';
const callback = { approvalClass: 'telegram_owner_callback' } as const;

// A second, versioned registry. OPERATION_REGISTRY stays byte-identical, so every policy pinned to it keeps its digest.
export const TELEGRAM_CALLBACK_REGISTRY = Object.freeze([
  ...OPERATION_REGISTRY.map(row => (TELEGRAM_CALLBACK_COMMANDS as readonly string[]).includes(row.operationId)
    ? Object.freeze({ ...row, ...callback }) : row),
  operation(TELEGRAM_RESPOND_OPERATION, 'respond', ['approval'], ['gogo_telegram'], owner, 'command', ['owner-review'], callback),
]);
export const TELEGRAM_CALLBACK_REGISTRY_ID = 'telegram-callback-v1';

export type RegistryRow = typeof TELEGRAM_CALLBACK_REGISTRY[number];
// Operations of OPERATION_REGISTRY, the registry every pre-callback policy is pinned to.
export type BaseOperationId = typeof OPERATION_REGISTRY[number]['operationId'];
export type OperationId = RegistryRow['operationId'];

// Signing rows state the Owner role once, here; decide() does not re-check it. Scope signing has no shared read.
// A Telegram callback row is Owner-only and reachable only from the Telegram channel.
type InvariantRow = Readonly<Pick<Operation, 'operationId' | 'approvalClass' | 'grantSubject' | 'sharedRead'>>
  & { readonly roles: readonly Operation['roles'][number][]; readonly channels?: readonly Operation['channels'][number][] };
export function registryInvariantViolations(registry: readonly InvariantRow[]): string[] {
  return registry.filter(row => (row.approvalClass === 'owner_signature' || row.approvalClass === 'scope_owner_signature'
      || row.approvalClass === 'telegram_owner_callback')
    && (row.roles.length !== 1 || row.roles[0] !== 'owner')
    || (row.approvalClass === 'scope_owner_signature' && (row.sharedRead || row.grantSubject !== 'none'))
    || (row.approvalClass === 'telegram_owner_callback' && (row.sharedRead || row.grantSubject !== 'caller'
      || row.channels?.length !== 1 || row.channels[0] !== 'gogo_telegram')))
    .map(row => row.operationId);
}
if (registryInvariantViolations(OPERATION_REGISTRY).length > 0 || registryInvariantViolations(TELEGRAM_CALLBACK_REGISTRY).length > 0
    || OPERATION_REGISTRY.some(row => row.approvalClass === 'telegram_owner_callback')) {
  throw new Error('invalid_operation_registry');
}
const STATIC_COMMAND_OPERATIONS: Readonly<Record<string, OperationId>> = Object.freeze({
  renew_run_authorization: 'goal.control.owner', create_goal: 'goal.create', publish_plan: 'plan.publish',
  open_owner_review: 'owner_review.open', respond_owner_review: 'owner_review.respond', answer_plan_question: 'plan.answer',
  resolve_replan_exhaustion: 'replan.resolve_exhaustion', apply_replan: 'replan.apply',
  record_replan_evidence: 'replan.record_evidence', admit_plan: 'plan.admit', checkpoint: 'reasoning.checkpoint',
  reasoning_notice: 'reasoning.notice', append_usage: 'usage.append',
});
const CommandShape = z.object({ kind: z.string(), control: z.unknown().optional(), callback: z.unknown().optional() });
const DECISION_OPERATIONS: Readonly<Record<string, OperationId>> = Object.freeze({
  approve: 'plan.decide', reject: 'plan.decide.reject', answer: 'plan.decide.answer',
});
const DecisionCallback = z.object({ action: z.string() });
const CommandFacts = z.strictObject({
  wait: z.object({ kind: z.string(), recipientDigest: digest.nullable().optional() }).optional(),
}).optional();

// goal_control maps by control kind: Owner controls are signed on a human channel, worker controls follow workflow order.
// An answer to a handoff wait with a recipient belongs to that recipient. `facts.wait` is read from the Goal head.
export function commandOperation(command: unknown, facts?: unknown): OperationId | undefined {
  const parsed = CommandShape.safeParse(command);
  const known = CommandFacts.safeParse(facts);
  if (!parsed.success || !known.success) return undefined;
  const { kind, control, callback } = parsed.data;
  if (kind === 'record_decision') {
    const action = DecisionCallback.safeParse(callback).data?.action;
    return action !== undefined && Object.hasOwn(DECISION_OPERATIONS, action) ? DECISION_OPERATIONS[action] : undefined;
  }
  if (kind === 'goal_control') {
    const owned = OwnerControlSchema.safeParse(control);
    const wait = known.data?.wait;
    if (owned.success && owned.data.kind === 'answer' && wait?.kind === 'handoff' && wait.recipientDigest) {
      return 'goal.control.handoff_answer';
    }
    if (owned.success) return 'goal.control.owner';
    return WorkerControlSchema.safeParse(control).success ? 'goal.control.worker' : undefined;
  }
  return Object.hasOwn(STATIC_COMMAND_OPERATIONS, kind) ? STATIC_COMMAND_OPERATIONS[kind] : undefined;
}

// `registry` names a versioned registry. It is absent, never defaulted, on every policy pinned to OPERATION_REGISTRY.
export const RolePolicySchema = z.strictObject({
  version, policyId: id, registry: z.literal(TELEGRAM_CALLBACK_REGISTRY_ID).optional(),
  operations: z.array(OperationSchema).refine(rows =>
    new Set(rows.map(row => row.operationId)).size === rows.length, 'duplicate_policy_operation'),
});
export type RolePolicy = z.infer<typeof RolePolicySchema>;

// The one resolver for which registry a policy is decided against: digest, decide(), PolicyGate and command mapping.
export function policyRegistry(policy?: Pick<RolePolicy, 'registry'>): readonly RegistryRow[] {
  return policy?.registry === TELEGRAM_CALLBACK_REGISTRY_ID ? TELEGRAM_CALLBACK_REGISTRY : OPERATION_REGISTRY;
}

export function rolePolicyDigest(policy: RolePolicy, legacyPreplanClose = false): string {
  // Pre-#440 deployments pinned the registry before root usage grants existed.
  const pinned = policyRegistry(policy);
  const registry = legacyPreplanClose && policy.policyId === 'g5-macmini-pilot' ? pinned.map(row =>
    row.operationId === 'grant.issue_root' ? { ...row, resourceKinds: row.resourceKinds.filter(kind => kind !== 'usage') } : row)
    : pinned;
  return canonicalDigest({ policy, registry });
}

export const PolicyEpochSchema = z.strictObject({
  version, scopeEpoch: revision, denyWatermark: revision, denyHead: digest, rolePolicyDigest: digest, environmentId: id,
});
export type PolicyEpoch = z.infer<typeof PolicyEpochSchema>;

export const PolicyRequestSchema = z.strictObject({
  version, operation: id, resource: ResourceSchema, purpose: id, grant: GrantRefSchema.optional(),
  approval: z.strictObject({ path: PlanPathSchema, taskId: id.nullable(), planDigest: digest }).optional(),
  expectedRevision: revision.optional(), correlationId: id,
});
export type PolicyRequest = z.infer<typeof PolicyRequestSchema>;

// The row a receipt is keyed to. Supplied by the caller's trusted code, never read from the request.
export const PolicyBindingSchema = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('command'), goalId: id, commandId: id }),
  z.strictObject({ kind: z.literal('attempt'), attemptId: id, leaseId: id, leaseEpoch: revision }),
  // A pre-0005 attempt has no lease; SQL accepts this kind only for effect.reconcile on an unleased attempt.
  z.strictObject({ kind: z.literal('legacy_attempt'), attemptId: id }),
  z.strictObject({ kind: z.literal('invocation'), invocationId: id }),
  z.strictObject({ kind: z.literal('policy_mutation'), commandId: id }),
  z.strictObject({ kind: z.literal('read') }),
  // A preview (015 `/help`): decide() evaluates it, but authorize() and the receipt functions refuse it.
  z.strictObject({ kind: z.literal('explain') }),
]);
export type PolicyBinding = z.infer<typeof PolicyBindingSchema>;

const MembershipSchema = z.strictObject({
  principal: PrincipalSchema, active: z.boolean(), scopeEpoch: revision,
  purposes: z.array(id), privileges: z.array(privilege),
});
const ApprovalAuthoritySchema = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('plan'), live: PlanAuthoritySchema, approval: ApprovalSchema }),
  z.strictObject({ kind: z.literal('pilot_preplan'), path: PlanPathSchema, taskId: id,
    revision, scopeEpoch: revision, envelopeDigest: digest, phase: z.enum(['plan', 'critique']),
    role: z.enum(['synthesis', 'challenger']) }),
  z.strictObject({ kind: z.literal('effect'), effect: EffectAuthoritySchema, arguments: z.json(),
    verifiedBaseRevision: z.string().optional() }),
]);

export const PolicyAuthoritySchema = z.strictObject({
  version, now: timestamp, channel, environmentId: id, epoch: PolicyEpochSchema, membership: MembershipSchema,
  rolePolicy: RolePolicySchema, legacyPreplanClose: z.literal(true).optional(), registryRow: OperationSchema.optional(), grants: GrantAuthoritySchema,
  approval: ApprovalAuthoritySchema.optional(),
  goalOwner: SubjectSchema.optional(), workflowOrder: z.strictObject({ current: z.boolean() }).optional(),
  revocation: z.strictObject({ grantor: SubjectSchema, grantorActive: z.boolean() }).optional(),
  handoffWait: z.strictObject({ recipientDigest: digest }).optional(),
  // Read by the trusted poll entry inside the decision transaction: the active binding locked for this exact sender,
  // the poll update the operator recorded as received, the command id it derives, the decision it names and the Goal
  // it routes to. Never taken from the request.
  telegramCallback: z.strictObject({
    bindingId: id, address: TelegramAddressSchema, sessionId: id, goalId: id, updateId: z.int().nonnegative(),
    generation: z.string().regex(/^(0|[1-9][0-9]*)$/), commandId: id, reviewId: z.uuid().nullable(),
    kind: z.enum(['approve', 'reject', 'request_changes', 'run']), textDigest: digest.nullable(),
  }).optional(),
});
export type PolicyAuthority = z.infer<typeof PolicyAuthoritySchema>;
const ContextFacts = PolicyAuthoritySchema.pick({ membership: true, epoch: true, now: true }).strip();
const RegistryFact = z.object({ registryRow: OperationSchema });
const EndpointFacts = PolicyAuthoritySchema.pick({ channel: true, environmentId: true }).strip();
const PolicyFact = PolicyAuthoritySchema.pick({ rolePolicy: true, legacyPreplanClose: true }).strip();
const GrantStageAuthority = PolicyAuthoritySchema.extend({ approval: z.unknown().optional() });
const OperationName = PolicyRequestSchema.pick({ operation: true }).strip();

export const IdentityBindingSchema = z.strictObject({
  version, channel, externalDigest: digest, actorId: id, scopeId: id, principalId: id, epoch: revision, active: z.boolean(),
  namedBy: id.nullable(),
});

const DecisionFields = z.strictObject({
  version, outcome: z.enum(['allow', 'deny']), code: id, operation: id.nullable(), subject: SubjectSchema.nullable(),
  scope: ScopeSchema.nullable(), role: role.nullable(), channel: channel.nullable(), environmentId: id.nullable(),
  policyDigest: digest.nullable(), requestDigest: digest.nullable(), targetDigest: digest.nullable(),
  grant: GrantRefSchema.nullable(), epoch: PolicyEpochSchema.nullable(), decidedAt: timestamp.nullable(),
  binding: PolicyBindingSchema.nullable(),
});
export const PolicyDecisionSchema = DecisionFields.extend({ decisionId: digest });
export type PolicyDecision = z.infer<typeof PolicyDecisionSchema>;

function ownerApproval(context: TenantContext, request: PolicyRequest,
  authority: Pick<PolicyAuthority, 'now' | 'grants' | 'approval'>): void {
  const binding = request.approval;
  const evidence = authority.approval;
  if (!binding || !evidence) return deny('current_owner_approval_required');

  if (evidence.kind === 'pilot_preplan') {
    const planner = evidence.phase === 'plan' && evidence.role === 'synthesis';
    const critic = evidence.phase === 'critique' && evidence.role === 'challenger';
    if (request.operation !== 'effect.preplan_read' || request.purpose !== 'reason' || !(planner || critic)
        || request.resource.kind !== 'tool' || request.resource.resourceId !==
          (planner ? 'reasoning-launcher-openrouter' : 'reasoning-launcher-claude')
        || !sameScope(evidence.path.scope, context.principal.scope) || evidence.scopeEpoch !== context.scopeEpoch
        || !samePlan(binding.path, evidence.path) || binding.taskId !== evidence.taskId
        || binding.planDigest !== evidence.envelopeDigest || request.expectedRevision !== evidence.revision) {
      return deny('current_owner_approval_required');
    }
    return;
  }

  if (evidence.kind === 'effect') {
    const prePlan = request.operation === 'effect.preplan_read';
    const effect = evidence.effect;
    const { recordedIntent: intent } = effect;
    if ((!prePlan && request.operation !== 'effect.dispatch')
        || !samePlan(binding.path, intent.path) || binding.taskId !== intent.path.taskId
        || binding.planDigest !== intent.planDigest
        || (request.expectedRevision !== undefined && request.expectedRevision !== intent.expectedRevision)
        || !sameResource(request.resource, intent.approvedAction.capability.resource)) {
      return deny('current_owner_approval_required');
    }
    if (effect.grants.now !== authority.now || effect.grants.denyWatermark !== authority.grants.denyWatermark
        || effect.grants.replayedDenyWatermark !== authority.grants.replayedDenyWatermark) {
      return deny('grant_authority_unavailable');
    }
    requireEffect(context, intent, evidence.arguments, effect, prePlan, evidence.verifiedBaseRevision);
    return;
  }

  // The Owner's approval grant is verified against the Goal Owner, never against the consuming worker.
  const { live, approval } = evidence;
  const plan = requireLivePlan(context, live);
  if (request.operation !== 'plan.admit' || binding.taskId !== null || approval.taskId !== null
      || !matchesApprovalResource(request.resource, binding.path, null) || !samePlan(binding.path, plan.path)
      || !samePlan(approval.path, plan.path) || binding.planDigest !== planDigest(plan)
      || approval.planDigest !== binding.planDigest || approval.decision !== 'approve'
      || !sameSubject(approval.owner, live.owner) || approval.planRevision !== plan.revision
      || approval.scopeEpoch !== live.scopeEpoch || approval.effectiveConfigDigest !== live.effectiveConfigDigest
      || approval.grantSnapshotDigest !== live.grantSnapshotDigest || Date.parse(approval.decidedAt) > Date.parse(authority.now)
      || (request.expectedRevision !== undefined && request.expectedRevision !== live.revision)) {
    return deny('current_owner_approval_required');
  }
  checkApprovalGrant(context, plan.path, live.membershipEpoch, authority.grants, approval.authorization,
    live.owner, plan.approvalCapabilityId, null);
}

const DenyCode = z.enum([
  'invalid_or_stale_scope', 'unregistered_operation', 'invalid_policy_request', 'invalid_policy_authority',
  'channel_not_allowed', 'environment_mismatch', 'role_not_allowed', 'cross_scope_resource',
  'grant_invalid_or_expired', 'grant_authority_unavailable', 'ambiguous_grant_authority', 'delegation_not_attenuated',
  'grant_subject_action_resource_mismatch', 'current_owner_approval_required',
  'goal_owner_required', 'workflow_order_required', 'ambiguous_legacy_grant', 'revoke_not_authorized', 'stale_handoff_recipient',
  'policy_binding_required', 'telegram_callback_required',
]);

// The callback evidence must name this exact Telegram sender, session and Goal, and a whole-plan approval resource.
// The evidence names the update this decision is for: a command binds to the command id the update derives, and an
// action gate records its allow under that id as correlation, so the write can find it.
function telegramCallbackMatches(context: TenantContext, request: PolicyRequest, binding: PolicyBinding | null,
  evidence: PolicyAuthority['telegramCallback']) {
  const { resource } = request;
  if (!evidence || context.channel !== 'gogo_telegram' || !context.telegram
      || canonicalDigest(evidence.address) !== canonicalDigest(context.telegram) || evidence.sessionId !== context.sessionId
      || (binding?.kind === 'command' ? binding.commandId : request.correlationId) !== evidence.commandId) {
    return false;
  }
  if (resource.kind === 'goal') return resource.resourceId === evidence.goalId;
  return resource.kind === 'approval' && resource.goalId === evidence.goalId && resource.taskId === null
    && resource.resourceId === resource.planId;
}

// Authority is resolved inside the caller's transaction. Input fields never select the membership or deployment.
export function decide(
  context: TenantContext, requestInput: unknown, authorityInput: unknown, bindingInput?: unknown,
): PolicyDecision {
  let principal: TenantContext['principal'] | undefined;
  let boundChannel: TenantContext['channel'] | undefined;
  let request: PolicyRequest | undefined;
  let operationId: string | undefined;
  let epoch: PolicyEpoch | undefined;
  let now: string | undefined;
  let binding: PolicyBinding | null = null;
  let bindingValid = false;
  let code = 'allow';
  // A valid trusted binding stays on every receipt, early denials included; a malformed one is reported
  // only at the authority step so that earlier failures keep their codes.
  try {
    const bound = PolicyBindingSchema.nullable().optional().safeParse(bindingInput);
    bindingValid = bound.success;
    binding = bound.data ?? null;
  } catch {
    // A non-data binding is malformed; it is reported at the authority step.
  }
  try {
    requireContext(context, context.principal.scope, context.scopeEpoch);
    principal = context.principal;
    boundChannel = context.channel;
    const inputs = ContextFacts.safeParse(authorityInput);
    if (!inputs.success) return finish('invalid_or_stale_scope');
    const { membership, epoch: currentEpoch } = inputs.data;
    epoch = currentEpoch;
    now = inputs.data.now;
    requireContext(context, membership.principal.scope, membership.scopeEpoch);
    if (!membership.active || !sameSubject(principal.subject, membership.principal.subject)
        || principal.role !== membership.principal.role || epoch.scopeEpoch !== membership.scopeEpoch) {
      return finish('invalid_or_stale_scope');
    }

    const named = OperationName.safeParse(requestInput);
    operationId = named.data?.operation;
    // The deployment's own policy selects the registry. Its digest is still checked against the epoch below.
    const pinnedPolicy = PolicyFact.safeParse(authorityInput).data?.rolePolicy;
    const registered = policyRegistry(pinnedPolicy).find(row => row.operationId === operationId);
    if (!registered) return finish('unregistered_operation');
    const registryRow = RegistryFact.safeParse(authorityInput);
    if (!registryRow.success || canonicalDigest(registryRow.data.registryRow) !== canonicalDigest(registered)) {
      return finish('unregistered_operation');
    }

    const endpoint = EndpointFacts.safeParse(authorityInput);
    if (!endpoint.success || endpoint.data.channel !== context.channel || !registered.channels.some(value => value === context.channel)) {
      return finish('channel_not_allowed');
    }
    if (endpoint.data.environmentId !== epoch.environmentId) return finish('environment_mismatch');

    const parsed = PolicyRequestSchema.safeParse(requestInput);
    if (!parsed.success) return finish('invalid_policy_request');
    request = parsed.data;
    const policyInput = PolicyFact.safeParse(authorityInput);
    if (!policyInput.success || (policyInput.data.legacyPreplanClose && operationId !== 'goal.control.owner')
        || rolePolicyDigest(policyInput.data.rolePolicy, policyInput.data.legacyPreplanClose) !== epoch.rolePolicyDigest) {
      return finish('role_not_allowed');
    }
    const rule = policyInput.data.rolePolicy.operations.find(row => row.operationId === registered.operationId);
    const purpose = request.purpose;
    if (!rule || !registered.roles.some(value => value === principal?.role) || !rule.roles.includes(principal.role)
        || !rule.channels.includes(context.channel) || !registered.purposes.includes(purpose) || !rule.purposes.includes(purpose)
        || !membership.purposes.includes(purpose) || !membership.privileges.includes(registered.privilege)
        || rule.action !== registered.action || rule.approvalClass !== registered.approvalClass
        || rule.privilege !== registered.privilege || rule.grantSubject !== registered.grantSubject
        || rule.order !== registered.order) {
      return finish('role_not_allowed');
    }

    const resource = request.resource;
    if ((!sameScope(principal.scope, resource.scope) && !(registered.sharedRead && rule.sharedRead))
        || !registered.resourceKinds.includes(resource.kind) || !rule.resourceKinds.includes(resource.kind)) {
      return finish('cross_scope_resource');
    }

    if (!bindingValid) return finish('invalid_policy_authority');
    const checked = GrantStageAuthority.safeParse(authorityInput);
    if (!checked.success) return finish('invalid_policy_authority');
    const authority = checked.data;
    // Journal freshness is checked for every operation, including rows that never resolve a grant.
    if (authority.grants.now !== now || authority.grants.denyWatermark !== epoch.denyWatermark
        || authority.grants.replayedDenyWatermark !== authority.grants.denyWatermark) {
      return finish('grant_authority_unavailable');
    }
    // Only a caller-held grant is checked against the caller. An approval's grant belongs to the Goal Owner.
    if (registered.grantSubject !== 'caller') {
      if (request.grant) return finish('invalid_policy_request');
    } else {
      const ref = request.grant;
      const capability = ref && authority.grants.grants.find(grant => grant.grantId === ref.grantId)?.capability;
      if (!capability || !ref) return finish('grant_invalid_or_expired');
      const verified = requireGrant(context, principal.scope, epoch.scopeEpoch, authority.grants, ref, {
        ...capability, resource, action: registered.action, purpose,
      });
      if (registered.action === 'export' && !verified.capability.exportAllowed) return finish('grant_subject_action_resource_mismatch');
    }

    // scope_owner_signature needs no check here: its registry row (role owner, no shared read) is decided by steps 4 and 5.
    if (registered.approvalClass === 'owner_signature'
        && (!authority.goalOwner || !sameSubject(principal.subject, authority.goalOwner))) {
      return finish('goal_owner_required');
    }
    if (registered.approvalClass === 'telegram_owner_callback') {
      if (!authority.goalOwner || !sameSubject(principal.subject, authority.goalOwner)) return finish('goal_owner_required');
      if (!telegramCallbackMatches(context, request, binding, authority.telegramCallback)) return finish('telegram_callback_required');
    }
    if (registered.operationId === 'grant.revoke') {
      const revocation = authority.revocation;
      const grantor = revocation?.grantorActive === true && sameSubject(principal.subject, revocation.grantor);
      const scopeOwner = principal.role === 'owner' && sameScope(principal.scope, resource.scope);
      if (!grantor && !scopeOwner) return finish('revoke_not_authorized');
    }
    if (registered.operationId === 'goal.control.handoff_answer'
        && authority.handoffWait?.recipientDigest !== canonicalDigest(principal.subject)) {
      return finish('stale_handoff_recipient');
    }

    const requiresApprovalCheck = registered.approvalClass === 'consumes_owner_approval'
      || registered.operationId === 'effect.preplan_read';
    const approval = ApprovalAuthoritySchema.optional().safeParse(authority.approval);
    if (!approval.success) return finish(requiresApprovalCheck ? 'current_owner_approval_required' : 'invalid_policy_authority');
    if (requiresApprovalCheck) {
      try {
        ownerApproval(context, request, { now, grants: authority.grants, ...(approval.data && { approval: approval.data }) });
      } catch {
        return finish('current_owner_approval_required');
      }
    }
    if (registered.order === 'workflow' && authority.workflowOrder?.current !== true) return finish('workflow_order_required');
    // An allow receipt is always keyed to the row it authorizes; null is reserved for unbound denials.
    if (!binding) return finish('policy_binding_required');
  } catch (error) {
    const known = DenyCode.safeParse(error instanceof Error ? error.message : undefined);
    code = known.data ?? (principal ? 'invalid_policy_authority' : 'invalid_or_stale_scope');
  }
  return finish(code);

  function finish(result: string): PolicyDecision {
    // Denials still bind a well-formed request, even when evaluation stopped before its resource was checked.
    if (principal && !request) {
      try {
        request = PolicyRequestSchema.safeParse(requestInput).data;
      } catch {
        // Non-data inputs do not have a canonical policy request.
      }
    }
    const body: z.infer<typeof DecisionFields> = {
      version: 1, outcome: result === 'allow' ? 'allow' : 'deny', code: result,
      operation: operationId ?? request?.operation ?? null, subject: principal?.subject ?? null, scope: principal?.scope ?? null,
      role: principal?.role ?? null, channel: boundChannel ?? null, environmentId: epoch?.environmentId ?? null,
      policyDigest: epoch?.rolePolicyDigest ?? null, requestDigest: request ? canonicalDigest(policyRequestFields(request)) : null,
      targetDigest: request ? canonicalDigest(request.resource) : null, grant: request?.grant ?? null,
      epoch: epoch ?? null, decidedAt: now ?? null, binding,
    };
    return { ...body, decisionId: canonicalDigest(body) };
  }
}

export function policyRequestFields(request: PolicyRequest) {
  const { grant, approval, expectedRevision, ...fields } = request;
  return { ...fields, grant: grant ?? null, approval: approval ?? null, expectedRevision: expectedRevision ?? null };
}

const telegramId = z.string().regex(/^[1-9][0-9]{0,19}$/);
const numericId = (pattern: RegExp) =>
  z.union([z.string().regex(pattern), z.int().refine(Number.isSafeInteger).transform(String).pipe(z.string().regex(pattern))]);
// V1 reads one SSM document two ways: `users[]` of `{id, role}` (string or numeric id, one role per id) and the
// agent-manager pair `chat_id` + `user_id`. Users are mapped; `user_id` must be a listed Owner; `chat_id` binds nothing.
const TelegramAclSchema = z.strictObject({
  users: z.array(z.strictObject({ id: numericId(/^[1-9][0-9]{0,19}$/), role: z.enum(['owner', 'member', 'viewer']) })).min(1)
    .refine(users => new Set(users.map(user => user.id)).size === users.length, 'ambiguous_legacy_grant'),
  chat_id: numericId(/^-?[1-9][0-9]{0,19}$/).optional(),
  user_id: numericId(/^[1-9][0-9]{0,19}$/).optional(),
}).refine(acl => acl.user_id === undefined || acl.users.some(user => user.id === acl.user_id && user.role === 'owner'),
  'ambiguous_legacy_grant');

// An admin binding is imported only when the Owner names it; it never comes from a V1 role.
export const LegacyBindingSchema = z.strictObject({ externalId: telegramId, role: z.literal('admin'), namedBy: id });

export function mapV1Acl(input: unknown) {
  const parsed = TelegramAclSchema.safeParse(input);
  if (!parsed.success) return deny('ambiguous_legacy_grant');
  const bindings = parsed.data.users.map(user => ({
    externalId: user.id,
    role: user.role === 'owner' ? 'owner' : 'employee',
    privileges: user.role === 'viewer' ? ['goal_read'] : ['command', 'goal_read'],
  } as const));
  return { bindings, ...(parsed.data.chat_id !== undefined && { chatId: parsed.data.chat_id }) };
}

const authorizedBrand: unique symbol = Symbol('AuthorizedOperation');
export type AuthorizedOperation<Op extends OperationId = OperationId> =
  Readonly<{ [authorizedBrand]: Op; toJSON(): never }>;

// PolicyGate supplies the transaction-local recheck and runs work before leaving that same transaction.
export function createOperationAuthorizer(recheck: (decision: Readonly<PolicyDecision>) => Promise<boolean>) {
  const authorized = new WeakMap<AuthorizedOperation, {
    operation: OperationId; targetDigest: string; epochDigest: string; deadline: number;
  }>();

  function requireAuthorizedOperation<Op extends OperationId>(
    token: unknown, operation: Op, resource: Resource, epoch: PolicyEpoch,
  ): asserts token is AuthorizedOperation<Op> {
    const binding = authorized.get(token as AuthorizedOperation);
    if (!binding || binding.operation !== operation || binding.deadline <= Date.now()
        || binding.targetDigest !== canonicalDigest(resource) || binding.epochDigest !== canonicalDigest(epoch)) {
      return deny('invalid_authorized_operation');
    }
  }

  async function authorize<Op extends OperationId, T>(
    context: TenantContext, operation: Op, request: unknown, authority: unknown, receiptBinding: PolicyBinding, deadline: number,
    work: (token: AuthorizedOperation<Op>) => Promise<T>,
  ): Promise<T> {
    // An explain binding is a preview: it never authorizes work.
    if ((receiptBinding as PolicyBinding | null)?.kind === 'explain') return deny('operation_not_authorized');
    const decision = decide(context, request, authority, receiptBinding);
    if (decision.outcome !== 'allow' || decision.operation !== operation
        || !Number.isSafeInteger(deadline) || deadline <= Date.now()
        || await recheck(Object.freeze(decision)) !== true) return deny('operation_not_authorized');
    return mint(operation, decision, deadline, work);
  }

  // For a decision the persistence gate already rechecked in SQL and recorded. The issuer's own recheck must still
  // vouch for it, so holding the issuer is not enough to mint a token for an arbitrary allow decision.
  async function authorizeDecision<Op extends OperationId, T>(
    operation: Op, decision: Readonly<PolicyDecision>, deadline: number,
    work: (token: AuthorizedOperation<Op>) => Promise<T>,
  ): Promise<T> {
    if (await recheck(decision) !== true) return deny('operation_not_authorized');
    return mint(operation, decision, deadline, work);
  }

  async function mint<Op extends OperationId, T>(
    operation: Op, decision: Readonly<PolicyDecision>, deadline: number,
    work: (token: AuthorizedOperation<Op>) => Promise<T>,
  ): Promise<T> {
    if (decision.outcome !== 'allow' || decision.operation !== operation || !decision.targetDigest || !decision.epoch
        || !decision.binding || decision.binding.kind === 'explain'
        || !Number.isSafeInteger(deadline) || deadline <= Date.now()) {
      return deny('operation_not_authorized');
    }
    const binding = { operation, targetDigest: decision.targetDigest, epochDigest: canonicalDigest(decision.epoch), deadline };
    const token: AuthorizedOperation<Op> = {
      [authorizedBrand]: operation,
      toJSON: () => deny('authorized_operation_not_serializable'),
    };
    Object.defineProperty(token, 'toJSON', { enumerable: false });
    Object.freeze(token);
    authorized.set(token, binding);
    try {
      return await work(token);
    } finally {
      authorized.delete(token);
    }
  }

  // Consumers use the inspector of their configured gate so another issuer cannot mint their tokens.
  return Object.freeze({ authorize, authorizeDecision, requireAuthorizedOperation });
}
