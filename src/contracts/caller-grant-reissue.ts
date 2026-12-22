import { z } from 'zod';
import { canonicalDigest, canonicalize } from './digests.ts';
import { GrantRefSchema, GrantSchema, type Grant } from './expansion.ts';
import { digest, id, PlanPathSchema, revision, samePlan, sameScope, sameSubject, SubjectSchema, timestamp, version } from './scope.ts';

export const callerGrantReissueMaxTtlMs = 15 * 60_000;

export const callerGrantOperations = {
  'goal.create': { action: 'create', purpose: 'planning' },
  'goal.control.owner': { action: 'control', purpose: 'execution' },
  'goal.read': { action: 'read', purpose: 'owner-review' },
} as const;
export type CallerGrantOperation = keyof typeof callerGrantOperations;

const legacyRefs = z.strictObject({ 'goal.control.owner': GrantRefSchema, 'goal.read': GrantRefSchema });
const currentRefs = legacyRefs.extend({ 'goal.create': GrantRefSchema });

const commonClaims = z.strictObject({
  version, action: z.literal('reissue-caller-grants'), environmentId: id, policyDigest: digest,
  owner: SubjectSchema, ownerEpoch: revision, path: PlanPathSchema,
  runId: id, logicalRunId: id, workflowLineage: z.uuid(), expectedGeneration: revision, planDigest: digest,
  approvalId: id, nonce: id, issuedAt: timestamp, expiresAt: timestamp,
});
const claims = commonClaims.extend({ transitionReceiptId: digest });
const legacyClaims = claims.extend({ predecessors: legacyRefs });
const currentClaims = claims.extend({ predecessors: currentRefs, priorReceiptDigest: digest.optional() });

function validWindow({ issuedAt, expiresAt }: z.infer<typeof commonClaims>) {
  const ttl = Date.parse(expiresAt) - Date.parse(issuedAt);
  return ttl > 0 && ttl <= callerGrantReissueMaxTtlMs;
}

function distinctPredecessors({ predecessors }: { predecessors: z.infer<typeof legacyRefs> }) {
  const ids = Object.values(predecessors).map(ref => ref.grantId);
  return new Set(ids).size === ids.length;
}

const TransitionCallerGrantReissueClaimsSchema = currentClaims
  .refine(validWindow, 'caller_reissue_window').refine(distinctPredecessors, 'caller_reissue_predecessors');
const LegacyCallerGrantReissueClaimsSchema = legacyClaims
  .refine(validWindow, 'caller_reissue_window').refine(distinctPredecessors, 'caller_reissue_predecessors');
const sameDeploymentMode = z.literal('same-deployment');
export const SameDeploymentCallerGrantReissueClaimsSchema = commonClaims.extend({
  mode: sameDeploymentMode, sourceCustodyDigest: digest, predecessors: currentRefs, priorReceiptDigest: digest.optional(),
}).refine(validWindow, 'caller_reissue_window').refine(distinctPredecessors, 'caller_reissue_predecessors');
export const NewCallerGrantReissueClaimsSchema = z.union([
  TransitionCallerGrantReissueClaimsSchema, SameDeploymentCallerGrantReissueClaimsSchema,
]);
export const CallerGrantReissueClaimsSchema = z.union([NewCallerGrantReissueClaimsSchema, LegacyCallerGrantReissueClaimsSchema]);

export const SignedCallerGrantReissueSchema = z.strictObject({
  claims: CallerGrantReissueClaimsSchema,
  signature: z.string().regex(/^[A-Za-z0-9_-]{85}[AQgw]$/u),
});

export type CallerGrantReissueClaims = z.infer<typeof CallerGrantReissueClaimsSchema>;
export type SignedCallerGrantReissue = z.infer<typeof SignedCallerGrantReissueSchema>;

export function callerGrantReissueBytes(claims: CallerGrantReissueClaims) {
  return Buffer.from(canonicalize(claims.version, claims), 'utf8');
}

export type CallerGrant = Extract<Grant, { kind: 'direct' }>;
const directGrant = GrantSchema.refine((grant): grant is CallerGrant => grant.kind === 'direct');

const receipt = z.strictObject({ version, proofDigest: digest, fromPolicyDigest: digest, committedAt: timestamp });
const legacyGrants = z.strictObject({ 'goal.control.owner': directGrant, 'goal.read': directGrant });
export const LegacyCallerGrantReissueReceiptSchema = receipt.extend({
  claims: LegacyCallerGrantReissueClaimsSchema, grants: legacyGrants, successors: legacyRefs,
});
const currentReceipt = receipt.extend({
  grants: legacyGrants.extend({ 'goal.create': directGrant }), successors: currentRefs,
});
export const NewCallerGrantReissueReceiptSchema = z.union([
  currentReceipt.extend({ claims: TransitionCallerGrantReissueClaimsSchema }),
  currentReceipt.extend({ mode: sameDeploymentMode, claims: SameDeploymentCallerGrantReissueClaimsSchema }),
]);
export const CallerGrantReissueReceiptSchema = z.union([NewCallerGrantReissueReceiptSchema, LegacyCallerGrantReissueReceiptSchema]);

export type CallerGrantReissueReceipt = z.infer<typeof CallerGrantReissueReceiptSchema>;

export function isCurrentCallerGrantReissueReceipt(
  receipt: CallerGrantReissueReceipt,
): receipt is z.infer<typeof NewCallerGrantReissueReceiptSchema> {
  return 'goal.create' in receipt.grants;
}

export function matchesPriorCallerReceipt(
  prior: CallerGrantReissueReceipt, next: z.infer<typeof NewCallerGrantReissueClaimsSchema>,
  fromPolicyDigest: string,
) {
  const { claims, grants, successors } = prior;
  const matches = (operation: CallerGrantOperation, grant: CallerGrant, ref: z.infer<typeof GrantRefSchema>) =>
    matchesCallerGrant(grant, claims, operation) && grant.issuedAt === prior.committedAt
    && grant.expiresAt === claims.expiresAt && grant.grantId === callerGrantSuccessorId(prior.proofDigest, operation)
    && grant.revision === 1 && grant.revokeEpoch === 0
    && canonicalDigest(callerGrantRef(grant)) === canonicalDigest(ref)
    && canonicalDigest(ref) === canonicalDigest(next.predecessors[operation]);
  return canonicalDigest(prior) === next.priorReceiptDigest && canonicalDigest(claims) === prior.proofDigest
    && prior.fromPolicyDigest === fromPolicyDigest && claims.environmentId === next.environmentId
    && claims.policyDigest === next.policyDigest
    && ('mode' in next ? 'mode' in prior && 'mode' in claims : 'transitionReceiptId' in claims && claims.transitionReceiptId === next.transitionReceiptId)
    && sameSubject(claims.owner, next.owner) && claims.ownerEpoch === next.ownerEpoch && samePlan(claims.path, next.path)
    && claims.runId === next.runId && claims.logicalRunId === next.logicalRunId && claims.workflowLineage === next.workflowLineage
    && claims.expectedGeneration === next.expectedGeneration && claims.planDigest === next.planDigest && claims.approvalId === next.approvalId
    && matches('goal.control.owner', grants['goal.control.owner'], successors['goal.control.owner'])
    && matches('goal.read', grants['goal.read'], successors['goal.read'])
    && (!isCurrentCallerGrantReissueReceipt(prior) || matches('goal.create', prior.grants['goal.create'], prior.successors['goal.create']));
}

export function matchesCallerGrant(grant: CallerGrant, claims: CallerGrantReissueClaims, operation: CallerGrantOperation) {
  const { action, purpose } = callerGrantOperations[operation];
  const { grantee, grantor, granteeScope, capability } = grant;
  const { resource } = capability;
  return sameSubject(grantee, claims.owner) && sameSubject(grantor, claims.owner)
    && sameScope(granteeScope, claims.path.scope) && resource.kind === 'goal'
    && sameScope(resource.scope, claims.path.scope) && resource.resourceId === claims.path.goalId
    && capability.action === action && capability.purpose === purpose && !capability.exportAllowed && !grant.delegationAllowed;
}

export function callerGrantRef(grant: CallerGrant) {
  const { grantId, revision, revokeEpoch } = grant;
  return { grantId, revision, revokeEpoch };
}

export function callerGrantSuccessorId(proofDigest: string, operation: CallerGrantOperation) {
  return 'g5-caller-' + canonicalDigest({ proofDigest, operation });
}
