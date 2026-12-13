import { z } from 'zod';
import { canonicalize } from './digests.ts';
import { GrantRefSchema, GrantSchema, type Grant } from './expansion.ts';
import { digest, id, PlanPathSchema, revision, sameScope, sameSubject, SubjectSchema, timestamp, version } from './scope.ts';

export const callerGrantReissueMaxTtlMs = 15 * 60_000;

export const callerGrantOperations = {
  'goal.control.owner': { action: 'control', purpose: 'execution' },
  'goal.read': { action: 'read', purpose: 'owner-review' },
} as const;
export type CallerGrantOperation = keyof typeof callerGrantOperations;

const predecessorRefs = z.strictObject({ 'goal.control.owner': GrantRefSchema, 'goal.read': GrantRefSchema });

export const CallerGrantReissueClaimsSchema = z.strictObject({
  version, action: z.literal('reissue-caller-grants'), environmentId: id, policyDigest: digest,
  transitionReceiptId: digest, owner: SubjectSchema, ownerEpoch: revision, path: PlanPathSchema,
  runId: id, logicalRunId: id, workflowLineage: z.uuid(), expectedGeneration: revision, planDigest: digest,
  approvalId: id, predecessors: predecessorRefs, nonce: id, issuedAt: timestamp, expiresAt: timestamp,
}).refine(({ issuedAt, expiresAt }) => {
  const ttl = Date.parse(expiresAt) - Date.parse(issuedAt);
  return ttl > 0 && ttl <= callerGrantReissueMaxTtlMs;
}, 'caller_reissue_window')
  .refine(({ predecessors }) => predecessors['goal.control.owner'].grantId !== predecessors['goal.read'].grantId,
    'caller_reissue_predecessors');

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

export const CallerGrantReissueReceiptSchema = z.strictObject({
  version, proofDigest: digest, fromPolicyDigest: digest, claims: CallerGrantReissueClaimsSchema,
  committedAt: timestamp,
  grants: z.strictObject({ 'goal.control.owner': directGrant, 'goal.read': directGrant }),
  successors: predecessorRefs,
});

export type CallerGrantReissueReceipt = z.infer<typeof CallerGrantReissueReceiptSchema>;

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
