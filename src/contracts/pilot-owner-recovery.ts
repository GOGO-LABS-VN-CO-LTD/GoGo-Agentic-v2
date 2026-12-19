import { verify } from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import { z } from 'zod';
import { canonicalize } from './digests.ts';
import { digest, EvidenceRefSchema, GoalPathSchema, id, revision, RunPathSchema, SubjectSchema, version } from './scope.ts';

const common = { version, environmentId: id, policyDigest: digest, owner: SubjectSchema, expiresAt: z.iso.datetime() };
export const ReleaseStoppedClaimClaims = z.strictObject({
  ...common, action: z.literal('release-stopped-claim'), path: RunPathSchema, scopeEpoch: revision,
  attemptId: digest, requestId: id, requestDigest: digest, leaseId: id, leaseEpoch: revision.min(1),
  // The scheduler's digest covers both the verified stop receipt and the saved denial evidence ref.
  evidenceDigest: digest,
  publicationProofDigest: digest.optional(),
});

export const StoppedClaimReleaseReceipt = ReleaseStoppedClaimClaims.omit({ expiresAt: true, publicationProofDigest: true }).extend({
  status: z.literal('cancelled'), proofDigest: digest, from: z.literal('leased'), to: z.literal('cancelled'),
});

export const CloseUnadmittedGoalClaims = z.strictObject({
  ...common, action: z.literal('close-unadmitted-goal'), path: GoalPathSchema, planId: id, planDigest: digest,
  approvalId: id, scopeEpoch: revision, workflowKey: digest, lineage: z.uuid(), generation: revision,
  revision: revision.min(1).max(Number.MAX_SAFE_INTEGER - 2),
  cursor: z.strictObject({ sequence: revision.min(1), token: digest }),
  reason: EvidenceRefSchema, evidence: EvidenceRefSchema,
});

export const PilotOwnerRecoveryClaims = z.discriminatedUnion('action', [ReleaseStoppedClaimClaims, CloseUnadmittedGoalClaims]);
export type PilotOwnerRecoveryClaims = z.infer<typeof PilotOwnerRecoveryClaims>;
export const SignedPilotOwnerRecovery = z.strictObject({
  claims: PilotOwnerRecoveryClaims,
  signature: z.string().regex(/^[A-Za-z0-9_-]{85}[AQgw]$/u),
});

export function pilotOwnerRecoveryBytes(claims: PilotOwnerRecoveryClaims) {
  return Buffer.from(canonicalize(claims.version, claims), 'utf8');
}

export function verifyPilotOwnerRecovery(proof: z.infer<typeof SignedPilotOwnerRecovery>, key: KeyObject) {
  return key.asymmetricKeyType === 'ed25519'
    && verify(null, pilotOwnerRecoveryBytes(proof.claims), key, Buffer.from(proof.signature, 'base64url'));
}
