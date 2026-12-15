import { z } from 'zod';
import { canonicalize } from './digests.ts';
import { digest, EvidenceRefSchema, GoalPathSchema, id, revision, SubjectSchema, version } from './scope.ts';

export const PreplanGoalCloseClaimsSchema = z.strictObject({
  version, action: z.literal('close-preplan-goal'), environmentId: id,
  path: GoalPathSchema.extend({ goalId: z.string().regex(/^g5-[0-9a-f]{64}$/u) }),
  owner: SubjectSchema, workflowKey: digest, lineage: z.uuid(), generation: revision,
  createCursor: z.strictObject({ sequence: z.literal(1), token: digest }),
  reason: EvidenceRefSchema, evidence: EvidenceRefSchema,
  fromPolicyDigest: digest.optional(), expiresAt: z.iso.datetime().optional(),
}).refine(claims => (claims.fromPolicyDigest === undefined) === (claims.expiresAt === undefined), {
  message: 'FROM policy and expiry must be signed together',
});

export const SignedPreplanGoalCloseSchema = z.strictObject({
  claims: PreplanGoalCloseClaimsSchema,
  signature: z.string().regex(/^[A-Za-z0-9_-]{85}[AQgw]$/u),
});

export type PreplanGoalCloseClaims = z.infer<typeof PreplanGoalCloseClaimsSchema>;

export function preplanGoalCloseBytes(claims: PreplanGoalCloseClaims) {
  return Buffer.from(canonicalize(claims.version, claims), 'utf8');
}
