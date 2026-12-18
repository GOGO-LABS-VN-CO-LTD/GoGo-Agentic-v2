import { z } from 'zod';
import { canonicalize } from './digests.ts';
import { digest, EvidenceRefSchema, id, ProductSchema, revision, SubjectSchema, version } from './scope.ts';

export const G3WindowCloseClaimsSchema = z.strictObject({
  version, action: z.literal('close-window'), environmentId: id, policyDigest: digest,
  owner: SubjectSchema, scope: ProductSchema, runId: id, goalId: id, windowId: id,
  generation: revision, expiresAt: z.iso.datetime(), reason: EvidenceRefSchema, evidence: EvidenceRefSchema,
});

export const SignedG3WindowCloseSchema = z.strictObject({
  claims: G3WindowCloseClaimsSchema,
  signature: z.string().regex(/^[A-Za-z0-9_-]{85}[AQgw]$/u),
});

export function g3WindowCloseBytes(claims: z.infer<typeof G3WindowCloseClaimsSchema>) {
  return Buffer.from(canonicalize(claims.version, claims), 'utf8');
}
