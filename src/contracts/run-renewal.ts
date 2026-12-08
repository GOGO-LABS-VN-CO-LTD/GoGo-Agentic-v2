import { z } from 'zod';
import { canonicalize } from './digests.ts';
import { GrantRefSchema } from './expansion.ts';
import { digest, expiresAfter, id, revision, SubjectSchema, timestamp, version } from './scope.ts';

const productScopeId = z.string().refine(value => {
  const [kind, ...parts] = value.split('|');
  return kind === 'organization' && parts.length === 3 && parts.every(part => id.safeParse(part).success);
}, 'invalid_product_scope_id');

const command = 'RenewRunAuthorization';

export const RenewRunAuthorizationSchema = z.strictObject({
  version, environmentId: id, scopeId: productScopeId, logicalRunId: id, requestRevision: revision,
  planDigest: digest, approvalId: id, predecessorGrantRef: GrantRefSchema, successorGrantRef: GrantRefSchema,
  grantee: SubjectSchema, capabilityDigest: digest, allowedActionsDigest: digest, resourceDigest: digest,
  policyVersion: id, scopeEpoch: revision, denyWatermark: revision, budgetLimitRef: id,
  notBefore: timestamp, expiresAt: timestamp, nonce: id, commandId: id, expectedGeneration: revision,
}).refine(claims => expiresAfter(claims.notBefore, claims.expiresAt), 'invalid_renewal_window')
  .refine(claims => claims.predecessorGrantRef.grantId !== claims.successorGrantRef.grantId, 'successor_grant_id_required');

export const SignedRunRenewalSchema = z.strictObject({
  claims: RenewRunAuthorizationSchema,
  signature: z.string().regex(/^[A-Za-z0-9_-]{85}[AQgw]$/u),
});

export function runRenewalBytes(claims: z.infer<typeof RenewRunAuthorizationSchema>): Buffer {
  return Buffer.from(canonicalize(claims.version, { command, claims }), 'utf8');
}
