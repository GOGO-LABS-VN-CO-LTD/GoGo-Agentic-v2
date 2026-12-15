import { verify, type KeyObject } from 'node:crypto';
import { z } from 'zod';
import { canonicalDigest } from '../src/contracts/digests.ts';
import { digest, GoalPathSchema, id, SubjectSchema, timestamp } from '../src/contracts/scope.ts';

const common = {
  version: z.literal(1), action: z.literal('issue-grant'), environmentId: id, policyDigest: digest,
  path: GoalPathSchema, grantId: id, grantee: SubjectSchema, issuedAt: timestamp,
};

export const pilotGrantClaims = z.discriminatedUnion('kind', [
  z.strictObject({ ...common, kind: z.literal('builder-usage'), costCenterId: id }),
  z.strictObject({ ...common, kind: z.literal('verification'), planId: id, taskId: id, expiresAt: timestamp }),
]);

export const signedPilotGrant = z.strictObject({
  claims: pilotGrantClaims, signature: z.string().regex(/^[A-Za-z0-9_-]{85}[AQgw]$/u),
});

export function pilotGrantBytes(claims: z.infer<typeof pilotGrantClaims>) {
  return Buffer.from(canonicalDigest(claims), 'ascii');
}

export function pilotGrantExpiry(claims: z.infer<typeof pilotGrantClaims>) {
  return claims.kind === 'verification' ? claims.expiresAt
    : new Date(Date.parse(claims.issuedAt) + 24 * 60 * 60_000).toISOString();
}

export function verifyPilotGrant(proof: z.infer<typeof signedPilotGrant>, key: KeyObject) {
  return key.asymmetricKeyType === 'ed25519'
    && verify(null, pilotGrantBytes(proof.claims), key, Buffer.from(proof.signature, 'base64url'));
}
