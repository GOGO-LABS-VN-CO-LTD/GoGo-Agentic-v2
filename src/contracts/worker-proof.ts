import { verify } from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import { z } from 'zod';
import { canonicalDigest } from './digests.ts';
import { digest, id, ProductSchema, SubjectSchema } from './scope.ts';

// A signed identity proof: the G5 pilot's Owner and worker credentials (tools/g5-pilot.ts) and, from I6d 5b-2A
// (tgp1b-i6d5b2-ruling.md Q1b), the production Telegram reasoning worker's. The issuer signs the canonical digest of the
// claims with Ed25519; the verifier pins the issuer's public key and checks every claim against its own commission.
export const SignedIdentityClaimsSchema = z.strictObject({
  channel: z.enum(['cli', 'worker']), externalId: z.string().min(1).max(512),
  sessionId: id, subject: SubjectSchema, scope: ProductSchema, environmentId: id,
  policyDigest: digest, expiresAt: z.iso.datetime(),
});
export type SignedIdentityClaims = z.infer<typeof SignedIdentityClaimsSchema>;
export const SignedIdentityProofSchema = z.strictObject({ claims: SignedIdentityClaimsSchema,
  signature: z.string().regex(/^[A-Za-z0-9_-]{86}$/u) });
export type SignedIdentityProof = z.infer<typeof SignedIdentityProofSchema>;

// The longest remaining lifetime a proof may carry, checked on every use: the issuer renews with a new session.
export const signedIdentityMaxTtlMs = 30 * 60_000;

// The signature over the claims' canonical digest, under an Ed25519 key, with a remaining lifetime in (0, 30 min].
// Binding checks (channel, externalId, subject, scope, environment, policy) are the caller's: they differ per verifier.
export function signedIdentityProofValid(key: KeyObject, proof: SignedIdentityProof, now = Date.now()) {
  const ttl = Date.parse(proof.claims.expiresAt) - now;
  return key.asymmetricKeyType === 'ed25519' && ttl > 0 && ttl <= signedIdentityMaxTtlMs
    && verify(null, Buffer.from(canonicalDigest(proof.claims), 'ascii'), key, Buffer.from(proof.signature, 'base64url'));
}
