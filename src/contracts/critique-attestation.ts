// #575 TGP-P2a: the critique attestation a pinned verifier signs for one Telegram review ticket's Duyệt
// (design night/tgfull-design.md §3 option A). The Telegram principal never exports evidence: an independent worker
// principal runs the full plan critique and signs this receipt; `Commands` re-checks every binding against the locked
// ticket and head, and PostgreSQL consumes it once. Ed25519 over the ASCII of the canonical digest, like other receipts.
import { z } from 'zod';
import { canonicalDigest } from './digests.ts';
import { verifyIssuerProof } from './delegation-envelope.ts';
import { GrantRefSchema } from './expansion.ts';
import { digest, GoalPathSchema, id, revision, ScopeSchema, SubjectSchema, timestamp, version } from './scope.ts';

export const CRITIQUE_VERIFY_PURPOSE = 'critique-verify';
/** Design §5 decision 4: a critique receipt lives at most 5 minutes, and never past a parent deadline. */
export const CRITIQUE_ATTESTATION_TTL_MS = 5 * 60_000;

const ascending = (values: readonly string[]) => values.every((value, index) => index === 0 || values[index - 1]! < value);
const signature = z.string().regex(/^[A-Za-z0-9_-]{85}[AQgw]$/u);

export const CritiqueAttestationClaimsSchema = z.strictObject({
  version, kind: z.literal('critique-attestation'), attestationId: id, nonce: digest,
  environmentId: id, policyDigest: digest,
  goal: GoalPathSchema, owner: SubjectSchema,
  ticket: z.strictObject({
    reviewId: z.uuid(), digest, sessionId: id, telegramDigest: digest, commandRevision: revision, expiresAt: timestamp,
  }),
  decision: z.literal('approve'),
  plan: z.strictObject({
    planId: id, revision, digest, scopeEpoch: revision,
    baseRevisions: z.array(id).min(1).max(128).refine(ascending, 'base revisions must be strictly ascending'),
  }),
  digests: z.strictObject({ effectiveConfigDigest: digest, grantSnapshotDigest: digest, budgetPolicyDigest: digest }),
  critique: z.strictObject({
    scheduleDigest: digest, manifestDigest: digest, requirementsDigest: digest, historyDigest: digest,
    // P0/P1 finding closures read back at attest (fix SHA, verification receipt); the Duyệt reads them again and compares.
    closureDigest: digest, freshUntil: timestamp,
  }),
  // The authoritative row watermark of every scheduled and cited source (0107 v2.critique_evidence_fence).
  evidence: z.strictObject({ fenceDigest: digest, freshUntil: timestamp }),
  verifier: z.strictObject({
    subject: SubjectSchema, scope: ScopeSchema, membershipEpoch: revision, pinId: id, keyDigest: digest, pinEpoch: revision,
    purpose: z.literal(CRITIQUE_VERIFY_PURPOSE),
    grant: z.strictObject({ ref: GrantRefSchema, resourceScope: ScopeSchema, brainId: id, expiresAt: timestamp }),
  }),
  gate: z.strictObject({ killEpoch: revision }),
  issuedAt: timestamp, expiresAt: timestamp,
}).superRefine((claims, context) => {
  const issued = Date.parse(claims.issuedAt);
  const expires = Date.parse(claims.expiresAt);
  const fail = (message: string, path: string[]) => context.addIssue({ code: 'custom', message, path });
  if (!(issued < expires) || expires - issued > CRITIQUE_ATTESTATION_TTL_MS) fail('attestation lifetime', ['expiresAt']);
  for (const parent of [claims.ticket.expiresAt, claims.critique.freshUntil, claims.evidence.freshUntil, claims.verifier.grant.expiresAt]) {
    if (expires > Date.parse(parent)) fail('attestation outlives a parent deadline', ['expiresAt']);
  }
});
export type CritiqueAttestationClaims = z.infer<typeof CritiqueAttestationClaimsSchema>;

export const CritiqueAttestationProofSchema = z.strictObject({ spki: z.string().regex(/^[A-Za-z0-9_-]{40,200}$/u), signature });
export const SignedCritiqueAttestationSchema = z.strictObject({
  claims: CritiqueAttestationClaimsSchema, proof: CritiqueAttestationProofSchema,
});
export type SignedCritiqueAttestation = z.infer<typeof SignedCritiqueAttestationSchema>;

export const critiqueAttestationDigest = (claims: CritiqueAttestationClaims) => canonicalDigest(claims);

/** True only when the proof's SPKI hashes to `keyDigest` and its Ed25519 signature covers the claims digest. */
export function verifyCritiqueAttestation(signed: SignedCritiqueAttestation, keyDigest: string) {
  return signed.claims.verifier.keyDigest === keyDigest
    && verifyIssuerProof(critiqueAttestationDigest(signed.claims), signed.proof, keyDigest);
}

/** Latest instant an attestation issued at `now` may live: 5 minutes, cut by every parent deadline. */
export function clampCritiqueAttestationExpiry(now: string, parents: readonly string[]): string | null {
  const start = Date.parse(now);
  const deadline = Math.min(start + CRITIQUE_ATTESTATION_TTL_MS, ...parents.map(value => Date.parse(value)));
  return Number.isFinite(deadline) && deadline > start ? new Date(deadline).toISOString() : null;
}

/** What the decision transaction derives itself from the locked ticket, head, live plan and critique ledger. */
export type CritiqueAttestationExpected = {
  environmentId: string; goal: z.infer<typeof GoalPathSchema>; owner: z.infer<typeof SubjectSchema>;
  ticket: CritiqueAttestationClaims['ticket']; plan: CritiqueAttestationClaims['plan'];
  digests: CritiqueAttestationClaims['digests'];
  critique: Omit<CritiqueAttestationClaims['critique'], 'freshUntil'>;
  // Subjects the verifier must not be: the Owner, the plan author, every critic, every enrolled builder/issuer.
  excluded: readonly z.infer<typeof SubjectSchema>[];
};

const sameSubject = (a: z.infer<typeof SubjectSchema>, b: z.infer<typeof SubjectSchema>) =>
  a.actorId === b.actorId || a.principalId === b.principalId;

/**
 * The first binding of `claims` that differs from what the decision transaction observed, or null. Every field is
 * compared by canonical digest so no projection can drift. Callers deny on any non-null result.
 */
export function critiqueAttestationMismatch(claims: CritiqueAttestationClaims, expected: CritiqueAttestationExpected) {
  const same = (a: unknown, b: unknown) => canonicalDigest(a) === canonicalDigest(b);
  if (claims.environmentId !== expected.environmentId) return 'environment';
  if (!same(claims.goal, expected.goal)) return 'goal';
  if (!same(claims.owner, expected.owner)) return 'owner';
  if (!same(claims.ticket, expected.ticket)) return 'ticket';
  if (!same(claims.plan, expected.plan)) return 'plan';
  if (!same(claims.digests, expected.digests)) return 'digests';
  const { scheduleDigest, manifestDigest, requirementsDigest, historyDigest, closureDigest } = claims.critique;
  if (!same({ scheduleDigest, manifestDigest, requirementsDigest, historyDigest, closureDigest }, expected.critique)) return 'critique';
  if (expected.excluded.some(subject => sameSubject(subject, claims.verifier.subject))) return 'verifier_not_independent';
  return null;
}
