// #575 TGP-P2a: the critique verifier. An independent worker principal (channel `worker`, the existing
// `evidence.export` allowlist, its own export grant) reads one Telegram review ticket, runs the FULL current plan
// critique with its own context, and signs a short-lived attestation the Owner's Duyệt consumes once. It reads the
// evidence fence before and after the critique and signs only when nothing moved in between. The fence covers the
// source rows and the verifier's own grants over them (0107 v2.critique_evidence_fence); P0/P1 finding closures are read
// back here and again by the Duyệt (#575 F-01, F-03).
import { randomBytes, randomUUID } from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import { z } from 'zod';
import {
  clampCritiqueAttestationExpiry, CRITIQUE_VERIFY_PURPOSE, critiqueAttestationDigest, CritiqueAttestationClaimsSchema,
  critiqueAttestationMismatch, verifyCritiqueAttestation,
} from '../contracts/critique-attestation.ts';
import type { CritiqueAttestationClaims, SignedCritiqueAttestation } from '../contracts/critique-attestation.ts';
import { issuerProof } from '../contracts/delegation-envelope.ts';
import { PlanVersionSchema } from '../contracts/domain.ts';
import { GrantRefSchema } from '../contracts/expansion.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { deny, digest, id, revision, ScopeSchema, SubjectSchema, timestamp } from '../contracts/scope.ts';
import type { GoalPath, Subject } from '../contracts/scope.ts';
import { resolvePlanBindings } from '../persistence/commands.ts';
import type { ResolvePlanDigests } from '../persistence/commands.ts';
import { expectedCritiqueAttestation, spkiDigest, TicketBindingSchema } from '../persistence/critique-attestation.ts';
import { scopeKey } from '../persistence/postgres.ts';
import type { Sql } from '../persistence/postgres.ts';
import { planCritiqueChecks, readPlanCritiqueEvidence } from './critique-ledger.ts';

const FenceSchema = z.strictObject({ complete: z.boolean(), digest, freshUntil: timestamp.nullable(), sources: z.number().int().min(0) });
const ContextSchema = z.strictObject({
  now: timestamp, environmentId: id, policyDigest: digest,
  // The open ticket's signed fields and digest; never its callback tokens (#575 F-04).
  ticket: TicketBindingSchema.omit({ digest: true }), ticketDigest: digest, consumed: z.boolean(),
  head: z.strictObject({ planId: id.nullable(), revision: revision, scopeEpoch: revision }).nullable(),
  plan: z.unknown(), planDigest: digest.nullable(),
  owner: SubjectSchema.nullable(), gateOpen: z.boolean().nullable(), killEpoch: z.coerce.number().pipe(revision).nullable(),
  pin: z.strictObject({ pinId: id, keyDigest: digest, epoch: z.coerce.number().pipe(revision) }),
  membershipEpoch: z.coerce.number().pipe(revision).nullable(),
  roles: z.array(z.strictObject({ subject: SubjectSchema.nullish(), keyDigest: z.string().nullish() })),
  fence: FenceSchema.nullable(),
});
type VerifierView = z.infer<typeof ContextSchema>;

export const CritiqueVerifierGrantSchema = z.strictObject({
  ref: GrantRefSchema, resourceScope: ScopeSchema, brainId: id, expiresAt: timestamp,
});

export type CritiqueVerifierConfig = {
  // The deployment this verifier was commissioned for; a context from another deployment is refused.
  environmentId: string;
  // The verifier's worker context: channel `worker`, role `service`, its own subject.
  context: TenantContext;
  // A transaction bound to that context (tenant settings set); every SQL read and the record run inside one.
  session<T>(work: (sql: Sql) => Promise<T>): Promise<T>;
  // Exports the critique sources with the verifier's own grant (never the Telegram principal's). The collector behind it
  // must decide export consent from that live export grant (`export_allowed`), the only consent the fence watches.
  resolvePlanDigests: ResolvePlanDigests;
  key: { privateKey: KeyObject; publicKey: KeyObject };
  grant: z.infer<typeof CritiqueVerifierGrantSchema>;
};

const sameSubject = (a: Subject, b: Subject | null | undefined) => !!b && (a.actorId === b.actorId || a.principalId === b.principalId);

/** Reasons the verifier refuses before running anything. Exported for the unit matrix. */
export function verifierRefusal(view: VerifierView, verifier: Subject, keyDigest: string, environmentId: string): string | null {
  if (view.environmentId !== environmentId) return 'environment';
  if (view.pin.keyDigest !== keyDigest) return 'pin';
  if (view.consumed) return 'ticket';
  if (view.gateOpen !== true || view.killEpoch == null) return 'killed';
  if (view.membershipEpoch == null) return 'membership';
  if (!view.fence?.complete || !view.fence.freshUntil) return 'evidence';
  if (sameSubject(verifier, view.owner)) return 'verifier_not_independent';
  if (view.roles.some(role => sameSubject(verifier, role.subject) || role.keyDigest === keyDigest)) return 'verifier_not_independent';
  return null;
}

export class CritiqueVerifier {
  readonly #config: CritiqueVerifierConfig;
  readonly #keyDigest: string;
  readonly #grant: z.infer<typeof CritiqueVerifierGrantSchema>;

  constructor(config: CritiqueVerifierConfig) {
    const { context } = config;
    if (context.channel !== 'worker' || context.principal.role !== 'service') throw new Error('critique verifier must be a worker service principal');
    this.#config = config;
    this.#grant = CritiqueVerifierGrantSchema.parse(config.grant);
    this.#keyDigest = spkiDigest(config.key.publicKey.export({ format: 'der', type: 'spki' }).toString('base64url'));
  }

  #read(goal: GoalPath, reviewId: string) {
    return this.#config.session(async sql => ContextSchema.parse((await sql.query(
      'SELECT v2.critique_attestation_context($1,$2,$3) AS view', [scopeKey(goal.scope), goal.goalId, reviewId])).rows[0]?.view));
  }

  /** Runs the full critique for one ticket and records a signed attestation. Denies on any refusal or moved fence. */
  async attest(goal: GoalPath, reviewId: string): Promise<SignedCritiqueAttestation> {
    const { context } = this.#config;
    const verifier = context.principal.subject;
    const before = await this.#read(goal, reviewId);
    const refusal = verifierRefusal(before, verifier, this.#keyDigest, this.#config.environmentId);
    if (refusal) return deny('critique_verifier_' + refusal);
    const ticket = { ...before.ticket, digest: before.ticketDigest };
    const plan = PlanVersionSchema.parse(before.plan);
    if (before.head?.planId !== plan.path.planId || ticket.plan.path.planId !== plan.path.planId) return deny('critique_verifier_plan');
    // The FULL current critique, with the verifier's own context and export grant: the three digests, the ledger, the
    // freshness, the requirement mapping, the questions, and every evidence read (manifest, acceptance, citations).
    const { review, digests } = await resolvePlanBindings(context, plan.path, this.#config.resolvePlanDigests);
    if (plan.effectiveConfigDigest !== digests.effectiveConfigDigest || plan.grantSnapshotDigest !== digests.grantSnapshotDigest
        || plan.budgetPolicyDigest !== digests.budgetPolicyDigest) return deny('stale_plan_binding');
    const checks = await this.#config.session(sql => planCritiqueChecks(sql, plan, review));
    if (!review) return deny('planning_review_authority_unavailable');
    const closureDigest = await readPlanCritiqueEvidence(context, plan, review, checks, false, true, this.#grant);
    if (closureDigest === null) return deny('independent_plan_critique_required');
    const after = await this.#read(goal, reviewId);
    const fence = after.fence;
    if (verifierRefusal(after, verifier, this.#keyDigest, this.#config.environmentId) || !fence?.freshUntil
        || fence.digest !== before.fence?.digest || after.planDigest !== before.planDigest
        || after.ticketDigest !== before.ticketDigest) return deny('critique_verifier_moved');
    const expected = expectedCritiqueAttestation(after.environmentId, { plan, checks }, ticket, closureDigest);
    const expiresAt = clampCritiqueAttestationExpiry(after.now, [ticket.expiresAt, checks.schedule.freshUntil,
      fence.freshUntil, this.#grant.expiresAt]);
    if (!expiresAt) return deny('critique_verifier_expired');
    const claims: CritiqueAttestationClaims = CritiqueAttestationClaimsSchema.parse({
      version: 1, kind: 'critique-attestation', attestationId: `ca-${randomUUID()}`, nonce: randomBytes(32).toString('hex'),
      environmentId: after.environmentId, policyDigest: after.policyDigest, goal, owner: expected.owner,
      ticket: expected.ticket, decision: 'approve', plan: expected.plan, digests: expected.digests,
      critique: { ...expected.critique, freshUntil: checks.schedule.freshUntil },
      evidence: { fenceDigest: fence.digest, freshUntil: fence.freshUntil },
      verifier: { subject: verifier, scope: context.principal.scope, membershipEpoch: after.membershipEpoch, pinId: after.pin.pinId,
        keyDigest: this.#keyDigest, pinEpoch: after.pin.epoch, purpose: CRITIQUE_VERIFY_PURPOSE, grant: this.#grant },
      gate: { killEpoch: after.killEpoch }, issuedAt: after.now, expiresAt,
    });
    const mismatch = critiqueAttestationMismatch(claims, expected);
    if (mismatch) return deny('critique_verifier_' + mismatch);
    const signed = { claims, proof: issuerProof(critiqueAttestationDigest(claims), this.#config.key) };
    if (!verifyCritiqueAttestation(signed, this.#keyDigest)) return deny('critique_verifier_signature');
    await this.#config.session(sql => sql.query('SELECT v2.record_critique_attestation($1::jsonb,$2::jsonb) AS receipt',
      [JSON.stringify(claims), JSON.stringify(signed.proof)]));
    return signed;
  }
}
