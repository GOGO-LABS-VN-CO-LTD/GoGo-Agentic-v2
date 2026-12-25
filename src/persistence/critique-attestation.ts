// #575 TGP-P2a: persistence for the critique attestation of a Telegram Duyệt (migration 0107). The verifier records a
// signed receipt; the Telegram Owner's decision transaction verifies it in Node and PostgreSQL consumes it once, after
// rechecking pin, membership, export grant, kill gate, ticket, plan and the evidence fence against current rows.
import { createHash } from 'node:crypto';
import { z } from 'zod';
import {
  CritiqueAttestationProofSchema, critiqueAttestationMismatch, SignedCritiqueAttestationSchema, verifyCritiqueAttestation,
  type CritiqueAttestationExpected, type SignedCritiqueAttestation,
} from '../contracts/critique-attestation.ts';
import { canonicalDigest, planDigest } from '../contracts/digests.ts';
import { TelegramAddressSchema } from '../contracts/identity.ts';
import { deny, digest, id, revision, SubjectSchema } from '../contracts/scope.ts';
import type { Subject } from '../contracts/scope.ts';
import { critiqueHistoryDigest, findingClosureDigest } from '../planning/critique-ledger.ts';
import { ReviewTicket } from '../planning/owner-review.ts';
import type { CommandAuthority, TelegramCritiqueGate, TelegramCritiqueInput } from './commands.ts';
import { scopeKey, transaction, withConnection, withTimeout } from './postgres.ts';
import type { ConnectionPool, Sql } from './postgres.ts';

const CandidateSchema = z.strictObject({
  claims: z.unknown(), proof: CritiqueAttestationProofSchema,
  pin: z.strictObject({ keyDigest: digest, epoch: z.coerce.number().pipe(revision), revoked: z.boolean() }),
});

/**
 * The ticket fields an attestation signs, plus the ticket digest. The verifier receives exactly these from
 * v2.critique_attestation_context (never the callback tokens); the Owner's transaction derives them from its ticket.
 */
export const TicketBindingSchema = ReviewTicket.pick({ reviewId: true, owner: true, sessionId: true, commandRevision: true, expiresAt: true })
  .extend({ telegram: TelegramAddressSchema, plan: ReviewTicket.shape.plan.unwrap(), digest });
export type TicketBinding = z.infer<typeof TicketBindingSchema>;

export function ticketBinding(ticket: ReviewTicket): TicketBinding {
  if (!ticket.telegram || !ticket.plan) return deny('critique_attestation_binding');
  const { reviewId, owner, sessionId, telegram, commandRevision, expiresAt, plan } = ticket;
  return { reviewId, owner, sessionId, telegram, commandRevision, expiresAt, plan, digest: canonicalDigest(ticket) };
}

/** The plan's base revisions, strictly ascending: the "base" a Duyệt binds besides plan and revision. */
export const planBaseRevisions = (plan: TelegramCritiqueInput['plan']) =>
  [...new Set(plan.tasks.map(task => task.baseRevision))].sort();

/** Subjects a critique verifier may never be for this plan: the Owner, the plan author and every critic. */
export function critiqueExcludedSubjects(plan: TelegramCritiqueInput['plan'], owner: Subject,
  records: TelegramCritiqueInput['checks']['records']): Subject[] {
  const critics = records.flatMap(({ entry }) => entry.kind === 'verdict' ? [entry.critique.reviewer] : []);
  return [owner, plan.planning.author.subject, ...critics];
}

/** Everything the decision transaction derives itself and the attestation must match exactly. */
export function expectedCritiqueAttestation(environmentId: string, input: Pick<TelegramCritiqueInput, 'plan' | 'checks'>,
  ticket: TicketBinding, closureDigest: string): CritiqueAttestationExpected {
  const { plan, checks } = input;
  return {
    environmentId, goal: { scope: plan.path.scope, goalId: plan.path.goalId }, owner: ticket.owner,
    ticket: { reviewId: ticket.reviewId, digest: ticket.digest, sessionId: ticket.sessionId,
      telegramDigest: canonicalDigest(ticket.telegram), commandRevision: ticket.commandRevision, expiresAt: ticket.expiresAt },
    plan: { planId: plan.path.planId, revision: plan.revision, digest: planDigest(plan), scopeEpoch: plan.scopeEpoch,
      baseRevisions: planBaseRevisions(plan) },
    digests: { effectiveConfigDigest: plan.effectiveConfigDigest, grantSnapshotDigest: plan.grantSnapshotDigest,
      budgetPolicyDigest: plan.budgetPolicyDigest },
    critique: { scheduleDigest: canonicalDigest(checks.schedule), manifestDigest: checks.schedule.manifestDigest,
      requirementsDigest: checks.schedule.requirementsDigest, historyDigest: critiqueHistoryDigest(checks.records), closureDigest },
    excluded: critiqueExcludedSubjects(plan, ticket.owner, checks.records),
  };
}

/** Node half of the consumer: signature over the pinned key, pin epoch, and every binding. Returns the claims. */
export function verifiedCritiqueCandidate(environmentId: string, input: TelegramCritiqueInput, row: unknown,
  closureDigest: string): SignedCritiqueAttestation {
  const candidate = CandidateSchema.safeParse(row);
  if (!candidate.success) return deny('critique_attestation_required');
  const signed = SignedCritiqueAttestationSchema.safeParse({ claims: candidate.data.claims, proof: candidate.data.proof });
  if (!signed.success) return deny('critique_attestation_invalid');
  const { pin } = candidate.data;
  if (pin.revoked || pin.epoch !== signed.data.claims.verifier.pinEpoch || !verifyCritiqueAttestation(signed.data, pin.keyDigest)) {
    return deny('critique_attestation_signature');
  }
  const expected = expectedCritiqueAttestation(environmentId, input, ticketBinding(input.ticket), closureDigest);
  const mismatch = critiqueAttestationMismatch(signed.data.claims, expected);
  if (mismatch) return deny('critique_attestation_' + mismatch);
  return signed.data;
}

/**
 * The production Telegram critique gate. Runs inside the approval transaction under the Goal head lock: reads the
 * newest open attestation of this ticket, reads the P0/P1 finding closures back again (no evidence export), verifies
 * the attestation in Node, then PostgreSQL rechecks the SQL-visible bindings (fence included, pin row locked) and
 * consumes it. Any failure denies; the transaction then writes no approval.
 */
export function critiqueAttestationGate(environmentId: string): TelegramCritiqueGate {
  const environment = id.parse(environmentId);
  return {
    async consume(sql: Sql, input: TelegramCritiqueInput) {
      const { context, plan, ticket, commandId, review, checks } = input;
      if (context.channel !== 'gogo_telegram' || !ticket.telegram || !ticket.plan) return deny('critique_attestation_binding');
      const keys = [scopeKey(plan.path.scope), plan.path.goalId, ticket.reviewId] as const;
      const row = (await sql.query('SELECT v2.critique_attestation_candidate($1,$2,$3) AS candidate', [...keys])).rows[0]?.candidate;
      if (row == null) return deny('critique_attestation_required');
      const closures = await withTimeout(signal => findingClosureDigest(context, plan, review, checks.records, signal),
        4_500, 'planning_evidence_timeout');
      const signed = verifiedCritiqueCandidate(environment, input, row, closures);
      const result = (await sql.query('SELECT v2.consume_critique_attestation($1,$2,$3,$4,$5) AS result',
        [...keys, signed.claims.attestationId, id.parse(commandId)])).rows[0]?.result;
      if (result !== 'consumed') return deny('critique_attestation_' + z.string().regex(/^[a-z_]+$/u).catch('unavailable').parse(result));
    },
  };
}

/**
 * #575 F-07 startup check for a Telegram entry: given the decisions its OwnerReview acts on, a profile that accepts
 * Duyệt (`approve`, which every Telegram entry accepts today, callbacks opt-in or not) must carry a critique gate, or the
 * entry refuses to start instead of denying every Duyệt at run time. The decision path stays fail-closed either way.
 */
export function requireTelegramCritiqueGate(authority: Pick<CommandAuthority, 'telegramCritique'>,
  decisions: readonly string[]) {
  if (decisions.includes('approve') && !authority.telegramCritique) throw new Error('telegram_critique_gate_required');
}

const PinReceiptSchema = z.strictObject({ pinId: id, keyDigest: digest, epoch: revision, enrolledAt: z.iso.datetime() });
const PinRevocationSchema = z.strictObject({ pinId: id, epoch: revision, revokedAt: z.iso.datetime() });

/** SHA-256 of the DER SubjectPublicKeyInfo, the digest every pinned key uses. */
export const spkiDigest = (spki: string) => createHash('sha256').update(Buffer.from(spki, 'base64url')).digest('hex');

/**
 * Commissioning enrolls the verifier's pin with the Owner-checked fingerprint. The SQL entry refuses a key equal to the
 * Owner, worker or any envelope role pin and a subject that is an envelope builder/issuer or not an active service.
 */
export async function enrollCritiqueVerifierPin(provision: ConnectionPool, input: {
  pinId: string; memberScope: string; subject: Subject; keyDigest: string;
}) {
  const subject = SubjectSchema.parse(input.subject);
  const keyDigest = digest.parse(input.keyDigest);
  return withConnection(provision, client => transaction(client, async sql => {
    await sql.query('SET LOCAL ROLE v2_provision');
    const { rows } = await sql.query('SELECT v2.enroll_critique_verifier_pin($1,$2,$3,$4,$5) AS receipt',
      [id.parse(input.pinId), input.memberScope, subject.actorId, subject.principalId, keyDigest]);
    return PinReceiptSchema.parse(rows[0]?.receipt);
  }));
}

/** Revocation removes authority at once: every open attestation of the pin fails its epoch check. */
export async function revokeCritiqueVerifierPin(pool: ConnectionPool, pinId: string, role: 'v2_provision' | 'v2_runtime_admin') {
  return withConnection(pool, client => transaction(client, async sql => {
    await sql.query(role === 'v2_provision' ? 'SET LOCAL ROLE v2_provision' : 'SET LOCAL ROLE v2_runtime_admin');
    const { rows } = await sql.query('SELECT v2.revoke_critique_verifier_pin($1) AS receipt', [id.parse(pinId)]);
    return PinRevocationSchema.parse(rows[0]?.receipt);
  }));
}
