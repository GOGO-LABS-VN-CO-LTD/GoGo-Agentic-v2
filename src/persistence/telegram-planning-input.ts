import { z } from 'zod';
import { lineageObservation } from '../context/artifacts.ts';
import type { Collected } from '../context/collection.ts';
import { Origin, ScopedEvidence } from '../context/collection.ts';
import { canonicalDigest, sha256 } from '../contracts/digests.ts';
import { GoalSchema } from '../contracts/domain.ts';
import { DocumentSchema } from '../contracts/expansion.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { deny, digest, EvidenceRefSchema, GoalPathSchema, id, revision, sameScope } from '../contracts/scope.ts';
import { telegramIntakeBrain, telegramIntakeEvidenceBytes } from '../planning/telegram-intake-evidence.ts';
import { directInputUses } from '../planning/telegram-planning-manifest.ts';
import type { PlanningClaimsBinding } from '../planning/telegram-planning-manifest.ts';
import type { ArtifactDecryptor } from './brain.ts';
import { transactionIO } from './postgres.ts';
import type { ConnectionBroker, Sql } from './postgres.ts';
import { telegramPlanningFenceKeys } from './telegram-planning-claim.ts';
import type { PlanningClaimRef } from './telegram-planning-claim.ts';
import { telegramIntakeRequestRevision } from './telegram-intake.ts';

// TGP-P1b (#574, tgp1b-intake-design.md §1): the claimed worker's one direct input, read through the 0128 definer under
// the Owner-signed, live direct-input authorization instead of the generic collector (the attempt holds no grant on the
// `telegram-intake` Brain). The definer returns the bound Goal, the stored ref, origin and complete pinned lineage; this
// reader rebuilds the canonical input from that Goal and the bound route and releases it only when its SHA-256 equals
// the stored ref. The provenance is the generic reader's projection of the same lineage, so the manifest entry is
// byte-identical to what a collector would have produced.
export type DirectInputUse = (typeof directInputUses)[number];
export const claimedDirectInputCodes = ['claimed_direct_input_denied', 'claimed_direct_input_revision',
  'claimed_direct_input_binding', 'claimed_direct_input_digest', 'claimed_direct_input_expired'] as const;

const DirectInputFacts = z.strictObject({
  authorizationId: id, requestRevision: revision,
  goal: z.strictObject({ path: GoalPathSchema, objective: GoalSchema.shape.objective, createdAt: GoalSchema.shape.createdAt }),
  evidence: z.strictObject({ brain: id, ref: EvidenceRefSchema }),
  origin: Origin,
  rows: z.array(z.strictObject({ body: DocumentSchema, document_revision: revision, acl_revision: revision,
    expires_at: z.string().transform(value => new Date(value)).pipe(z.date()), source_digest: digest })).min(1),
});

// The session each use runs under: disclosure to a signed destination is an export (purpose verify); citation is a read
// (purpose reason). The definer refuses any other pairing.
// The shared recovery lock (171,2) first, as every claimed planning read: the lock order the fence keys continue.
export const directInputRequest = (use: DirectInputUse) => use === 'citation'
  ? { action: 'read', purpose: 'reason', recoveryShared: true } as const
  : { action: 'export', purpose: 'verify', recoveryShared: true } as const;

// On the caller's transaction, which must run under `directInputRequest(use)` as the attempt's worker.
export async function readClaimedDirectInput(sql: Sql, worker: TenantContext, binding: PlanningClaimsBinding,
  claim: Pick<PlanningClaimRef, 'attemptId' | 'planId' | 'grantId'>, use: DirectInputUse, now = Date.now()): Promise<Collected & {
    authorizationId: string }> {
  for (const key of telegramPlanningFenceKeys(binding)) {
    await sql.query('SELECT pg_advisory_xact_lock_shared(hashtextextended($1, 0))', [key]);
  }
  const raw: unknown = (await sql.query('SELECT v2.telegram_planning_direct_input($1,$2,$3,$4) AS facts',
    [id.parse(claim.attemptId), id.parse(claim.planId), id.parse(claim.grantId), z.enum(directInputUses).parse(use)])).rows[0]?.facts;
  if (raw == null) throw new Error('claimed_direct_input_denied');
  return { ...directInputCollected(DirectInputFacts.parse(raw), worker, binding, now) };
}

// The canonical input rebuilt from the definer's facts and released only when its SHA-256 equals the stored ref.
function directInputCollected(facts: z.infer<typeof DirectInputFacts>, worker: TenantContext, binding: PlanningClaimsBinding,
  now: number): Collected & { authorizationId: string } {
  // The supported direct request revision is the one whose canonical bytes this release builds.
  if (facts.requestRevision !== telegramIntakeRequestRevision) throw new Error('claimed_direct_input_revision');
  const scope = worker.principal.scope;
  const { path } = facts.goal;
  if (scope.kind !== 'organization' || !sameScope(path.scope, scope) || facts.evidence.brain !== telegramIntakeBrain
      || facts.evidence.ref.evidenceId !== path.goalId || facts.origin.kind !== 'input') throw new Error('claimed_direct_input_binding');
  const bytes = telegramIntakeEvidenceBytes(facts.goal, binding.route);
  if (sha256(bytes) !== facts.evidence.ref.digest) throw new Error('claimed_direct_input_digest');
  const evidence = { scope: path.scope, brain: telegramIntakeBrain, ref: facts.evidence.ref };
  const observation = lineageObservation({ evidence, origin: facts.origin }, facts.rows);
  if (Date.parse(observation.collectedAt) > now || Date.parse(observation.freshUntil) <= now) throw new Error('claimed_direct_input_expired');
  return { ref: evidence.ref, bytes: new Uint8Array(bytes), authorizationId: facts.authorizationId,
    provenance: { ...observation, ref: evidence.ref, ownershipRoot: { version: 1, kind: 'organization', organizationId: scope.organizationId },
      brain: telegramIntakeBrain } };
}

// TGP-P1b I4 (tgp1b-i3a-decisions.md ruling 4, 0129): the publish review's claimed evidence on the publish transaction
// itself, no other connection. (171,2) shared, then the route keys shared, each in its own statement (held through
// commit); then one READ COMMITTED definer statement that checks the sealed attempt's refs, the direct input's citation
// authorization and each file's exact read grant, lineage, ACL revisions, expiry and tombstones, and returns the
// ciphertexts. Files open with the snapshot key only and must hash to their stored ref; provenance is the collector's
// projection of the same lineage, so the manifest equals the one the critique was scheduled on.
const ReviewRows = DirectInputFacts.shape.rows;
const ReviewFacts = z.union([z.strictObject({ denied: id }), z.strictObject({ direct: DirectInputFacts.nullable(),
  files: z.array(z.strictObject({ evidence: ScopedEvidence, origin: Origin, rows: ReviewRows, keyId: id, ciphertext: z.base64() })).max(64) })]);
export async function readClaimedReviewEvidence(sql: Sql, worker: TenantContext, binding: PlanningClaimsBinding,
  claim: Pick<PlanningClaimRef, 'attemptId' | 'planId' | 'grantId'>, items: readonly ScopedEvidence[], open: ArtifactDecryptor,
  now = Date.now()): Promise<Collected[]> {
  await sql.query('SELECT pg_advisory_xact_lock_shared(171, 2)');
  for (const key of telegramPlanningFenceKeys(binding)) {
    await sql.query('SELECT pg_advisory_xact_lock_shared(hashtextextended($1, 0))', [key]);
  }
  const refs = z.array(ScopedEvidence).min(1).max(64).parse(items);
  // Every failure on this path names itself: the SQLSTATE of a refused statement, or the paths and codes (never the
  // values: they carry ciphertext) of a malformed answer.
  let raw: unknown;
  try {
    raw = (await sql.query('SELECT v2.telegram_planning_review_evidence($1,$2,$3,$4::jsonb) AS facts',
      [id.parse(claim.attemptId), id.parse(claim.planId), id.parse(claim.grantId), JSON.stringify(refs)])).rows[0]?.facts;
  } catch (error) {
    const code = error instanceof Error && 'code' in error ? String(error.code) : 'unknown';
    throw new Error(`claimed_review_query_failed ${code}: ${error instanceof Error ? error.message : String(error)}`, { cause: error });
  }
  const parsed = ReviewFacts.safeParse(raw);
  if (!parsed.success) {
    throw new Error(`claimed_review_facts_invalid ${parsed.error.issues.map(issue => `${issue.path.join('.') || '<root>'}:${issue.code}`).join(',')}`,
      { cause: parsed.error });
  }
  const facts = parsed.data;
  if ('denied' in facts) return deny(`claimed_review_${facts.denied}`);
  const direct = facts.direct ? directInputCollected(facts.direct, worker, binding, now) : undefined;
  const files = new Map(facts.files.map(file => [canonicalDigest(file.evidence), file]));
  const collected: Collected[] = [];
  for (const item of refs) {
    const file = files.get(canonicalDigest(item));
    if (!file) {
      if (!direct || item.brain !== telegramIntakeBrain || canonicalDigest(item.ref) !== canonicalDigest(direct.ref)) return deny('claimed_review_refs');
      collected.push({ ref: direct.ref, provenance: direct.provenance, bytes: direct.bytes });
      continue;
    }
    const { scope, brain, ref } = item;
    if (!('organizationId' in scope)) return deny('claimed_review_refs');
    const bytes = await transactionIO(() => open(file.keyId, Buffer.from(file.ciphertext, 'base64'), { scope, brainId: brain, reference: ref }));
    if (bytes.byteLength > 128 * 1024 || sha256(bytes) !== ref.digest) return deny('claimed_review_digest');
    const observation = lineageObservation({ evidence: item, origin: file.origin }, file.rows);
    if (Date.parse(observation.collectedAt) > now || Date.parse(observation.freshUntil) <= now) return deny('claimed_review_expired');
    collected.push({ ref, bytes: new Uint8Array(bytes), provenance: { ...observation, ref,
      ownershipRoot: { version: 1, kind: 'organization', organizationId: scope.organizationId }, brain } });
  }
  return collected;
}

// The worker's own read in its own transaction, under the use's session.
export class ClaimedDirectInput {
  constructor(private readonly broker: Pick<ConnectionBroker, 'run'>, private readonly worker: TenantContext,
    private readonly binding: () => PlanningClaimsBinding) {}

  read(claim: Pick<PlanningClaimRef, 'attemptId' | 'planId' | 'grantId'>, use: DirectInputUse) {
    return this.broker.run(this.worker, directInputRequest(use), sql => readClaimedDirectInput(sql, this.worker, this.binding(), claim, use));
  }
}
