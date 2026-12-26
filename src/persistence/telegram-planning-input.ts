import { z } from 'zod';
import { lineageObservation } from '../context/artifacts.ts';
import type { Collected } from '../context/collection.ts';
import { Origin } from '../context/collection.ts';
import { sha256 } from '../contracts/digests.ts';
import { GoalSchema } from '../contracts/domain.ts';
import { DocumentSchema } from '../contracts/expansion.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { digest, EvidenceRefSchema, GoalPathSchema, id, revision, sameScope } from '../contracts/scope.ts';
import { telegramIntakeBrain, telegramIntakeEvidenceBytes } from '../planning/telegram-intake-evidence.ts';
import { directInputUses } from '../planning/telegram-planning-manifest.ts';
import type { PlanningClaimsBinding } from '../planning/telegram-planning-manifest.ts';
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
  const facts = DirectInputFacts.parse(raw);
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

// The worker's own read in its own transaction, under the use's session.
export class ClaimedDirectInput {
  constructor(private readonly broker: Pick<ConnectionBroker, 'run'>, private readonly worker: TenantContext,
    private readonly binding: () => PlanningClaimsBinding) {}

  read(claim: Pick<PlanningClaimRef, 'attemptId' | 'planId' | 'grantId'>, use: DirectInputUse) {
    return this.broker.run(this.worker, directInputRequest(use), sql => readClaimedDirectInput(sql, this.worker, this.binding(), claim, use));
  }
}
