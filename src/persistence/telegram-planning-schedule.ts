import { z } from 'zod';
import { lineageObservation } from '../context/artifacts.ts';
import type { Collected } from '../context/collection.ts';
import { Origin, provenanceManifest, ScopedEvidence } from '../context/collection.ts';
import { canonicalDigest } from '../contracts/digests.ts';
import { DocumentSchema } from '../contracts/expansion.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { deny, digest, EvidenceRefSchema, id, revision, sameScope } from '../contracts/scope.ts';
import { telegramIntakeBrain } from '../planning/telegram-intake-evidence.ts';
import type { Sql } from './postgres.ts';
import type { PlanningClaimRef } from './telegram-planning-claim.ts';

// TGP-P1b I6c-2 (#574, tgp1b-i6c2-schedule.md §1, 0132): the schedule evidence of a claimed attempt from metadata only.
// The critique attester reads the sealed synthesis turn's direct input and every snapshot file with their pinned
// lineage on its attested transaction, rebuilds each item's provenance exactly as the export does (lineageObservation:
// origin, collector, observation time, content digest, revision digests, min freshUntil) and derives the schedule's
// evidence (evidenceId-sorted, as PlanCritic sorts it), its manifest digest and its min freshUntil. Nothing is decrypted:
// the worker still exports and hashes the bytes on its dispatch path, and its schedule must equal this one.
const Rows = z.array(z.strictObject({ body: DocumentSchema, document_revision: revision, acl_revision: revision,
  expires_at: z.string().transform(value => new Date(value)).pipe(z.date()), source_digest: digest })).min(1);
const Facts = z.union([z.strictObject({ denied: id }), z.strictObject({
  input: ScopedEvidence,
  direct: z.strictObject({ evidence: z.strictObject({ brain: id, ref: EvidenceRefSchema }), origin: Origin, rows: Rows }),
  files: z.array(z.strictObject({ evidence: ScopedEvidence, origin: Origin, rows: Rows })).min(1).max(63),
})]);

export type ClaimedScheduleEvidence = Readonly<{ evidence: readonly ScopedEvidence[]; manifest: ReturnType<typeof provenanceManifest>;
  manifestDigest: string; freshUntil: string }>;

// On the caller's transaction (READ COMMITTED, the worker's `command` session), after the attempt's fences.
export async function readClaimedScheduleEvidence(sql: Sql, worker: TenantContext,
  claim: Pick<PlanningClaimRef, 'attemptId' | 'planId' | 'grantId'>, role: 'synthesis' | 'challenger', now = Date.now()):
  Promise<ClaimedScheduleEvidence> {
  const raw: unknown = (await sql.query('SELECT v2.telegram_planning_schedule_evidence($1,$2,$3,$4) AS facts',
    [id.parse(claim.attemptId), id.parse(claim.planId), id.parse(claim.grantId), role])).rows[0]?.facts;
  const facts = Facts.safeParse(raw).data ?? deny('claimed_schedule_facts_invalid');
  if ('denied' in facts) return deny(`claimed_schedule_${facts.denied}`);
  const scope = worker.principal.scope;
  if (scope.kind !== 'organization') return deny('claimed_schedule_scope');
  const ownershipRoot = { version: 1 as const, kind: 'organization' as const, organizationId: scope.organizationId };
  const project = (item: ScopedEvidence, origin: z.infer<typeof Origin>, rows: z.infer<typeof Rows>): Collected => {
    if (!sameScope(item.scope, scope)) return deny('claimed_schedule_scope');
    const observation = lineageObservation({ evidence: item, origin }, rows);
    if (Date.parse(observation.collectedAt) > now || Date.parse(observation.freshUntil) <= now) return deny('claimed_schedule_expired');
    return { ref: item.ref, bytes: new Uint8Array(), provenance: { ...observation, ref: item.ref, ownershipRoot, brain: item.brain } };
  };
  const { input, direct } = facts;
  if (input.brain !== telegramIntakeBrain || direct.evidence.brain !== input.brain
      || canonicalDigest(direct.evidence.ref) !== canonicalDigest(input.ref) || direct.origin.kind !== 'input'
      || !sameScope(input.scope, scope)) {
    return deny('claimed_schedule_direct_input');
  }
  const items = [{ item: input, collected: project(input, direct.origin, direct.rows) },
    ...facts.files.map(file => ({ item: file.evidence, collected: project(file.evidence, file.origin, file.rows) }))];
  if (new Set(items.map(({ item }) => item.ref.evidenceId)).size !== items.length) return deny('claimed_schedule_refs');
  const sorted = [...items].sort((a, b) => a.item.ref.evidenceId < b.item.ref.evidenceId ? -1 : 1);
  const manifest = provenanceManifest(sorted.map(({ collected }) => collected));
  return { evidence: sorted.map(({ item }) => item), manifest, manifestDigest: canonicalDigest(manifest),
    freshUntil: new Date(Math.min(...manifest.map(entry => Date.parse(entry.freshUntil)))).toISOString() };
}
