import { z } from 'zod';
import { canonicalDigest, canonicalize, sha256, verifyImportedApproval } from '../contracts/digests.ts';
import { RiskSchema, runtimeDigestVersion } from '../contracts/domain.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { deny, digest, id, revision, sameScope, SubjectSchema, timestamp, version } from '../contracts/scope.ts';
import type { PlanPath } from '../contracts/scope.ts';
import { loadPlan, lockGoal } from './commands.ts';
import { scopeKey } from './postgres.ts';
import type { ConnectionBroker } from './postgres.ts';

const sourceTables = ['goals', 'goal_plan_revisions', 'scope_approvals', 'events'] as const;
const SourceTable = z.enum(sourceTables);
const disposition = z.enum(['eligible', 'history_only']);
const Binding = z.strictObject({
  scopeId: z.string(), goalId: id, planId: id, revision, scopeEpoch: revision, owner: SubjectSchema,
  environmentId: id, risk: RiskSchema, policyDigest: digest,
});

const Journal = z.strictObject({
  goals: z.array(z.looseObject({ id, plan: z.string(), revision })),
  goal_plan_revisions: z.array(z.looseObject({ goal_id: id, revision, plan: z.string() })),
  scope_approvals: z.array(z.looseObject({ goal_id: id, approval_digest: digest, manifest: z.string(), owner: id, at: timestamp })),
  events: z.array(z.looseObject({ seq: z.int().positive(), goal_id: id })),
});

const Provenance = z.object({
  counts: z.record(SourceTable, revision),
  records: z.array(z.strictObject({ table: SourceTable, key: z.string(), digest })),
  targetGoalRowDigest: digest, targetGoalDigest: digest, targetPlanDigest: digest,
  legacyPlanBytesDigest: digest, legacyManifestBytesDigest: digest,
  legacyApprovalDigest: digest, legacyActorId: id, decidedAt: timestamp,
});

const Source = z.strictObject({
  version, watermark: z.string().regex(/^[0-9a-f]{40}$/), copiedStateManifestDigest: digest,
  mapping: z.strictObject({
    source: z.strictObject({ goalId: id, planId: id, revision, actorId: id }), target: Binding,
  }),
  expected: z.strictObject({
    ...Provenance.shape, historyOrder: z.array(z.int().positive()), disposition, mismatchedDisposition: disposition,
  }),
  journal: Journal,
});

function verifySource(source: unknown) {
  const parsed = Source.safeParse(source);
  if (!parsed.success) return deny('v1_import_source_set_mismatch');
  const { journal, ...manifest } = parsed.data;
  const { expected, mapping } = manifest;
  const counts = Object.fromEntries(sourceTables.map(table => [table, journal[table].length]));
  const records = [
    ...journal.goals.map(row => ({ table: 'goals', key: row.id, digest: canonicalDigest(row) })),
    ...journal.goal_plan_revisions.map(row => ({ table: 'goal_plan_revisions', key: `${row.goal_id}/${row.revision}`, digest: canonicalDigest(row) })),
    ...journal.scope_approvals.map(row => ({ table: 'scope_approvals', key: row.goal_id, digest: canonicalDigest(row) })),
    ...journal.events.map(row => ({ table: 'events', key: String(row.seq), digest: canonicalDigest(row) })),
  ];
  const historyOrder = journal.events.map(event => event.seq);
  const [goal] = journal.goals;
  const [plan] = journal.goal_plan_revisions;
  const [approval] = journal.scope_approvals;
  const sourceGoalId = mapping.source.goalId;
  if (journal.goals.length !== 1 || !goal || goal.id !== sourceGoalId || goal.revision !== mapping.source.revision
      || journal.goal_plan_revisions.length !== 1 || !plan || plan.goal_id !== sourceGoalId
      || plan.revision !== goal.revision || plan.plan !== goal.plan
      || journal.scope_approvals.length !== 1 || !approval || approval.goal_id !== sourceGoalId
      || approval.owner !== mapping.source.actorId || approval.owner !== expected.legacyActorId
      || approval.at !== expected.decidedAt || approval.approval_digest !== expected.legacyApprovalDigest
      || sha256(plan.plan) !== expected.legacyPlanBytesDigest || sha256(approval.manifest) !== expected.legacyManifestBytesDigest
      || journal.events.some((event, index) => event.goal_id !== sourceGoalId || event.seq <= (historyOrder[index - 1] ?? 0))
      || canonicalDigest(historyOrder) !== canonicalDigest(expected.historyOrder)
      || canonicalDigest(counts) !== canonicalDigest(expected.counts)
      || canonicalDigest(records) !== canonicalDigest(expected.records)) return deny('v1_import_source_set_mismatch');

  const planIdentity = z.object({ id, goalId: id, revision }).parse(JSON.parse(plan.plan));
  if (planIdentity.id !== mapping.source.planId || planIdentity.goalId !== sourceGoalId
      || planIdentity.revision !== mapping.source.revision) return deny('v1_import_source_set_mismatch');
  const legacyManifest: unknown = JSON.parse(approval.manifest);
  const algorithm = z.object({ runtimeDigestVersion: runtimeDigestVersion.default(1) }).parse(legacyManifest);
  verifyImportedApproval({
    version: 1, canonicalizationVersion: 1, runtimeDigestVersion: algorithm.runtimeDigestVersion,
    legacyApprovalDigest: approval.approval_digest, legacyActorId: approval.owner, decidedAt: approval.at,
    planBytesBase64: Buffer.from(plan.plan).toString('base64'),
    manifestBytesBase64: Buffer.from(approval.manifest).toString('base64'),
    findingHistory: [],
  });
  return {
    manifest,
    recordBytes: sourceTables.flatMap(table => journal[table].map(row => canonicalize(1, row))),
    legacyManifestBytes: canonicalize(1, legacyManifest),
  };
}

// PostgreSQL checks the exact manifest digest against a separately provisioned pin registry.
export async function importV1Goal(
  broker: ConnectionBroker, caller: TenantContext, target: PlanPath, source: unknown,
): Promise<z.infer<typeof disposition>> {
  if (!sameScope(caller.principal.scope, target.scope)) return deny('v1_import_scope_mismatch');
  const { manifest, recordBytes, legacyManifestBytes } = verifySource(source);
  const scopeId = scopeKey(target.scope);
  if (manifest.mapping.target.scopeId !== scopeId || manifest.mapping.target.goalId !== target.goalId
      || manifest.mapping.target.planId !== target.planId) return deny('v1_import_scope_mismatch');
  return broker.run(caller, { purpose: 'command', action: 'read' }, async sql => {
    const head = await lockGoal(sql, target);
    await loadPlan(sql, caller, target, head, target.planId);
    const { rows } = await sql.query('SELECT v2.write_v1_import_receipt($1,$2,$3,$4,$5,$6) AS disposition',
      [scopeId, target.goalId, target.planId, canonicalize(1, manifest), recordBytes, legacyManifestBytes]);
    return disposition.parse(rows[0]?.disposition);
  });
}
