import { z } from 'zod';
import { canonicalDigest, importDisposition, planDigest, sha256, verifyImportedApproval } from '../contracts/digests.ts';
import { GoalSchema, RiskSchema, runtimeDigestVersion } from '../contracts/domain.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { deny, digest, id, revision, sameScope, sameSubject, SubjectSchema, timestamp, version } from '../contracts/scope.ts';
import type { PlanPath } from '../contracts/scope.ts';
import { goalKey, loadPlan, lockGoal } from './commands.ts';
import { scopeKey, tenantBinding } from './postgres.ts';
import type { ConnectionBroker } from './postgres.ts';

const sourceTables = ['goals', 'goal_plan_revisions', 'scope_approvals', 'events'] as const;
const SourceTable = z.enum(sourceTables);
const disposition = z.enum(['eligible', 'history_only']);
const Binding = z.strictObject({
  scopeId: z.string(), goalId: id, planId: id, revision, scopeEpoch: revision, owner: SubjectSchema,
  environmentId: id, risk: RiskSchema, policyDigest: digest,
});
type Binding = z.infer<typeof Binding>;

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

function verifySource(source: unknown, manifestPin: string) {
  const parsed = Source.safeParse(source);
  if (!parsed.success) return deny('v1_import_source_set_mismatch');
  const { journal, ...manifest } = parsed.data;
  if (canonicalDigest(manifest) !== manifestPin) return deny('v1_import_manifest_mismatch');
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
  const algorithm = z.object({ runtimeDigestVersion: runtimeDigestVersion.default(1) }).parse(JSON.parse(approval.manifest));
  const historical = verifyImportedApproval({
    version: 1, canonicalizationVersion: 1, runtimeDigestVersion: algorithm.runtimeDigestVersion,
    legacyApprovalDigest: approval.approval_digest, legacyActorId: approval.owner, decidedAt: approval.at,
    planBytesBase64: Buffer.from(plan.plan).toString('base64'),
    manifestBytesBase64: Buffer.from(approval.manifest).toString('base64'),
    findingHistory: [],
  });
  return { manifest, historical, history: journal.events };
}

function equivalence(binding: Binding, legacyApprovalDigest: string, goalRowDigest: string, goalDigest: string, planHash: string) {
  return {
    version: 1, legacyApprovalDigest, actorDigest: canonicalDigest(binding.owner),
    tenantDigest: canonicalDigest([binding.scopeId, binding.environmentId]),
    scopeDigest: canonicalDigest([binding.scopeId, binding.goalId, binding.planId, binding.scopeEpoch]),
    revisionDigest: canonicalDigest([binding.revision, goalRowDigest, goalDigest, planHash]),
    riskDigest: canonicalDigest(binding.risk), policyDigest: binding.policyDigest,
  };
}

// The caller supplies a trusted manifest pin independently of the journal being imported.
export async function importV1Goal(broker: ConnectionBroker, caller: TenantContext, target: PlanPath, source: unknown,
  manifestPin: string): Promise<z.infer<typeof disposition>> {
  if (!sameScope(caller.principal.scope, target.scope)) return deny('v1_import_scope_mismatch');
  const { manifest, historical, history } = verifySource(source, manifestPin);
  const { mapping, watermark, copiedStateManifestDigest, expected } = manifest;
  const scopeId = scopeKey(target.scope);
  if (mapping.target.scopeId !== scopeId || mapping.target.goalId !== target.goalId
      || mapping.target.planId !== target.planId) return deny('v1_import_scope_mismatch');
  return broker.run(caller, { purpose: 'command', action: 'read' }, async sql => {
    const head = await lockGoal(sql, target);
    const state = await loadPlan(sql, caller, target, head, target.planId);
    const { rows } = await sql.query('SELECT to_jsonb(g) AS goal FROM v2.goals g WHERE (scope_id,goal_id)=($1,$2)',
      [...goalKey(target)]);
    const goalRow = rows[0]?.goal;
    const goal = GoalSchema.parse(z.object({ body: z.unknown() }).parse(goalRow).body);
    if (caller.principal.role !== 'owner' || caller.channel === 'worker'
        || !sameSubject(caller.principal.subject, goal.owner)) return deny('goal_owner_required');
    const deployment = tenantBinding(sql)?.deployment;
    const mapped = equivalence(mapping.target, historical.legacyApprovalDigest,
      expected.targetGoalRowDigest, expected.targetGoalDigest, expected.targetPlanDigest);
    const live = deployment && head.plan_id === target.planId && deployment.environmentId === goal.environmentId
      ? equivalence({ scopeId: scopeKey(state.plan.path.scope), goalId: state.plan.path.goalId, planId: state.plan.path.planId,
        scopeEpoch: head.scope_epoch, revision: state.plan.revision, owner: goal.owner,
        risk: state.plan.risk, environmentId: goal.environmentId, policyDigest: deployment.policyDigest },
      historical.legacyApprovalDigest, canonicalDigest(goalRow), canonicalDigest(goal), planDigest(state.plan))
      : null;
    const result = importDisposition(historical, mapped, live);
    const receipt = { ...Provenance.parse(expected), copiedStateManifestDigest, source: mapping.source, target: mapping.target,
      approval: historical, history, disposition: result };
    const persisted = await sql.query(`INSERT INTO v2.v1_import_history AS saved
      (scope_id,goal_id,plan_id,watermark,source_goal_id,receipt) VALUES ($1,$2,$3,$4,$5,$6)
      ON CONFLICT (scope_id,goal_id,plan_id,watermark,source_goal_id) DO UPDATE
      SET receipt=jsonb_set(saved.receipt,'{disposition}',EXCLUDED.receipt->'disposition')
      WHERE saved.receipt - 'disposition' = EXCLUDED.receipt - 'disposition'`,
    [scopeId, target.goalId, target.planId, watermark, mapping.source.goalId, receipt]);
    if (persisted.rowCount !== 1) return deny('v1_import_receipt_conflict');
    return result;
  });
}
