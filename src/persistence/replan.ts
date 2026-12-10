import { z } from 'zod';
import { canonicalDigest, planDigest } from '../contracts/digests.ts';
import { AgentExecutionSchema, FindingSchema } from '../contracts/domain.ts';
import type { PlanTask, PlanVersion } from '../contracts/domain.ts';
import { ReplanCompletionSchema, ReplanEvidenceSchema } from '../contracts/replan.ts';
import type { ReplanCompletion, ReplanEvidence } from '../contracts/replan.ts';
import { GrantSchema } from '../contracts/expansion.ts';
import { deny, EvidenceRefSchema, id, sameGoal, samePlan, sameRun, sameScope, sameSubject, SubjectSchema } from '../contracts/scope.ts';
import type { EvidenceRef, GoalPath, PlanPath } from '../contracts/scope.ts';
import { carryCompletions, isMaterial, REPLAN_BUDGET, taskInputDigest, validCompletion } from '../planning/replan.ts';
import { scopeKey } from './postgres.ts';
import type { Sql } from './postgres.ts';

const goalKeys = (path: GoalPath) => [scopeKey(path.scope), path.goalId];
const planKeys = (path: PlanPath) => [...goalKeys(path), path.planId];

export async function pendingTriggers(sql: Sql, path: PlanPath) {
  const { rows } = await sql.query(`SELECT t.body FROM v2.replan_triggers t
    WHERE (t.scope_id,t.goal_id,t.plan_id)=($1,$2,$3) AND NOT EXISTS (
      SELECT 1 FROM v2.replan_decisions d WHERE (d.scope_id,d.goal_id,d.plan_id)=($1,$2,$3)
        AND (d.body->'triggerDigests') ? t.trigger_digest)
    ORDER BY t.sequence,t.trigger_digest`, planKeys(path));
  return rows.map(row => ReplanEvidenceSchema.parse(row.body));
}

export async function openReplanEscalation(sql: Sql, path: GoalPath) {
  const { rows } = await sql.query(`SELECT t.plan_id,t.trigger_digest,r.decision FROM v2.replan_triggers t
    LEFT JOIN v2.replan_resolutions r USING (scope_id,goal_id,plan_id,trigger_digest)
    WHERE (t.scope_id,t.goal_id)=($1,$2) AND t.escalated AND (r.decision IS NULL OR r.decision='end')
    ORDER BY t.sequence DESC LIMIT 1`, goalKeys(path));
  return rows[0] && { planId: String(rows[0].plan_id), triggerDigest: String(rows[0].trigger_digest), resolved: rows[0].decision === 'end' };
}

export async function replanEscalated(sql: Sql, path: GoalPath) {
  return Boolean(await openReplanEscalation(sql, path));
}

export async function replanBudgetReached(sql: Sql, path: GoalPath) {
  const { rows } = await sql.query(`SELECT
    (SELECT count(*) FROM v2.replan_decisions WHERE (scope_id,goal_id)=($1,$2) AND body->>'impact'='material')
    >= $3 + (SELECT count(*) FROM v2.replan_resolutions WHERE (scope_id,goal_id)=($1,$2) AND decision='repair')
    AS reached`, [...goalKeys(path), REPLAN_BUDGET]);
  return rows[0]?.reached === true;
}

export async function recordTrigger(sql: Sql, plan: PlanVersion, trigger: ReplanEvidence, sequence: number) {
  if (!samePlan(plan.path, trigger.path) || trigger.planDigest !== planDigest(plan)
      || new Set(trigger.taskIds).size !== trigger.taskIds.length
      || trigger.taskIds.some(id => !plan.tasks.some(task => task.path.taskId === id))) return deny('replan_evidence_binding_mismatch');
  if (await replanEscalated(sql, plan.path)) return deny('replan_budget_exhausted');
  const escalated = isMaterial(trigger) && await replanBudgetReached(sql, plan.path);
  const inserted = await sql.query(`INSERT INTO v2.replan_triggers VALUES ($1,$2,$3,$4,$5,$6,$7)
    ON CONFLICT (scope_id,goal_id,plan_id,trigger_digest) DO NOTHING`,
  [...planKeys(plan.path), trigger.source.digest, sequence, escalated, trigger]);
  if (!inserted.rowCount) return deny('replan_evidence_already_recorded');
  return escalated;
}

// A replan that the G5 control session records is marked as verified, and the publish writer trusts the mark.
// With `refreshFrom`, such a session therefore starts only from a base it marked itself: an unmarked row
// never becomes the `from` of a refresh, and the approved base applies when no marked decision exists.
// Every other session is unchanged. The row is read as JSON so a database before the mark still answers.
export async function verifiedBase(sql: Sql, path: PlanPath, taskId: string, refreshFrom = false) {
  return readBaseRefresh(sql, path, taskId, refreshFrom ? 'refresh-from' : 'any');
}

export async function g5EffectiveBase(sql: Sql, task: Pick<PlanTask, 'path' | 'baseRevision'>) {
  return await readBaseRefresh(sql, task.path, task.path.taskId, 'g5') ?? task.baseRevision;
}

async function readBaseRefresh(sql: Sql, path: PlanPath, taskId: string, source: 'any' | 'refresh-from' | 'g5') {
  const { rows } = await sql.query(`SELECT d.body->>'refreshedRevision' AS revision FROM v2.replan_decisions d
    WHERE (d.scope_id,d.goal_id,d.plan_id)=($1,$2,$3) AND d.body->>'impact'='neutral'
      AND d.body ? 'triggerDigests' AND (d.body->'affectedTaskIds') ? $4${source === 'g5'
    ? " AND to_jsonb(d)->>'g5_control_recorded'='true'"
    : source === 'refresh-from' ? " AND (session_user<>'g5_control' OR to_jsonb(d)->>'g5_control_recorded'='true')" : ''}
    ORDER BY (d.body->>'expectedRevision')::bigint DESC LIMIT 1`, [...planKeys(path), taskId]);
  const value: unknown = rows[0]?.revision;
  return typeof value === 'string' ? value : undefined;
}

export async function requireReplanReconciliation(sql: Sql, path: GoalPath) {
  // A pre-0006 attempt can have a lease and a null start timestamp. Only
  // the existing effect receipt proves disposition for an unresolved row.
  const { rows } = await sql.query(`SELECT
    EXISTS (SELECT 1 FROM v2.leases WHERE (scope_id,goal_id)=($1,$2) AND state <> 'released')
    OR EXISTS (SELECT 1 FROM v2.scheduler_claims c JOIN v2.leases l
      ON (l.scope_id,l.goal_id,l.plan_id,l.task_id,l.run_id,l.lease_id,l.epoch)=
        (c.scope_id,c.goal_id,c.plan_id,c.task_id,c.run_id,c.lease_id,c.lease_epoch)
      WHERE (c.scope_id,c.goal_id)=($1,$2) AND c.disposition='leased'
        AND l.launch_started AND c.verified_stop_digest IS NULL)
    OR EXISTS (SELECT 1 FROM v2.delivery_attempts a LEFT JOIN LATERAL (
      SELECT status FROM v2.effect_receipts r
      WHERE (r.scope_id,r.goal_id,r.plan_id,r.task_id,r.run_id,r.action_id,r.attempt_id) =
        (a.scope_id,a.goal_id,a.plan_id,a.task_id,a.run_id,a.action_id,a.attempt_id)
      ORDER BY r.sequence DESC LIMIT 1
    ) latest ON true
    WHERE (a.scope_id,a.goal_id)=($1,$2)
      AND latest.status IS DISTINCT FROM 'confirmed' AND latest.status IS DISTINCT FROM 'absent') AS pending`, goalKeys(path));
  if (rows[0]?.pending !== false) return deny('replan_effect_reconciliation_required');
}

export async function retainedFindingReferences(sql: Sql, path: GoalPath): Promise<EvidenceRef[]> {
  const { rows } = await sql.query(`SELECT DISTINCT ON (plan_id,finding_id) body,revision FROM v2.findings
    WHERE (scope_id,goal_id)=($1,$2) ORDER BY plan_id,finding_id,revision DESC`, goalKeys(path));
  return rows.map(row => {
    const finding = FindingSchema.parse(row.body);
    return { evidenceId: finding.findingId, revision: Number(row.revision), digest: canonicalDigest(finding) };
  });
}

export const CompletionReadback = z.strictObject({
  revision: id,
  checks: z.array(z.strictObject({ path: AgentExecutionSchema.shape.path, verificationCheckId: id, exactRevision: id,
    evidence: EvidenceRefSchema, result: z.literal('pass'), verifiedBy: SubjectSchema, grant: GrantSchema })).min(1).max(128),
});
type CompletionReadback = z.infer<typeof CompletionReadback>;

export async function verifiedCompletions(sql: Sql, parent: PlanVersion, candidate: PlanVersion, eligible: string[],
  read: unknown[], expand: (seeds: Set<string>) => Set<string>,
  verify: (proof: ReplanCompletion) => Promise<CompletionReadback | null>,
  assertGrant: (grant: z.infer<typeof GrantSchema>) => Promise<void>) {
  const proofs = ReplanCompletionSchema.array().max(128).parse(read);
  const proofIds = new Set<string>();
  for (const proof of proofs) {
    const taskId = proof.path.taskId;
    const task = candidate.tasks.find(task => task.path.taskId === taskId);
    if (!task || !eligible.includes(taskId) || proofIds.has(taskId) || !validCompletion(proof, task, taskInputDigest(candidate, task))) {
      return deny('replan_completion_binding_mismatch');
    }
    proofIds.add(taskId);
    const inherited = parent.planning.replan?.carried.some(previous => canonicalDigest(previous) === canonicalDigest(proof));
    if (!sameGoal(proof.path, parent.path) || (!inherited && !samePlan(proof.path, parent.path))) {
      return deny('replan_completion_binding_mismatch');
    }
    const { rows } = await sql.query(`SELECT e.body,p.digest,p.body->>'scopeEpoch' AS epoch
      FROM v2.executions e JOIN v2.plan_versions p USING (scope_id,goal_id,plan_id)
      WHERE (e.scope_id,e.goal_id,e.plan_id,e.task_id,e.run_id)=($1,$2,$3,$4,$5)`,
      [...planKeys(proof.path), taskId, proof.path.executionRunId]);
    const row = rows[0];
    const execution = row && AgentExecutionSchema.parse(row.body);
    if (!execution || !sameRun(execution.path, proof.path) || execution.state !== 'succeeded'
        || execution.planDigest !== proof.planDigest || row.digest !== proof.planDigest
        || execution.scopeEpoch !== Number(row.epoch)) return deny('replan_completion_binding_mismatch');

    const observed = CompletionReadback.safeParse(await verify(proof)).data;
    if (!observed || observed.revision !== proof.exactRevision || observed.checks.length !== proof.checks.length) {
      return deny('replan_completion_revision_unverified');
    }
    for (const check of proof.checks) {
      const dod = task.dod.find(item => item.dodId === check.dodId)!;
      const receipts = observed.checks.filter(item => item.verificationCheckId === dod.verificationCheckId
        && canonicalDigest(item.evidence) === canonicalDigest(check.evidence) && sameRun(item.path, proof.path)
        && item.exactRevision === observed.revision);
      if (receipts.length !== 1) return deny('replan_completion_check_unverified');
      const { grant, verifiedBy } = receipts[0]!;
      if (!sameSubject(grant.grantee, verifiedBy) || grant.capability.action !== 'verify'
          || !sameScope(grant.capability.resource.scope, candidate.path.scope)
          || grant.capability.resource.kind !== 'task' || grant.capability.resource.resourceId !== taskId) {
        return deny('replan_completion_check_unverified');
      }
      await assertGrant(grant);
    }
  }
  return carryCompletions(eligible, proofs, expand);
}
