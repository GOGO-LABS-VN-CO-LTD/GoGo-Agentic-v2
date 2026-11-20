import { canonicalDigest, planDigest } from '../contracts/digests.ts';
import { AgentExecutionSchema, FindingSchema } from '../contracts/domain.ts';
import type { PlanVersion } from '../contracts/domain.ts';
import { ReplanCompletionSchema, ReplanEvidenceSchema } from '../contracts/replan.ts';
import type { ReplanEvidence } from '../contracts/replan.ts';
import { deny, samePlan } from '../contracts/scope.ts';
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

export async function replanEscalated(sql: Sql, path: GoalPath) {
  return Boolean((await sql.query('SELECT 1 FROM v2.replan_triggers WHERE (scope_id,goal_id)=($1,$2) AND escalated',
    goalKeys(path))).rowCount);
}

export async function replanBudgetReached(sql: Sql, path: GoalPath) {
  return Boolean((await sql.query(`SELECT 1 FROM v2.replan_decisions
    WHERE (scope_id,goal_id)=($1,$2) AND body->>'impact'='material' LIMIT 1 OFFSET $3`,
  [...goalKeys(path), REPLAN_BUDGET - 1])).rowCount);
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

export async function verifiedBase(sql: Sql, path: PlanPath, taskId: string) {
  const { rows } = await sql.query(`SELECT d.body->>'refreshedRevision' AS revision FROM v2.replan_decisions d
    WHERE (d.scope_id,d.goal_id,d.plan_id)=($1,$2,$3) AND d.body->>'impact'='neutral'
      AND d.body ? 'triggerDigests' AND (d.body->'affectedTaskIds') ? $4
    ORDER BY (d.body->>'expectedRevision')::bigint DESC LIMIT 1`, [...planKeys(path), taskId]);
  const value: unknown = rows[0]?.revision;
  return typeof value === 'string' ? value : undefined;
}

export async function requireReplanReconciliation(sql: Sql, path: GoalPath) {
  const { rows } = await sql.query(`SELECT
    EXISTS (SELECT 1 FROM v2.leases WHERE (scope_id,goal_id)=($1,$2) AND state <> 'released')
    OR EXISTS (SELECT 1 FROM v2.delivery_attempts a LEFT JOIN LATERAL (
      SELECT status FROM v2.effect_receipts r
      WHERE (r.scope_id,r.goal_id,r.plan_id,r.task_id,r.run_id,r.action_id,r.attempt_id) =
        (a.scope_id,a.goal_id,a.plan_id,a.task_id,a.run_id,a.action_id,a.attempt_id)
      ORDER BY r.sequence DESC LIMIT 1
    ) latest ON true
    WHERE (a.scope_id,a.goal_id)=($1,$2)
      AND (a.started_at IS NOT NULL OR a.lease_id IS NULL)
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

export async function verifiedCompletions(sql: Sql, parent: PlanVersion, candidate: PlanVersion, eligible: string[],
  read: unknown[], expand: (seeds: Set<string>) => Set<string>) {
  const proofs = ReplanCompletionSchema.array().max(128).parse(read);
  const proofIds = new Set<string>();
  for (const proof of proofs) {
    const taskId = proof.path.taskId;
    const task = candidate.tasks.find(task => task.path.taskId === taskId);
    if (!task || !eligible.includes(taskId) || proofIds.has(taskId) || !validCompletion(proof, task, taskInputDigest(candidate, task))) {
      return deny('replan_completion_binding_mismatch');
    }
    proofIds.add(taskId);
    if (parent.planning.replan?.carried.some(previous => canonicalDigest(previous) === canonicalDigest(proof))) continue;
    if (!samePlan(proof.path, parent.path) || proof.planDigest !== planDigest(parent)) {
      return deny('replan_completion_binding_mismatch');
    }
    const { rows } = await sql.query(`SELECT body FROM v2.executions WHERE (scope_id,goal_id,plan_id,task_id,run_id)=($1,$2,$3,$4,$5)`,
      [...planKeys(parent.path), taskId, proof.path.executionRunId]);
    const execution = rows[0] && AgentExecutionSchema.parse(rows[0].body);
    if (!execution || execution.state !== 'succeeded' || execution.planDigest !== proof.planDigest
      || execution.scopeEpoch !== parent.scopeEpoch) return deny('replan_completion_binding_mismatch');
  }
  return carryCompletions(eligible, proofs, expand);
}
