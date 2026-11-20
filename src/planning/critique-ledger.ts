import { z } from 'zod';
import { canonicalDigest, planDigest } from '../contracts/digests.ts';
import { CritiqueSchema, PlanParentSchema } from '../contracts/domain.ts';
import type { Finding, PlanVersion } from '../contracts/domain.ts';
import { independentCritiqueFamilies } from '../contracts/transitions.ts';
import { GrantRefSchema } from '../contracts/expansion.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { deny, digest, EvidenceRefSchema, id, SubjectSchema, samePlan, timestamp, revision } from '../contracts/scope.ts';
import { scopeKey } from '../persistence/postgres.ts';
import type { ConnectionBroker, Sql } from '../persistence/postgres.ts';

export const disciplines = ['ba', 'architecture', 'qa', 'security'] as const;
export const Discipline = z.enum(disciplines);
export const Slot = z.enum(['compact', ...disciplines]);
export const Profile = z.enum(['compact', 'standard', 'dependencies', 'specialist']);
export const slotsFor = (profile: z.infer<typeof Profile>) => profile === 'compact' ? ['compact'] as const : disciplines;
export const coverage = (slot: z.infer<typeof Slot>) => slot === 'compact' ? [...disciplines] : [slot];

export const Schedule = z.strictObject({
  kind: z.literal('schedule'), planRevision: revision, profile: Profile, parent: PlanParentSchema.nullable(),
  manifestDigest: digest, requirementsDigest: digest, skillDigest: digest, freshUntil: timestamp,
});
export const Verdict = z.strictObject({
  kind: z.literal('verdict'), slot: Slot, sessionId: id, invocationId: id, receipt: EvidenceRefSchema,
  evidenceDigest: digest, critique: CritiqueSchema, citations: z.array(EvidenceRefSchema).min(1).max(64),
  objections: z.array(z.strictObject({ findingId: id, affectedTaskIds: z.array(id).max(128) })).max(128),
});
const decision = { decisionId: id, authorization: GrantRefSchema };
const closure = { findingId: id, actor: SubjectSchema };
const verified = { ...closure, evidence: EvidenceRefSchema };
export const Disposition = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('verified'), ...verified }),
  z.strictObject({ kind: z.literal('owner_verified'), ...verified, ...decision }),
  z.strictObject({ kind: z.literal('owner_debt'), ...closure, ...decision }),
  z.strictObject({ kind: z.literal('owner_fix'), ...closure, ...decision }),
  z.strictObject({ kind: z.literal('debt_confirmed'), ...verified, decisionId: id }),
]);
export const DeferReason = z.enum(['provider_busy', 'provider_unavailable', 'v1_reserved', 'budget_exhausted', 'provider_quarantined']);
const Deferred = z.strictObject({ kind: z.literal('deferred'), slot: Slot, turnId: digest, reason: DeferReason });
const Entry = z.union([Schedule, Verdict, Deferred, Disposition]);
export type CritiqueEntry = z.infer<typeof Entry>;
export type CritiqueRecord = { planDigest: string; entry: CritiqueEntry };
export interface CritiqueLedger {
  read(context: TenantContext, plan: PlanVersion): Promise<readonly CritiqueRecord[]>;
  append(context: TenantContext, plan: PlanVersion, entry: CritiqueEntry): Promise<void>;
}

function entryKey(entry: CritiqueEntry) {
  if (entry.kind === 'schedule') return entry.kind;
  if (entry.kind === 'verdict') return entry.slot;
  if (entry.kind === 'deferred') return `deferred:${entry.slot}:${entry.reason}`;
  const category = entry.kind === 'owner_debt' || entry.kind === 'owner_fix' ? 'owner-choice' : 'closure';
  return `${category}:${entry.findingId}`;
}

async function history(sql: Sql, plan: PlanVersion): Promise<CritiqueRecord[]> {
  const { path } = plan;
  const parent = plan.planning.parent;
  const result = await sql.query(`WITH RECURSIVE history(plan_id,plan_digest,revision) AS (
    SELECT $3::text,$4::text,$5::bigint
    UNION
    SELECT $6::text,$7::text,$8::bigint WHERE $6 IS NOT NULL
  ), lineage(plan_id,plan_digest,revision) AS (
    SELECT * FROM history
    UNION
    SELECT e.body#>>'{parent,planId}',e.body#>>'{parent,digest}',(e.body#>>'{parent,revision}')::bigint
    FROM lineage l JOIN v2.plan_critique_entries e
      ON (e.scope_id,e.goal_id,e.plan_id,e.plan_digest,e.entry_id)=($1,$2,l.plan_id,l.plan_digest,'schedule')
    WHERE (e.body#>>'{parent,revision}')::bigint < l.revision
  )
  SELECT DISTINCT e.plan_digest,e.body FROM lineage l JOIN v2.plan_critique_entries e
    ON (e.scope_id,e.goal_id,e.plan_id,e.plan_digest)=($1,$2,l.plan_id,l.plan_digest)`,
  [scopeKey(path.scope), path.goalId, path.planId, planDigest(plan), plan.revision,
    parent?.planId ?? null, parent?.digest ?? null, parent?.revision ?? null]);
  return result.rows.map(row => ({ planDigest: digest.parse(row.plan_digest), entry: Entry.parse(row.body) }));
}

export class PostgresCritiqueLedger implements CritiqueLedger {
  constructor(private readonly broker: Pick<ConnectionBroker, 'run'>) {}

  read(context: TenantContext, plan: PlanVersion) {
    return this.broker.run(context, { purpose: 'command', action: 'read' }, sql => history(sql, plan));
  }

  append(context: TenantContext, plan: PlanVersion, input: CritiqueEntry) {
    const entry = Entry.parse(input);
    const { path } = plan;
    const keys = [scopeKey(path.scope), path.goalId, path.planId, planDigest(plan), entryKey(entry)];
    return this.broker.run(context, { purpose: 'command', action: 'read' }, async sql => {
      // Serialize dispositions and verdicts with the Goal's approval and dispatch checks.
      if ((await sql.query('SELECT 1 FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2) FOR UPDATE',
        keys.slice(0, 2))).rowCount !== 1) return deny('goal_unavailable');
      const result = await sql.query(`INSERT INTO v2.plan_critique_entries
        (scope_id,goal_id,plan_id,plan_digest,entry_id,body) VALUES ($1,$2,$3,$4,$5,$6)
        ON CONFLICT (scope_id,goal_id,plan_id,plan_digest,entry_id) DO NOTHING`, [...keys, entry]);
      if (result.rowCount === 1) return;
      const saved = await sql.query(`SELECT body FROM v2.plan_critique_entries
        WHERE (scope_id,goal_id,plan_id,plan_digest,entry_id)=($1,$2,$3,$4,$5)`, keys);
      if (!saved.rows[0] || canonicalDigest(saved.rows[0].body) !== canonicalDigest(entry)) return deny('critique_entry_conflict');
    });
  }
}

export function critiqueState(plan: PlanVersion, records: readonly CritiqueRecord[]) {
  const { author, parent } = plan.planning;
  const exactDigest = planDigest(plan);
  const current = records.filter(record => record.planDigest === exactDigest).map(record => record.entry);
  const schedule = current.find(entry => entry.kind === 'schedule');
  const verdicts = current.filter(entry => entry.kind === 'verdict');
  const findings = new Map<string, Finding>();
  const affectedTasks = new Map<string, readonly string[]>();
  const closed = new Set<string>();
  const ownerChoices = new Map<string, Extract<CritiqueEntry, { kind: 'owner_debt' | 'owner_fix' }>>();
  const debtReceipts = new Set<string>();
  for (const { entry } of records) {
    if (entry.kind === 'verdict') {
      for (const finding of entry.critique.findings) findings.set(finding.findingId, finding);
      for (const detail of entry.objections) affectedTasks.set(detail.findingId, detail.affectedTaskIds);
    } else if (entry.kind === 'owner_debt' || entry.kind === 'owner_fix') {
      ownerChoices.set(entry.findingId, entry);
    } else if ('findingId' in entry) {
      closed.add(entry.findingId);
      if (entry.kind === 'debt_confirmed') debtReceipts.add(entry.findingId);
    }
  }
  const open = [...findings.values()].filter(({ findingId }) =>
    !closed.has(findingId) || (ownerChoices.get(findingId)?.kind === 'owner_debt' && !debtReceipts.has(findingId)));
  const families = independentCritiqueFamilies(author.servedModel, verdicts.map(entry => entry.critique));
  const complete = schedule && schedule.planRevision === plan.revision && plan.skillDigests.includes(schedule.skillDigest)
    && canonicalDigest(schedule.parent) === canonicalDigest(parent)
    && slotsFor(schedule.profile).length === verdicts.length
    && slotsFor(schedule.profile).every(slot => verdicts.some(entry =>
      entry.slot === slot && entry.evidenceDigest === schedule.manifestDigest && samePlan(entry.critique.path, plan.path)
      && entry.critique.planDigest === exactDigest && entry.critique.servedModel.family !== author.servedModel.family
      && canonicalDigest(entry.critique.disciplines) === canonicalDigest(coverage(slot))));
  return {
    schedule, verdicts, current, open, affectedTasks, families, ownerChoices,
    ready: Boolean(complete && families.length && !open.some(finding => finding.severity !== 'P3')),
  };
}

export async function requirePlanCritique(sql: Sql, plan: PlanVersion, initialPublication = false) {
  const records = await history(sql, plan);
  const { parent } = plan.planning;
  if (initialPublication && parent && !records.some(record => record.planDigest === parent.digest
      && record.entry.kind === 'schedule' && record.entry.planRevision === parent.revision)) {
    return deny('unverified_critique_predecessor');
  }
  const state = critiqueState(plan, records);
  if (!state.ready || !state.schedule) return deny('independent_plan_critique_required');
  const result = await sql.query('SELECT clock_timestamp() < $1::timestamptz AS fresh', [state.schedule.freshUntil]);
  if (result.rows[0]?.fresh !== true) return deny('stale_critique_evidence');
  return state.schedule;
}

export async function readPlanCritique(sql: Sql, plan: PlanVersion) {
  return critiqueState(plan, await history(sql, plan));
}
