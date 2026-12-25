import { independentCritiqueFamilies } from '../contracts/transitions.ts';
import { assertControlGrant } from '../persistence/commands.ts';
import { critiqueAttestation } from './critique-attestation.ts';
import { z } from 'zod';
import { canonicalDigest, planBytes, planDigest } from '../contracts/digests.ts';
import { CritiqueSchema, PlanParentSchema, PlanVersionSchema, QuestionSchema } from '../contracts/domain.ts';
import type { Finding, PlanVersion } from '../contracts/domain.ts';
import { CliReceipt, providerVerifiedModel } from '../contracts/cli.ts';
import { UsageLedgerRecordSchema } from '../contracts/usage.ts';
import { acceptanceEvidence, contractEvidence, ContextRequirements } from '../context/assessment.ts';
import { provenanceManifest, ScopedEvidence } from '../context/collection.ts';
import type { ContextCollector } from '../context/collection.ts';
import { GrantRefSchema, type GrantRef } from '../contracts/expansion.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { deny, digest, EvidenceRefSchema, id, SubjectSchema, samePlan, sameSubject, timestamp, revision } from '../contracts/scope.ts';
import { scopeKey, withTimeout } from '../persistence/postgres.ts';
import type { ConnectionBroker, Sql } from '../persistence/postgres.ts';
import { FindingClosureReader } from './finding-closure.ts';
import type { FindingClosureSources } from './finding-closure.ts';

export const disciplines = ['ba', 'architecture', 'qa', 'security'] as const;
export const Discipline = z.enum(disciplines);
export const Slot = z.enum(['compact', ...disciplines]);
export const Profile = z.enum(['compact', 'standard', 'dependencies', 'specialist']);
export const slotsFor = (profile: z.infer<typeof Profile>) => profile === 'compact' ? ['compact'] as const : disciplines;
export const coverage = (slot: z.infer<typeof Slot>) => slot === 'compact' ? [...disciplines] : [slot];

export const Schedule = z.strictObject({
  kind: z.literal('schedule'), planRevision: revision, profile: Profile, parent: PlanParentSchema.nullable(),
  evidence: ScopedEvidence.array().min(1).max(64), authorUsage: UsageLedgerRecordSchema,
  manifestDigest: digest, requirementsDigest: digest, skillDigest: digest, freshUntil: timestamp,
});
export const Verdict = z.strictObject({
  kind: z.literal('verdict'), slot: Slot, sessionId: id, invocationId: id, receipt: EvidenceRefSchema,
  usage: CliReceipt, requestDigest: digest, evidenceDigest: digest, critique: CritiqueSchema, citations: z.array(EvidenceRefSchema).min(1).max(64),
  objections: z.array(z.strictObject({ findingId: id, affectedTaskIds: z.array(id).max(128) })).max(128),
});
const decision = { decisionId: id, authorization: GrantRefSchema };
const closure = { findingId: id, actor: SubjectSchema };
const verified = { ...closure, evidence: EvidenceRefSchema, source: ScopedEvidence, proofDigest: digest };
export const Disposition = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('verified'), ...verified }),
  z.strictObject({ kind: z.literal('owner_verified'), ...verified, ...decision }),
  z.strictObject({ kind: z.literal('owner_debt'), ...closure, ...decision }),
  z.strictObject({ kind: z.literal('owner_fix'), ...closure, ...decision }),
  z.strictObject({ kind: z.literal('debt_confirmed'), ...verified, decisionId: id }),
]);
export const DeferReason = z.enum(['provider_busy', 'provider_unavailable', 'v1_reserved', 'budget_exhausted', 'provider_quarantined', 'independent_family_unverified']);
const Deferred = z.strictObject({ kind: z.literal('deferred'), slot: Slot, turnId: digest, reason: DeferReason });
const Entry = z.union([Schedule, Verdict, Deferred, Disposition]);
export type CritiqueEntry = z.infer<typeof Entry>;
export type CritiqueRecord = { planDigest: string; entry: CritiqueEntry };
export interface CritiqueLedger {
  read(context: TenantContext, plan: PlanVersion): Promise<readonly CritiqueRecord[]>;
  append(context: TenantContext, plan: PlanVersion, entry: CritiqueEntry, proof?: object): Promise<void>;
}

export function critiqueEntryKey(entry: CritiqueEntry) {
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
    WHERE e.attested AND e.body->'parent' <> 'null'::jsonb
  )
  SELECT DISTINCT e.plan_digest,e.body FROM lineage l JOIN v2.plan_critique_entries e
    ON (e.scope_id,e.goal_id,e.plan_id,e.plan_digest)=($1,$2,l.plan_id,l.plan_digest) AND e.attested`,
  [scopeKey(path.scope), path.goalId, path.planId, planDigest(plan), plan.revision,
    parent?.planId ?? null, parent?.digest ?? null, parent?.revision ?? null]);
  return result.rows.map(row => ({ planDigest: digest.parse(row.plan_digest), entry: Entry.parse(row.body) }));
}

export async function readCritiqueDraft(sql: Sql, path: PlanVersion['path'], parent: z.infer<typeof PlanParentSchema>) {
  const row = (await sql.query(`SELECT body,canonical_bytes FROM v2.plan_critique_drafts
    WHERE (scope_id,goal_id,plan_id,plan_digest)=($1,$2,$3,$4)`,
  [scopeKey(path.scope), path.goalId, parent.planId, parent.digest])).rows[0];
  if (!row) return null;
  const draft = PlanVersionSchema.parse(row.body);
  if (draft.revision !== parent.revision || planDigest(draft) !== parent.digest || planBytes(draft) !== row.canonical_bytes) {
    return deny('plan_digest_mismatch');
  }
  return draft;
}

export async function followsCritiqueAncestor(sql: Sql, candidate: PlanVersion, ancestor: PlanVersion) {
  const expected = planDigest(ancestor);
  const visited = new Set<string>();
  let parent = candidate.planning.parent;
  while (parent && !visited.has(parent.digest)) {
    if (parent.planId === ancestor.path.planId && parent.revision === ancestor.revision && parent.digest === expected) return true;
    visited.add(parent.digest);
    parent = (await readCritiqueDraft(sql, candidate.path, parent))?.planning.parent ?? null;
  }
  return false;
}

async function latestDraft(sql: Sql, plan: PlanVersion) {
  const row = (await sql.query(`SELECT plan_id,plan_digest,body FROM v2.plan_critique_drafts
    WHERE (scope_id,goal_id)=($1,$2) ORDER BY ordinal DESC LIMIT 1`,
  [scopeKey(plan.path.scope), plan.path.goalId])).rows[0];
  if (!row) return null;
  return PlanParentSchema.parse({ planId: row.plan_id, digest: row.plan_digest, revision: PlanVersionSchema.parse(row.body).revision });
}

export class PostgresCritiqueLedger implements CritiqueLedger {
  /**
   * `attest` must run on a pool whose login may assume both `v2_app` and `v2_runtime_admin`
   * (a `ConnectionBroker` built with `assumeAppRole`). Authorization and the attested write
   * share that one transaction, so the write can never commit without its authorization.
   */
  constructor(private readonly broker: Pick<ConnectionBroker, 'run'>, private readonly attest?: Pick<ConnectionBroker, 'run'>) {}

  read(context: TenantContext, plan: PlanVersion) {
    return this.broker.run(context, { purpose: 'command', action: 'read' }, sql => history(sql, plan));
  }

  append(context: TenantContext, input: PlanVersion, entryInput: CritiqueEntry, proof?: object) {
    const plan = PlanVersionSchema.parse(input);
    const entry = Entry.parse(entryInput);
    const attestation = critiqueAttestation(context, plan, entry, proof);
    if (!this.attest || !attestation) return Promise.reject(new Error('critique_writer_required'));
    const { path } = plan;
    const keys = [scopeKey(path.scope), path.goalId, path.planId, planDigest(plan), critiqueEntryKey(entry)];
    return this.attest.run(context, { purpose: 'command', action: 'read' }, async sql => {
      const head = (await sql.query('SELECT plan_id FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2) FOR UPDATE',
        keys.slice(0, 2))).rows[0];
      if (!head) return deny('goal_unavailable');
      if (entry.kind === 'verdict' && (context.channel !== 'worker' || !sameSubject(context.principal.subject, entry.critique.reviewer)
          || !samePlan(path, entry.critique.path) || entry.critique.planDigest !== keys[3]
          || canonicalDigest(providerVerifiedModel(entry.usage)) !== canonicalDigest(entry.critique.servedModel))) {
        return deny('critique_attestation_binding_mismatch');
      }
      if ('actor' in entry && !sameSubject(entry.actor, context.principal.subject)) return deny('critique_attestation_binding_mismatch');
      if (entry.kind === 'owner_verified' || entry.kind === 'owner_debt' || entry.kind === 'owner_fix') {
        const owner = (await sql.query('SELECT owner_id,owner_actor FROM v2.goals WHERE (scope_id,goal_id)=($1,$2)', keys.slice(0, 2))).rows[0];
        if (context.channel === 'worker' || context.principal.role !== 'owner' || entry.actor.actorId !== owner?.owner_actor
            || entry.actor.principalId !== owner?.owner_id) return deny('current_owner_required');
        await assertControlGrant(sql, attestation.grant, { path: plan.path, taskId: null });
      }
      const saved = await sql.query(`SELECT body FROM v2.plan_critique_entries
        WHERE (scope_id,goal_id,plan_id,plan_digest,entry_id)=($1,$2,$3,$4,$5) AND attested`, keys);
      if (saved.rows[0]) {
        if (canonicalDigest(saved.rows[0].body) !== canonicalDigest(entry)) return deny('critique_entry_conflict');
        return;
      }
      if (entry.kind === 'schedule') {
        const latest = await latestDraft(sql, plan);
        if (latest && canonicalDigest(latest) !== canonicalDigest(plan.planning.parent)) return deny('critique_predecessor_required');
        if (!latest && plan.planning.parent && head.plan_id !== plan.planning.parent.planId) return deny('critique_predecessor_required');
      } else {
        const state = critiqueState(plan, await history(sql, plan));
        if (!state.schedule) return deny('critique_schedule_required');
        if ('actor' in entry) {
          const finding = state.open.find(item => item.findingId === entry.findingId) ?? deny('open_critique_objection_required');
          const choice = state.ownerChoices.get(entry.findingId);
          if (entry.kind === 'verified' && !sameSubject(finding.objector, entry.actor)) return deny('objector_verification_required');
          if (entry.kind === 'owner_debt' || entry.kind === 'owner_fix' || entry.kind === 'debt_confirmed') {
            if (finding.severity !== 'P2') return deny('invalid_severity_disposition');
          }
          if ((entry.kind === 'owner_debt' || entry.kind === 'owner_fix') && choice) return deny('owner_choice_already_recorded');
          if (entry.kind === 'debt_confirmed' && (choice?.kind !== 'owner_debt' || choice.decisionId !== entry.decisionId)) {
            return deny('owner_debt_decision_required');
          }
          if (finding.severity === 'P2' && (entry.kind === 'verified' || entry.kind === 'owner_verified') && choice?.kind !== 'owner_fix') {
            return deny('owner_fix_decision_required');
          }
        }
      }
      const grant = attestation.grant && {
        scope: scopeKey(attestation.grant.capability.resource.scope), grantId: attestation.grant.grantId,
        revision: attestation.grant.revision, revokeEpoch: attestation.grant.revokeEpoch,
        actorId: attestation.grant.grantee.actorId, principalId: attestation.grant.grantee.principalId,
        resourceKind: attestation.grant.capability.resource.kind, resourceId: attestation.grant.capability.resource.resourceId,
        action: attestation.grant.capability.action, purpose: attestation.grant.capability.purpose,
        capabilityId: attestation.grant.capability.capabilityId, policyVersion: attestation.grant.policyVersion,
      };
      await sql.query('SET LOCAL ROLE v2_runtime_admin');
      await sql.query('SELECT v2.attest_plan_critique($1,$2,$3,$4,$5,$6,$7,$8,$9)', [...keys, entry,
        entry.kind === 'schedule' ? plan : null, entry.kind === 'schedule' ? planBytes(plan) : null, grant ?? null]);
      await sql.query('SET LOCAL ROLE v2_app');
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
  for (const { entry, planDigest: from } of records) {
    if (entry.kind === 'verdict') {
      for (const finding of entry.critique.findings) findings.set(finding.findingId, finding);
      for (const detail of entry.objections) affectedTasks.set(detail.findingId, detail.affectedTaskIds);
    } else if (entry.kind === 'owner_debt' || entry.kind === 'owner_fix') {
      ownerChoices.set(entry.findingId, entry);
    } else if ('findingId' in entry && from === exactDigest) {
      closed.add(entry.findingId);
      if (entry.kind === 'debt_confirmed') debtReceipts.add(entry.findingId);
    }
  }
  const open = [...findings.values()].filter(({ findingId }) =>
    !closed.has(findingId) || (ownerChoices.get(findingId)?.kind === 'owner_debt' && !debtReceipts.has(findingId)));
  const authorModel = providerVerifiedModel(schedule?.authorUsage);
  const families = independentCritiqueFamilies(schedule?.authorUsage,
    verdicts.map(entry => ({ critique: entry.critique, reviewerEvidence: entry.usage })));
  const complete = schedule && authorModel && canonicalDigest(authorModel) === canonicalDigest(author.servedModel) && schedule.planRevision === plan.revision && plan.skillDigests.includes(schedule.skillDigest)
    && canonicalDigest(schedule.parent) === canonicalDigest(parent)
    && slotsFor(schedule.profile).length === verdicts.length
    && slotsFor(schedule.profile).every(slot => verdicts.some(entry =>
      entry.slot === slot && entry.evidenceDigest === schedule.manifestDigest && samePlan(entry.critique.path, plan.path)
      && entry.critique.planDigest === exactDigest && providerVerifiedModel(entry.usage)?.family === entry.critique.servedModel.family && entry.critique.servedModel.family !== authorModel.family
      && canonicalDigest(entry.critique.disciplines) === canonicalDigest(coverage(slot))));
  return {
    schedule, verdicts, current, open, affectedTasks, families, ownerChoices,
    ready: Boolean(complete && families.length && !open.some(finding => finding.severity !== 'P3')),
  };
}

export type CritiqueEvidenceReader = (context: TenantContext, path: PlanVersion['path'],
  sources: readonly z.infer<typeof ScopedEvidence>[], signal: AbortSignal, stage?: 'export' | 'citation') => Promise<{
    consentGrants?: readonly (GrantRef | null)[]; manifestDigest: string;
    contracts: ReturnType<typeof contractEvidence>; acceptance: { assertionId: string; ref: z.infer<typeof EvidenceRefSchema> }[];
  }>;

export function critiqueEvidenceReader(collector: ContextCollector): CritiqueEvidenceReader {
  return (context, path, sources, signal, stage = 'export') => collector.use(context, path, sources, stage, signal, items => ({
    consentGrants: items.map(item => item.consentGrant ?? null), manifestDigest: canonicalDigest(provenanceManifest(items)),
    acceptance: acceptanceEvidence(items), contracts: contractEvidence(items),
  }));
}

export type PlanReviewAuthority = {
  requirements: z.infer<typeof ContextRequirements>;
  ownerQuestions: z.infer<typeof QuestionSchema>[];
  readEvidence: CritiqueEvidenceReader;
  findingClosure?: Pick<FindingClosureSources, 'readFix' | 'readVerification'>;
};

export type PlanCritiqueChecks = {
  records: CritiqueRecord[]; schedule: z.infer<typeof Schedule>; mapped: PlanVersion['planning']['checks'][number]['bindings'][number]['acceptance'];
  requirements: z.infer<typeof ContextRequirements>; current: CritiqueEntry[];
};

/** Digest of the attested critique ledger a decision saw: any later entry (verdict, disposition) changes it. */
export function critiqueHistoryDigest(records: readonly CritiqueRecord[]) {
  return canonicalDigest(records.map(record => canonicalDigest(record)).sort());
}

/**
 * The SQL-local half of the plan critique (#575): ledger history and completeness, freshness by the database clock,
 * the requirements digest, acceptance mapping and Owner questions. A Telegram decision runs this live; only the
 * evidence re-read is replaced by a consumed critique attestation.
 */
export async function planCritiqueChecks(sql: Sql, plan: PlanVersion, authority: PlanReviewAuthority | undefined,
  publishing = false): Promise<PlanCritiqueChecks> {
  const records = await history(sql, plan);
  const state = critiqueState(plan, records);
  if (!state.ready || !state.schedule) return deny('independent_plan_critique_required');
  if (publishing && (await latestDraft(sql, plan))?.digest !== planDigest(plan)) return deny('critique_predecessor_required');
  const result = await sql.query('SELECT clock_timestamp() < $1::timestamptz AS fresh', [state.schedule.freshUntil]);
  if (result.rows[0]?.fresh !== true) return deny('stale_critique_evidence');
  if (!authority) return deny('planning_review_authority_unavailable');
  const requirements = ContextRequirements.parse(authority.requirements);
  const mapped = plan.planning.checks.flatMap(task => task.bindings.flatMap(binding => binding.acceptance));
  const required = new Set(requirements.acceptance);
  if (state.schedule.requirementsDigest !== canonicalDigest(requirements)
      || mapped.some(item => !required.has(item.assertionId)) || new Set(mapped.map(item => item.assertionId)).size !== required.size) {
    return deny('invalid_plan_acceptance_mapping');
  }
  const questions = (input: z.infer<typeof QuestionSchema>[]) =>
    QuestionSchema.array().parse(input).map(canonicalDigest).sort();
  if (canonicalDigest(questions(plan.planning.ownerQuestions)) !== canonicalDigest(questions(authority.ownerQuestions))) {
    return deny('unbound_plan_question');
  }
  return { records, schedule: state.schedule, mapped, requirements, current: state.current };
}

/**
 * P0/P1 finding closure (#575 F-03): every P0/P1 finding of the ledger must read back as resolved through
 * `FindingClosureReader`. Returns the digest of the readbacks it relied on, so a Telegram Duyệt can compare them.
 * Successor closure readback is not wired for attestation. Park until it is available.
 */
export async function findingClosureDigest(context: TenantContext, plan: PlanVersion, authority: PlanReviewAuthority,
  records: readonly CritiqueRecord[], signal: AbortSignal) {
  const closures = [];
  if (plan.planning.replan) return deny('independent_plan_critique_required');
  for (const { entry } of records) {
    if (entry.kind !== 'verdict') continue;
    for (const finding of entry.critique.findings) {
      if (finding.severity !== 'P0' && finding.severity !== 'P1') continue;
      const closure = await FindingClosureReader.readFromRecords(context, plan, finding, records, signal, authority.findingClosure);
      if (closure.state !== 'resolved' || !closure.fixSha || !closure.verificationReceipt) return deny('independent_plan_critique_required');
      closures.push({ findingId: closure.findingId, fixSha: closure.fixSha, verificationReceipt: closure.verificationReceipt });
    }
  }
  return canonicalDigest(closures.sort((a, b) => a.findingId < b.findingId ? -1 : a.findingId > b.findingId ? 1 : 0));
}

/**
 * The evidence half: re-export the scheduled and cited sources under `context` and check contracts. Finding closures
 * run when `closures` (default: only when publishing, the unchanged CLI rule); their digest is returned, else null.
 */
export async function readPlanCritiqueEvidence(context: TenantContext, plan: PlanVersion, authority: PlanReviewAuthority,
  checks: PlanCritiqueChecks, publishing = false, closures = publishing,
  consent?: { ref: GrantRef; resourceScope: ScopedEvidence['scope']; brainId: string }): Promise<string | null> {
  const { records, schedule, mapped, requirements } = checks;
  return withTimeout(async signal => {
    const observed = await authority.readEvidence(context, plan.path, schedule.evidence, signal);
    if (consent && (observed.consentGrants?.length !== schedule.evidence.length
        || schedule.evidence.some((item, index) => item.brain !== consent.brainId
          || canonicalDigest(item.scope) !== canonicalDigest(consent.resourceScope)
          || canonicalDigest(observed.consentGrants?.[index] ?? null) !== canonicalDigest(consent.ref)))) {
      return deny('critique_verifier_consent_unavailable');
    }
    if (observed.manifestDigest !== schedule.manifestDigest) return deny('stale_critique_evidence');
    const acceptance = new Set(observed.acceptance.map(({ assertionId, ref }) => canonicalDigest({ assertionId, ref })));
    if (mapped.some(({ assertionId, evidence: ref }) => !acceptance.has(canonicalDigest({ assertionId, ref })))) {
      return deny('invalid_plan_acceptance_mapping');
    }
    const tasks = new Map(plan.tasks.map(task => [task.path.taskId, task]));
    const reaches = (start: string, producer: string, seen: Set<string>): boolean => {
      if (seen.has(start)) return false;
      seen.add(start);
      return !!tasks.get(start)?.dependencies.some(dep => dep === producer || reaches(dep, producer, seen));
    };
    const edges = new Map(plan.planning.contracts.map(contract => [contract.contractId, contract]));
    if (edges.size !== plan.planning.contracts.length || edges.size !== requirements.contracts.length
        || new Set(requirements.contracts.map(item => item.contractId)).size !== edges.size) return deny('invalid_plan_contract_binding');
    for (const { contractId, producer, consumers } of requirements.contracts) {
      const edge = edges.get(contractId);
      if (!edge || tasks.get(edge.producer)?.repositoryId !== producer
          || consumers.some(repo => !edge.consumers.some(task => tasks.get(task)?.repositoryId === repo))
          || edge.consumers.some(task => !consumers.includes(tasks.get(task)!.repositoryId) || !reaches(task, edge.producer, new Set()))) {
        return deny('invalid_plan_contract_binding');
      }
      const evidence = observed.contracts.filter(item => item.contractId === contractId);
      const participants = [{ role: 'producer', repositoryId: producer }, ...consumers.map(repositoryId => ({ role: 'consumer', repositoryId }))];
      if (participants.some(({ role, repositoryId }) => evidence.filter(item => item.role === role && item.repositoryId === repositoryId).length !== 1)
          || evidence.length !== participants.length || evidence.some(item => item.version !== edge.version)
          || canonicalDigest(evidence.map(item => canonicalDigest(item.ref)).sort()) !== canonicalDigest(edge.evidence.map(canonicalDigest).sort())) {
        return deny('invalid_plan_contract_binding');
      }
    }
    for (const entry of checks.current) {
      if ('proofDigest' in entry && (await authority.readEvidence(context, plan.path, [entry.source], signal, 'citation')).manifestDigest !== entry.proofDigest) {
        return deny('stale_critique_evidence');
      }
    }
    return closures && !(publishing && plan.planning.replan) ? findingClosureDigest(context, plan, authority, records, signal) : null;
  }, 4_500, 'planning_evidence_timeout');
}

export async function requirePlanCritique(sql: Sql, context: TenantContext, plan: PlanVersion,
  authority: PlanReviewAuthority | undefined, publishing = false) {
  const checks = await planCritiqueChecks(sql, plan, authority, publishing);
  await readPlanCritiqueEvidence(context, plan, authority!, checks, publishing);
  return checks.schedule;
}

export async function readPlanCritique(sql: Sql, plan: PlanVersion) {
  return critiqueState(plan, await history(sql, plan));
}
