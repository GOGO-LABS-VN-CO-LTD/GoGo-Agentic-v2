import { attestCritique } from './critique-attestation.ts';
import { z } from 'zod';
import { canonicalDigest, planBytes, planDigest } from '../contracts/digests.ts';
import { requireLivePlan } from '../contracts/admission.ts';
import type { PlanAuthority } from '../contracts/admission.ts';
import { FindingSchema, PlanVersionSchema } from '../contracts/domain.ts';
import type { Finding } from '../contracts/domain.ts';
import type { Grant } from '../contracts/expansion.ts';
import { GrantRefSchema } from '../contracts/expansion.ts';
import { checkApprovalGrant, GrantAuthoritySchema } from '../contracts/identity.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { deny, digest, EvidenceRefSchema, id, sameScope, sameSubject, SubjectSchema } from '../contracts/scope.ts';
import { transitionFinding, validateCritique } from '../contracts/transitions.ts';
import { EvidenceFailure, provenanceManifest, ScopedEvidence } from '../context/collection.ts';
import type { ContextCollector } from '../context/collection.ts';
import { ContextRequirements } from '../context/assessment.ts';
import { CliReceipt, providerVerifiedModel } from '../contracts/cli.ts';
import { UsageLedgerRecordSchema } from '../contracts/usage.ts';
import { modelIdentity, pinnedCritic } from '../reasoning/routes.ts';
import type { CriticModel } from '../reasoning/routes.ts';
import type { PlanCandidate } from './candidates.ts';
import { coverage, critiqueState, Discipline, slotsFor, Verdict } from './critique-ledger.ts';
import type { CritiqueLedger, CritiqueEntry, DeferReason, Profile, Slot } from './critique-ledger.ts';

const Policy = z.strictObject({
  effectiveConfigDigest: digest, ownerEnabledCompact: z.boolean(), infrastructure: z.boolean(), securitySensitive: z.boolean(),
  skillDigest: digest, routeRevision: z.int().positive().optional(),
});
export const CritiqueReason = z.enum(['missing_acceptance', 'unvalidated_assumption', 'incorrect_contract', 'missing_dependency', 'unsound_scope',
  'insufficient_test_evidence', 'unsafe_rollback', 'excess_authority', 'unsafe_disclosure', 'unsupported_claim']);
const objections = z.array(z.strictObject({
  severity: FindingSchema.shape.severity,
  reason: CritiqueReason,
  evidence: z.array(EvidenceRefSchema).min(1).max(16),
  affectedTaskIds: z.array(id).min(1).max(128),
})).max(32);
export const CritiqueReply = z.strictObject({
  reviews: z.array(z.strictObject({
    discipline: Discipline, verdict: z.enum(['clear', 'objected']),
    citations: z.array(EvidenceRefSchema).min(1).max(64), objections,
  }).refine(review => (review.verdict === 'objected') === Boolean(review.objections.length))).min(1).max(4),
});
const DispatchReceipt = z.strictObject({
  requestDigest: digest, sessionId: id, invocationId: id, outputDigest: digest, receipt: EvidenceRefSchema, usage: CliReceipt,
});
const proof = { result: z.literal('pass'), evidence: ScopedEvidence };
const owner = { decisionId: id, authorization: GrantRefSchema, grants: GrantAuthoritySchema };
const Verification = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('verified'), ...proof }),
  z.strictObject({ kind: z.literal('owner_verified'), ...proof, ...owner }),
  z.strictObject({ kind: z.literal('owner_debt'), ...owner }),
  z.strictObject({ kind: z.literal('owner_fix'), ...owner }),
  z.strictObject({ kind: z.literal('debt_confirmed'), ...proof, decisionId: id }),
]);
export type CritiqueVerification = z.infer<typeof Verification> & { planDigest: string; findingId: string; actor: z.infer<typeof SubjectSchema> };

const focus = {
  ba: ['requirements', 'acceptance coverage', 'assumptions', 'omissions'],
  architecture: ['boundaries', 'contract compatibility', 'dependency order', 'feasibility'],
  qa: ['observable checks', 'test evidence', 'negative scenarios', 'rollback'],
  security: ['least privilege', 'evidence ACLs', 'disclosure', 'trust boundaries'],
};
function reviewProfile(plan: PlanAuthority['plan'], policy: z.infer<typeof Policy>): z.infer<typeof Profile> {
  if (plan.planning.repositories.length > 1 || policy.infrastructure || policy.securitySensitive
      || [plan.risk, ...plan.tasks.map(task => task.risk)].some(risk => risk === 'high' || risk === 'critical')) return 'specialist';
  if (plan.risk === 'medium' || plan.tasks.some(task => task.risk === 'medium')) return 'dependencies';
  return policy.ownerEnabledCompact ? 'compact' : 'standard';
}

export type CritiqueRequest = {
  turnId: string; planDigest: string; plan: PlanCandidate['plan']; profile: z.infer<typeof Profile>; slot: z.infer<typeof Slot>;
  review: { discipline: z.infer<typeof Discipline>; focus: string[] }[];
  route: CriticModel; routeRevision?: number; skillDigest: string; freshSession: true; readOnly: true;
  requirements: z.infer<typeof ContextRequirements>; evidence: readonly ScopedEvidence[]; manifestDigest: string;
};
type DispatchResult = { kind: 'confirmed'; receipt: unknown; output: unknown }
  | { kind: 'unavailable'; reason: z.infer<typeof DeferReason> }
  | { kind: 'invalid_input'; code: string }
  | { kind: 'unconfirmed' };

// The composition root binds these to #43 confirmed readback and the G2 durable
// retry/notice path. The dispatch adapter materializes the manifest at the start fence.
export interface CritiqueDispatch {
  run: (context: TenantContext, request: CritiqueRequest, signal: AbortSignal) => Promise<DispatchResult>;
  queueAndNotify: (context: TenantContext, request: CritiqueRequest, reason: z.infer<typeof DeferReason>,
    signal: AbortSignal) => Promise<void>;
}
export type CritiqueAuthority = {
  live: PlanAuthority; policy: z.infer<typeof Policy>; requirements: z.infer<typeof ContextRequirements>;
  evidence: readonly ScopedEvidence[];
  readAuthor(context: TenantContext, candidate: PlanCandidate, signal: AbortSignal): Promise<unknown>;
};
type Verify = (context: TenantContext, planDigest: string, finding: Finding, signal: AbortSignal) => Promise<CritiqueVerification>;

/**
 * The verdict validation PlanCritic runs on one confirmed critic reply, shared with the claimed critique attester
 * (tgp1b-obskey-decision.md: reviewer, signed model pin, provider-served family, discipline coverage, citations, objections,
 * task IDs). `unverified`: the served model is not provider-verified (the caller queues `independent_family_unverified`).
 * Every other refusal denies.
 */
export function critiqueVerdict(input: { context: TenantContext; live: PlanAuthority; slot: z.infer<typeof Slot>; requestDigest: string;
  manifestDigest: string; inputs: readonly ScopedEvidence[]; authorUsage: unknown; authorModel: { family: string };
  challenger: ReturnType<typeof modelIdentity>; verdicts: readonly { sessionId: string; invocationId: string }[]; output: unknown;
  receipt: unknown }): { kind: 'unverified' } | { kind: 'verdict'; verdict: z.infer<typeof Verdict> } {
  const { context, live, slot, requestDigest, manifestDigest, inputs, authorUsage, authorModel, challenger, verdicts, output } = input;
  const plan = requireLivePlan(context, live);
  const exactDigest = planDigest(plan);
  const receipt = DispatchReceipt.parse(input.receipt);
  if (receipt.requestDigest !== requestDigest || verdicts.some(entry =>
    entry.sessionId === receipt.sessionId || entry.invocationId === receipt.invocationId)) {
    return deny('invalid_or_dependent_critique');
  }
  const served = providerVerifiedModel(receipt.usage);
  if (!served) return { kind: 'unverified' as const };
  if (served.family === authorModel.family || canonicalDigest(served) !== canonicalDigest(challenger)) {
    return deny('invalid_or_dependent_critique');
  }
  const parsed = CritiqueReply.safeParse(output);
  if (!parsed.success) return deny('malformed_plan_critique');
  if (receipt.outputDigest !== canonicalDigest(parsed.data)) return deny('critique_readback_mismatch');
  const byDiscipline = new Map(parsed.data.reviews.map(item => [item.discipline, item]));
  const disciplines = coverage(slot);
  if (parsed.data.reviews.length !== disciplines.length || disciplines.some(key => !byDiscipline.has(key))) {
    return deny('malformed_plan_critique');
  }
  const taskIds = new Set(plan.tasks.map(task => task.path.taskId));
  const allowed = new Set(inputs.map(item => canonicalDigest(item.ref)));
  const evidence = parsed.data.reviews.flatMap(item => [...item.citations, ...item.objections.flatMap(objection => objection.evidence)]);
  if (evidence.some(ref => !allowed.has(canonicalDigest(ref)))) return deny('unauthorized_critique_evidence');
  const details = disciplines.flatMap(discipline => byDiscipline.get(discipline)!.objections.map(objection => {
    const affectedTaskIds = [...new Set(objection.affectedTaskIds)].sort();
    if (affectedTaskIds.length !== objection.affectedTaskIds.length || affectedTaskIds.some(taskId => !taskIds.has(taskId))) {
      return deny('invalid_critique_task');
    }
    const findingId = canonicalDigest({ exactDigest, slot, discipline, ...objection, affectedTaskIds });
    const finding: Finding = {
      version: 1, findingId, discipline, planDigest: exactDigest, path: plan.path, state: 'open',
      exactRevision: exactDigest, taskId: affectedTaskIds.length === 1 ? affectedTaskIds[0]! : null,
      severity: objection.severity, objector: context.principal.subject, servedModel: served,
      evidence: objection.evidence, previousFindingRevision: null, resolution: null,
      dod: { version: 1, dodId: findingId, assertion: objection.reason, verificationCheckId: findingId, evidenceRequired: true },
    };
    return { finding, affectedTaskIds };
  }));
  const critique = validateCritique(context, {
    version: 1, path: plan.path, planDigest: exactDigest, reviewer: context.principal.subject, servedModel: served,
    disciplines, findings: details.map(item => item.finding),
  }, live, authorUsage, receipt.usage, inputs.map(item => item.ref));
  const verdict = Verdict.parse({ kind: 'verdict', slot, sessionId: receipt.sessionId, invocationId: receipt.invocationId,
    receipt: receipt.receipt, usage: receipt.usage, requestDigest, evidenceDigest: manifestDigest, critique,
    citations: [...new Map(evidence.map(ref => [canonicalDigest(ref), ref])).values()],
    objections: details.map(({ finding, affectedTaskIds }) => ({ findingId: finding.findingId, affectedTaskIds })) });
  return { kind: 'verdict', verdict };
}

export function critiqueRequests(plan: PlanCandidate['plan'], policy: CritiqueAuthority['policy'],
  requirements: CritiqueAuthority['requirements'], evidence: readonly ScopedEvidence[], manifestDigest: string) {
  const pin = pinnedCritic(plan.pinnedModels);
  if (!pin) return deny('unpinned_critique_route');
  const challenger = modelIdentity(pin);
  const exactDigest = planDigest(plan);
  const profile = reviewProfile(plan, policy);
  const inputs = [...evidence].sort((a, b) => a.ref.evidenceId < b.ref.evidenceId ? -1 : 1);
  return slotsFor(profile).map((slot): CritiqueRequest => {
      const review = coverage(slot).map(discipline => ({ discipline, focus: [
        ...focus[discipline],
        ...(profile === 'dependencies' ? ['uncertain contracts and dependencies'] : []),
        ...(profile === 'specialist' ? ['failure containment', 'cross-boundary impact', 'specialist verification evidence'] : []),
      ] }));
      const binding = { planDigest: exactDigest, profile, slot, route: challenger, skillDigest: policy.skillDigest, requirements, manifestDigest,
        ...(policy.routeRevision && { routeRevision: policy.routeRevision }) };
      return { ...binding, turnId: canonicalDigest(binding), plan, review, evidence: inputs, freshSession: true, readOnly: true };
  });
}

export class PlanCritic {
  constructor(private readonly ledger: CritiqueLedger, private readonly collector: Pick<ContextCollector, 'use'>,
    private readonly dispatch: CritiqueDispatch, private readonly verify: Verify) {}

  #record(context: TenantContext, plan: PlanCandidate['plan'], entry: CritiqueEntry, grant?: Grant) {
    return this.ledger.append(context, plan, entry, attestCritique(context, plan, entry, grant));
  }

  async review(context: TenantContext, candidate: PlanCandidate, authority: CritiqueAuthority, signal: AbortSignal,
    selected?: { requestDigest: string; dispatch: CritiqueDispatch }) {
    const { live } = authority;
    const plan = PlanVersionSchema.parse(requireLivePlan(context, live));
    const { planning } = plan;
    const exactDigest = planDigest(plan);
    if (exactDigest !== candidate.digest || planBytes(plan) !== candidate.canonicalBytes || planDigest(candidate.plan) !== exactDigest) {
      return deny('invalid_candidate_digest');
    }
    const pin = pinnedCritic(plan.pinnedModels);
    if (!pin) return deny('unpinned_critique_route');
    const challenger = modelIdentity(pin);
    const policy = Policy.parse(authority.policy);
    if (policy.effectiveConfigDigest !== live.effectiveConfigDigest || !plan.skillDigests.includes(policy.skillDigest)
       ) return deny('unpinned_critique_route');
    const authorReadback = z.strictObject({ planDigest: digest, usage: UsageLedgerRecordSchema })
      .safeParse(await authority.readAuthor(context, candidate, signal)).data;
    const authorUsage = authorReadback?.usage;
    const authorModel = providerVerifiedModel(authorUsage);
    const authorInvocation = authorUsage?.kind === 'settlement' && authorUsage.invocation;
    const independent = authorReadback?.planDigest === exactDigest && authorInvocation && authorInvocation.phase === 'plan'
      && sameScope(authorInvocation.scope, plan.path.scope)
      && (authorInvocation.work.kind === 'planning' && authorInvocation.work.goalId === plan.path.goalId
        || authorInvocation.work.kind === 'execution' && authorInvocation.work.run.goalId === plan.path.goalId)
      && authorModel
      && canonicalDigest(authorModel) === canonicalDigest(planning.author.servedModel) && authorModel.family !== challenger.family;
    const dispatch = selected?.dispatch ?? this.dispatch;

    const profile = reviewProfile(plan, policy);
    const requirements = ContextRequirements.parse(authority.requirements);
    const evidence = z.array(ScopedEvidence).max(64).parse(authority.evidence);
    const evidenceByRef = new Map(evidence.map(item => [canonicalDigest(item.ref), item]));
    if (evidenceByRef.size !== evidence.length) return deny('ambiguous_critique_evidence');
    const inputs = [...evidence].sort((a, b) => a.ref.evidenceId < b.ref.evidenceId ? -1 : 1);
    if (!inputs.length || new Set(inputs.map(item => item.ref.evidenceId)).size !== inputs.length
        || planning.provenance.some(item => !evidenceByRef.has(canonicalDigest(item.ref)))) return deny('unauthorized_critique_evidence');
    const checkEvidence = () => this.collector.use(context, plan.path, inputs, 'export', signal, collected => {
      const manifest = provenanceManifest(collected);
      const entries = new Set(manifest.map(canonicalDigest));
      if (planning.provenance.some(item => !entries.has(canonicalDigest(item)))) throw new EvidenceFailure('source_changed');
      return {
        manifestDigest: canonicalDigest(manifest),
        freshUntil: new Date(Math.min(...manifest.map(item => Date.parse(item.freshUntil)))).toISOString(),
      };
    });

    const { manifestDigest, freshUntil } = await checkEvidence();
    const requirementsDigest = canonicalDigest(requirements);
    const state = critiqueState(plan, await this.ledger.read(context, plan));
    let matched = false;
    for (const request of critiqueRequests(plan, policy, requirements, inputs, manifestDigest)) {
      const { slot } = request;
      const requestDigest = canonicalDigest(request);
      if (selected && selected.requestDigest !== requestDigest) continue;
      matched = true;
      if (!independent || !authorUsage) {
        await dispatch.queueAndNotify(context, request, 'independent_family_unverified', signal);
        return { kind: 'queued' as const, slot, reason: 'independent_family_unverified' as const };
      }
      await this.#record(context, plan, { kind: 'schedule', profile, planRevision: plan.revision, manifestDigest, freshUntil,
        parent: planning.parent, evidence: inputs, authorUsage, requirementsDigest, skillDigest: policy.skillDigest });
      for (const entry of state.current) {
        if (entry.kind === 'deferred' && entry.turnId === request.turnId) {
          await dispatch.queueAndNotify(context, request, entry.reason, signal);
        }
      }
      if (state.verdicts.some(entry => entry.slot === slot)) continue;
      signal.throwIfAborted();
      const result = await dispatch.run(context, request, signal);
      signal.throwIfAborted();
      if (result.kind === 'unavailable') {
        await this.#record(context, plan, { kind: 'deferred', slot, turnId: request.turnId, reason: result.reason });
        await dispatch.queueAndNotify(context, request, result.reason, signal);
        return { kind: 'queued' as const, slot, reason: result.reason };
      }
      if (result.kind === 'invalid_input') return result;
      if (result.kind === 'unconfirmed') return { kind: 'waiting_readback' as const, slot };
      if ((await checkEvidence()).manifestDigest !== manifestDigest) throw new EvidenceFailure('source_changed');
      const built = critiqueVerdict({ context, live, slot, requestDigest, manifestDigest, inputs, authorUsage, authorModel, challenger,
        verdicts: state.verdicts, output: result.output, receipt: result.receipt });
      if (built.kind === 'unverified') {
        await dispatch.queueAndNotify(context, request, 'independent_family_unverified', signal);
        return { kind: 'queued' as const, slot, reason: 'independent_family_unverified' as const };
      }
      const { verdict } = built;
      await this.#record(context, plan, verdict);
      state.verdicts.push(verdict);
    }
    if (selected && !matched) return deny('critique_dispatch_binding_mismatch');
    return { kind: 'reviewed' as const, ...critiqueState(plan, await this.ledger.read(context, plan)) };
  }

  async close(context: TenantContext, live: PlanAuthority, findingId: string, signal: AbortSignal) {
    const plan = requireLivePlan(context, live);
    const exactDigest = planDigest(plan);
    const state = critiqueState(plan, await this.ledger.read(context, plan));
    const saved = state.current.find(entry =>
      'findingId' in entry && entry.kind !== 'owner_debt' && entry.kind !== 'owner_fix' && entry.findingId === findingId);
    if (saved && 'actor' in saved && sameSubject(saved.actor, context.principal.subject)) return { kind: saved.kind };
    const finding = state.open.find(item => item.findingId === findingId) ?? deny('open_critique_objection_required');
    const receipt = await this.verify(context, exactDigest, finding, signal);
    const { planDigest: boundDigest, findingId: boundId, actor, ...raw } = receipt;
    if (boundDigest !== exactDigest || boundId !== findingId || !sameSubject(actor, context.principal.subject)) {
      return deny('critique_verification_binding_mismatch');
    }
    const disposition = Verification.parse(raw);
    const { kind } = disposition;
    let grant: Grant | undefined;
    if (kind === 'owner_verified' || kind === 'owner_debt' || kind === 'owner_fix') {
      if (context.channel === 'worker' || context.principal.role !== 'owner' || !sameSubject(actor, live.owner)) {
        return deny('current_owner_required');
      }
      grant = checkApprovalGrant(context, plan.path, live.membershipEpoch, disposition.grants, disposition.authorization,
        live.owner, plan.approvalCapabilityId, null);
    }
    const choice = state.ownerChoices.get(findingId);
    if (kind === 'owner_debt' || kind === 'owner_fix') {
      if (finding.severity !== 'P2') return deny('invalid_severity_disposition');
      if (choice) {
        if (choice.kind !== kind || choice.decisionId !== disposition.decisionId) return deny('owner_choice_already_recorded');
        return { kind };
      }
      await this.#record(context, plan, { kind, findingId, actor,
        decisionId: disposition.decisionId, authorization: disposition.authorization }, grant);
      return { kind };
    }
    if (choice?.kind === 'owner_debt' && kind !== 'debt_confirmed') return deny('owner_debt_receipt_required');
    if (finding.severity === 'P2' && (kind === 'verified' || kind === 'owner_verified') && choice?.kind !== 'owner_fix') {
      return deny('owner_fix_decision_required');
    }
    if (kind === 'verified') {
      transitionFinding(context, { ...finding, state: 'verifying', path: plan.path, planDigest: exactDigest,
        taskId: null, exactRevision: exactDigest }, 'resolved', live, exactDigest, {
        version: 1, findingId, planDigest: exactDigest, exactRevision: exactDigest, verifiedBy: actor,
        result: disposition.result, evidence: disposition.evidence.ref,
      });
    }
    if (kind === 'debt_confirmed' && (finding.severity !== 'P2' || choice?.kind !== 'owner_debt' || choice.decisionId !== disposition.decisionId)) {
      return deny('owner_debt_decision_required');
    }

    const proofDigest = await this.collector.use(context, plan.path, [disposition.evidence], 'citation', signal,
      items => canonicalDigest(provenanceManifest(items)));
    signal.throwIfAborted();
    const evidence = disposition.evidence.ref;
    const bound = { findingId, actor, evidence, source: disposition.evidence, proofDigest };
    const entry: CritiqueEntry = disposition.kind === 'owner_verified'
      ? { ...bound, kind: disposition.kind, decisionId: disposition.decisionId, authorization: disposition.authorization }
      : disposition.kind === 'debt_confirmed' ? { ...bound, kind: disposition.kind, decisionId: disposition.decisionId }
        : { ...bound, kind: disposition.kind };
    await this.#record(context, plan, entry, grant);
    return { kind };
  }
}
