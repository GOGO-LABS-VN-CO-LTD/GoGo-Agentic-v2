import { z } from 'zod';
import { ContextRequirements } from '../context/assessment.ts';
import { providerVerifiedModel } from '../contracts/cli.ts';
import { canonicalDigest, planBytes, planDigest } from '../contracts/digests.ts';
import { PlanAuthoritySchema, requireLivePlan } from '../contracts/admission.ts';
import type { PlanAuthority } from '../contracts/admission.ts';
import { PlanVersionSchema } from '../contracts/domain.ts';
import type { PlanVersion } from '../contracts/domain.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { deny, digest, DomainDenial, id, sameScope, sameSubject } from '../contracts/scope.ts';
import { UsageLedgerRecordSchema } from '../contracts/usage.ts';
import type { Sql } from '../persistence/postgres.ts';
import { scopeKey } from '../persistence/postgres.ts';
import { resolveClaimedPlanBindings } from '../persistence/telegram-planning-authority.ts';
import { requireTelegramPlanningLive } from '../persistence/telegram-planning-claim.ts';
import { readTelegramPlanningManifest } from '../persistence/telegram-planning-manifest.ts';
import { readClaimedScheduleEvidence } from '../persistence/telegram-planning-schedule.ts';
import { agreedFacts, ClaimedAuthor, observationBinding } from '../persistence/telegram-planning-start.ts';
import { observedSettlement } from '../persistence/telegram-planning-trusted.ts';
import { ClaimedTurnSchema, criticSlot } from '../persistence/telegram-planning-turns.ts';
import type { ClaimedTurn } from '../persistence/telegram-planning-turns.ts';
import { modelIdentity, pinnedCritic } from '../reasoning/routes.ts';
import { attestCritique } from './critique-attestation.ts';
import { critiqueHistory, critiqueState } from './critique-ledger.ts';
import type { CritiqueEntry, PostgresCritiqueLedger } from './critique-ledger.ts';
import { critiqueRequests, critiqueVerdict } from './critique.ts';
import type { CritiqueRequest } from './critique.ts';
import { parseCritiqueObservationEnvelope } from './critique-observation-port.ts';
import type { CritiqueObservationOpener } from './critique-observation-port.ts';
import { claimedCritiquePolicy } from './telegram-claimed-authority.ts';
import type { PlanningClaimsBinding } from './telegram-planning-manifest.ts';

// TGP-P1b I6c-2 (#574, tgp1b-i6c-design.md §1, tgp1b-i6c2-schedule.md §1): the critique attester's core, run only in the
// attester process (its own login: v2_app + v2_critique_writer, NOINHERIT) for the commissioned worker's context. The
// request carries lookup keys only; every fact is derived here on the attested transaction, from durable rows:
// * schedule: the live attempt and its sealed synthesis turn, the pinned manifest, the sealed handoff (candidate and
//   critique request digests), the synthesis settlement and authorship (author independence as PlanCritic checks it),
//   and the metadata-only schedule evidence (0132: export grant, destination, lineage, ACL, expiry, tombstones). The
//   rebuilt critique requests must equal the sealed digests; the candidate's provenance must be in the manifest. The
//   in-process proof is minted for exactly the derived plan and entry, then appended through the narrow writer, all on
//   one transaction. A replay of the same facts commits nothing new and answers the committed entry.
// * verdict (0133, tgp1b-obskey-decision.md option 3): keys {attemptId, slot, requestDigest} only. The committed schedule
//   (else `critique_schedule_required`), the live fence, the sealed handoff (the request digest must be one of its own and
//   rebuild to the named slot), the critic turn row, the session's receipt, settlement and the supervisor's sealed
//   envelope (telegram_planning_critic_observation). The envelope is opened by its stored key ID against those durable
//   facts; the observation must agree with the settlement and name the slot's own session and invocation. Then the shared
//   PlanCritic validator (critiqueVerdict) on the schedule's inputs, manifest and author usage, the proof, the append.
//   It never settles: the worker's settle already ran on the supervisor's receipt.
export type ClaimedAttestation = Readonly<{ kind: 'attested'; entryId: string; entryDigest: string }>
  | Readonly<{ kind: 'parked'; code: string }>;

const Attempt = z.object({ attempt_id: id, goal_id: id, plan_id: id, grant_id: id, manifest_digest: digest,
  worker_actor: id, worker_principal: id, membership_epoch: z.coerce.number().int().nonnegative(),
  scope_epoch: z.coerce.number().int().nonnegative() });
const Owner = z.object({ owner_actor: id, owner_id: id });
const TurnState = z.object({ author: ClaimedAuthor.nullable(), settlement: UsageLedgerRecordSchema.nullable(), invocation: z.unknown() });
const SealedRequests = z.array(z.strictObject({ requestDigest: digest })).min(1).max(8);
const CriticObservation = z.strictObject({ sessionId: id, envelope: z.unknown(), receiptDigest: digest, settlement: UsageLedgerRecordSchema,
  invocationId: id });

// A denial, a malformed durable fact or a refused manifest is a park with its code; anything else (storage, transport)
// propagates and the caller answers unavailable.
async function parked(work: () => Promise<{ entryId: string; entryDigest: string }>): Promise<ClaimedAttestation> {
  try {
    return { kind: 'attested', ...await work() };
  } catch (error) {
    if (error instanceof DomainDenial) return { kind: 'parked', code: error.message };
    if (error instanceof z.ZodError) return { kind: 'parked', code: 'claimed_attester_facts_invalid' };
    if (error instanceof Error && /^planning_manifest_[a-z_]+$/u.test(error.message)) return { kind: 'parked', code: error.message };
    throw error;
  }
}

export class ClaimedCritiqueAttester {
  /** `afterDerive` is a test seam only: it runs on the attested transaction between the derivation and the recheck. */
  constructor(private readonly ledger: Pick<PostgresCritiqueLedger, 'attestDerived'>, private readonly binding: () => PlanningClaimsBinding,
    private readonly opener: CritiqueObservationOpener, private readonly afterDerive?: () => Promise<void>) {}

  schedule(context: TenantContext, attemptInput: string): Promise<ClaimedAttestation> {
    const attemptId = id.parse(attemptInput);
    return parked(async () => {
      const { entryId, entryDigest } = await this.ledger.attestDerived(context, async sql => {
        const derived = await this.#schedule(sql, context, attemptId);
        await this.afterDerive?.();
        return { ...derived, proof: attestCritique(context, derived.plan, derived.entry) };
      });
      return { entryId, entryDigest };
    });
  }

  verdict(context: TenantContext, attemptInput: string, slotInput: string, requestInput: string): Promise<ClaimedAttestation> {
    return parked(async () => {
      const attemptId = id.parse(attemptInput);
      const requestDigest = digest.parse(requestInput);
      const slot = z.string().max(64).parse(slotInput);
      const { entryId, entryDigest } = await this.ledger.attestDerived(context, async sql => {
        const derived = await this.#verdict(sql, context, attemptId, slot, requestDigest);
        await this.afterDerive?.();
        return { ...derived, proof: attestCritique(context, derived.plan, derived.entry) };
      });
      return { entryId, entryDigest };
    });
  }

  async #committed(sql: Sql, scope: string, attemptId: string) {
    const row = (await sql.query(`SELECT h.candidate, e.body FROM v2.telegram_planning_handoffs h
      JOIN v2.plan_critique_entries e ON (e.scope_id, e.plan_digest, e.entry_id) = (h.scope_id, h.candidate_digest, 'schedule') AND e.attested
      WHERE h.scope_id = $1 AND h.attempt_id = $2`, [scope, attemptId])).rows;
    const saved = row.length === 1 ? row[0] : undefined;
    if (!saved) return undefined;
    // The writer re-parses the entry and replays it only when it equals the attested row byte for byte.
    return { plan: PlanVersionSchema.parse(saved.candidate), entry: saved.body as CritiqueEntry };
  }

  async #live(sql: Sql, context: TenantContext, binding: PlanningClaimsBinding, plan: PlanVersion,
    attempt: z.infer<typeof Attempt>): Promise<PlanAuthority> {
    // No artifact key in this process: the resolver's evidence reader is never called here, and refuses if it were.
    const bindings = await resolveClaimedPlanBindings(sql, context, plan.path, { binding: () => binding,
      open: () => Promise.reject(new DomainDenial('claimed_attester_no_artifact_key')) }) ?? deny('claimed_attester_live');
    const owner = Owner.safeParse((await sql.query('SELECT owner_actor, owner_id FROM v2.goals WHERE scope_id = $1 AND goal_id = $2',
      [scopeKey(plan.path.scope), plan.path.goalId])).rows[0]).data ?? deny('claimed_attester_live');
    return PlanAuthoritySchema.parse({ version: 1, plan, owner: { actorId: owner.owner_actor, principalId: owner.owner_id },
      membershipEpoch: attempt.membership_epoch, scopeEpoch: attempt.scope_epoch, revision: plan.revision,
      effectiveConfigDigest: bindings.effectiveConfigDigest, grantSnapshotDigest: bindings.grantSnapshotDigest,
      budgetPolicyDigest: bindings.budgetPolicyDigest });
  }

  // The attempt of this worker and its sealed synthesis turn, by lookup keys only.
  async #attempt(sql: Sql, context: TenantContext, attemptId: string) {
    const binding = this.binding();
    if (context.channel !== 'worker' || context.principal.role !== 'service' || !sameScope(context.principal.scope, binding.scope)) {
      return deny('claimed_attester_worker');
    }
    const scope = scopeKey(binding.scope);
    const rows = (await sql.query(`SELECT attempt_id, goal_id, plan_id, grant_id, manifest_digest, worker_actor, worker_principal,
      membership_epoch, scope_epoch FROM v2.telegram_planning_attempts WHERE scope_id = $1 AND attempt_id = $2`, [scope, attemptId])).rows;
    if (rows.length !== 1) return deny('claimed_attester_attempt');
    const attempt = Attempt.parse(rows[0]);
    if (!sameSubject({ actorId: attempt.worker_actor, principalId: attempt.worker_principal }, context.principal.subject)) {
      return deny('claimed_attester_worker');
    }
    const turnRow = (await sql.query(`SELECT body, turn_digest FROM v2.telegram_planning_turns
      WHERE scope_id = $1 AND attempt_id = $2 AND slot = 'synthesis'`, [scope, attemptId])).rows[0];
    if (!turnRow) return deny('claimed_attester_turn');
    const turn = ClaimedTurnSchema.parse(turnRow.body);
    if (canonicalDigest(turn) !== turnRow.turn_digest || turn.claim.planId !== attempt.plan_id || turn.claim.grantId !== attempt.grant_id
        || turn.attemptId !== attemptId) return deny('claimed_attester_turn');
    const goal = { scope: binding.scope, goalId: attempt.goal_id };
    return { binding, scope, attempt, turn, goal };
  }

  // Under the live fence: the pinned manifest and the sealed handoff (candidate and the exact critique request digests).
  async #handoff(sql: Sql, scope: string, binding: PlanningClaimsBinding, attempt: z.infer<typeof Attempt>, attemptId: string) {
    const manifest = await readTelegramPlanningManifest(sql, binding);
    if (manifest.digest !== attempt.manifest_digest) return deny('planning_manifest_changed');
    const handoff = (await sql.query(`SELECT candidate_digest, candidate, critique_requests FROM v2.telegram_planning_handoffs
      WHERE scope_id = $1 AND attempt_id = $2`, [scope, attemptId])).rows[0];
    if (!handoff) return deny('claimed_attester_handoff');
    const plan = PlanVersionSchema.parse(handoff.candidate);
    const exactDigest = planDigest(plan);
    if (exactDigest !== handoff.candidate_digest || planDigest(PlanVersionSchema.parse(JSON.parse(planBytes(plan)))) !== exactDigest
        || plan.path.planId !== attempt.plan_id || plan.path.goalId !== attempt.goal_id || !sameScope(plan.path.scope, binding.scope)) {
      return deny('claimed_attester_handoff');
    }
    const sealed = SealedRequests.parse(handoff.critique_requests).map(item => item.requestDigest);
    return { claims: manifest.claims, plan, exactDigest, sealed };
  }

  async #schedule(sql: Sql, context: TenantContext, attemptId: string) {
    const { binding, scope, attempt, turn, goal } = await this.#attempt(sql, context, attemptId);
    // A lost ACK: the schedule this attempt's sealed candidate already committed is answered as is, before any live
    // check (a later revoke or expiry does not turn a committed receipt into a park); the writer replays it unchanged.
    const committed = await this.#committed(sql, scope, attemptId);
    if (committed) return { ...committed, recheck: undefined };
    // The claim's lock order (route keys, Goal head, attempt fence), held until the attested write commits.
    await requireTelegramPlanningLive(sql, binding, turn.claim, goal);
    const { claims, plan, sealed } = await this.#handoff(sql, scope, binding, attempt, attemptId);
    // The synthesis settlement and authorship: the author readback PlanCritic requires for independence.
    const state = TurnState.parse((await sql.query('SELECT v2.claimed_turn_state($1) AS state', [turn.turnId])).rows[0]?.state
      ?? deny('claimed_attester_author'));
    const authorUsage = state.settlement;
    if (!authorUsage || authorUsage.kind !== 'settlement' || authorUsage.invocation.invocationId !== turn.invocation.invocationId
        || !state.author || state.author.invocationId !== turn.invocation.invocationId) return deny('claimed_attester_author');
    const pin = pinnedCritic(plan.pinnedModels);
    const challenger = pin && modelIdentity(pin);
    const authorModel = providerVerifiedModel(authorUsage);
    const invocation = authorUsage.invocation;
    if (!challenger || canonicalDigest(challenger) !== canonicalDigest(modelIdentity(claims.models.critic)) || !authorModel
        || canonicalDigest(authorModel) !== canonicalDigest(plan.planning.author.servedModel) || authorModel.family === challenger.family
        || invocation.phase !== 'plan' || !sameScope(invocation.scope, plan.path.scope)
        || invocation.work.kind !== 'planning' || invocation.work.goalId !== plan.path.goalId) {
      return deny('claimed_attester_independence');
    }
    // The schedule evidence from metadata only, under the challenger's export destination.
    const evidence = await readClaimedScheduleEvidence(sql, context, turn.claim, 'challenger');
    const sealedRefs = new Set([turn.input, ...turn.evidence].map(item => canonicalDigest(item)));
    if (evidence.evidence.length !== sealedRefs.size || evidence.evidence.some(item => !sealedRefs.has(canonicalDigest(item)))) {
      return deny('claimed_attester_evidence');
    }
    const entries = new Set(evidence.manifest.map(item => canonicalDigest(item)));
    if (plan.planning.provenance.some(item => !entries.has(canonicalDigest(item)))) return deny('claimed_attester_provenance');
    if (claims.skillDigests.length !== 1) return deny('claimed_critique_skill_ambiguous');
    // The live plan authority, from the same resolver the publish uses (binding facts: budget window, release models,
    // registered launchers; the attempt's epochs and the Goal's Owner): the sealed candidate must be bound to exactly it.
    const live = await this.#live(sql, context, binding, plan, attempt);
    requireLivePlan(context, live);
    const policy = claimedCritiquePolicy(claims, live.effectiveConfigDigest);
    const requests = critiqueRequests(plan, policy, ContextRequirements.parse(claims.requirements), evidence.evidence, evidence.manifestDigest);
    if (!plan.skillDigests.includes(policy.skillDigest)) return deny('claimed_attester_requests');
    if (requests.length !== sealed.length || requests.some((request, index) => canonicalDigest(request) !== sealed[index])) {
      return deny('claimed_attester_requests');
    }
    const entry: CritiqueEntry = { kind: 'schedule', profile: requests[0]!.profile, planRevision: plan.revision,
      manifestDigest: evidence.manifestDigest, freshUntil: evidence.freshUntil, parent: plan.planning.parent,
      evidence: [...evidence.evidence], authorUsage, requirementsDigest: canonicalDigest(ContextRequirements.parse(claims.requirements)), skillDigest: policy.skillDigest };
    // Immediately before the write: the fence and the same metadata again, unchanged.
    const recheck = async () => {
      await requireTelegramPlanningLive(sql, binding, turn.claim, goal);
      const again = await readClaimedScheduleEvidence(sql, context, turn.claim, 'challenger');
      if (again.manifestDigest !== evidence.manifestDigest || again.freshUntil !== evidence.freshUntil) deny('claimed_attester_evidence');
    };
    return { plan, entry, recheck };
  }

  async #verdict(sql: Sql, context: TenantContext, attemptId: string, slot: string, requestDigest: string) {
    const { binding, scope, attempt, turn: synthesis, goal } = await this.#attempt(sql, context, attemptId);
    const scheduled = await this.#committed(sql, scope, attemptId) ?? deny('critique_schedule_required');
    const { plan } = scheduled;
    if (scheduled.entry.kind !== 'schedule') return deny('critique_schedule_required');
    const schedule = scheduled.entry;
    // A lost ACK: the verdict this slot already committed for the sealed candidate is answered as is.
    const records = await critiqueHistory(sql, plan);
    const state = critiqueState(plan, records);
    const saved = state.verdicts.find(entry => entry.slot === slot);
    if (saved) {
      if (saved.requestDigest !== requestDigest) return deny('claimed_attester_verdict_conflict');
      return { plan, entry: saved as CritiqueEntry, recheck: undefined };
    }
    await requireTelegramPlanningLive(sql, binding, synthesis.claim, goal);
    const { claims, plan: candidate, sealed } = await this.#handoff(sql, scope, binding, attempt, attemptId);
    if (planDigest(candidate) !== planDigest(plan) || !sealed.includes(requestDigest)) return deny('claimed_critique_request');
    const live = await this.#live(sql, context, binding, plan, attempt);
    requireLivePlan(context, live);
    const policy = claimedCritiquePolicy(claims, live.effectiveConfigDigest);
    const requirements = ContextRequirements.parse(claims.requirements);
    if (canonicalDigest(requirements) !== schedule.requirementsDigest || policy.skillDigest !== schedule.skillDigest) {
      return deny('claimed_attester_requests');
    }
    // The request the digest names, rebuilt from the schedule's own inputs: its slot must be the one asked for.
    const request: CritiqueRequest = critiqueRequests(plan, policy, requirements, schedule.evidence, schedule.manifestDigest)
      .find(item => canonicalDigest(item) === requestDigest) ?? deny('claimed_attester_requests');
    if (request.slot !== slot) return deny('claimed_attester_requests');
    const critic = await this.#criticTurn(sql, scope, attemptId, requestDigest, synthesis);
    const stored = CriticObservation.parse((await sql.query('SELECT v2.telegram_planning_critic_observation($1) AS o', [critic.turnId]))
      .rows[0]?.o ?? deny('claimed_critic_observation_missing'));
    const usage = stored.settlement;
    const raw = usage.kind === 'settlement' ? usage.raw[0] : undefined;
    if (usage.kind !== 'settlement' || canonicalDigest(usage.invocation) !== canonicalDigest(critic.invocation) || usage.outcome !== 'succeeded'
        || usage.raw.length !== 1 || raw?.source !== 'claude_result' || raw.eventId !== stored.sessionId
        || stored.invocationId !== critic.invocation.invocationId) return deny('claimed_critic_settlement');
    const envelope = parseCritiqueObservationEnvelope(stored.envelope);
    if (envelope.digest !== stored.receiptDigest) return deny('critique_observation_binding');
    const opened = await this.opener.open(envelope, { environment: binding.environmentId, scope: critic.invocation.scope, attemptId,
      turnId: critic.turnId, slot: critic.slot, requestDigest, invocationId: critic.invocation.invocationId, sessionId: stored.sessionId });
    const { observation, observationDigest, outputDigest } = opened;
    if (observation.receipt.raw.source !== 'claude_result' || observation.receipt.raw.eventId !== stored.sessionId
        || agreedFacts(observedSettlement(critic, observation)) !== agreedFacts(usage)) return deny('claimed_critic_observation_disagrees');
    const pin = pinnedCritic(plan.pinnedModels) ?? deny('unpinned_critique_route');
    const authorModel = providerVerifiedModel(schedule.authorUsage) ?? deny('claimed_attester_independence');
    const built = critiqueVerdict({ context, live, slot: request.slot, requestDigest, manifestDigest: schedule.manifestDigest,
      inputs: schedule.evidence, authorUsage: schedule.authorUsage, authorModel, challenger: modelIdentity(pin), verdicts: state.verdicts,
      output: observation.output, receipt: { requestDigest, sessionId: stored.sessionId, invocationId: critic.invocation.invocationId,
        outputDigest, receipt: observationBinding(critic, observationDigest).reference, usage: observation.receipt } });
    if (built.kind === 'unverified') return deny('independent_family_unverified');
    // Immediately before the write: the fence and the schedule's evidence metadata again, unchanged.
    const recheck = async () => {
      await requireTelegramPlanningLive(sql, binding, synthesis.claim, goal);
      const again = await readClaimedScheduleEvidence(sql, context, synthesis.claim, 'challenger');
      if (again.manifestDigest !== schedule.manifestDigest) deny('claimed_attester_evidence');
    };
    return { plan, entry: built.verdict as CritiqueEntry, recheck };
  }

  // The critic turn of one sealed request digest, as stored for this attempt.
  async #criticTurn(sql: Sql, scope: string, attemptId: string, requestDigest: string, synthesis: ClaimedTurn) {
    const row = (await sql.query(`SELECT body, turn_digest FROM v2.telegram_planning_turns
      WHERE scope_id = $1 AND attempt_id = $2 AND slot = $3`, [scope, attemptId, criticSlot(requestDigest)])).rows[0]
      ?? deny('claimed_attester_critic_turn');
    const critic = ClaimedTurnSchema.parse(row.body);
    if (canonicalDigest(critic) !== row.turn_digest || critic.attemptId !== attemptId || critic.role !== 'challenger'
        || critic.requestDigest !== requestDigest || critic.invocation.route !== 'claude_cli'
        || canonicalDigest(critic.claim) !== canonicalDigest(synthesis.claim)) return deny('claimed_attester_critic_turn');
    return critic;
  }
}

