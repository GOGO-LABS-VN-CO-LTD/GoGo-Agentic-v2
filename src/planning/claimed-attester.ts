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
import { ClaimedAuthor } from '../persistence/telegram-planning-start.ts';
import { ClaimedTurnSchema } from '../persistence/telegram-planning-turns.ts';
import { modelIdentity, pinnedCritic } from '../reasoning/routes.ts';
import { attestCritique } from './critique-attestation.ts';
import type { CritiqueEntry, PostgresCritiqueLedger } from './critique-ledger.ts';
import { critiqueRequests } from './critique.ts';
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
export type ClaimedAttestation = Readonly<{ kind: 'attested'; entryId: string; entryDigest: string }>
  | Readonly<{ kind: 'parked'; code: string }>;

const Attempt = z.object({ attempt_id: id, goal_id: id, plan_id: id, grant_id: id, manifest_digest: digest,
  worker_actor: id, worker_principal: id, membership_epoch: z.coerce.number().int().nonnegative(),
  scope_epoch: z.coerce.number().int().nonnegative() });
const Owner = z.object({ owner_actor: id, owner_id: id });
const TurnState = z.object({ author: ClaimedAuthor.nullable(), settlement: UsageLedgerRecordSchema.nullable(), invocation: z.unknown() });
const SealedRequests = z.array(z.strictObject({ requestDigest: digest })).min(1).max(8);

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
    private readonly afterDerive?: () => Promise<void>) {}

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

  async #schedule(sql: Sql, context: TenantContext, attemptId: string) {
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
    // A lost ACK: the schedule this attempt's sealed candidate already committed is answered as is, before any live
    // check (a later revoke or expiry does not turn a committed receipt into a park); the writer replays it unchanged.
    const committed = await this.#committed(sql, scope, attemptId);
    if (committed) return { ...committed, recheck: undefined };
    // The claim's lock order (route keys, Goal head, attempt fence), held until the attested write commits.
    await requireTelegramPlanningLive(sql, binding, turn.claim, goal);
    const manifest = await readTelegramPlanningManifest(sql, binding);
    if (manifest.digest !== attempt.manifest_digest) return deny('planning_manifest_changed');
    const { claims } = manifest;
    // The sealed handoff: the candidate and the exact critique request digests the worker bound before any critic.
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
}

