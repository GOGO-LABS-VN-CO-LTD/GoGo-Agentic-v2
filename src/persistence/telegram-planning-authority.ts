import { z } from 'zod';
import type { PlanDigests } from '../contracts/admission.ts';
import { canonicalDigest } from '../contracts/digests.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { deny, digest, id, sameGoal, sameScope, sameSubject } from '../contracts/scope.ts';
import type { PlanPath } from '../contracts/scope.ts';
import { acceptanceEvidence, contractEvidence } from '../context/assessment.ts';
import { provenanceManifest } from '../context/collection.ts';
import type { PlanReviewAuthority } from '../planning/critique-ledger.ts';
import { claimedRuntimeDigestVersion } from '../planning/telegram-claimed-authority.ts';
import { claimedOwnerQuestions } from '../planning/telegram-synthesis-prompt.ts';
import type { PlanningClaimsBinding } from '../planning/telegram-planning-manifest.ts';
import { modelIdentity } from '../reasoning/routes.ts';
import type { ArtifactDecryptor } from './brain.ts';
import { claimedPlanId } from './commands.ts';
import type { CommandAuthority } from './commands.ts';
import { scopeKey } from './postgres.ts';
import type { Sql } from './postgres.ts';
import { requireTelegramPlanningLive } from './telegram-planning-claim.ts';
import type { PlanningClaimRef } from './telegram-planning-claim.ts';
import { readTelegramPlanningManifest } from './telegram-planning-manifest.ts';
import { readClaimedReviewEvidence } from './telegram-planning-input.ts';
import { ClaimedTurnSchema } from './telegram-planning-turns.ts';

// TGP-P1b slice B §2 (#574, tgp1b-sliceb-design.md): the one live resolver of a claimed attempt's plan bindings before a
// plan row exists. Assembly, the critic handoff and the publishing worker's Commands all call it, each on its own
// transaction (`sql`), so it never opens another transaction behind its fences. It resolves exactly one attempt by the
// scoped Goal and plan ID, verifies the calling worker and the live attempt fence, reads the authoritative inputs and
// derives the three digests from versioned inputs:
// * grantSnapshotDigest = H(ordered live grant pins). The worker cannot read the pins; `telegram_planning_live` matches
//   the claimed set digest against H(live pins) and every pin's liveness, so the digest it accepts is that hash.
// * budgetPolicyDigest = H(['tgp-budget-v1', scope, environment, route, window, account, cost center, 'g3', starts,
//   ends, max calls, signed cap, provisioned cap]) of the live route binding and its open G3 window; consumption,
//   reservations and spend are excluded, so a settled critic leaves it unchanged.
// * effectiveConfigDigest = H(['tgp-config-v1', manifest, route, runtime version, planner, critic, synthesis launcher,
//   challenger launcher, skill digests]) of the resolved release models and the registered launchers, each equal to
//   the signed commission first.
export type ClaimedPlanBindings = PlanDigests & { review: PlanReviewAuthority };
export type ClaimedPlanPorts = Readonly<{
  binding: () => PlanningClaimsBinding;
  // TGP-P1b I4: the snapshot key's `open` only. The review reads its evidence on the caller's own transaction (0129); the
  // intake key is never needed (the direct input is rebuilt and digest-checked).
  open: ArtifactDecryptor;
  // Tests only: a barrier on the caller's transaction once the attempt's fences and Goal head are held (lock-order proofs).
  afterFence?: (sql: Sql) => Promise<void>;
}>;

// Claimed plan IDs are derived by the claim (0115); one never resolves through the generic authority.
export { claimedPlanId };

const Attempt = z.object({ attempt_id: id, goal_id: id, plan_id: id, grant_id: id, manifest_digest: digest,
  worker_actor: id, worker_principal: id, request_revision: z.coerce.number().int().positive() });
const Launcher = z.strictObject({ manifestId: id, manifestVersion: id, manifestHash: digest,
  destination: z.enum(['openrouter', 'claude']) });
const Facts = z.strictObject({
  budget: z.strictObject({ scopeId: z.string(), environmentId: id, routeId: id, windowId: id, billingAccountId: id,
    costCenterId: id, lane: z.literal('g3'), startsAt: z.iso.datetime(), endsAt: z.iso.datetime(),
    maxCalls: z.int().positive(), signedCapMicros: z.int().positive(), provisionedCapMicros: z.int().nonnegative() }),
  launchers: z.strictObject({ synthesis: Launcher, challenger: Launcher }),
});

// 'absent': a schema before the claimed planning tables (upgrade cuts); a partial claimed schema fails closed.
async function claimedSchema(sql: Sql): Promise<'absent' | 'ready'> {
  const { rows: [schema] } = await sql.query(`SELECT to_regclass('v2.telegram_planning_attempts') IS NOT NULL AS attempts,
    to_regprocedure('v2.telegram_planning_binding_facts(text,text,text)') IS NOT NULL AS facts`);
  if (schema?.facts === true) return 'ready';
  if (schema?.attempts === false) return 'absent';
  return deny('claimed_plan_binding_unavailable');
}

// undefined: the plan is not a claimed attempt's (the generic authority applies). A claimed plan ID without exactly
// one attempt of this worker and Goal, a fence that is not live, or any disagreeing fact denies.
export async function resolveClaimedPlanBindings(sql: Sql, worker: TenantContext, planPath: PlanPath,
  ports: ClaimedPlanPorts): Promise<ClaimedPlanBindings | undefined> {
  if (!claimedPlanId.test(planPath.planId)) return undefined;
  if (await claimedSchema(sql) === 'absent') return deny('claimed_plan_attempt_missing');
  if (worker.channel !== 'worker' || worker.principal.role !== 'service'
      || !sameScope(worker.principal.scope, planPath.scope)) return deny('claimed_plan_binding_worker');
  const binding = ports.binding();
  if (!sameScope(binding.scope, planPath.scope)) return deny('claimed_plan_binding_worker');
  const { rows } = await sql.query(`SELECT attempt_id, goal_id, plan_id, grant_id, manifest_digest, worker_actor, worker_principal, request_revision
    FROM v2.telegram_planning_attempts WHERE scope_id = $1 AND plan_id = $2`, [scopeKey(planPath.scope), planPath.planId]);
  if (rows.length !== 1) return deny('claimed_plan_attempt_missing');
  const attempt = Attempt.parse(rows[0]);
  if (attempt.goal_id !== planPath.goalId) return deny('claimed_plan_attempt_missing');
  if (!sameSubject({ actorId: attempt.worker_actor, principalId: attempt.worker_principal }, worker.principal.subject)) {
    return deny('claimed_plan_binding_worker');
  }
  // The claim reference the attempt's synthesis turn sealed: the publish grant and the grant-set digest it was built on.
  const turnRow = (await sql.query(`SELECT body, turn_digest FROM v2.telegram_planning_turns
    WHERE scope_id = $1 AND attempt_id = $2 AND slot = 'synthesis'`, [scopeKey(planPath.scope), attempt.attempt_id])).rows[0];
  if (!turnRow) return deny('claimed_plan_attempt_missing');
  const turn = ClaimedTurnSchema.parse(turnRow.body);
  if (canonicalDigest(turn) !== turnRow.turn_digest || turn.claim.planId !== attempt.plan_id
      || turn.claim.grantId !== attempt.grant_id) return deny('claimed_plan_attempt_missing');
  const claim: PlanningClaimRef = turn.claim;
  const goal = { scope: planPath.scope, goalId: planPath.goalId };
  // Shared fence keys, the Goal head and the attempt fence, in the claim's lock order; then the pinned manifest.
  await requireTelegramPlanningLive(sql, binding, claim, goal);
  await ports.afterFence?.(sql);
  const manifest = await readTelegramPlanningManifest(sql, binding);
  if (manifest.digest !== attempt.manifest_digest) return deny('planning_manifest_changed');
  const raw: unknown = (await sql.query('SELECT v2.telegram_planning_binding_facts($1,$2,$3) AS facts',
    [claim.attemptId, claim.planId, claim.grantId])).rows[0]?.facts;
  const facts = Facts.safeParse(raw).data ?? deny('claimed_plan_binding_unavailable');
  const { claims } = manifest;
  const { budget, launchers } = facts;
  // Budget: the live route binding agrees with the signed budget and lies in this attempt's scope, environment and route.
  if (budget.scopeId !== scopeKey(planPath.scope) || budget.environmentId !== binding.environmentId
      || budget.routeId !== binding.route.routeId || budget.windowId !== claims.budget.windowId
      || budget.billingAccountId !== claims.budget.billingAccountId || budget.costCenterId !== claims.budget.costCenterId
      || budget.signedCapMicros !== claims.budget.capMicros) {
    return deny('claimed_plan_binding_budget');
  }
  // Config: resolved release models and registered launchers, each equal to the signed commission before hashing.
  const planner = modelIdentity(binding.planner);
  const critic = modelIdentity(binding.critic);
  if (canonicalDigest(planner) !== canonicalDigest(modelIdentity(claims.models.planner))
      || canonicalDigest(critic) !== canonicalDigest(modelIdentity(claims.models.critic))
      || canonicalDigest(launchers.synthesis) !== canonicalDigest(claims.providerGrantPolicy.launchers.synthesis)
      || canonicalDigest(launchers.challenger) !== canonicalDigest(claims.providerGrantPolicy.launchers.challenger)) {
    return deny('claimed_plan_binding_config');
  }
  const utc = (value: string) => new Date(value).toISOString();
  return {
    grantSnapshotDigest: claim.grantSetDigest,
    budgetPolicyDigest: canonicalDigest(['tgp-budget-v1', budget.scopeId, budget.environmentId, budget.routeId,
      budget.windowId, budget.billingAccountId, budget.costCenterId, 'g3', utc(budget.startsAt), utc(budget.endsAt),
      budget.maxCalls, budget.signedCapMicros, budget.provisionedCapMicros]),
    effectiveConfigDigest: canonicalDigest(['tgp-config-v1', manifest.digest, claims.routeDigest,
      claimedRuntimeDigestVersion, planner, critic, launchers.synthesis, launchers.challenger, [...claims.skillDigests]]),
    // tgp1b-intake-design.md §4: the versioned channel contract of the attempt's bound request revision (the supported
    // Telegram revision carries zero Owner questions; any other revision denies).
    // The review reads every ref as a citation: under the direct input's citation authorization and the files'
    // `caller_evidence_read/read/reason`, never a disclosure use (tgp1b-intake-design.md §3).
    review: { requirements: claims.requirements, ownerQuestions: claimedOwnerQuestions(attempt.request_revision),
      // Lazy: resolving bindings reads no evidence. TGP-P1b I4 (tgp1b-i3a-decisions.md ruling 4): every review read, the
      // schedule manifest and each proof reread, runs on the caller's transaction (`sql`, the publish transaction), never
      // on another connection behind its fences; only this exact caller context and Goal.
      readEvidence: async (context, path, sources, _signal, _stage, tx) => {
        if (!tx) return deny('claimed_review_transaction_required');
        if (context !== worker || !sameGoal(path, goal)) return deny('claimed_evidence_binding');
        const items = await readClaimedReviewEvidence(tx, worker, binding, claim, sources, ports.open);
        return { manifestDigest: canonicalDigest(provenanceManifest(items)), acceptance: acceptanceEvidence(items),
          contracts: contractEvidence(items) };
      } },
  };
}

// The worker command authority with the claimed resolver wired in explicitly (slice B §2 wiring correction: worker
// `Commands` receives `deployment.commands`, not the reasoning port). The installation's own authority stays the
// prototype, so its methods keep their receiver; without one, every generic plan path stays denied.
export function claimedCommandAuthority(authority: CommandAuthority | undefined, ports: ClaimedPlanPorts | undefined) {
  if (!ports) return authority;
  const base: CommandAuthority = authority ?? {
    resolvePlanDigests: () => deny('candidate_authority_unavailable'),
    resolveDecision: () => deny('decision_authority_unavailable'),
    resolveReplan: () => deny('replan_authority_unavailable'),
  };
  const resolveClaimed: NonNullable<CommandAuthority['resolveClaimedPlanBindings']> = (sql, context, path) =>
    resolveClaimedPlanBindings(sql, context, path, ports);
  return Object.assign(Object.create(base) as CommandAuthority, { resolveClaimedPlanBindings: resolveClaimed });
}
