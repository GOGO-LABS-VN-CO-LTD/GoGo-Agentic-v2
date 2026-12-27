import type { z } from 'zod';
import { providerVerifiedModel } from '../contracts/cli.ts';
import type { PlanDigests } from '../contracts/admission.ts';
import { canonicalDigest } from '../contracts/digests.ts';
import type { EvidenceManifestSchema } from '../contracts/domain.ts';
import { deny, sameScope, sameSubject } from '../contracts/scope.ts';
import type { GoalPath, Subject } from '../contracts/scope.ts';
import type { UsageLedgerRecord } from '../contracts/usage.ts';
import type { SafeQuestion } from '../context/assessment.ts';
import type { PlanningClaimReceipt } from '../persistence/telegram-planning-claim.ts';
import type { ClaimedAuthor } from '../persistence/telegram-planning-start.ts';
import { buildClaimedTurn, claimedInvocationId } from '../persistence/telegram-planning-turns.ts';
import type { ClaimedTurn, ClaimedTurnFacts } from '../persistence/telegram-planning-turns.ts';
import { modelIdentity } from '../reasoning/routes.ts';
import type { RouteSelection } from '../reasoning/routes.ts';
import type { PlanningAuthority } from './candidates.ts';
import type { CritiqueAuthority } from './critique.ts';
import type { PlanningClaimsBinding, TelegramPlanningClaims } from './telegram-planning-manifest.ts';

// TGP-P1b slice B §1 (#574, tgp1b-sliceb-design.md): the PlanningAuthority of a claimed attempt, from the commissioned
// manifest, the claim receipt, the fenced Goal head, the sealed synthesis (stored turn, the facts it was built from,
// verified settlement, recorded author) and the worker's export manifest of exactly that turn's evidence. Pure: the
// persistence adapter reads every input on its own fenced transaction; this binds them and refuses any disagreement.
// Alternatives, paths outside the route, the snapshot commit and unmet signed requirements are refused by
// assembleCandidates itself against what this returns (one plan ID, the route's paths, the snapshot commit).
// The pilot precedent is src/entry/g5-pilot-planning.ts.
export const claimedRuntimeDigestVersion = 2;

// The critique policy of a claimed candidate: the signed profile (compact or specialist set the policy flags; claimed
// plans are never infrastructure) and the first signed skill digest. Built once, here, for the worker's critique authority
// and for the critique attester. With several signed skill digests each caller parks `claimed_critique_skill_ambiguous`
// before any critic (claimedCritiqueRequests, the attester's schedule op).
export function claimedCritiquePolicy(claims: Pick<TelegramPlanningClaims, 'critique' | 'skillDigests'>,
  effectiveConfigDigest: string): CritiqueAuthority['policy'] {
  const profile = claims.critique.profile;
  return { effectiveConfigDigest, ownerEnabledCompact: profile === 'compact', infrastructure: false,
    securitySensitive: profile === 'specialist', skillDigest: claims.skillDigests[0]! };
}

export type ClaimedAuthorityInput = Readonly<{
  claims: TelegramPlanningClaims;
  manifestDigest: string;
  binding: PlanningClaimsBinding;
  receipt: PlanningClaimReceipt;
  // The bound intake request of the attempt (the fenced Goal's request revision and digest).
  request: { revision: number; digest: string };
  goal: GoalPath;
  // The Goal head read under the attempt fence: the candidate is its revision + 1, before any plan exists.
  head: { revision: number; planId: string | null };
  worker: Subject;
  membershipEpoch: number;
  scopeEpoch: number;
  // The stored synthesis turn, the authoritative facts read again under the fence, and the planner route.
  turn: ClaimedTurn;
  facts: ClaimedTurnFacts;
  route: RouteSelection;
  // The verified settlement of the synthesis invocation and the author recorded for it (null: none recorded).
  settlement: UsageLedgerRecord;
  outputDigest: string;
  observationDigest: string;
  author: z.infer<typeof ClaimedAuthor> | null;
  replyDigest: string;
  exported: z.infer<typeof EvidenceManifestSchema>;
  ownerQuestions: readonly z.infer<typeof SafeQuestion>[];
  digests: PlanDigests;
}>;

export function buildClaimedPlanningAuthority(input: ClaimedAuthorityInput): PlanningAuthority {
  const { claims, binding, receipt, goal, turn, settlement } = input;
  const refuse = (code: string): never => deny(code);
  // Identity: one Product, Goal, manifest pin, route, request, attempt and worker throughout.
  if (input.manifestDigest !== receipt.manifestDigest || claims.revision !== receipt.manifestRevision
      || claims.routeId !== receipt.routeId || claims.routeId !== binding.route.routeId
      || !sameScope(claims.scope, goal.scope) || !sameScope(binding.scope, goal.scope)
      || input.request.revision !== receipt.requestRevision || input.request.digest !== receipt.requestDigest
      || !sameSubject(claims.worker, input.worker) || input.membershipEpoch !== receipt.membershipEpoch
      || input.scopeEpoch !== receipt.scopeEpoch) {
    refuse('claimed_authority_binding');
  }
  // The stored turn is exactly the synthesis turn the authoritative facts (direct input, snapshot, create lineage)
  // build for this receipt on the signed planner route.
  if (canonicalDigest(modelIdentity(input.route)) !== canonicalDigest(modelIdentity(claims.models.planner))) {
    refuse('claimed_authority_turn');
  }
  const rebuilt = buildClaimedTurn({ receipt, claims, facts: input.facts, slot: 'synthesis', route: input.route,
    ...(turn.context ? { context: turn.context } : {}) });
  if (canonicalDigest(rebuilt) !== canonicalDigest(turn) || input.facts.goalId !== goal.goalId
      || !sameScope(turn.invocation.scope, goal.scope)) {
    refuse('claimed_authority_turn');
  }
  // The candidate revision is the fenced head's + 1 (never the receipt's literal planRevision), before any plan.
  if (input.head.planId !== null || !Number.isSafeInteger(input.head.revision) || input.head.revision < 1) {
    refuse('claimed_authority_head');
  }
  // Author: the successful, provider-billed plan settlement of this attempt's synthesis invocation, served exactly by
  // the signed planner, with the recorded author matching the sealed draft.
  const served = settlement.kind === 'settlement' ? providerVerifiedModel(settlement) : null;
  if (settlement.kind !== 'settlement' || settlement.outcome !== 'succeeded' || settlement.cost.kind !== 'provider_billed'
      || !settlement.providerRequestId || settlement.invocation.phase !== 'plan'
      || settlement.invocation.invocationId !== claimedInvocationId(receipt.attemptId, 'synthesis')
      || !served || canonicalDigest(modelIdentity(served)) !== canonicalDigest(modelIdentity(claims.models.planner))) {
    return refuse('claimed_authority_settlement');
  }
  const expectedAuthor = { replyDigest: input.replyDigest, outputDigest: input.outputDigest,
    observationDigest: input.observationDigest, invocationId: settlement.invocation.invocationId,
    providerRequestId: settlement.providerRequestId };
  if (!input.author || canonicalDigest(input.author) !== canonicalDigest(expectedAuthor)) refuse('claimed_authority_author');
  // Commission: the one signed repository of the bound route, at the installed snapshot.
  const repos = claims.repositories.filter(repo => repo.repository === binding.route.repository);
  const repo = repos.length === 1 ? repos[0]! : refuse('claimed_authority_repository');
  if (repo.baseRef !== binding.route.baseRef || repo.repositoryId !== turn.snapshot.repositoryId) {
    refuse('claimed_authority_repository');
  }
  const pick = <T>(items: readonly T[], key: (item: T) => string, wanted: readonly string[]) => wanted.map(want => {
    const found = items.filter(item => key(item) === want);
    return found.length === 1 ? found[0]! : refuse('claimed_authority_catalog');
  });
  const commands = pick(claims.catalog.commands, command => command.commandId, repo.commandIds);
  const checks = pick(claims.catalog.checks, check => check.checkId, repo.checkIds)
    .map(({ dod, commandId, requiredCommands, owner, environmentId, acceptance }) =>
      ({ dod, commandId, requiredCommands, owner, environmentId, acceptance }));
  const actions = pick(claims.catalog.actions, action => action.actionId, repo.actionIds);
  // Evidence: the stored synthesis turn's direct input then its snapshot files, in that fixed order; the export
  // manifest covers exactly those refs, the direct intake as `input` and each snapshot file as `file`.
  const evidence = [turn.input, ...turn.evidence];
  if (input.exported.length !== evidence.length || input.exported.some((item, index) =>
    canonicalDigest(item.ref) !== canonicalDigest(evidence[index]!.ref) || item.kind !== (index === 0 ? 'input' : 'file'))) {
    refuse('claimed_authority_evidence');
  }
  return {
    path: { scope: goal.scope, goalId: goal.goalId }, membershipEpoch: input.membershipEpoch, scopeEpoch: input.scopeEpoch,
    revision: input.head.revision + 1, runtimeDigestVersion: claimedRuntimeDigestVersion,
    planIds: [receipt.planId], parent: null, approvalCapabilityId: claims.approvalCapabilityId,
    author: { subject: input.worker, servedModel: modelIdentity(served) },
    pinnedModels: [modelIdentity(claims.models.planner), modelIdentity(claims.models.critic)],
    skillDigests: [...claims.skillDigests], riskFloor: repo.riskFloor,
    repositories: [{ repositoryId: repo.repositoryId, installationId: repo.installationId, baseRevision: turn.snapshot.commit,
      allowedPaths: [...binding.route.allowedPaths], riskFloor: repo.riskFloor, commands, checks, actions }],
    requirements: claims.requirements, ownerQuestions: [...input.ownerQuestions], evidence, exported: [...input.exported],
    rollback: claims.rollback, ...input.digests,
  } satisfies PlanningAuthority;
}
