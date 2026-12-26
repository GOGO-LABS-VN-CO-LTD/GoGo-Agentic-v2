import type { ContextCollector } from '../context/collection.ts';
import { provenanceManifest } from '../context/collection.ts';
import { canonicalDigest } from '../contracts/digests.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { deny } from '../contracts/scope.ts';
import type { GoalPath, Subject } from '../contracts/scope.ts';
import type { UsageLedgerRecord } from '../contracts/usage.ts';
import type { PlanDigests } from '../contracts/admission.ts';
import { assembleCandidates, revalidateCandidateEvidence } from '../planning/candidates.ts';
import type { PlanCandidate, PlanningAuthority } from '../planning/candidates.ts';
import { critiqueRequests } from '../planning/critique.ts';
import type { CritiqueAuthority } from '../planning/critique.ts';
import { buildClaimedPlanningAuthority } from '../planning/telegram-claimed-authority.ts';
import type { ClaimedAuthorityInput } from '../planning/telegram-claimed-authority.ts';
import type { TelegramPlanningClaims } from '../planning/telegram-planning-manifest.ts';
import type { ClaimedPlanPorts } from '../persistence/telegram-planning-authority.ts';
import { claimedEvidenceReader } from './claimed-evidence.ts';
import type { ClaimedEvidenceInput } from './claimed-evidence.ts';

type Reader = Pick<ContextCollector, 'use'>;

// TGP-P1b I3 (#574, tgp1b-sliceb-design.md §1, tgp1b-intake-design.md §1): assemble the claimed candidate from the
// sealed planner draft with the per-attempt claimed reader, never the generic collector (which denies the direct input:
// the attempt holds no grant on the intake Brain). Re-export the stored turn's evidence in turn order and require the
// digest the turn bound before dispatch (a restart that reads other evidence parks, it never re-plans); then build the
// authority, assemble at the fenced revision and revalidate every citation, all through the same reader.
export const claimedAssemblyParkCodes = ['claimed_evidence_changed', 'claimed_critique_profile', 'claimed_critique_skill_ambiguous'] as const;
export type ClaimedAssemblyInput = Omit<ClaimedAuthorityInput, 'exported'> & {
  context: TenantContext; reader: Reader; reply: unknown; signal: AbortSignal;
};
export type ClaimedAssembly = { kind: 'assembled'; candidate: PlanCandidate; authority: PlanningAuthority }
  | { kind: 'parked'; code: (typeof claimedAssemblyParkCodes)[number] };

export async function assembleClaimedCandidate(input: ClaimedAssemblyInput): Promise<ClaimedAssembly> {
  const { context, reader, goal, turn, signal } = input;
  if (!turn.context) return deny('claimed_turn_binding');
  const ordered = [turn.input, ...turn.evidence];
  const exported = await reader.use(context, goal, ordered, 'export', signal, provenanceManifest);
  if (canonicalDigest(exported) !== turn.context.manifestDigest) return { kind: 'parked', code: 'claimed_evidence_changed' };
  const authority = buildClaimedPlanningAuthority({ ...input, exported });
  const { candidate } = await assembleCandidates(context, authority, input.reply, reader, signal);
  await revalidateCandidateEvidence(context, candidate, ordered, reader, signal);
  return { kind: 'assembled', candidate, authority };
}

// The critique authority of a sealed claimed candidate, before any plan row: the live binding is the candidate itself
// at the digests the resolver derived; the policy carries the signed critique profile (claimedCritiqueRequests parks when
// the plan would get less review than the manifest signed); the evidence is the stored turn's, in turn order. The
// author readback is the synthesis settlement the authority was built from.
export function claimedCritique(input: { candidate: PlanCandidate; authority: PlanningAuthority; claims: TelegramPlanningClaims;
  owner: Subject; settlement: UsageLedgerRecord }): CritiqueAuthority {
  const { candidate, authority, claims } = input;
  const { plan } = candidate;
  const profile = claims.critique.profile;
  const digests: PlanDigests = { effectiveConfigDigest: authority.effectiveConfigDigest,
    grantSnapshotDigest: authority.grantSnapshotDigest, budgetPolicyDigest: authority.budgetPolicyDigest };
  return {
    live: { version: 1, plan, owner: input.owner, membershipEpoch: authority.membershipEpoch, scopeEpoch: authority.scopeEpoch,
      revision: plan.revision, ...digests },
    // The sole signed skill digest (tgp1b-i3a-decisions.md 2); with several, claimedCritiqueRequests parks the commission
    // as ambiguous before any critic: the signed schema names no critic skill among them.
    policy: { effectiveConfigDigest: authority.effectiveConfigDigest, ownerEnabledCompact: profile === 'compact',
      infrastructure: false, securitySensitive: profile === 'specialist', skillDigest: claims.skillDigests[0]! },
    requirements: authority.requirements, evidence: authority.evidence,
    readAuthor: () => Promise.resolve({ planDigest: candidate.digest, usage: input.settlement }),
  };
}

// The exact critique requests PlanCritic builds (evidenceId-sorted inputs, the export manifest digest of that order):
// their canonical digests are what the handoff seals, never the turn-order digest of assembly. The export runs under
// the challenger slot's disclosure, as PlanCritic's own evidence check does. The signed profile is the minimum review
// (compact < standard < dependencies < specialist): a riskier plan gets its stricter profile, a plan whose profile is
// below the signed one parks (tgp1b-i3a-decisions.md 1). A signed `dependencies` review computed as `specialist` also
// parks: the specialist request drops the "uncertain contracts and dependencies" focus the signed profile asks for.
const profileOrder = ['compact', 'standard', 'dependencies', 'specialist'] as const;
const meets = (computed: (typeof profileOrder)[number], signed: (typeof profileOrder)[number]) =>
  profileOrder.indexOf(computed) >= profileOrder.indexOf(signed) && !(signed === 'dependencies' && computed === 'specialist');
export async function claimedCritiqueRequests(context: TenantContext, goal: GoalPath, reader: Reader,
  critique: CritiqueAuthority, claims: Pick<TelegramPlanningClaims, 'critique' | 'skillDigests'>, signal: AbortSignal) {
  const { profile } = claims.critique;
  if (claims.skillDigests.length !== 1 || critique.policy.skillDigest !== claims.skillDigests[0]) {
    return { kind: 'parked', code: 'claimed_critique_skill_ambiguous' } as const;
  }
  const { plan } = critique.live;
  const inputs = [...critique.evidence].sort((a, b) => a.ref.evidenceId < b.ref.evidenceId ? -1 : 1);
  const manifestDigest = await reader.use(context, goal, inputs, 'export', signal,
    items => canonicalDigest(provenanceManifest(items)));
  const built = critiqueRequests(plan, critique.policy, critique.requirements, inputs, manifestDigest);
  if (built.some(request => !meets(request.profile, profile))) return { kind: 'parked', code: 'claimed_critique_profile' } as const;
  return { kind: 'ready', requests: built, requestDigests: built.map(request => canonicalDigest(request)) } as const;
}

// Production reader factory for the claimed resolver (publish review): one claimed reader per verified attempt and
// caller context. Review reads are citations (the resolver forces the stage), so the export slot is never used.
export function claimedResolverReader(base: Omit<ClaimedEvidenceInput, 'worker' | 'claim' | 'goal' | 'turn' | 'exportUse'>):
  ClaimedPlanPorts['reader'] {
  return ({ context, goal, claim, turn }) => claimedEvidenceReader({ ...base, worker: context, claim, goal, turn,
    exportUse: 'challenger' });
}
