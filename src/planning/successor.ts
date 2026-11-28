import { provenanceManifest } from '../context/collection.ts';
import type { ScopedEvidence } from '../context/collection.ts';
import type { PlanAuthority } from '../contracts/admission.ts';
import { planDigest } from '../contracts/digests.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { assembleCandidates } from './candidates.ts';
import type { PlanningAuthority, PlanningCollector } from './candidates.ts';

export type SuccessorSource = Readonly<{ draft: unknown; refs: readonly ScopedEvidence[]; signal?: AbortSignal }>;
export type SuccessorPlanning = Omit<PlanningAuthority,
  'path' | 'membershipEpoch' | 'scopeEpoch' | 'revision' | 'planIds' | 'parent' | 'requestedBy' | 'evidence' | 'exported'>;

export async function assembleSuccessor(context: TenantContext, live: PlanAuthority, replacementPlanId: string,
  planning: SuccessorPlanning, source: SuccessorSource, collector: PlanningCollector) {
  const parent = live.plan;
  const { scope, goalId, planId } = parent.path;
  const path = { scope, goalId };
  const signal = source.signal ?? new AbortController().signal;
  const evidence = [...source.refs];
  const exported = await collector.use(context, path, evidence, 'export', signal, provenanceManifest);
  const { candidate } = await assembleCandidates(context, {
    ...planning, path, membershipEpoch: live.membershipEpoch, scopeEpoch: live.scopeEpoch + 1, revision: live.revision + 1,
    planIds: [replacementPlanId], parent: { planId, revision: parent.revision, digest: planDigest(parent) },
    requestedBy: parent.requestedBy, evidence, exported,
  }, { candidate: source.draft, alternatives: [] }, collector, signal);
  return candidate.plan;
}
