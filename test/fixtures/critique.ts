import assert from 'node:assert/strict';
import type { CritiqueDispatch } from '../../src/planning/critique.ts';
import { canonicalDigest, planDigest } from '../../src/contracts/digests.ts';
import type { PlanVersion } from '../../src/contracts/domain.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import type { ModelIdentity } from '../../src/contracts/scope.ts';
import type { ConnectionBroker } from '../../src/persistence/postgres.ts';
import { coverage, PostgresCritiqueLedger, slotsFor } from '../../src/planning/critique-ledger.ts';
import type { CritiqueEntry } from '../../src/planning/critique-ledger.ts';
import { ROUTES } from '../../src/reasoning/routes.ts';
import { reviewer } from '../contracts/fixtures.ts';

const { provider, model, family } = ROUTES.challenger;
export const challenger = { provider, model, family };
type Request = Parameters<CritiqueDispatch['run']>[1];

export const clearCritique = (request: Request) => ({
  reviews: request.review.map(({ discipline }) => ({
    discipline, verdict: 'clear', citations: [request.evidence[0]!.ref], objections: [],
  })),
});

export function confirmedCritique(request: Request, output: unknown = clearCritique(request), served: ModelIdentity = challenger) {
  return {
    kind: 'confirmed' as const, output,
    receipt: {
      requestDigest: canonicalDigest(request), sessionId: `session-${request.turnId}`, invocationId: `invocation-${request.turnId}`,
      receipt: { evidenceId: request.turnId, digest: canonicalDigest(output), revision: 1 },
      usage: { raw: { source: 'unavailable', reason: 'not_reported' }, served, providerRequestId: null },
    },
  };
}

export function independentCritique(plan: PlanVersion): CritiqueEntry[] {
  const { author, parent, provenance } = plan.planning;
  const servedModel = plan.pinnedModels.find(pin => pin.family !== author.servedModel.family);
  const [skillDigest] = plan.skillDigests;
  const [citation] = plan.evidence;
  assert.ok(servedModel && skillDigest && citation && provenance.length > 0);
  const profile = 'standard';
  const planHash = planDigest(plan);
  const manifestDigest = canonicalDigest(provenance);
  const freshUntil = new Date(Math.min(...provenance.map(item => Date.parse(item.freshUntil)))).toISOString();
  return [
    { kind: 'schedule', profile, planRevision: plan.revision, parent, manifestDigest, freshUntil, skillDigest,
      requirementsDigest: canonicalDigest({ acceptance: [], contracts: [] }) },
    ...slotsFor(profile).map((slot): CritiqueEntry => {
      const disciplines = coverage(slot);
      const turn = canonicalDigest({ planHash, slot });
      const output = { reviews: disciplines.map(discipline => ({ discipline, verdict: 'clear', citations: [citation], objections: [] })) };
      return { kind: 'verdict', slot, sessionId: turn, invocationId: turn, evidenceDigest: manifestDigest,
        receipt: { evidenceId: turn, revision: 1, digest: canonicalDigest(output) },
        critique: { version: 1, path: plan.path, planDigest: planHash, reviewer, servedModel, disciplines, findings: [] },
        citations: [citation], objections: [] };
    }),
  ];
}

export async function seedPlanCritique(broker: ConnectionBroker, context: TenantContext, plan: PlanVersion) {
  const ledger = new PostgresCritiqueLedger(broker);
  for (const entry of independentCritique(plan)) await ledger.append(context, plan, entry);
}
