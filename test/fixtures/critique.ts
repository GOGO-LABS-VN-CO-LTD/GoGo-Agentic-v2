import type { CritiqueDispatch } from '../../src/planning/critique.ts';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import type { ModelIdentity } from '../../src/contracts/scope.ts';
import { ROUTES } from '../../src/reasoning/routes.ts';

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
