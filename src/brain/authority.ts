import { z } from 'zod';
import { GrantSchema } from '../contracts/expansion.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { DomainDenial, revision } from '../contracts/scope.ts';
import type { Scope } from '../contracts/scope.ts';
import { ingressRequest } from '../persistence/ingress-policy.ts';
import type { IngressPolicy } from '../persistence/ingress-policy.ts';
import { PolicyDenied } from '../persistence/policy.ts';
import type { PolicyGate } from '../persistence/policy.ts';
import { scopeKey, transactionIO } from '../persistence/postgres.ts';
import type { ActivityBrainAuthority, RegisteredSource } from './call.ts';

// The generation of the activated route manifest and the frozen source registrations of one Brain partition, for
// the current principal. Owned by G8 (031 generation, 032 registrations). It is called only after the policy allowed
// the read, inside the transaction that holds the allow receipt: a refusal (throw) rolls the receipt back.
export type BrainRegistrations = (context: TenantContext, brainScope: Scope, brain: string, signal: AbortSignal) =>
  Promise<{ generation: number; sources: readonly RegisteredSource[] }>;

const Registrations = z.object({ generation: revision, sources: z.array(z.unknown()).max(256) });
const purpose = 'reason';

class BrainRegistrationsUnavailable extends Error {
  constructor(cause: unknown) {
    super('brain_registrations_unavailable', { cause });
  }
}

// A policy or binding refusal. An unavailable authority (closed denial gate, journal or grant authority) is an outage.
export function refused(error: unknown): boolean {
  return error instanceof PolicyDenied || (error instanceof DomainDenial && !error.message.endsWith('_unavailable'));
}

// Live policy for the Brain port (G4 S6a-1). Every authority check, at mint and at each re-authorization, is one
// `evidence.read` decision on the Brain through PolicyGate with a `read` receipt under the registry's correlation ID.
// A policy refusal is `undefined` (denied); any other failure throws and is retried as an outage.
export function createBrainAuthority(config: {
  gate: Pick<PolicyGate, 'authorize'>; grant: IngressPolicy['grant']; registrations: BrainRegistrations;
}): ActivityBrainAuthority['authorize'] {
  const { gate, grant, registrations } = config;
  return Object.freeze(async (context, _execution, call, signal) => {
    signal.throwIfAborted();
    const resource = { scope: call.brainScope, kind: 'brain' as const, resourceId: call.brain };
    try {
      const request = await ingressRequest({ grant }, context, 'evidence.read', resource, purpose,
        { correlationId: call.correlationId });
      return await gate.authorize(context, request, { kind: 'read' }, async (sql, _token, decision) => {
        signal.throwIfAborted();
        const ref = request.grant;
        if (!ref || !decision.epoch || !decision.decidedAt) throw new Error('brain_policy_authority_unavailable');
        // The same chain PolicyGate verified, read again under this transaction's binding.
        const { rows } = await sql.query('SELECT body FROM v2.policy_caller_grants($1,$2,$3,$4,$5,$6,$7)', [
          scopeKey(resource.scope), ref.grantId, ref.revision, ref.revokeEpoch, resource.kind, resource.resourceId,
          'evidence.read',
        ]);
        const grants = rows.map(row => GrantSchema.parse(row.body));
        const issued = grants[0];
        if (!issued) throw new Error('brain_policy_authority_unavailable');
        let facts: z.infer<typeof Registrations>;
        try {
          facts = Registrations.parse(await transactionIO(() => registrations(context, call.brainScope, call.brain, signal)));
        } catch (error) {
          signal.throwIfAborted();
          throw new BrainRegistrationsUnavailable(error);
        }
        signal.throwIfAborted();
        return {
          admission: { generation: facts.generation, grantEpoch: ref.revokeEpoch, sources: facts.sources, grant: ref,
            capability: issued.capability },
          grants: { version: 1, now: decision.decidedAt, policyVersion: issued.policyVersion,
            denyWatermark: decision.epoch.denyWatermark, replayedDenyWatermark: decision.epoch.denyWatermark,
            grants, revokedGrantIds: [] },
        };
      });
    } catch (error) {
      signal.throwIfAborted();
      if (refused(error)) return undefined;
      throw error;
    }
  });
}
