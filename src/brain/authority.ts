import { z } from 'zod';
import { GrantSchema } from '../contracts/expansion.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { DomainDenial, revision, sameScope } from '../contracts/scope.ts';
import type { Scope } from '../contracts/scope.ts';
import { ingressRequest } from '../persistence/ingress-policy.ts';
import type { IngressPolicy } from '../persistence/ingress-policy.ts';
import { PolicyDenied } from '../persistence/policy.ts';
import type { PolicyGate } from '../persistence/policy.ts';
import { scopeKey } from '../persistence/postgres.ts';
import type { Sql } from '../persistence/postgres.ts';
import { issueBrainReadTicket } from './issuance.ts';
import { BrainRegistrationMissing, readBrainRegistrations } from './registrations.ts';
import { RegisteredSourceSchema, RegistrySnapshotSchema } from './call.ts';
import type { ActivityBrainAuthority, CredentialBinding, RegisteredSource } from './call.ts';

// The generation of the activated route manifest and the frozen source registrations of one Brain partition, for
// the current principal. Owned by G8 (031 generation, 032 registrations). It is called only after the policy allowed
// the read, inside the transaction that holds the allow receipt: a refusal (throw) rolls the receipt back.
export type BrainRegistrations = (sql: Sql, context: TenantContext, brainScope: Scope, brain: string, signal: AbortSignal) =>
  Promise<{ generation: number; sources: readonly RegisteredSource[]; registry?: z.infer<typeof RegistrySnapshotSchema> }>;

const Registrations = z.object({ generation: revision, sources: z.array(RegisteredSourceSchema).max(256),
  registry: RegistrySnapshotSchema.optional() });
const purpose = 'reason';

class BrainRegistrationsUnavailable extends Error {
  constructor(cause: unknown) {
    super('brain_registrations_unavailable', { cause });
  }
}

// #576 B1 (Astra case 7): the projection vanished because this caller's own credential, under exactly the binding the
// call was minted with, was revoked by a committed registry denial. A refusal, not an outage. Thrown inside the
// policy transaction so the provisional allow rolls back, and translated to `undefined` below.
class BrainCredentialRevoked extends Error {
  constructor() {
    super('brain_credential_revoked');
  }
}

// Positive revoke proof (migration 0112): the bound session's subject, deployment and caller scope come from the
// transaction settings; the arguments name only the minted Brain binding. Anything but `true` is no proof.
async function revokeProved(sql: Sql, call: Readonly<{ brainScope: Scope; brain: string }>, minted: CredentialBinding) {
  const { rows } = await sql.query('SELECT v2.brain_credential_revoke_proved($1,$2,$3,$4,$5,$6,$7,$8) AS proved', [
    scopeKey(call.brainScope), call.brain, minted.generation, minted.credentialEpoch, minted.grant.grantId,
    minted.grant.revision, minted.grant.revokeEpoch, minted.registryIncarnation,
  ]);
  return rows.length === 1 && rows[0]?.proved === true;
}

// A policy or binding refusal. An unavailable authority (closed denial gate, journal or grant authority) is an outage.
export function refused(error: unknown): boolean {
  return error instanceof PolicyDenied || (error instanceof DomainDenial && !error.message.endsWith('_unavailable'));
}

// Live policy for the Brain port (G4 S6a-1). Every authority check, at mint and at each re-authorization, is one
// `evidence.read` decision on the Brain through PolicyGate with a `read` receipt under the registry's correlation ID.
// A policy refusal is `undefined` (denied); any other failure throws and is retried as an outage.
export function createBrainAuthority(config: {
  gate: Pick<PolicyGate, 'authorize'>; grant: IngressPolicy['grant']; registrations?: BrainRegistrations; inventoryDigest?: string;
}): ActivityBrainAuthority['authorize'] {
  const { gate, grant, registrations = readBrainRegistrations } = config;
  return Object.freeze(async (context, _execution, call, signal, credential, minted) => {
    signal.throwIfAborted();
    const resource = { scope: call.brainScope, kind: 'brain' as const, resourceId: call.brain };
    try {
      const request = await ingressRequest({ grant }, context, 'evidence.read', resource, purpose,
        { correlationId: call.correlationId });
      if (credential && !config.inventoryDigest) throw new Error('brain_inventory_unavailable');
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
          facts = Registrations.parse(await registrations(sql, context, call.brainScope, call.brain, signal));
          const locators = new Set(facts.sources.map(source => source.locatorDigest));
          const pinned = facts.registry?.grant;
          if (pinned && (pinned.grantId !== ref.grantId || pinned.revision !== ref.revision || pinned.revokeEpoch !== ref.revokeEpoch)) {
            throw new Error('brain_registration_grant_mismatch');
          }
          if (locators.size !== facts.sources.length || facts.sources.some(source =>
            source.evidence.brain !== call.brain || !sameScope(source.evidence.scope, call.brainScope))) {
            throw new Error('brain_registration_binding_invalid');
          }
          facts.sources.sort((a, b) => a.locatorDigest.localeCompare(b.locatorDigest));
        } catch (error) {
          signal.throwIfAborted();
          // Only an empty projection of a call minted under a known binding may be classified, and only by proof.
          // Duplicates, malformed rows, a closed gate and any SQL failure stay outages.
          let proved = false;
          if (error instanceof BrainRegistrationMissing && minted) {
            try {
              proved = await revokeProved(sql, call, minted);
            } catch (proofError) {
              signal.throwIfAborted();
              throw new BrainRegistrationsUnavailable(proofError);
            }
            signal.throwIfAborted();
          }
          if (proved) throw new BrainCredentialRevoked();
          throw new BrainRegistrationsUnavailable(error);
        }
        signal.throwIfAborted();
        const result = {
          admission: { generation: facts.generation, grantEpoch: ref.revokeEpoch, sources: facts.sources, grant: ref,
            capability: issued.capability, ...(facts.registry && { registry: facts.registry }) },
          grants: { version: 1 as const, now: decision.decidedAt, policyVersion: issued.policyVersion,
            denyWatermark: decision.epoch.denyWatermark, replayedDenyWatermark: decision.epoch.denyWatermark,
            grants, revokedGrantIds: [] },
        };
        if (!credential) return result;
        if (!facts.registry || !credential.validate(result)) throw new Error('brain_mint_snapshot_changed');
        const ticket = await issueBrainReadTicket(sql, decision.decisionId, credential.invocation,
          credential.search, facts.registry, config.inventoryDigest, signal);
        return { ...result, ticket };
      }, credential && {
        brainRead: credential.invocation,
        recheck: () => Promise.resolve(request.grant !== undefined),
      });
    } catch (error) {
      signal.throwIfAborted();
      if (error instanceof BrainCredentialRevoked || refused(error)) return undefined;
      throw error;
    }
  });
}
