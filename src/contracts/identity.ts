import { z } from 'zod';
import { CapabilitySchema, GrantRefSchema, GrantSchema, matchesApprovalResource, sameResource } from './expansion.ts';
import type { Capability, Grant, GrantRef } from './expansion.ts';
import { deny, id, PrincipalSchema, ProductSchema, revision, sameScope, sameSubject, ScopeSchema, timestamp, version } from './scope.ts';
import type { PlanPath, Principal, Product, Scope, Subject } from './scope.ts';

export const TelegramAddressSchema = z.strictObject({
  botId: z.string().regex(/^[1-9][0-9]{0,19}$/), chatId: z.string().regex(/^-?[1-9][0-9]{0,19}$/),
  topicId: z.string().regex(/^[1-9][0-9]{0,19}$/), userId: z.string().regex(/^[1-9][0-9]{0,19}$/),
});
export type TelegramAddress = z.infer<typeof TelegramAddressSchema>;

export const VerifiedSessionSchema = z.strictObject({
  version, channel: z.enum(['cli', 'api', 'gogo_telegram', 'worker']),
  authenticatedActorId: id, selectedPrincipal: PrincipalSchema, boundScope: ScopeSchema,
  scopeEpoch: revision, sessionId: id,
  telegram: TelegramAddressSchema.optional(),
}).refine(session => !session.telegram || session.channel === 'gogo_telegram', 'invalid_telegram_binding');
export type VerifiedSession = z.infer<typeof VerifiedSessionSchema>;

const contextBrand: unique symbol = Symbol('TenantContext');
const contexts = new WeakSet<TenantContext>();
export type TenantContext = Readonly<{
  [contextBrand]: true;
  principal: Readonly<Omit<Principal, 'scope' | 'subject'>> & {
    readonly scope: Readonly<Scope>;
    readonly subject: Readonly<Subject>;
  };
  // Verified membership epoch. Execution fences belong to individual Goals.
  scopeEpoch: number;
  channel: VerifiedSession['channel'];
  sessionId: string;
  telegram?: Readonly<TelegramAddress>;
}>;

// Only the composition root supplies this resolver. Credentials and selection requests are untrusted.
export function createTrustedAdapter<Credential>(
  verifyAndResolve: (credential: Credential) => unknown,
  configuredTelegramProduct?: Product,
): (credential: Credential) => TenantContext {
  const telegramProduct = configuredTelegramProduct && ProductSchema.parse(configuredTelegramProduct);
  return credential => {
    const session = VerifiedSessionSchema.parse(verifyAndResolve(credential));
    const principal = session.selectedPrincipal;
    if (session.authenticatedActorId !== principal.subject.actorId || !sameScope(session.boundScope, principal.scope)
        || (session.channel === 'gogo_telegram'
          && (!telegramProduct || !sameScope(session.boundScope, telegramProduct)))) deny('invalid_principal_binding');
    const context: TenantContext = Object.freeze({
      [contextBrand]: true as const, scopeEpoch: session.scopeEpoch, channel: session.channel, sessionId: session.sessionId,
      ...(session.telegram && { telegram: Object.freeze(session.telegram) }),
      principal: Object.freeze({
        ...principal, subject: Object.freeze(principal.subject), scope: Object.freeze(principal.scope),
      }),
    });
    contexts.add(context);
    return context;
  };
}

export function requireContext(context: TenantContext, scope: Scope, epoch: number): void {
  if (!contexts.has(context) || !sameScope(context.principal.scope, scope) || context.scopeEpoch !== epoch) {
    deny('invalid_or_stale_scope');
  }
}

export const GrantAuthoritySchema = z.strictObject({
  version, now: timestamp, policyVersion: id, denyWatermark: revision, replayedDenyWatermark: revision,
  grants: z.array(GrantSchema), revokedGrantIds: z.array(id),
});
export type GrantAuthority = z.infer<typeof GrantAuthoritySchema>;

export function sameGrant(a: GrantRef, b: GrantRef): boolean {
  return a.grantId === b.grantId && a.revision === b.revision && a.revokeEpoch === b.revokeEpoch;
}

export function sameCapability(a: Capability, b: Capability): boolean {
  return a.capabilityId === b.capabilityId && a.action === b.action && a.purpose === b.purpose
    && a.exportAllowed === b.exportAllowed && sameResource(a.resource, b.resource);
}

function attenuates(child: Grant, parent: Grant): boolean {
  return child.kind === 'delegated' && sameGrant(child.parent, parent) && child.grantId !== parent.grantId
    && parent.delegationAllowed
    && sameSubject(child.grantor, parent.grantee) && sameScope(child.granteeScope, parent.granteeScope)
    && child.capability.capabilityId === parent.capability.capabilityId
    && child.capability.action === parent.capability.action && child.capability.purpose === parent.capability.purpose
    && sameResource(child.capability.resource, parent.capability.resource)
    && (!child.capability.exportAllowed || parent.capability.exportAllowed)
    && Date.parse(child.issuedAt) >= Date.parse(parent.issuedAt)
    && Date.parse(child.expiresAt) <= Date.parse(parent.expiresAt);
}

function currentGrant(authority: GrantAuthority, ref: GrantRef): Grant {
  if (authority.replayedDenyWatermark !== authority.denyWatermark) return deny('grant_authority_unavailable');
  const active = new Map(authority.grants.map(grant => [grant.grantId, grant]));
  if (active.size !== authority.grants.length) return deny('ambiguous_grant_authority');
  const visited = new Set<string>();
  const revoked = new Set(authority.revokedGrantIds);
  const now = Date.parse(authority.now);
  function resolve(reference: GrantRef): Grant {
    const grant = active.get(reference.grantId);
    if (!grant || !sameGrant(grant, reference) || grant.policyVersion !== authority.policyVersion
        || visited.has(grant.grantId) || revoked.has(grant.grantId)
        || Date.parse(grant.issuedAt) > now || Date.parse(grant.expiresAt) <= now) return deny('grant_invalid_or_expired');
    visited.add(grant.grantId);
    if (grant.kind === 'delegated' && !attenuates(grant, resolve(grant.parent))) return deny('delegation_not_attenuated');
    return grant;
  }
  return resolve(ref);
}

// An approval is attributed to its original subject even when a different principal dispatches.
export function checkApprovalGrant(
  context: TenantContext, path: PlanPath, membershipEpoch: number, authority: GrantAuthority, ref: GrantRef,
  owner: Subject, capabilityId: string, taskId: string | null,
): Grant {
  requireContext(context, path.scope, membershipEpoch);
  const grant = currentGrant(authority, ref);
  const capability = grant.capability;
  if (!sameSubject(grant.grantee, owner) || !sameScope(grant.granteeScope, path.scope)
      || capability.capabilityId !== capabilityId || capability.action !== 'approve'
      || !matchesApprovalResource(capability.resource, path, taskId)) deny('approval_grant_mismatch');
  return grant;
}

export function requireGrant(
  context: TenantContext, scope: Scope, scopeEpoch: number, authorityInput: unknown,
  refInput: unknown, capabilityInput: unknown,
): Grant {
  requireContext(context, scope, scopeEpoch);
  const authority = GrantAuthoritySchema.parse(authorityInput);
  const capability = CapabilitySchema.parse(capabilityInput);
  const grant = currentGrant(authority, GrantRefSchema.parse(refInput));
  if (!sameSubject(context.principal.subject, grant.grantee) || !sameScope(scope, grant.granteeScope)
      || !sameCapability(grant.capability, capability)) return deny('grant_subject_action_resource_mismatch');
  if (!sameScope(scope, capability.resource.scope)) {
    const shared = ['brain', 'memory', 'source', 'document'].includes(capability.resource.kind)
      && (capability.action === 'read' || (capability.action === 'export' && capability.exportAllowed));
    if (!shared) return deny('cross_scope_resource');
  }
  return grant;
}

export function requireDelegation(
  context: TenantContext, scope: Scope, scopeEpoch: number, authorityInput: unknown, candidate: unknown,
): Grant {
  requireContext(context, scope, scopeEpoch);
  const authority = GrantAuthoritySchema.parse(authorityInput);
  const child = GrantSchema.parse(candidate);
  if (child.kind !== 'delegated' || !sameSubject(child.grantor, context.principal.subject)
      || child.policyVersion !== authority.policyVersion || authority.grants.some(g => g.grantId === child.grantId)
      || authority.revokedGrantIds.includes(child.grantId)
      || Date.parse(child.issuedAt) > Date.parse(authority.now)
      || Date.parse(child.expiresAt) <= Date.parse(authority.now)) return deny('unauthorized_delegation');
  const parent = currentGrant(authority, child.parent);
  if (!sameScope(scope, parent.granteeScope) || !attenuates(child, parent)) return deny('delegation_not_attenuated');
  return child;
}
