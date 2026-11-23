import { z } from 'zod';
import { ScopedEvidence } from '../context/collection.ts';
import { canonicalDigest } from '../contracts/digests.ts';
import { GrantAuthoritySchema, requireContext, requireGrant } from '../contracts/identity.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { digest, GoalPathSchema, id, sameScope, ScopeSchema, revision } from '../contracts/scope.ts';
import { CapabilitySchema, GrantRefSchema } from '../contracts/expansion.ts';
import { OperationSchema } from './port.ts';

export const MemoryKey = z.strictObject({ memoryId: id, revision });
export const RegisteredSourceSchema = z.strictObject({
  locatorDigest: digest, evidence: ScopedEvidence, provenanceDigest: digest,
  use: z.enum(['factual_evidence', 'citation_only']),
  // Current canonical head supplied by trusted policy, including revisions hidden by RLS.
  memoryHead: MemoryKey.optional(),
});
const Request = z.strictObject({
  brain: id, brainScope: ScopeSchema, operation: OperationSchema, purpose: id,
  deadline: z.int().positive(), correlationId: id,
  budget: z.strictObject({ requests: z.int().min(1).max(4) }),
});
const Execution = z.strictObject({ path: GoalPathSchema, participantId: id, taskId: id.optional(), runId: id.optional() });
const Admission = z.strictObject({
  generation: revision, grantEpoch: revision, sources: z.array(RegisteredSourceSchema).max(256),
  grant: GrantRefSchema, capability: CapabilitySchema,
});

export type BrainCallRequest = z.infer<typeof Request>;
export type RegisteredSource = z.infer<typeof RegisteredSourceSchema>;
export interface ActivityBrainAuthority {
  // Resolve from the current authenticated Activity on every check, even on replay or retry.
  resolve(signal: AbortSignal): Promise<{ context: TenantContext; execution: unknown } | undefined>;
  authorize(context: TenantContext, execution: z.infer<typeof Execution>, request: BrainCallRequest,
    signal: AbortSignal): Promise<{ admission: unknown; grants: unknown } | undefined>;
}

const brand: unique symbol = Symbol('AuthorizedBrainCall');
export type AuthorizedBrainCall = Readonly<{ [brand]: true; toJSON(): never }>;

export function createCallRegistry(authority: ActivityBrainAuthority, now = Date.now) {
  const calls = new WeakSet<AuthorizedBrainCall>();
  const state = new WeakMap<AuthorizedBrainCall, {
    request: BrainCallRequest; requestScope: z.infer<typeof GoalPathSchema>['scope']; fingerprint: string; generation: number;
    remaining: number; routeDigest?: string; credentialDigest?: string;
  }>();

  async function admit(request: BrainCallRequest, signal: AbortSignal) {
    signal.throwIfAborted();
    const live = await authority.resolve(signal);
    if (!live) return;
    const execution = Execution.parse(live.execution);
    const { context } = live;
    requireContext(context, execution.path.scope, context.scopeEpoch);
    if (request.brainScope.kind === 'personal_domain'
        || request.brainScope.organizationId !== execution.path.scope.organizationId
        || ('workspaceId' in request.brainScope && !sameScope(request.brainScope, execution.path.scope))) return;
    signal.throwIfAborted();
    const current = await authority.authorize(context, execution, Request.parse(request), signal);
    if (!current) return;
    const { generation, grantEpoch, sources, grant, capability } = Admission.parse(current.admission);
    if (capability.action !== 'read' || capability.purpose !== request.purpose || capability.resource.kind !== 'brain'
        || capability.resource.resourceId !== request.brain || !sameScope(capability.resource.scope, request.brainScope)
        || grant.revokeEpoch !== grantEpoch
        || new Set(sources.map(source => source.locatorDigest)).size !== sources.length
        || sources.some(source => source.evidence.brain !== request.brain
          || !sameScope(source.evidence.scope, request.brainScope))) return;
    const grants = GrantAuthoritySchema.parse(current.grants);
    requireGrant(context, execution.path.scope, context.scopeEpoch,
      { ...grants, now: new Date(now()).toISOString() }, grant, capability);
    sources.sort((a, b) => a.locatorDigest.localeCompare(b.locatorDigest));
    signal.throwIfAborted();
    const fingerprint = canonicalDigest({
      request, execution, principal: context.principal, scopeEpoch: context.scopeEpoch, generation, grantEpoch,
      sources, grant, capability,
    });
    return { fingerprint, generation, sources, context, execution };
  }

  return Object.freeze({
    mint: Object.freeze(async (input: BrainCallRequest, signal: AbortSignal): Promise<AuthorizedBrainCall> => {
      const request = Request.parse(input);
      const issued = await admit(request, signal);
      if (!issued || request.deadline <= now()) throw new Error('brain_call_denied');
      const call: AuthorizedBrainCall = Object.freeze({
        [brand]: true as const,
        toJSON() { throw new Error('brain_call_not_serializable'); },
      });
      calls.add(call);
      state.set(call, { request, requestScope: issued.execution.path.scope, fingerprint: issued.fingerprint, generation: issued.generation, remaining: request.budget.requests });
      return call;
    }),
    inspect(call: AuthorizedBrainCall, operation: BrainCallRequest['operation']) {
      const bound = calls.has(call) ? state.get(call) : undefined;
      if (!bound || bound.request.operation !== operation) return;
      const { request, requestScope, generation, fingerprint } = bound;
      return {
        request: Request.parse(request), requestScope: GoalPathSchema.shape.scope.parse(requestScope), generation, fingerprint,
        async reauthorize(signal: AbortSignal) {
          try {
            const current = await admit(request, signal);
            return current?.fingerprint === fingerprint && request.deadline > now() ? current : undefined;
          } catch {
            signal.throwIfAborted();
            return undefined;
          }
        },
        pinRoute(digest: string) {
          bound.routeDigest ??= digest;
          return bound.routeDigest === digest;
        },
        pinCredential(digest: string) {
          bound.credentialDigest ??= digest;
          return bound.credentialDigest === digest;
        },
        hasRequest: () => bound.remaining > 0,
        spendRequest() {
          if (bound.remaining === 0) return false;
          bound.remaining--;
          return true;
        },
      };
    },
  });
}
