import { z } from 'zod';
import { ScopedEvidence } from '../context/collection.ts';
import { canonicalDigest } from '../contracts/digests.ts';
import { GrantAuthoritySchema, requireContext, requireGrant } from '../contracts/identity.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { digest, GoalPathSchema, id, sameScope, ScopeSchema, revision } from '../contracts/scope.ts';
import { CapabilitySchema, GrantRefSchema } from '../contracts/expansion.ts';
import type { BrainInvocation } from './invocation.ts';
import type { BrainReadTicket } from './issuance.ts';
import { scopeKey } from '../persistence/postgres.ts';
import { CapabilityManifestSchema, OperationSchema } from './port.ts';

export const MemoryKey = z.strictObject({ memoryId: id, revision });
export const RegisteredSourceSchema = z.strictObject({
  locatorDigest: digest, evidence: ScopedEvidence, provenanceDigest: digest,
  use: z.enum(['factual_evidence', 'citation_only']),
  // Current canonical head supplied by trusted policy, including revisions hidden by RLS.
  memoryHead: MemoryKey.optional(),
});
const Chunk = z.strictObject({
  datasetId: z.uuid(), chunkId: z.uuid(), documentId: z.uuid(),
  chunkIndex: z.int().nonnegative(), passageDigest: digest,
});
export const RegistryRegistrationSchema = z.strictObject({
  source: RegisteredSourceSchema, key: Chunk, sourceRevision: id,
  span: z.strictObject({ start: revision, end: revision, digest }),
});
export const RegistrySnapshotSchema = z.strictObject({
  registryIncarnation: z.int().positive(), credentialEpoch: revision, grant: GrantRefSchema, providerInstance: id, endpointId: id,
  datasetId: z.uuid(), openApiDigest: digest, manifestDigest: digest, manifest: CapabilityManifestSchema,
  attestationExpiresAt: z.int().positive(), maxResults: z.int().min(1).max(256),
  registrations: z.array(RegistryRegistrationSchema).min(1).max(256),
});
const Request = z.strictObject({
  brain: id, brainScope: ScopeSchema, operation: OperationSchema, purpose: id,
  deadline: z.int().positive(), correlationId: id,
  budget: z.strictObject({ requests: z.int().min(1).max(4) }),
});
const Execution = z.strictObject({ path: GoalPathSchema, participantId: id, taskId: id.optional(), runId: id.optional() });
const Admission = z.strictObject({
  generation: revision, grantEpoch: revision, sources: z.array(RegisteredSourceSchema).max(256),
  grant: GrantRefSchema, capability: CapabilitySchema, registry: RegistrySnapshotSchema.optional(),
});

export type BrainCallRequest = z.infer<typeof Request>;
export type RegisteredSource = z.infer<typeof RegisteredSourceSchema>;
export type ResolvedBrainExecution = {
  context: TenantContext;
  execution: unknown;
  proof?: Readonly<Omit<BrainInvocation, 'brainScopeId' | 'brainId'>>;
  recordScopeDenial(request: BrainCallRequest, signal: AbortSignal): Promise<void>;
};
type AdmissionResult = { admission: unknown; grants: unknown; ticket?: BrainReadTicket };
export type CredentialSearch = Readonly<{ mode: string; queryDigest: string; topK: number; deadline: number }>;
type CredentialAdmission = Readonly<{
  invocation: BrainInvocation;
  search: CredentialSearch;
  validate(result: AdmissionResult): boolean;
}>;
/**
 * The credential binding a call was minted under (#576 B1, Astra case 7): generation, registry incarnation, credential
 * epoch and grant tuple. Held privately by the call registry and handed back to the authority on every later
 * reauthorization, so a vanished projection can be checked against a positive revoke proof for exactly this binding.
 */
export type CredentialBinding = Readonly<{
  generation: number; registryIncarnation: number; credentialEpoch: number; grant: z.infer<typeof GrantRefSchema>;
}>;
export interface ActivityBrainAuthority {
  // Resolve from the current authenticated Activity on every check, even on replay or retry.
  resolve(signal: AbortSignal, mintRequest?: BrainCallRequest): Promise<ResolvedBrainExecution | undefined>;
  authorize(context: TenantContext, execution: z.infer<typeof Execution>, request: BrainCallRequest,
    signal: AbortSignal, credential?: CredentialAdmission, minted?: CredentialBinding): Promise<AdmissionResult | undefined>;
}

const brand: unique symbol = Symbol('AuthorizedBrainCall');
export type AuthorizedBrainCall = Readonly<{ [brand]: true; toJSON(): never }>;

export function createCallRegistry(authority: ActivityBrainAuthority, now = Date.now) {
  const calls = new WeakSet<AuthorizedBrainCall>();
  const state = new WeakMap<AuthorizedBrainCall, {
    request: BrainCallRequest; requestScope: z.infer<typeof GoalPathSchema>['scope']; fingerprint: string; generation: number;
    mintSignal: AbortSignal; search?: Pick<CredentialSearch, 'mode' | 'queryDigest' | 'topK'>; remaining: number; routeDigest?: string; credentialDigest?: string;
    minted?: CredentialBinding;
  }>();

  async function admit(request: BrainCallRequest, signal: AbortSignal,
    options: { mint?: true; expected?: { fingerprint: string; search: CredentialSearch }; minted?: CredentialBinding } = {}) {
    const { mint, expected, minted } = options;
    signal.throwIfAborted();
    const live = await authority.resolve(signal, mint ? request : undefined);
    if (!live) return;
    const execution = Execution.parse(live.execution);
    const { context } = live;
    requireContext(context, execution.path.scope, context.scopeEpoch);
    if (request.brainScope.kind === 'personal_domain'
        || request.brainScope.organizationId !== execution.path.scope.organizationId
        || ('workspaceId' in request.brainScope && !sameScope(request.brainScope, execution.path.scope))) {
      if (mint) {
        if (typeof live.recordScopeDenial !== 'function') throw new Error('policy_receipt_unavailable');
        await live.recordScopeDenial(request, signal);
      }
      return;
    }
    signal.throwIfAborted();
    const invocation = live.proof && { ...live.proof, brainId: request.brain, brainScopeId: scopeKey(request.brainScope) };
    const validate = (current: AdmissionResult) => {
      const { generation, grantEpoch, sources, grant, capability, registry } = Admission.parse(current.admission);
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
        request, execution, principal: context.principal, scopeEpoch: context.scopeEpoch,
        sessionId: context.sessionId, channel: context.channel, generation, grantEpoch,
        sources, grant, capability, ...(registry && { registry }), ...(invocation && { invocation }),
      });
      return { fingerprint, generation, sources, context, execution, registry, ticket: current.ticket };
    };
    if (expected && (!invocation || expected.search.deadline > request.deadline)) return;
    const credential = expected && invocation && {
      invocation, search: expected.search,
      validate: (result: AdmissionResult) =>
        validate(result)?.fingerprint === expected.fingerprint && expected.search.deadline > now(),
    };
    const current = await authority.authorize(context, execution, Request.parse(request), signal, credential, minted);
    return current && validate(current);
  }

  return Object.freeze({
    mint: Object.freeze(async (input: BrainCallRequest, signal: AbortSignal,
      search?: Pick<CredentialSearch, 'mode' | 'queryDigest' | 'topK'>): Promise<AuthorizedBrainCall> => {
      const request = Request.parse(input);
      const issued = await admit(request, signal, { mint: true });
      if (!issued || request.deadline <= now()) throw new Error('brain_call_denied');
      const call: AuthorizedBrainCall = Object.freeze({
        [brand]: true as const,
        toJSON() { throw new Error('brain_call_not_serializable'); },
      });
      calls.add(call);
      const { registry } = issued;
      const minted: CredentialBinding | undefined = registry && Object.freeze({ generation: issued.generation,
        registryIncarnation: registry.registryIncarnation, credentialEpoch: registry.credentialEpoch, grant: { ...registry.grant } });
      state.set(call, { request, requestScope: issued.execution.path.scope, fingerprint: issued.fingerprint,
        generation: issued.generation, mintSignal: signal, ...(search && { search: { ...search } }), remaining: request.budget.requests,
        ...(minted && { minted }) });
      return call;
    }),
    async resolveBound(call: AuthorizedBrainCall, signal: AbortSignal) {
      const bound = state.get(call);
      if (!bound || bound.mintSignal !== signal || bound.request.operation !== 'retrieve'
          || signal.aborted || bound.request.deadline <= now()) return;
      const current = await admit(bound.request, signal, { ...(bound.minted && { minted: bound.minted }) });
      if (current?.fingerprint !== bound.fingerprint || bound.request.deadline <= now()) return;
      return { ...current, request: Request.parse(bound.request) };
    },
    inspect(call: AuthorizedBrainCall, operation: BrainCallRequest['operation']) {
      const bound = calls.has(call) ? state.get(call) : undefined;
      if (!bound || bound.request.operation !== operation) return;
      const { request, requestScope, generation, fingerprint } = bound;
      return {
        request: Request.parse(request), requestScope: GoalPathSchema.shape.scope.parse(requestScope), generation, fingerprint,
        async reauthorize(signal: AbortSignal, search?: CredentialSearch) {
          try {
            if (search && (!bound.search || search.mode !== bound.search.mode || search.queryDigest !== bound.search.queryDigest
              || search.topK !== bound.search.topK)) return;
            const current = await admit(request, signal, { ...(search && { expected: { fingerprint, search } }),
              ...(bound.minted && { minted: bound.minted }) });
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
