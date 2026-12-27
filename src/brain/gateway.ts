import { z } from 'zod';
import { canonicalDigest, sha256 } from '../contracts/digests.ts';
import type { ContextCollector } from '../context/collection.ts';
import type { BrainAdapter, Binding, CredentialProvider } from './adapter.ts';
import { BindingSchema, CredentialSchema, RecallReplySchema, RetrieveReplySchema } from './adapter.ts';
import { createCallRegistry } from './call.ts';
import type { ActivityBrainAuthority, AuthorizedBrainCall } from './call.ts';
import {
  BRAIN_PORT_VERSION, CallReceiptSchema, CapabilityManifestSchema, EvidenceQuerySchema,
} from './port.ts';
import type { BrainReadPort, CapabilityManifest, CitedHit, CitedMemory, EvidenceQuery, Failure, Operation, Result, Usage } from './port.ts';
import { bindPrivateForward } from './issuance.ts';
import { BrainIssuanceFailure } from './issuance-outcome.ts';
import { rerankAuthorized, RetrievalCandidateCache } from './retrieval-acl.ts';
import type { RerankObserver, RetrievalCandidate } from './retrieval-acl.ts';
import { verifyCandidate } from './verification.ts';

type Data = CapabilityManifest | (CitedHit | CitedMemory)[];
type Completion = { kind: 'ok'; value: Data; reasons?: Failure[] } | { kind: Failure };
const retryable = (failure: Failure) => failure === 'unavailable' || failure === 'rate_limited';
const BindingKeySchema = z.object({
  callerScope: BindingSchema.shape.callerScope, brainScope: BindingSchema.shape.brainScope, brain: BindingSchema.shape.brain,
});
const routeKey = (scope: unknown, brainScope: unknown, brain: string) => canonicalDigest([scope, brainScope, brain]);

// #576 B1: one event per provider result that reached the use checks. `used` means the result passed the
// reauthorization right before use and is returned to the caller; `discarded` means a check refused it and nothing
// of it left the gateway. Counts only: no payload, query or candidate is passed.
export type UseObserver = (event: Readonly<{ outcome: 'used' | 'discarded'; candidates: number }>) => void;

export type RouteConfig = {
  binding: unknown;
  adapter: BrainAdapter;
  maxResults?: number;
  observeRerank?: RerankObserver;
  observeUse?: UseObserver;
  replayCache?: true;
};
type Inspect = ReturnType<typeof createCallRegistry>['inspect'];

type SearchRequest = Parameters<BrainAdapter['search']>[0];
type Authorizations = WeakMap<SearchRequest, {
  signal: AbortSignal; manifestDigest: string; reauthorize: () => Promise<boolean>;
}>;

// Only mint is passed to the Activity. Gateway construction stays with trusted composition.
export function createActivityBrainCalls(authority: ActivityBrainAuthority, now = Date.now) {
  const { mint, inspect, resolveBound } = createCallRegistry(authority, now);
  const searchAuthorizations: Authorizations = new WeakMap();
  async function verifySearchAuthorization(request: SearchRequest, signal: AbortSignal, manifest: CapabilityManifest) {
    const authorization = searchAuthorizations.get(request);
    if (!authorization || authorization.signal !== signal || authorization.manifestDigest !== canonicalDigest(manifest)) return false;
    searchAuthorizations.delete(request);
    return authorization.reauthorize();
  }
  return Object.freeze({
    mint, resolveBound, verifySearchAuthorization,
    createGateway: Object.freeze((collector: ContextCollector, credentials: CredentialProvider, routes: readonly RouteConfig[]) => {
      const gateway = new BrainGateway(searchAuthorizations, inspect, collector, credentials, routes, now);
      return Object.freeze(gateway);
    }),
  });
}

class BrainGateway implements BrainReadPort {
  #routes = new Map<string, { binding: Binding; adapter: BrainAdapter; manifestDigest: string; routeDigest: string; maxResults: number;
    observeRerank: RerankObserver | undefined; observeUse: UseObserver | undefined; replayCache: boolean }>();
  #inspect: Inspect;

  #searchAuthorizations: Authorizations;
  #retrievalCache = new RetrievalCandidateCache();

  constructor(authorizations: Authorizations, inspect: Inspect, private readonly collector: ContextCollector,
    private readonly credentials: CredentialProvider, routes: readonly RouteConfig[],
    private readonly now = Date.now) {
    this.#searchAuthorizations = authorizations;
    this.#inspect = inspect;
    const seen = new Set<string>();
    for (const route of routes) {
      const target = BindingKeySchema.safeParse(route.binding);
      if (!target.success) continue;
      const { callerScope, brainScope, brain } = target.data;
      const key = routeKey(callerScope, brainScope, brain);
      if (seen.has(key)) throw new Error('duplicate_brain_binding');
      seen.add(key);
      const parsed = BindingSchema.safeParse(route.binding);
      if (parsed.success) this.#routes.set(key, {
        binding: parsed.data, adapter: route.adapter, maxResults: route.maxResults ?? 64, observeRerank: route.observeRerank,
        observeUse: route.observeUse,
        routeDigest: canonicalDigest(parsed.data), manifestDigest: canonicalDigest(parsed.data.manifest),
        replayCache: route.replayCache === true,
      });
    }
  }

  capabilities(call: AuthorizedBrainCall, signal: AbortSignal) {
    return this.#invoke<CapabilityManifest>(call, 'capabilities', signal);
  }

  retrieve(call: AuthorizedBrainCall, query: EvidenceQuery, signal: AbortSignal) {
    return this.#invoke<CitedHit[]>(call, 'retrieve', signal, query);
  }

  recall(call: AuthorizedBrainCall, query: EvidenceQuery, signal: AbortSignal) {
    return this.#invoke<CitedMemory[]>(call, 'recall', signal, query);
  }

  propose(call: AuthorizedBrainCall, signal: AbortSignal) {
    return this.#invoke<never>(call, 'propose', signal);
  }

  async #invoke<T extends Data>(call: AuthorizedBrainCall, operation: Operation, caller: AbortSignal, input?: unknown): Promise<Result<T>> {
    const started = this.now();
    const bound = this.#inspect(call, operation);
    const query = EvidenceQuerySchema.safeParse(input).data;
    const requestDigest = canonicalDigest({ operation, binding: bound?.fingerprint ?? null, query: query ?? null });
    let attempts = 0;
    let usage: Usage = { status: 'unknown' };
    const finish = (result: Completion): Result<T> => {
      const retry = result.kind !== 'ok' && retryable(result.kind) ? 'bounded' : 'never';
      const receipt = CallReceiptSchema.parse({
        version: BRAIN_PORT_VERSION, requestDigest, operation, generation: bound?.generation ?? null,
        startedAt: new Date(started).toISOString(), finishedAt: new Date(this.now()).toISOString(),
        outcome: result.kind, attempts, retry, usage,
      });
      if (result.kind !== 'ok') return { kind: result.kind, retry, receipt };
      const reasons = result.reasons ?? [];
      // The entry point fixes the operation, and each branch returns that operation's schema.
      return { kind: 'ok', value: result.value as T, degraded: reasons.length > 0,
        omitted: reasons.length, reasons: [...new Set(reasons)], receipt };
    };
    if (!bound) return finish({ kind: 'denied' });
    if (bound.request.deadline <= started) return finish({ kind: 'denied' });
    if (caller.aborted) return finish({ kind: 'cancelled' });

    const route = this.#routes.get(routeKey(bound.requestScope, bound.request.brainScope, bound.request.brain));
    const deadline = Math.min(bound.request.deadline, started + (route?.binding.limits.deadlineMs ?? 4_000));
    const lifetime = new AbortController();
    const signal = AbortSignal.any([caller, lifetime.signal]);
    const timer = setTimeout(() => lifetime.abort(), Math.max(0, deadline - this.now()));
    const checkTime = () => {
      if (this.now() >= deadline) lifetime.abort();
      signal.throwIfAborted();
    };
    const abortKind = () => caller.aborted ? 'cancelled' : 'timeout';
    let onAbort: (() => void) | undefined;
    const interrupted = new Promise<Completion>(resolve => {
      onAbort = () => resolve({ kind: abortKind() });
      signal.addEventListener('abort', onAbort, { once: true });
    });

    const run = async (): Promise<Completion> => {
      const initial = await bound.reauthorize(signal);
      checkTime();
      if (!initial || (route && route.binding.manifest.generation !== bound.generation)) return { kind: 'denied' };
      if (operation === 'propose') return { kind: 'unsupported' };
      if (!route) return { kind: 'unavailable' };
      const { adapter, binding, manifestDigest, routeDigest } = route;
      if (initial.registry && (initial.registry.datasetId !== binding.dataset.id
          || initial.registry.manifestDigest !== manifestDigest || binding.limits.attempts !== 1)) return { kind: 'denied' };
      const { manifest, limits } = binding;
      const activated = CapabilityManifestSchema.safeParse(adapter.activatedManifest);
      if (!activated.success || canonicalDigest(activated.data) !== manifestDigest) return { kind: 'unsupported' };
      if (!manifest.restrictedSearch || !manifest.principalCredential || !manifest.opaqueDatasetId || !manifest.provenance) {
        return { kind: 'unsupported' };
      }
      if (!bound.pinRoute(routeDigest)) return { kind: 'denied' };
      if (operation === 'capabilities') return { kind: 'ok', value: CapabilityManifestSchema.parse(manifest) };
      if (!manifest.operations.some(action => action === operation)) return { kind: 'unsupported' };
      if (!query || query.limit > route.maxResults || Buffer.byteLength(query.text) > limits.queryBytes) return { kind: 'invalid' };
      if (!manifest.retrievalOnlyModes.includes(query.mode)) return { kind: 'unsupported' };
      if (!this.collector.allowsCitationPurpose(bound.request.purpose)) return { kind: 'denied' };

      // Provider routes must recheck dataset permissions through search on every read.
      const cacheKey = operation === 'retrieve' && route.replayCache && !initial.registry ? canonicalDigest({
        routeDigest, query, path: initial.execution.path, purpose: bound.request.purpose,
        principal: initial.context.principal, scopeEpoch: initial.context.scopeEpoch,
      }) : undefined;

      const complete = async (candidates: readonly RetrievalCandidate[]): Promise<Completion> => {
        const discard = (kind: Failure): Completion => {
          route.observeUse?.({ outcome: 'discarded', candidates: candidates.length });
          return { kind };
        };
        const current = await bound.reauthorize(signal);
        checkTime();
        if (!current) return discard('denied');
        const registered = new Map(current.sources.map(source => [source.locatorDigest, source]));
        const verified: { locatorDigest: string; value: CitedHit | CitedMemory }[] = [];
        const reasons: Failure[] = [];
        for (const candidate of candidates) {
          checkTime();
          if ('kind' in candidate) {
            reasons.push('unverified');
            continue;
          }
          const result = await verifyCandidate(this.collector, current.context, current.execution.path,
            registered.get(candidate.locatorDigest), candidate, signal, this.now);
          checkTime();
          if (result.kind === 'ok') verified.push({ locatorDigest: candidate.locatorDigest, value: result.value });
          else reasons.push(result.kind);
        }
        // Reauthorize immediately before use: a revoke that landed after the provider answered discards the result.
        const final = await bound.reauthorize(signal);
        checkTime();
        if (!final) return discard('denied');
        for (let index = verified.length - 1; index >= 0; index--) {
          const hit = verified[index]?.value;
          if (hit && Date.parse(hit.freshUntil) <= this.now()) {
            verified.splice(index, 1);
            reasons.push('stale');
          }
        }
        if (!verified.length && reasons.length) {
          const outcome = reasons.every(reason => reason === reasons[0]) ? reasons[0] : 'unverified';
          return discard(outcome ?? 'unverified');
        }
        const value = operation === 'retrieve' ? rerankAuthorized(verified, route.observeRerank) : verified.map(hit => hit.value);
        route.observeUse?.({ outcome: 'used', candidates: verified.length });
        return { kind: 'ok', value, reasons };
      };

      for (let attempt = 0; attempt < limits.attempts; attempt++) {
        const search = initial.registry && {
          mode: query.mode, queryDigest: sha256(query.text),
          topK: query.limit, deadline,
        };
        const live = await bound.reauthorize(signal, search);
        checkTime();
        if (!live || (search && !live.ticket)) return { kind: 'denied' };
        const supplied = await this.credentials(live.context, BindingSchema.parse(binding), signal, live.ticket);
        const credential = CredentialSchema.safeParse(supplied).data;
        checkTime();
        const authorized = await bound.reauthorize(signal);
        checkTime();
        if (!authorized) return { kind: 'denied' };
        if (!credential || credential.principalId !== authorized.context.principal.subject.principalId) {
          return { kind: 'unavailable' };
        }
        // Keep the credential fingerprint private to the call registry across invocations.
        if (!bound.pinCredential(canonicalDigest(credential))) return { kind: 'denied' };
        if (!bound.spendRequest()) return { kind: 'denied' };

        const cached = cacheKey && this.#retrievalCache.read(cacheKey, this.now());
        if (cached) {
          usage = { status: 'known', units: 0 };
          return complete(cached);
        }

        let bytes: Uint8Array;
        const previousUsage = usage;
        usage = { status: 'unknown' };
        attempts++;
        const request: SearchRequest = Object.freeze({
          operation, query: Object.freeze(EvidenceQuerySchema.parse(query)), endpoint: binding.endpoint,
          datasetId: binding.dataset.id, credential: Object.freeze(CredentialSchema.parse(credential)),
          deadline, maxResponseBytes: limits.responseBytes,
        });
        if (search && !bindPrivateForward(supplied, request, bound.request.correlationId)) return { kind: 'denied' };
        this.#searchAuthorizations.set(request, { signal, manifestDigest, reauthorize: async () => {
          const current = await this.#inspect(call, operation)?.reauthorize(signal);
          checkTime();
          return current?.context.principal.subject.principalId === credential.principalId;
        } });
        try {
          bytes = await adapter.search(request, signal);
        } catch (error) {
          checkTime();
          if (error instanceof BrainIssuanceFailure && !retryable(error.kind)) return { kind: error.kind };
          if (attempt + 1 < limits.attempts && bound.hasRequest()) continue;
          return { kind: 'unavailable' };
        } finally {
          this.#searchAuthorizations.delete(request);
        }
        checkTime();
        if (!(bytes instanceof Uint8Array) || bytes.byteLength > limits.responseBytes) return { kind: 'invalid' };
        let raw: unknown;
        try {
          raw = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
        } catch {
          return { kind: 'invalid' };
        }
        const reply = (operation === 'recall' ? RecallReplySchema : RetrieveReplySchema).safeParse(raw);
        if (!reply.success) return { kind: 'invalid' };
        if (canonicalDigest(reply.data.manifest) !== manifestDigest) return { kind: 'unsupported' };
        const reported = reply.data.usage;
        if (attempts === 1) usage = reported;
        else if (previousUsage.status === 'known' && reported.status === 'known'
          && Number.isSafeInteger(previousUsage.units + reported.units)) {
          usage = { status: 'known', units: previousUsage.units + reported.units };
        }
        if (reply.data.kind !== 'ok') {
          if (retryable(reply.data.kind) && attempt + 1 < limits.attempts && bound.hasRequest()) continue;
          return { kind: reply.data.kind };
        }
        if (reply.data.candidates.length > query.limit) return { kind: 'invalid' };
        const result = await complete(reply.data.candidates);
        if (cacheKey && result.kind === 'ok' && reply.data.candidates.length > 0) {
          this.#retrievalCache.store(cacheKey, reply.data.candidates, this.now());
        }
        return result;
      }
      return { kind: 'unavailable' };
    };

    try {
      const result = await Promise.race([run(), interrupted]);
      checkTime();
      return finish(result);
    } catch (error) {
      return finish({ kind: signal.aborted ? abortKind() : error instanceof BrainIssuanceFailure ? error.kind : 'unavailable' });
    } finally {
      clearTimeout(timer);
      if (onAbort) signal.removeEventListener('abort', onAbort);
      lifetime.abort();
    }
  }
}
