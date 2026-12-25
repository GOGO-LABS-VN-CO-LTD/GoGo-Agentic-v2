import { z } from 'zod';
import { canonicalDigest, sha256 } from '../contracts/digests.ts';
export { EvidenceManifestSchema as Manifest } from '../contracts/domain.ts';
import { GrantRefSchema } from '../contracts/expansion.ts';
import type { GrantRef } from '../contracts/expansion.ts';
import { requireContext } from '../contracts/identity.ts';
import type { TenantContext } from '../contracts/identity.ts';
import type { PolicyEpoch } from '../contracts/policy.ts';
import { digest, EvidenceRefSchema, GoalPathSchema, id, OwnershipRootSchema, revision,
  sameGoal, sameScope, ScopeSchema, timestamp } from '../contracts/scope.ts';
import type { EvidenceRef, GoalPath } from '../contracts/scope.ts';
import { ingressRequest } from '../persistence/ingress-policy.ts';
import type { IngressPolicy } from '../persistence/ingress-policy.ts';
import { PolicyDenied } from '../persistence/policy.ts';
import { scopeKey, transactionIO, withTimeout } from '../persistence/postgres.ts';
import type { ConnectionBroker, Sql } from '../persistence/postgres.ts';

export const ScopedEvidence = z.strictObject({ scope: ScopeSchema, brain: id, ref: EvidenceRefSchema });
export type ScopedEvidence = z.infer<typeof ScopedEvidence>;
export const commitId = z.string().regex(/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/);
const repository = { repositoryId: id, installationId: id };
const location = { connectorId: id.optional(), locator: z.string().min(1).max(512).regex(/^[^\p{Cc}\p{Cf}]+$/u), sourceRevision: id };
const pull = { pullRequest: z.int().positive(), head: commitId, base: commitId };
export const Origin = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.enum(['source', 'architecture', 'acceptance', 'decision', 'input', 'contract']),
    ...location, repositoryId: id.optional(), installationId: id.optional() }),
  z.strictObject({ kind: z.literal('issue'), ...location, ...repository, issue: z.int().positive() }),
  z.strictObject({ kind: z.literal('file'), ...location, ...repository, sourceRevision: commitId }),
  z.strictObject({ kind: z.literal('pr'), ...location, ...repository, ...pull }),
  z.strictObject({ kind: z.literal('ci'), ...location, ...repository, ...pull, runId: id,
    runAttempt: z.int().positive(), runHead: commitId, runBase: commitId }),
]).refine(origin => ('repositoryId' in origin ? origin.repositoryId !== undefined : false)
  === ('installationId' in origin ? origin.installationId !== undefined : false));
export type Origin = z.infer<typeof Origin>;

const Lineage = z.strictObject({
  scope: ScopeSchema, brain: id, documentId: id, documentRevision: revision, documentAclRevision: revision,
  sourceId: id, sourceRevision: id, sourceAclRevision: revision, documentDigest: digest, sourceDigest: digest,
});
const Observation = z.strictObject({
  origin: Origin, collector: id, collectedAt: timestamp, freshUntil: timestamp,
  corpusRevision: id, brainAclRevision: digest, contentDigest: digest, lineage: z.array(Lineage).min(1).max(128),
});
export type SourceObservation = z.infer<typeof Observation>;
const Access = z.strictObject({ grant: GrantRefSchema, kind: z.enum(['brain', 'source', 'document', 'repository']), resourceId: id });
type Access = z.infer<typeof Access>;
const Binding = z.strictObject({
  path: GoalPathSchema, evidence: ScopedEvidence, origin: Origin, adapterId: id,
  read: Access.nullable(), export: Access.nullable(),
});
export type EvidenceBinding = z.infer<typeof Binding>;

type Stage = 'selection' | 'assembly' | 'export' | 'citation';
export type ReadRequest = { context: TenantContext; binding: EvidenceBinding; sql: Sql; signal: AbortSignal };
export interface EvidenceReader {
  observe(request: ReadRequest): Promise<SourceObservation>;
  read(request: ReadRequest): Promise<Uint8Array>;
}
type Registered = { binding: EvidenceBinding; reader: EvidenceReader;
  verifyBeforeCollection?: () => Promise<boolean>;
  bindAfterCollection?: (writer: Sql, refs: readonly ScopedEvidence[], manifest: ReturnType<typeof provenanceManifest>) => Promise<void> };
type AuthorizedEvidence = Registered & { item: ScopedEvidence; access: Access | null; epoch: PolicyEpoch; grant: GrantRef | null; consentGrant?: GrantRef };
type ExportConsent = (context: TenantContext, path: GoalPath, item: ScopedEvidence, signal: AbortSignal) => Promise<boolean>;
export type ResolveEvidence = (context: TenantContext, path: GoalPath, item: ScopedEvidence,
  signal: AbortSignal, sql: Sql, checkpoint?: EvidenceRef) => Promise<Registered | undefined>;
type ResolveArtifactResources = (context: TenantContext, item: ScopedEvidence, signal: AbortSignal, sql: Sql)
  => Promise<readonly { kind: 'source' | 'document'; resourceId: string }[]>;

type Code = 'evidence_denied' | 'policy_unavailable' | 'github_unavailable' | 'source_changed' | 'stale_evidence'
  | 'wrong_repository' | 'stale_ci' | 'artifact_digest_mismatch' | 'invalid_evidence_metadata' | 'missing_evidence';
const transient = new Set<Code>(['policy_unavailable', 'github_unavailable', 'source_changed']);
export class EvidenceFailure extends Error {
  constructor(readonly code: Code) { super(code); }
}
export type DenialReceipt = Readonly<{
  stage: Stage; code: Code; requestDigest: string; attempts: number; disposition: 'recovery' | 'reinvestigate' | 'abstain';
}>;
type Provenance = SourceObservation & { ref: ScopedEvidence['ref']; ownershipRoot: z.infer<typeof OwnershipRootSchema>; brain: string };
export type Collected = { ref: ScopedEvidence['ref']; provenance: Provenance; bytes: Uint8Array; consentGrant?: GrantRef };

// Only this allowlisted projection goes into diagnostics. Locators and bodies remain in the scoped readout.
export function provenanceManifest(items: readonly Collected[]) {
  return items.map(({ ref, provenance }) => ({
    ref, provenanceDigest: canonicalDigest(provenance), kind: provenance.origin.kind,
    collectedAt: provenance.collectedAt, freshUntil: provenance.freshUntil,
  }));
}

function matchesOrigin(expected: Origin, observed: Origin) {
  if ('repositoryId' in expected && (!('repositoryId' in observed) || expected.repositoryId !== observed.repositoryId
      || expected.installationId !== observed.installationId)) throw new EvidenceFailure('wrong_repository');
  if (observed.kind === 'ci' && (observed.runHead !== observed.head || observed.runBase !== observed.base
      || expected.kind !== 'ci' || expected.head !== observed.head || expected.base !== observed.base
      || expected.runId !== observed.runId || expected.runAttempt !== observed.runAttempt)) throw new EvidenceFailure('stale_ci');
  if (canonicalDigest(expected) !== canonicalDigest(observed)) throw new EvidenceFailure('source_changed');
}

function ownershipRoot(scope: ScopedEvidence['scope']) {
  return OwnershipRootSchema.parse(scope.kind === 'personal_domain' ? scope
    : { version: 1, kind: 'organization', organizationId: scope.organizationId });
}

const maxBytes = 128 * 1024;
const maxCacheEntries = 64;
const readoutMs = 4_000;

export class ContextCollector {
  #cache = new Map<string, Uint8Array>();

  constructor(private readonly broker: Pick<ConnectionBroker, 'run'>, private readonly purposes: { read: string; export: string },
    private readonly resolve: ResolveEvidence, private readonly receipt: (receipt: DenialReceipt) => void,
    private readonly policy: IngressPolicy, private readonly consent?: ExportConsent | 'live-brain-export-grant', private readonly now = Date.now,
    private readonly resolveArtifactResources?: ResolveArtifactResources,
    private readonly bindingTransaction?: (sql: Sql, path: GoalPath, signal: AbortSignal,
      bind: (writer: Sql) => Promise<void>) => Promise<void>) {}

  allowsCitationPurpose(purpose: string): boolean {
    return this.purposes.read === purpose;
  }

  async use<T>(context: TenantContext, target: GoalPath, items: readonly ScopedEvidence[], stage: Stage, caller: AbortSignal,
    consume: (items: readonly Collected[], signal: AbortSignal, sql?: Sql) => T | Promise<T>,
    checkpoint?: EvidenceRef): Promise<T> {
    const path = GoalPathSchema.parse({ scope: target.scope, goalId: target.goalId });
    requireContext(context, path.scope, context.scopeEpoch);
    const refs = z.array(ScopedEvidence).max(64).parse(items);
    const requestDigest = canonicalDigest({ path, refs, subject: context.principal.subject });
    const action = stage === 'export' ? 'export' : 'read';
    caller.throwIfAborted();
    if (!refs.length) {
      if (action === 'read') return consume([], caller);
      this.receipt({ stage, code: 'evidence_denied', requestDigest, attempts: 1, disposition: 'abstain' });
      throw new EvidenceFailure('evidence_denied');
    }
    for (let attempt = 1; ; attempt++) {
      caller.throwIfAborted();
      let consuming = false;
      const lifetime = new AbortController();
      try {
        return await withTimeout(deadline => this.broker.run(context, { action, purpose: this.purposes[action] }, async sql => {
          void sql.failure?.catch((error: unknown) => lifetime.abort(error));
          const signal = AbortSignal.any([deadline, lifetime.signal, caller]);
          signal.throwIfAborted();
          const authorized: AuthorizedEvidence[] = [];
          for (const item of refs) authorized.push(await this.#authorizeEvidence(sql, context, path, item, action, signal, checkpoint));
          if ((await sql.query('SELECT v2.binding($1) AS allowed', [action])).rows[0]?.allowed !== true) {
            throw new EvidenceFailure('evidence_denied');
          }
          const collected = [];
          for (const entry of authorized) collected.push(await this.#collect(context, entry, action, sql, signal));
          for (const { resourceScope, access } of collected) await this.#checkGrant(sql, resourceScope, access);
          signal.throwIfAborted();
          if (collected.some(({ value }) => Date.parse(value.provenance.freshUntil) <= this.now())) {
            throw new EvidenceFailure('stale_evidence');
          }
          const values = collected.map(({ value }) => value);
          const pending = authorized.flatMap(entry => entry.bindAfterCollection ? [entry.bindAfterCollection] : []);
          if (pending.length) {
            if (!this.bindingTransaction) throw new EvidenceFailure('invalid_evidence_metadata');
            const manifest = provenanceManifest(values);
            await this.bindingTransaction(sql, path, signal, async writer => {
              for (const entry of authorized) await this.#checkGrant(sql, scopeKey(entry.item.scope), entry.access);
              for (const bind of pending) await bind(writer, refs, manifest);
              signal.throwIfAborted();
            });
          }
          signal.throwIfAborted();
          consuming = true;
          return consume(values, signal, sql);
        }), readoutMs, 'evidence_readout_timeout');
      } catch (error) {
        caller.throwIfAborted();
        const failure = error instanceof EvidenceFailure ? error
          : new EvidenceFailure(error instanceof PolicyDenied ? 'evidence_denied' : 'policy_unavailable');
        if (!consuming && transient.has(failure.code) && attempt < 2) continue;
        this.receipt({ stage, code: failure.code, requestDigest, attempts: attempt,
          disposition: failure.code === 'source_changed' || failure.code === 'stale_evidence' || failure.code === 'stale_ci' ? 'reinvestigate'
            : transient.has(failure.code) ? 'recovery' : 'abstain' });
        throw consuming ? error : failure;
      } finally {
        lifetime.abort();
      }
    }
  }

  async #grantAllowed(sql: Sql, resourceScope: string, access: Access) {
    return (await sql.query('SELECT v2.evidence_grant($1,$2,$3,$4,$5,$6) AS allowed',
      [resourceScope, access.grant.grantId, access.grant.revision, access.grant.revokeEpoch,
        access.kind, access.resourceId])).rows[0]?.allowed === true;
  }

  async #checkGrant(sql: Sql, resourceScope: string, access: Access | null) {
    if (access && !await this.#grantAllowed(sql, resourceScope, access)) throw new EvidenceFailure('evidence_denied');
  }

  async #authorizeEvidence(sql: Sql, context: TenantContext, path: GoalPath, item: ScopedEvidence, action: 'read' | 'export',
    signal: AbortSignal, checkpoint?: EvidenceRef) {
    // Product reasoning has no Personal export route.
    const allowedScope = item.scope.kind !== 'personal_domain' && (!('productId' in item.scope) || sameScope(item.scope, path.scope));
    const operation = action === 'read' ? 'evidence.read' : 'evidence.export';
    signal.throwIfAborted();
    let registered = allowedScope && !this.resolveArtifactResources ? await this.resolve(context, path, item, signal, sql) : undefined;
    let binding = Binding.safeParse(registered?.binding).data;
    let access = binding?.[action];
    const resource = access && access.kind !== 'repository'
      ? { scope: item.scope, kind: access.kind, resourceId: access.resourceId }
      : { scope: item.scope, kind: 'brain' as const, resourceId: item.brain };
    const lookup = (target: typeof resource, fields: { correlationId?: string } = {}) => ingressRequest(this.policy, context,
      operation, target, this.purposes[action], fields, access?.kind === 'repository' ? undefined : access?.grant);
    let request = await lookup(resource);
    if (allowedScope && this.resolveArtifactResources && !sameScope(item.scope, path.scope)
        && (!request.grant || !await this.#grantAllowed(sql, scopeKey(item.scope),
          { grant: request.grant, kind: resource.kind, resourceId: resource.resourceId }))) {
      for (const target of await this.resolveArtifactResources(context, item, signal, sql)) {
        signal.throwIfAborted();
        const candidate = await lookup({ scope: item.scope, ...target }, { correlationId: request.correlationId });
        if (!candidate.grant || !await this.#grantAllowed(sql, scopeKey(item.scope), { ...target, grant: candidate.grant })) continue;
        request = candidate;
        break;
      }
    }
    const consent = this.consent;
    const consentGrant = action === 'export' && consent === 'live-brain-export-grant' && this.purposes.export === 'verify'
      && request.resource.kind === 'brain' && request.resource.resourceId === item.brain ? request.grant : undefined;
    const decision = await this.policy.gate.authorizeIn(sql, context, request, { kind: 'read' }, {
      recheck: async () => allowedScope && (action === 'read' || (consent === 'live-brain-export-grant'
        ? !!consentGrant && await this.#grantAllowed(sql, scopeKey(item.scope), { kind: 'brain', resourceId: item.brain, grant: consentGrant })
        : await transactionIO(async () => await consent?.(context, path, item, signal) === true))),
    });
    if (!allowedScope) throw new EvidenceFailure('evidence_denied');
    if (this.resolveArtifactResources) {
      if (!sameScope(item.scope, path.scope)) {
        const { kind, resourceId } = request.resource;
        if (!request.grant || (kind !== 'brain' && kind !== 'source' && kind !== 'document')) throw new EvidenceFailure('evidence_denied');
        access = { grant: request.grant, kind, resourceId };
        await this.#checkGrant(sql, scopeKey(item.scope), access);
      }
      registered = await this.resolve(context, path, item, signal, sql, checkpoint);
      binding = Binding.safeParse(registered?.binding).data;
    }
    if (!registered) throw new EvidenceFailure('missing_evidence');
    if (!binding) throw new EvidenceFailure('invalid_evidence_metadata');
    if (!decision.epoch) throw new EvidenceFailure('policy_unavailable');
    if (!sameGoal(binding.path, path) || canonicalDigest(binding.evidence) !== canonicalDigest(item)) {
      throw new EvidenceFailure('evidence_denied');
    }
    if (!access && !sameScope(item.scope, path.scope)) throw new EvidenceFailure('evidence_denied');
    if (binding.origin.connectorId) {
      // A connector read grant cannot authorize an export transaction.
      if (action !== 'read') throw new EvidenceFailure('evidence_denied');
      const connector = await ingressRequest(this.policy, context, 'connector.read',
        { scope: item.scope, kind: 'tool', resourceId: binding.origin.connectorId }, this.purposes.read);
      await this.policy.gate.authorizeIn(sql, context, connector, { kind: 'read' });
    }
    if (registered.verifyBeforeCollection && !await registered.verifyBeforeCollection()) {
      throw new EvidenceFailure('missing_evidence');
    }
    return { ...registered, item, binding, access: access ?? null, epoch: decision.epoch, ...(consentGrant && { consentGrant }), grant: request.grant ?? null };
  }

  async #collect(context: TenantContext, entry: AuthorizedEvidence,
    action: 'read' | 'export', sql: Sql, signal: AbortSignal): Promise<{ value: Collected; access: Access | null; resourceScope: string }> {
    const { item, binding, access, reader, epoch, grant } = entry;
    const resourceScope = scopeKey(item.scope);
    await this.#checkGrant(sql, resourceScope, access);

    const request = { context, binding, sql, signal };
    const observe = async () => {
      signal.throwIfAborted();
      const parsed = Observation.safeParse(await reader.observe(request));
      if (!parsed.success) throw new EvidenceFailure('invalid_evidence_metadata');
      const value = parsed.data;
      if (Date.parse(value.collectedAt) > this.now() || Date.parse(value.freshUntil) <= this.now()) {
        throw new EvidenceFailure('stale_evidence');
      }
      if (!value.lineage.some(line => sameScope(line.scope, item.scope) && line.brain === item.brain
        && line.sourceRevision === value.origin.sourceRevision)
          || value.lineage.some(line => line.scope.kind === 'personal_domain')) throw new EvidenceFailure('evidence_denied');
      if (access && !(access.kind === 'repository' ? 'repositoryId' in value.origin && access.resourceId === value.origin.repositoryId
        : value.lineage.some(line => sameScope(line.scope, item.scope)
          && access.resourceId === (access.kind === 'brain' ? line.brain : access.kind === 'source' ? line.sourceId : line.documentId)))) {
        throw new EvidenceFailure('evidence_denied');
      }
      return value;
    };
    const before = await observe();
    matchesOrigin(binding.origin, before.origin);
    if (before.contentDigest !== item.ref.digest) throw new EvidenceFailure('artifact_digest_mismatch');
    const key = canonicalDigest({ subject: context.principal.subject, scope: context.principal.scope,
      epoch, grant, session: context.sessionId, root: ownershipRoot(item.scope), action, purpose: this.purposes[action], access, binding, before });
    const cached = this.#cache.get(key);
    const bytes = cached ?? Buffer.from(await reader.read(request));
    if (canonicalDigest(before) !== canonicalDigest(await observe())) throw new EvidenceFailure('source_changed');
    if (bytes.byteLength > maxBytes || sha256(bytes) !== item.ref.digest) throw new EvidenceFailure('artifact_digest_mismatch');
    signal.throwIfAborted();
    if (!cached) {
      if (this.#cache.size >= maxCacheEntries) {
        const oldest = this.#cache.keys().next();
        if (!oldest.done) this.#cache.delete(oldest.value);
      }
      this.#cache.set(key, bytes);
    }
    return {
      resourceScope, access,
      value: { ref: item.ref, ...(entry.consentGrant && { consentGrant: entry.consentGrant }),
        provenance: { ...before, ref: item.ref, ownershipRoot: ownershipRoot(item.scope), brain: item.brain },
        bytes: Buffer.from(bytes) },
    };
  }
}

export function registeredEvidence(entries: readonly Registered[]): ResolveEvidence {
  const bindings = new Map<string, Registered>();
  for (const entry of entries) {
    const binding = Binding.parse(entry.binding);
    const key = canonicalDigest({ path: binding.path, item: binding.evidence });
    if (bindings.has(key)) throw new EvidenceFailure('invalid_evidence_metadata');
    bindings.set(key, { binding, reader: entry.reader });
  }
  return (_context, path, item) => Promise.resolve(bindings.get(canonicalDigest({ path, item })));
}
