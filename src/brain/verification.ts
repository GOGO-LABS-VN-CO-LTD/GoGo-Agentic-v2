import { z } from 'zod';
import { EvidenceFailure } from '../context/collection.ts';
import type { ContextCollector } from '../context/collection.ts';
import { canonicalDigest, sha256 } from '../contracts/digests.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { sameScope } from '../contracts/scope.ts';
import type { GoalPath } from '../contracts/scope.ts';
import { readMemoryVersion } from '../persistence/memory.ts';
import type { Candidate } from './adapter.ts';
import type { MemoryKey, RegisteredSource } from './call.ts';
import { CitedHitSchema, CitedMemorySchema } from './port.ts';
import type { CitedHit, CitedMemory, Failure } from './port.ts';

type MemoryCandidate = Candidate & { memory: z.infer<typeof MemoryKey> };
type Verified<T> = { kind: 'ok'; value: T } | { kind: Failure };

function evidenceFailure(error: unknown): Failure {
  if (!(error instanceof EvidenceFailure)) return 'unavailable';
  switch (error.code) {
    case 'stale_evidence': case 'stale_ci': case 'source_changed': return 'stale';
    case 'evidence_denied': return 'denied';
    case 'policy_unavailable': case 'github_unavailable': return 'unavailable';
    default: return 'unverified';
  }
}

export function verifyCandidate(collector: ContextCollector, context: TenantContext, path: GoalPath, source: RegisteredSource | undefined,
  candidate: MemoryCandidate, signal: AbortSignal, now: () => number): Promise<Verified<CitedMemory>>;
export function verifyCandidate(collector: ContextCollector, context: TenantContext, path: GoalPath, source: RegisteredSource | undefined,
  candidate: Candidate, signal: AbortSignal, now: () => number): Promise<Verified<CitedHit>>;
export async function verifyCandidate(collector: ContextCollector, context: TenantContext, path: GoalPath, source: RegisteredSource | undefined,
  candidate: Candidate | MemoryCandidate, signal: AbortSignal, now: () => number): Promise<Verified<CitedHit | CitedMemory>> {
  if (!source) return { kind: 'unverified' };
  const memory = 'memory' in candidate ? candidate.memory : undefined;
  if (!memory && source.memoryHead) return { kind: 'unverified' };
  if (memory && (source.memoryHead?.memoryId !== memory.memoryId || source.memoryHead.revision !== memory.revision)) {
    return { kind: source.memoryHead?.memoryId === memory.memoryId ? 'stale' : 'unverified' };
  }
  try {
    return await collector.use(context, path, [source.evidence], 'citation', signal, async ([item], readSignal, sql) => {
      if (!item) return { kind: 'unverified' };
      const { provenance, bytes } = item;
      if (provenance.lineage.some(({ scope }) => scope.kind === 'personal_domain'
          || scope.organizationId !== path.scope.organizationId
          || ('workspaceId' in scope && !sameScope(scope, path.scope)))) return { kind: 'denied' };
      const { span } = candidate;
      const provenanceDigest = canonicalDigest(provenance);
      if (provenance.origin.sourceRevision !== candidate.sourceRevision || provenanceDigest !== source.provenanceDigest) {
        return { kind: 'stale' };
      }
      // Never accept provider content. Offsets are byte offsets in the protected artifact.
      if (span.end > bytes.byteLength || sha256(bytes.subarray(span.start, span.end)) !== span.digest) {
        return { kind: 'unverified' };
      }
      const citation = {
        evidence: source.evidence, origin: provenance.origin, span, observedAt: provenance.collectedAt,
        freshUntil: provenance.freshUntil, provenanceDigest, verification: 'verified',
        ...(candidate.score === undefined ? {} : { score: candidate.score }),
      };
      if (!memory) return { kind: 'ok', value: CitedHitSchema.parse({ ...citation, authority: 'evidence_only', claimEligible: source.use === 'factual_evidence' }) };

      readSignal.throwIfAborted();
      if (!sql) return { kind: 'unavailable' };
      const resolved = await readMemoryVersion(sql, source.evidence.scope, source.evidence.brain, memory);
      readSignal.throwIfAborted();
      if (!resolved) return { kind: 'denied' };
      const { body, watermark, superseded } = resolved;
      if (body.tombstone || body.denyWatermark > watermark) return { kind: 'denied' };
      if (superseded || Date.parse(body.freshUntil) <= now() || Date.parse(body.expiresAt) <= now()) return { kind: 'stale' };
      if (body.memoryId !== memory.memoryId || body.revision !== memory.revision || body.verification.status !== 'verified'
          || canonicalDigest(body.contentRef) !== canonicalDigest(item.ref)
          || !provenance.lineage.some(line => sameScope(line.scope, body.document.scope)
            && line.brain === body.document.brainId && line.documentId === body.document.documentId
            && line.documentDigest === body.document.digest && line.sourceId === body.document.source.sourceId
            && line.sourceRevision === body.document.source.sourceRevision
            && line.sourceDigest === body.document.source.digest)) return { kind: 'unverified' };
      return { kind: 'ok', value: CitedMemorySchema.parse({
        ...citation, ...memory, expiresAt: body.expiresAt, superseded: false, authority: 'memory_only', claimEligible: false,
        freshUntil: Date.parse(body.freshUntil) < Date.parse(citation.freshUntil) ? body.freshUntil : citation.freshUntil,
      }) };
    });
  } catch (error) {
    signal.throwIfAborted();
    return { kind: error instanceof z.ZodError ? 'invalid' : evidenceFailure(error) };
  }
}
