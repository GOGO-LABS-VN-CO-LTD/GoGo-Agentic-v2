import { z } from 'zod';
import { Origin, ScopedEvidence } from '../context/collection.ts';
import { digest, id, revision, timestamp } from '../contracts/scope.ts';
import type { AuthorizedBrainCall } from './call.ts';

export const BRAIN_PORT_VERSION = 1;
export const OperationSchema = z.enum(['capabilities', 'retrieve', 'recall', 'propose']);
export const SearchOperationSchema = z.enum(['retrieve', 'recall']);
export const FailureSchema = z.enum([
  'unsupported', 'unavailable', 'denied', 'stale', 'unverified', 'invalid', 'timeout', 'cancelled', 'rate_limited',
]);
export const RetrySchema = z.enum(['never', 'bounded']);
export type Failure = z.infer<typeof FailureSchema>;
export type Operation = z.infer<typeof OperationSchema>;

export const CapabilityManifestSchema = z.strictObject({
  version: z.literal(BRAIN_PORT_VERSION), provider: id, adapterVersion: id, apiVersion: id, generation: revision,
  restrictedSearch: z.boolean(), principalCredential: z.boolean(), opaqueDatasetId: z.boolean(),
  provenance: z.boolean(), retrievalOnlyModes: z.array(id).max(32), operations: z.array(SearchOperationSchema).max(2),
});
export const EvidenceQuerySchema = z.strictObject({
  text: z.string().trim().min(1).max(8192), mode: id, limit: z.int().positive().max(64),
});
export const SpanSchema = z.strictObject({ start: revision, end: revision, digest })
  .refine(span => span.end > span.start);
export const CitedHitSchema = z.strictObject({
  evidence: ScopedEvidence, origin: Origin, span: SpanSchema, observedAt: timestamp, freshUntil: timestamp,
  provenanceDigest: digest, verification: z.literal('verified'), score: z.number().optional(),
  authority: z.literal('evidence_only'), claimEligible: z.boolean(),
});
export const CitedMemorySchema = CitedHitSchema.extend({
  memoryId: id, revision, expiresAt: timestamp, superseded: z.literal(false),
  authority: z.literal('memory_only'), claimEligible: z.literal(false),
});
export const UsageSchema = z.discriminatedUnion('status', [
  z.strictObject({ status: z.literal('known'), units: revision }),
  z.strictObject({ status: z.literal('unknown') }),
]);
export const CallReceiptSchema = z.strictObject({
  version: z.literal(BRAIN_PORT_VERSION), requestDigest: digest, operation: OperationSchema, generation: revision.nullable(),
  startedAt: timestamp, finishedAt: timestamp, outcome: z.union([z.literal('ok'), FailureSchema]),
  retry: RetrySchema, attempts: revision, usage: UsageSchema,
});
export type CapabilityManifest = z.infer<typeof CapabilityManifestSchema>;
export type EvidenceQuery = z.infer<typeof EvidenceQuerySchema>;
export type CitedHit = z.infer<typeof CitedHitSchema>;
export type CitedMemory = z.infer<typeof CitedMemorySchema>;
export type CallReceipt = z.infer<typeof CallReceiptSchema>;
export type Usage = z.infer<typeof UsageSchema>;
export type Result<T> =
  | { kind: 'ok'; value: T; degraded: boolean; omitted: number; reasons: Failure[]; receipt: CallReceipt }
  | { kind: Failure; retry: z.infer<typeof RetrySchema>; receipt: CallReceipt };

export interface BrainReadPort {
  capabilities(call: AuthorizedBrainCall, signal: AbortSignal): Promise<Result<CapabilityManifest>>;
  retrieve(call: AuthorizedBrainCall, query: EvidenceQuery, signal: AbortSignal): Promise<Result<CitedHit[]>>;
  recall?(call: AuthorizedBrainCall, query: EvidenceQuery, signal: AbortSignal): Promise<Result<CitedMemory[]>>;
  propose(call: AuthorizedBrainCall, signal: AbortSignal): Promise<Result<never>>;
}
