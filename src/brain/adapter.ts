import { z } from 'zod';
import { digest, id, ProductSchema, ScopeSchema } from '../contracts/scope.ts';
import type { TenantContext } from '../contracts/identity.ts';
import type { BrainReadTicket } from './issuance.ts';
import { MemoryKey } from './call.ts';
import { CapabilityManifestSchema, FailureSchema, SearchOperationSchema, SpanSchema, UsageSchema } from './port.ts';
import type { CapabilityManifest, EvidenceQuery } from './port.ts';

export const CandidateSchema = z.strictObject({
  locatorDigest: digest, sourceRevision: id, span: SpanSchema, score: z.number().optional(),
});
const UnverifiedCandidateSchema = z.strictObject({ kind: z.literal('unverified') });
const envelope = { manifest: CapabilityManifestSchema, usage: UsageSchema };
const failure = z.strictObject({ ...envelope, kind: FailureSchema });
export const RetrieveReplySchema = z.union([failure, z.strictObject({
  ...envelope, kind: z.literal('ok'), complete: z.literal(true), candidates: z.array(z.union([CandidateSchema, UnverifiedCandidateSchema])).max(64),
})]);
export const RecallReplySchema = z.union([failure, z.strictObject({
  ...envelope, kind: z.literal('ok'), complete: z.literal(true), candidates: z.array(z.union([CandidateSchema.extend({ memory: MemoryKey }), UnverifiedCandidateSchema])).max(64),
})]);
export type Candidate = z.infer<typeof CandidateSchema>;

export const BindingSchema = z.strictObject({
  callerScope: ProductSchema, brainScope: ScopeSchema, brain: id, manifest: CapabilityManifestSchema,
  endpoint: z.url({ protocol: /^https?$/ }).refine(value => {
    const url = new URL(value);
    return !url.username && !url.password && !url.search && !url.hash;
  }),
  dataset: z.strictObject({ kind: z.literal('opaque_id'), id: id.refine(value => !/^(default|\*)$/i.test(value)) }),
  limits: z.strictObject({
    deadlineMs: z.int().min(1).max(120_000), attempts: z.int().min(1).max(4),
    queryBytes: z.int().min(1).max(32_768), responseBytes: z.int().min(1).max(1_048_576),
  }),
});
export type Binding = z.infer<typeof BindingSchema>;

export const CredentialSchema = z.strictObject({
  kind: z.literal('principal'), principalId: id, secret: z.string().min(1).max(16_384).refine(value => value.trim() !== ''),
});
export type Credential = z.infer<typeof CredentialSchema>;
export type CredentialProvider = (context: TenantContext, binding: Binding, signal: AbortSignal, ticket?: BrainReadTicket) => Promise<unknown>;
export interface BrainAdapter {
  readonly activatedManifest: CapabilityManifest;
  // Activation supplies verified capabilities for this route. Transport must enforce
  // maxResponseBytes while reading and use only the supplied endpoint, dataset ID and credential.
  search(request: {
    operation: z.infer<typeof SearchOperationSchema>; query: EvidenceQuery; endpoint: string; datasetId: string;
    credential: Credential; deadline: number; maxResponseBytes: number;
  }, signal: AbortSignal): Promise<Uint8Array>;
}
