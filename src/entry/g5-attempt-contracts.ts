import { z } from 'zod';
import { ExecutionRequestSchema } from '../contracts/execution.ts';
import { GrantRefSchema } from '../contracts/expansion.ts';
import { digest, id, SubjectSchema } from '../contracts/scope.ts';
import { WorkspaceManifestEntrySchema } from '../execution/adapter.ts';

export const G5ManifestSchema = z.strictObject({
  request: ExecutionRequestSchema, workspace: WorkspaceManifestEntrySchema, subject: SubjectSchema,
  agentId: id, agentGrant: GrantRefSchema, queueId: id, approvalGrantPolicyVersion: id,
  prompt: z.string().min(1), timeoutMs: z.int().min(1_000).max(3_600_000),
});
export type G5Manifest = z.infer<typeof G5ManifestSchema>;

export const G5WorkerProofSchema = z.strictObject({
  claims: z.strictObject({ channel: z.literal('worker'), externalId: z.string().min(1).max(512), sessionId: id,
    subject: SubjectSchema, requestDigest: digest, expiresAt: z.iso.datetime() }),
  signature: z.string().regex(/^[A-Za-z0-9_-]{86}$/u),
});
export type G5WorkerClaims = z.infer<typeof G5WorkerProofSchema>['claims'];
