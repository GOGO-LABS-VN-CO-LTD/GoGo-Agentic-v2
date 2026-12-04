import { z } from 'zod';
import { verify, type KeyObject } from 'node:crypto';
import { canonicalDigest } from '../contracts/digests.ts';
import { ExecutionRequestSchema } from '../contracts/execution.ts';
import { GrantRefSchema } from '../contracts/expansion.ts';
import { digest, id, ProductSchema, SubjectSchema } from '../contracts/scope.ts';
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
export type G5WorkerProof = z.infer<typeof G5WorkerProofSchema>;

export const g5PilotEnvironment = 'g5-macmini-pilot';
export const workerProofMaxTtlMs = 10 * 60_000;

export const G5AttemptReviewSchema = z.strictObject({
  claims: G5WorkerProofSchema.shape.claims,
  request: ExecutionRequestSchema,
  attemptId: id, scope: ProductSchema, environmentId: z.literal(g5PilotEnvironment),
  isolationDigest: digest, policyDigest: digest,
});

export function verifyG5WorkerSignature(proof: G5WorkerProof, publicKey: KeyObject) {
  return publicKey.asymmetricKeyType === 'ed25519' && Date.parse(proof.claims.expiresAt) > Date.now()
    && verify(null, Buffer.from(canonicalDigest(proof.claims), 'ascii'), publicKey, Buffer.from(proof.signature, 'base64url'));
}
