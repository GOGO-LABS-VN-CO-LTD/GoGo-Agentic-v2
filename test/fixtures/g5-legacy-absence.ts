import { sign, type KeyObject } from 'node:crypto';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import type { G5ManifestSchema } from '../../src/entry/g5-attempt-contracts.ts';
import type { z } from 'zod';

export const legacyRelease = 'ff4a29b52622e20a7dbb7e8d9e02270abd495824';

export function legacyAbsenceProof(manifest: z.infer<typeof G5ManifestSchema>, input: {
  environmentId: string; policyDigest: string; logicalRunId: string; checkpointDigest: string;
  generation: number; verifiedStopDigest: string; stateDigest: string; inventory: unknown; denial: unknown;
}, signer: { publicKey: KeyObject; privateKey: KeyObject }, overrides: Record<string, unknown> = {}) {
  const { request } = manifest;
  const deployment = {
    releaseSha: legacyRelease, environmentId: input.environmentId, policyDigest: input.policyDigest,
    attemptId: request.attemptId, requestDigest: canonicalDigest(request),
  };
  const snapshot = {
    stateDigest: input.stateDigest, inventoryDigest: canonicalDigest(input.inventory),
    manifestDigest: canonicalDigest(manifest), denialDigest: canonicalDigest(input.denial),
  };
  const claims = {
    kind: 'legacy_pre_publish_absence_v1', ...deployment, goalId: request.path.goalId,
    predecessorRequestId: request.claimRequestId, logicalRunId: input.logicalRunId,
    verifiedStopDigest: input.verifiedStopDigest, checkpointDigest: input.checkpointDigest,
    generation: input.generation, deploymentDigest: canonicalDigest(deployment), snapshotDigest: canonicalDigest(snapshot),
    ...overrides,
  };
  return { claims, deployment, snapshot, ownerSpki: signer.publicKey.export({ format: 'der', type: 'spki' }).toString('base64url'),
    signature: sign(null, Buffer.from(canonicalDigest(claims), 'ascii'), signer.privateKey).toString('base64url') };
}
