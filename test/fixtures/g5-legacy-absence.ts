import { sign, type KeyObject } from 'node:crypto';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import type { G5ManifestSchema } from '../../src/entry/g5-attempt-contracts.ts';
import type { z } from 'zod';

export const legacyRelease = 'ff4a29b52622e20a7dbb7e8d9e02270abd495824';

export function legacyDeploymentReceipt(request: z.infer<typeof G5ManifestSchema>['request'], deployment: {
  environmentId: string; policyDigest: string;
}) {
  return { releaseSha: legacyRelease, environmentId: deployment.environmentId, policyDigest: deployment.policyDigest,
    attemptId: request.attemptId, requestDigest: canonicalDigest(request) };
}

export const legacyReceiptBytes = (receipt: ReturnType<typeof legacyDeploymentReceipt>) => Buffer.from(JSON.stringify(receipt) + '\n');

export function legacyAbsenceProof(manifest: z.infer<typeof G5ManifestSchema>, input: {
  environmentId: string; policyDigest: string; logicalRunId: string; checkpointDigest: string;
  generation: number; verifiedStopDigest: string; stateDigest: string; inventory: unknown; denial: unknown;
}, signer: { publicKey: KeyObject; privateKey: KeyObject }, overrides: Record<string, unknown> = {}) {
  const { request } = manifest;
  const deployment = legacyDeploymentReceipt(request, input);
  const snapshot = {
    stateDigest: input.stateDigest, inventoryDigest: canonicalDigest(input.inventory),
    manifestDigest: canonicalDigest(manifest), denialDigest: canonicalDigest(input.denial),
  };
  const claims = {
    kind: 'legacy_pre_publish_absence_v1', ...deployment, goalId: request.path.goalId,
    predecessorRequestId: request.claimRequestId, logicalRunId: input.logicalRunId,
    verifiedStopDigest: input.verifiedStopDigest, checkpointDigest: input.checkpointDigest,
    generation: input.generation, deploymentDigest: sha256(legacyReceiptBytes(deployment)), snapshotDigest: canonicalDigest(snapshot),
    ...overrides,
  };
  return { claims, deployment, snapshot, ownerSpki: signer.publicKey.export({ format: 'der', type: 'spki' }).toString('base64url'),
    signature: sign(null, Buffer.from(canonicalDigest(claims), 'ascii'), signer.privateKey).toString('base64url') };
}
