import { createPublicKey, randomUUID, verify } from 'node:crypto';
import { closeSync, constants, fsyncSync, lstatSync, openSync, readFileSync, fstatSync, renameSync,
  rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { z } from 'zod';
import { canonicalDigest, sha256 } from '../../contracts/digests.ts';
import { digest, id, revision } from '../../contracts/scope.ts';
import { g5OwnerSpkiDigest } from '../../persistence/g5-owner-key.ts';
import { capturePublishStateDigest } from './publish-ledger-lifecycle.ts';

// This is the historical release admitted by this recovery contract.
const deploymentReceipt = z.strictObject({
  releaseSha: z.literal('ff4a29b52622e20a7dbb7e8d9e02270abd495824'),
  environmentId: id, policyDigest: digest, attemptId: digest, requestDigest: digest,
});
const snapshot = z.strictObject({
  stateDigest: digest, inventoryDigest: digest, manifestDigest: digest, denialDigest: digest,
});
const claims = deploymentReceipt.extend({
  kind: z.literal('legacy_pre_publish_absence_v1'), goalId: id, logicalRunId: id,
  predecessorRequestId: id, verifiedStopDigest: digest, checkpointDigest: digest, generation: revision,
  deploymentDigest: digest, snapshotDigest: digest,
});
const signedProof = z.strictObject({
  claims, deployment: deploymentReceipt, snapshot,
  ownerSpki: z.string().regex(/^[A-Za-z0-9_-]{59}$/u),
  signature: z.string().regex(/^[A-Za-z0-9_-]{86}$/u),
});

export function readLegacyProofBytes(path: string) {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.uid !== process.getuid?.() || (stat.mode & 0o7777) !== 0o600
        || stat.nlink !== 1 || stat.size > 16_384) throw new Error('publish_absence_unproven');
    return readFileSync(fd);
  } finally { closeSync(fd); }
}

export function verifyLegacyProof(bytes: Buffer) {
  const proof = signedProof.parse(JSON.parse(bytes.toString('utf8')));
  const { releaseSha, environmentId, policyDigest, attemptId, requestDigest } = proof.claims;
  const key = createPublicKey({ key: Buffer.from(proof.ownerSpki, 'base64url'), format: 'der', type: 'spki' });
  const keyDigest = g5OwnerSpkiDigest(key);
  if (canonicalDigest(proof.deployment) !== canonicalDigest({ releaseSha, environmentId, policyDigest, attemptId, requestDigest })
      || proof.claims.snapshotDigest !== canonicalDigest(proof.snapshot)
      || !verify(null, Buffer.from(canonicalDigest(proof.claims), 'ascii'), key, Buffer.from(proof.signature, 'base64url'))) {
    throw new Error('publish_absence_unproven');
  }
  return { ...proof, keyDigest, proofDigest: sha256(bytes) };
}

export function assertLegacyDeploymentReceipt(path: string, pinnedDigest: string, proof: ReturnType<typeof verifyLegacyProof>) {
  const bytes = readLegacyProofBytes(path);
  if (sha256(bytes) !== pinnedDigest || proof.claims.deploymentDigest !== pinnedDigest
      || canonicalDigest(deploymentReceipt.parse(JSON.parse(bytes.toString('utf8')))) !== canonicalDigest(proof.deployment)) {
    throw new Error('publish_absence_unproven');
  }
}

export function assertLegacyState(ledger: string, stateDigest: string) {
  const state = dirname(ledger);
  if (ledger !== join(state, 'publish.sqlite') || capturePublishStateDigest(ledger) !== stateDigest) {
    throw new Error('publish_absence_unproven');
  }
  for (const name of ['.publish-ledger.json', '.publish-ledger.lock', 'publish.sqlite',
    'publish.sqlite-journal', 'publish.sqlite-wal', 'publish.sqlite-shm']) {
    if (lstatSync(join(state, name), { throwIfNoEntry: false })) throw new Error('publish_absence_unproven');
  }
}

export function legacyObservation(prePublishAbsenceDigest: string, proof: ReturnType<typeof verifyLegacyProof>) {
  return canonicalDigest({ kind: 'legacy_pre_publish_absence_v1', prePublishAbsenceDigest,
    proofDigest: proof.proofDigest, deploymentDigest: proof.claims.deploymentDigest });
}

function proofPath(ledger: string, observation: string) {
  return join(dirname(ledger), '.legacy-publish-absence-' + digest.parse(observation) + '.json');
}

export function readLegacyObservation(ledger: string, observation: string, absence: string) {
  const state = capturePublishStateDigest(ledger);
  if (!state) throw new Error('publish_absence_unproven');
  const proof = verifyLegacyProof(readLegacyProofBytes(proofPath(ledger, observation)));
  if (proof.snapshot.stateDigest !== state || legacyObservation(absence, proof) !== observation) {
    throw new Error('publish_absence_unproven');
  }
  return proof;
}

// The caller holds the Goal lock. The file and directory are durable before PostgreSQL can reference it.
export function persistLegacyObservation(ledger: string, observation: string, stateDigest: string, bytes: Buffer) {
  assertLegacyState(ledger, stateDigest);
  const path = proofPath(ledger, observation);
  if (lstatSync(path, { throwIfNoEntry: false })) {
    if (!bytes.equals(readLegacyProofBytes(path))) throw new Error('publish_absence_unproven');
  } else {
    const temporary = join(dirname(path), '.legacy-publish-absence-tmp-' + randomUUID());
    const fd = openSync(temporary, 'wx', 0o600);
    try {
      try {
        writeFileSync(fd, bytes);
        fsyncSync(fd);
      } finally { closeSync(fd); }
      assertLegacyState(ledger, stateDigest);
      renameSync(temporary, path);
    } finally { rmSync(temporary, { force: true }); }
  }
  const dir = openSync(dirname(ledger), constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
  try { fsyncSync(dir); } finally { closeSync(dir); }
  assertLegacyState(ledger, stateDigest);
}
