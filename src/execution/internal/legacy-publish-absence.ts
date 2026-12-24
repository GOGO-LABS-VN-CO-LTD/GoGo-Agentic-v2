import { createPublicKey, randomUUID, verify } from 'node:crypto';
import { closeSync, constants, fsyncSync, lstatSync, openSync, fstatSync, renameSync,
  readSync, rmSync, writeFileSync } from 'node:fs';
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

const maxProofBytes = 16_384;

export function readLegacyProofInput(fd: number) {
  const bytes = Buffer.alloc(maxProofBytes + 1);
  let size = 0;
  while (size < bytes.length) {
    const count = readSync(fd, bytes, size, bytes.length - size, null);
    if (!count) return bytes.subarray(0, size);
    size += count;
  }
  throw new Error('publish_absence_unproven');
}

function readProofFile(path: string, durable: boolean) {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = fstatSync(fd);
    // The effective UID is the identity used for filesystem access.
    if (!stat.isFile() || stat.uid !== process.geteuid?.() || (stat.mode & 0o7777) !== 0o600
        || stat.nlink !== 1 || stat.size > maxProofBytes) throw new Error('publish_absence_unproven');
    const bytes = readLegacyProofInput(fd);
    if (durable) fsyncSync(fd);
    return bytes;
  } finally { closeSync(fd); }
}

export function readLegacyProofBytes(path: string) {
  return readProofFile(path, false);
}

function syncProofDirectory(path: string) {
  const fd = openSync(path, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
  try { fsyncSync(fd); } finally { closeSync(fd); }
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

export function readPublisherLegacyObservation(ledger: string, observation: string, absence: string) {
  const proof = verifyLegacyProof(readLegacyProofBytes(proofPath(ledger, observation)));
  if (legacyObservation(absence, proof) !== observation) throw new Error('publish_absence_unproven');
  return proof;
}

export function readControlLegacyObservation(ledger: string, observation: string, absence: string) {
  const proof = readPublisherLegacyObservation(ledger, observation, absence);
  if (proof.snapshot.stateDigest !== capturePublishStateDigest(ledger)) throw new Error('publish_absence_unproven');
  return proof;
}

export function installLegacyObservation(ledger: string, observation: string, admittedProofDigest: string, bytes: Buffer) {
  const dir = dirname(ledger);
  const path = proofPath(ledger, observation);
  if (!capturePublishStateDigest(ledger) || bytes.length > maxProofBytes
      || verifyLegacyProof(bytes).proofDigest !== digest.parse(admittedProofDigest)) {
    throw new Error('publish_absence_unproven');
  }
  let fd: number | undefined;
  try { fd = openSync(path, 'wx', 0o600); }
  catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
  }
  if (fd !== undefined) {
    try {
      try {
        writeFileSync(fd, bytes);
        fsyncSync(fd);
      } finally { closeSync(fd); }
      if (!bytes.equals(readLegacyProofBytes(path))) throw new Error('publish_absence_unproven');
    } catch (error) {
      rmSync(path, { force: true });
      throw error;
    }
  } else if (!bytes.equals(readProofFile(path, true))) {
    throw new Error('publish_absence_unproven');
  }
  syncProofDirectory(dir);
  return { status: 'installed' as const, observation, proofDigest: admittedProofDigest };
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
  syncProofDirectory(dirname(ledger));
  assertLegacyState(ledger, stateDigest);
}
