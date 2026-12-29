import { X509Certificate } from 'node:crypto';
import { chmodSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { sha256 } from '../../src/contracts/digests.ts';
import { audience, imageDigest, routePin, workerUri, writeBrainMaterial } from '../brain/reasoning-worker-brain-fixture.ts';
import { writeClaimedIpcPins } from './attester-pin.ts';

// I6d 5b-1: the reasoning process's commission (tgp1b-i6d5b-shape.md §2) under its own custody root, apart from the
// control root: references only (`reasoningCommission`) and, for the tests that read custody, the files themselves
// (`writeReasoningCustody`: service-owned 0600 files in 0700 directories, real certificates, a loopback DSN).
export const reasoningWorker = Object.freeze({ actorId: 'worker', principalId: 'worker' });
export const brainBrokerUri = 'urn:gogo:brain-broker';
export const brainIngressUri = 'urn:gogo:brain-ingress';

// One route pin per test process, so two commissions built in one test compare equal.
const routes = Object.freeze({ pins: [routePin()], imageDigest, audience });

export function reasoningCommission(root: string, runtimeRoot: string) {
  const secrets = join(root, 'secrets');
  const brain = join(root, 'brain');
  const files = { caFile: join(brain, 'ca.crt'), certFile: join(brain, 'worker.crt'), keyFile: join(brain, 'worker.key'), clientUri: workerUri };
  return {
    claimedIpc: writeClaimedIpcPins(root),
    reasoning: {
      custodyRoot: root,
      worker: { ...reasoningWorker, credentialFile: join(secrets, 'worker.credential') },
      appDsnFile: join(secrets, 'app.dsn'),
      journal: { directory: join(root, 'journal'), witness: join(root, 'witness.json'), keyFile: join(secrets, 'journal.key') },
      brain: {
        // The fingerprint is filled in by `writeReasoningCustody`; a reference-only commission pins a placeholder.
        broker: { ...files, caFingerprint: 'a'.repeat(64), peerUri: brainBrokerUri, socket: join(root, 'broker.sock') },
        ingress: { ...files, caFingerprint: 'a'.repeat(64), peerUri: brainIngressUri, socket: join(root, 'ingress.sock') },
        routes,
      },
      // One key per capability (store seal+open, Goal artifacts seal, observation seal, snapshot open), base64 of 32 bytes.
      artifactKeys: {
        store: { keyId: 'reasoning-store-v1', file: join(secrets, 'store.key'), encoding: 'base64' as const },
        goalArtifacts: { keyId: 'goal-artifacts-v1', file: join(secrets, 'goal-artifacts.key'), encoding: 'base64' as const },
        observation: { keyId: 'claimed-observation-v1', file: join(secrets, 'observation.key'), encoding: 'base64' as const },
        snapshot: { keyId: 'claimed-snapshot-v1', file: join(secrets, 'snapshot.key'), encoding: 'base64' as const },
      },
      runtime: { root: runtimeRoot, window: 'window-1' },
      launcher: { slots: 2 },
    },
  };
}

type Commission = ReturnType<typeof reasoningCommission>;

// A key file as commissioned: one line, the base64 of 32 bytes (derived from the key ID, so tests can recompute it).
export const artifactKeyBytes = (keyId: string) => Buffer.from(sha256(keyId), 'hex');
export const artifactKeyText = (keyId: string) => artifactKeyBytes(keyId).toString('base64') + '\n';

// Writes every reasoning custody file the commission names and returns the commission with the real CA fingerprint.
export function writeReasoningCustody(commission: Commission, environmentId: string, database: Readonly<{ login: string; name: string }>) {
  const { reasoning } = commission;
  const secrets = join(reasoning.custodyRoot, 'secrets');
  const brain = join(reasoning.custodyRoot, 'brain');
  for (const directory of [secrets, brain]) {
    mkdirSync(directory, { recursive: true, mode: 0o700 });
    chmodSync(directory, 0o700);
  }
  writeBrainMaterial(brain, environmentId);
  const put = (file: string, bytes: string | Buffer) => {
    writeFileSync(file, bytes, { mode: 0o600 });
    chmodSync(file, 0o600);
  };
  for (const name of ['ca.crt', 'worker.crt', 'worker.key']) chmodSync(join(brain, name), 0o600);
  put(reasoning.worker.credentialFile, 'reasoning-worker-credential\n');
  put(reasoning.journal.keyFile, 'j'.repeat(64));
  put(reasoning.appDsnFile, `postgresql://${database.login}:secret@127.0.0.1:1/${database.name}\n`);
  for (const { file, keyId } of Object.values(reasoning.artifactKeys)) put(file, artifactKeyText(keyId));
  const caFingerprint = new X509Certificate(readFileSync(join(brain, 'ca.crt'))).fingerprint256.replaceAll(':', '').toLowerCase();
  return { ...commission, reasoning: { ...reasoning, brain: { ...reasoning.brain, broker: { ...reasoning.brain.broker, caFingerprint },
    ingress: { ...reasoning.brain.ingress, caFingerprint } } } };
}
