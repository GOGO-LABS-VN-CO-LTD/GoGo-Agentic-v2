import { X509Certificate } from 'node:crypto';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { writeBrainMaterial } from '../brain/reasoning-worker-brain-fixture.ts';

// I6d slice 1 F-01: a commissioned critique attester client pin with a real CA (generated per process, read back into
// memory, directory removed) plus a second CA, for the installation and doctor preflight.
const directory = mkdtempSync(join(tmpdir(), 'tg-attester-pin-'));
let material: { ca: Buffer; otherCa: Buffer; cert: Buffer; key: Buffer };
try {
  writeBrainMaterial(directory, 'tg-production', { negatives: true });
  const read = (name: string) => readFileSync(join(directory, name));
  material = { ca: read('ca.crt'), otherCa: read('other-ca.crt'), cert: read('worker.crt'), key: read('worker.key') };
} finally { rmSync(directory, { recursive: true, force: true }); }

export const caFingerprintOf = (ca: Buffer) => new X509Certificate(ca).fingerprint256.replaceAll(':', '').toLowerCase();
export const attesterOtherCa = material.otherCa;
export const attesterTestPin = Object.freeze({ attesterUri: 'urn:gogo:attester', ca: material.ca, caFingerprint: caFingerprintOf(material.ca),
  cert: material.cert, key: material.key });

// I6d slice 2/3: the worker's three IPC client pins (provider adapter, receipt verifier, launcher supervisor) as custody files under `root`
// (a 0700 `ipc` directory, 0600 files), written synchronously and idempotently, and their config section.
export const claimedIpcTestMaterial = Object.freeze({ ca: material.ca, cert: material.cert, key: material.key });
export function writeClaimedIpcPins(root: string) {
  const directory = join(root, 'ipc');
  mkdirSync(directory, { recursive: true, mode: 0o700 });
  chmodSync(directory, 0o700);
  for (const [name, bytes] of [['ca.crt', material.ca], ['worker.crt', material.cert], ['worker.key', material.key]] as const) {
    writeFileSync(join(directory, name), bytes, { mode: 0o600 });
    chmodSync(join(directory, name), 0o600);
  }
  const files = { caFile: join(directory, 'ca.crt'), caFingerprint: caFingerprintOf(material.ca), certFile: join(directory, 'worker.crt'),
    keyFile: join(directory, 'worker.key') };
  return { planner: { ...files, peerUri: 'urn:gogo:broker', socket: join(directory, 'adapter.sock') },
    verifier: { ...files, peerUri: 'urn:gogo:verifier', socket: join(directory, 'verifier.sock') },
    supervisor: { ...files, peerUri: 'urn:gogo:supervisor', socket: join(directory, 'supervisor.sock') },
    attester: { ...files, peerUri: 'urn:gogo:attester', socket: join(directory, 'attester.sock') } };
}
