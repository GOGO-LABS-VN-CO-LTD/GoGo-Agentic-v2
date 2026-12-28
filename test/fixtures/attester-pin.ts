import { X509Certificate } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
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
