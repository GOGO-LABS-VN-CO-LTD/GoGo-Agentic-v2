import { execFileSync } from 'node:child_process';
import { generateKeyPairSync, X509Certificate } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { sha256 } from '../../src/contracts/digests.ts';
import type { ReasoningWorkerBrain } from '../../src/entry/reasoning-worker-brain.ts';

// #576: G8 material a reasoning worker deployment must supply. Generated per run in a private temp directory and read
// back by path, so no key or certificate is checked in, passed in argv or placed in an environment value.
export const brokerUri = 'urn:gogo:broker';
export const ingressUri = 'urn:gogo:ingress';
export const workerUri = 'urn:gogo:worker';
export const imageDigest = sha256('cognee-1.6.10-image');
export const audience = 'gogo-brain';

export function writeBrainMaterial(directory: string, environmentId: string, options: Readonly<{ negatives?: boolean }> = {}) {
  const openssl = (...args: string[]) => execFileSync('openssl', args, { cwd: directory, stdio: 'ignore' });
  const curve = ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-pkeyopt', 'ec_param_enc:named_curve', '-nodes'];
  const ca = (name: string) => openssl('req', '-x509', '-sha256', ...curve, '-days', '1', '-subj', '/CN=' + name,
    '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
    '-keyout', name + '.key', '-out', name + '.crt');
  const issue = (name: string, san: string, use: string, issuer = 'ca') => {
    openssl('req', '-new', ...curve, '-subj', '/CN=' + name, '-keyout', name + '.key', '-out', name + '.csr');
    writeFileSync(join(directory, name + '.ext'), 'basicConstraints=critical,CA:FALSE\nsubjectAltName=' + san
      + (use ? '\nextendedKeyUsage=' + use : '') + '\n', { mode: 0o600 });
    openssl('x509', '-req', '-sha256', '-in', name + '.csr', '-CA', issuer + '.crt', '-CAkey', issuer + '.key',
      '-CAcreateserial', '-days', '1', '-extfile', name + '.ext', '-out', name + '.crt');
  };
  ca('ca');
  issue('worker', 'URI:' + workerUri, 'clientAuth');
  if (options.negatives) {
    ca('other-ca');
    issue('foreign-worker', 'URI:' + workerUri, 'clientAuth', 'other-ca');
    issue('server-only', 'URI:' + workerUri, 'serverAuth');
    issue('two-uris', 'URI:' + workerUri + ',URI:urn:gogo:other', 'clientAuth');
  }
  const key = generateKeyPairSync('ed25519');
  const publicKey = key.publicKey.export({ type: 'spki', format: 'der' });
  writeFileSync(join(directory, 'inventory-pin.json'), JSON.stringify({ environment_id: environmentId,
    inventory_digest: sha256('worker-entry-inventory'), key_id: sha256(publicKey), public_key_spki: publicKey.toString('base64') }),
  { mode: 0o600 });
  return directory;
}

export function routePin(overrides: Record<string, unknown> = {}) {
  return {
    providerInstance: 'cognee-local', endpointId: 'cognee-search', endpoint: 'https://brain.example.test/',
    datasetId: '6f3c2b8e-4b1d-4a57-9d3e-2f0a9c1b7e55', generation: 1, openApiDigest: sha256('openapi'), imageDigest, audience,
    anonymous: 401, foreign: 403, authorized: true, marker: 'worker-entry-marker',
    attestedSubject: '0b8d3f2a-6c4e-4f19-8a7b-5d2e1c9f3a60', expiresAt: Date.now() + 86_400_000,
    limits: { deadlineMs: 30_000, queryBytes: 8_192, responseBytes: 65_536 }, ...overrides,
  };
}

const read = (directory: string, name: string) => readFileSync(join(directory, name));
const fingerprint = (ca: Buffer) => new X509Certificate(ca).fingerprint256.replaceAll(':', '').toLowerCase();

export function readBrainMaterial(directory: string, client = 'worker'): ReasoningWorkerBrain {
  const ca = read(directory, 'ca.crt');
  const identity = { ca, caFingerprint: fingerprint(ca), cert: read(directory, client + '.crt'), key: read(directory, client + '.key') };
  return {
    broker: { ...identity, brokerUri, path: join(directory, 'broker.sock') },
    ingress: { ...identity, ingressUri, path: join(directory, 'ingress.sock') },
    routes: { pins: [routePin()], imageDigest, audience },
    testInventoryPinPath: join(directory, 'inventory-pin.json'),
  };
}
