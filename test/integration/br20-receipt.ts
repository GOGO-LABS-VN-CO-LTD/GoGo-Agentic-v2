import assert from 'node:assert/strict';
import { X509Certificate } from 'node:crypto';
import { deniedRPCs } from './br20-rpc.ts';
import type { DeniedAction } from './br20-rpc.ts';

export type Binding = Readonly<Record<string, unknown>>;

// Every receipt carries the admission binding unchanged. Evidence that reuses a binding key (for
// example a Temporal runId under the admission `runId`) would make one fixture emit two IDs under one key.
export function bindEvidence(binding: Binding, evidence: object) {
  const clash = Object.keys(evidence).filter(key => Object.hasOwn(binding, key));
  assert.deepEqual(clash, [], 'BR-20 evidence must not overwrite the admission binding');
  return { ...binding, ...evidence };
}

// The principal is read from the leaf the client actually presents, never from a label.
export function principalOf(crt: Buffer | string) {
  const leaf = new X509Certificate(crt);
  const uris = (leaf.subjectAltName ?? '').split(', ').filter(name => name.startsWith('URI:')).map(name => name.slice(4));
  assert.equal(uris.length, 1, 'BR-20 leaf must carry exactly one SAN URI');
  return { uri: uris[0], fingerprint: leaf.fingerprint256 };
}

export const expectedMethods = () => Object.entries(deniedRPCs)
  .flatMap(([action, rpcs]) => rpcs.map(rpc => `${action} ${rpc.descriptor.path}`)).sort();

// At fixture end the set of (action, full method) pairs that returned an ACK, passed control readback
// and the validator must equal the design §2 table. A dropped or duplicated probe fails the suite.
export function assertCoverage(verified: readonly { action: DeniedAction; path: string }[]) {
  const measured = verified.map(({ action, path }) => `${action} ${path}`).sort();
  assert.equal(new Set(measured).size, measured.length, 'BR-20 probe measured twice: ' + measured.join(', '));
  assert.deepEqual(measured, expectedMethods(), 'BR-20 full methods with ACK and readback');
}
