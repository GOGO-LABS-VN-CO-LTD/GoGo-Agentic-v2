import { createPublicKey, verify } from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import { z } from 'zod';
import { canonicalDigest, sha256 } from '../contracts/digests.ts';
import { runRenewalBytes, SignedRunRenewalSchema } from '../contracts/run-renewal.ts';
import { digest, id, ProductSchema } from '../contracts/scope.ts';
import { Role, RouteSelection } from '../reasoning/routes.ts';
import type { Sql } from './postgres.ts';

const approvalTarget = z.strictObject({ goalId: id, reviewId: id, planDigest: digest });
export const g5OwnerApprovalClaims = approvalTarget.extend({ expiresAt: z.iso.datetime() });
export const g5OwnerRunClaims = g5OwnerApprovalClaims.extend({ action: z.literal('run') });
const approvalProof = z.strictObject({
  claims: z.union([g5OwnerApprovalClaims, g5OwnerRunClaims]),
  signature: z.string().regex(/^[A-Za-z0-9_-]{86}$/u),
});

export function g5OwnerSpkiDigest(key: KeyObject): string {
  if (key.type !== 'public' || key.asymmetricKeyType !== 'ed25519') throw new Error('g5_owner_key_type');
  return g5SpkiDigest(key);
}

function g5SpkiDigest(key: KeyObject): string {
  return sha256(key.export({ format: 'der', type: 'spki' }));
}

export function parseG5WorkerPublicKey(pem: Buffer): KeyObject {
  const publicPem = pem.toString('utf8');
  if (!/^-----BEGIN PUBLIC KEY-----\r?\n[A-Za-z0-9+/=]+\r?\n-----END PUBLIC KEY-----(?:\r?\n)?$/u.test(publicPem)) {
    throw new Error('g5_worker_key_type');
  }
  const key = createPublicKey(publicPem);
  g5WorkerSpkiDigest(key);
  return key;
}

export function g5WorkerSpkiDigest(key: KeyObject): string {
  if (key.type !== 'public' || key.asymmetricKeyType !== 'ed25519') throw new Error('g5_worker_key_type');
  return g5SpkiDigest(key);
}

export async function requireG5WorkerKeyPin(sql: Sql, environmentId: string, key: KeyObject): Promise<void> {
  const { rows } = await sql.query('SELECT spki_digest FROM v2.g5_worker_key_pin WHERE singleton AND environment_id=$1',
    [id.parse(environmentId)]);
  if (rows.length !== 1 || rows[0]?.spki_digest !== g5WorkerSpkiDigest(key)) throw new Error('g5_worker_key_pin');
}

export async function requireG5OwnerKeyPin(sql: Sql, environmentId: string, key: KeyObject): Promise<void> {
  const { rows } = await sql.query('SELECT spki_digest FROM v2.g5_owner_key_pin WHERE singleton AND environment_id=$1',
    [id.parse(environmentId)]);
  if (rows.length !== 1 || rows[0]?.spki_digest !== g5OwnerSpkiDigest(key)) throw new Error('g5_owner_key_pin');
}

export async function readG5OwnerKey(sql: Sql, environmentId: string): Promise<KeyObject> {
  const { rows } = await sql.query('SELECT spki, spki_digest FROM v2.g5_owner_key_pin WHERE singleton AND environment_id=$1',
    [id.parse(environmentId)]);
  const row = rows[0];
  if (rows.length !== 1 || !Buffer.isBuffer(row?.spki)) throw new Error('g5_owner_key_pin');
  const key = createPublicKey({ key: row.spki, format: 'der', type: 'spki' });
  if (row.spki_digest !== g5OwnerSpkiDigest(key)) throw new Error('g5_owner_key_pin');
  return key;
}

// The ordered command handler checks current Owner authority, DB time and admission before accepting these claims.
export async function verifyG5RunRenewalSignature(sql: Sql, environmentId: string, input: unknown) {
  const { claims, signature } = SignedRunRenewalSchema.parse(input);
  if (claims.environmentId !== environmentId) throw new Error('g5_owner_renewal_environment');
  const key = await readG5OwnerKey(sql, environmentId);
  if (!verify(null, runRenewalBytes(claims), key, Buffer.from(signature, 'base64url'))) {
    throw new Error('g5_owner_renewal_signature');
  }
  return claims;
}

// Call at admission with the current goal, review and plan loaded by the caller.
export async function verifyG5OwnerApproval(sql: Sql, environmentId: string, key: KeyObject,
  expected: z.infer<typeof approvalTarget>, input: unknown, action: 'approve' | 'run' = 'approve'): Promise<void> {
  const { claims, signature } = approvalProof.parse(input);
  await requireG5OwnerKeyPin(sql, environmentId, key);
  const ttl = Date.parse(claims.expiresAt) - Date.now();
  if (claims.goalId !== expected.goalId || claims.reviewId !== expected.reviewId || claims.planDigest !== expected.planDigest
    || ('action' in claims ? claims.action : 'approve') !== action
    || ttl <= 0 || ttl > 5 * 60_000
    || !verify(null, Buffer.from(canonicalDigest(claims), 'ascii'), key, Buffer.from(signature, 'base64url'))) {
    throw new Error('g5_owner_approval');
  }
}

export const RouteChangeClaims = z.strictObject({
  version: z.literal(1), environmentId: id, scope: ProductSchema, goalId: id, runId: id, role: Role,
  planDigest: digest.nullable(), registryDigest: digest, expectedRevision: z.int().nonnegative(),
  before: RouteSelection, after: RouteSelection, nonce: id, expiresAt: z.iso.datetime(),
});
export const SignedRouteChange = z.strictObject({
  claims: RouteChangeClaims,
  signature: z.string().regex(/^[A-Za-z0-9_-]{86}$/u),
});

export function routeChangeSigningBytes(claims: z.infer<typeof RouteChangeClaims>) {
  return Buffer.from(canonicalDigest({ domain: 'g5-owner-route-change-v1', claims }), 'ascii');
}

export function verifyG5RouteChangeSignature(key: KeyObject, { claims, signature }: z.infer<typeof SignedRouteChange>) {
  g5OwnerSpkiDigest(key);
  return verify(null, routeChangeSigningBytes(claims), key, Buffer.from(signature, 'base64url'));
}
