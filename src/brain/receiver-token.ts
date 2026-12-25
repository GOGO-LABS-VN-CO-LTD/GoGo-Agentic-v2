// #576 B1 / ADR 0006 option (a). Single-use admission token minted by the receiver for exactly one reservation.
// It is separate from the provider JWT: that JWT authenticates the principal at the backend, this token authorizes
// one admission (A) of one request. The backend gate verifies it again from the bytes it actually received.
import { randomBytes, sign, verify } from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import { z } from 'zod';
import { sha256 } from '../contracts/digests.ts';
import { digest, id } from '../contracts/scope.ts';
import { BrainIssuanceFailure } from './issuance-outcome.ts';

export const admissionTokenType = 'gogo-brain-admission+jwt';
export const admissionAlgorithm = 'EdDSA';
// Matches the 5-minute ticket bound; a token never outlives the reservation deadline either.
export const admissionMaxLifetimeMs = 300_000;

const counter = z.int().min(0).max(Number.MAX_SAFE_INTEGER);
export const AdmissionScope = z.strictObject({
  environmentId: id, callerScopeId: z.string().min(1).max(256), brainScopeId: z.string().min(1).max(256), brainId: id,
  datasetId: z.uuid(), action: z.literal('search'), actorId: id, principalId: id,
  role: z.enum(['specialist', 'external_agent', 'service']), scopeEpoch: counter, grantId: id, grantRevision: counter,
  grantEpoch: counter, credentialEpoch: counter, registryIncarnation: counter.min(1),
  searchMode: z.enum(['CHUNKS', 'CHUNKS_LEXICAL']), topK: z.int().min(1).max(64),
});
export type AdmissionScope = z.infer<typeof AdmissionScope>;

const Header = z.strictObject({ alg: z.literal(admissionAlgorithm), typ: z.literal(admissionTokenType), kid: z.string().min(1).max(128) });
const Jti = z.string().regex(/^[A-Za-z0-9_-]{43}$/);
export const AdmissionClaims = z.strictObject({
  iss: z.string().min(1).max(512), aud: z.string().min(1).max(512), jti: Jti, iat: counter, exp: counter,
  rsv: z.uuid(), dsp: z.uuid(), rqd: digest, cnf: digest, scd: digest, ddl: counter, scp: AdmissionScope,
});
export type AdmissionClaims = z.infer<typeof AdmissionClaims>;

export type AdmissionIssuer = Readonly<{ issuer: string; kid: string; privateKey: KeyObject }>;
export type AdmissionPin = Readonly<{ issuer: string; kid: string; publicKey: KeyObject; audience: string }>;
export type AdmissionGrant = Readonly<{
  audience: string; reservationId: string; dispatchId: string; requestDigest: string; peerDigest: string;
  // D in authority milliseconds. The token expiry is floored to a whole second at or before it.
  deadline: number; scope: AdmissionScope;
}>;

const deny = () => new BrainIssuanceFailure('denied');
// JWS signing input: base64url(header) '.' base64url(payload).
const signingInput = (header: string, payload: string) => Buffer.from([header, payload].join('.'), 'ascii');
const encode = (value: unknown) => Buffer.from(JSON.stringify(value), 'utf8').toString('base64url');

// Stable, order-fixed digest of the full authorization scope. Mirrors v2.brain_admission_scope_digest (0111).
export function admissionScopeDigest(scope: AdmissionScope): string {
  const s = AdmissionScope.parse(scope);
  return sha256(['gogo.brain.admission-scope.v1', s.environmentId, s.callerScopeId, s.brainScopeId, s.brainId, s.datasetId,
    s.action, s.actorId, s.principalId, s.role, String(s.scopeEpoch), s.grantId, String(s.grantRevision), String(s.grantEpoch),
    String(s.credentialEpoch), String(s.registryIncarnation), s.searchMode, String(s.topK)].join('\n'));
}

export function jtiDigest(jti: string): string {
  return sha256(Jti.parse(jti));
}

export function newJti(): string {
  return randomBytes(32).toString('base64url');
}

export function signAdmissionClaims(issuer: AdmissionIssuer, header: string, claims: unknown): string {
  const payload = encode(claims);
  const signature = sign(null, signingInput(header, payload), issuer.privateKey).toString('base64url');
  return [header, payload, signature].join('.');
}

// `jti` is chosen before R so its digest commits with the reservation; only the R winner mints, once.
export function mintAdmissionToken(issuer: AdmissionIssuer, grant: AdmissionGrant, now: number, jti = newJti()) {
  if (issuer.privateKey.asymmetricKeyType !== 'ed25519' || !grant.audience || !Number.isSafeInteger(grant.deadline)
    || !Number.isSafeInteger(now)) throw deny();
  const expiresAt = Math.floor(grant.deadline / 1_000) * 1_000;
  if (expiresAt <= now || grant.deadline - now > admissionMaxLifetimeMs) throw deny();
  const scope = AdmissionScope.safeParse(grant.scope).data;
  if (!scope) throw deny();
  const claims = AdmissionClaims.safeParse({
    iss: issuer.issuer, aud: grant.audience, jti, iat: Math.floor(now / 1_000), exp: expiresAt / 1_000,
    rsv: grant.reservationId, dsp: grant.dispatchId, rqd: grant.requestDigest, cnf: grant.peerDigest,
    scd: admissionScopeDigest(scope), ddl: grant.deadline, scp: scope,
  }).data;
  if (!claims) throw deny();
  const header = encode({ alg: admissionAlgorithm, typ: admissionTokenType, kid: issuer.kid });
  return { token: signAdmissionClaims(issuer, header, claims), jti, jtiDigest: jtiDigest(jti), expiresAt };
}

const utf8 = new TextDecoder('utf-8', { fatal: true });
function json(part: string): unknown {
  if (!/^[A-Za-z0-9_-]+$/.test(part)) throw deny();
  return JSON.parse(utf8.decode(Buffer.from(part, 'base64url')));
}

// Verifies issuer, key, algorithm, audience, expiry (strict: equality is expired), the presenting peer and the digest
// of the bytes actually received. Scope, epoch and incarnation are re-checked against current authority by the gate.
export function verifyAdmissionToken(pin: AdmissionPin, token: string,
  context: Readonly<{ requestBytes: Uint8Array; peerDigest: string; now: number }>): AdmissionClaims {
  try {
    const parts = token.split('.');
    if (parts.length !== 3 || token.length > 8_192) throw deny();
    const [header, payload, signature] = parts as [string, string, string];
    const head = Header.parse(json(header));
    if (head.kid !== pin.kid || pin.publicKey.asymmetricKeyType !== 'ed25519' || !/^[A-Za-z0-9_-]{86}$/.test(signature)
      || !verify(null, signingInput(header, payload), pin.publicKey, Buffer.from(signature, 'base64url'))) {
      throw deny();
    }
    const claims = AdmissionClaims.parse(json(payload));
    if (claims.iss !== pin.issuer || claims.aud !== pin.audience || !(context.now < claims.exp * 1_000)
      || claims.exp * 1_000 > claims.ddl || claims.ddl - claims.iat * 1_000 > admissionMaxLifetimeMs + 1_000
      || claims.scd !== admissionScopeDigest(claims.scp) || claims.cnf !== context.peerDigest
      || claims.rqd !== sha256(context.requestBytes)) throw deny();
    return claims;
  } catch {
    throw deny();
  }
}
