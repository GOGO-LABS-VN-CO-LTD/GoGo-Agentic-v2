import assert from 'node:assert/strict';
import { createPublicKey, generateKeyPairSync } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { sha256 } from '../../src/contracts/digests.ts';
import { admissionScopeDigest, jtiDigest, mintAdmissionToken, signAdmissionClaims, verifyAdmissionToken } from '../../src/brain/receiver-token.ts';
import type { AdmissionGrant, AdmissionScope } from '../../src/brain/receiver-token.ts';

const signer = generateKeyPairSync('ed25519');
const other = generateKeyPairSync('ed25519');
const issuer = { issuer: 'urn:gogo:brain-receiver', kid: 'receiver-2026-12', privateKey: signer.privateKey };
const pin = { issuer: 'urn:gogo:brain-receiver', kid: 'receiver-2026-12', publicKey: signer.publicKey,
  audience: 'urn:gogo:cognee:deployment-a' };
const scope: AdmissionScope = {
  environmentId: 'env', callerScopeId: 'tenant/workspace/product', brainScopeId: 'brain-scope', brainId: 'brain',
  datasetId: '40970bfd-337f-45e5-9844-5df537179e54', action: 'search', actorId: 'actor', principalId: 'principal',
  role: 'specialist', scopeEpoch: 4, grantId: 'grant', grantRevision: 2, grantEpoch: 5, credentialEpoch: 6,
  registryIncarnation: 3, searchMode: 'CHUNKS', topK: 3,
};
const body = Buffer.from('{"datasetIds":["40970bfd-337f-45e5-9844-5df537179e54"],"searchType":"CHUNKS","query":"q","topK":3}');
const now = Date.now();
const grant = (deadline = now + 30_500): AdmissionGrant => ({
  audience: pin.audience, reservationId: 'f3a0c1d2-1111-4222-8333-944455556666', dispatchId: '9b1a8d0e-4b8f-4d2a-8e0c-6a5f1d2e3c4b',
  requestDigest: sha256(body), peerDigest: sha256('receiver-cert'), deadline, scope,
});

void test('B1 admission token binds jti, audience, floored expiry, dispatch, bytes, peer and full scope', () => {
  const minted = mintAdmissionToken(issuer, grant(), now);
  assert.equal(minted.jtiDigest, jtiDigest(minted.jti));
  assert.equal(minted.expiresAt, Math.floor((now + 30_500) / 1_000) * 1_000);
  assert.ok(minted.expiresAt <= now + 30_500);
  const claims = verifyAdmissionToken(pin, minted.token, { requestBytes: body, peerDigest: sha256('receiver-cert'), now });
  assert.equal(claims.jti, minted.jti);
  assert.equal(claims.aud, pin.audience);
  assert.equal(claims.dsp, grant().dispatchId);
  assert.equal(claims.rsv, grant().reservationId);
  assert.equal(claims.rqd, sha256(body));
  assert.equal(claims.cnf, sha256('receiver-cert'));
  assert.equal(claims.scd, admissionScopeDigest(scope));
  assert.deepEqual(claims.scp, scope);
  assert.equal(claims.exp * 1_000, minted.expiresAt);
  assert.equal(claims.ddl, now + 30_500);
});

void test('B1 admission token refuses every binding mismatch and equality at expiry', () => {
  const { token, expiresAt } = mintAdmissionToken(issuer, grant(), now);
  const context = { requestBytes: body, peerDigest: sha256('receiver-cert'), now };
  const denied = { message: 'brain_read_denied' };
  const [header, payload, signature] = token.split('.') as [string, string, string];
  const resign = (claims: Record<string, unknown>) => {
    const forged = mintAdmissionToken({ ...issuer, privateKey: other.privateKey }, grant(), now).token.split('.');
    return [header, Buffer.from(JSON.stringify(claims)).toString('base64url'), forged[2]].join('.');
  };
  const decoded = JSON.parse(Buffer.from(payload, 'base64url').toString()) as Record<string, unknown>;
  assert.throws(() => verifyAdmissionToken({ ...pin, publicKey: other.publicKey }, token, context), denied);
  assert.throws(() => verifyAdmissionToken({ ...pin, kid: 'other' }, token, context), denied);
  assert.throws(() => verifyAdmissionToken({ ...pin, issuer: 'urn:other' }, token, context), denied);
  assert.throws(() => verifyAdmissionToken({ ...pin, audience: 'urn:gogo:cognee:deployment-b' }, token, context), denied);
  assert.throws(() => verifyAdmissionToken(pin, token, { ...context, now: expiresAt }), denied);
  assert.throws(() => verifyAdmissionToken(pin, token, { ...context, now: expiresAt + 1 }), denied);
  assert.throws(() => verifyAdmissionToken(pin, token, { ...context, requestBytes: Buffer.concat([body, Buffer.from(' ')]) }), denied);
  assert.throws(() => verifyAdmissionToken(pin, token, { ...context, peerDigest: sha256('other-cert') }), denied);
  const flipped = Buffer.from(signature, 'base64url');
  flipped[0] = flipped[0]! ^ 0x01;
  assert.throws(() => verifyAdmissionToken(pin, [header, payload, flipped.toString('base64url')].join('.'), context), denied);
  assert.throws(() => verifyAdmissionToken(pin, resign({ ...decoded, dsp: 'other' }), context), denied);
  const none = Buffer.from(JSON.stringify({ alg: 'none', typ: 'gogo-brain-admission+jwt', kid: pin.kid })).toString('base64url');
  assert.throws(() => verifyAdmissionToken(pin, [none, payload, signature].join('.'), context), denied);
  assert.throws(() => verifyAdmissionToken(pin, token + '.extra', context), denied);
  assert.throws(() => verifyAdmissionToken(pin, '', context), denied);
});

void test('B1 admission token refuses a missing, extra or inconsistent claim signed by the pinned key', () => {
  const context = { requestBytes: body, peerDigest: sha256('receiver-cert'), now };
  const denied = { message: 'brain_read_denied' };
  // A real signer with a real key: the verifier must reject on shape, not only on signature.
  const sign = (mutate: (claims: Record<string, unknown>) => void) => {
    const { token } = mintAdmissionToken(issuer, grant(), now);
    const [header, payload] = token.split('.') as [string, string];
    const claims = JSON.parse(Buffer.from(payload, 'base64url').toString()) as Record<string, unknown>;
    mutate(claims);
    return signAdmissionClaims(issuer, header, claims);
  };
  assert.doesNotThrow(() => verifyAdmissionToken(pin, sign(() => undefined), context));
  assert.throws(() => verifyAdmissionToken(pin, sign(claims => { delete claims.cnf; }), context), denied);
  assert.throws(() => verifyAdmissionToken(pin, sign(claims => { claims.extra = 1; }), context), denied);
  assert.throws(() => verifyAdmissionToken(pin, sign(claims => { claims.exp = Math.floor(now / 1_000) + 400; }), context), denied);
  for (const field of ['actorId', 'role', 'callerScopeId', 'datasetId', 'scopeEpoch', 'registryIncarnation'] as const) {
    assert.throws(() => verifyAdmissionToken(pin, sign(claims => {
      const scp = claims.scp as Record<string, unknown>;
      scp[field] = typeof scp[field] === 'number' ? Number(scp[field]) + 1 : 'changed';
    }), context), denied, field);
  }
});

void test('B1 admission token is never minted at or after the deadline', () => {
  const denied = { message: 'brain_read_denied' };
  assert.throws(() => mintAdmissionToken(issuer, grant(now), now), denied);
  const base = Math.floor(now / 1_000) * 1_000;
  assert.throws(() => mintAdmissionToken(issuer, grant(base + 999), base + 500), denied, 'floored expiry would not exceed now');
  assert.throws(() => mintAdmissionToken(issuer, grant(now + 300_001), now), denied, 'lifetime is bounded');
  assert.throws(() => mintAdmissionToken(issuer, { ...grant(), audience: '' }, now), denied);
});

void test('B1 admission token golden vector is the one the Python gate verifier checks', () => {
  const vector = JSON.parse(readFileSync(new URL('../../deploy/cognee/f05/token-vectors.json', import.meta.url), 'utf8')) as {
    publicKeySpkiBase64: string; kid: string; issuer: string; audience: string; token: string; requestBase64: string;
    peerDerBase64: string; verifyAtMs: number; expiredAtMs: number;
    expected: { scopeDigest: string; jtiDigest: string; requestDigest: string; peerDigest: string };
  };
  const publicKey = createPublicKey({ key: Buffer.from(vector.publicKeySpkiBase64, 'base64'), format: 'der', type: 'spki' });
  const requestBytes = Buffer.from(vector.requestBase64, 'base64');
  const peerDigest = sha256(Buffer.from(vector.peerDerBase64, 'base64'));
  const vectorPin = { issuer: vector.issuer, kid: vector.kid, publicKey, audience: vector.audience };
  const claims = verifyAdmissionToken(vectorPin, vector.token, { requestBytes, peerDigest, now: vector.verifyAtMs });
  assert.deepEqual([admissionScopeDigest(claims.scp), jtiDigest(claims.jti), sha256(requestBytes), peerDigest],
    [vector.expected.scopeDigest, vector.expected.jtiDigest, vector.expected.requestDigest, vector.expected.peerDigest]);
  assert.throws(() => verifyAdmissionToken(vectorPin, vector.token, { requestBytes, peerDigest, now: vector.expiredAtMs }),
    { message: 'brain_read_denied' });
});
