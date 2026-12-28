import { deny, id, sameScope } from '../contracts/scope.ts';
import type { Scope } from '../contracts/scope.ts';
import { critiqueObservationEnvelope, critiqueObservationPlaintext, critiqueObservationPurpose, parseCritiqueObservationEnvelope,
  verifyCritiqueObservation } from './critique-observation-port.ts';
import type { CritiqueObservationOpener, CritiqueObservationSealer } from './critique-observation-port.ts';

// TGP-P1b I6d slice 3 (#574, tgp1b-i6d-design.md row 3, tgp1b-sealbox-decision.md (a)): the critic observation sealer and
// opener over an anonymous sealed box, behind `SealedBoxCodec`. The codec is libsodium `crypto_box_seal` /
// `crypto_box_seal_open` (X25519 recipient keypair, 32-byte keys); everything else (key versions, environment, Product and
// purpose, the plaintext binding, the digests, the v1 wire) is here and codec-independent.
// A sealed box authenticates nothing about its sender and nothing outside the plaintext: the envelope header (key ID,
// digest) is bound only through the plaintext binding `verifyCritiqueObservation` compares field by field.
// Codec order (design "Migration and image order"): the libsodium guest image waits on #591 and the guest-image pin; until
// it is admitted the release codec is absent and every sealer or opener refuses to build
// (`critique_observation_codec_unavailable`), so provisioning stays closed.
export type SealedBoxCodec = Readonly<{
  // crypto_box_seal(message, recipientPublicKey)
  seal(message: Uint8Array, publicKey: Uint8Array): Uint8Array;
  // crypto_box_seal_open(ciphertext, recipientPublicKey, recipientSecretKey): null when it does not open.
  open(ciphertext: Uint8Array, publicKey: Uint8Array, secretKey: Uint8Array): Uint8Array | null;
}>;
export const sealedBoxKeyBytes = 32;
// No codec is admitted in this release (see above).
export const releaseSealedBoxCodec: SealedBoxCodec | undefined = undefined;
export function requireSealedBoxCodec(codec: SealedBoxCodec | undefined = releaseSealedBoxCodec): SealedBoxCodec {
  if (!codec) throw new Error('critique_observation_codec_unavailable');
  return codec;
}

// One recipient key version: its ID with the environment, Product scope and purpose it was commissioned for. The
// supervisor holds the public half only; the attester alone holds the secret half.
export type CritiqueObservationPublicKey = Readonly<{ keyId: string; environment: string; scope: Scope; purpose: string; publicKey: Uint8Array }>;
export type CritiqueObservationKey = CritiqueObservationPublicKey & Readonly<{ secretKey: Uint8Array }>;

function requireVersion(key: CritiqueObservationPublicKey, environment: string, scope: Scope) {
  if (!id.safeParse(key.keyId).success || key.environment !== environment || !sameScope(key.scope, scope)
      || key.purpose !== critiqueObservationPurpose || key.publicKey.byteLength !== sealedBoxKeyBytes) {
    throw new Error('critique_observation_keyring');
  }
}

// The supervisor's sealer for one commissioned key version (its environment and Product).
export function sealedBoxCritiqueObservationSealer(codec: SealedBoxCodec | undefined, key: CritiqueObservationPublicKey):
  CritiqueObservationSealer {
  const box = requireSealedBoxCodec(codec);
  requireVersion(key, key.environment, key.scope);
  const publicKey = new Uint8Array(key.publicKey);
  return {
    environment: key.environment, scope: key.scope,
    async seal(facts, observation) {
      await Promise.resolve();
      const { digest, bytes } = critiqueObservationPlaintext({ environment: key.environment, scope: key.scope, keyId: key.keyId },
        facts, observation);
      try { return critiqueObservationEnvelope(key.keyId, digest, box.seal(bytes, publicKey)); }
      finally { bytes.fill(0); }
    },
  };
}

// The attester's opener over its retained key versions for one environment and Product. Every version must carry that
// environment, Product and the critique purpose; a duplicate key ID refuses. A stored envelope opens only with the
// version its key ID names: a version no longer held is a durable `critique_observation_key_missing` (the attester parks
// the attempt; never a redispatch). A box that does not open is `critique_observation_unopened`.
export function sealedBoxCritiqueObservationOpener(codec: SealedBoxCodec | undefined,
  ring: Readonly<{ environment: string; scope: Scope; keys: readonly CritiqueObservationKey[] }>): CritiqueObservationOpener {
  const box = requireSealedBoxCodec(codec);
  const versions = new Map<string, CritiqueObservationKey>();
  for (const key of ring.keys) {
    requireVersion(key, ring.environment, ring.scope);
    if (key.secretKey.byteLength !== sealedBoxKeyBytes || versions.has(key.keyId)) throw new Error('critique_observation_keyring');
    versions.set(key.keyId, { ...key, publicKey: new Uint8Array(key.publicKey), secretKey: new Uint8Array(key.secretKey) });
  }
  const opener: CritiqueObservationOpener = {
    environment: ring.environment, scope: ring.scope,
    async open(value, expected) {
      await Promise.resolve();
      const envelope = parseCritiqueObservationEnvelope(value);
      const key = versions.get(envelope.keyId) ?? deny('critique_observation_key_missing');
      let opened: Uint8Array | null;
      try { opened = box.open(new Uint8Array(Buffer.from(envelope.ciphertext, 'base64')), key.publicKey, key.secretKey); }
      catch { opened = null; }
      if (!opened) return deny('critique_observation_unopened');
      try { return verifyCritiqueObservation(opener, envelope, expected, opened); }
      finally { opened.fill(0); }
    },
  };
  return opener;
}

// Rotation rule (attester keyring): a version may be dropped only when no outstanding envelope references it. `outstanding`
// is the key IDs of every committed critic envelope not yet attested (its source, a keyring listing over the stored
// envelopes, is provisioning: slice 6). A referenced version stays: refused with `critique_observation_key_retained`.
// Ruling (slice-3 review Q1): until provisioning has a complete inventory, every historical version is retained. That
// inventory counts outstanding 0133 envelopes and journaled supervisor exits awaiting replay, after old-key writers drain.
export function retireCritiqueObservationKey(keys: readonly CritiqueObservationKey[], keyId: string, outstanding: readonly string[]) {
  if (outstanding.includes(keyId)) return deny('critique_observation_key_retained');
  return keys.filter(key => key.keyId !== keyId);
}

// The public half a supervisor is commissioned with, derived from a full version (for provisioning and tests).
export function critiqueObservationPublicKey(key: CritiqueObservationKey): CritiqueObservationPublicKey {
  return { keyId: key.keyId, environment: key.environment, scope: key.scope, purpose: key.purpose, publicKey: new Uint8Array(key.publicKey) };
}
