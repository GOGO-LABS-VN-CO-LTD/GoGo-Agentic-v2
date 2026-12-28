import { createCipheriv, createDecipheriv, createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import type { SealedBoxCodec } from '../../src/planning/critique-observation-box.ts';
import type { Scope } from '../../src/contracts/scope.ts';
import { critiqueObservationPurpose } from '../../src/planning/critique-observation-port.ts';
import type { CritiqueObservationKey } from '../../src/planning/critique-observation-box.ts';

// TEST DOUBLE ONLY, NOT crypto_box_seal and not a cipher anyone should use: it stands in for the libsodium codec (admitted
// after #591 and the guest-image pin) behind `SealedBoxCodec`, with the two properties the codec-independent tests rely on.
// (1) Only the recipient version opens: the public key is a digest of the secret key, and the box key is derived from the
// recipient public key and a fresh per-seal value, so another version's keys never open it. (2) Like a sealed box, nothing
// outside the message is authenticated: no key ID, no header, no sender. Random per seal: two seals of one message differ.
const publicOf = (secretKey: Uint8Array) => new Uint8Array(createHash('sha256').update('test-sealed-box-public').update(secretKey).digest());
const boxKey = (publicKey: Uint8Array, salt: Uint8Array) => createHash('sha256').update(publicKey).update(salt).digest();

export const testSealedBoxCodec: SealedBoxCodec = {
  seal(message, publicKey) {
    const salt = randomBytes(32);
    const nonce = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', boxKey(publicKey, salt), nonce);
    return new Uint8Array(Buffer.concat([salt, nonce, cipher.update(message), cipher.final(), cipher.getAuthTag()]));
  },
  open(ciphertext, publicKey, secretKey) {
    if (ciphertext.byteLength < 60 || !timingSafeEqual(publicOf(secretKey), publicKey)) return null;
    const raw = Buffer.from(ciphertext);
    try {
      const decipher = createDecipheriv('aes-256-gcm', boxKey(publicKey, raw.subarray(0, 32)), raw.subarray(32, 44));
      decipher.setAuthTag(raw.subarray(raw.byteLength - 16));
      return new Uint8Array(Buffer.concat([decipher.update(raw.subarray(44, raw.byteLength - 16)), decipher.final()]));
    } catch { return null; }
  },
};

// One test key version for an environment and Product.
export function testCritiqueObservationKey(keyId: string, environment: string, scope: Scope): CritiqueObservationKey {
  const secretKey = new Uint8Array(randomBytes(32));
  return { keyId, environment, scope, purpose: critiqueObservationPurpose, publicKey: publicOf(secretKey), secretKey };
}
