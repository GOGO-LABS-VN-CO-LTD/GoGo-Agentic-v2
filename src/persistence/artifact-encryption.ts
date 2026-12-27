import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { canonicalize, sha256 } from '../contracts/digests.ts';
import { deny, id } from '../contracts/scope.ts';
import type { EvidenceRef, Scope } from '../contracts/scope.ts';

// The artifact envelope (version 1: AES-256-GCM, 12-byte nonce, 16-byte tag, AAD = canonical {keyId, binding}). No
// database dependency: the snapshot reader process (deploy/g5/host) seals and opens with it (tgp1b-i6a-decisions.md
// ruling 3). Bytes and AAD are unchanged from their previous home in brain.ts.
export type ArtifactDecryptor = (keyId: string, ciphertext: Buffer, binding: {
  scope: Scope; brainId: string; reference: EvidenceRef;
}) => Promise<Uint8Array>;

export type ArtifactBinding = Parameters<ArtifactDecryptor>[2];
type UnwrapKey = (keyId: string) => Promise<Uint8Array | undefined>;

export class ArtifactEncryption {
  constructor(private readonly unwrap: UnwrapKey) {}

  async #key(keyId: string) {
    const key = await this.unwrap(id.parse(keyId));
    if (key?.byteLength !== 32) return deny('artifact_key_unavailable');
    return key;
  }

  async seal(keyId: string, plaintext: Uint8Array, binding: ArtifactBinding): Promise<Buffer> {
    if (sha256(plaintext) !== binding.reference.digest) return deny('artifact_digest_mismatch');
    const nonce = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', await this.#key(keyId), nonce);
    cipher.setAAD(Buffer.from(canonicalize(1, { keyId, binding })));
    const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    return Buffer.concat([Buffer.from([1]), nonce, cipher.getAuthTag(), encrypted]);
  }

  async open(keyId: string, sealed: Buffer, binding: ArtifactBinding): Promise<Buffer> {
    if (sealed.length < 29 || sealed[0] !== 1) return deny('invalid_artifact_envelope');
    const decipher = createDecipheriv('aes-256-gcm', await this.#key(keyId), sealed.subarray(1, 13));
    decipher.setAuthTag(sealed.subarray(13, 29));
    decipher.setAAD(Buffer.from(canonicalize(1, { keyId, binding })));
    return Buffer.concat([decipher.update(sealed.subarray(29)), decipher.final()]);
  }
}

