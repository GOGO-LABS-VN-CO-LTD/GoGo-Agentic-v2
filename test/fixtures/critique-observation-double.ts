import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { deny } from '../../src/contracts/scope.ts';
import type { Scope } from '../../src/contracts/scope.ts';
import { critiqueObservationEnvelope, critiqueObservationPlaintext, parseCritiqueObservationEnvelope, verifyCritiqueObservation }
  from '../../src/planning/critique-observation-port.ts';
import type { CritiqueObservationOpener, CritiqueObservationSealer } from '../../src/planning/critique-observation-port.ts';

// TEST DOUBLE ONLY (tgp1b-sealbox-decision.md (a) is libsodium crypto_box_seal, landing with its dependency): a keyed
// box behind the same two-function port, so PostgreSQL and socket cases exercise the real envelope, binding and digest
// checks before the codec lands. AES-256-GCM over a per-key-ID test secret, random nonce (two seals differ), the key ID as
// additional data. One shared `ring` stands in for the recipient keypair: the sealer and opener get separate objects.
export function critiqueObservationTestRing(versions: Readonly<Record<string, Uint8Array>> = { 'critique-observation-test-v1': randomBytes(32) }) {
  return new Map(Object.entries(versions));
}

export function testCritiqueObservationSealer(ring: ReadonlyMap<string, Uint8Array>, keyId: string, environment: string, scope: Scope):
  CritiqueObservationSealer {
  return {
    environment, scope,
    async seal(facts, observation) {
      await Promise.resolve();
      const key = ring.get(keyId) ?? deny('critique_observation_key_missing');
      const { digest, bytes } = critiqueObservationPlaintext({ environment, scope, keyId }, facts, observation);
      const nonce = randomBytes(12);
      const cipher = createCipheriv('aes-256-gcm', key, nonce);
      cipher.setAAD(Buffer.from(keyId, 'utf8'));
      const sealed = Buffer.concat([nonce, cipher.update(bytes), cipher.final(), cipher.getAuthTag()]);
      return critiqueObservationEnvelope(keyId, digest, sealed);
    },
  };
}

export function testCritiqueObservationOpener(ring: ReadonlyMap<string, Uint8Array>, environment: string, scope: Scope):
  CritiqueObservationOpener & { calls: number } {
  const opener = {
    environment, scope, calls: 0,
    async open(value: unknown, expected: Parameters<CritiqueObservationOpener['open']>[1]) {
      await Promise.resolve();
      opener.calls += 1;
      const envelope = parseCritiqueObservationEnvelope(value);
      const key = ring.get(envelope.keyId) ?? deny('critique_observation_key_missing');
      const raw = Buffer.from(envelope.ciphertext, 'base64');
      let opened: Buffer;
      try {
        if (raw.byteLength < 28) throw new Error('short');
        const decipher = createDecipheriv('aes-256-gcm', key, raw.subarray(0, 12));
        decipher.setAAD(Buffer.from(envelope.keyId, 'utf8'));
        decipher.setAuthTag(raw.subarray(raw.byteLength - 16));
        opened = Buffer.concat([decipher.update(raw.subarray(12, raw.byteLength - 16)), decipher.final()]);
      } catch { return deny('critique_observation_unopened'); }
      return verifyCritiqueObservation(opener, envelope, expected, opened);
    },
  };
  return opener;
}
