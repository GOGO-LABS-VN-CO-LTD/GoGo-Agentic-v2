import assert from 'node:assert/strict';
import { createCipheriv, randomBytes } from 'node:crypto';
import { test } from 'node:test';
import { canonicalDigest, canonicalize } from '../../src/contracts/digests.ts';
import { critiqueObservationEnvelope, parseCritiqueObservationEnvelope } from '../../src/planning/critique-observation-port.ts';
import { cliObservation } from '../../src/persistence/telegram-planning-trusted.ts';
import { gogo, productB } from './fixtures.ts';
import { critiqueObservationTestRing, testCritiqueObservationOpener, testCritiqueObservationSealer } from '../fixtures/critique-observation-double.ts';

// TGP-P1b I6c-2 (#574, tgp1b-obskey-decision.md option 3, tgp1b-sealbox-decision.md (a)): the critic observation envelope
// v1 behind its seal/open port, exercised through the TEST DOUBLE box (the libsodium codec lands with its dependency).
// Codec-independent checks only: strict wire, canonical plaintext, the binding to every durable fact, the digests.
const keyId = 'critique-observation-test-v1';
const environment = 'tg-production';
const requestDigest = 'b'.repeat(64);
const facts = { environment, scope: gogo, attemptId: 'tgp-attempt-' + '1'.repeat(64), turnId: 'tgp-turn-' + '2'.repeat(64),
  slot: `critique-${requestDigest}`, requestDigest, invocationId: 'tgp-invocation-' + '3'.repeat(64),
  sessionId: '00000000-0000-4000-8000-000000000001' };
const receipt = { raw: { source: 'claude_result' as const, eventId: facts.sessionId, usage: { input_tokens: 4 } },
  served: { provider: 'claude', family: 'claude', model: 'claude-fable-5-2' }, servedSource: 'provider_reported' as const,
  providerRequestId: null, completedTurn: true as const };
const output = { reviews: [{ discipline: 'ba', verdict: 'clear', citations: [], objections: [] }], note: 'Kiểm tra giờ mở cửa' };

void test('#574 critique observation envelope: the sealed digest is the receipt digest, opened only against its own facts', async () => {
  const ring = critiqueObservationTestRing();
  const sealer = testCritiqueObservationSealer(ring, keyId, environment, gogo);
  const opener = testCritiqueObservationOpener(ring, environment, gogo);
  const { observation, envelope: receiptDigest } = cliObservation(receipt, output);
  const sealed = await sealer.seal(facts, observation);
  // The supervisor's receipt, the worker's settle and the attester's readback all key on this one digest.
  assert.equal(sealed.digest, receiptDigest);
  assert.equal(sealed.digest, canonicalDigest(observation));
  assert.deepEqual(Object.keys(sealed).sort(), ['ciphertext', 'digest', 'keyId', 'version']);
  assert.equal(Buffer.from(sealed.ciphertext, 'base64').toString('utf8').includes('Kiểm tra'), false);
  const opened = await opener.open(sealed, facts);
  assert.deepEqual(opened.observation, observation);
  assert.deepEqual([opened.observationDigest, opened.outputDigest], [receiptDigest, canonicalDigest(output)]);
  // Two seals of the same observation differ (fresh nonce); both open to the same bytes.
  const again = await sealer.seal(facts, observation);
  assert.notEqual(again.ciphertext, sealed.ciphertext);
  assert.deepEqual((await opener.open(again, facts)).observation, observation);
  // Every durable fact is compared on open: another slot's session, invocation, turn, attempt, request, environment, scope.
  const otherDigest = 'c'.repeat(64);
  for (const changed of [{ sessionId: '00000000-0000-4000-8000-000000000002' }, { invocationId: 'tgp-invocation-other' },
    { turnId: 'tgp-turn-other' }, { attemptId: 'tgp-attempt-other' }, { requestDigest: otherDigest, slot: `critique-${otherDigest}` }]) {
    await assert.rejects(opener.open(sealed, { ...facts, ...changed }), /critique_observation_binding/u, JSON.stringify(changed));
  }
  await assert.rejects(testCritiqueObservationOpener(ring, 'tg-other', gogo).open(sealed, { ...facts, environment: 'tg-other' }),
    /critique_observation_binding/u);
  await assert.rejects(testCritiqueObservationOpener(ring, environment, productB).open(sealed, { ...facts, scope: productB }),
    /critique_observation_binding/u);
  await assert.rejects(opener.open(sealed, { ...facts, environment: 'tg-other' }), /critique_observation_binding/u);
  assert.equal(opener.calls, 8);
});

void test('#574 critique observation envelope: tampering, a strict wire and a rotated key are refused', async () => {
  const ring = critiqueObservationTestRing();
  const sealer = testCritiqueObservationSealer(ring, keyId, environment, gogo);
  const opener = testCritiqueObservationOpener(ring, environment, gogo);
  const { observation } = cliObservation(receipt, output);
  const sealed = await sealer.seal(facts, observation);
  // A flipped ciphertext byte does not open; a header digest that is not the sealed one is refused after opening.
  const bytes = Buffer.from(sealed.ciphertext, 'base64');
  bytes[20] = bytes[20]! ^ 1;
  await assert.rejects(opener.open({ ...sealed, ciphertext: bytes.toString('base64') }, facts), /critique_observation_unopened/u);
  await assert.rejects(opener.open({ ...sealed, digest: 'd'.repeat(64) }, facts), /critique_observation_binding/u);
  // Strict wire v1: an extra key, another version, non-canonical Base64.
  for (const bad of [{ ...sealed, extra: 1 }, { ...sealed, version: 2 }, { ...sealed, ciphertext: `${sealed.ciphertext.slice(0, -2)}*=` },
    { ...sealed, keyId: '../key' }, null, 'envelope']) {
    assert.throws(() => parseCritiqueObservationEnvelope(bad), /critique_observation_envelope/u);
    await assert.rejects(opener.open(bad, facts), /critique_observation_envelope/u);
  }
  // A key version no longer held parks; a sealer refuses facts outside its own environment, scope or a non-critic slot.
  await assert.rejects(testCritiqueObservationOpener(critiqueObservationTestRing({}), environment, gogo).open(sealed, facts),
    /critique_observation_key_missing/u);
  await assert.rejects(sealer.seal({ ...facts, environment: 'tg-other' }, observation), /critique_observation_binding/u);
  await assert.rejects(sealer.seal({ ...facts, scope: productB }, observation), /critique_observation_binding/u);
  await assert.rejects(sealer.seal({ ...facts, slot: 'synthesis' }, observation), /./u);
  // A box whose plaintext is not the canonical encoding of {binding, observation} is refused, even with valid AEAD.
  const key = ring.get(keyId)!;
  const forge = (plaintext: string, digestValue: string) => {
    const nonce = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', key, nonce);
    cipher.setAAD(Buffer.from(keyId, 'utf8'));
    return critiqueObservationEnvelope(keyId, digestValue,
      Buffer.concat([nonce, cipher.update(Buffer.from(plaintext, 'utf8')), cipher.final(), cipher.getAuthTag()]));
  };
  const binding = { version: 1, keyId, purpose: 'critique-observation', ...facts, digest: canonicalDigest(observation) };
  const canonical = canonicalize(1, { binding, observation });
  assert.deepEqual((await opener.open(forge(canonical, binding.digest), facts)).observation, observation);
  await assert.rejects(opener.open(forge(` ${canonical}`, binding.digest), facts), /critique_observation_plaintext/u);
  await assert.rejects(opener.open(forge(JSON.stringify({ observation, binding }), binding.digest), facts), /critique_observation_plaintext/u);
  // A binding naming another digest than its observation.
  const lying = canonicalize(1, { binding: { ...binding, digest: 'e'.repeat(64) }, observation });
  await assert.rejects(opener.open(forge(lying, 'e'.repeat(64)), facts), /critique_observation_binding/u);
});
