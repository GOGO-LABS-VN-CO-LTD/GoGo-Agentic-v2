import assert from 'node:assert/strict';
import { test } from 'node:test';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import { DomainDenial } from '../../src/contracts/scope.ts';
import { critiqueObservationPublicKey, releaseSealedBoxCodec, retireCritiqueObservationKey, sealedBoxCritiqueObservationOpener,
  sealedBoxCritiqueObservationSealer } from '../../src/planning/critique-observation-box.ts';
import { critiqueObservationEnvelope, critiqueObservationPlaintext } from '../../src/planning/critique-observation-port.ts';
import { cliObservation } from '../../src/persistence/telegram-planning-trusted.ts';
import { gogo, productB } from './fixtures.ts';
import { testCritiqueObservationKey, testSealedBoxCodec } from '../fixtures/sealed-box-test-codec.ts';

// TGP-P1b I6d slice 3 (#574, tgp1b-i6d-design.md row 3): the critic observation sealer and opener over the sealed-box
// codec seam, exercised through a TEST DOUBLE codec that, like crypto_box_seal, authenticates nothing outside the message
// (the libsodium codec waits on #591 and the guest-image pin). A swap of key, scope, session, slot or ciphertext never
// opens to an observation the attester could attest; a version no longer held is a durable key_missing (the attester's
// park); a referenced version is retained; without an admitted codec nothing builds.
const environment = 'tg-production';
const requestDigest = 'b'.repeat(64);
const facts = { environment, scope: gogo, attemptId: 'tgp-attempt-' + '1'.repeat(64), turnId: 'tgp-turn-' + '2'.repeat(64),
  slot: `critique-${requestDigest}`, requestDigest, invocationId: 'tgp-invocation-' + '3'.repeat(64),
  sessionId: '00000000-0000-4000-8000-000000000001' };
const receipt = { raw: { source: 'claude_result' as const, eventId: facts.sessionId, usage: { input_tokens: 4 } },
  served: { provider: 'claude', family: 'claude', model: 'claude-fable-5-2' }, servedSource: 'provider_reported' as const,
  providerRequestId: null, completedTurn: true as const };
const { observation } = cliObservation(receipt, { reviews: [{ discipline: 'ba', verdict: 'clear' }], note: 'Kiểm tra giờ mở cửa' });
const v1 = testCritiqueObservationKey('critique-observation-v1', environment, gogo);
const v2 = testCritiqueObservationKey('critique-observation-v2', environment, gogo);
const denied = (code: string) => (error: unknown) => error instanceof DomainDenial && error.message === code;

void test('#574 I6d sealed-box critique observation: opens only against its own key version and durable facts', async () => {
  const sealer = sealedBoxCritiqueObservationSealer(testSealedBoxCodec, critiqueObservationPublicKey(v1));
  const opener = sealedBoxCritiqueObservationOpener(testSealedBoxCodec, { environment, scope: gogo, keys: [v1, v2] });
  const sealed = await sealer.seal(facts, observation);
  assert.equal(sealed.keyId, v1.keyId);
  assert.equal(sealed.digest, canonicalDigest(observation));
  assert.notEqual((await sealer.seal(facts, observation)).ciphertext, sealed.ciphertext);
  assert.deepEqual((await opener.open(sealed, facts)).observation, observation);
  // Swapped key: the header names another held version, or the box was sealed to another version than its header says.
  await assert.rejects(opener.open({ ...sealed, keyId: v2.keyId }, facts), denied('critique_observation_unopened'));
  const toV2 = await sealedBoxCritiqueObservationSealer(testSealedBoxCodec, critiqueObservationPublicKey(v2)).seal(facts, observation);
  await assert.rejects(opener.open({ ...toV2, keyId: v1.keyId }, facts), denied('critique_observation_unopened'));
  // A box that opens under v1 but whose plaintext binds another key ID than its header: only the binding catches it.
  const bound = critiqueObservationPlaintext({ environment, scope: gogo, keyId: v2.keyId }, facts, observation);
  const relabelled = critiqueObservationEnvelope(v1.keyId, bound.digest, testSealedBoxCodec.seal(bound.bytes, v1.publicKey));
  await assert.rejects(opener.open(relabelled, facts), denied('critique_observation_binding'));
  // Swapped scope, session or slot in the durable facts the attester loads.
  for (const changed of [{ scope: productB }, { sessionId: '00000000-0000-4000-8000-000000000002' },
    { slot: `critique-${'c'.repeat(64)}` }, { turnId: 'tgp-turn-' + '9'.repeat(64) }]) {
    await assert.rejects(opener.open(sealed, { ...facts, ...changed }), denied('critique_observation_binding'), JSON.stringify(changed));
  }
  // Swapped ciphertext: a flipped byte, or another session's box under this header.
  const raw = Buffer.from(sealed.ciphertext, 'base64');
  raw[raw.byteLength - 1] = (raw[raw.byteLength - 1] ?? 0) ^ 1;
  await assert.rejects(opener.open({ ...sealed, ciphertext: raw.toString('base64') }, facts), denied('critique_observation_unopened'));
  const other = await sealer.seal({ ...facts, sessionId: '00000000-0000-4000-8000-000000000002' }, observation);
  await assert.rejects(opener.open({ ...sealed, ciphertext: other.ciphertext }, facts), denied('critique_observation_binding'));
  // A sealer refuses facts outside its own environment and Product.
  await assert.rejects(sealer.seal({ ...facts, scope: productB }, observation), denied('critique_observation_binding'));
});

void test('#574 I6d sealed-box critique observation: rotation keeps referenced versions; a missing version parks durably', async () => {
  const old = await sealedBoxCritiqueObservationSealer(testSealedBoxCodec, critiqueObservationPublicKey(v1)).seal(facts, observation);
  // Rotated: new seals use v2; the outstanding v1 envelope still opens while v1 is retained.
  const rotated = sealedBoxCritiqueObservationOpener(testSealedBoxCodec, { environment, scope: gogo, keys: [v1, v2] });
  assert.deepEqual((await rotated.open(old, facts)).observation, observation);
  assert.throws(() => retireCritiqueObservationKey([v1, v2], v1.keyId, [v1.keyId]), denied('critique_observation_key_retained'));
  const remaining = retireCritiqueObservationKey([v1, v2], v1.keyId, [v2.keyId]);
  assert.deepEqual(remaining.map(key => key.keyId), [v2.keyId]);
  // Once v1 is no longer held, its envelope is a durable denial (the attester answers parked), never `unavailable`.
  const without = sealedBoxCritiqueObservationOpener(testSealedBoxCodec, { environment, scope: gogo, keys: remaining });
  await assert.rejects(without.open(old, facts), denied('critique_observation_key_missing'));
});

void test('#574 I6d sealed-box critique observation: key versions carry environment, Product and purpose; no codec, no box', () => {
  const ring = (keys: Parameters<typeof sealedBoxCritiqueObservationOpener>[1]['keys']) =>
    () => sealedBoxCritiqueObservationOpener(testSealedBoxCodec, { environment, scope: gogo, keys });
  for (const keys of [[v1, v1], [{ ...v1, environment: 'tg-other' }], [{ ...v1, scope: productB }], [{ ...v1, purpose: 'snapshot' }],
    [{ ...v1, secretKey: v1.secretKey.subarray(0, 16) }], [{ ...v1, keyId: '' }]]) {
    assert.throws(ring(keys), { message: 'critique_observation_keyring' });
  }
  assert.throws(() => sealedBoxCritiqueObservationSealer(testSealedBoxCodec, { ...critiqueObservationPublicKey(v1), purpose: 'snapshot' }),
    { message: 'critique_observation_keyring' });
  assert.equal(releaseSealedBoxCodec, undefined);
  assert.throws(() => sealedBoxCritiqueObservationSealer(releaseSealedBoxCodec, critiqueObservationPublicKey(v1)),
    { message: 'critique_observation_codec_unavailable' });
  assert.throws(() => sealedBoxCritiqueObservationOpener(releaseSealedBoxCodec, { environment, scope: gogo, keys: [v1] }),
    { message: 'critique_observation_codec_unavailable' });
});
