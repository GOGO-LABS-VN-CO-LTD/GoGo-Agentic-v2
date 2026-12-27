import { z } from 'zod';
import { canonicalDigest, canonicalize } from '../contracts/digests.ts';
import { deny, digest, id, ScopeSchema, sameScope } from '../contracts/scope.ts';
import { critiqueObservationPurpose, CritiqueObservationEnvelope, CritiqueObservationFacts } from './critique-observation-wire.ts';
import type { Scope } from '../contracts/scope.ts';
import { ClaimedObservation } from '../persistence/telegram-planning-trusted.ts';

// TGP-P1b I6c-2 (#574, tgp1b-obskey-decision.md option 3, tgp1b-sealbox-decision.md (a)): the critic observation envelope
// v1 and its two-function port. The CLI supervisor seals the ClaimedObservation it observed itself to the attester's
// public key; only the attester opens it. The codec (libsodium crypto_box_seal / crypto_box_seal_open, ruling (a)) sits
// behind `CritiqueObservationSealer` / `CritiqueObservationOpener`: everything codec-independent lives here, so the
// binding comparison, the digests and the wire format are one implementation whatever box produced the bytes.
// * Wire: strict JSON `{version:1, keyId, digest, ciphertext}`; `digest` = canonicalDigest(observation), lowercase hex;
//   `ciphertext` canonical padded standard Base64 of the codec's output, stored verbatim.
// * Plaintext: UTF-8 of `canonicalize(1, {binding, observation})`; the binding carries every durable fact the attester
//   compares on open (header, keyring environment and scope, the slot's own turn, request, invocation and session).
// Sender provenance is the supervisor-only transaction (0133) that commits the envelope with the session's receipt:
// anyone holding the public key can seal.
export { critiqueObservationPurpose, CritiqueObservationEnvelope, CritiqueObservationFacts } from './critique-observation-wire.ts';
const Binding = z.strictObject({ version: z.literal(1), keyId: id, environment: id, purpose: z.literal(critiqueObservationPurpose),
  scope: ScopeSchema, attemptId: id, turnId: id, slot: z.string(), requestDigest: digest, invocationId: id, sessionId: id, digest });
const Plaintext = z.strictObject({ binding: Binding, observation: ClaimedObservation });

export type OpenedCritiqueObservation = Readonly<{ observation: ClaimedObservation; observationDigest: string; outputDigest: string }>;
// The supervisor's half: seal to the pinned public key of one key ID (its environment and scope).
export type CritiqueObservationSealer = Readonly<{
  environment: string; scope: Scope;
  seal(facts: CritiqueObservationFacts, observation: unknown): Promise<CritiqueObservationEnvelope>;
}>;
// The attester's half: open a stored envelope by its stored key ID, compared with independently loaded durable facts.
// A key version no longer held parks as `critique_observation_key_missing` (never a redispatch).
export type CritiqueObservationOpener = Readonly<{
  environment: string; scope: Scope;
  open(envelope: unknown, expected: CritiqueObservationFacts): Promise<OpenedCritiqueObservation>;
}>;

// The plaintext bytes and header digest a sealer encrypts for one key ID.
export function critiqueObservationPlaintext(pin: Readonly<{ environment: string; scope: Scope; keyId: string }>,
  factsInput: CritiqueObservationFacts, observationInput: unknown) {
  const facts = CritiqueObservationFacts.parse(factsInput);
  const observation = ClaimedObservation.parse(observationInput);
  if (facts.environment !== pin.environment || !sameScope(facts.scope, pin.scope) || facts.slot !== `critique-${facts.requestDigest}`) {
    return deny('critique_observation_binding');
  }
  const observed = canonicalDigest(observation);
  const binding = Binding.parse({ version: 1, keyId: id.parse(pin.keyId), purpose: critiqueObservationPurpose, ...facts, digest: observed });
  return { digest: observed, bytes: new Uint8Array(Buffer.from(canonicalize(1, { binding, observation }), 'utf8')) };
}

export function critiqueObservationEnvelope(keyId: string, observed: string, ciphertext: Uint8Array): CritiqueObservationEnvelope {
  return CritiqueObservationEnvelope.parse({ version: 1, keyId, digest: observed, ciphertext: Buffer.from(ciphertext).toString('base64') });
}

// Parses a stored envelope (strict wire v1) before any key lookup.
export function parseCritiqueObservationEnvelope(value: unknown) {
  return CritiqueObservationEnvelope.safeParse(value).data ?? deny('critique_observation_envelope');
}

// After the codec opened the box: the plaintext must be canonical, its binding equal to the header, the opener's environment
// and scope and the expected durable facts field by field, and the observation's digest equal to both header and binding.
export function verifyCritiqueObservation(opener: Pick<CritiqueObservationOpener, 'environment' | 'scope'>,
  envelope: CritiqueObservationEnvelope, expectedInput: CritiqueObservationFacts, opened: Uint8Array): OpenedCritiqueObservation {
  const expected = CritiqueObservationFacts.parse(expectedInput);
  if (expected.environment !== opener.environment || !sameScope(expected.scope, opener.scope)) return deny('critique_observation_binding');
  let parsed: z.infer<typeof Plaintext>;
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(opened);
    parsed = Plaintext.parse(JSON.parse(text));
  } catch { return deny('critique_observation_plaintext'); }
  const { binding, observation } = parsed;
  if (canonicalize(1, { binding, observation }) !== text) return deny('critique_observation_plaintext');
  const observed = canonicalDigest(observation);
  const { keyId, digest: boundDigest, environment, scope, attemptId, turnId, slot, requestDigest, invocationId, sessionId } = binding;
  const bound = { environment, scope, attemptId, turnId, slot, requestDigest, invocationId, sessionId };
  if (keyId !== envelope.keyId || boundDigest !== envelope.digest || observed !== envelope.digest
      || canonicalDigest(bound) !== canonicalDigest(expected)) return deny('critique_observation_binding');
  return { observation, observationDigest: observed, outputDigest: canonicalDigest(observation.output) };
}
