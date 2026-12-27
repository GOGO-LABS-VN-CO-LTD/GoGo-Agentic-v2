import { z } from 'zod';
import { digest, id, ScopeSchema } from '../contracts/scope.ts';

// TGP-P1b I6c-2 (#574): the critic observation envelope v1 wire and the durable facts it binds (no codec, no observation
// schema: the supervisor's journal and the port both import it; see critique-observation-port.ts).
export const critiqueObservationPurpose = 'critique-observation';
const maxCiphertext = 8 * 1024 * 1024;

const base64 = z.string().min(4).max(maxCiphertext).refine(value => /^[A-Za-z0-9+/]*={0,2}$/u.test(value) && value.length % 4 === 0
  && Buffer.from(value, 'base64').toString('base64') === value, 'ciphertext_not_canonical_base64');
export const CritiqueObservationEnvelope = z.strictObject({ version: z.literal(1), keyId: id, digest, ciphertext: base64 });
export type CritiqueObservationEnvelope = z.infer<typeof CritiqueObservationEnvelope>;

// The durable facts an envelope is bound to.
export const CritiqueObservationFacts = z.strictObject({ environment: id, scope: ScopeSchema, attemptId: id, turnId: id,
  slot: z.string().regex(/^critique-[0-9a-f]{64}$/u), requestDigest: digest, invocationId: id, sessionId: id });
export type CritiqueObservationFacts = z.infer<typeof CritiqueObservationFacts>;
