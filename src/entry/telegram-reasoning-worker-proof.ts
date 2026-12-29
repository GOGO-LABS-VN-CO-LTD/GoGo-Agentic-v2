import { rolePolicyDigest } from '../contracts/policy.ts';
import { sameScope, sameSubject } from '../contracts/scope.ts';
import { SignedIdentityProofSchema, signedIdentityProofValid } from '../contracts/worker-proof.ts';
import { parseG5WorkerPublicKey } from '../persistence/g5-owner-key.ts';
import type { CredentialVerifier } from '../persistence/policy.ts';
import type { TelegramProductionConfig } from './telegram-production-config.ts';

// I6d 5b-2A (tgp1b-i6d5b2-ruling.md Q1b): the production Telegram reasoning worker's credential verifier. The credential
// is the signed Ed25519 worker proof read from the reasoning custody (`reasoning.worker.credentialFile`); the issuer's
// public key is pinned in the root-owned config (`reasoning.worker.proofPublicKeySpkiPem`). Every call (readiness and the
// runtime's own resolution) re-checks the signature, a remaining lifetime in (0, 30 min], and each claim against the
// commission: channel `worker`, the commissioned externalId and subject, this Product, environment and role policy. The
// identity it answers carries the signed sessionId. The control process holds its own proof and UID; both name
// `claims.worker` of the signed planning manifest (doctor). Any mismatch refuses with one code and no claim text.
export const telegramReasoningWorkerCredentialCode = 'telegram_reasoning_worker_credential';

function refuse(): never {
  throw new Error(telegramReasoningWorkerCredentialCode);
}

export function telegramReasoningWorkerVerifier(config: TelegramProductionConfig, now: () => number = Date.now): CredentialVerifier<string> {
  const commission = config.reasoning;
  if (!commission) throw new Error('telegram_production_config');
  const { worker } = commission;
  const key = parseG5WorkerPublicKey(Buffer.from(worker.proofPublicKeySpkiPem, 'utf8'));
  const policyDigest = rolePolicyDigest(config.rolePolicy);
  const subject = Object.freeze({ actorId: worker.actorId, principalId: worker.principalId });
  return credential => {
    let parsed: unknown;
    try { parsed = JSON.parse(credential); } catch { return refuse(); }
    const proof = SignedIdentityProofSchema.safeParse(parsed).data ?? refuse();
    const { claims } = proof;
    if (claims.channel !== 'worker' || claims.externalId !== worker.externalId || !sameSubject(claims.subject, subject)
        || !sameScope(claims.scope, config.scope) || claims.environmentId !== config.environmentId
        || claims.policyDigest !== policyDigest || !signedIdentityProofValid(key, proof, now())) return refuse();
    return Promise.resolve({ channel: 'worker' as const, externalId: claims.externalId, sessionId: claims.sessionId });
  };
}
