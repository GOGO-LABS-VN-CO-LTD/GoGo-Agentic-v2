// Plain-data builders for DelegationEnvelopeV1 (#246 B1a) and V2 (#246 B3). They import no delegation module, so a test that
// uses them fails on the missing schema or entry, not while loading the fixture.
import { sign, type KeyObject } from 'node:crypto';
import { canonicalDigest } from '../../src/contracts/digests.ts';

export type DelegationSubject = { actorId: string; principalId: string };
export type DelegationFixtureInput = {
  environmentId: string; policyDigest: string; rolePolicyId: string; ownerKeyDigest: string;
  scope: { version: 1; kind: 'organization'; organizationId: string; workspaceId: string; productId: string };
  issuer: DelegationSubject; builder: DelegationSubject;
  now: number; issuerKeyDigest?: string;
};

const minute = 60_000;
const hex = (seed: string) => canonicalDigest({ seed });

export function delegationEnvelope(input: DelegationFixtureInput, overrides: Record<string, unknown> = {}) {
  const notBefore = new Date(input.now - minute).toISOString();
  const expiresAt = new Date(input.now + 7 * 24 * 60 * minute).toISOString();
  return {
    version: 1, action: 'enroll-delegation', envelopeId: 'pilot-delegation', revision: 1, previousDigest: null,
    environmentId: input.environmentId, deploymentId: 'mini-pilot', policyDigest: input.policyDigest,
    rolePolicyId: input.rolePolicyId, notBefore, expiresAt, ownerKeyDigest: input.ownerKeyDigest,
    roles: [
      { role: 'builder', subject: input.builder, operations: ['metering:append'], keyDigest: hex('builder'),
        custodyRef: 'mini/builder', location: 'mini', serviceIdentity: 'g5-builder' },
      { role: 'issuer', subject: input.issuer, operations: ['issue:builder-usage'],
        keyDigest: input.issuerKeyDigest ?? hex('issuer'), custodyRef: 'mini/issuer', location: 'mini', serviceIdentity: 'g5-delegation-issuer' },
    ],
    telegram: { botId: 'pilot-bot', ownerUserId: 'owner-user', chatId: 'pilot-chat', topicBinding: 'one-goal-per-topic' },
    target: { scope: input.scope, repositoryId: 1476144936, repositoryFullName: 'GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2-sandbox',
      installationId: 187497840, baseRef: 'refs/heads/main', baseSha: 'approved-plan-base',
      permissions: { read: ['contents', 'metadata', 'pull_requests'], write: ['contents', 'pull_requests'] } },
    limits: { billingAccountId: 'pilot', costCenterId: 'pilot-builder', capUnit: 'usd_micros', totalCap: 20_000_000,
      windowCap: 10_000_000, windowCalls: 40, maxConcurrentRuns: 1, windowMinutes: 120, builderTtlMinutes: 1440 },
    lifecycle: { renewal: 'equivalent-only', maxGenerations: 1, horizon: expiresAt, revokeAuthority: 'owner',
      killGateRef: 'recovery-gate', failClosed: true },
    ...overrides,
  };
}

// #246 B3: DelegationEnvelopeV2 adds the independent verifier role with its own `qa-verify` pin and the verification
// TTL. The builder, issuer and target fields stay those of v1; every role names the purpose its pin signs for.
export type DelegationV2FixtureInput = DelegationFixtureInput & { verifier: DelegationSubject; verifierKeyDigest?: string };
export function delegationEnvelopeV2(input: DelegationV2FixtureInput, overrides: Record<string, unknown> = {}) {
  const v1 = delegationEnvelope(input);
  return {
    ...v1, version: 2,
    roles: [
      { ...v1.roles[0]!, purpose: 'build' },
      { ...v1.roles[1]!, operations: ['issue:builder-usage', 'issue:verification'], purpose: 'delegation-issue' },
      { role: 'verifier', subject: input.verifier, operations: ['verification:record'],
        keyDigest: input.verifierKeyDigest ?? hex('verifier'), custodyRef: 'mini/verifier', location: 'mini',
        serviceIdentity: 'g5-qa-verifier', purpose: 'qa-verify' },
    ],
    limits: { ...v1.limits, verifierTtlMinutes: 30 },
    ...overrides,
  };
}

export function revokeDelegation(input: { environmentId: string; activeDigest: string; expectedEpoch: number; now: number },
  overrides: Record<string, unknown> = {}) {
  return {
    version: 1, action: 'revoke-delegation', environmentId: input.environmentId, envelopeId: 'pilot-delegation',
    activeDigest: input.activeDigest, expectedEpoch: input.expectedEpoch, commandId: 'revoke-' + input.activeDigest.slice(0, 12),
    issuedAt: new Date(input.now - 1_000).toISOString(), expiresAt: new Date(input.now + 4 * minute).toISOString(),
    ...overrides,
  };
}

// Same convention as the pilot grant: Ed25519 over the ASCII of the canonical digest.
export function ownerSigned<T>(claims: T, key: KeyObject) {
  return { claims, signature: sign(null, Buffer.from(canonicalDigest(claims), 'ascii'), key).toString('base64url') };
}
