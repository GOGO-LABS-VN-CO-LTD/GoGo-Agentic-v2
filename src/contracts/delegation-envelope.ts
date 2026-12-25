// #246 B1a: the Owner-signed delegation envelope (design night/delegation-design.md §4). It lets one pinned issuer
// service grant only the `builder-usage` leaf, within the kit limits the Owner chose
// on 2026-12-24. The Owner signs Ed25519 over the ASCII of the canonical digest, the pilot grant convention.
import { createHash, createPublicKey, sign, verify, type KeyObject } from 'node:crypto';
import { z } from 'zod';
import { canonicalDigest } from './digests.ts';
import { digest, GoalPathSchema, id, ProductSchema, revision, SubjectSchema, timestamp, version } from './scope.ts';

const minute = 60_000;
export const delegationLimitsV1 = Object.freeze({
  maxConcurrentRuns: 1, minWindowMinutes: 30, maxWindowMinutes: 120, maxBuilderTtlMinutes: 24 * 60,
  maxEnvelopeLifetimeMs: 30 * 24 * 60 * minute, maxRevokeTtlMs: 5 * minute,
});

// Canonical JSON keeps array order, so every set is signed in one order: strictly ascending, no duplicates.
const ascending = (values: readonly string[]) => values.every((value, index) => index === 0 || values[index - 1]! < value);
function sortedSet<T extends z.ZodType<string>>(item: T) {
  return z.array(item).min(1).refine(ascending, 'set must be strictly ascending');
}
const positive = z.int().positive().max(Number.MAX_SAFE_INTEGER);
const signature = z.string().regex(/^[A-Za-z0-9_-]{85}[AQgw]$/u);

const roleOperations = {
  builder: ['metering:append'],
  issuer: ['issue:builder-usage'],
} as const;
const operation = z.enum(['issue:builder-usage', 'metering:append']);

const RoleSchema = z.strictObject({
  role: z.enum(['builder', 'issuer']), subject: SubjectSchema, operations: sortedSet(operation),
  keyDigest: digest, custodyRef: id, location: z.literal('mini'), serviceIdentity: id,
});

const permission = z.enum(['contents', 'metadata', 'pull_requests']);
const TargetSchema = z.strictObject({
  scope: ProductSchema, repositoryId: positive,
  repositoryFullName: z.string().regex(/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/u).max(200),
  installationId: positive, baseRef: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9_./-]{0,199}$/u),
  baseSha: z.literal('approved-plan-base'),
  permissions: z.strictObject({ read: sortedSet(permission), write: sortedSet(permission) }),
});

const LimitsSchema = z.strictObject({
  billingAccountId: id, costCenterId: id, capUnit: id, totalCap: positive, windowCap: positive, windowCalls: positive,
  maxConcurrentRuns: z.literal(delegationLimitsV1.maxConcurrentRuns),
  windowMinutes: z.int().min(delegationLimitsV1.minWindowMinutes).max(delegationLimitsV1.maxWindowMinutes),
  builderTtlMinutes: z.int().min(1).max(delegationLimitsV1.maxBuilderTtlMinutes),
}).refine(limits => limits.windowCap <= limits.totalCap, { path: ['windowCap'], message: 'window cap exceeds total cap' });

const LifecycleSchema = z.strictObject({
  renewal: z.literal('equivalent-only'), maxGenerations: z.int().min(0).max(1000), horizon: timestamp,
  revokeAuthority: z.literal('owner'),
  // The deployment kill is the recovery gate: each close fences every older reservation and leaf (0102).
  killGateRef: z.literal('recovery-gate'), failClosed: z.literal(true),
});

const TelegramSchema = z.strictObject({
  botId: id, ownerUserId: id, chatId: id, topicBinding: z.literal('one-goal-per-topic'),
});

const sameSubject = (a: z.infer<typeof SubjectSchema>, b: z.infer<typeof SubjectSchema>) =>
  a.actorId === b.actorId || a.principalId === b.principalId;

export const DelegationEnvelopeSchema = z.strictObject({
  version, action: z.literal('enroll-delegation'), envelopeId: id, revision: positive, previousDigest: digest.nullable(),
  environmentId: id, deploymentId: id, policyDigest: digest, rolePolicyId: id, notBefore: timestamp, expiresAt: timestamp,
  ownerKeyDigest: digest, roles: z.array(RoleSchema).length(2), telegram: TelegramSchema, target: TargetSchema,
  limits: LimitsSchema, lifecycle: LifecycleSchema,
}).superRefine((envelope, context) => {
  const fail = (message: string, path: (string | number)[]) => context.addIssue({ code: 'custom', message, path });
  if ((envelope.revision === 1) !== (envelope.previousDigest === null)) fail('revision chain', ['previousDigest']);
  const start = Date.parse(envelope.notBefore);
  const end = Date.parse(envelope.expiresAt);
  if (!(start < end) || end - start > delegationLimitsV1.maxEnvelopeLifetimeMs) fail('envelope lifetime', ['expiresAt']);
  if (Date.parse(envelope.lifecycle.horizon) > end || Date.parse(envelope.lifecycle.horizon) <= start) {
    fail('renewal horizon', ['lifecycle', 'horizon']);
  }
  const names = envelope.roles.map(role => role.role);
  if (names.join() !== 'builder,issuer') fail('roles must be builder and issuer in order', ['roles']);
  envelope.roles.forEach((role, index) => {
    if (role.operations.join() !== roleOperations[role.role].join()) fail('role operations', ['roles', index, 'operations']);
  });
  // Each purpose has its own principal and its own pin; none reuses the Owner pin.
  for (let a = 0; a < envelope.roles.length; a += 1) {
    const left = envelope.roles[a]!;
    if (left.keyDigest === envelope.ownerKeyDigest) fail('role pin reuses the Owner pin', ['roles', a, 'keyDigest']);
    for (let b = a + 1; b < envelope.roles.length; b += 1) {
      const right = envelope.roles[b]!;
      if (sameSubject(left.subject, right.subject)) fail('roles must be independent principals', ['roles', b, 'subject']);
      if (left.keyDigest === right.keyDigest) fail('roles must have their own pins', ['roles', b, 'keyDigest']);
      if (left.serviceIdentity === right.serviceIdentity || left.custodyRef === right.custodyRef) {
        fail('roles must have their own custody', ['roles', b, 'custodyRef']);
      }
    }
  }
});
export type DelegationEnvelope = z.infer<typeof DelegationEnvelopeSchema>;

export const DelegationRevokeSchema = z.strictObject({
  version, action: z.literal('revoke-delegation'), environmentId: id, envelopeId: id, activeDigest: digest,
  expectedEpoch: revision, commandId: id, issuedAt: timestamp, expiresAt: timestamp,
}).refine(claims => {
  const ttl = Date.parse(claims.expiresAt) - Date.parse(claims.issuedAt);
  return ttl > 0 && ttl <= delegationLimitsV1.maxRevokeTtlMs;
}, { path: ['expiresAt'], message: 'revoke lifetime' });
export type DelegationRevoke = z.infer<typeof DelegationRevokeSchema>;

export const SignedDelegationEnvelopeSchema = z.strictObject({ claims: DelegationEnvelopeSchema, signature });
export const SignedDelegationRevokeSchema = z.strictObject({ claims: DelegationRevokeSchema, signature });

export function delegationEnvelopeDigest(claims: DelegationEnvelope | DelegationRevoke): string {
  return canonicalDigest(claims);
}

export function delegationSigningBytes(claims: DelegationEnvelope | DelegationRevoke): Buffer {
  return Buffer.from(canonicalDigest(claims), 'ascii');
}

export function verifyDelegationSignature(proof: { claims: DelegationEnvelope | DelegationRevoke; signature: string },
  key: KeyObject): boolean {
  return key.asymmetricKeyType === 'ed25519'
    && verify(null, delegationSigningBytes(proof.claims), key, Buffer.from(proof.signature, 'base64url'));
}

// Issuer requests carry references only. Amounts, grantees, claims and deadlines come from authoritative state.
const reference = {
  environmentId: id, envelopeId: id, logicalRunId: id, windowPurpose: z.literal('run'), generation: revision,
  goal: GoalPathSchema,
};
export const DelegationReserveRequestSchema = z.strictObject(reference);
// The claim is resolved from the task; its request ID and lease epoch are named apart and must match it.
export const DelegationIssueRequestSchema = z.strictObject({
  ...reference, taskId: id, claimRequestId: id, leaseEpoch: z.int().nonnegative().max(Number.MAX_SAFE_INTEGER),
});
export type DelegationReserveRequest = z.infer<typeof DelegationReserveRequestSchema>;
export type DelegationIssueRequest = z.infer<typeof DelegationIssueRequestSchema>;

// The issuer service's proof: its DER SPKI (base64url) and an Ed25519 signature over the ASCII of a binding digest.
// PostgreSQL checks that the SPKI is the one the active envelope pins; verifyIssuerProof checks the signature.
export const IssuerProofSchema = z.strictObject({
  spki: z.string().regex(/^[A-Za-z0-9_-]{40,200}$/u), signature,
});
export type IssuerProof = z.infer<typeof IssuerProofSchema>;
export const delegationReserveDigest = (request: DelegationReserveRequest & { approvalId: string; planDigest: string; executionVerdict: string; target: unknown }) =>
  canonicalDigest({ action: 'reserve-delegation', request });
export const delegationIssueDigest = (bindingDigest: string, leaves: readonly [unknown]) =>
  canonicalDigest({ action: 'issue-delegation', bindingDigest, leaves });

export function issuerProof(digestValue: string, key: { privateKey: KeyObject; publicKey: KeyObject }): IssuerProof {
  return {
    spki: key.publicKey.export({ format: 'der', type: 'spki' }).toString('base64url'),
    signature: sign(null, Buffer.from(digestValue, 'ascii'), key.privateKey).toString('base64url'),
  };
}

/** True when `spki` hashes to the pinned key digest and carries a valid Ed25519 signature over `digestValue`. */
export function verifyIssuerProof(digestValue: string, proof: { spki: string; signature: string }, keyDigest: string) {
  try {
    const der = Buffer.from(proof.spki, 'base64url');
    const key = createPublicKey({ key: der, format: 'der', type: 'spki' });
    return key.asymmetricKeyType === 'ed25519' && createHash('sha256').update(der).digest('hex') === keyDigest
      && verify(null, Buffer.from(digestValue, 'ascii'), key, Buffer.from(proof.signature, 'base64url'));
  } catch {
    return false;
  }
}

export const LeafBoundsSchema = z.strictObject({
  now: timestamp, envelopeExpiresAt: timestamp, horizon: timestamp, windowEndsAt: timestamp,
  claimExpiresAt: timestamp.nullable(),
  builderTtlMinutes: z.int().min(1).max(delegationLimitsV1.maxBuilderTtlMinutes),
});
export type LeafBounds = z.infer<typeof LeafBoundsSchema>;

/**
 * Leaf deadline (design §5.3): the builder maximum (24h) and, earlier still, the
 * envelope expiry, the renewal horizon, the prep window and the claim. Returns null when no authority remains.
 * PostgreSQL re-checks the same bounds against its own clock before committing.
 */
export function clampLeafExpiry(input: LeafBounds): string | null {
  const bounds = LeafBoundsSchema.parse(input);
  const now = Date.parse(bounds.now);
  const ttl = bounds.builderTtlMinutes * minute;
  const candidates = [now + ttl, Date.parse(bounds.envelopeExpiresAt), Date.parse(bounds.horizon),
    Date.parse(bounds.windowEndsAt), ...(bounds.claimExpiresAt === null ? [] : [Date.parse(bounds.claimExpiresAt)])];
  const deadline = Math.min(...candidates);
  return deadline > now ? new Date(deadline).toISOString() : null;
}
