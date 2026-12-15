import { z } from 'zod';
import { canonicalize } from './digests.ts';
import { digest, id, revision, timestamp, version } from './scope.ts';

const delta = z.strictObject({
  usageAppend: z.strictObject({
    channel: z.literal('worker'), resourceKind: z.literal('usage'), purpose: z.literal('metering'),
  }),
  issueRoot: z.strictObject({
    role: z.literal('owner'), resourceKinds: z.tuple([z.literal('task'), z.literal('usage')]),
  }),
});

export const DeploymentTransitionClaimsSchema = z.strictObject({
  version, action: z.literal('transition-deployment'), environmentId: id, releaseSha: z.string().regex(/^[a-f0-9]{40}$/u),
  fromPolicyDigest: digest, toPolicyDigest: digest, delta,
  runId: id, logicalRunId: id, goalId: id, workflowId: id, workflowLineage: z.uuid(),
  expectedGeneration: revision, planDigest: digest, approvalId: id, nonce: id, expiresAt: timestamp,
}).refine(claims => claims.fromPolicyDigest !== claims.toPolicyDigest, 'transition_policy_unchanged');

export const TelegramTransitionBaselineSchema = z.strictObject({
  scopeId: z.string().min(1), ownerKeyDigest: digest, workerKeyDigest: digest,
  migrationDigest: digest, receiptCount: z.string().regex(/^[1-9]\d*$/u),
  journal: z.strictObject({ sequence: revision, hash: digest }),
});

export const TelegramTransitionDraftSchema = z.strictObject({
  environmentId: id,
  releaseSha: DeploymentTransitionClaimsSchema.shape.releaseSha,
  fromPolicyDigest: digest, toPolicyDigest: digest, bundleDigest: digest, activePath: z.string().min(1),
  baseline: TelegramTransitionBaselineSchema,
  gates: z.strictObject({ planning: z.string().min(1), telegram: z.string().min(1) }),
});

export const TelegramTransitionClaimsSchema = TelegramTransitionDraftSchema.extend({
  version, action: z.literal('transition-telegram-policy'), nonce: id, expiresAt: timestamp,
}).refine(claims => claims.fromPolicyDigest !== claims.toPolicyDigest, 'transition_policy_unchanged');

export const SignedDeploymentTransitionSchema = z.strictObject({
  claims: DeploymentTransitionClaimsSchema,
  signature: z.string().regex(/^[A-Za-z0-9_-]{85}[AQgw]$/u),
});

export const SignedTelegramTransitionSchema = SignedDeploymentTransitionSchema.extend({
  claims: TelegramTransitionClaimsSchema,
});

export type TelegramTransitionBaseline = z.infer<typeof TelegramTransitionBaselineSchema>;
export type SignedTelegramTransition = z.infer<typeof SignedTelegramTransitionSchema>;

export type DeploymentTransitionClaims = z.infer<typeof DeploymentTransitionClaimsSchema>;
export type SignedDeploymentTransition = z.infer<typeof SignedDeploymentTransitionSchema>;

export function deploymentTransitionBytes(claims: DeploymentTransitionClaims | SignedTelegramTransition['claims']) {
  return Buffer.from(canonicalize(claims.version, claims), 'utf8');
}
