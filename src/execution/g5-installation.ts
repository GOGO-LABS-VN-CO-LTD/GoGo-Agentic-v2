import { z } from 'zod';
import { canonicalDigest } from '../contracts/digests.ts';
import { githubToken } from '../contracts/github.ts';

export const g5AppId = 5992876;
export const g5CredentialRef = 'g5-sandbox-app';
export const g5Target = { repositoryId: 1476144936, installationId: 187497840,
  owner: 'GOGO-LABS-VN-CO-LTD', repo: 'GoGo-Agentic-v2-sandbox' } as const;
export const g5Repo = { id: g5Target.repositoryId, full_name: g5Target.owner + '/' + g5Target.repo } as const;
export const g5TokenPurpose = 'g5-github-installation-token-v1';
export const g5TokenMaxLifetimeMs = 3_600_000;
export const g5PublishBudgetMs = 120_000;
export const g5WritePermissions = { contents: 'write', pull_requests: 'write' } as const;

export const githubRepository = z.object({ id: z.int().positive(), full_name: z.string() });
export const g5TokenPermissions = z.strictObject({
  contents: z.literal(g5WritePermissions.contents), pull_requests: z.literal(g5WritePermissions.pull_requests),
  metadata: z.literal('read').optional(),
});
export { githubToken };
export const g5ReceiptClaims = z.strictObject({
  purpose: z.literal(g5TokenPurpose), appId: z.literal(g5AppId), installationId: z.literal(g5Target.installationId),
  repository: z.strictObject({ id: z.literal(g5Repo.id), full_name: z.literal(g5Repo.full_name) }),
  permissions: g5TokenPermissions, tokenDigest: z.string().regex(/^[a-f0-9]{64}$/u),
  mintedAt: z.iso.datetime(), expiresAt: z.iso.datetime(),
});
export const g5TokenBundle = z.strictObject({
  token: githubToken,
  receipt: z.strictObject({ claims: g5ReceiptClaims, signature: z.string().regex(/^[A-Za-z0-9_-]{86}$/u) }),
});

export function g5ReceiptBytes(claims: z.infer<typeof g5ReceiptClaims>): Buffer {
  return Buffer.from(canonicalDigest(claims), 'ascii');
}

export function matchesGitHubRepository(repo: z.infer<typeof githubRepository>,
  target: { repositoryId: number; owner: string; repo: string }): boolean {
  return repo.id === target.repositoryId && repo.full_name.toLowerCase() === (target.owner + '/' + target.repo).toLowerCase();
}

export function validG5TokenLifetime(mintedAt: number, expiresAt: number, now: number, minimumRemainingMs: number): boolean {
  return mintedAt <= now && expiresAt > now && expiresAt - mintedAt <= g5TokenMaxLifetimeMs
    && expiresAt - now >= minimumRemainingMs;
}
