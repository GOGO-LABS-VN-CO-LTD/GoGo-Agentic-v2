import { z } from 'zod';

// GitHub App installation tokens are opaque, including the stateless format.
export const githubToken = z.string().min(1).max(4096).regex(/^ghs_[A-Za-z0-9._-]+$/u);

export const githubTokenPattern = /(?:gh[pousr]_|github_pat_)[A-Za-z0-9._-]+/gi;

export function redactGithubTokens(value: string, replacement = '[redacted]'): string {
  return value.replace(githubTokenPattern, replacement);
}
