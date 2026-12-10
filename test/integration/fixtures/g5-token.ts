import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import type { G5Manifest } from '../../../src/entry/g5-attempt-contracts.ts';
import type { PublishTarget } from '../../../src/execution/internal/publisher.ts';
import type { ControlReadback } from '../../../tools/g5-pilot-attempt.ts';
import { canonicalDigest } from '../../../src/contracts/digests.ts';

export const fixtureToken = `ghs_5992876_${'a'.repeat(36)}.${'b'.repeat(128)}.${'fixture-installation-token'.padEnd(342, 'c')}`;
export const invalidInstallationTokens = {
  'invalid character': 'ghs_header.payload+signature',
  'space': 'ghs_header.payload signature',
  'newline': 'ghs_header.payload\nsignature',
  'trailing newline': 'ghs_header.payload.signature\n',
  'too long': 'ghs_' + 'a'.repeat(4093),
  'wrong prefix': 'ghp_header.payload.signature',
  'missing suffix': 'ghs_',
} as const;
export const fixtureBasic = Buffer.from('x-access-token:' + fixtureToken).toString('base64');
export const fixtureRepo = { id: 1476144936, full_name: 'GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2-sandbox' };

export function fixtureInstallation(now = Date.now()) {
  const key = generateKeyPairSync('ed25519');
  const claims = {
    purpose: 'g5-github-installation-token-v1', appId: 5992876, installationId: 187497840, repository: fixtureRepo,
    permissions: { contents: 'write', pull_requests: 'write', metadata: 'read' },
    tokenDigest: createHash('sha256').update(fixtureToken).digest('hex'),
    mintedAt: new Date(now).toISOString(), expiresAt: new Date(now + 3_600_000).toISOString(),
  };
  return {
    claims,
    pin: key.publicKey.export({ type: 'spki', format: 'pem' }),
    bundle: (overrides: Partial<Omit<typeof claims, 'permissions'>> & { permissions?: Record<string, string> } = {}, token = fixtureToken) => {
      const signed = { ...claims, ...overrides };
      return JSON.stringify({ token, receipt: { claims: signed,
        signature: sign(null, Buffer.from(canonicalDigest(signed), 'ascii'), key.privateKey).toString('base64url') } }) + '\n';
    },
  };
}

export function githubReadbackRoutes(write: NonNullable<G5Manifest['request']['write']>, target: PublishTarget,
  remote: Awaited<ReturnType<ControlReadback>>, preparedSha: string) {
  const { file, baseRef, baseSha, key } = write;
  const ref = 'refs/heads/g5/' + canonicalDigest({ repositoryId: target.repositoryId, key });
  const head = ref.slice('refs/heads/'.length);
  const base = baseRef.slice('refs/heads/'.length);
  const repo = { id: target.repositoryId, full_name: target.owner + '/' + target.repo };
  const path = '/repos/' + repo.full_name;
  const [pull] = remote.pulls;

  const blob = Buffer.from(remote.content);
  return new Map<string, unknown>([
    ['/installation/repositories?per_page=2', { total_count: 1, repositories: [repo] }],
    [path, repo],
    [path + '/git/ref/' + ref.slice('refs/'.length), remote.refSha && { ref, object: { type: 'commit', sha: remote.refSha } }],
    [path + '/pulls?' + new URLSearchParams({ head: target.owner + ':' + head, state: 'all', per_page: '2' }).toString(), pull ? [{
      number: pull.number, html_url: pull.url, head: { ref: head, sha: pull.sha, repo }, base: { ref: base, sha: baseSha, repo },
    }] : []],
    [path + '/commits/' + preparedSha, { sha: preparedSha, parents: remote.parents.map(sha => ({ sha })), files: [{ filename: file }] }],
    [path + '/contents/' + file + '?ref=' + preparedSha, {
      type: 'file', path: file, encoding: 'base64', content: blob.toString('base64'), size: blob.length,
    }],
  ]);
}
