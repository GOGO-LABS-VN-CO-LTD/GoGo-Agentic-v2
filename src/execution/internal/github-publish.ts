import { execFile } from 'node:child_process';
import { createPublicKey, verify } from 'node:crypto';
import { z } from 'zod';
import { sha256 } from '../../contracts/digests.ts';
import { g5PublishBudgetMs, g5ReceiptBytes, g5Repo, g5Target, g5TokenBundle, githubRepository as repository,
  matchesGitHubRepository as matches, validG5TokenLifetime } from '../g5-installation.ts';
import { withTimeout } from '../../persistence/postgres.ts';
import type { PublishTarget } from './publisher.ts';

const api = 'https://api.github.com';
const httpTimeoutMs = 4_000;
const pushTimeoutMs = 8_000;
const sha = z.string().regex(/^[a-f0-9]{40}$/u);
const remoteBranch = z.object({ ref: z.string(), sha, repo: repository });
const pull = z.object({ number: z.int().positive(), html_url: z.url(), head: remoteBranch, base: remoteBranch });
const installationRepositories = z.object({ total_count: z.literal(1), repositories: z.tuple([repository]) });

export interface InstallationTokens {
  forRepository(target: PublishTarget): Promise<string>;
}

export function githubPublishDeadline<T>(work: () => Promise<T>, operation: 'connect' | 'http' | 'push') {
  // The outer deadline also covers injected adapters.
  const timeoutMs = operation === 'connect' ? 2 * httpTimeoutMs : operation === 'push' ? pushTimeoutMs : httpTimeoutMs;
  return withTimeout(work, timeoutMs, 'github_publish_timeout');
}

type TestReadbackTransport = (path: string, options: RequestInit) => Promise<Response>;

async function request(path: string, token: string, body?: object, testReadback?: TestReadbackTransport) {
  const options: RequestInit = { redirect: 'error', signal: AbortSignal.timeout(httpTimeoutMs), headers: {
    Authorization: 'Bearer ' + token, Accept: 'application/vnd.github+json', 'Content-Type': 'application/json',
    'X-GitHub-Api-Version': '2022-11-28',
  }, ...(body && { method: 'POST', body: JSON.stringify(body) }) };
  return (testReadback ? testReadback(path, options) : fetch(api + path, options)).catch(() => {
    throw new Error('github_publish_unavailable');
  });
}

async function json(response: Response): Promise<unknown> {
  if (!response.ok) throw new Error('github_publish_unavailable');
  return response.json().catch(() => { throw new Error('github_publish_unavailable'); });
}

export async function verifyG5Installation(tokenFile: Buffer, pin: Buffer, timeoutMs: number): Promise<InstallationTokens> {
  try {
    const { token, receipt: { claims, signature } } = g5TokenBundle.parse(JSON.parse(tokenFile.toString('utf8')));
    if (!pin.toString('ascii').startsWith('-----BEGIN PUBLIC KEY-----')) throw new Error('g5_receipt_pin');
    const key = createPublicKey({ key: pin, format: 'pem' });
    if (key.asymmetricKeyType !== 'ed25519' || claims.tokenDigest !== sha256(token)
        || !verify(null, g5ReceiptBytes(claims), key, Buffer.from(signature, 'base64url'))) throw new Error('g5_receipt_binding');
    const mintedAt = Date.parse(claims.mintedAt);
    const expiresAt = Date.parse(claims.expiresAt);
    const hasTime = (minimum: number) => validG5TokenLifetime(mintedAt, expiresAt, Date.now(), minimum);
    const minimum = timeoutMs + g5PublishBudgetMs;
    if (!hasTime(minimum)) throw new Error('g5_token_ttl');
    await githubPublishDeadline(async () => {
      const response = await request('/installation/repositories?per_page=2', token);
      const result = installationRepositories.parse(await json(response));
      if (response.headers.has('link') || !matches(result.repositories[0], g5Target)) throw new Error('g5_token_scope');
    }, 'http');
    if (!hasTime(minimum)) throw new Error('g5_token_ttl');

    return {
      forRepository(target) {
        if (target.installationId !== g5Target.installationId
            || !matches(g5Repo, target)
            || !hasTime(g5PublishBudgetMs)) return Promise.reject(new Error('g5_installation_token_unavailable'));
        return Promise.resolve(token);
      },
    };
  } catch {
    throw new Error('g5_installation_token_unavailable');
  }
}

function githubRepository(tokens: InstallationTokens, testReadback?: TestReadbackTransport) {
  const get = (path: string, token: string) => request(path, token, undefined, testReadback);
  return async (target: PublishTarget) => {
    const token = await tokens.forRepository(target);
    const slug = `${target.owner}/${target.repo}`;
    const path = '/repos/' + slug;
    if (!matches(repository.parse(await json(await get(path, token))), target)) {
      throw new Error('github_repository_mismatch');
    }
    return {
      async readRef(ref: string) {
        const name = ref.replace(/^refs\//u, '').split('/').map(encodeURIComponent).join('/');
        const response = await get(`${path}/git/ref/${name}`, token);
        if (response.status === 404) return null;
        const result = z.object({ ref: z.literal(ref), object: z.object({ type: z.literal('commit'), sha }) }).parse(await json(response));
        return result.object.sha;
      },
      async findPulls(head: string, base: string) {
        const query = new URLSearchParams({ head: target.owner + ':' + head, state: 'all', per_page: '2' });
        const response = await get(`${path}/pulls?${query}`, token);
        const values = z.array(pull).parse(await json(response));
        if (response.headers.has('link') || values.length > 1) throw new Error('github_pr_binding_mismatch');
        return values.map(value => {
          const url = new URL(value.html_url);
          if (value.head.ref !== head || value.base.ref !== base || !matches(value.head.repo, target)
              || !matches(value.base.repo, target) || url.origin !== 'https://github.com'
              || url.pathname.toLowerCase() !== `/${slug}/pull/${value.number}`.toLowerCase()) throw new Error('github_pr_binding_mismatch');
          return { number: value.number, url: value.html_url, sha: value.head.sha };
        });
      },
      async readCommit(oid: string, file: string) {
        const response = await get(`${path}/commits/${sha.parse(oid)}`, token);
        const commit = z.object({ sha: z.literal(oid), parents: z.array(z.object({ sha })),
          files: z.array(z.object({ filename: z.string(), previous_filename: z.string().optional() })) }).parse(await json(response));
        if (response.headers.has('link') || commit.files.length !== 1 || commit.files[0]?.filename !== file
            || commit.files[0].previous_filename !== undefined) throw new Error('github_commit_files_mismatch');
        const name = file.split('/').map(encodeURIComponent).join('/');
        const blob = z.object({ type: z.literal('file'), path: z.literal(file), encoding: z.literal('base64'),
          content: z.string(), size: z.int().nonnegative().max(1024) }).parse(
          await json(await get(`${path}/contents/${name}?ref=${oid}`, token)));
        const content = Buffer.from(blob.content, 'base64');
        if (content.length !== blob.size) throw new Error('github_content_binding_mismatch');
        return { parents: commit.parents.map(parent => parent.sha), content: content.toString('utf8') };
      },
      async push(root: string, ref: string, expectedOld: null, oid: string) {
        const auth = Buffer.from('x-access-token:' + token).toString('base64');
        const args = ['-C', root, 'push', '--no-verify', `--force-with-lease=${ref}:${expectedOld ?? ''}`, '--',
          `https://github.com/${slug}.git`, `${sha.parse(oid)}:${ref}`];
        await new Promise<void>((resolve, reject) => {
          execFile('git', args, { timeout: pushTimeoutMs, killSignal: 'SIGKILL', env: { PATH: '/usr/bin:/bin',
            GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null', GIT_TERMINAL_PROMPT: '0',
            GIT_CONFIG_COUNT: '3', GIT_CONFIG_KEY_0: `http.https://github.com/${slug}.git.extraHeader`,
            GIT_CONFIG_VALUE_0: 'Authorization: Basic ' + auth, GIT_CONFIG_KEY_1: 'http.followRedirects',
            GIT_CONFIG_VALUE_1: 'false', GIT_CONFIG_KEY_2: 'credential.helper', GIT_CONFIG_VALUE_2: '' } },
          error => { if (error) reject(new Error('github_push_unconfirmed')); else resolve(); });
        });
      },
      async createPull(head: string, base: string) {
        await json(await request(path + '/pulls', token, { head, base, title: 'Implement approved GoGo change' }));
      },
    };
  };
}

export function sandboxGitHub(tokens: InstallationTokens) {
  return githubRepository(tokens);
}

export function sandboxGitHubReadback(tokens: InstallationTokens, testReadback?: TestReadbackTransport) {
  const scopedTokens: InstallationTokens = {
    async forRepository(target) {
      const token = await tokens.forRepository(target);
      const response = await request('/installation/repositories?per_page=2', token, undefined, testReadback);
      const scope = z.object({ total_count: z.literal(1), repositories: z.tuple([repository]) }).safeParse(await json(response));
      if (!scope.success || response.headers.has('link') || !matches(scope.data.repositories[0], target)) {
        throw new Error('github_token_scope_mismatch');
      }
      return token;
    },
  };
  const connect = githubRepository(scopedTokens, testReadback);
  return async (target: PublishTarget, ref: string, file: string, oid: string, base: string) => {
    const remote = await connect(target);
    const [refSha, pulls] = await Promise.all([
      remote.readRef(ref), remote.findPulls(ref.slice('refs/heads/'.length), base),
    ]);
    const commit = refSha === oid ? await remote.readCommit(oid, file) : { parents: [], content: '' };
    return { refSha, pulls, ...commit };
  };
}
