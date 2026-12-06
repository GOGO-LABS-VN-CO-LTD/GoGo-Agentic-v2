import { execFileSync } from 'node:child_process';
import { setTimeout as sleep } from 'node:timers/promises';
import { z } from 'zod';
import { readManifestZip, manifestLimit } from './manifest-zip.ts';
import { hash, sha } from './contract.ts';
import type { Evaluation, Evidence } from './contract.ts';

export const numericId = z.number().int().positive().max(Number.MAX_SAFE_INTEGER);
const repositoryId = z.object({ id: numericId });
const pullRequestRef = z.object({ ref: z.string(), sha });
export const runSchema = z.object({
  id: numericId, run_attempt: numericId, workflow_id: numericId, path: z.string(),
  event: z.string(), status: z.string(), conclusion: z.string().nullable(), head_sha: sha,
  head_branch: z.string().nullable(), display_title: z.string().optional(),
  pull_requests: z.array(z.object({ number: numericId, head: pullRequestRef, base: pullRequestRef })).optional(),
  repository: repositoryId, head_repository: repositoryId,
});
export const stepSchema = z.object({
  number: numericId, name: z.string().optional(), status: z.string(), conclusion: z.string().nullable(),
});
export const jobSchema = z.object({
  id: numericId, run_id: numericId, run_attempt: numericId.optional(), head_sha: sha,
  name: z.string().optional(),
  check_run_url: z.string(), status: z.string(), conclusion: z.string().nullable(),
  steps: z.array(stepSchema),
});
export type Run = z.infer<typeof runSchema>;
export type Job = z.infer<typeof jobSchema>;

const artifactTransportError = 'Artifact download failed (TransportError)';
const retryableTransportCodes = new Set<string>([
  'EAI_AGAIN', 'ENOTFOUND', 'ECONNABORTED', 'ECONNREFUSED', 'ECONNRESET', 'EPIPE',
  'EHOSTUNREACH', 'ENETDOWN', 'ENETUNREACH', 'ETIMEDOUT',
  'UND_ERR_CONNECT_TIMEOUT', 'UND_ERR_HEADERS_TIMEOUT', 'UND_ERR_SOCKET',
]);
const artifactSchema = z.object({
  id: numericId, name: z.string(), expired: z.boolean(), size_in_bytes: numericId,
  digest: z.string().regex(/^sha256:[0-9a-f]{64}$/),
  workflow_run: z.object({ id: numericId, repository_id: numericId, head_sha: sha }),
});

export function repositoryContext() {
  const repository = z.string().regex(/^[\w.-]+\/[\w.-]+$/).parse(process.env.GITHUB_REPOSITORY);
  const api = z.literal('https://api.github.com').parse(process.env.GITHUB_API_URL);
  const id = numericId.parse(Number(process.env.GITHUB_REPOSITORY_ID));
  return { repository, api, id };
}

async function boundedBody(response: Response, limit: number): Promise<Buffer> {
  if (!response.body) throw new Error('Missing artifact download body');
  const reader = response.body.getReader();
  let length = 0;
  const chunks: Uint8Array[] = [];
  try {
    for (;;) {
      const { done, value } = await reader.read().catch(() => { throw new ArtifactTransportError(artifactTransportError); });
      if (done) break;
      length += value.length;
      if (length > limit) throw new Error('Artifact download is too large');
      chunks.push(value);
    }
  } finally {
    await reader.cancel().catch(() => undefined);
  }
  return Buffer.concat(chunks);
}

class GitHubReadHttpError extends Error {
  readonly retryable: boolean;
  constructor(response: Response, message = 'GitHub metadata request failed') {
    super(`${message} (${response.status})`);
    this.retryable = retryableHttpStatus(response.status) || (response.status === 403 &&
      (response.headers.get('x-ratelimit-remaining') === '0' || response.headers.has('retry-after')));
  }
}

class ArtifactTransportError extends Error {}

function retryableHttpStatus(status: number) {
  return status === 408 || status === 429 || (status >= 500 && status <= 599);
}

function retryableTransport(error: unknown) {
  if (error instanceof DOMException && error.name === 'TimeoutError') return true;
  // Node fetch also uses TypeError for policy failures, including proxy authentication.
  const cause = error instanceof TypeError ? error.cause : undefined;
  return cause instanceof Error && 'code' in cause && typeof cause.code === 'string' &&
    retryableTransportCodes.has(cause.code);
}

export function isRetryableGitHubRead(error: unknown) {
  if (error instanceof GitHubReadHttpError) return error.retryable;
  return error instanceof ArtifactTransportError || retryableTransport(error);
}

export class ReadDeadlineReached extends Error {
  constructor() { super('Publisher deadline reached while reading execution subject'); }
}

export function readTimeoutMs(deadline?: number, delay = 0) {
  const remaining = deadline === undefined ? 30_000 : deadline - Date.now();
  if (remaining <= delay) throw new ReadDeadlineReached();
  return Math.min(30_000, remaining);
}

export class GitHub {
  readonly readDeadline: number | undefined;
  constructor(readDeadline?: number) { this.readDeadline = readDeadline; }

  readonly context = repositoryContext();
  private readonly token = z.string().min(1).parse(process.env.GH_TOKEN);

  private async fetch(path: string, redirect: RequestRedirect = 'error') {
    return fetch(`${this.context.api}/repos/${this.context.repository}${path ? `/${path}` : ''}`, {
      redirect, signal: AbortSignal.timeout(readTimeoutMs(this.readDeadline)),
      headers: { authorization: `Bearer ${this.token}`, accept: 'application/vnd.github+json',
        'x-github-api-version': '2022-11-28' },
    });
  }

  async json(path: string): Promise<unknown> {
    const response = await this.fetch(path);
    if (!response.ok) throw new GitHubReadHttpError(response);
    return response.json();
  }

  async run(id: number) {
    return runSchema.parse(await this.json(`actions/runs/${id}`));
  }

  async jobs(run: Run): Promise<Job[]> {
    const jobs: Job[] = [];
    let total: number | undefined;
    for (let page = 1; page <= 3; page++) {
      const result = z.object({ total_count: z.number().int().nonnegative().max(300), jobs: z.array(jobSchema).max(100) })
        .parse(await this.json(`actions/runs/${run.id}/attempts/${run.run_attempt}/jobs?per_page=100&page=${page}`));
      total ??= result.total_count;
      if (result.total_count !== total || result.jobs.length !== Math.min(100, total - jobs.length)) {
        throw new Error('Incomplete or inconsistent Jobs API pagination');
      }
      jobs.push(...result.jobs);
      if (jobs.length === total) return jobs;
    }
    throw new Error('Too many executor jobs');
  }

  async artifact(run: Run, name: string): Promise<Evidence['request']> {
    const listing = z.object({ total_count: z.number().int().nonnegative(), artifacts: z.array(artifactSchema) })
      .parse(await this.json(`actions/runs/${run.id}/artifacts?name=${encodeURIComponent(name)}&per_page=100`)
        .catch((error: unknown) => {
          if (error instanceof GitHubReadHttpError) throw error;
          if (retryableTransport(error)) throw new ArtifactTransportError('Artifact listing request failed');
          throw new Error('Artifact listing request failed');
        }));
    const entry = listing.artifacts[0];
    if (listing.total_count !== 1 || listing.artifacts.length !== 1 || !entry || entry.name !== name ||
        entry.expired || entry.workflow_run.id !== run.id || entry.workflow_run.repository_id !== this.context.id ||
        entry.workflow_run.head_sha !== run.head_sha || entry.size_in_bytes > manifestLimit) {
      throw new Error('Missing, ambiguous or foreign run artifact');
    }
    let download: Response | undefined;
    for (const delay of [0, 100, 250]) {
      if (delay) {
        readTimeoutMs(this.readDeadline, delay);
        await sleep(delay);
      }
      const redirect = await this.fetch(`actions/artifacts/${entry.id}/zip`, 'manual')
        .catch((error: unknown) => {
          if (retryableTransport(error)) throw new ArtifactTransportError('Artifact redirect request failed');
          throw new Error('Artifact redirect request failed');
        });
      if (retryableHttpStatus(redirect.status)) throw new GitHubReadHttpError(redirect, 'Artifact redirect request failed');
      const location = URL.parse(redirect.headers.get('location') ?? '');
      if (redirect.status !== 302 || location?.protocol !== 'https:' || location.username || location.password) {
        throw new Error('Invalid artifact download redirect');
      }
      // Each attempt uses a fresh signed URL and never sends the job token to storage.
      download = await fetch(location, { redirect: 'error', signal: AbortSignal.timeout(readTimeoutMs(this.readDeadline)) })
        .catch((error: unknown) => {
          if (retryableTransport(error)) return undefined;
          throw new Error(artifactTransportError);
        });
      if (download?.ok) break;
      if (download) {
        void download.body?.cancel().catch(() => undefined);
        const { status } = download;
        if (!retryableHttpStatus(status)) {
          throw new Error(`Artifact download failed (${status})`);
        }
      }
    }
    if (!download?.ok) {
      if (download) throw new GitHubReadHttpError(download, 'Artifact download failed');
      throw new ArtifactTransportError(artifactTransportError);
    }
    const bytes = await boundedBody(download, manifestLimit);
    if (`sha256:${hash(bytes)}` !== entry.digest) throw new Error('GitHub artifact digest mismatch');
    const text = readManifestZip(bytes);
    return { artifact: { runId: run.id, attempt: run.run_attempt, artifactId: entry.id, contentDigest: hash(text) }, text };
  }
}

export function git(directory: string, args: string[], { authenticate = false, maxBuffer = 1024 * 1024, input }: { authenticate?: boolean; maxBuffer?: number; input?: string } = {}) {
  const env: NodeJS.ProcessEnv = { PATH: process.env.PATH, HOME: '/nonexistent', GIT_CONFIG_NOSYSTEM: '1',
    GIT_NO_REPLACE_OBJECTS: '1', GIT_TERMINAL_PROMPT: '0' };
  if (authenticate) {
    const token = z.string().min(1).parse(process.env.GH_TOKEN);
    env.GIT_CONFIG_COUNT = '1';
    env.GIT_CONFIG_KEY_0 = 'http.https://github.com/.extraheader';
    env.GIT_CONFIG_VALUE_0 = `AUTHORIZATION: basic ${Buffer.from(`x-access-token:${token}`).toString('base64')}`;
  }
  return execFileSync('git', args, { cwd: directory, env, maxBuffer, ...(input === undefined ? {} : { input }), timeout: 180_000,
    stdio: ['pipe', 'pipe', 'pipe'] });
}

export function fetchObjects(directory: string, pr: number, shallow = false, target: Evaluation['target'] = 'develop') {
  const { repository } = repositoryContext();
  git(directory, ['init', '--bare', '--template=']);
  git(directory, ['-c', 'fetch.fsckObjects=true', '-c', 'http.followRedirects=false', 'fetch', '--no-tags', '--no-recurse-submodules',
    '--no-write-fetch-head', ...(shallow ? ['--depth=1'] : []),
    `https://github.com/${repository}.git`, `+refs/heads/${target}:refs/admission/target`,
    ...(target === 'master' ? ['+refs/heads/develop:refs/admission/control'] : []),
    `+refs/pull/${numericId.parse(pr)}/head:refs/admission/candidate`], { authenticate: true });
}

export function fetchPinnedCommit(directory: string, sha: string) {
  if (!/^[0-9a-f]{40}$/.test(sha)) throw new Error('Invalid pinned commit');
  const { repository } = repositoryContext();
  git(directory, ['-c', 'fetch.fsckObjects=true', '-c', 'http.followRedirects=false', 'fetch', '--depth=1',
    '--no-tags', '--no-recurse-submodules', '--no-write-fetch-head', `https://github.com/${repository}.git`,
    `+${sha}:refs/admission/replay-base`], { authenticate: true });
  if (git(directory, ['rev-parse', 'refs/admission/replay-base']).toString().trim() !== sha) {
    throw new Error('Replay baseline SHA changed before execution');
  }
}

/** Fetch only protected branch objects for a candidate that is already the protected tip. */
export function fetchTargetObjects(directory: string, target: Evaluation['target'] = 'develop') {
  const { repository } = repositoryContext();
  git(directory, ['init', '--bare', '--template=']);
  git(directory, ['-c', 'fetch.fsckObjects=true', '-c', 'http.followRedirects=false', 'fetch', '--no-tags',
    '--no-recurse-submodules', '--no-write-fetch-head', `https://github.com/${repository}.git`,
    `+refs/heads/${target}:refs/admission/target`,
    ...(target === 'master' ? ['+refs/heads/develop:refs/admission/control'] : [])], { authenticate: true });
}
