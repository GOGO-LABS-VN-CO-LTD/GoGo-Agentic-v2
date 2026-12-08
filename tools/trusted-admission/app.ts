import { createPrivateKey, sign } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import { z } from 'zod';
import { githubToken } from '../../src/contracts/github.ts';
import { canonicalDifferences, canonicalExternalId, canonicalRun, checkRunSchema, parseDecision } from './ledger.ts';
import type { CheckRun } from './ledger.ts';

/**
 * `gogo-admission` App credentials (O-1). The private key exists only in environment
 * `trusted-admission` and is read by the publisher process alone; it is never written to an
 * output, file or log. The installation token stays in memory and is scoped to checks:write
 * on this one repository.
 */
type Fetch = typeof fetch;
const id = z.number().int().positive().max(Number.MAX_SAFE_INTEGER);
const api = 'https://api.github.com';
const headers = { accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28' };
const checkVisibilityBudgetMs = 8_000;
const sleep = (ms: number) => new Promise<void>(resolve => setTimeout(resolve, ms));

const base64url = (value: Buffer | string) => Buffer.from(value).toString('base64url');

/** RS256 App JWT, backdated 60 s for clock drift and valid for 9 minutes (GitHub caps at 10). */
export function appJwt(appId: number, privateKeyPem: string, now: Date): string {
  const key = createPrivateKey(privateKeyPem);
  if (key.asymmetricKeyType !== 'rsa') throw new Error('App private key must be RSA');
  const iat = Math.floor(now.getTime() / 1000) - 60;
  const unsigned = `${base64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }))}.${
    base64url(JSON.stringify({ iat, exp: iat + 600 - 60, iss: String(id.parse(appId)) }))}`;
  return `${unsigned}.${base64url(sign('RSA-SHA256', Buffer.from(unsigned), key))}`;
}

/** Retry metadata for an idempotent corrective PATCH. Never automatically replay a POST. */
export class RetryableChecksError extends Error {
  readonly retryAt: number;
  constructor(message: string, retryAt: number) {
    super(message);
    this.retryAt = retryAt;
  }
}

class GitHubNotFound extends Error {}

async function call(fetcher: Fetch, url: string, authorization: string,
  init: { method?: string; body?: unknown } = {}) {
  const response = await fetcher(url, {
    method: init.method ?? 'GET', redirect: 'error', signal: AbortSignal.timeout(30_000),
    headers: { ...headers, authorization, ...(init.body === undefined ? {} : { 'content-type': 'application/json' }) },
    ...(init.body === undefined ? {} : { body: JSON.stringify(init.body) }),
  }).catch(() => { throw new RetryableChecksError('GitHub App transport failed', Date.now() + 1000); });
  const retry = response.headers.get('retry-after');
  const exhausted = response.headers.get('x-ratelimit-remaining') === '0';
  const limited = response.status === 429 || (response.status === 403 && (exhausted || retry !== null));
  if (limited || response.status === 408 || response.status >= 500) {
    const now = Date.now();
    const reset = response.headers.get('x-ratelimit-reset');
    const after = retry !== null && /^\d+$/.test(retry) ? now + Number(retry) * 1000 : 0;
    const until = exhausted && reset !== null && /^\d+$/.test(reset) ? Number(reset) * 1000 : 0;
    const retryAt = Math.max(after, until) || now + (limited ? 60_000 : 1000);
    throw new RetryableChecksError(`GitHub App request failed (${response.status})`, retryAt);
  }
  if (response.status === 404) throw new GitHubNotFound('GitHub App request failed (404)');
  if (!response.ok) throw new Error(`GitHub App request failed (${response.status})`);
  return response.json() as Promise<unknown>;
}

/** Exchange the App JWT for an installation token restricted to checks:write on one repository. */
export async function installationToken(
  fetcher: Fetch, appId: number, privateKeyPem: string, repository: string, repositoryId: number, now: Date,
): Promise<string> {
  const jwt = `Bearer ${appJwt(appId, privateKeyPem, now)}`;
  const installation = z.object({ id, app_id: z.literal(appId) })
    .parse(await call(fetcher, `${api}/repos/${repository}/installation`, jwt));
  const granted = z.object({
    token: githubToken,
    permissions: z.strictObject({ checks: z.literal('write'), metadata: z.literal('read').optional() }),
    repositories: z.array(z.object({ id: z.literal(repositoryId) })).length(1),
  }).parse(await call(fetcher, `${api}/app/installations/${installation.id}/access_tokens`, jwt, {
    method: 'POST', body: { repository_ids: [repositoryId], permissions: { checks: 'write' } },
  }));
  return granted.token;
}

export type CheckWrite = {
  name: string;
  external_id: string;
  conclusion: 'success' | 'failure' | 'neutral' | null;
  title: string;
  summary: string;
};

/** The only GitHub surface the publisher writes through. Tests substitute an in-memory fake. */
export interface ChecksApi {
  readonly repoApi: string;
  /** Every check run of the pinned App with this name on the SHA (filter=all, full pagination). */
  list(sha: string, name: string): Promise<CheckRun[]>;
  /** An acknowledged write can retry a read of a journaled predecessor within its visibility budget. */
  get(checkRunId: number, isStale?: (run: CheckRun) => Promise<boolean>): Promise<CheckRun>;
  create(sha: string, body: CheckWrite): Promise<CheckRun>;
  update(checkRunId: number, body: CheckWrite, previous?: CheckRun): Promise<CheckRun>;
}

// Explicit fields, no parameter properties: Node 22 strip-only type stripping rejects them (TA3-F-01).
export class RestChecks implements ChecksApi {
  readonly repoApi: string;
  private readonly fetcher: Fetch;
  private readonly appId: number;
  private readonly readToken: string;
  private readonly writeToken: string | null;
  private readonly visibility = new Map<number, { deadline: number; previous?: CheckRun }>();

  constructor(fetcher: Fetch, repository: string, appId: number, readToken: string, writeToken: string | null) {
    this.repoApi = `${api}/repos/${repository}`;
    this.fetcher = fetcher;
    this.appId = appId;
    this.readToken = readToken;
    this.writeToken = writeToken;
  }

  async list(sha: string, name: string): Promise<CheckRun[]> {
    const runs: CheckRun[] = [];
    let total: number | undefined;
    for (let page = 1; page <= 10; page++) {
      const query = new URLSearchParams({ check_name: name, filter: 'all', app_id: String(this.appId),
        per_page: '100', page: String(page) });
      const result = z.object({ total_count: z.number().int().nonnegative().max(1000), check_runs: z.array(checkRunSchema) })
        .parse(await call(this.fetcher, `${this.repoApi}/commits/${sha}/check-runs?${query}`, `Bearer ${this.readToken}`));
      total ??= result.total_count;
      if (result.total_count !== total || result.check_runs.length !== Math.min(100, total - runs.length)) {
        throw new Error('Incomplete or inconsistent check-run pagination');
      }
      runs.push(...result.check_runs);
      if (runs.length === total) return runs;
    }
    throw new Error('Too many check runs for one SHA');
  }

  async get(checkRunId: number, isStale?: (run: CheckRun) => Promise<boolean>): Promise<CheckRun> {
    const url = `${this.repoApi}/check-runs/${id.parse(checkRunId)}`;
    const visibility = this.visibility.get(checkRunId);
    const deadline = visibility?.deadline ?? 0;
    for (let delay = 100; ; delay = Math.min(delay * 2, 1000)) {
      const result = await call(this.fetcher, url, `Bearer ${this.readToken}`)
        .then(data => checkRunSchema.parse(data)).catch((error: unknown) => {
          if (error instanceof GitHubNotFound) return error;
          throw error;
        });
      if (!(result instanceof GitHubNotFound)) {
        const previous = visibility?.previous;
        const unchanged = previous && (isDeepStrictEqual(previous, result) || canonicalDifferences(previous, result).length === 0);
        if (!unchanged && !(visibility && isStale && await isStale(result))) return result;
      }
      if (performance.now() + delay < deadline) {
        await sleep(delay);
        if (performance.now() < deadline) continue;
      }
      if (result instanceof GitHubNotFound) throw result;
      return result; // Let the caller report its normal read-back mismatch.
    }
  }

  private body(body: CheckWrite) {
    return { name: body.name, external_id: body.external_id, output: { title: body.title, summary: body.summary },
      ...(body.conclusion === null ? { status: 'queued' } :
        { status: 'completed', conclusion: body.conclusion, completed_at: new Date().toISOString() }) };
  }

  private token(): string {
    if (!this.writeToken) throw new Error('App installation token is not provisioned');
    return `Bearer ${this.writeToken}`;
  }

  private acknowledge(run: CheckRun, body: CheckWrite, sha: string | undefined, checkRunId?: number,
    previous?: CheckRun): CheckRun {
    this.visibility.delete(checkRunId ?? run.id);
    if (run.app?.id === this.appId && run.url === `${this.repoApi}/check-runs/${run.id}` &&
        run.name === body.name && run.external_id === body.external_id &&
        (sha === undefined || run.head_sha === sha) && (checkRunId === undefined || run.id === checkRunId)) {
      const decision = body.external_id === canonicalExternalId ? parseDecision(body.summary) : null;
      if (body.external_id === canonicalExternalId &&
          (!decision || canonicalDifferences(canonicalRun(this.repoApi, this.appId, run.id, decision), run).length)) {
        return run;
      }
      const deadline = performance.now() + checkVisibilityBudgetMs;
      const before = previous && parseDecision(previous.output.summary);
      const stale = previous && before && decision && before.generation < decision.generation &&
        before.repositoryId === decision.repositoryId && before.target === decision.target &&
        previous.head_sha === run.head_sha && previous.name === run.name &&
        canonicalDifferences(canonicalRun(this.repoApi, this.appId, run.id, before), previous).length === 0;
      const retired = previous && body.external_id === 'retired' && body.conclusion === 'failure' &&
        previous.id === run.id && previous.url === run.url && previous.app?.id === this.appId &&
        previous.head_sha === run.head_sha && previous.name.startsWith('trusted-admission/') &&
        run.name === previous.name.replace('trusted-admission/', 'trusted-admission-retired/') &&
        run.status === 'completed' && run.conclusion === 'failure' &&
        run.output.title === body.title && run.output.summary === body.summary;
      this.visibility.set(run.id, { deadline, ...(stale || retired ? { previous: checkRunSchema.parse(previous) } : {}) });
    }
    return run;
  }

  async create(sha: string, body: CheckWrite): Promise<CheckRun> {
    const run = checkRunSchema.parse(await call(this.fetcher, `${this.repoApi}/check-runs`, this.token(),
      { method: 'POST', body: { head_sha: sha, ...this.body(body) } }));
    return this.acknowledge(run, body, sha);
  }

  async update(checkRunId: number, body: CheckWrite, previous?: CheckRun): Promise<CheckRun> {
    const run = checkRunSchema.parse(await call(this.fetcher, `${this.repoApi}/check-runs/${id.parse(checkRunId)}`,
      this.token(), { method: 'PATCH', body: this.body(body) }));
    return this.acknowledge(run, body, undefined, checkRunId, previous);
  }
}
