import { appendFileSync } from 'node:fs';

type WorkflowRun = {
  id: number; path: string; head_sha: string; run_attempt: number; status: string; conclusion: string | null;
};
type Job = { run_attempt: number; name: string; conclusion: string | null; steps?: { name: string; conclusion: string | null }[] };

export async function findCiReceipt(
  api: string, repository: string, token: string, candidate: string, request: typeof fetch = fetch,
): Promise<number | null> {
  async function* pages<T>(path: string, key: string, filters: Record<string, string> = {}): AsyncGenerator<T> {
    const url = new URL(`${api}/repos/${repository}/actions/${path}`);
    const perPage = 100;
    url.search = new URLSearchParams({ ...filters, per_page: String(perPage) }).toString();
    for (let page = 1; ; page++) {
      url.searchParams.set('page', String(page));
      const response = await request(url, {
        headers: { Accept: 'application/vnd.github+json', Authorization: `Bearer ${token}` },
        redirect: 'error', signal: AbortSignal.timeout(15_000),
      });
      if (!response.ok) throw new Error(`GitHub Actions receipt lookup failed (${response.status}) for ${path}`);
      const payload = await response.json() as Record<string, T[]>;
      const entries = payload[key];
      if (!Array.isArray(entries)) throw new Error(`GitHub Actions receipt response is missing ${key}`);
      yield* entries;
      if (entries.length < perPage) return;
    }
  }

  const verification = `Verify and build V2 (${candidate})`;
  const runs = pages<WorkflowRun>('workflows/ci.yml/runs', 'workflow_runs', { head_sha: candidate });
  for await (const run of runs) {
    if (run.path !== '.github/workflows/ci.yml' || run.head_sha !== candidate ||
        run.status !== 'completed' || run.conclusion !== 'success' ||
        !Number.isSafeInteger(run.run_attempt) || run.run_attempt < 1) continue;
    const jobs = pages<Job>(`runs/${run.id}/attempts/${run.run_attempt}/jobs`, 'jobs');
    for await (const job of jobs) {
      if (job.run_attempt === run.run_attempt && job.name === 'v2' && job.conclusion === 'success' &&
          job.steps?.some(step => step.name === verification && step.conclusion === 'success')) return run.id;
    }
  }
  return null;
}

if (import.meta.main) {
  const { GITHUB_API_URL, GITHUB_REPOSITORY, GH_TOKEN, CANDIDATE_SHA, GITHUB_OUTPUT } = process.env;
  if (!GITHUB_API_URL || !GITHUB_REPOSITORY || !GH_TOKEN || !CANDIDATE_SHA || !GITHUB_OUTPUT ||
      !/^[a-f0-9]{40}$/.test(CANDIDATE_SHA)) throw new Error('Missing GitHub Actions receipt lookup context');
  const receipt = await findCiReceipt(GITHUB_API_URL, GITHUB_REPOSITORY, GH_TOKEN, CANDIDATE_SHA);
  appendFileSync(GITHUB_OUTPUT, `reused=${receipt !== null}\n`);
  if (receipt !== null) console.log(`Reusing V2 verification for ${CANDIDATE_SHA} from CI run ${receipt}`);
}
