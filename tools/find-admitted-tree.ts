import { execFileSync } from 'node:child_process';
import { appendFileSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { z } from 'zod';
import { RestChecks } from './trusted-admission/app.ts';
import { policyUnchanged, sha } from './trusted-admission/contract.ts';
import { proofHistoryLimit, unchangedProofInputs } from './trusted-admission/inspect.ts';
import { authenticCheck, canonicalName, decisionSchema, ledgerName, readLedger, stillValid } from './trusted-admission/ledger.ts';
import { loadApprovalPolicy } from './trusted-admission/publisher.ts';

const api = 'https://api.github.com';
const appId = 5861007;
const target = 'develop';
const id = z.number().int().positive().max(Number.MAX_SAFE_INTEGER);
const associatedPulls = z.array(z.object({
  number: id,
  merged_at: z.iso.datetime().nullable(),
  merge_commit_sha: sha.nullable(),
  base: z.object({ ref: z.string(), repo: z.object({ id }).nullable() }),
  head: z.object({ sha }),
})).max(100);
const commit = z.object({ sha, commit: z.object({ tree: z.object({ sha }) }) });
const gitEnv = { ...process.env, GIT_NO_LAZY_FETCH: '1', GIT_NO_REPLACE_OBJECTS: '1', GIT_TERMINAL_PROMPT: '0' };
const runFullCI = { skip: false, integration: true };

function git(args: string[], env: NodeJS.ProcessEnv = gitEnv): string {
  return execFileSync('git', args, { env, encoding: 'utf8', timeout: 45_000, stdio: ['ignore', 'pipe', 'pipe'] });
}

function fetchCandidate(candidate: string, pullRequest: number, token: string): void {
  try {
    git(['cat-file', '-e', `${candidate}^{commit}`]);
  } catch {
    const auth = Buffer.from(`x-access-token:${token}`).toString('base64');
    git(['--config-env=http.https://github.com/.extraheader=ADMISSION_FETCH_AUTH', 'fetch', '--no-tags',
      '--no-recurse-submodules', `--depth=${proofHistoryLimit + 2}`, 'origin', `refs/pull/${pullRequest}/head`],
    { ...gitEnv, ADMISSION_FETCH_AUTH: `AUTHORIZATION: basic ${auth}` });
    if (git(['rev-parse', 'FETCH_HEAD']) !== `${candidate}\n`) throw new Error('Fetched PR head moved');
  }
}

function classifyPush(before: string, pushed: string) {
  const directory = mkdtempSync(join(tmpdir(), 'admitted-push-scope-'));
  try {
    const classifier = join(directory, 'ci-scope.mts');
    // A single-parent push makes the classifier's merge-base diff exactly before..pushed.
    writeFileSync(classifier, git(['show', `${before}:tools/ci-scope.ts`]));
    const scope = execFileSync(process.execPath, [classifier, before, pushed], {
      env: { ...gitEnv, GITHUB_OUTPUT: undefined }, encoding: 'utf8', timeout: 10_000, stdio: ['ignore', 'pipe', 'pipe'],
    });
    if (scope === 'v2=false\nintegration=false\n') return { skip: true, integration: false };
    if (scope === 'v2=true\nintegration=false\n') return { skip: false, integration: false };
    return runFullCI;
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

async function findAdmittedTree(repository: string, repositoryId: number, token: string, pushed: string, before: string) {
  const checks = new RestChecks(fetch, repository, appId, token, null);
  const read = async (path: string) => {
    const response = await fetch(`${checks.repoApi}${path}`, {
      headers: { Accept: 'application/vnd.github+json', Authorization: `Bearer ${token}`, 'X-GitHub-Api-Version': '2022-11-28' },
      redirect: 'error',
      signal: AbortSignal.timeout(15_000),
    });
    if (!response.ok) throw new Error(`GitHub lookup failed (${response.status})`);
    return response;
  };

  const associations = await read(`/commits/${pushed}/pulls?per_page=100&page=1`);
  const pulls = associatedPulls.parse(await associations.json());
  // A full page or a next link leaves uniqueness unproven. Keep legacy CI in that case.
  if (pulls.length === 100 || /\brel="next"/.test(associations.headers.get('link') ?? '')) return runFullCI;
  const merged = pulls.filter(pr => pr.merged_at && pr.merge_commit_sha === pushed &&
    pr.base.ref === target && pr.base.repo?.id === repositoryId);
  if (merged.length !== 1) return runFullCI;
  const pr = merged[0]!;
  const candidate = pr.head.sha;

  const tree = async (revision: string) => {
    const actual = commit.parse(await (await read(`/commits/${revision}`)).json());
    if (actual.sha !== revision) throw new Error('Commit lookup returned a different SHA');
    return actual.commit.tree.sha;
  };
  const [pushedTree, candidateTree] = await Promise.all([tree(pushed), tree(candidate)]);
  const identical = pushedTree === candidateTree;

  const name = canonicalName(target);
  const runs = await checks.list(candidate, name);
  if (runs.length !== 1) return runFullCI;
  const run = runs[0]!;
  const subject = { repositoryId, target, candidateSha: candidate } as const;
  if (!authenticCheck(run, appId, subject, name, checks.repoApi) || run.url !== `${checks.repoApi}/check-runs/${run.id}` ||
      run.external_id !== 'canonical' || run.status !== 'completed' || run.conclusion !== 'success') return runFullCI;

  const decision = decisionSchema.parse(JSON.parse(run.output.summary ?? ''));
  const { evaluation, approval, invalidateBy } = decision;
  // A moved target binding needs the same proof-input check as a publisher keep.
  if (!decision.admit || decision.repositoryId !== repositoryId || decision.target !== target ||
      decision.pullRequest !== pr.number || decision.candidateSha !== candidate || !decision.request || !decision.executor ||
      !evaluation || evaluation.target !== target || evaluation.candidateSha !== candidate ||
      (identical && evaluation.baseSha !== before) || evaluation.policyDigest !== evaluation.targetDigest ||
      evaluation.scope === 'none' || decision.proofJobIds.length === 0) return runFullCI;

  if (!identical || evaluation.scope === 'v2') {
    if (git(['rev-list', '--parents', '-1', pushed]) !== `${pushed} ${before}\n` ||
        git(['rev-parse', `${pushed}^{tree}`]) !== `${pushedTree}\n`) return runFullCI;
  }
  if (!identical) {
    fetchCandidate(candidate, pr.number, token);
    if (!unchangedProofInputs(process.cwd(), evaluation, before, before, true) ||
        git(['merge-tree', '--write-tree', '--no-messages', before, candidate]) !== `${pushedTree}\n`) return runFullCI;
  }

  const policy = loadApprovalPolicy();
  if (policy.appId !== appId) return runFullCI;
  const requiresApproval = !policyUnchanged(evaluation);
  if (requiresApproval !== Boolean(approval) || requiresApproval !== Boolean(invalidateBy)) return runFullCI;
  const entries = approval ? readLedger(await checks.list(candidate, ledgerName(target)), policy, subject, checks.repoApi) : [];

  // LIST can lag behind a downgrade of the same canonical check ID.
  const current = await checks.get(run.id);
  if (current.id !== run.id || current.url !== run.url || !authenticCheck(current, appId, subject, name, checks.repoApi) ||
      current.external_id !== run.external_id || current.status !== run.status || current.conclusion !== run.conclusion ||
      current.output.summary !== run.output.summary) return runFullCI;

  const now = new Date();
  if (Date.parse(decision.decidedAt) > now.getTime() ||
      (approval && now.getTime() >= Date.parse(approval.expiresAt)) ||
      !stillValid(decision, entries, policy, evaluation.policyDigest, now).valid) return runFullCI;

  console.log(`Admitted tree for PR #${pr.number}: push ${pushed} tree ${pushedTree}, ` +
    `head ${candidate} tree ${candidateTree}, canonical check ${run.id} (App ${appId})`);
  return evaluation.scope === 'full' ? { skip: true, integration: false } : classifyPush(before, pushed);
}

if (import.meta.main) {
  const { GITHUB_API_URL, GITHUB_REPOSITORY, GITHUB_REPOSITORY_ID, GH_TOKEN,
    GITHUB_SHA, PREVIOUS_SHA, GITHUB_OUTPUT } = process.env;
  if (!GITHUB_OUTPUT) throw new Error('Missing Actions output file');
  let result = runFullCI;
  try {
    if (GITHUB_API_URL !== api || !GITHUB_REPOSITORY || !/^[\w.-]+\/[\w.-]+$/.test(GITHUB_REPOSITORY) || !GH_TOKEN) {
      throw new Error('Missing GitHub lookup context');
    }
    result = await findAdmittedTree(GITHUB_REPOSITORY, id.parse(Number(GITHUB_REPOSITORY_ID)), GH_TOKEN,
      sha.parse(GITHUB_SHA), sha.parse(PREVIOUS_SHA));
  } catch {
    console.log('Could not verify admission for the pushed tree. Running legacy CI.');
  }
  appendFileSync(GITHUB_OUTPUT, `skip=${result.skip}\nintegration=${result.integration}\n`);
}
