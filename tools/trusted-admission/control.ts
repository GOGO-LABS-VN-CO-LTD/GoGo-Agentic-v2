import { randomBytes } from 'node:crypto';
import { appendFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { z } from 'zod';
import { controllerEvent, failureReceiptSchema, gateCommand, hash, observationSchema, requestManifestSchema, requireProtectedPolicy, resultManifestSchema,
  executorRequest, rosterDigest, schemaVersion, sha, target } from './contract.ts';
export { requireProtectedPolicy, requireUnchangedPolicy } from './contract.ts';
import type { Context, Evaluation, Evidence, FailureReceipt, GuestFailure, RequestManifest, ResultManifest } from './contract.ts';
import { fetchObjects, fetchTargetObjects, GitHub, git, isRetryableGitHubRead, numericId, ReadDeadlineReached, readTimeoutMs, repositoryContext, runSchema } from './github.ts';
import type { Job, Run } from './github.ts';
import { approvalPolicyPath, approvalPolicySchema, newerRequest } from './ledger.ts';
import { inspect, policyDigestAt, unchangedProofInputs } from './inspect.ts';
import { requireObservation, verifyReceipt } from './verify.ts';

const controllerFile = 'trusted-admission-controller.yml';
const executorFile = 'trusted-admission-executor.yml';
const observerFile = 'trusted-admission-observe.yml';
const develop = 'refs/heads/develop';
// Step names the Jobs API reports for the executor `suite` job, up to and including the host gate.
// GitHub numbers steps from 1 ("Set up job"); Blacksmith inserts "Set up runner" as #2 (#132, Astra
// F-01 on run 45571278825), so the gate is #5 on a GitHub-hosted runner and #6 on Blacksmith. The gate
// is located by name, but only inside one of these exact layouts: no other step may precede it.
export const hostGateName = 'Admission host gate';
export const suiteCheckoutStep = 'Run actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683';
export const suiteNodeStep = 'Run actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020';
export const suiteKvmStep = 'Enable KVM for the admission guest';
export const hostGateLayouts: readonly (readonly string[])[] = [
  ['Set up job', suiteCheckoutStep, suiteNodeStep, suiteKvmStep, hostGateName],
  ['Set up job', 'Set up runner', suiteCheckoutStep, suiteNodeStep, suiteKvmStep, hostGateName],
];

/** A matching host gate prefix can be incomplete while GitHub updates the Jobs API. */
function hostGateReadiness(job: Pick<Job, 'steps'>): number | null {
  const invalid = () => new Error('Missing successful host gate');
  const steps = new Map(job.steps.map(step => [step.number, step]));
  const gates = job.steps.filter(step => step.name === hostGateName);
  if (steps.size !== job.steps.length || gates.length > 1) throw invalid();
  const layout = hostGateLayouts.find(names => (gates.length === 0 || gates[0]?.number === names.length) &&
    names.every((name, index) => !steps.has(index + 1) || steps.get(index + 1)?.name === name));
  if (!layout) throw invalid();

  let pending = false;
  for (let number = 1; number <= layout.length; number++) {
    const step = steps.get(number);
    if (!step || (step.conclusion === null && ['queued', 'pending', 'in_progress', 'waiting'].includes(step.status))) {
      pending = true;
    } else if (step.status !== 'completed' || step.conclusion !== 'success') {
      throw invalid();
    }
  }
  return pending ? null : layout.length;
}

/** Number of the suite host gate step with the expected conclusion. Earlier steps must succeed. */
export function hostGateStep(job: Pick<Job, 'steps'>, conclusion: 'success' | 'failure' = 'success'): number {
  const numbers = job.steps.map(step => step.number);
  const gates = job.steps.filter(step => step.name === hostGateName);
  const gate = gates.length === 1 ? gates[0] : undefined;
  const prefix = gate ? job.steps.filter(step => step.number <= gate.number).sort((a, b) => a.number - b.number) : [];
  const layout = hostGateLayouts.find(names => names.length === prefix.length &&
    names.every((name, index) => prefix[index]?.name === name && prefix[index]?.number === index + 1));
  if (!gate || new Set(numbers).size !== numbers.length || !layout ||
      prefix.some(step => step.status !== 'completed' || step.conclusion !== (step === gate ? conclusion : 'success'))) {
    throw new Error(conclusion === 'success' ? 'Missing successful host gate' : 'Missing failed host gate');
  }
  return gate.number;
}
const attempt = z.strictObject({ runId: numericId, attempt: numericId });
const artifact = attempt.extend({ artifactId: numericId, contentDigest: z.string().regex(/^[0-9a-f]{64}$/) });
export const jobRecordSchema = z.strictObject({
  executor: attempt, requestArtifact: artifact, nonce: z.string().regex(/^[0-9a-f]{64}$/),
  checkRunId: numericId, slot: z.string(), measuredSha: sha.nullable(), observation: observationSchema.nullable(),
});
export type JobRecord = z.infer<typeof jobRecordSchema>;
type Workflow = Context['controller']['workflow'];

export function observedProducer(run: Run, expected: Workflow, repositoryId: number, event: string): Evidence['controller'] {
  requireProducer(run, expected, repositoryId, event);
  return { runId: run.id, attempt: run.run_attempt, repositoryId, event,
    status: run.status, conclusion: run.conclusion, workflow: expected };
}

function requireProducer(run: Run, expected: Pick<Workflow, 'id' | 'path' | 'revision'>, repositoryId: number, event: string) {
  const allowedPaths = [expected.path, `${expected.path}@develop`, `${expected.path}@${develop}`];
  // A workflow_run or workflow_dispatch run reports the develop tip it ran from. A pull_request_target
  // run reports the PR head as head_sha while GitHub takes its YAML from the default branch, so its
  // caller binds head_sha to the authenticated request's candidate instead (requestOf).
  const onDevelop = run.head_sha === expected.revision && run.head_branch === 'develop';
  const revisionBound = event === 'workflow_run' || event === 'workflow_dispatch' ? onDevelop : event === 'pull_request_target';
  if (run.workflow_id !== expected.id || !allowedPaths.includes(run.path) || !revisionBound ||
      run.repository.id !== repositoryId || run.head_repository.id !== repositoryId || run.event !== event) {
    throw new Error('Workflow producer identity does not match protected develop');
  }
}

export function runtime(file: string) {
  const revision = sha.parse(process.env.GITHUB_WORKFLOW_SHA);
  const { repository } = repositoryContext();
  const path = `.github/workflows/${file}`;
  if (process.env.GITHUB_WORKFLOW_REF !== `${repository}/${path}@${develop}` ||
      process.env.GITHUB_REF !== develop ||
      git(process.cwd(), ['rev-parse', 'HEAD']).toString().trim() !== revision) {
    throw new Error('Control code must run from the actual develop workflow revision');
  }
  return revision;
}

function ownAttempt() {
  return attempt.parse({ runId: Number(process.env.GITHUB_RUN_ID), attempt: Number(process.env.GITHUB_RUN_ATTEMPT) });
}

function ownCheckRun() {
  return numericId.parse(Number(process.env.ADMISSION_CHECK_RUN_ID));
}

export function trigger() {
  return JSON.parse(readFileSync(z.string().min(1).parse(process.env.GITHUB_EVENT_PATH), 'utf8')) as unknown;
}

export function runFromEvent() {
  const event = z.object({ action: z.literal('completed'), workflow_run: runSchema }).parse(trigger());
  if (event.workflow_run.status !== 'completed' || event.workflow_run.conclusion !== 'success') {
    throw new Error('Expected a successful workflow_run completion');
  }
  return event.workflow_run;
}

async function registeredWorkflow(gh: Pick<GitHub, 'json'>, file: string) {
  const path = `.github/workflows/${file}`;
  const registered = z.object({ id: numericId, path: z.literal(path), state: z.literal('active') })
    .parse(await gh.json(`actions/workflows/${file}`));
  return { id: registered.id, path };
}

const masterSignalFile = 'trusted-admission-master-signal.yml';
const masterSignalPath = `.github/workflows/${masterSignalFile}`;
const masterSignalPaths = [masterSignalPath, `${masterSignalPath}@master`, `${masterSignalPath}@refs/heads/master`];

export function isMasterSignal(path: string): boolean {
  return masterSignalPaths.includes(path);
}

export async function requireMasterSignal(gh: GitHub, run: Run) {
  if (!isMasterSignal(run.path) || run.repository.id !== gh.context.id || run.head_repository.id !== gh.context.id ||
      run.event !== 'push' || run.head_branch !== 'master' || run.status !== 'completed' ||
      run.workflow_id !== (await registeredWorkflow(gh, masterSignalFile)).id) {
    throw new Error('Untrusted master push signal');
  }
}

async function workflow(gh: GitHub, file: string, revision: string): Promise<Workflow> {
  const { id, path } = await registeredWorkflow(gh, file);
  const entry = git(process.cwd(), ['ls-tree', revision, '--', path]).toString();
  const blob = /^100644 blob ([0-9a-f]{40})\t/.exec(entry)?.[1];
  return { id, path, ref: develop, revision, blob: sha.parse(blob) };
}

export async function currentDevelop(gh: Pick<GitHub, 'context' | 'json'>) {
  z.object({ id: z.literal(gh.context.id), default_branch: z.literal('develop') }).parse(await gh.json(''));
  return currentTarget(gh, 'develop');
}

export async function currentTarget(gh: Pick<GitHub, 'json'>, branch: Evaluation['target']) {
  const ref = z.object({ protected: z.literal(true), commit: z.object({ sha }) });
  return ref.parse(await gh.json(`branches/${target.parse(branch)}`)).commit.sha;
}

export async function requireCurrentDevelop(gh: GitHub, revision: string) {
  if (await currentDevelop(gh) !== revision) throw new Error('Protected develop tip moved');
}

export async function currentPR(gh: Pick<GitHub, 'context' | 'json'>, pr: number, branch: Evaluation['target'] = 'develop',
  requireReady = false) {
  const pull = z.object({
    number: z.literal(pr), state: z.literal('open'),
    draft: requireReady ? z.literal(false) : z.unknown(),
    base: z.object({ ref: z.literal(branch), repo: z.object({ id: z.literal(gh.context.id) }) }),
    head: z.object({ sha }),
  }).parse(await gh.json(`pulls/${pr}`));
  return pull.head.sha;
}

/** Controller runs exist before their publisher markers. Compare source identities, including queued runs. */
export async function isLatestController(gh: Pick<GitHub, 'json'>, pr: number, head: string,
  request: RequestManifest['controller']) {
  const pageSchema = z.object({ total_count: z.number().int().nonnegative(), workflow_runs: z.array(z.object({
    id: numericId, run_attempt: numericId, head_sha: sha, event: z.string(), display_title: z.string(),
  })).max(100) });
  let filter = `event=pull_request_target&head_sha=${head}&`;
  let total: number | undefined;
  const seen = new Set<number>();
  let found = false;
  for (let page = 1; ; page++) {
    const path = `actions/workflows/${controllerFile}/runs?${filter}per_page=100&page=${page}`;
    const result = pageSchema.parse(await gh.json(path));
    // Filtered Actions searches expose at most 1,000 runs. The unfiltered workflow list has no search cap.
    if (page === 1 && filter && result.total_count >= 1000) {
      filter = '';
      page = 0;
      continue;
    }
    total ??= result.total_count;
    if (total !== result.total_count || result.workflow_runs.length !== Math.min(100, total - seen.size)) {
      throw new Error('Incomplete controller run list');
    }
    for (const run of result.workflow_runs) {
      if (seen.has(run.id)) throw new Error('Duplicate controller run in listing');
      seen.add(run.id);
      if (run.event !== 'pull_request_target' || run.head_sha !== head) continue;
      if (run.id === request.runId && run.run_attempt === request.attempt) found = true;
      if (!newerRequest({ runId: run.id, attempt: run.run_attempt }, request)) continue;
      const title = /^admission-(request|draft|ignored)\/([1-9]\d{0,9})\/([0-9a-f]{40})$/.exec(run.display_title);
      if (title?.[3] !== head || (title[1] !== 'ignored' && Number(title[2]) === pr)) {
        return false;
      }
    }
    if (seen.size === total) break;
  }
  if (!found) throw new Error('Controller request missing from workflow runs');
  return true;
}

export function protectedSweepPolicy(revision: string) {
  const directory = mkdtempSync(join(tmpdir(), 'admission-sweep-policy-'));
  try {
    fetchTargetObjects(directory, 'develop');
    if (git(directory, ['rev-parse', 'refs/admission/target']).toString().trim() !== revision) {
      throw new Error('Fetched develop moved during sweep');
    }
    const policy = approvalPolicySchema.parse(JSON.parse(git(directory, ['show', `${revision}:${approvalPolicyPath}`]).toString()));
    return { policy, digest: policyDigestAt(directory, revision) };
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

export function canKeepMovedBinding(evaluation: Evaluation, pullRequest: number, base: string, develop: string): boolean {
  const directory = mkdtempSync(join(tmpdir(), 'admission-sweep-git-'));
  try {
    fetchObjects(directory, pullRequest, false, evaluation.target);
    const refs = [['target', base], ['candidate', evaluation.candidateSha]];
    if (evaluation.target === 'master') refs.push(['control', develop]);
    return refs.every(([ref, expected]) =>
      git(directory, ['rev-parse', `refs/admission/${ref}`]).toString().trim() === expected) &&
      unchangedProofInputs(directory, evaluation, base, develop);
  } catch {
    // Missing refs, truncated history and non-fast-forward moves cannot prove a keep.
    return false;
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

export async function requireCurrentBinding(gh: GitHub, binding: RequestManifest['binding']) {
  await requireCurrentDevelop(gh, binding.policySha);
  if (await currentPR(gh, binding.pullRequest, binding.target, true) !== binding.candidateSha ||
      await currentTarget(gh, binding.target) !== binding.baseSha) {
    throw new Error('PR head or target tip changed');
  }
}

export async function evaluation(gh: GitHub, pr: number, candidate: string, revision: string,
  branch: Evaluation['target'] = 'develop') {
  await requireCurrentDevelop(gh, revision);
  const base = branch === 'develop' ? revision : await currentTarget(gh, branch);
  if (await currentPR(gh, pr, branch) !== candidate) throw new Error('PR head changed');
  const directory = mkdtempSync(join(tmpdir(), 'admission-git-'));
  try {
    fetchObjects(directory, pr, false, branch);
    const refs = [['target', base], ['candidate', candidate]];
    if (branch === 'master') refs.push(['control', revision]);
    for (const [ref, expected] of refs) {
      if (git(directory, ['rev-parse', `refs/admission/${ref}`]).toString().trim() !== expected) {
        throw new Error('Fetched Git refs moved during evaluation');
      }
    }
    const inspected = inspect(directory, branch, base, candidate, revision);
    requireProtectedPolicy(inspected.evaluation);
    return inspected;
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

/** Evaluate a candidate only when it is the current protected target tip (cron/no-PR approval). */
export async function targetEvaluation(gh: GitHub, candidate: string, revision: string,
  branch: Evaluation['target'] = 'develop') {
  await requireCurrentDevelop(gh, revision);
  if (branch === 'develop' && candidate !== revision) {
    throw new Error('Develop candidate, fetched ref and control revision must match');
  }
  const base = branch === 'develop' ? revision : await currentTarget(gh, branch);
  if (candidate !== base) throw new Error('A candidate without an open PR must be the protected target tip');
  const directory = mkdtempSync(join(tmpdir(), 'admission-target-git-'));
  try {
    fetchTargetObjects(directory, branch);
    const control = branch === 'develop' ? base : revision;
    if (git(directory, ['rev-parse', 'refs/admission/target']).toString().trim() !== base ||
        (branch === 'master' && git(directory, ['rev-parse', 'refs/admission/control']).toString().trim() !== revision)) {
      throw new Error('Fetched protected target moved during evaluation');
    }
    const inspected = inspect(directory, branch, base, candidate, control);
    requireProtectedPolicy(inspected.evaluation);
    return inspected;
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

function manifest(directory: string, output: unknown) {
  mkdirSync(directory, { recursive: true });
  writeFileSync(join(directory, 'manifest.json'), JSON.stringify(output), { flag: 'wx' });
}

function output(name: string, value: unknown) {
  appendFileSync(z.string().min(1).parse(process.env.GITHUB_OUTPUT), `${name}=${JSON.stringify(value)}\n`);
}

async function prepare(gh: GitHub, directory: string) {
  const revision = runtime(controllerFile);
  const branch = process.env.GITHUB_EVENT_NAME === 'workflow_dispatch' ? 'master' : 'develop';
  if (process.env.GITHUB_EVENT_NAME !== controllerEvent(branch)) throw new Error('Unsupported controller event');
  const event = z.object({ repository: z.object({ id: z.literal(gh.context.id) }),
    pull_request: z.unknown().optional(), inputs: z.unknown().optional() }).parse(trigger());
  const pr = branch === 'master'
    ? z.object({ pull_request: z.string().regex(/^[1-9]\d{0,9}$/).transform(Number), candidate_sha: sha })
      .transform(input => ({ number: input.pull_request, head: { sha: input.candidate_sha } })).parse(event.inputs)
    // The payload's base.sha is develop when the PR was last synced, not now. The base is the
    // current protected tip (evaluation checks it); inspect derives the merge base itself.
    : z.object({ number: numericId, head: z.object({ sha }),
      base: z.object({ ref: z.literal('develop') }) }).parse(event.pull_request);
  const { evaluation: inspected, policy } = await evaluation(gh, pr.number, pr.head.sha, revision, branch);
  const binding = { ...inspected, repositoryId: gh.context.id, pullRequest: pr.number };
  await requireCurrentBinding(gh, binding);
  manifest(directory, executorRequest(binding, policy, ownAttempt(), randomBytes(32).toString('hex')));
}

async function loadRequest(gh: GitHub, revision: string, run: Run) {
  const branch = subjectTarget(run.event);
  if (!branch) throw new Error('Unexpected controller producer event');
  const observed = observedProducer(run, await workflow(gh, controllerFile, revision), gh.context.id, controllerEvent(branch));
  return { observed, ...await requestOf(gh, revision, run, branch) };
}

// The caller has authenticated `run` as the protected controller producer for `branch`.
async function requestOf(gh: GitHub, revision: string, run: Run, branch: Evaluation['target']) {
  if (run.status !== 'completed' || run.conclusion !== 'success') throw new Error('Controller is not successful');
  const payload = await gh.artifact(run, `admission-request-${run.run_attempt}`);
  const request = requestManifestSchema.parse(JSON.parse(payload.text));
  // A develop request is a pull_request_target run: its head is the candidate and its base the
  // policy revision. A master request is a dispatch from the develop tip (requireProducer).
  if (request.binding.repositoryId !== gh.context.id || request.binding.target !== branch ||
      request.binding.policySha !== revision ||
      (branch === 'develop' && (request.binding.baseSha !== revision || run.head_sha !== request.binding.candidateSha)) ||
      request.controller.runId !== run.id || request.controller.attempt !== run.run_attempt ||
      request.binding.rosterDigest !== rosterDigest(request.roster)) throw new Error('Foreign or invalid controller request');
  requireProtectedPolicy(request.binding);
  return { request, payload };
}

async function plan(gh: GitHub) {
  const revision = runtime(executorFile);
  await requireCurrentDevelop(gh, revision);
  const parent = runFromEvent();
  const latest = await gh.run(parent.id);
  if (latest.run_attempt !== parent.run_attempt) throw new Error('Controller attempt changed');
  const { request, payload } = await loadRequest(gh, revision, latest);
  await requireCurrentBinding(gh, request.binding);
  output('matrix', { slot: slotsFor(request) });
  output('request', request);
  output('artifact', payload.artifact);
  output('coordinator', ownCheckRun());
}

function slotsFor(request: RequestManifest) {
  return request.roster.length === 0 ? ['none'] : request.roster.map(entry => entry.slot);
}

export function bindJobs(ghApi: string, run: Run, jobs: Job[], checkIds: number[]) {
  const unique = new Set(checkIds);
  if (unique.size !== checkIds.length || new Set(jobs.map(job => job.id)).size !== jobs.length ||
      new Set(jobs.map(job => job.check_run_url)).size !== jobs.length) {
    throw new Error('Duplicate executor jobs or check-run assignments');
  }
  const byUrl = new Map(jobs.map(job => [job.check_run_url, job]));
  const result = new Map<number, Job>();
  for (const id of unique) {
    const job = byUrl.get(`${ghApi}/check-runs/${id}`);
    if (!job || job.run_id !== run.id || (job.run_attempt !== undefined && job.run_attempt !== run.run_attempt) ||
        job.head_sha !== run.head_sha || job.status !== 'completed' || job.conclusion !== 'success') {
      throw new Error('Missing, foreign, or unsuccessful executor job');
    }
    result.set(id, job);
  }
  return result;
}

function checksApi(gh: GitHub) {
  return `${gh.context.api}/repos/${gh.context.repository}`;
}

async function readGateRecord(gh: GitHub, run: Run, request: RequestManifest,
  requestArtifact: Evidence['request']['artifact'], slot: string,
) {
  const proof = await gh.artifact(run, `admission-job-${run.run_attempt}-${slot}`);
  const record = jobRecordSchema.parse(JSON.parse(proof.text));
  if (record.slot !== slot || record.executor.runId !== run.id || record.executor.attempt !== run.run_attempt ||
      record.nonce !== request.nonce || JSON.stringify(record.requestArtifact) !== JSON.stringify(requestArtifact)) {
    throw new Error('Executor gate artifact binding mismatch');
  }
  return record;
}

function readGateRecords(gh: GitHub, run: Run, request: RequestManifest,
  requestArtifact: Evidence['request']['artifact'],
) {
  return Promise.all(slotsFor(request).map(slot => readGateRecord(gh, run, request, requestArtifact, slot)));
}

/** The one suite job named for this slot, its host gate, and nothing else of the attempt. */
export function gateJob(jobs: Job[], job: Job | undefined, slot: string): { job: Job; gateStep: number };
export function gateJob(jobs: Job[], job: Job | undefined, slot: string, poll: true): { job: Job; gateStep: number | null };
export function gateJob(jobs: Job[], job: Job | undefined, slot: string, poll = false) {
  if (!job) throw new Error('Missing successful host gate');
  const named = suiteJobs(jobs, slot);
  if (job.name !== `Admission / ${slot}` || named.length !== 1 || named[0]?.id !== job.id) {
    throw new Error('Executor gate artifact binding mismatch');
  }
  return { job, gateStep: poll ? hostGateReadiness(job) : hostGateStep(job) };
}

async function collectGateJobs(gh: GitHub, run: Run, coordinator: number, records: JobRecord[]) {
  const ids = [coordinator, ...records.map(record => record.checkRunId)];
  for (const delay of [0, 1000, 2000, 4000, 8000]) {
    if (delay) await new Promise<void>(resolve => setTimeout(resolve, delay));
    const snapshot = await gh.jobs(run);
    const bound = bindJobs(checksApi(gh), run, snapshot, ids);
    const gates = records.map(record => gateJob(snapshot, bound.get(record.checkRunId), record.slot, true));
    if (gates.every((gate): gate is { job: Job; gateStep: number } => gate.gateStep !== null)) return gates;
  }
  throw new Error('Missing successful host gate');
}

function verifyGateRecord(record: JobRecord, request: RequestManifest) {
  if (record.slot === 'none') {
    if (record.measuredSha !== null || record.observation !== null) throw new Error('Unexpected docs-only execution');
    return null;
  }
  if (record.measuredSha !== request.binding.candidateSha) throw new Error('Gate measured a different PR head');
  const gate = request.roster.find(entry => entry.slot === record.slot);
  const observation = observationSchema.parse(record.observation);
  if (!gate || (gate.kind === 'tap' && (observation.kind !== 'tap' || observation.minimum !== gate.minimum))) {
    throw new Error('Gate record differs from the protected roster');
  }
  requireObservation(observation, gate, gateCommand(gate, request.roster));
  return { measuredSha: record.measuredSha, observation };
}

async function collect(gh: GitHub, directory: string) {
  const revision = runtime(executorFile);
  const execution = ownAttempt();
  const parent = runFromEvent();
  const { request, payload } = await loadRequest(gh, revision, await gh.run(parent.id));
  if (request.controller.attempt !== parent.run_attempt) throw new Error('Controller attempt changed');
  const run = await gh.run(execution.runId);
  observedProducer(run, await workflow(gh, executorFile, revision), gh.context.id, 'workflow_run');
  if (run.id !== execution.runId || run.run_attempt !== 1 || execution.attempt !== 1) {
    throw new Error('Executor requires a fresh controller request');
  }

  const records = await readGateRecords(gh, run, request, payload.artifact);
  const coordinator = numericId.parse(Number(process.env.ADMISSION_PLAN_CHECK_RUN_ID));
  const measuredRecords = records.map(record => verifyGateRecord(record, request));
  const gates = await collectGateJobs(gh, run, coordinator, records);
  const coordinatorCheckRunIds = [coordinator, ownCheckRun()];
  const policy = z.object({ gateVersion: numericId }).parse(
    JSON.parse(readFileSync('tools/trusted-admission/policy.json', 'utf8')));
  const proofs: ResultManifest['proofs'] = [];
  for (const [index, record] of records.entries()) {
    const { job, gateStep } = gates[index]!;
    const measured = measuredRecords[index];
    if (!measured) {
      coordinatorCheckRunIds.push(record.checkRunId);
      continue;
    }
    proofs.push({
      ...execution, slot: record.slot, jobId: job.id, gateStep, gateVersion: policy.gateVersion,
      inputDigest: payload.artifact.contentDigest, ...measured,
      executed: true, exitCode: 0, gateConclusion: 'success',
    });
  }
  manifest(directory, resultManifestSchema.parse({
    schemaVersion, controllerArtifact: payload.artifact, nonce: request.nonce,
    executor: execution, coordinatorCheckRunIds, proofs,
  }));
}

export function verifierJobs(ghApi: string, run: Run, jobs: Job[], result: ResultManifest, request: RequestManifest) {
  const coordinators = result.coordinatorCheckRunIds;
  if (!coordinators || coordinators.length !== (request.binding.scope === 'none' ? 3 : 2) ||
      jobs.length !== coordinators.length + request.roster.length) throw new Error('Unexpected executor job set');
  const excluded = new Set([...bindJobs(ghApi, run, jobs, coordinators).values()].map(job => job.id));
  const execution = result.executor;
  const eligible = jobs.filter(job => !excluded.has(job.id)).map(job => {
    if (job.run_id !== execution.runId || (job.run_attempt !== undefined && job.run_attempt !== execution.attempt) ||
        job.head_sha !== run.head_sha) throw new Error('Foreign job in executor attempt');
    return { ...execution, id: job.id, status: job.status, conclusion: job.conclusion,
      steps: job.steps.map(({ number, status, conclusion }) => ({ number, status, conclusion })) };
  });
  return Array.from({ length: Math.max(1, Math.ceil(eligible.length / 100)) }, (_, index) => ({
    ...execution, page: index + 1, totalCount: eligible.length, jobs: eligible.slice(index * 100, (index + 1) * 100),
  }));
}

/**
 * Re-derive the verified receipt for one executor run from GitHub metadata and Git objects.
 * Shared by the shadow observer and the S3 publisher; neither trusts the other's output.
 */
export async function verifyExecution(gh: GitHub, revision: string, executorRunId: number, eventAttempt: number) {
  const event = { id: executorRunId, run_attempt: eventAttempt };
  const run = await gh.run(event.id);
  if (run.run_attempt !== 1 || event.run_attempt !== 1) throw new Error('Executor requires a fresh controller request');
  const executorWorkflow = await workflow(gh, executorFile, revision);
  const executor = observedProducer(run, executorWorkflow, gh.context.id, 'workflow_run');
  if (executor.status !== 'completed' || executor.conclusion !== 'success') throw new Error('Executor is not successful');
  const result = await gh.artifact(run, `admission-result-${run.run_attempt}`);
  const receipt = resultManifestSchema.parse(JSON.parse(result.text));
  const parent = await gh.run(receipt.controllerArtifact.runId);
  const { observed: controller, request, payload } = await loadRequest(gh, revision, parent);
  const inspected = await evaluation(gh, request.binding.pullRequest, request.binding.candidateSha, revision, request.binding.target);
  const api = checksApi(gh);
  const allJobs = await gh.jobs(run);
  const records = await readGateRecords(gh, run, request, payload.artifact);
  const assignments = bindJobs(api, run, allJobs, records.map(record => record.checkRunId));
  const slots: Context['slots'] = {};
  for (const record of records) {
    const { job, gateStep } = gateJob(allJobs, assignments.get(record.checkRunId), record.slot);
    const measured = verifyGateRecord(record, request);
    if (!measured) {
      if (receipt.coordinatorCheckRunIds?.[2] !== record.checkRunId) throw new Error('Missing docs-only coordinator');
      continue;
    }
    const proof = receipt.proofs.find(entry => entry.slot === record.slot);
    if (JSON.stringify(proof?.observation) !== JSON.stringify(measured.observation)) {
      throw new Error('Receipt observation differs from the host gate record');
    }
    slots[record.slot] = { jobId: job.id, gateStep };
  }
  const jobs = verifierJobs(api, run, allJobs, receipt, request);
  const context: Context = {
    binding: { ...inspected.evaluation, repositoryId: gh.context.id, pullRequest: request.binding.pullRequest },
    policy: inspected.policy,
    controller: { ...request.controller, workflow: controller.workflow },
    executor: { runId: event.id, attempt: event.run_attempt, workflow: executorWorkflow },
    slots,
  };
  const verified = verifyReceipt(context, { controller, executor, request: payload, result, jobPages: jobs });
  if ((await gh.run(run.id)).run_attempt !== event.run_attempt ||
      (await gh.run(parent.id)).run_attempt !== request.controller.attempt) throw new Error('Admission inputs moved');
  await requireCurrentBinding(gh, verified.binding);
  return verified;
}

// Optional evidence can enrich a denial only through the authenticated failed attempt and its Jobs API.
async function readGuestFailure(gh: GitHub, run: Run, request: RequestManifest, jobs: Job[],
  requestArtifact: Evidence['request']['artifact'],
): Promise<GuestFailure | undefined> {
  if (new Set(jobs.map(job => job.id)).size !== jobs.length ||
      new Set(jobs.map(job => job.check_run_url)).size !== jobs.length) return undefined;
  for (const gate of request.roster) {
    const named = suiteJobs(jobs, gate.slot);
    const job = named.length === 1 ? named[0] : undefined;
    if (!job || job.run_id !== run.id || (job.run_attempt !== undefined && job.run_attempt !== run.run_attempt) ||
        job.head_sha !== run.head_sha || job.status !== 'completed' || job.conclusion !== 'failure') continue;
    try {
      hostGateStep(job, 'failure');
      const { artifact: source, text } = await gh.artifact(run, `admission-failure-${run.run_attempt}-${gate.slot}`);
      const failure = failureReceiptSchema.parse(JSON.parse(text));
      if (source.runId !== run.id || source.attempt !== run.run_attempt ||
          failure.executor.runId !== run.id || failure.executor.attempt !== run.run_attempt ||
          failure.nonce !== request.nonce || JSON.stringify(failure.requestArtifact) !== JSON.stringify(requestArtifact) ||
          failure.measuredSha !== request.binding.candidateSha || failure.diagnostic.slot !== gate.slot ||
          job.check_run_url !== `${checksApi(gh)}/check-runs/${failure.checkRunId}`) continue;
      if ((await gh.run(run.id)).run_attempt !== run.run_attempt ||
          (await gh.run(request.controller.runId)).run_attempt !== request.controller.attempt) return undefined;
      const { executor, checkRunId, diagnostic } = failure;
      // Host rejections are available in the artifact without changing the canonical guest diagnosis.
      if ('kind' in diagnostic) continue;
      return { executor, checkRunId, diagnostic };
    } catch {
      // Missing or unreadable diagnostic evidence cannot prevent denial.
    }
  }
  return undefined;
}

/**
 * Subject of an executor run whose receipt did not verify, so the publisher can publish a
 * denial that supersedes an older success. Only a request from the authenticated protected
 * controller names the subject. Binding failures yield null; transient reads propagate.
 */
export async function executionSubject(gh: GitHub, revision: string,
  event: Pick<Run, 'id' | 'run_attempt' | 'display_title'>, failureReads = () => gh) {
  try {
    const run = await gh.run(event.id);
    if (run.id !== event.id || run.run_attempt !== 1 || event.run_attempt !== 1) return null;
    observedProducer(run, await workflow(gh, executorFile, revision), gh.context.id, 'workflow_run');
    // The protected executor YAML names its triggering controller attempt before any suite runs.
    // A failed matrix skips collect and may leave no gate artifacts.
    const parent = run.status === 'completed' && run.conclusion !== 'success'
      ? /^admission-executor\/([1-9]\d*)\/([1-9]\d*)$/.exec(run.display_title ?? '')
      : null;
    if (parent) {
      // A later metadata read must name the same controller as the completion event.
      if (run.display_title !== event.display_title) return null;
      const controller = await gh.run(numericId.parse(Number(parent[1])));
      if (controller.id !== Number(parent[1]) || controller.run_attempt !== Number(parent[2])) return null;
      const { request, payload } = await loadRequest(gh, revision, controller);
      const subject = requestSubject(request);
      if (run.conclusion !== 'failure') return subject;
      const executor = { runId: run.id, attempt: run.run_attempt };
      const reads = failureReads();
      // Missing optional job evidence must still publish a denial for the bound subject.
      const jobs = await reads.jobs(run).catch(() => []);
      const failedJob = failedSuiteJob(jobs, run, request);
      const guestFailure = await readGuestFailure(reads, run, request, jobs, payload.artifact).catch(() => undefined);
      return { ...subject, executor, ...(failedJob ? { failedJob } : {}), ...(guestFailure ? { guestFailure } : {}) };
    }
    const result = resultManifestSchema.parse(JSON.parse((await gh.artifact(run, `admission-result-${run.run_attempt}`)).text));
    const { request, payload } = await loadRequest(gh, revision, await gh.run(result.controllerArtifact.runId));
    if (result.executor.runId !== event.id || result.executor.attempt !== run.run_attempt ||
        result.nonce !== request.nonce || JSON.stringify(result.controllerArtifact) !== JSON.stringify(payload.artifact)) return null;
    return requestSubject(request);
  } catch (error) {
    readTimeoutMs(gh.readDeadline);
    if (error instanceof ReadDeadlineReached || isRetryableGitHubRead(error)) throw error;
    return null;
  }
}

function requestSubject(request: RequestManifest) {
  const { repositoryId, target, candidateSha, pullRequest } = request.binding;
  return { repositoryId, target, candidateSha, pullRequest, request: request.controller };
}

const suiteJobs = (jobs: Job[], slot: string) => jobs.filter(job => job.name === `Admission / ${slot}`);
export const suiteSlot = /^Admission \/ ([a-z0-9][a-z0-9-]{0,63})$/;

export type FailedSuiteJob = { slot: string; runId: number; attempt: number; jobId: number };

function failedSuiteJob(jobs: Job[], run: Run, request: RequestManifest): FailedSuiteJob | undefined {
  for (const { slot } of request.roster) {
    const named = suiteJobs(jobs, slot);
    const job = named[0];
    if (named.length === 1 && job?.status === 'completed' && job.conclusion === 'failure' &&
        job.run_id === run.id && (job.run_attempt === undefined || job.run_attempt === run.run_attempt) &&
        job.head_sha === run.head_sha) {
      return { slot, runId: run.id, attempt: run.run_attempt, jobId: job.id };
    }
  }
  return undefined;
}

/**
 * The request a protected executor attempt ran, whatever the attempt's conclusion. A failed gate
 * uploads no success record and skips `collect`. A successful gate record must point to the
 * authenticated protected controller request and bind this exact attempt.
 */
export async function executedRequest(gh: GitHub, revision: string, executorRunId: number) {
  const run = await gh.run(executorRunId);
  if (run.run_attempt !== 1) throw new Error('Executor requires a fresh controller request');
  observedProducer(run, await workflow(gh, executorFile, revision), gh.context.id, 'workflow_run');
  if (run.status !== 'completed') throw new Error('Executor is still running');
  const jobs = await gh.jobs(run);
  for (const job of jobs) {
    const slot = suiteSlot.exec(job.name ?? '')?.[1];
    if (!slot || suiteJobs(jobs, slot).length !== 1) continue;
    try {
      hostGateStep(job);
    } catch {
      continue;
    }
    const pointer = jobRecordSchema.parse(JSON.parse((await gh.artifact(run, `admission-job-${run.run_attempt}-${slot}`)).text));
    const { request, payload } = await loadRequest(gh, revision, await gh.run(pointer.requestArtifact.runId));
    await readGateRecord(gh, run, request, payload.artifact, slot);
    return { run, jobs, request, requestArtifact: payload.artifact };
  }
  throw new Error('No executor gate record binds this attempt to a controller request');
}

/**
 * Every gate of the request must have a successful host gate step and a record bound to the
 * request and to its own job. Throws `Missing successful host gate` or `Executor gate artifact
 * binding mismatch` for the first slot that has no such proof.
 */
export async function requireGates(gh: GitHub, executed: Awaited<ReturnType<typeof executedRequest>>) {
  const { run, jobs, request, requestArtifact } = executed;
  for (const slot of slotsFor(request)) {
    const named = suiteJobs(jobs, slot);
    const { job } = gateJob(jobs, named.length === 1 ? named[0] : undefined, slot);
    const record = await readGateRecord(gh, run, request, requestArtifact, slot);
    if (job.check_run_url !== `${checksApi(gh)}/check-runs/${record.checkRunId}`) {
      throw new Error('Executor gate artifact binding mismatch');
    }
    verifyGateRecord(record, request);
  }
}

// GitHub evaluates the protected controller's run-name from the immutable PR event before
// its first job. A cancelled executor or an unavailable artifact cannot erase this binding.
export const completedControllerSchema = runSchema.extend({ display_title: z.string() });
function subjectTarget(event: string): Evaluation['target'] | null {
  if (event === 'pull_request_target') return 'develop';
  if (event === 'workflow_dispatch') return 'master';
  return null;
}

/**
 * A controller run whose subject no retry can repair. `stale`: the PR moved on, closed or left
 * develop, so a newer controller run (if any) names the live subject. Otherwise the run is not the
 * protected producer. The publisher never retries it, so it never holds the single writer slot.
 */
export class SubjectDenied extends Error {
  // Plain field, no parameter property: Node 22 strip-only type stripping rejects them (TA3-F-01).
  readonly stale: boolean;
  constructor(message: string, stale: boolean) {
    super(message);
    this.name = 'SubjectDenied';
    this.stale = stale;
  }
}
type ControllerSubject = { target: Evaluation['target']; candidateSha: string; pullRequest: number;
  request: RequestManifest['controller']; draft?: true };

function subjectFromControllerEvent(run: z.infer<typeof completedControllerSchema>, repositoryId: number): ControllerSubject | null {
  const path = `.github/workflows/${controllerFile}`;
  const branch = subjectTarget(run.event);
  const match = branch === 'develop' ? /^admission-(request|draft)\/([1-9]\d{0,9})\/([0-9a-f]{40})$/.exec(run.display_title) : null;
  const draft = match?.[1] === 'draft';
  if (!branch || run.repository.id !== repositoryId || run.head_repository.id !== repositoryId ||
      (branch === 'master' && run.head_branch !== 'develop') ||
      run.status !== 'completed' || (run.conclusion !== 'success' && !(draft && run.conclusion === 'skipped')) ||
      ![path, `${path}@develop`, `${path}@${develop}`].includes(run.path)) throw new SubjectDenied('Unexpected controller producer', false);
  // Dispatch titles contain operator input. A master subject comes from the authenticated manifest only.
  if (!match) return null;
  // A pull_request_target run's head_sha is the PR head the run-name names.
  if (match[3] !== run.head_sha) throw new SubjectDenied('Controller run-name differs from its run head', false);
  return { target: branch, candidateSha: sha.parse(match[3]), pullRequest: numericId.parse(Number(match[2])),
    ...(draft ? { draft: true } : {}),
    request: { runId: run.id, attempt: run.run_attempt } };
}

export async function controllerSubject(gh: GitHub, revision: string, run: z.infer<typeof completedControllerSchema>): Promise<ControllerSubject> {
  const subject = subjectFromControllerEvent(run, gh.context.id);
  if (subject) {
    // A failed or malformed read stays retryable; a well-formed answer ruling the subject out does not.
    const pull = z.object({ number: z.literal(subject.pullRequest), state: z.string(), head: z.object({ sha }),
      base: z.object({ ref: z.string(), repo: z.object({ id: numericId }) }) }).parse(await gh.json(`pulls/${subject.pullRequest}`));
    if (pull.base.repo.id !== gh.context.id) throw new SubjectDenied('PR targets another repository', false);
    if (pull.state !== 'open' || pull.base.ref !== 'develop') throw new SubjectDenied('PR is not open into develop', true);
    if (pull.head.sha !== subject.candidateSha) throw new SubjectDenied('PR head changed', true);
    return subject;
  }
  // Older protected runs may lack the run-name. Authenticate the exact attempt's manifest against
  // the controller revision it declares, and never read anything at a ref the candidate controls.
  const declared = requestManifestSchema.parse(JSON.parse((await gh.artifact(run, `admission-request-${run.run_attempt}`)).text));
  const policySha = declared.binding.policySha;
  z.object({ status: z.enum(['identical', 'ahead']) }).parse(await gh.json(`compare/${policySha}...${revision}`));
  // Identity only: GitHub ran the default branch's controller YAML. The manifest's policy SHA,
  // checked to be on protected develop above, is what requestOf binds the request to.
  const branch = target.parse(subjectTarget(run.event));
  const { id, path } = await registeredWorkflow(gh, controllerFile);
  requireProducer(run, { id, path, revision: policySha }, gh.context.id, controllerEvent(branch));
  const { request } = await requestOf(gh, policySha, run, branch);
  return { target: request.binding.target, candidateSha: request.binding.candidateSha, pullRequest: request.binding.pullRequest,
    request: { runId: request.controller.runId, attempt: request.controller.attempt } };
}

async function observe(gh: GitHub, directory: string) {
  const revision = runtime(observerFile);
  const event = runFromEvent();
  manifest(directory, await verifyExecution(gh, revision, event.id, event.run_attempt));
}

export function gateInput() {
  const revision = runtime(executorFile);
  const request = requestManifestSchema.parse(JSON.parse(process.env.ADMISSION_REQUEST ?? ''));
  const source = artifact.parse(JSON.parse(process.env.ADMISSION_REQUEST_ARTIFACT ?? ''));
  const slot = z.enum(slotsFor(request)).parse(process.env.ADMISSION_SLOT);
  if (request.binding.policySha !== revision || hash(JSON.stringify(request)) !== source.contentDigest ||
      request.controller.runId !== source.runId || request.controller.attempt !== source.attempt) {
    throw new Error('Unbound gate input');
  }
  requireProtectedPolicy(request.binding);
  return { request, slot, record: {
    executor: ownAttempt(), requestArtifact: source, nonce: request.nonce, checkRunId: ownCheckRun(), slot,
  } };
}

export function writeGateFailure(directory: string, receipt: FailureReceipt) {
  manifest(join(directory, 'failure'), failureReceiptSchema.parse(receipt));
}

export function writeGateRecord(directory: string, record: JobRecord) {
  manifest(directory, jobRecordSchema.parse(record));
}

if (import.meta.main) {
  try {
    const [command, destination] = process.argv.slice(2);
    const gh = new GitHub();
    if (command === 'plan') await plan(gh);
    else {
      const directory = resolve(z.string().min(1).parse(destination));
      if (command === 'prepare') await prepare(gh, directory);
      else if (command === 'collect') await collect(gh, directory);
      else if (command === 'observe') await observe(gh, directory);
      else throw new Error('Unknown trusted admission command');
    }
  } catch (error) {
    const message = error instanceof Error && !('stderr' in error) ? error.message : 'Trusted host command failed';
    console.error('Admission error:', message.replace(/[\r\n]/g, ' ').slice(0, 512));
    process.exitCode = 1;
  }
}
