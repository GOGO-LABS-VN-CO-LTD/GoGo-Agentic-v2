import assert from 'node:assert/strict';
import { appendFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { z } from 'zod';
import { RestChecks } from './app.ts';
import { hash, policyPath, policySchema, selectRoster, sha, target } from './contract.ts';
import { currentPR, evaluation, executedRequest, requireCurrentBinding, requireGates, runtime, trigger,
  verifyExecution } from './control.ts';
import { fixtureName, fixtures } from './e2e-fixtures.ts';
import { GitHub, numericId } from './github.ts';
import type { Job, Run } from './github.ts';
import { approvalPolicyPath, approvalPolicySchema, authenticCheck, canonicalName, checkRunSchema, decisionSchema,
  effectiveApprovalDeadline, latestApproval, ledgerName, newerRequest, readLedger, stillValid } from './ledger.ts';
import type { ApprovalPolicy, Attempt, CheckRun, Decision, Entry, Subject } from './ledger.ts';
import { history, opsName, readOps } from './queue.ts';
import type { Evaluation, Policy, RequestManifest } from './contract.ts';

const workflowFile = 'trusted-admission-e2e.yml';
const runId = z.string().regex(/^[1-9]\d{0,15}$/).transform(Number).pipe(numericId);
const appExpected = z.enum(['success', 'failure', 'expiry', 'newest-failed']);
const inputsSchema = z.object({
  scenario: z.enum(['scope', 'receipt', 'aggregate-only', 'timeout', 'app']),
  fixture: z.string().optional(), pull_request: z.string().optional(), candidate_sha: z.string().optional(),
  branch: z.string().optional(), evidence_run: z.string().optional(), incomplete_run: z.string().optional(),
  control_run: z.string().optional(), prior_run: z.string().optional(),
  app_ready: z.enum(['true', 'false']).optional(), app_expected: z.string().optional(),
});

const workflowPath = `.github/workflows/${workflowFile}`;

async function timeoutEvidence(gh: GitHub) {
  const id = numericId.parse(Number(process.env.GITHUB_RUN_ID));
  const attempt = numericId.parse(Number(process.env.GITHUB_RUN_ATTEMPT));
  const response = z.object({ jobs: z.array(z.object({
    id: numericId, run_id: z.literal(id), name: z.string(), status: z.string(), conclusion: z.string().nullable(),
    started_at: z.iso.datetime().nullable(), completed_at: z.iso.datetime().nullable(),
    steps: z.array(z.object({ name: z.string(), conclusion: z.string().nullable() })),
  })) }).parse(await gh.json(`actions/runs/${id}/attempts/${attempt}/jobs`));
  const canaries = response.jobs.filter(job => job.name === 'S4 timeout canary');
  assert.equal(canaries.length, 1);
  const job = canaries[0]!;
  assert.equal(job.status, 'completed');
  assert.ok(job.conclusion === 'timed_out' || job.conclusion === 'cancelled');
  assert.ok(job.started_at && job.completed_at);
  assert.ok(Date.parse(job.completed_at) - Date.parse(job.started_at) >= 60_000);
  const wait = job.steps.find(step => step.name === 'Wait longer than the job timeout');
  assert.ok(wait?.conclusion === 'cancelled' || wait?.conclusion === 'timed_out', 'The wait step must have been interrupted');
  assert.notEqual(job.steps.find(step => step.name === 'Completion marker')?.conclusion, 'success');
  return { id, attempt, job, needsProviderLog: job.conclusion !== 'timed_out' };
}

type Fixture = typeof fixtures[keyof typeof fixtures];
type Inspected = { evaluation: Evaluation; policy: Policy; changedPaths: string[] };

/** policy.json of the protected checkout this harness runs from (runtime() pinned HEAD to it). */
export function protectedPolicy(file = policyPath): Policy {
  return policySchema.parse(JSON.parse(readFileSync(file, 'utf8')));
}

/** Gates a fixture must run: the protected roster of its scope, never a list kept in this harness. */
export function expectedSlots(policy: Policy, fixture: Pick<Fixture, 'scope'>) {
  return selectRoster(policy, fixture.scope).map(gate => gate.slot);
}

function requireFixture(inspected: Inspected, fixture: Fixture, policy: Policy) {
  assert.deepEqual(inspected.changedPaths.toSorted(), [...fixture.paths].sort());
  assert.equal(inspected.evaluation.scope, fixture.scope);
  assert.equal(inspected.evaluation.policyChanged, fixture.policyChanged);
  assert.deepEqual(inspected.policy, policy, 'Git inspection read another policy than the protected checkout');
}

export function requireCurrentDecisionRequest(latestRequest: Attempt | null, decision: Pick<Decision, 'request'>) {
  assert.equal(newerRequest(latestRequest, decision.request), false,
    'Canonical success belongs to an older admission request');
}

export function requireLegacyPullRequest(run: Run, binding: RequestManifest['binding']) {
  z.tuple([z.object({
    number: z.literal(binding.pullRequest),
    head: z.object({ sha: z.literal(binding.candidateSha) }),
    base: z.object({ ref: z.literal(binding.target), sha: z.literal(binding.baseSha) }),
  })]).parse(run.pull_requests);
}

export function legacyGateEvidence(jobs: Job[], expectedSlots: readonly string[], roster: readonly string[]) {
  const expected = new Set(expectedSlots);
  assert.ok(expectedSlots.every(slot => roster.includes(slot)), 'Expected gate is not in the protected roster');
  return roster.map(slot => {
    const matching = jobs.filter(job => job.name === slot);
    const successful = matching.filter(job => job.status === 'completed' && job.conclusion === 'success');
    assert.equal(successful.length, expected.has(slot) ? 1 : 0,
      `Legacy ${slot} result does not match the fixture roster`);
    return { slot, jobs: matching.map(({ id, status, conclusion }) => ({ id, status, conclusion })) };
  });
}

async function legacyAggregate(gh: GitHub, id: number, binding: RequestManifest['binding'], policy: Policy, fixture: Fixture) {
  const registered = z.object({ id: numericId, path: z.literal('.github/workflows/ci.yml') })
    .parse(await gh.json('actions/workflows/ci.yml'));
  const run = await gh.run(id);
  assert.equal(run.id, id);
  assert.equal(run.repository.id, gh.context.id);
  assert.equal(run.head_repository.id, gh.context.id);
  assert.equal(run.head_sha, binding.candidateSha);
  assert.equal(run.workflow_id, registered.id, 'Legacy CI workflow producer identity mismatch');
  assert.equal(run.event, 'pull_request');
  assert.equal(run.status, 'completed');
  requireLegacyPullRequest(run, binding);
  const jobs = await gh.jobs(run);
  const gates = legacyGateEvidence(jobs, expectedSlots(policy, fixture), expectedSlots(policy, { scope: 'full' }));
  const aggregates = jobs.filter(job => job.name === 'integration');
  assert.equal(aggregates.length, 1);
  const aggregate = aggregates[0]!;
  assert.equal(aggregate.status, 'completed');
  assert.equal(aggregate.conclusion, 'success');
  return { runId: run.id, attempt: run.run_attempt, aggregateJobId: aggregate.id, gates,
    jobs: jobs.map(({ id: jobId, name, conclusion }) => ({ jobId, name, conclusion })) };
}

async function protectedExecutor(gh: GitHub, id: number, revision: string) {
  const path = '.github/workflows/trusted-admission-executor.yml';
  const registered = z.object({ id: numericId, path: z.literal(path) })
    .parse(await gh.json('actions/workflows/trusted-admission-executor.yml'));
  const run = await gh.run(id);
  assert.equal(run.id, id);
  assert.equal(run.repository.id, gh.context.id);
  assert.equal(run.head_repository.id, gh.context.id);
  assert.equal(run.head_sha, revision);
  assert.equal(run.workflow_id, registered.id, 'Executor workflow producer identity mismatch');
  assert.ok(run.path === path || run.path === `${path}@develop` || run.path === `${path}@refs/heads/develop`);
  assert.equal(run.event, 'workflow_run');
  assert.equal(run.status, 'completed');
  assert.equal(run.run_attempt, 1, 'The proof-negative executor must be a fresh request, not a rerun');
  return run;
}

const gateFault = /^(?:Missing successful host gate|Executor gate artifact binding mismatch)$/;

async function aggregateEvidence(gh: GitHub, revision: string, binding: RequestManifest['binding'], policy: Policy,
  inputs: Pick<z.infer<typeof inputsSchema>, 'evidence_run' | 'incomplete_run' | 'control_run'>) {
  const slots = expectedSlots(policy, { scope: 'full' });
  assert.equal(binding.scope, 'full');
  let baseline = null;
  if (inputs.evidence_run || binding.target !== 'develop') {
    const id = runId.parse(inputs.evidence_run);
    baseline = await legacyAggregate(gh, id, binding, policy, fixtures.mixed);
    await assert.rejects(verifyExecution(gh, revision, id, baseline.attempt), /Workflow producer identity/);
  }
  const incompleteId = runId.parse(inputs.incomplete_run);
  const controlId = runId.parse(inputs.control_run);
  assert.notEqual(incompleteId, controlId);
  const negative = await proofNegative(gh, revision, incompleteId, binding);
  await assert.rejects(verifyExecution(gh, revision, negative.runId, negative.attempt));
  const controlRun = await protectedExecutor(gh, controlId, revision);
  const control = await verifyExecution(gh, revision, controlRun.id, controlRun.run_attempt);
  assert.deepEqual(control.binding, binding);
  assert.deepEqual(control.verifiedJobs.map(job => job.slot), slots);
  await requireCurrentBinding(gh, binding);
  return { roster: slots, baseline, negative, control,
    failBefore: baseline ? 'legacy integration aggregate and a protected executor missing a gate proof were insufficient' :
      'a protected executor missing a gate proof was insufficient',
    passAfter: 'protected verifier accepted only the receipt with every gate of the protected roster' };
}

/**
 * Proof-negative: a protected executor attempt that ran exactly this fixture's request and still
 * lacks a gate proof. Any other failure (unsuccessful run, missing receipt, another PR or SHA,
 * an attempt whose gates are all proven) is not this evidence.
 */
export async function proofNegative(gh: GitHub, revision: string, executorRunId: number, binding: RequestManifest['binding']) {
  const executed = await executedRequest(gh, revision, executorRunId);
  assert.deepEqual(executed.request.binding, binding, 'The incomplete executor ran another PR, SHA, base or policy');
  let fault: unknown;
  try {
    await requireGates(gh, executed);
  } catch (error) {
    fault = error;
  }
  assert.ok(fault instanceof Error, 'Every gate of this executor is proven; it is not a negative');
  assert.match(fault.message, gateFault, 'The executor must lack a host gate or a bound gate record');
  return { runId: executed.run.id, attempt: executed.run.run_attempt, conclusion: executed.run.conclusion,
    request: executed.request.controller, pullRequest: executed.request.binding.pullRequest,
    candidateSha: executed.request.binding.candidateSha, fault: fault.message };
}

const previousAppSnapshot = z.object({
  scenario: z.literal('app'), status: z.literal('PASS'),
  result: z.object({
    subject: z.object({ repositoryId: numericId, target, candidateSha: sha }),
    checks: z.array(z.object({ id: numericId, externalId: z.string().nullable(), conclusion: z.string().nullable() })),
  }),
});
const previousExpirySnapshot = previousAppSnapshot.extend({
  result: previousAppSnapshot.shape.result.extend({
    pr: numericId, appId: numericId, latestId: numericId, checkedAt: z.iso.datetime({ precision: 3 }),
    decision: decisionSchema,
  }),
});

/**
 * The App snapshot an earlier S4 run left, read only after that run is proven to be this harness on
 * protected develop: same workflow and repository, a develop dispatch, and a head commit that the
 * running protected revision contains (#132 F-04). Nothing is downloaded before those checks.
 */
export async function priorAppSnapshot(gh: Pick<GitHub, 'context' | 'json' | 'run' | 'artifact'>, revision: string, id: number) {
  const registered = z.object({ id: numericId, path: z.literal(workflowPath) })
    .parse(await gh.json(`actions/workflows/${workflowFile}`));
  const run = await gh.run(id);
  assert.equal(run.workflow_id, registered.id);
  assert.ok(run.path === workflowPath || run.path === `${workflowPath}@develop` || run.path === `${workflowPath}@refs/heads/develop`,
    'Prior run is not the protected harness');
  assert.equal(run.repository.id, gh.context.id);
  assert.equal(run.head_repository.id, gh.context.id);
  assert.equal(run.event, 'workflow_dispatch');
  assert.equal(run.head_branch, 'develop');
  assert.equal(run.status, 'completed');
  assert.equal(run.conclusion, 'success');
  z.object({ status: z.enum(['identical', 'ahead']) })
    .parse(await gh.json(`compare/${sha.parse(run.head_sha)}...${sha.parse(revision)}`));
  return gh.artifact(run, `admission-e2e-${run.run_attempt}`);
}

export async function appCheckTransition(previous: z.infer<typeof previousAppSnapshot>['result'],
  subject: Subject, latest: CheckRun, appId: number, checks: Pick<RestChecks, 'get' | 'repoApi'>) {
  assert.deepEqual(previous.subject, subject);
  const old = previous.checks.find(check => check.id !== latest.id) ?? previous.checks[0];
  assert.ok(old);
  if (previous.checks.length === 1 && latest.conclusion === 'failure') {
    assert.equal(latest.id, old.id, 'Expected failure on the prior canonical check ID');
    assert.equal(old.conclusion, 'success');
    assert.equal(latest.external_id, 'canonical');
  }
  let back: CheckRun;
  if (old.id === latest.id) {
    assert.equal(old.externalId, 'canonical');
    back = await checks.get(old.id);
    assert.deepEqual(back, latest);
    assert.notEqual(back.conclusion, old.conclusion, 'Expected an in-place conclusion transition');
  } else {
    assert.ok(previous.checks.some(check => check.id === latest.id),
      'Expected both check IDs in the prior duplicate snapshot');
    assert.ok(latest.id > old.id);
    back = await checks.get(old.id);
    assert.equal(back.id, old.id);
    assert.ok(authenticCheck(back, appId, subject, `trusted-admission-retired/${subject.target}`, checks.repoApi));
    assert.equal(back.external_id, 'retired');
    assert.equal(back.conclusion, 'failure');
    assert.notEqual(back.external_id, old.externalId);
  }
  return { before: old, after: { id: back.id, externalId: back.external_id, conclusion: back.conclusion } };
}

function expiryEvidence(prior: z.infer<typeof previousExpirySnapshot>['result'], pr: number, latest: CheckRun,
  decision: Decision, ledger: Entry[], policy: ApprovalPolicy, ops: Awaited<ReturnType<typeof readOps>>, readBack: Date) {
  const previous = prior.decision;
  const { approval, invalidateBy } = previous;
  assert.equal(prior.pr, pr, 'Expected the same PR in the prior success snapshot');
  assert.equal(previous.pullRequest, pr);
  assert.deepEqual({ repositoryId: previous.repositoryId, target: previous.target, candidateSha: previous.candidateSha },
    prior.subject);
  assert.equal(decision.pullRequest, pr);
  assert.equal(prior.appId, policy.appId);
  assert.equal(prior.latestId, latest.id);
  assert.deepEqual(prior.checks, [{ id: latest.id, externalId: 'canonical', conclusion: 'success' }]);
  assert.ok(previous.admit && previous.evaluation && previous.request && previous.executor && approval && invalidateBy,
    'Expected an admitted decision with an approval and invalidation deadline');
  const deadline = effectiveApprovalDeadline(approval.expiresAt, invalidateBy, policy);
  assert.ok(Date.parse(previous.decidedAt) <= Date.parse(prior.checkedAt) &&
    Date.parse(prior.checkedAt) < deadline, 'Expected the success snapshot before effective invalidateBy');
  assert.ok(Date.parse(decision.decidedAt) >= deadline, 'Check was lowered before effective invalidateBy');
  assert.ok(Date.parse(decision.decidedAt) <= readBack.getTime(), 'Canonical failure was read back before its decision');
  assert.ok(readBack.getTime() < Date.parse(approval.expiresAt), 'Canonical failure was read back at or after expiresAt');
  assert.equal(decision.reason, 'approval deadline reached', 'Expected approval deadline reached');
  assert.equal(decision.generation, previous.generation + 1);
  assert.deepEqual(decision.request, previous.request);
  assert.equal(decision.approvalPolicyVersion, previous.approvalPolicyVersion);

  const approved = latestApproval(ledger, 'ci-policy');
  assert.equal(approved?.approvalId, approval.approvalId, 'The original approval must be the latest CI approval');
  assert.equal(approved.expiresAt, approval.expiresAt);
  assert.equal(approved.approverEpoch, approval.approverEpoch);
  const validity = stillValid(previous, ledger, policy, previous.evaluation.policyDigest, new Date(prior.checkedAt));
  assert.ok(validity.valid, validity.reason);

  // The publisher keys each snapshot by the canonical check ID and its exact decision.
  const snapshotId = (value: Decision) => {
    const key = hash(JSON.stringify([latest.id, value])).slice(0, 32);
    return ops.find(({ op }) => op.type === 'snapshot' && op.opId === key &&
      JSON.stringify(op.decision) === JSON.stringify(value))?.run.id;
  };
  const beforeSnapshotId = snapshotId(previous);
  const afterSnapshotId = snapshotId(decision);
  assert.ok(beforeSnapshotId && afterSnapshotId && beforeSnapshotId < afterSnapshotId,
    'Expected both canonical generations in the journal');
  const done = ops.find(({ run, op }) => op.type === 'done' && op.outcome === 'written' &&
    run.id > afterSnapshotId && JSON.stringify(op.decision) === JSON.stringify(decision));
  assert.ok(done, 'Expected a completed sweep for the lowered decision');
  const intent = ops.find(({ run, op }) => op.type === 'intent' && op.operation === 'sweep' &&
    op.opId === done.op.opId && run.id < afterSnapshotId);
  assert.ok(intent, 'Expected a sweep intent for the lowered decision');
  return { approvalId: approval.approvalId, invalidateBy, effectiveInvalidateBy: new Date(deadline).toISOString(),
    expiresAt: approval.expiresAt, readBackAt: readBack.toISOString(),
    beforeSnapshotId, afterSnapshotId, sweepIntentId: intent.run.id, sweepDoneId: done.run.id };
}

async function appEvidence(gh: GitHub, revision: string, inputs: z.infer<typeof inputsSchema>) {
  const branch = target.parse(inputs.branch);
  const candidateSha = sha.parse(inputs.candidate_sha);
  const pr = runId.parse(inputs.pull_request);
  const expected = appExpected.parse(inputs.app_expected);
  if (expected === 'expiry') assert.ok(inputs.prior_run, 'Expiry requires prior_run from a success snapshot');
  assert.equal(await currentPR(gh, pr, branch), candidateSha);

  const policy = approvalPolicySchema.parse(JSON.parse(readFileSync(approvalPolicyPath, 'utf8')));
  const subject = { repositoryId: gh.context.id, target: branch, candidateSha };
  const name = canonicalName(branch);
  const checks = new RestChecks(fetch, gh.context.repository, policy.appId, z.string().min(1).parse(process.env.GH_TOKEN), null);
  const all = (await checks.list(candidateSha, name)).sort((a, b) => a.id - b.id);
  assert.ok(all.length > 0, 'The configured App must have published a check');
  assert.equal(new Set(all.map(check => check.id)).size, all.length);
  const latest = all.at(-1)!;
  const query = new URLSearchParams({ check_name: name, filter: 'latest', app_id: String(policy.appId), per_page: '100' });
  const provider = z.object({ total_count: z.literal(1), check_runs: z.tuple([checkRunSchema]) })
    .parse(await gh.json(`commits/${candidateSha}/check-runs?${query}`));
  assert.deepEqual(provider.check_runs[0], latest, 'Latest read-back must select the highest ID');

  for (const check of all) {
    assert.ok(authenticCheck(check, policy.appId, subject, name, checks.repoApi));
    assert.deepEqual(await checks.get(check.id), check);
    assert.equal(check.status, 'completed');
  }
  if (expected === 'newest-failed') {
    assert.equal(latest.conclusion, 'failure');
    assert.ok(all.slice(0, -1).some(check => check.conclusion === 'success'), 'Expected an older success on the same SHA');
  } else {
    assert.equal(all.length, 1, 'The publisher must leave a single canonical check');
    assert.equal(latest.conclusion, expected === 'expiry' ? 'failure' : expected);
    assert.equal(latest.external_id, 'canonical');
  }
  const decision = decisionSchema.parse(JSON.parse(latest.output.summary ?? ''));
  assert.equal(decision.repositoryId, subject.repositoryId);
  assert.equal(decision.target, branch);
  assert.equal(decision.candidateSha, candidateSha);
  assert.equal(decision.admit, expected === 'success');
  const ledger = readLedger(await checks.list(candidateSha, ledgerName(branch)), policy, subject, checks.repoApi);
  const ops = await readOps({ checks, policy, subject });
  const opHistory = history(ops);
  const fixture = inputs.fixture ? fixtures[fixtureName.parse(inputs.fixture)] : null;
  const inspected = fixture ? await evaluation(gh, pr, candidateSha, revision, branch) : null;
  if (fixture && inspected) {
    requireFixture(inspected, fixture, protectedPolicy());
    if (fixture.appExpected) assert.equal(expected, fixture.appExpected);
  }
  if (expected === 'success') {
    const { evaluation: binding } = inspected ?? await evaluation(gh, pr, candidateSha, revision, branch);
    assert.deepEqual(decision.evaluation, binding);
    if (binding.policyChanged) assert.ok(decision.approval, 'Policy changes require an Owner approval');
    assert.equal(decision.pullRequest, pr);
    assert.ok(decision.executor);
    const receipt = await verifyExecution(gh, revision, decision.executor.runId, decision.executor.attempt);
    assert.deepEqual(receipt.binding, { ...binding, repositoryId: gh.context.id, pullRequest: pr });
    assert.deepEqual(decision.proofJobIds, receipt.verifiedJobs.map(job => job.jobId));
    assert.deepEqual(decision.request,
      { runId: receipt.controllerArtifact.runId, attempt: receipt.controllerArtifact.attempt });
    const validity = stillValid(decision, ledger, policy, binding.policyDigest, new Date());
    assert.ok(validity.valid, validity.reason);
    requireCurrentDecisionRequest(opHistory.latestRequest, decision);
  } else if (fixture?.appExpected === 'failure') {
    assert.ok(inspected);
    assert.deepEqual(decision.evaluation, inspected.evaluation);
    assert.equal(decision.pullRequest, pr);
    assert.equal(decision.reason, 'policy change: no Owner approval');
    assert.equal(decision.approval, null);
    assert.ok(decision.executor, 'A policy denial must retain the verified executor');
  }

  let transition;
  let expiry;
  if (inputs.prior_run) {
    const prior = await priorAppSnapshot(gh, revision, runId.parse(inputs.prior_run));
    const snapshot: unknown = JSON.parse(prior.text);
    const previous = previousAppSnapshot.parse(snapshot).result;
    transition = { prior: prior.artifact, ...await appCheckTransition(previous, subject, latest, policy.appId, checks) };
    if (expected === 'expiry') {
      expiry = expiryEvidence(previousExpirySnapshot.parse(snapshot).result, pr, latest, decision, ledger, policy, ops, new Date());
    }
  }

  const merge = z.object({ mergeable: z.boolean().nullable(), mergeable_state: z.string(), merge_commit_sha: sha.nullable() })
    .parse(await gh.json(`pulls/${pr}`));
  assert.equal(await currentPR(gh, pr, branch), candidateSha);
  return { subject, pr, appId: policy.appId, checkedAt: new Date().toISOString(), decision, ledger,
    checks: all.map(check => ({ id: check.id, externalId: check.external_id, conclusion: check.conclusion })),
    latestId: latest.id, merge, transition, expiry, opsContext: opsName(branch),
    operations: ops.map(({ run, op }) => ({ id: run.id, op })), latestRequest: opHistory.latestRequest };
}

async function main() {
  const revision = runtime(workflowFile);
  const gh = new GitHub();
  if (process.env.GITHUB_EVENT_NAME !== 'workflow_dispatch') throw new Error('Expected a manual E2E run');
  const { inputs } = z.object({ inputs: inputsSchema }).parse(trigger());
  const scenario = inputs.scenario;
  const directory = z.string().min(1).parse(process.argv[2]);
  const summary = z.string().min(1).parse(process.env.GITHUB_STEP_SUMMARY);
  const write = (status: 'PASS' | 'NOT RUN' | 'NEEDS LOG', result: unknown) => {
    mkdirSync(directory, { recursive: true });
    writeFileSync(join(directory, 'manifest.json'), JSON.stringify({
      schemaVersion: 1, scenario, status, repositoryId: gh.context.id, revision,
      runId: numericId.parse(Number(process.env.GITHUB_RUN_ID)), attempt: numericId.parse(Number(process.env.GITHUB_RUN_ATTEMPT)), result,
    }, null, 2), { flag: 'wx' });
    appendFileSync(summary, `## S4 ${scenario}: ${status}\n`);
  };
  if (scenario === 'timeout') {
    const result = await timeoutEvidence(gh);
    return write(result.needsProviderLog ? 'NEEDS LOG' : 'PASS', result);
  }
  if (scenario === 'app') {
    if (inputs.app_ready !== 'true') {
      appendFileSync(summary, 'App-dependent evidence is gated until the Owner completes the canary and S3 checkpoint.\n\n');
      return write('NOT RUN', { reason: 'App checkpoint not confirmed' });
    }
    return write('PASS', await appEvidence(gh, revision, inputs));
  }

  const name = fixtureName.parse(inputs.fixture);
  const fixture = fixtures[name];
  const pr = runId.parse(inputs.pull_request);
  const branch = target.parse(inputs.branch);
  const candidate = sha.parse(inputs.candidate_sha);
  const inspected = await evaluation(gh, pr, candidate, revision, branch);
  const binding = { ...inspected.evaluation, repositoryId: gh.context.id, pullRequest: pr };
  const policy = protectedPolicy();
  requireFixture(inspected, fixture, policy);
  const slots = expectedSlots(policy, fixture);
  const evaluated = { fixture: name, fixtureDigest: hash(JSON.stringify(fixture)), expectedSlots: slots, ...inspected };
  if (scenario === 'scope') {
    await requireCurrentBinding(gh, binding);
    return write('PASS', evaluated);
  }

  if (scenario === 'aggregate-only') {
    assert.equal(name, 'mixed', 'aggregate-only requires the full-roster fixture');
    return write('PASS', { ...evaluated, ...await aggregateEvidence(gh, revision, binding, policy, inputs) });
  }

  const receipt = await verifyExecution(gh, revision, runId.parse(inputs.evidence_run), 1);
  assert.deepEqual(receipt.binding, binding);
  assert.deepEqual(receipt.verifiedJobs.map(job => job.slot), slots);
  return write('PASS', { ...evaluated, receipt });
}

if (import.meta.main) await main();
