import { readFileSync } from 'node:fs';
import { z } from 'zod';
import { hash, scopeSchema, sha } from './contract.ts';
import type { Evaluation } from './contract.ts';
import { installationToken, RestChecks } from './app.ts';
import * as control from './control.ts';
import { GitHub } from './github.ts';
import { policyDigestAt } from './inspect.ts';
import type { ChecksApi, CheckWrite } from './app.ts';
import {
  approvalExternalId, approvalPolicyPath, approvalPolicySchema, approvalSchema, authenticCheck, canonicalName,
  decide, decisionSchema, entrySchema, hour, ledgerName, ledgerSchemaVersion, projection, readLedger,
  latestApproval, newerRequest, revocationExternalId, revocationSchema, stillValid,
} from './ledger.ts';
import type { Approval, ApprovalPolicy, Attempt, CheckRun, Decision, DecideOptions, Entry, Receipt, Revocation, Subject,
} from './ledger.ts';
import { history, readOps, requireLease, withSubjectLock } from './queue.ts';
import type { Held, Operation } from './queue.ts';

/**
 * S3 publisher of `trusted-admission/<target>` (design §2.5, §3). Writer rules, because GitHub
 * check runs have no compare-and-set:
 *  - any writer may lower the canonical check to failure at any time;
 *  - raising to success is read ledger → decide → write → read back → re-read ledger and
 *    canonical set, and lowering again if anything moved;
 *  - more than one canonical check, a malformed one, or an unreadable ledger is denied and
 *    needs an Owner reconcile before a new success;
 *  - every writer that may raise runs inside the per-subject queue (queue.ts), and re-reads the
 *    protected tip, policy and PR binding (`fresh`) right before raising and at confirmation.
 */
export type Ctx = {
  checks: ChecksApi; policy: ApprovalPolicy; subject: Subject; now: () => Date;
  sleep: (ms: number) => Promise<void>;
  // TA3-F-03: throws if protected develop, its policy or the PR binding moved since verification.
  fresh: () => Promise<void>;
};
type Canonical = { run: CheckRun; decision: Decision | null };
const canonicalExternalId = 'canonical';
const retiredExternalId = 'retired';

export function loadApprovalPolicy(file = approvalPolicyPath): ApprovalPolicy {
  return approvalPolicySchema.parse(JSON.parse(readFileSync(file, 'utf8')));
}

async function canonicalChecks(ctx: Ctx): Promise<Canonical[]> {
  const name = canonicalName(ctx.subject.target);
  const runs = await ctx.checks.list(ctx.subject.candidateSha, name);
  // Duplicates retired by an Owner reconcile stay failure forever and are no longer canonical.
  return runs.filter(run => run.app?.id === ctx.policy.appId && run.name === name &&
    !(run.external_id === retiredExternalId && run.conclusion === 'failure')).map(run => {
    if (!authenticCheck(run, ctx.policy.appId, ctx.subject, name, ctx.checks.repoApi)) {
      throw new Error('Canonical check is bound elsewhere');
    }
    const parsed = run.external_id === canonicalExternalId
      ? decisionSchema.safeParse(safeJson(run.output.summary)) : undefined;
    const decision = parsed?.success && sameSubject(parsed.data, ctx.subject) ? parsed.data : null;
    return { run, decision };
  });
}

function safeJson(text: string | null): unknown {
  try {
    return JSON.parse(text ?? '');
  } catch {
    return undefined;
  }
}

function sameSubject(decision: Subject, subject: Subject) {
  return decision.repositoryId === subject.repositoryId && decision.target === subject.target &&
    decision.candidateSha === subject.candidateSha;
}

export async function ledger(ctx: Ctx): Promise<Entry[]> {
  const runs = await ctx.checks.list(ctx.subject.candidateSha, ledgerName(ctx.subject.target));
  return readLedger(runs, ctx.policy, ctx.subject, ctx.checks.repoApi);
}

function canonicalBody(ctx: Ctx, decision: Decision): CheckWrite {
  return {
    name: canonicalName(ctx.subject.target), external_id: canonicalExternalId,
    conclusion: decision.admit ? 'success' : 'failure',
    title: decision.admit ? 'Admitted' : 'Denied', summary: JSON.stringify(decisionSchema.parse(decision)),
  };
}

/** Write one canonical decision and authenticate the read-back by check ID. */
async function write(ctx: Ctx, existing: CheckRun | undefined, decision: Decision): Promise<CheckRun> {
  const body = canonicalBody(ctx, decision);
  const written = existing ? await ctx.checks.update(existing.id, body)
    : await ctx.checks.create(ctx.subject.candidateSha, body);
  const back = await ctx.checks.get(written.id);
  const parsed = decisionSchema.safeParse(safeJson(back.output.summary));
  if (back.id !== written.id || (existing && back.id !== existing.id) ||
      !authenticCheck(back, ctx.policy.appId, ctx.subject, body.name, ctx.checks.repoApi) ||
      back.external_id !== canonicalExternalId || back.status !== 'completed' || back.conclusion !== body.conclusion ||
      !parsed.success || parsed.data.generation !== decision.generation || projection(parsed.data) !== projection(decision)) {
    throw new Error('Canonical check read-back does not match the write');
  }
  return back;
}

/** Lower every canonical check of the subject to failure (fail closed); create one if none exists. */
export async function lower(ctx: Ctx, reason: string, meta: Pick<DecideOptions, 'request' | 'pullRequest'> = {},
): Promise<Decision> {
  const canonical = await canonicalChecks(ctx);
  const deny = (generation: number, previous: Decision | null): Decision => ({
    ...decide(null, [], ctx.policy, ctx.subject, ctx.now(), {
      denial: reason, request: meta.request ?? previous?.request ?? null,
      pullRequest: meta.pullRequest ?? previous?.pullRequest ?? null,
    }), generation,
  });
  let last: Decision | undefined;
  if (canonical.length === 0) {
    last = deny(1, null);
    await write(ctx, undefined, last);
    return last;
  }
  for (const { run, decision } of canonical) {
    const pendingUnchanged = !meta.request || newerRequest(decision?.request, meta.request) ||
      JSON.stringify(decision?.request) === JSON.stringify(meta.request);
    if (run.conclusion === 'failure' && decision && !decision.admit && pendingUnchanged) {
      last = decision;
      continue;
    }
    last = deny((decision?.generation ?? 0) + 1, decision);
    await write(ctx, run, last);
  }
  if (!last) throw new Error('Nothing lowered');
  return last;
}

/**
 * Recompute the canonical decision from the full ledger and a freshly verified receipt. Must
 * run as the queue holder (`held`); `withLock` below is the normal entry.
 */
export async function publish(ctx: Ctx, held: Held, receipt: Receipt | null, denial?: string): Promise<Decision> {
  const canonical = await canonicalChecks(ctx);
  if (canonical.length > 1 || canonical.some(entry => !entry.decision)) {
    await lower(ctx, 'ambiguous canonical check; reconcile required');
    throw new Error('Ambiguous canonical check; lowered and reconcile required');
  }
  let entries: Entry[];
  try {
    entries = await ledger(ctx);
  } catch (error) {
    await lower(ctx, 'unreadable approval ledger');
    throw error;
  }
  const desired = decide(receipt, entries, ctx.policy, ctx.subject, ctx.now(), {
    ...(denial === undefined ? {} : { denial }), latestRequest: held.history.latestRequest,
  });
  const current = canonical[0];
  if (current?.decision && projection(current.decision) === projection(desired) &&
      current.run.conclusion === (desired.admit ? 'success' : 'failure')) {
    return current.decision; // idempotent retry or duplicate delivery
  }
  const decision: Decision = { ...desired, generation: (current?.decision?.generation ?? 0) + 1 };
  if (!decision.admit || !decision.evaluation) {
    await write(ctx, current?.run, decision);
    return decision;
  }

  // Raising to success. Re-read the protected state first; deny wins on anything that moved,
  // including a write whose outcome is unknown (the queue reconciles it if we die here).
  requireLease(held, ctx.now());
  await ctx.fresh();
  const written = await write(ctx, current?.run, decision);
  const confirmed = await (async () => {
    await ctx.fresh();
    const after = await canonicalChecks(ctx);
    const latest = await ledger(ctx);
    const ops = history(await readOps(ctx));
    const check = stillValid(decision, latest, ctx.policy, decision.evaluation?.policyDigest ?? '', ctx.now());
    if (after.length !== 1 || after[0]?.run.id !== written.id || after[0].decision?.generation !== decision.generation) {
      return 'canonical check changed';
    }
    if (newerRequest(ops.latestRequest, decision.request)) return 'superseded by a newer admission request';
    return check.valid ? null : check.reason;
  })().catch((error: unknown) => error instanceof Error ? error.message : 'unreadable state');
  if (confirmed) {
    await lower(ctx, `admission moved during publish: ${confirmed}`);
    throw new Error('Admission moved during publish; lowered');
  }
  return decision;
}

/** Run one writer operation for the subject inside the durable queue. */
export function withLock(
  ctx: Ctx, operation: Operation, request: Attempt | null, body: (held: Held) => Promise<Decision | null>,
): Promise<Decision | null> {
  return withSubjectLock(ctx, operation, request, reason => lower(ctx, reason), body);
}

/** Append one ledger entry. A retry first reads back by external ID; nothing is created twice. */
export async function append(ctx: Ctx, entry: Entry): Promise<CheckRun> {
  const parsed = entrySchema.parse(entry);
  if (!sameSubject(parsed, ctx.subject)) throw new Error('Ledger entry is bound to another subject');
  const name = ledgerName(ctx.subject.target);
  const external = parsed.type === 'approval' ? approvalExternalId(parsed.approvalId) : revocationExternalId(parsed.approvalId);
  const summary = JSON.stringify(parsed);
  const matches = (run: CheckRun) => authenticCheck(run, ctx.policy.appId, ctx.subject, name, ctx.checks.repoApi) &&
    run.external_id === external;
  const existing = (await ctx.checks.list(ctx.subject.candidateSha, name)).filter(matches);
  if (existing.length > 1) throw new Error('Duplicate ledger entry');
  if (existing[0]) {
    if (existing[0].output.summary !== summary) throw new Error('Ledger entry exists with different content');
    return existing[0];
  }
  const created = await ctx.checks.create(ctx.subject.candidateSha, {
    name, external_id: external, conclusion: 'neutral', title: parsed.type, summary,
  });
  const back = await ctx.checks.get(created.id);
  if (!matches(back) || back.output.summary !== summary) throw new Error('Ledger read-back does not match the write');
  return back;
}

/** Inputs an Owner states in a dispatch; each must match what protected code computes. */
export const approveInputSchema = z.strictObject({
  pull_request: z.string().regex(/^[1-9]\d{0,9}$/),
  candidate_sha: sha,
  scope: scopeSchema,
  proposed_digest: z.string().regex(/^[0-9a-f]{64}$/),
  review_ref: z.string(),
  ttl_hours: z.string().regex(/^[1-9]\d{0,2}$/),
});
export const revokeInputSchema = z.strictObject({ candidate_sha: sha, approval_id: z.string().regex(/^[0-9a-f]{32}$/) });
export const reconcileInputSchema = z.strictObject({ pull_request: z.string().regex(/^[1-9]\d{0,9}$/), candidate_sha: sha });

export type Dispatch = { runId: number; runAttempt: number; eventName: string; actorId: number; actor: string;
  triggeringActor: string; senderId: number };

/** Only an Owner, acting directly in a first attempt of a protected dispatch, may write the ledger. */
export function ownerDispatch(dispatch: Dispatch, policy: ApprovalPolicy): number {
  if (!policy.ownerIds) throw new Error('Owner IDs are not pinned; approvals are disabled');
  if (dispatch.eventName !== 'workflow_dispatch' || dispatch.runAttempt !== 1 ||
      dispatch.senderId !== dispatch.actorId || dispatch.triggeringActor !== dispatch.actor ||
      !policy.ownerIds.includes(dispatch.actorId)) {
    throw new Error('Only an Owner may write the approval ledger, from a first-attempt dispatch');
  }
  return dispatch.actorId;
}

export function approvalFor(
  evaluation: Evaluation, inputs: z.infer<typeof approveInputSchema>, policy: ApprovalPolicy, subject: Subject,
  approverId: number, dispatch: Dispatch, now: Date, supersedes: string | null,
): Approval {
  if (inputs.candidate_sha !== evaluation.candidateSha || inputs.candidate_sha !== subject.candidateSha) {
    throw new Error('Approval SHA differs from the current PR head');
  }
  if (inputs.scope !== evaluation.scope) throw new Error('Approval scope differs from the protected evaluation');
  if (inputs.proposed_digest !== evaluation.proposedDigest) throw new Error('Approval digest differs from the proposed policy');
  if (evaluation.targetDigest !== evaluation.policyDigest) throw new Error('Target policy differs from protected');
  const ttl = Number(inputs.ttl_hours);
  if (ttl > policy.maxTtlHours) throw new Error('Approval TTL exceeds the policy limit');
  return approvalSchema.parse({
    schemaVersion: ledgerSchemaVersion, type: 'approval',
    // Derived from the dispatch run so a retry of the same run appends the same entry.
    approvalId: hash(`${subject.repositoryId}:${dispatch.runId}`).slice(0, 32),
    repositoryId: subject.repositoryId, target: subject.target, candidateSha: subject.candidateSha,
    kind: 'ci-policy', scope: evaluation.scope, policySha: evaluation.policySha, policyVersion: evaluation.policyVersion,
    policyDigest: evaluation.policyDigest, proposedDigest: evaluation.proposedDigest,
    approvalPolicyVersion: policy.version, approverEpoch: policy.approverEpoch, approverId,
    reviewRef: inputs.review_ref, reviewedSha: inputs.candidate_sha,
    issuedAt: now.toISOString(), expiresAt: new Date(now.getTime() + ttl * hour).toISOString(), supersedes,
  });
}

export function revocationFor(approvalId: string, subject: Subject, revokerId: number, now: Date): Revocation {
  return revocationSchema.parse({
    schemaVersion: ledgerSchemaVersion, type: 'revoke', approvalId, ...subject, revokerId, revokedAt: now.toISOString(),
  });
}

/**
 * Revoke invalidates immediately and is retry-safe (TA3-F-06): lower first, reuse an existing
 * authenticated tombstone for the approval (or append one), then lower again with read-back,
 * and finally record the revoke as a queued operation so a dead raiser is reconciled.
 */
export async function revoke(ctx: Ctx, approvalId: string, revokerId: number): Promise<void> {
  const early = await lower(ctx, 'approval revoked').then(() => null, (error: unknown) => error);
  const entries = await ledger(ctx).catch(() => null);
  const existing = entries?.find(entry => entry.type === 'revoke' && entry.approvalId === approvalId);
  if (!existing) await append(ctx, revocationFor(approvalId, ctx.subject, revokerId, ctx.now()));
  await lower(ctx, 'approval revoked');
  await withLock(ctx, 'revoke', null, () => lower(ctx, 'approval revoked'));
  if (early instanceof Error && !(await canonicalChecks(ctx)).every(entry => entry.run.conclusion === 'failure')) {
    throw early;
  }
}

/**
 * Q2 Owner reconcile on the same SHA: retire every duplicate canonical check except the newest,
 * lower the survivor, then re-publish from a freshly verified receipt and prove exactly one
 * canonical check. Deny stays until the read-back passes.
 */
export async function reconcile(ctx: Ctx, verify: (executor: Attempt) => Promise<Receipt>): Promise<Decision | null> {
  return withLock(ctx, 'reconcile', null, async held => {
    const name = canonicalName(ctx.subject.target);
    const runs = (await ctx.checks.list(ctx.subject.candidateSha, name))
      .filter(run => authenticCheck(run, ctx.policy.appId, ctx.subject, name, ctx.checks.repoApi))
      .sort((a, b) => a.id - b.id);
    const survivor = runs.at(-1);
    for (const run of runs.slice(0, -1)) {
      if (run.external_id === retiredExternalId && run.conclusion === 'failure') continue;
      const body = { name, external_id: retiredExternalId, conclusion: 'failure' as const, title: 'Retired duplicate',
        summary: JSON.stringify({ ...decide(null, [], ctx.policy, ctx.subject, ctx.now(),
          { denial: 'retired duplicate canonical check' }), generation: 1 }) };
      await ctx.checks.update(run.id, body);
      const back = await ctx.checks.get(run.id);
      if (back.external_id !== retiredExternalId || back.conclusion !== 'failure') throw new Error('Retire read-back failed');
    }
    if (survivor && survivor.external_id !== canonicalExternalId) {
      throw new Error('Newest canonical candidate is not a canonical check; reconcile needs a new head');
    }
    await lower(ctx, 'reconcile in progress');
    if ((await canonicalChecks(ctx)).length !== 1) throw new Error('Reconcile did not leave exactly one canonical check');
    const executor = held.history.latestExecutor;
    if (!executor) return null;
    return publish(ctx, held, await verify(executor));
  });
}

/**
 * Expiry/policy invalidator. Lowers a published success whose approval deadline (minus the
 * margin), revocation, epoch or protected policy no longer holds. It cannot enforce anything
 * at merge time by itself (design §3); that is the S4 merge-consumer question.
 */
export async function sweep(ctx: Ctx, activePolicyDigest: string): Promise<'kept' | 'lowered' | 'absent'> {
  const canonical = await canonicalChecks(ctx);
  if (canonical.length === 0) return 'absent';
  if (canonical.length > 1 || canonical.some(entry => !entry.decision)) {
    await lower(ctx, 'ambiguous canonical check; reconcile required');
    return 'lowered';
  }
  const [{ run, decision }] = canonical as [Canonical & { decision: Decision }];
  if (!decision.admit && run.conclusion === 'failure') return 'kept';
  let entries: Entry[] | null = null;
  try {
    entries = await ledger(ctx);
  } catch {
    entries = null;
  }
  const check = entries ? stillValid(decision, entries, ctx.policy, activePolicyDigest, ctx.now()) : null;
  // A success whose own decision is past its deadline is lowered even when the ledger is fine.
  if (check?.valid && run.conclusion === 'success') return 'kept';
  await lower(ctx, check?.reason ?? 'unreadable approval ledger');
  return 'lowered';
}

export async function appChecks(env: NodeJS.ProcessEnv, key: string, policy: ApprovalPolicy, repository: string,
  repositoryId: number, fetcher: typeof fetch = fetch, now = new Date()): Promise<RestChecks> {
  const readToken = z.string().min(1).parse(env.GH_TOKEN);
  if (!key) return new RestChecks(fetcher, repository, policy.appId, readToken, null);
  // The environment variable must agree with the protected pin; the pin is what reads trust.
  if (Number(env.ADMISSION_APP_ID) !== policy.appId) throw new Error('ADMISSION_APP_ID differs from the pinned App');
  const token = await installationToken(fetcher, policy.appId, key, repository, repositoryId, now);
  return new RestChecks(fetcher, repository, policy.appId, readToken, token);
}

const publisherFile = 'trusted-admission-publish.yml';
const controllerPath = '.github/workflows/trusted-admission-controller.yml';

/**
 * Executor completion. Only a verification failure turns into a denial for the subject the
 * protected controller named; a publish failure (read-back, ambiguity, moved state) propagates.
 * An executor that died before writing its receipt names no subject, but the pending mark
 * written at controller completion already holds the subject denied (TA3-F-04).
 */
export async function onExecutorCompletion(
  verify: () => Promise<Receipt>, subjectOf: () => Promise<Subject | null>,
  settle: (candidateSha: string, receipt: Receipt | null, denial?: string) => Promise<void>,
): Promise<'settled' | 'denied' | 'nothing'> {
  let receipt: Receipt;
  try {
    receipt = await verify();
  } catch {
    const subject = await subjectOf();
    if (!subject) return 'nothing';
    await settle(subject.candidateSha, null, 'receipt verification failed');
    return 'denied';
  }
  await settle(receipt.binding.candidateSha, receipt);
  return 'settled';
}

/** TA3-F-04: a new protected controller request lowers the subject until that request finishes. */
export function markPending(ctx: Ctx, request: Attempt, pullRequest: number): Promise<Decision | null> {
  return withLock(ctx, 'pending', request, () => lower(ctx, 'admission request pending', { request, pullRequest }));
}

function dispatchFromEnv(event: unknown): Dispatch {
  const env = process.env;
  return {
    runId: Number(env.GITHUB_RUN_ID), runAttempt: Number(env.GITHUB_RUN_ATTEMPT), eventName: env.GITHUB_EVENT_NAME ?? '',
    actorId: Number(env.GITHUB_ACTOR_ID), actor: env.GITHUB_ACTOR ?? '', triggeringActor: env.GITHUB_TRIGGERING_ACTOR ?? '',
    senderId: z.object({ sender: z.object({ id: z.number() }) }).parse(event).sender.id,
  };
}

function report(label: string, value: unknown) {
  // Decisions and subjects only; tokens never reach this process's output.
  console.log(`${label} ${JSON.stringify(value)}`);
}

const sleep = (ms: number) => new Promise<void>(resolve => setTimeout(resolve, ms));

/** CLI body. The entry point removed the App key from process.env before any module loaded. */
export async function main(appKey: string) {
  const gh = new GitHub();
  const revision = control.runtime(publisherFile);
  const policy = loadApprovalPolicy();
  const checks = await appChecks(process.env, appKey, policy, gh.context.repository, gh.context.id);
  const shadow = !appKey;
  const event = control.trigger();
  const ctxFor = (candidateSha: string, pullRequest: number | null): Ctx => ({
    checks, policy, now: () => new Date(), sleep,
    subject: { repositoryId: gh.context.id, target: 'develop', candidateSha: sha.parse(candidateSha) },
    fresh: async () => {
      // The checkout (and so the approval policy and epoch) is the protected tip only while
      // develop has not moved; the PR must still point at this exact SHA.
      await control.requireCurrentDevelop(gh, revision);
      if (pullRequest === null || await control.currentPR(gh, pullRequest) !== candidateSha) {
        throw new Error('PR binding moved');
      }
    },
  });
  const settle = async (ctx: Ctx, receipt: Receipt | null, denial?: string) => {
    if (shadow) {
      const ops = history(await readOps(ctx));
      report('shadow decision (App key not provisioned, nothing published):', decide(receipt, await ledger(ctx), policy,
        ctx.subject, ctx.now(), { ...(denial === undefined ? {} : { denial }), latestRequest: ops.latestRequest }));
    } else {
      report('published decision:', await withLock(ctx, 'publish', receipt?.controllerArtifact ?? null,
        held => publish(ctx, held, receipt, denial)));
    }
  };
  const sweepAll = async () => {
    // Event-driven on every develop push; the invalidator always judges against the current tip.
    try {
      await control.requireCurrentDevelop(gh, revision);
    } catch {
      report('develop moved; the run for the newer tip sweeps:', { revision });
      return;
    }
    const active = policyDigestAt(process.cwd(), revision);
    for (let page = 1; page <= 10; page++) {
      const pulls = z.array(z.object({ number: z.number().int().positive(), head: z.object({ sha }) }))
        .parse(await gh.json(`pulls?state=open&base=develop&per_page=100&page=${page}`));
      for (const pull of pulls) {
        const ctx = ctxFor(pull.head.sha, pull.number);
        if (shadow) report('shadow sweep:', { candidateSha: pull.head.sha });
        else report('sweep:', { candidateSha: pull.head.sha, result: await sweep(ctx, active) });
      }
      if (pulls.length < 100) return;
    }
    throw new Error('Too many open pull requests to sweep');
  };

  const eventName = process.env.GITHUB_EVENT_NAME;
  if (eventName === 'workflow_run') {
    const run = z.object({ action: z.literal('completed'), workflow_run: z.object({
      id: z.number(), run_attempt: z.number(), path: z.string() }) }).parse(event).workflow_run;
    if (run.path === controllerPath || run.path.startsWith(`${controllerPath}@`)) {
      const pending = await control.controllerSubject(gh, revision, run.id);
      if (!pending) {
        report('nothing to mark pending:', { controllerRunId: run.id });
        return;
      }
      const ctx = ctxFor(pending.candidateSha, pending.pullRequest);
      if (shadow) report('shadow pending mark:', pending);
      else report('pending:', await markPending(ctx, pending.request, pending.pullRequest));
      return;
    }
    let pr: number | null = null;
    const outcome = await onExecutorCompletion(
      async () => {
        const receipt = await control.verifyExecution(gh, revision, run.id, run.run_attempt);
        pr = receipt.binding.pullRequest;
        return receipt;
      },
      () => control.executionSubject(gh, revision, run.id),
      (candidateSha, receipt, denial) => settle(ctxFor(candidateSha, pr), receipt, denial),
    );
    if (outcome === 'nothing') report('nothing to publish:', { executorRunId: run.id });
  } else if (eventName === 'push') {
    await sweepAll();
  } else if (eventName === 'workflow_dispatch') {
    const inputs = z.object({ inputs: z.record(z.string(), z.string()) }).parse(event).inputs;
    const { operation, ...rest } = inputs;
    const fields = Object.fromEntries(Object.entries(rest).filter(([, value]) => value !== ''));
    if (operation === 'sweep') {
      await sweepAll();
      return;
    }
    if (shadow) throw new Error('App key is not provisioned; the approval ledger cannot be written');
    const approverId = ownerDispatch(dispatchFromEnv(event), policy);
    const reverify = (pullRequest: number, ctx: Ctx) => async (executor: Attempt) => {
      const receipt = await control.verifyExecution(gh, revision, executor.runId, executor.attempt);
      if (receipt.binding.pullRequest !== pullRequest || receipt.binding.candidateSha !== ctx.subject.candidateSha) {
        throw new Error('Receipt belongs to another PR or SHA');
      }
      return receipt;
    };
    if (operation === 'approve') {
      const parsed = approveInputSchema.parse(fields);
      const pullRequest = Number(parsed.pull_request);
      const ctx = ctxFor(parsed.candidate_sha, pullRequest);
      const { evaluation } = await control.evaluation(gh, pullRequest, parsed.candidate_sha, revision);
      const previous = latestApproval(await ledger(ctx), 'ci-policy')?.approvalId ?? null;
      const approval = approvalFor(evaluation, parsed, policy, ctx.subject, approverId,
        dispatchFromEnv(event), ctx.now(), previous);
      await append(ctx, approval);
      report('approval recorded:', { approvalId: approval.approvalId, expiresAt: approval.expiresAt });
      const executor = history(await readOps(ctx)).latestExecutor;
      if (executor) {
        const receipt = await reverify(pullRequest, ctx)(executor);
        report('published decision:', await withLock(ctx, 'publish', receipt.controllerArtifact,
          held => publish(ctx, held, receipt)));
      }
    } else if (operation === 'revoke') {
      const parsed = revokeInputSchema.parse(fields);
      await revoke(ctxFor(parsed.candidate_sha, null), parsed.approval_id, approverId);
      report('approval revoked:', { approvalId: parsed.approval_id });
    } else if (operation === 'reconcile') {
      const parsed = reconcileInputSchema.parse(fields);
      const pullRequest = Number(parsed.pull_request);
      const ctx = ctxFor(parsed.candidate_sha, pullRequest);
      report('reconciled:', await reconcile(ctx, reverify(pullRequest, ctx)));
    } else {
      throw new Error('Unknown publisher operation');
    }
  } else {
    throw new Error('Unsupported publisher trigger');
  }
}
