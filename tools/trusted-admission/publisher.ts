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
  revocationExternalId, revocationSchema, stillValid,
} from './ledger.ts';
import type { Approval, ApprovalPolicy, CheckRun, Decision, Entry, Receipt, Revocation, Subject } from './ledger.ts';

/**
 * S3 publisher of `trusted-admission/<target>` (design §2.5, §3). Writer rules, because GitHub
 * check runs have no compare-and-set:
 *  - any writer may lower the canonical check to failure at any time;
 *  - raising to success is read ledger → decide → write → read back → re-read ledger and
 *    canonical set, and lowering again if anything moved;
 *  - more than one canonical check, a malformed one, or an unreadable ledger is denied and
 *    needs reconciliation before a new success.
 */
export type Ctx = { checks: ChecksApi; policy: ApprovalPolicy; subject: Subject; now: () => Date };
type Canonical = { run: CheckRun; decision: Decision | null };
const canonicalExternalId = 'canonical';

export function loadApprovalPolicy(file = approvalPolicyPath): ApprovalPolicy {
  return approvalPolicySchema.parse(JSON.parse(readFileSync(file, 'utf8')));
}

async function canonicalChecks(ctx: Ctx): Promise<Canonical[]> {
  const name = canonicalName(ctx.subject.target);
  const runs = await ctx.checks.list(ctx.subject.candidateSha, name);
  return runs.filter(run => run.app?.id === ctx.policy.appId && run.name === name).map(run => {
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
export async function lower(ctx: Ctx, reason: string): Promise<void> {
  const canonical = await canonicalChecks(ctx);
  const deny = (generation: number): Decision => ({
    ...decide(null, [], ctx.policy, ctx.subject, ctx.now(), reason), generation,
  });
  if (canonical.length === 0) {
    await write(ctx, undefined, deny(1));
    return;
  }
  for (const { run, decision } of canonical) {
    if (run.conclusion === 'failure' && decision && !decision.admit) continue;
    await write(ctx, run, deny((decision?.generation ?? 0) + 1));
  }
}

/** Recompute the canonical decision from the full ledger and a freshly verified receipt. */
export async function publish(ctx: Ctx, receipt: Receipt | null, denial?: string): Promise<Decision> {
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
  const desired = decide(receipt, entries, ctx.policy, ctx.subject, ctx.now(), denial);
  const current = canonical[0];
  if (current?.decision && projection(current.decision) === projection(desired) &&
      current.run.conclusion === (desired.admit ? 'success' : 'failure')) {
    return current.decision; // idempotent retry or duplicate delivery
  }
  const decision: Decision = { ...desired, generation: (current?.decision?.generation ?? 0) + 1 };
  const written = await write(ctx, current?.run, decision);
  if (!decision.admit || !decision.evaluation) return decision;

  // Raising to success: anything that moved while writing lowers again (deny wins).
  const after = await canonicalChecks(ctx).catch(() => null);
  const latest = await ledger(ctx).catch(() => null);
  const check = latest && stillValid(decision, latest, ctx.policy, decision.evaluation.policyDigest, ctx.now());
  if (!after || after.length !== 1 || after[0]?.run.id !== written.id ||
      after[0].decision?.generation !== decision.generation || !check?.valid) {
    await lower(ctx, `admission moved during publish: ${check?.reason ?? 'unreadable state'}`);
    throw new Error('Admission moved during publish; lowered');
  }
  return decision;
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
  approverId: number, dispatch: Dispatch, now: Date,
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
    issuedAt: now.toISOString(), expiresAt: new Date(now.getTime() + ttl * hour).toISOString(),
  });
}

export function revocationFor(approvalId: string, subject: Subject, revokerId: number, now: Date): Revocation {
  return revocationSchema.parse({
    schemaVersion: ledgerSchemaVersion, type: 'revoke', approvalId, ...subject, revokerId, revokedAt: now.toISOString(),
  });
}

/** Revoke invalidates immediately: append the tombstone, then lower whatever is published. */
export async function revoke(ctx: Ctx, approvalId: string, revokerId: number): Promise<void> {
  await append(ctx, revocationFor(approvalId, ctx.subject, revokerId, ctx.now()));
  await lower(ctx, 'approval revoked');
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

/**
 * Executor completion. Only a verification failure turns into a denial for the subject the
 * protected controller named; a publish failure (read-back, ambiguity, moved state) propagates.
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

/** CLI body. The entry point removed the App key from process.env before any module loaded. */
export async function main(appKey: string) {
  const gh = new GitHub();
  const revision = control.runtime(publisherFile);
  const policy = loadApprovalPolicy();
  const checks = await appChecks(process.env, appKey, policy, gh.context.repository, gh.context.id);
  const shadow = !appKey;
  const event = control.trigger();
  const ctxFor = (candidateSha: string): Ctx => ({
    checks, policy, now: () => new Date(),
    subject: { repositoryId: gh.context.id, target: 'develop', candidateSha: sha.parse(candidateSha) },
  });
  const settle = async (ctx: Ctx, receipt: Receipt | null, denial?: string) => {
    if (shadow) report('shadow decision (App key not provisioned, nothing published):',
      decide(receipt, await ledger(ctx), policy, ctx.subject, ctx.now(), denial));
    else report('published decision:', await publish(ctx, receipt, denial));
  };
  const sweepAll = async () => {
    const active = policyDigestAt(process.cwd(), revision);
    for (let page = 1; page <= 10; page++) {
      const pulls = z.array(z.object({ head: z.object({ sha }) }))
        .parse(await gh.json(`pulls?state=open&base=develop&per_page=100&page=${page}`));
      for (const pull of pulls) {
        const ctx = ctxFor(pull.head.sha);
        if (shadow) report('shadow sweep:', { candidateSha: pull.head.sha });
        else report('sweep:', { candidateSha: pull.head.sha, result: await sweep(ctx, active) });
      }
      if (pulls.length < 100) return;
    }
    throw new Error('Too many open pull requests to sweep');
  };

  const eventName = process.env.GITHUB_EVENT_NAME;
  if (eventName === 'workflow_run') {
    const run = z.object({ action: z.literal('completed'), workflow_run: z.object({ id: z.number(), run_attempt: z.number() }) })
      .parse(event).workflow_run;
    const outcome = await onExecutorCompletion(
      () => control.verifyExecution(gh, revision, run.id, run.run_attempt),
      () => control.executionSubject(gh, revision, run.id),
      (candidateSha, receipt, denial) => settle(ctxFor(candidateSha), receipt, denial),
    );
    // No authenticated subject (e.g. executor failed before writing its receipt): nothing to publish.
    if (outcome === 'nothing') report('nothing to publish:', { executorRunId: run.id });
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
    if (operation === 'approve') {
      const parsed = approveInputSchema.parse(fields);
      const ctx = ctxFor(parsed.candidate_sha);
      const { evaluation } = await control.evaluation(gh, Number(parsed.pull_request), parsed.candidate_sha, revision);
      const approval = approvalFor(evaluation, parsed, policy, ctx.subject, approverId,
        dispatchFromEnv(event), ctx.now());
      await append(ctx, approval);
      report('approval recorded:', { approvalId: approval.approvalId, expiresAt: approval.expiresAt });
      const [current] = await canonicalChecks(ctx);
      const executor = current?.decision?.executor;
      if (executor) await settle(ctx, await control.verifyExecution(gh, revision, executor.runId, executor.attempt));
    } else if (operation === 'revoke') {
      const parsed = revokeInputSchema.parse(fields);
      await revoke(ctxFor(parsed.candidate_sha), parsed.approval_id, approverId);
      report('approval revoked:', { approvalId: parsed.approval_id });
    } else {
      throw new Error('Unknown publisher operation');
    }
  } else {
    throw new Error('Unsupported publisher trigger');
  }
}
