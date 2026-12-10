import { readFileSync } from 'node:fs';
import { isDeepStrictEqual } from 'node:util';
import { z } from 'zod';
import { hash, scopeSchema, sha, target } from './contract.ts';
import type { Evaluation, GuestFailure } from './contract.ts';
import { RetryableChecksError, installationToken, RestChecks } from './app.ts';
import * as control from './control.ts';
import { GitHub, runSchema } from './github.ts';
import { policyDigestAt } from './inspect.ts';
import type { ChecksApi } from './app.ts';
import {
  approvalExternalId, approvalKind, approvalPolicyPath, approvalPolicySchema, approvalSchema, authenticCheck, canonicalBody,
  canonicalDifferences, canonicalExternalId, canonicalName, canonicalRun, draftPending, parseDecision,
  checkRunSchema, decide, decisionSchema, entrySchema, hour, ledgerName, ledgerSchemaVersion, projection, readLedger,
  latestApproval, newerRequest, revocationExternalId, revocationSchema, stillValid,
} from './ledger.ts';
import type { Approval, ApprovalPolicy, Attempt, CheckRun, Decision, DecideOptions, Entry, Receipt, Revocation, Subject,
} from './ledger.ts';
import { hasDecisionSnapshot, history, jobTimeoutMinutes, journalDuplicateFixture, readOps, recordDecision, requireLease, UnknownWrite,
  unresolvedIntents, withSubjectLock } from './queue.ts';
import type { Held, Operation } from './queue.ts';

/**
 * S3 publisher of `trusted-admission/<target>` (design §2.5, §3). Writer rules, because GitHub
 * check runs have no compare-and-set:
 *  - one GitHub Actions concurrency group serializes jobs, including sweep and Owner dispatch;
 *  - raising to success is read ledger → decide → write → read back → re-read ledger and
 *    canonical set, and lowering again if anything moved;
 *  - more than one canonical check, a malformed one, or an unreadable ledger is denied and
 *    needs an Owner reconcile before a new success;
 *  - every canonical writer also journals its operation per subject (queue.ts) and re-reads the
 *    protected tip, policy and PR binding (`fresh`) right before raising and at confirmation.
 */
export type Ctx = {
  checks: ChecksApi; policy: ApprovalPolicy; subject: Subject; now: () => Date;
  sleep: (ms: number) => Promise<void>; jobDeadline: number;
  // TA3-F-03: throws if protected develop, its policy or the PR binding moved since verification.
  fresh: (successor?: Decision) => Promise<void>;
  isLatest: (request: Attempt) => Promise<boolean>;
};
type Canonical = { run: CheckRun; decision: Decision | null };
type Recovery = { acknowledged: CheckRun; previous: CheckRun; decision: Decision };
class SupersededRequest extends Error {}
const retiredExternalId = 'retired';
const duplicateFixtureLabel = 'trusted-admission-fixture';
const acknowledgedCanonicalIds = new WeakMap<Ctx, number>();

export function loadApprovalPolicy(file = approvalPolicyPath): ApprovalPolicy {
  return approvalPolicySchema.parse(JSON.parse(readFileSync(file, 'utf8')));
}

async function canonicalChecks(ctx: Ctx, recovery?: Recovery) {
  const name = canonicalName(ctx.subject.target);
  const runs = await ctx.checks.list(ctx.subject.candidateSha, name);
  // Keep an authenticated write ID available for confirmation and cleanup, even for a denial.
  const writtenId = acknowledgedCanonicalIds.get(ctx);
  const acknowledgedId = recovery?.acknowledged.id ?? (runs.some(run => run.id === writtenId) ? undefined : writtenId);
  let recoveryFailure: Error | undefined;
  // A just-accepted POST/PATCH may be missing or stale in LIST. Cleanup must cover its actual ID.
  if (acknowledgedId !== undefined) {
    const actual = recovery ? await readWritten(ctx, acknowledgedId, recovery.decision, 'recovery GET') : await ctx.checks.get(acknowledgedId);
    if (actual.id !== acknowledgedId || !authenticCheck(actual, ctx.policy.appId, ctx.subject, name, ctx.checks.repoApi)) {
      throw new Error('Acknowledged canonical check is bound elsewhere');
    }
    if (recovery && !matchesCanonicalReadBack(recovery.acknowledged, actual)) {
      recoveryFailure = mismatch('Lowered check read-back failed', 'recovery GET', recovery.acknowledged, actual);
      if (matchesCanonicalReadBack(recovery.previous, actual) ||
          await isArchivedPredecessor(ctx, acknowledgedId, recovery.decision, actual)) throw recoveryFailure;
    }
    const index = runs.findIndex(run => run.id === acknowledgedId);
    if (index < 0) runs.push(actual);
    else runs[index] = actual;
  }
  // Duplicates retired by an Owner reconcile stay failure forever and are no longer canonical.
  const canonical: Canonical[] = runs.filter(run => run.app?.id === ctx.policy.appId && run.name === name &&
    !(run.external_id === retiredExternalId && run.conclusion === 'failure')).map(run => {
    if (!authenticCheck(run, ctx.policy.appId, ctx.subject, name, ctx.checks.repoApi)) {
      throw new Error('Canonical check is bound elsewhere');
    }
    const decision = run.external_id === canonicalExternalId ? parseDecision(run.output.summary) : null;
    return { run, decision: decision && sameSubject(decision, ctx.subject) ? decision : null };
  });
  return { canonical, recoveryFailure };
}

function sameSubject(decision: Subject, subject: Subject) {
  return decision.repositoryId === subject.repositoryId && decision.target === subject.target &&
    decision.candidateSha === subject.candidateSha;
}

export async function ledger(ctx: Ctx): Promise<Entry[]> {
  const runs = await ctx.checks.list(ctx.subject.candidateSha, ledgerName(ctx.subject.target));
  return readLedger(runs, ctx.policy, ctx.subject, ctx.checks.repoApi);
}

function expectedRun(ctx: Ctx, id: number, decision: Decision) {
  return canonicalRun(ctx.checks.repoApi, ctx.policy.appId, id, decision);
}

function mismatch(message: string, phase: string, expected: CheckRun, observed: CheckRun): Error {
  const expectedGeneration = parseDecision(expected.output.summary)?.generation ?? 'unknown';
  const observedGeneration = parseDecision(observed.output.summary)?.generation ?? 'unknown';
  return new Error(`${message} (phase=${phase}, checkId=${expected.id}, expectedGeneration=${expectedGeneration}, ` +
    `observedGeneration=${observedGeneration}, fields=${canonicalDifferences(expected, observed).join(',')})`);
}

function matchesCanonicalReadBack(run: CheckRun, back: CheckRun): boolean {
  return canonicalDifferences(run, back).length === 0;
}

async function isArchivedPredecessor(ctx: Ctx, id: number, decision: Decision, run: CheckRun,
  journal = () => readOps(ctx)) {
  const before = parseDecision(run.output.summary);
  return !!before && before.generation < decision.generation && sameSubject(before, ctx.subject) &&
    matchesCanonicalReadBack(expectedRun(ctx, id, before), run) &&
    hasDecisionSnapshot(await journal(), id, before);
}

function readWritten(ctx: Ctx, id: number, decision: Decision, phase = 'GET') {
  let ops: ReturnType<typeof readOps> | undefined;
  return ctx.checks.get(id, run => isArchivedPredecessor(ctx, id, decision, run, () => ops ??= readOps(ctx)))
    .catch((error: unknown) => { throw malformedResponse(error, phase, id, decision); });
}

function malformedResponse(error: unknown, phase: string, id: number | undefined, decision: Decision): unknown {
  if (!(error instanceof z.ZodError || error instanceof SyntaxError)) return error;
  const fields = error instanceof z.ZodError ? [...new Set(error.issues.map(issue => issue.path.join('.')))].join(',') : 'response';
  return new Error(`Malformed canonical check (phase=${phase}, checkId=${id ?? 'unknown'}, ` +
    `expectedGeneration=${decision.generation}, observedGeneration=unknown, fields=${fields || 'response'})`);
}

async function confirmSuccessor(ctx: Ctx, original: Decision, observed: CheckRun, held: Held): Promise<Decision | null> {
  const observedDecision = (run: CheckRun) => {
    const decision = parseDecision(run.output.summary);
    if (!decision || decision.generation <= original.generation || !sameSubject(decision, ctx.subject) ||
        !matchesCanonicalReadBack(expectedRun(ctx, observed.id, decision), run)) return null;
    const ack = held.acknowledged;
    if (ack?.run.id === run.id) ack.highestGeneration = Math.max(ack.highestGeneration ?? 0, decision.generation);
    return decision;
  };
  const first = observedDecision(observed);
  if (!first) return null;

  const { canonical } = await canonicalChecks(ctx);
  const [listed] = canonical;
  const listedDecision = canonical.find(entry => entry.run.id === observed.id);
  const newer = listedDecision && observedDecision(listedDecision.run);
  if (canonical.length !== 1 || listed?.run.id !== observed.id || listed.run.url !== observed.url ||
      listed.run.external_id !== canonicalExternalId) return null;

  // LIST can be ahead of GET on the same ID. Confirm at least that generation.
  const next = listed.decision && listed.decision.generation > first.generation ? listed.decision : first;
  const expected = expectedRun(ctx, observed.id, next);
  if (next !== first && !newer) return null;
  const back = await readWritten(ctx, observed.id, next, 'successor GET');
  observedDecision(back);
  if (!matchesCanonicalReadBack(expected, back) ||
      !hasDecisionSnapshot(await readOps(ctx), observed.id, next)) return null;

  if (next.admit) {
    if (!next.request || !next.evaluation) return null;
    await ctx.fresh(next);
    if (!await ctx.isLatest(next.request)) return null;
    const entries = await ledger(ctx);
    if (newerRequest(history(await readOps(ctx)).latestRequest, next.request)) return null;
    const now = ctx.now();
    if (!stillValid(next, entries, ctx.policy, next.evaluation.policyDigest, now).valid) return null;
    requireLease(held, now);
  }
  held.superseded = true;
  delete held.acknowledged;
  return next;
}

/** Write one canonical decision and authenticate the read-back by check ID. */
async function write(ctx: Ctx, existing: CheckRun | undefined, decision: Decision,
  held?: Held, ready?: () => Promise<void>): Promise<Decision> {
  const body = canonicalBody(decision);
  if (existing) {
    const previous = parseDecision(existing.output.summary);
    if (previous && sameSubject(previous, ctx.subject)) await recordDecision(ctx, existing, previous);
  }
  if (ready) await ready();
  const written = await (existing ? ctx.checks.update(existing.id, body, existing)
    : ctx.checks.create(ctx.subject.candidateSha, body)).catch((cause: unknown) => {
    const invalid = malformedResponse(cause, 'ACK', existing?.id, decision);
    throw new UnknownWrite(invalid !== cause && invalid instanceof Error ? invalid.message : 'Canonical write outcome unknown',
      { cause });
  });
  const expected = expectedRun(ctx, existing?.id ?? written.id, decision);
  const differences = canonicalDifferences(expected, written);
  if (differences.some(field => ['id', 'url', 'app.id', 'head_sha', 'name', 'external_id'].includes(field))) {
    const error = mismatch('Mis-bound canonical write acknowledgement', 'ACK', expected, written);
    throw new UnknownWrite(error.message);
  }
  // The authenticated ID is available for cleanup even if ACK content is inconsistent.
  acknowledgedCanonicalIds.set(ctx, written.id);
  if (ready && held) held.acknowledged = { run: expected, decision };
  if (differences.length) throw mismatch('Canonical write acknowledgement does not match', 'ACK', expected, written);

  const back = await readWritten(ctx, written.id, decision);
  if (!matchesCanonicalReadBack(expected, back)) {
    const successor = held && back.id === expected.id ? await confirmSuccessor(ctx, decision, back, held) : null;
    if (!successor) throw mismatch('Canonical check read-back does not match the write', 'GET', expected, back);
    await recordDecision(ctx, written, decision);
    return successor;
  }
  if (ready && held) held.acknowledged = { run: back, decision };
  await recordDecision(ctx, back, decision);
  return decision;
}

/** Lower every canonical check to a blocking result; create one if none exists. */
export async function lower(ctx: Ctx, reason: string, meta: Pick<DecideOptions, 'request' | 'pullRequest'> = {},
  recovery?: Recovery, held?: Held,
): Promise<Decision> {
  const { canonical, recoveryFailure } = await canonicalChecks(ctx, recovery);
  const deny = (generation: number, previous: Decision | null): Decision => ({
    ...decide(null, [], ctx.policy, ctx.subject, ctx.now(), {
      denial: reason, request: meta.request ?? previous?.request ?? null,
      pullRequest: meta.pullRequest ?? previous?.pullRequest ?? null,
    }), generation,
  });
  let last: Decision | undefined;
  if (canonical.length === 0) {
    last = await write(ctx, undefined, deny(1, null), held);
  }
  const status = reason === draftPending ? 'queued' : 'completed';
  const conclusion = reason === draftPending ? null : 'failure';
  for (const { run, decision } of canonical) {
    const pendingUnchanged = !meta.request || newerRequest(decision?.request, meta.request) ||
      JSON.stringify(decision?.request) === JSON.stringify(meta.request);
    if (run.status === status && run.conclusion === conclusion && decision && !decision.admit && pendingUnchanged) {
      const back = await ctx.checks.get(run.id);
      if (!matchesCanonicalReadBack(run, back)) throw mismatch('Lowered check read-back failed', 'confirm denial', run, back);
      await recordDecision(ctx, back, decision);
      last = decision;
      continue;
    }
    last = await write(ctx, run, deny((decision?.generation ?? 0) + 1, decision), canonical.length === 1 ? held : undefined);
  }
  // Report the overwrite after lowering the canonical set.
  if (recoveryFailure) throw recoveryFailure;
  if (!last) throw new Error('Nothing lowered');
  return last;
}

/**
 * Recompute the canonical decision from the full ledger and a freshly verified receipt. Must
 * run as the queue holder (`held`); `withLock` below is the normal entry.
 */
export async function publish(ctx: Ctx, held: Held, receipt: Receipt | null, denial?: string,
  meta: Pick<DecideOptions, 'request' | 'pullRequest' | 'guestFailure'> & { executor?: Attempt } = {}): Promise<Decision | null> {
  const { canonical } = await canonicalChecks(ctx);
  if (canonical.length > 1 || canonical.some(entry => !entry.decision)) {
    await lower(ctx, 'ambiguous canonical check; reconcile required');
    throw new Error('Ambiguous canonical check; lowered and reconcile required');
  }
  const current = canonical[0];
  const incoming = receipt?.controllerArtifact ?? meta.request;
  if (current?.decision && newerRequest(current.decision.request, incoming)) {
    return current.decision;
  }
  // An executor from before conversion may still complete. Keep the wait until a newer request.
  if (current?.run.status === 'queued' && current.run.conclusion === null && current.decision?.reason === draftPending &&
      !newerRequest(incoming, current.decision.request)) return current.decision;
  if (current?.decision?.admit && current.run.conclusion === 'success') {
    held.acknowledged = { run: current.run, decision: current.decision };
  }
  const entries = await ledger(ctx);
  const { executor, guestFailure: incomingFailure, ...binding } = meta;
  const previous = current?.decision;
  const storedFailure = previous?.guestFailure;
  // Failure artifacts can expire between deliveries of the same executor completion.
  const guestFailure = incomingFailure ?? (storedFailure && incoming && !receipt && denial && current?.run.conclusion === 'failure' &&
    previous?.pullRequest === binding.pullRequest && isDeepStrictEqual(previous?.request, incoming) &&
    isDeepStrictEqual(storedFailure.executor, executor) ? storedFailure : undefined);
  const desired = decide(receipt, entries, ctx.policy, ctx.subject, ctx.now(), {
    ...binding, ...(guestFailure ? { guestFailure } : {}), ...(denial === undefined ? {} : { denial }),
    latestRequest: held.history.latestRequest,
  });
  const unchanged = current?.decision && projection(current.decision) === projection(desired) &&
    current.run.conclusion === (desired.admit ? 'success' : 'failure') ? current : null;
  const decision = unchanged?.decision ?? { ...desired, generation: (current?.decision?.generation ?? 0) + 1 };
  if (!decision.admit || !decision.evaluation) {
    if (incoming && !await ctx.isLatest(incoming)) {
      delete held.acknowledged;
      return current?.decision ?? null;
    }
    const effective = unchanged ? decision : await write(ctx, current?.run, decision, held);
    delete held.acknowledged;
    return effective;
  }

  const request = decision.request;
  if (!request) throw new Error('Admission decision is missing its controller request');
  const fresh = async () => {
    await ctx.fresh();
    if (!await ctx.isLatest(request)) throw new SupersededRequest('Newer or ambiguous controller request');
  };
  const ready = async () => {
    await fresh();
    const now = ctx.now();
    requireLease(held, now);
    if (decision.invalidateBy && now.getTime() >= Date.parse(decision.invalidateBy)) {
      throw new Error('Approval deadline reached before raising');
    }
  };
  if (unchanged) {
    await ready();
  }
  const effective = unchanged ? decision : await write(ctx, current?.run, decision, held, ready);
  if (held.superseded) return effective;
  const written = unchanged?.run ?? held.acknowledged!.run;
  const expected = expectedRun(ctx, written.id, decision);
  const confirmed = await (async () => {
    // A stale original request can coexist with a fully confirmed successor on the same ID.
    const freshness = await fresh().then(() => null, (error: unknown) => ({ error }));
    const { canonical: after } = await canonicalChecks(ctx);
    if (after.length !== 1) return 'canonical check changed';
    const actual = after[0]!.run;
    if (!matchesCanonicalReadBack(expected, actual)) {
      if (actual.id === expected.id) {
        const successor = await confirmSuccessor(ctx, decision, actual, held);
        if (successor) return successor;
      }
      return mismatch('canonical check changed', 'confirmation', expected, actual).message;
    }
    if (freshness?.error instanceof SupersededRequest) {
      const back = await readWritten(ctx, expected.id, decision, 'confirmation GET');
      if (back.id === expected.id) {
        const successor = await confirmSuccessor(ctx, decision, back, held);
        if (successor) return successor;
      }
    }
    if (freshness) throw freshness.error;
    const latest = await ledger(ctx);
    const ops = history(await readOps(ctx));
    const check = stillValid(decision, latest, ctx.policy, decision.evaluation?.policyDigest ?? '', ctx.now());
    if (newerRequest(ops.latestRequest, decision.request)) return 'superseded by a newer admission request';
    return check.valid ? null : check.reason;
  })().catch((error: unknown) => error instanceof Error ? error.message : 'unreadable state');
  if (confirmed && typeof confirmed !== 'string') return confirmed;
  if (confirmed !== null) {
    const message = `Admission moved during publish: ${confirmed}`.replace(/[\r\n]/g, ' ');
    held.confirmationFailure = message.slice(0, 200);
    throw new Error(message);
  }
  return decision;
}

/** PATCH the authenticated ID first. An exhausted job token cannot prevent the App from correcting its own success. */
async function recoverCanonical(ctx: Ctx, reason: string, held: Held): Promise<Decision> {
  const ack = held.acknowledged;
  if (!ack) return lower(ctx, reason);
  const previous = ack.decision;
  const denied = { ...decide(null, [], ctx.policy, ctx.subject, ctx.now(), {
    denial: reason, request: previous.request, pullRequest: previous.pullRequest,
  }), generation: Math.max(previous.generation, ack.highestGeneration ?? 0) + 1 };
  const body = canonicalBody(denied);
  let back: CheckRun;
  for (let delay = 1000; ; delay = Math.min(delay * 2, 30_000)) {
    try {
      back = await ctx.checks.update(ack.run.id, body, ack.run);
      break;
    } catch (error) {
      if (!(error instanceof RetryableChecksError)) throw malformedResponse(error, 'recovery ACK', ack.run.id, denied);
      const now = ctx.now().getTime();
      const retryAt = Math.max(now + delay, error.retryAt);
      if (retryAt >= ctx.jobDeadline) throw error;
      await ctx.sleep(retryAt - now);
    }
  }
  const expected = expectedRun(ctx, ack.run.id, denied);
  if (!matchesCanonicalReadBack(expected, back)) {
    throw mismatch('Corrective PATCH acknowledgement does not match', 'recovery ACK', expected, back);
  }
  await recordDecision(ctx, back, previous);
  // Also cover any duplicate visible at confirmation. A failed audit leaves the intent open.
  return lower(ctx, reason, {}, { acknowledged: expected, previous: ack.run, decision: denied });
}

/** Run one writer operation for the subject inside the durable queue. */
export function withLock(
  ctx: Ctx, operation: Operation, request: Attempt | null, body: (held: Held) => Promise<Decision | null>,
): Promise<Decision | null> {
  return withSubjectLock(ctx, operation, request, (reason, held) => recoverCanonical(ctx, reason, held), body);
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
  }).catch((cause: unknown) => { throw new UnknownWrite('Ledger write outcome unknown', { cause }); });
  const back = await ctx.checks.get(created.id);
  if (back.id !== created.id || !matches(back) || back.output.summary !== summary) {
    throw new Error('Ledger read-back does not match the write');
  }
  return back;
}

/** Inputs an Owner states in a dispatch; each must match what protected code computes. */
export const approveInputSchema = z.strictObject({
  kind: approvalKind.default('ci-policy'),
  pull_request: z.string().regex(/^[1-9]\d{0,9}$/).optional(),
  candidate_sha: sha,
  scope: scopeSchema,
  proposed_digest: z.string().regex(/^[0-9a-f]{64}$/),
  review_ref: z.string(),
  ttl_hours: z.string().regex(/^[1-9]\d{0,2}$/),
});
export const revokeInputSchema = z.strictObject({
  kind: approvalKind.default('ci-policy'), candidate_sha: sha, approval_id: z.string().regex(/^[0-9a-f]{32}$/),
});
export const reconcileInputSchema = z.strictObject({ pull_request: z.string().regex(/^[1-9]\d{0,9}$/), candidate_sha: sha });

async function requireDuplicateFixturePR(gh: GitHub, revision: string, subject: Subject, pullRequest: number) {
  await control.requireCurrentDevelop(gh, revision);
  const repository = z.object({ id: z.literal(subject.repositoryId) });
  const pr = z.object({
    number: z.literal(pullRequest), state: z.literal('open'), title: z.string(),
    base: z.object({ ref: z.literal('develop'), repo: repository }), head: z.object({ sha, repo: repository }),
    labels: z.array(z.object({ name: z.string() })),
  }).safeParse(await gh.json(`pulls/${pullRequest}`));
  if (!pr.success) throw new Error('Duplicate fixture requires an open PR into develop in this repository');
  if (pr.data.head.sha !== subject.candidateSha) throw new Error('Duplicate fixture PR head changed');
  if (!pr.data.title.includes('DO NOT MERGE')) throw new Error('Duplicate fixture title must contain DO NOT MERGE');
  if (!pr.data.labels.some(label => label.name === duplicateFixtureLabel)) {
    throw new Error(`Duplicate fixture requires the ${duplicateFixtureLabel} label`);
  }
}

async function duplicateFixture(ctx: Ctx, pullRequest: number, requireBinding: () => Promise<void>) {
  if (ctx.policy.appId !== 5861007) throw new Error('Duplicate fixture requires App 5861007');
  await requireBinding();
  const digestOf = (run: CheckRun) => hash(JSON.stringify(checkRunSchema.parse(run)));
  const name = canonicalName(ctx.subject.target);
  const exactUrl = (run: CheckRun) => run.url === `${ctx.checks.repoApi}/check-runs/${run.id}`;
  const requireOriginal = async (id: number, digest: string) => {
    const original = await ctx.checks.get(id);
    if (digestOf(original) !== digest) throw new Error('BLOCKED: duplicate fixture original check changed');
  };
  return journalDuplicateFixture(ctx, pullRequest, async () => {
    const { canonical } = await canonicalChecks(ctx);
    const a = canonical[0];
    if (canonical.length !== 1 || !a?.decision?.admit || a.decision.pullRequest !== pullRequest ||
        a.run.status !== 'completed' || a.run.conclusion !== 'success' || !exactUrl(a.run)) {
      throw new Error('Duplicate fixture requires exactly one authenticated canonical success for this PR');
    }
    const originalDigest = digestOf(a.run);
    await requireOriginal(a.run.id, originalDigest);
    const decision = decisionSchema.parse({ ...decide(null, [], ctx.policy, ctx.subject, ctx.now(), {
      pullRequest, denial: 'Owner duplicate fixture',
    }), generation: a.decision.generation + 1 });
    return { originalId: a.run.id, originalDigest, decision };
  }, async (proof, requirePostLease) => {
    const { originalId, originalDigest, decision } = proof;
    const body = canonicalBody(decision);
    const matchesFailure = (run: CheckRun, id: number) => run.id === id && run.id > originalId && exactUrl(run) &&
      authenticCheck(run, ctx.policy.appId, ctx.subject, name, ctx.checks.repoApi) &&
      run.external_id === body.external_id && run.status === 'completed' && run.conclusion === 'failure' &&
      run.output.title === body.title && run.output.summary === body.summary;
    const { canonical } = await canonicalChecks(ctx);
    await requireOriginal(originalId, originalDigest);
    const original = canonical.find(({ run }) => run.id === originalId);
    if (!original || digestOf(original.run) !== originalDigest) {
      throw new Error('BLOCKED: duplicate fixture original check is not visible');
    }
    let failure: CheckRun;
    if (requirePostLease) {
      if (canonical.length !== 1) throw new Error('BLOCKED: canonical set changed before duplicate fixture POST');
      await requireBinding();
      requirePostLease();
      failure = await ctx.checks.create(ctx.subject.candidateSha, body).catch(() => {
        throw new Error('BLOCKED: duplicate fixture POST outcome unknown');
      });
    } else {
      const observed = canonical.find(({ run }) => matchesFailure(run, run.id));
      if (canonical.length !== 2 || !observed) throw new Error('BLOCKED: duplicate fixture POST outcome unknown');
      failure = observed.run;
    }
    if (!matchesFailure(failure, failure.id) || !matchesFailure(await ctx.checks.get(failure.id), failure.id)) {
      throw new Error('BLOCKED: duplicate fixture failure read-back does not match');
    }
    await requireOriginal(originalId, originalDigest);
  });
}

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
  evaluation: Evaluation, inputs: z.input<typeof approveInputSchema>, policy: ApprovalPolicy, subject: Subject,
  approverId: number, dispatch: Dispatch, now: Date, supersedes: string | null,
): Approval {
  const kind = inputs.kind ?? 'ci-policy';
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
    kind, scope: evaluation.scope, policySha: evaluation.policySha, policyVersion: evaluation.policyVersion,
    policyDigest: evaluation.policyDigest, proposedDigest: evaluation.proposedDigest,
    approvalPolicyVersion: policy.version, approverEpoch: policy.approverEpoch, approverId,
    reviewRef: inputs.review_ref, reviewedSha: inputs.candidate_sha,
    issuedAt: now.toISOString(), expiresAt: new Date(now.getTime() + ttl * hour).toISOString(), supersedes,
  });
}

export function approve(ctx: Ctx, evaluation: Evaluation, input: z.input<typeof approveInputSchema>,
  approverId: number, dispatch: Dispatch, verify?: (executor: Attempt) => Promise<Receipt>) {
  const parsed = approveInputSchema.parse(input);
  const record = async (entries: Entry[], beforeAppend?: (effectiveId: string) => Promise<Decision | null>) => {
    const previous = latestApproval(entries, parsed.kind)?.approvalId ?? null;
    const proposed = approvalFor(evaluation, parsed, ctx.policy, ctx.subject, approverId, dispatch, ctx.now(), previous);
    const existing = entries.find((e): e is Approval => e.type === 'approval' && e.approvalId === proposed.approvalId);
    // A replay keeps the original issuance and chain link. append verifies the complete content.
    const approval = existing ? approvalFor(evaluation, parsed, ctx.policy, ctx.subject, approverId,
      dispatch, new Date(existing.issuedAt), existing.supersedes) : proposed;
    const lowered = await beforeAppend?.(existing ? previous ?? approval.approvalId : approval.approvalId);
    await append(ctx, approval);
    report('approval recorded:', { approvalId: approval.approvalId, expiresAt: approval.expiresAt });
    return lowered ?? null;
  };
  // GitHub serializes every publisher dispatch in one workflow concurrency group. Brain approval
  // deliberately bypasses the canonical writer queue so neither success nor recovery can mutate
  // the branch-protection check.
  if (parsed.kind === 'brain-real') return ledger(ctx).then(async entries => { await record(entries); return null; });
  return withLock(ctx, 'approve', null, async held => {
    await ctx.fresh();
    const entries = await ledger(ctx);
    const lowered = await record(entries, async effectiveId => {
      const { canonical } = await canonicalChecks(ctx);
      const supersedesGreen = canonical.some(({ run, decision }) => run.conclusion === 'success' &&
        (!decision || (decision.approval && decision.approval.approvalId !== effectiveId)));
      // A crash after the ledger write must not leave success backed by the obsolete approval.
      return supersedesGreen ? lower(ctx, 'approval superseded') : null;
    });
    const executor = held.history.latestExecutor;
    if (!executor) return lowered;
    if (!verify) throw new Error('CI policy approval requires receipt verification');
    return publish(ctx, held, await verify(executor));
  });
}

export function revocationFor(approvalId: string, subject: Subject, revokerId: number, now: Date): Revocation {
  return revocationSchema.parse({
    schemaVersion: ledgerSchemaVersion, type: 'revoke', approvalId, ...subject, revokerId, revokedAt: now.toISOString(),
  });
}

/** Serialize tombstone lookup, append and confirmed lowering with every other writer. */
export async function revoke(ctx: Ctx, approvalId: string, revokerId: number,
  kind: z.infer<typeof approvalKind> = 'ci-policy'): Promise<void> {
  const current = await ledger(ctx);
  const approved = current.find((entry): entry is Approval => entry.type === 'approval' && entry.approvalId === approvalId);
  if (!approved) throw new Error('Approval ID was not found in the ledger');
  if (approved.kind !== kind) throw new Error('Approval kind does not match the ledger entry');
  if (kind === 'brain-real') {
    if (!current.some(entry => entry.type === 'revoke' && entry.approvalId === approvalId)) {
      await append(ctx, revocationFor(approvalId, ctx.subject, revokerId, ctx.now()));
    }
    return;
  }
  await withLock(ctx, 'revoke', null, async () => {
    const entries = await ledger(ctx);
    if (!entries.some(entry => entry.type === 'revoke' && entry.approvalId === approvalId)) {
      await append(ctx, revocationFor(approvalId, ctx.subject, revokerId, ctx.now()));
    }
    return lower(ctx, 'approval revoked');
  });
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
    const survivor = runs.filter(run => run.external_id !== retiredExternalId).at(-1);
    for (const run of runs.filter(run => run.id !== survivor?.id)) {
      const previous = parseDecision(run.output.summary);
      if (previous && sameSubject(previous, ctx.subject)) await recordDecision(ctx, run, previous);
      const decision = { ...decide(null, [], ctx.policy, ctx.subject, ctx.now(),
        { denial: 'retired duplicate canonical check' }), generation: (previous?.generation ?? 0) + 1 };
      const retiredName = `trusted-admission-retired/${ctx.subject.target}`;
      const body = { ...canonicalBody(decision), name: retiredName, external_id: retiredExternalId };
      await ctx.checks.update(run.id, body, run);
      const back = await ctx.checks.get(run.id);
      if (back.id !== run.id || !authenticCheck(back, ctx.policy.appId, ctx.subject, retiredName, ctx.checks.repoApi) ||
          back.status !== 'completed' || back.external_id !== retiredExternalId || back.conclusion !== 'failure' ||
          back.output.summary !== body.summary) throw new Error('Retire read-back failed');
      if (acknowledgedCanonicalIds.get(ctx) === run.id) acknowledgedCanonicalIds.delete(ctx);
      await recordDecision(ctx, back, decision);
    }
    if (survivor && survivor.external_id !== canonicalExternalId) {
      throw new Error('Newest canonical candidate is not a canonical check; reconcile needs a new head');
    }
    const lowered = await lower(ctx, 'reconcile in progress');
    if ((await canonicalChecks(ctx)).canonical.length !== 1) throw new Error('Reconcile did not leave exactly one canonical check');
    const executor = held.history.latestExecutor;
    if (!executor) return lowered;
    return publish(ctx, held, await verify(executor));
  });
}

type SweepState = { result: 'kept' | 'absent' } | { result: 'lowered'; reason: string };

type SweepBinding = string | ((decision: Decision) => Promise<string | null>);

async function inspectSweep(ctx: Ctx, activePolicyDigest: string, binding?: SweepBinding): Promise<SweepState> {
  const { canonical } = await canonicalChecks(ctx);
  const [current] = canonical;
  if (!current) return { result: 'absent' };
  const ambiguous = { result: 'lowered', reason: 'ambiguous canonical check; reconcile required' } as const;
  if (canonical.length > 1) {
    if (canonical.some(({ run, decision }) =>
      run.status !== 'completed' || run.conclusion !== 'failure' || decision?.admit !== false)) return ambiguous;
    for (const { run } of canonical) {
      if (!matchesCanonicalReadBack(run, await ctx.checks.get(run.id))) return ambiguous;
    }
    return { result: 'kept' };
  }
  if (!current.decision) {
    return ambiguous;
  }
  const { run, decision } = current;
  const waitingForReview = run.status === 'queued' && run.conclusion === null && decision.reason === draftPending;
  if (!decision.admit && (run.conclusion === 'failure' || waitingForReview)) return { result: 'kept' };
  const bindingFailure = typeof binding === 'function' ? await binding(decision)
    : binding && decision.evaluation?.baseSha !== binding ? 'protected target tip moved' : null;
  if (bindingFailure) return { result: 'lowered', reason: bindingFailure };
  const entries = await ledger(ctx).catch(() => null);
  const check = entries ? stillValid(decision, entries, ctx.policy, activePolicyDigest, ctx.now()) : null;
  if (check?.valid && run.conclusion === 'success') {
    const back = await ctx.checks.get(run.id);
    if (matchesCanonicalReadBack(expectedRun(ctx, run.id, decision), back)) return { result: 'kept' };
    return ambiguous;
  }
  return { result: 'lowered', reason: check?.reason ?? 'unreadable approval ledger' };
}

/** Recheck the canonical decision under the writer lock before lowering it. */
export async function sweep(ctx: Ctx, activePolicyDigest: string, binding?: SweepBinding): Promise<SweepState['result']> {
  const inspect = () => inspectSweep(ctx, activePolicyDigest, binding);
  const preview = await inspect().then(state => ({ state }), (error: unknown) => ({ error }));
  // An interrupted writer still requires fail-closed recovery, even if the canonical looks valid.
  if ('state' in preview && preview.state.result !== 'lowered' &&
      !unresolvedIntents(await readOps(ctx)).some(({ op }) => op.operation !== 'duplicate-fixture')) {
    return preview.state.result;
  }
  let result: SweepState['result'] = 'absent';
  await withLock(ctx, 'sweep', null, async () => {
    // Preserve writer failure cleanup if the canonical read itself failed.
    if ('error' in preview) throw preview.error;
    const state = await inspect();
    result = state.result;
    return state.result === 'lowered' ? lower(ctx, state.reason) : null;
  });
  return result;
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
const executorPath = '.github/workflows/trusted-admission-executor.yml';

/**
 * Targets whose open PRs an invalidation event re-judges, or null for any other event.
 * Master push signals use workflow_run and require separate producer authentication.
 * A merged PR also wakes the writer via the default branch's pull_request_target workflow.
 */
export function sweepTargets(eventName: string | undefined, event: unknown, repositoryId: number): Subject['target'][] | null {
  if (eventName === 'push' || eventName === 'schedule') return ['develop', 'master'];
  if (eventName !== 'pull_request_target') return null;
  const closed = z.object({ action: z.literal('closed'), repository: z.object({ id: z.literal(repositoryId) }),
    pull_request: z.object({ merged: z.boolean(), base: z.object({ ref: z.literal('master') }) }) }).parse(event);
  return closed.pull_request.merged ? ['master'] : [];
}

type ExecutionSubject = Subject & {
  request: Attempt;
  pullRequest: number;
  executor?: Attempt;
  guestFailure?: GuestFailure;
  failedJob?: control.FailedSuiteJob;
};

export function settleExecution(ctx: Ctx, subject: ExecutionSubject, receipt: Receipt | null, denial?: string) {
  const { request, pullRequest, executor, guestFailure } = subject;
  const meta = { request, pullRequest, ...(executor ? { executor } : {}), ...(guestFailure ? { guestFailure } : {}) };
  return withLock(ctx, 'publish', request, held => publish(ctx, held, receipt, denial, meta));
}

/**
 * Executor completion. Only a verification failure turns into a denial for the subject the
 * protected controller named; a publish failure (read-back, ambiguity, moved state) propagates.
 * A failed matrix can name its subject through the protected controller even without a receipt.
 * If the subject cannot be authenticated, the controller's pending mark holds it denied (TA3-F-04).
 */
export async function onExecutorCompletion(
  verify: () => Promise<Receipt>, subjectOf: () => Promise<ExecutionSubject | null>,
  settle: (subject: ExecutionSubject, receipt: Receipt | null, denial?: string) => Promise<void>,
): Promise<'settled' | 'denied' | 'nothing'> {
  let receipt: Receipt;
  try {
    receipt = await verify();
  } catch {
    const subject = await subjectOf();
    if (!subject) return 'nothing';
    const job = subject.failedJob;
    const reason = job
      ? `Admission slot ${job.slot} failed (executor run ${job.runId}, attempt ${job.attempt}, job ${job.jobId})`.slice(0, 200)
      : 'receipt verification failed';
    await settle(subject, null, reason);
    return 'denied';
  }
  // Real artifacts carry a digest and artifact ID. Only the attempt belongs in the strict ops schema.
  const { runId, attempt } = receipt.controllerArtifact;
  await settle({ ...receipt.binding, request: { runId, attempt } }, receipt);
  return 'settled';
}

/** TA3-F-04: a new protected controller request lowers the subject until that request finishes. */
export function markPending(ctx: Ctx, request: Attempt, pullRequest: number, draft = false): Promise<Decision | null> {
  return withLock(ctx, 'pending', request, held => {
    if (newerRequest(held.history.latestRequest, request) || held.history.latestExecutor) return Promise.resolve(null);
    return lower(ctx, draft ? draftPending : 'admission request pending', { request, pullRequest }, undefined, held);
  });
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

class PublisherJobNotStarted extends Error {}
class PublisherJobInvalid extends Error {}

// Only known status values may appear in diagnostics.
const publisherJobStatus = z.enum(['queued', 'pending', 'waiting', 'in_progress', 'completed', 'requested'],
  { error: 'Publisher job status: unrecognized' });

export async function publisherDeadline(gh: Pick<GitHub, 'json'>, runId: number, attempt: number) {
  const page = z.object({ total_count: z.literal(1), jobs: z.tuple([z.object({ run_id: z.literal(runId),
    run_attempt: z.literal(attempt).optional(), name: z.literal('publish'), status: publisherJobStatus,
    started_at: z.unknown() })]) }).parse(await gh.json(`actions/runs/${runId}/attempts/${attempt}/jobs`));
  const [job] = page.jobs;
  if (job.status === 'queued' || job.status === 'pending' || job.status === 'waiting') {
    throw new PublisherJobNotStarted(`Publisher job status: ${job.status} (waiting for in_progress)`);
  }
  if (job.status !== 'in_progress') {
    throw new PublisherJobInvalid(`Publisher job status: ${job.status} (expected in_progress)`);
  }
  const startedAt = z.iso.datetime({ error: 'Publisher job status: in_progress (invalid started_at)' }).parse(job.started_at);
  return Date.parse(startedAt) + jobTimeoutMinutes * 60_000;
}

const retryReadReserveMs = 30_000;

async function retryRead<T>(read: () => Promise<T>, pause: (ms: number) => Promise<void>,
  deadline?: number | ((error: unknown) => number | undefined)): Promise<T> {
  for (let attempt = 0; ; attempt++) {
    try {
      return await read();
    } catch (error) {
      // Permanent: waiting cannot change the answer and would hold the single writer slot.
      if (error instanceof control.SubjectDenied) throw error;
      const delay = Math.min(30_000, 1_000 * (attempt + 1));
      const retryDeadline = typeof deadline === 'function' ? deadline(error) : deadline;
      if (retryDeadline === undefined ? attempt >= 2 : Date.now() + delay + retryReadReserveMs >= retryDeadline) throw error;
      await pause(delay);
    }
  }
}

const sleep = (ms: number) => new Promise<void>(resolve => setTimeout(resolve, ms));

/** CLI body. The entry point removed the App key from process.env before any module loaded. */
export async function main(appKey: string) {
  const gh = new GitHub();
  const revision = control.runtime(publisherFile);
  const eventName = process.env.GITHUB_EVENT_NAME;
  if (eventName === 'schedule' && !appKey) throw new Error('Scheduled sweep requires the App key');
  const policy = loadApprovalPolicy();
  const runId = z.coerce.number().int().positive().parse(process.env.GITHUB_RUN_ID);
  const attempt = z.coerce.number().int().positive().parse(process.env.GITHUB_RUN_ATTEMPT);
  // Allow up to 85 seconds to start a status poll, plus retryRead's 30-second read reserve.
  const startupDeadline = Date.now() + 85_000 + retryReadReserveMs;
  const jobDeadline = await retryRead(() => publisherDeadline(gh, runId, attempt), sleep, error => {
    if (error instanceof z.ZodError || error instanceof PublisherJobInvalid) throw error;
    return error instanceof PublisherJobNotStarted ? startupDeadline : undefined;
  });
  const checks = await appChecks(process.env, appKey, policy, gh.context.repository, gh.context.id);
  const shadow = !appKey;
  if (shadow) report('App writes NOT RUN:', { reason: 'App key not provisioned' });
  const event = control.trigger();
  const ctxFor = (candidateSha: string, branch: Subject['target'], pullRequest: number | null, baseSha?: string): Ctx => ({
    checks, policy, now: () => new Date(), sleep, jobDeadline,
    subject: { repositoryId: gh.context.id, target: branch, candidateSha: sha.parse(candidateSha) },
    isLatest: request => branch === 'develop' && pullRequest !== null
      ? control.isLatestController(gh, pullRequest, candidateSha, request) : Promise.resolve(true),
    fresh: async successor => {
      // The checkout (and so the approval policy and epoch) is the protected tip only while
      // develop has not moved; the PR must still point at this exact SHA.
      await control.requireCurrentDevelop(gh, revision);
      const expectedBase = successor?.evaluation?.baseSha ?? baseSha;
      if (successor && (successor.pullRequest !== pullRequest || successor.evaluation?.policySha !== revision ||
          successor.evaluation.policyDigest !== policyDigestAt(process.cwd(), revision))) throw new Error('Protected policy moved');
      if (!expectedBase || pullRequest === null || await control.currentPR(gh, pullRequest, branch, true) !== candidateSha ||
          await control.currentTarget(gh, branch) !== expectedBase) {
        throw new Error('PR binding moved');
      }
    },
  });
  const settle = async (subject: ExecutionSubject, receipt: Receipt | null, denial?: string) => {
    const ctx = ctxFor(subject.candidateSha, subject.target, subject.pullRequest, receipt?.binding.baseSha);
    const meta = { request: subject.request, pullRequest: subject.pullRequest,
      ...(subject.guestFailure ? { guestFailure: subject.guestFailure } : {}) };
    if (shadow) {
      const ops = history(await readOps(ctx));
      report('shadow decision (App key not provisioned, nothing published):', decide(receipt, await ledger(ctx), policy,
        ctx.subject, ctx.now(), { ...meta, ...(denial === undefined ? {} : { denial }), latestRequest: ops.latestRequest }));
    } else {
      report('published decision:', await settleExecution(ctx, subject, receipt, denial));
    }
  };
  const sweepBranches = async (branches: Subject['target'][]) => {
    let failures = 0;
    const recordFailure = (branch: Subject['target'], error: unknown, pullRequest?: number) => {
      failures++;
      const reason = error instanceof Error && !('stderr' in error) ? error.message.slice(0, 512) : 'Trusted sweep failed';
      console.error('Admission sweep error:', JSON.stringify({ target: branch, pullRequest, reason }));
    };
    const sweepBranch = async (branch: Subject['target']) => {
      // A queued run may start after a newer push, even if that push never produced its own run.
      const developTip = await retryRead(() => control.currentDevelop(gh), sleep);
      const active = developTip === revision ? { policy, digest: policyDigestAt(process.cwd(), revision) }
        : control.protectedSweepPolicy(developTip);
      if (active.policy.appId !== policy.appId) throw new Error('Protected App pin moved during sweep');
      for (let page = 1; page <= 10; page++) {
        const pulls = z.array(z.object({ number: z.number().int().positive(), head: z.object({ sha }) }))
          .parse(await gh.json(`pulls?state=open&base=${branch}&per_page=100&page=${page}`));
        for (const pull of pulls) {
          try {
            const ctx = { ...ctxFor(pull.head.sha, branch, pull.number), policy: active.policy };
            const binding = async ({ evaluation, pullRequest }: Decision) => {
              if (!evaluation || !pullRequest) return 'canonical decision is missing its PR binding';
              const readTips = async () => {
                const develop = await control.currentDevelop(gh);
                return { develop, base: branch === 'develop' ? develop : await control.currentTarget(gh, branch) };
              };
              try {
                const { develop, base } = await readTips();
                if (develop !== developTip) return 'protected develop moved during sweep';
                const prHead = () => control.currentPR(gh, pullRequest, branch, true);
                if (await prHead() !== ctx.subject.candidateSha) return 'PR binding moved';
                if ((evaluation.baseSha !== base || evaluation.policySha !== develop) &&
                    (evaluation.policyDigest !== active.digest ||
                      !control.canKeepMovedBinding(evaluation, pullRequest, base, develop))) {
                  return evaluation.baseSha !== base ? 'protected target tip moved' : 'protected policy moved';
                }
                const current = await readTips();
                return current.base === base && current.develop === develop && await prHead() === ctx.subject.candidateSha
                  ? null : 'PR binding moved during sweep';
              } catch {
                return 'PR or protected target binding could not be confirmed';
              }
            };
            if (shadow) report('shadow sweep:', ctx.subject);
            else report('sweep:', { ...ctx.subject, result: await sweep(ctx, active.digest, binding) });
          } catch (error) {
            recordFailure(branch, error, pull.number);
          }
        }
        if (pulls.length < 100) return;
      }
      throw new Error('Too many open pull requests to sweep');
    };
    for (const branch of branches) {
      try {
        await sweepBranch(branch);
      } catch (error) {
        recordFailure(branch, error);
      }
    }
    if (failures) throw new Error(`Sweep failed for ${failures} PR or target operation(s)`);
  };

  const targets = sweepTargets(eventName, event, gh.context.id);
  if (targets) {
    if (targets.length === 0) report('pull request closed without a merge; no target tip moved:', { event: eventName });
    else await sweepBranches(targets);
    return;
  }
  if (eventName === 'workflow_run') {
    const run = z.object({ action: z.literal('completed'), workflow_run: runSchema }).parse(event).workflow_run;
    if (control.isMasterSignal(run.path)) {
      await control.requireMasterSignal(gh, run);
      await sweepBranches(['master']);
      return;
    }
    if (run.path !== executorPath && !run.path.startsWith(`${executorPath}@`) &&
        run.path !== controllerPath && !run.path.startsWith(`${controllerPath}@`)) {
      throw new Error('Unsupported workflow_run producer');
    }
    if (run.path === controllerPath || run.path.startsWith(`${controllerPath}@`)) {
      const completed = z.object({ workflow_run: control.completedControllerSchema }).parse(event).workflow_run;
      if (completed.conclusion !== 'success' &&
          !(completed.conclusion === 'skipped' && completed.display_title.startsWith('admission-draft/'))) return;
      let pending;
      try {
        pending = await retryRead(() => control.controllerSubject(gh, revision, completed), sleep, jobDeadline);
      } catch (error) {
        if (!(error instanceof control.SubjectDenied)) throw error;
        report('controller subject denied, no pending mark:', {
          controllerRunId: completed.id, attempt: completed.run_attempt, stale: error.stale, reason: error.message });
        // A stale subject is routine (the PR moved on); anything else is not the protected producer.
        if (error.stale) return;
        throw error;
      }
      const ctx = ctxFor(pending.candidateSha, pending.target, pending.pullRequest);
      if (shadow) report('shadow pending mark:', pending);
      else report('pending:', await markPending(ctx, pending.request, pending.pullRequest, pending.draft));
      return;
    }
    // Leave time for the CLI to report the error before Actions terminates the job.
    const subjectReads = new GitHub(jobDeadline - 1_000);
    const outcome = await onExecutorCompletion(
      () => control.verifyExecution(gh, revision, run.id, run.run_attempt),
      () => retryRead(() => control.executionSubject(subjectReads, revision, run,
        () => new GitHub(Math.min(Date.now() + 5_000, jobDeadline - retryReadReserveMs))), sleep, jobDeadline),
      settle,
    );
    if (outcome === 'nothing') report('nothing to publish:', { executorRunId: run.id });
  } else if (eventName === 'workflow_dispatch') {
    const inputs = z.object({ inputs: z.record(z.string(), z.string()) }).parse(event).inputs;
    const { operation, target: targetInput, kind: kindInput, ...rest } = inputs;
    const branch = target.parse(targetInput || 'develop');
    const fields = Object.fromEntries(Object.entries(rest).filter(([, value]) => value !== ''));
    if (operation === 'recover-sweep') {
      if (shadow) throw new Error('Recovery sweep requires the App key');
      await sweepBranches(['develop', 'master']);
      return;
    }
    if (operation === 'sweep') {
      await sweepBranches([branch]);
      return;
    }
    if (shadow) throw new Error('App key is not provisioned; the approval ledger cannot be written');
    const approverId = ownerDispatch(dispatchFromEnv(event), policy);
    const reverify = (pullRequest: number, ctx: Ctx) => async (executor: Attempt) => {
      const receipt = await control.verifyExecution(gh, revision, executor.runId, executor.attempt);
      if (receipt.binding.pullRequest !== pullRequest || receipt.binding.candidateSha !== ctx.subject.candidateSha ||
          receipt.binding.target !== branch) {
        throw new Error('Receipt belongs to another PR, SHA or target');
      }
      return receipt;
    };
    if (operation === 'approve') {
      const parsed = approveInputSchema.parse({ ...fields, kind: kindInput || 'ci-policy' });
      if (parsed.kind === 'ci-policy' && !parsed.pull_request) throw new Error('CI policy approval requires an open PR');
      if (parsed.kind === 'brain-real' && branch !== 'develop') throw new Error('Brain-real approval targets develop only');
      const pullRequest = parsed.pull_request ? Number(parsed.pull_request) : null;
      const { evaluation } = pullRequest === null
        ? await control.targetEvaluation(gh, parsed.candidate_sha, revision, branch)
        : await control.evaluation(gh, pullRequest, parsed.candidate_sha, revision, branch);
      const ctx = ctxFor(parsed.candidate_sha, branch, pullRequest, evaluation.baseSha);
      report('approval decision:', await approve(ctx, evaluation, parsed, approverId, dispatchFromEnv(event),
        pullRequest === null ? undefined : reverify(pullRequest, ctx)));
    } else if (operation === 'revoke') {
      const parsed = revokeInputSchema.parse({ ...fields, kind: kindInput || 'ci-policy' });
      await revoke(ctxFor(parsed.candidate_sha, branch, null), parsed.approval_id, approverId, parsed.kind);
      report('approval revoked:', { approvalId: parsed.approval_id });
    } else if (operation === 'duplicate-fixture') {
      if (targetInput !== 'develop') throw new Error('Duplicate fixture targets develop only');
      const parsed = reconcileInputSchema.parse(fields);
      const pullRequest = Number(parsed.pull_request);
      const ctx = ctxFor(parsed.candidate_sha, branch, pullRequest);
      const result = await duplicateFixture(ctx, pullRequest, () => requireDuplicateFixturePR(gh, revision, ctx.subject, pullRequest));
      report('duplicate fixture:', { ...ctx.subject, pullRequest, result });
    } else if (operation === 'reconcile') {
      const parsed = reconcileInputSchema.parse(fields);
      const pullRequest = Number(parsed.pull_request);
      const ctx = ctxFor(parsed.candidate_sha, branch, pullRequest, await control.currentTarget(gh, branch));
      report('reconciled:', await reconcile(ctx, reverify(pullRequest, ctx)));
    } else {
      throw new Error('Unknown publisher operation');
    }
  } else {
    throw new Error('Unsupported publisher trigger');
  }
}
