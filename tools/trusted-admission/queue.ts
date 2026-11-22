import { randomBytes } from 'node:crypto';
import { z } from 'zod';
import { sha, target } from './contract.ts';
import type { ChecksApi } from './app.ts';
import { authenticCheck, decisionSchema, ledgerSchemaVersion, newerRequest } from './ledger.ts';
import type { ApprovalPolicy, Attempt, CheckRun, Decision, Subject } from './ledger.ts';

/**
 * TA3-F-02 / Q5: a durable per-subject queue for writers of `trusted-admission/<target>`.
 *
 * GitHub check runs have no compare-and-set and Actions may run several publisher runs at once,
 * so every writer first appends an `intent` check run (append-only, App-pinned) on the
 * candidate SHA. Intents are ordered by check-run ID. A writer proceeds only when every earlier
 * intent has a `done` record or an expired lease. An expired intent without `done` is an
 * unknown outcome (dead worker, lost read-back): the next holder lowers the canonical check
 * before anything else and records that it reconciled it. The holder enforces its own lease
 * and never raises after it, so a worker declared dead can no longer write success.
 *
 * `done` records are the append-only decision history (TA3-F-08): every final decision with
 * its PR, controller request, executor run/attempt and proof IDs.
 */
const id = z.number().int().positive().max(Number.MAX_SAFE_INTEGER);
const opId = z.string().regex(/^[0-9a-f]{32}$/);
const instant = z.iso.datetime({ offset: false, precision: 3 });
const attempt = z.strictObject({ runId: id, attempt: id });
const subjectFields = { repositoryId: id, target, candidateSha: sha };

export const intentSchema = z.strictObject({
  schemaVersion: z.literal(ledgerSchemaVersion), type: z.literal('intent'), opId, ...subjectFields,
  operation: z.enum(['pending', 'publish', 'revoke', 'reconcile', 'sweep']),
  request: attempt.nullable(), leaseUntil: instant,
});
export const doneSchema = z.strictObject({
  schemaVersion: z.literal(ledgerSchemaVersion), type: z.literal('done'), opId, ...subjectFields,
  outcome: z.enum(['written', 'failed']), reconciled: z.array(opId).max(100), decision: decisionSchema.nullable(),
});
const opSchema = z.discriminatedUnion('type', [intentSchema, doneSchema]);
export type Intent = z.infer<typeof intentSchema>;
export type Done = z.infer<typeof doneSchema>;
export type Operation = Intent['operation'];

export const opsName = (name: z.infer<typeof target>) => `trusted-admission-ops/${name}`;
// The publisher job is killed by GitHub at 12 min (timeout-minutes). An intent's lease runs 13
// min from its creation, which is after the job started, so an expired lease means the worker
// is gone. A waiter gives up at 10 min (fail closed) and a holder never raises after 11 min.
export const leaseMs = 13 * 60_000;
const waitMs = 10 * 60_000;
export const raiseWindowMs = 11 * 60_000;
const pollMs = 5_000;
export const raiseMarginMs = 30_000;

export type QueueCtx = {
  checks: ChecksApi; policy: ApprovalPolicy; subject: Subject; now: () => Date;
  sleep: (ms: number) => Promise<void>;
};
type Op = { run: CheckRun; op: Intent | Done };

export type History = {
  decisions: Decision[];
  latestRequest: Attempt | null;
  latestExecutor: Attempt | null;
};

function sameSubject(a: Subject, b: Subject) {
  return a.repositoryId === b.repositoryId && a.target === b.target && a.candidateSha === b.candidateSha;
}

/** Read the ops log of the pinned App, in creation order. Anything malformed or mis-bound throws. */
export async function readOps(ctx: QueueCtx): Promise<Op[]> {
  const name = opsName(ctx.subject.target);
  const runs = (await ctx.checks.list(ctx.subject.candidateSha, name))
    .filter(run => run.app?.id === ctx.policy.appId && run.name === name).sort((a, b) => a.id - b.id);
  const seen = new Set<string>();
  return runs.map(run => {
    if (!authenticCheck(run, ctx.policy.appId, ctx.subject, name, ctx.checks.repoApi)) throw new Error('Ops check is bound elsewhere');
    const op = opSchema.parse(JSON.parse(run.output.summary ?? ''));
    const external = `${op.type}:${op.opId}`;
    if (!sameSubject(op, ctx.subject) || run.external_id !== external || seen.has(external)) {
      throw new Error('Ops entry is mis-bound or duplicated');
    }
    seen.add(external);
    return { run, op };
  });
}

export function history(ops: Op[]): History {
  const decisions = ops.flatMap(({ op }) => op.type === 'done' && op.decision ? [op.decision] : []);
  let latestRequest: Attempt | null = null;
  let latestExecutor: Attempt | null = null;
  for (const { op } of ops) {
    const request = op.type === 'intent' ? op.request : op.decision?.request ?? null;
    if (newerRequest(request, latestRequest)) latestRequest = request;
  }
  for (const decision of decisions) if (decision.executor) latestExecutor = decision.executor;
  return { decisions, latestRequest, latestExecutor };
}

async function appendOp(ctx: QueueCtx, op: Intent | Done): Promise<CheckRun> {
  const name = opsName(ctx.subject.target);
  const summary = JSON.stringify(opSchema.parse(op));
  const created = await ctx.checks.create(ctx.subject.candidateSha, {
    name, external_id: `${op.type}:${op.opId}`, conclusion: 'neutral', title: op.type, summary,
  });
  const back = await ctx.checks.get(created.id);
  if (!authenticCheck(back, ctx.policy.appId, ctx.subject, name, ctx.checks.repoApi) ||
      back.external_id !== `${op.type}:${op.opId}` || back.output.summary !== summary) {
    throw new Error('Ops read-back does not match the write');
  }
  return back;
}

export type Held = { opId: string; leaseUntil: number; history: History };

/**
 * Run `body` as the single writer for the subject. `lowerAll` is the fail-closed action used to
 * reconcile unknown outcomes and to clean up after a failure; it must not need the lock.
 */
export async function withSubjectLock(
  ctx: QueueCtx, operation: Operation, request: Attempt | null,
  lowerAll: (reason: string, held: Held) => Promise<Decision | null>,
  body: (held: Held) => Promise<Decision | null>,
): Promise<Decision | null> {
  const ownId = randomBytes(16).toString('hex');
  const leaseUntil = ctx.now().getTime() + leaseMs;
  const base = { schemaVersion: ledgerSchemaVersion, opId: ownId, ...ctx.subject } as const;
  const own = await appendOp(ctx, { ...base, type: 'intent', operation, request,
    leaseUntil: new Date(leaseUntil).toISOString() });
  const giveUpAt = ctx.now().getTime() + waitMs;
  let ops: Op[];
  let unknown: string[];
  for (;;) {
    ops = await readOps(ctx);
    const finished = new Set<string>();
    for (const { op } of ops) {
      if (op.type === 'done') {
        finished.add(op.opId);
        for (const reconciled of op.reconciled) finished.add(reconciled);
      }
    }
    const ahead = ops.filter((entry): entry is { run: CheckRun; op: Intent } =>
      entry.op.type === 'intent' && entry.run.id < own.id && !finished.has(entry.op.opId));
    const now = ctx.now().getTime();
    if (ahead.every(({ op }) => Date.parse(op.leaseUntil) <= now)) {
      unknown = ahead.map(({ op }) => op.opId);
      break;
    }
    if (now >= giveUpAt) {
      // Our event was not processed: fail closed (lowering needs no lock) and close our intent.
      const waiting: Held = { opId: ownId, leaseUntil: 0, history: history(ops) };
      const lowered = await lowerAll('writer queue timed out; lowered', waiting).catch(() => null);
      await appendOp(ctx, { ...base, type: 'done', outcome: 'failed', reconciled: [], decision: lowered })
        .catch(() => undefined);
      throw new Error('Timed out waiting for the subject writer queue');
    }
    await ctx.sleep(pollMs);
  }
  const held: Held = { opId: ownId, leaseUntil: leaseUntil - leaseMs + raiseWindowMs, history: history(ops) };
  const finish = (outcome: Done['outcome'], decision: Decision | null) =>
    appendOp(ctx, { ...base, type: 'done', outcome, reconciled: unknown, decision });
  try {
    if (unknown.length) await lowerAll('unknown outcome of an interrupted publisher; reconciled', held);
    const decision = await body(held);
    await finish('written', decision);
    return decision;
  } catch (error) {
    // Fail closed. If even this fails, our intent stays open and the next holder reconciles it.
    const lowered = await lowerAll('publisher failed; lowered', held).catch(() => null);
    await finish('failed', lowered).catch(() => undefined);
    throw error;
  }
}

/** The holder never raises once its lease is (nearly) over; a later holder would treat it as dead. */
export function requireLease(held: Held, now: Date): void {
  if (now.getTime() >= held.leaseUntil - raiseMarginMs) throw new Error('Writer lease expired before raising');
}
