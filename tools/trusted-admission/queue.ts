import { randomBytes } from 'node:crypto';
import { z } from 'zod';
import { digest, hash, sha, target } from './contract.ts';
import type { ChecksApi } from './app.ts';
import { authenticCheck, decisionSchema, ledgerSchemaVersion, newerRequest } from './ledger.ts';
import type { ApprovalPolicy, Attempt, CheckRun, Decision, Subject } from './ledger.ts';

/**
 * GitHub grants the publisher job its writer slot (including queued pushes/dispatches).
 * The per-subject ops log orders requests and recovers writes interrupted inside that slot.
 * A successful GET of an intent alone cannot establish visibility of its predecessors.
 */
const id = z.number().int().positive().max(Number.MAX_SAFE_INTEGER);
const opId = z.string().regex(/^[0-9a-f]{32}$/);
const instant = z.iso.datetime({ offset: false, precision: 3 });
const attempt = z.strictObject({ runId: id, attempt: id });
const subjectFields = { repositoryId: id, target, candidateSha: sha };

const writerIntentSchema = z.strictObject({
  schemaVersion: z.literal(ledgerSchemaVersion), type: z.literal('intent'), opId, ...subjectFields,
  operation: z.enum(['pending', 'publish', 'approve', 'revoke', 'reconcile', 'sweep']),
  request: attempt.nullable(), leaseUntil: instant,
});
const fixtureProofSchema = z.strictObject({
  originalId: id, originalDigest: digest, decision: decisionSchema,
});
const fixtureIntentSchema = writerIntentSchema.extend({
  operation: z.literal('duplicate-fixture'), request: z.null(), fixture: fixtureProofSchema,
});
export const intentSchema = z.discriminatedUnion('operation', [writerIntentSchema, fixtureIntentSchema]);
export const doneSchema = z.strictObject({
  schemaVersion: z.literal(ledgerSchemaVersion), type: z.literal('done'), opId, ...subjectFields,
  outcome: z.enum(['written', 'failed']), reconciled: z.array(opId).max(100), decision: decisionSchema.nullable(),
});
const snapshotSchema = z.strictObject({
  schemaVersion: z.literal(ledgerSchemaVersion), type: z.literal('snapshot'), opId, ...subjectFields,
  decision: decisionSchema,
});
const opSchema = z.discriminatedUnion('type', [intentSchema, doneSchema, snapshotSchema]);
export type Intent = z.infer<typeof intentSchema>;
export type Done = z.infer<typeof doneSchema>;
export type Operation = z.infer<typeof writerIntentSchema>['operation'];
type FixtureProof = z.infer<typeof fixtureProofSchema>;

export const opsName = (name: z.infer<typeof target>) => `trusted-admission-ops/${name}`;
// Shadow recovery eligibility. The hosted job can wait through a full predecessor lease.
export const leaseMs = 13 * 60_000;
export const jobTimeoutMinutes = 30;
const pollMs = 5_000;
// Fence writes one REST timeout before lease expiry. Also leave time in the hosted job
// for the authenticated read-back and a corrective write. Interrupted confirmation stays recoverable.
export const raiseMarginMs = 30_000;
const confirmationReserveMs = 2 * raiseMarginMs;

export type QueueCtx = {
  checks: ChecksApi; policy: ApprovalPolicy; subject: Subject; now: () => Date;
  sleep: (ms: number) => Promise<void>; jobDeadline: number;
};
type Op = { run: CheckRun; op: z.infer<typeof opSchema> };

export type History = {
  decisions: Decision[];
  latestRequest: Attempt | null;
  latestExecutor: Attempt | null;
};

function sameSubject(a: Subject, b: Subject) {
  return a.repositoryId === b.repositoryId && a.target === b.target && a.candidateSha === b.candidateSha;
}

function fixtureOperationId({ repositoryId, target, candidateSha }: Subject): string {
  return hash(JSON.stringify(['duplicate-fixture', repositoryId, target, candidateSha])).slice(0, 32);
}

function isFixtureCompletion(op: z.infer<typeof opSchema>): boolean {
  return op.type === 'done' && op.outcome === 'written' && op.decision === null && op.reconciled.length === 0;
}

/** Read the ops log of the pinned App, in creation order. Anything malformed or mis-bound throws. */
export async function readOps(ctx: Pick<QueueCtx, 'checks' | 'policy' | 'subject'>): Promise<Op[]> {
  const name = opsName(ctx.subject.target);
  const runs = (await ctx.checks.list(ctx.subject.candidateSha, name))
    .filter(run => run.app?.id === ctx.policy.appId && run.name === name).sort((a, b) => a.id - b.id);
  const seen = new Map<string, Op>();
  const fixtureId = fixtureOperationId(ctx.subject);
  for (const run of runs) {
    if (!authenticCheck(run, ctx.policy.appId, ctx.subject, name, ctx.checks.repoApi)) throw new Error('Ops check is bound elsewhere');
    const op = opSchema.parse(JSON.parse(run.output.summary ?? ''));
    const external = `${op.type}:${op.opId}`;
    if (!sameSubject(op, ctx.subject) || run.external_id !== external ||
        (op.type !== 'intent' && op.decision && !sameSubject(op.decision, ctx.subject)) ||
        (op.type === 'intent' && op.operation === 'duplicate-fixture' &&
          (op.fixture.decision.admit || !sameSubject(op.fixture.decision, ctx.subject)))) {
      throw new Error('Ops entry is mis-bound or duplicated');
    }
    const previous = seen.get(external);
    if (previous) {
      // A lost POST acknowledgement and LIST lag can replay the fixture's fixed completion.
      const intent = seen.get(`intent:${fixtureId}`)?.op;
      if (op.opId === fixtureId && intent?.type === 'intent' && intent.operation === 'duplicate-fixture' &&
          isFixtureCompletion(previous.op) && isFixtureCompletion(op)) continue;
      throw new Error('Ops entry is mis-bound or duplicated');
    }
    seen.set(external, { run, op });
  }
  return [...seen.values()];
}

export function unresolvedIntents(ops: Op[]) {
  const finished = new Set<string>();
  for (const { op } of ops) {
    if (op.type === 'done' && (op.outcome === 'written' || op.decision?.admit === false)) {
      finished.add(op.opId);
      for (const reconciled of op.reconciled) finished.add(reconciled);
    }
  }
  return ops.filter((entry): entry is { run: CheckRun; op: Intent } =>
    entry.op.type === 'intent' && !finished.has(entry.op.opId));
}

export function history(ops: Op[]): History {
  // A final decision can also appear in done (including records from the pre-snapshot format).
  const generations = new Map<string, Decision>();
  for (const { op } of ops) {
    if (op.type !== 'intent' && op.decision) generations.set(JSON.stringify(op.decision), op.decision);
  }
  const decisions = [...generations.values()];
  let latestRequest: Attempt | null = null;
  let latestExecutor: Attempt | null = null;
  for (const { op } of ops) {
    const request = op.type === 'intent' ? op.request : op.decision?.request ?? null;
    if (newerRequest(request, latestRequest)) latestRequest = request;
  }
  for (const decision of decisions) {
    if (decision.executor && decision.request && !newerRequest(latestRequest, decision.request) &&
        newerRequest(decision.executor, latestExecutor)) latestExecutor = decision.executor;
  }
  return { decisions, latestRequest, latestExecutor };
}

async function appendOp(ctx: QueueCtx, op: z.infer<typeof opSchema>): Promise<CheckRun> {
  const name = opsName(ctx.subject.target);
  const summary = JSON.stringify(opSchema.parse(op));
  const created = await ctx.checks.create(ctx.subject.candidateSha, {
    name, external_id: `${op.type}:${op.opId}`, conclusion: 'neutral', title: op.type, summary,
  });
  const back = await ctx.checks.get(created.id);
  if (back.id !== created.id || !authenticCheck(back, ctx.policy.appId, ctx.subject, name, ctx.checks.repoApi) ||
      back.external_id !== `${op.type}:${op.opId}` || back.output.summary !== summary) {
    throw new Error('Ops read-back does not match the write');
  }
  return back;
}

// Archive each authenticated generation before it can be overwritten. Also captures a
// predecessor's accepted write when it died before its own read-back.
function snapshotId(checkId: number, decision: Decision) {
  return hash(JSON.stringify([checkId, decisionSchema.parse(decision)])).slice(0, 32);
}

export function hasDecisionSnapshot(ops: Awaited<ReturnType<typeof readOps>>, checkId: number, decision: Decision) {
  const opId = snapshotId(checkId, decision);
  return ops.some(({ op }) => op.type === 'snapshot' && op.opId === opId &&
    snapshotId(checkId, op.decision) === opId);
}

export async function recordDecision(ctx: QueueCtx, run: CheckRun, decision: Decision) {
  const opId = snapshotId(run.id, decision);
  if (hasDecisionSnapshot(await readOps(ctx), run.id, decision)) return;
  await appendOp(ctx, { schemaVersion: ledgerSchemaVersion, type: 'snapshot', opId, ...ctx.subject, decision });
}

export type Held = { opId: string; leaseUntil: number; history: History; confirmationFailure?: string;
  acknowledged?: { run: CheckRun; decision: Decision; highestGeneration?: number }; superseded?: boolean };

/** The protected job already holds the writer slot. Fixture recovery can only confirm B. */
export async function journalDuplicateFixture(
  ctx: QueueCtx, pullRequest: number, prepare: () => Promise<FixtureProof>,
  confirm: (proof: FixtureProof, requirePostLease?: () => void) => Promise<void>,
): Promise<'created' | 'recovered' | 'already-written'> {
  const opId = fixtureOperationId(ctx.subject);
  const base = { schemaVersion: ledgerSchemaVersion, opId, ...ctx.subject } as const;
  const readJournal = () => readOps(ctx).catch(() => { throw new Error('BLOCKED: duplicate fixture journal unreadable'); });
  const ops = await readJournal();
  const prior = ops.map(({ op }) => op).find(op => op.type === 'intent' && op.operation === 'duplicate-fixture');
  const done = ops.find(({ op }) => op.type === 'done' && op.opId === opId)?.op;
  if (prior && (prior.opId !== opId || prior.fixture.decision.pullRequest !== pullRequest)) {
    throw new Error('BLOCKED: duplicate fixture intent is mis-bound');
  }
  if (done) {
    if (!prior || !isFixtureCompletion(done)) {
      throw new Error('BLOCKED: duplicate fixture completion is mis-bound');
    }
    return 'already-written';
  }

  if (prior) {
    await confirm(prior.fixture).catch(() => { throw new Error('BLOCKED: duplicate fixture POST outcome unknown'); });
  } else {
    if (unresolvedIntents(ops).length) {
      throw new Error('BLOCKED: unresolved publisher intent');
    }
    const fixture = await prepare();
    const now = ctx.now().getTime();
    const leaseUntil = Math.min(now + leaseMs, ctx.jobDeadline - confirmationReserveMs);
    const held = { opId, leaseUntil, history: history(ops) };
    const requirePostLease = () => requireLease(held, ctx.now());
    requirePostLease();
    const intent = await appendOp(ctx, { ...base, type: 'intent', operation: 'duplicate-fixture', request: null,
      fixture, leaseUntil: new Date(leaseUntil).toISOString() }).catch(() => {
      throw new Error('BLOCKED: duplicate fixture intent could not be confirmed');
    });
    if (!(await readJournal()).some(({ run, op }) => run.id === intent.id && op.type === 'intent' && op.opId === opId)) {
      throw new Error('BLOCKED: duplicate fixture intent is not visible');
    }
    await confirm(fixture, requirePostLease);
  }
  await appendOp(ctx, { ...base, type: 'done', outcome: 'written', reconciled: [], decision: null }).catch(() => {
    throw new Error('BLOCKED: duplicate fixture completion could not be confirmed');
  });
  return prior ? 'recovered' : 'created';
}

/**
 * Run `body` as the single writer for the subject. `lowerAll` is the fail-closed action used to
 * reconcile unknown outcomes and to clean up after a failure; it must not need the lock.
 */
export async function withSubjectLock(
  ctx: QueueCtx, operation: Operation, request: Attempt | null,
  lowerAll: (reason: string, held: Held) => Promise<Decision>,
  body: (held: Held) => Promise<Decision | null>,
): Promise<Decision | null> {
  const ownId = randomBytes(16).toString('hex');
  const leaseUntil = ctx.now().getTime() + leaseMs;
  const base = { schemaVersion: ledgerSchemaVersion, opId: ownId, ...ctx.subject } as const;
  const own = await appendOp(ctx, { ...base, type: 'intent', operation, request,
    leaseUntil: new Date(leaseUntil).toISOString() });
  const giveUpAt = Math.min(leaseUntil + pollMs, ctx.jobDeadline - raiseMarginMs);
  let ops: Op[];
  let unknown: string[];
  for (;;) {
    ops = await readOps(ctx);
    // A fixture can only add a failure. Its unresolved intent never triggers canonical lowering.
    const ahead = unresolvedIntents(ops).filter(({ run, op }) => run.id < own.id && op.operation !== 'duplicate-fixture');
    const now = ctx.now().getTime();
    const visible = ops.some(({ run, op }) => run.id === own.id && op.type === 'intent' && op.opId === ownId);
    // A delayed delivery has no authority over a newer request, including queue-error cleanup.
    const recorded = history(ops);
    if ((operation === 'pending' || operation === 'publish') && request && newerRequest(recorded.latestRequest, request)) {
      await appendOp(ctx, { ...base, type: 'done', outcome: 'written', reconciled: [], decision: null });
      return recorded.decisions.findLast(d => !newerRequest(recorded.latestRequest, d.request)) ?? null;
    }
    if (visible && ahead.every(({ op }) => Date.parse(op.leaseUntil) <= now)) {
      unknown = ahead.map(({ op }) => op.opId);
      break;
    }
    if (now >= giveUpAt) {
      // The workflow holds the GitHub writer slot. Only a confirmed denial may close a timeout.
      const lowered = await lowerAll('writer queue timed out; lowered',
        { opId: ownId, leaseUntil: 0, history: history(ops) });
      await appendOp(ctx, { ...base, type: 'done', outcome: 'failed', reconciled: [], decision: lowered });
      throw new Error('Timed out waiting for the subject writer queue');
    }
    const nextExpiry = Math.min(...ahead.map(({ op }) => Date.parse(op.leaseUntil)).filter(end => end > now));
    await ctx.sleep(Math.min(pollMs, nextExpiry - now, giveUpAt - now));
  }
  const held: Held = { opId: ownId, leaseUntil: Math.min(leaseUntil, ctx.jobDeadline - confirmationReserveMs), history: history(ops) };
  const finish = (outcome: Done['outcome'], decision: Decision | null) =>
    appendOp(ctx, { ...base, type: 'done', outcome, reconciled: unknown, decision });
  let renew = false;
  let decision: Decision | null;
  try {
    if (unknown.length) {
      decision = await lowerAll('unknown outcome of an interrupted publisher; reconciled', held);
      renew = ctx.now().getTime() >= leaseUntil - raiseMarginMs;
    } else {
      decision = null;
    }
    if (!renew) decision = await body(held);
  } catch (error) {
    if (held.superseded) throw error;
    const lowered = await lowerAll(held.confirmationFailure ?? 'publisher failed; lowered', held);
    if (!(error instanceof UnknownWrite)) await finish('failed', lowered);
    throw error;
  }
  // A lost read-back of done must never append a second done for the same intent.
  try {
    await finish('written', decision);
  } catch (error) {
    if (held.acknowledged) await lowerAll('publisher completion could not be confirmed', held);
    throw error;
  }
  if (renew) return withSubjectLock(ctx, operation, request, lowerAll, body);
  return decision;
}

/** The holder never raises once its lease is (nearly) over; a later holder would treat it as dead. */
export function requireLease(held: Held, now: Date): void {
  if (now.getTime() >= held.leaseUntil - raiseMarginMs) throw new Error('Writer lease expired before raising');
}

// A transport failure may leave a request in flight even after an immediate cleanup succeeds.
export class UnknownWrite extends Error {}
