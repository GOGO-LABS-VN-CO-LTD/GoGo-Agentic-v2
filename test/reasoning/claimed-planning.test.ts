import assert from 'node:assert/strict';
import { test } from 'node:test';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import { DomainDenial } from '../../src/contracts/scope.ts';
import { productionPlannerRoute } from '../../src/entry/production-planning.ts';
import type { PlannerResult } from '../../src/entry/production-planning.ts';
import type { ClaimedStart } from '../../src/persistence/telegram-planning-start.ts';
import { ClaimedPlanningStore } from '../../src/persistence/telegram-planning-start.ts';
import { runClaimedSynthesis } from '../../src/reasoning/claimed-planning.ts';
import type { ClaimedSynthesisPorts } from '../../src/reasoning/claimed-planning.ts';
import { lost } from '../../src/reasoning/receipt.ts';

// The ports are fakes: PostgreSQL's start-once, fence and settlement checks are the PG-A case's job (NOT RUN here).
const turn = { role: 'synthesis', slot: 'synthesis' } as ClaimedStart['turn'];
const input = { turn, route: productionPlannerRoute, signal: AbortSignal.timeout(5_000) } as ClaimedStart;
type Settled = NonNullable<Awaited<ReturnType<ClaimedPlanningStore['settle']>>>;
const settledAs = (outcome: 'succeeded' | 'failed', output: unknown) =>
  ({ usage: { outcome }, output, outputDigest: canonicalDigest(output), observationDigest: 'o'.repeat(64) } as unknown as Settled);

function ports(options: { before?: Settled; after?: Settled; dispatch?: () => Promise<void>; planner?: PlannerResult;
  parked?: boolean; reconciled?: Settled }) {
  const log: string[] = [];
  let settles = 0;
  const value: ClaimedSynthesisPorts = {
    start: () => { log.push('start'); return Promise.resolve({ deadline: performance.now() + 60_000, leaseId: 'lease', leaseEpoch: 1,
      attemptId: 'invocation', invocation: {} as never, checkLease: async (_signal: AbortSignal, dispatch?: boolean) => {
        log.push(dispatch ? 'dispatch' : 'check');
        await options.dispatch?.();
      } }); },
    store: {
      observe: observation => { log.push(`observe:${observation.output === null ? 'null' : 'reply'}:${observation.billedUsd ?? '-'}`);
        return Promise.resolve(undefined); },
      settle: () => { log.push('settle'); settles += 1;
        if (settles === 1 && options.parked) return Promise.reject(new DomainDenial('claimed_planning_reconciliation_required'));
        return Promise.resolve(settles === 1 ? options.before : options.after); },
      reconcile: async verifyStop => { const stop = await verifyStop(); log.push(`reconcile:${stop ? 'proof' : 'none'}`);
        return options.reconciled; },
      author: (replyDigest, settled) => { log.push(`author:${replyDigest === settled.outputDigest}`);
        return Promise.resolve({ replyDigest, usage: settled.usage }); },
    },
    planner: () => { log.push('planner'); return Promise.resolve(options.planner
      ?? { ok: true, receipt: lost, proposal: { candidate: {} }, billedMicros: 50_000 }); },
  };
  return { value, log };
}

void test('#574 claimed synthesis: start, dispatch fence, one provider call, then seal only after settlement', async () => {
  const { value, log } = ports({ after: settledAs('succeeded', { candidate: {} }) });
  const result = await runClaimedSynthesis(input, value, 'Plan this objective');
  assert.equal(result.kind, 'sealed');
  assert.deepEqual(log, ['settle', 'start', 'dispatch', 'planner', 'observe:reply:0.05', 'settle', 'author:true']);
});

void test('#574 claimed synthesis: a started turn is settled from storage and never calls the provider again', async () => {
  const { value, log } = ports({ before: settledAs('succeeded', { candidate: {} }) });
  assert.equal((await runClaimedSynthesis(input, value, 'Plan this objective')).kind, 'sealed');
  assert.deepEqual(log, ['settle', 'author:true']);
  const failed = ports({ before: settledAs('failed', null) });
  assert.equal((await runClaimedSynthesis(input, failed.value, 'Plan this objective')).kind, 'failed');
  assert.deepEqual(failed.log, ['settle']);
});

void test('#574 claimed synthesis: a refused dispatch fence never reaches the provider or records an observation', async () => {
  const { value, log } = ports({ dispatch: () => Promise.reject(new Error('claimed_planning_deadline')) });
  await assert.rejects(runClaimedSynthesis(input, value, 'Plan this objective'), /claimed_planning_deadline/u);
  assert.deepEqual(log, ['settle', 'start', 'dispatch']);
});

void test('#574 claimed synthesis: a refused planner reply settles as failed and is never sealed', async () => {
  const { value, log } = ports({ planner: { ok: false, code: 'planner_over_cap', receipt: lost }, after: settledAs('failed', null) });
  assert.equal((await runClaimedSynthesis(input, value, 'Plan this objective')).kind, 'failed');
  assert.deepEqual(log, ['settle', 'start', 'dispatch', 'planner', 'observe:null:-', 'settle']);
});

void test('#574 claimed synthesis: a dispatched start with a lost reply reconciles only with a verified stop, never re-calls', async () => {
  // Without a stop port the park stays a park (the caller retries later); nothing starts and nothing is observed.
  const parked = ports({ parked: true });
  await assert.rejects(runClaimedSynthesis(input, parked.value, 'Plan this objective'), /claimed_planning_reconciliation_required/u);
  assert.deepEqual(parked.log, ['settle']);
  // With the verified stop the store closes the start and settles it lost: a failed result, no start, no provider call.
  const lostUsage = { usage: { outcome: 'lost_response' }, output: null, outputDigest: canonicalDigest(null), observationDigest: null } as unknown as Settled;
  const proof = { evidenceId: 'stop-1', revision: 1, digest: 'd'.repeat(64) };
  const closed = ports({ parked: true, reconciled: lostUsage });
  const result = await runClaimedSynthesis(input, { ...closed.value, verifyStop: () => Promise.resolve(proof) }, 'Plan this objective');
  assert.equal(result.kind, 'failed');
  assert.equal(result.usage.outcome, 'lost_response');
  assert.deepEqual(closed.log, ['settle', 'reconcile:proof']);
});

void test('#574 claimed store: reconcile asks for the stop only once the lease ran out on a dispatched start', async () => {
  const rows: Record<string, unknown>[] = [];
  const queries: string[] = [];
  const sql = { query: (text: string) => { queries.push(text); return Promise.resolve({ rows }); } };
  const broker = { run: (_context: unknown, _access: unknown, work: (s: typeof sql) => Promise<unknown>) => work(sql) };
  const store = new ClaimedPlanningStore(broker as never, {} as never, turn, {} as never, 'key-1');
  let asked = 0;
  const verifyStop = () => { asked += 1; return Promise.resolve(null); };
  // Never started: nothing to reconcile, no stop asked, no definer called.
  assert.equal(await store.reconcile(verifyStop), undefined);
  // Dispatched, lease still running: in progress, no stop asked.
  rows.push({ dispatch_state: 'dispatched', observation: null, reconciliation: null, lease_remaining_ms: 900 });
  await assert.rejects(store.reconcile(verifyStop), /claimed_planning_in_progress/u);
  // Lease over, no verified stop: stays parked, and the reconcile definer is never called.
  rows[0] = { ...rows[0], lease_remaining_ms: 0 };
  await assert.rejects(store.reconcile(verifyStop), /claimed_planning_stop_unverified/u);
  assert.equal(asked, 1);
  assert.ok(!queries.some(text => text.includes('reconcile_telegram_planning_start')));
});

void test('#574 claimed synthesis: only the synthesis slot, and the prompt bound applies before any start', async () => {
  const { value, log } = ports({});
  await assert.rejects(runClaimedSynthesis({ ...input, turn: { ...turn, role: 'challenger' } }, value, 'x'),
    /claimed_turn_binding/u);
  await assert.rejects(runClaimedSynthesis(input, value, 'x'.repeat(24 * 1024 + 1)), /context_prompt_too_large/u);
  assert.deepEqual(log, []);
});

void test('#574 claimed store: authorship refuses an unverified or other served model without touching storage', async () => {
  const broker = { run: () => Promise.reject(new Error('storage touched')) };
  const store = new ClaimedPlanningStore(broker, {} as never, turn, {} as never, 'key-1');
  const usage = { kind: 'settlement', outcome: 'succeeded', invocation: { invocationId: 'i' }, providerRequestId: 'gen-1',
    cost: { kind: 'provider_billed', amount: '0.05' }, servedSource: 'provider_reported',
    served: { provider: 'openrouter', model: 'openai/gpt-6.2-sol', family: 'gpt' } };
  await assert.rejects(store.author('r'.repeat(64), { ...settledAs('succeeded', {}), usage } as unknown as Settled, productionPlannerRoute),
    /claimed_planning_author_unavailable/u);
  await assert.rejects(store.author('r'.repeat(64), { ...settledAs('succeeded', {}),
    usage: { ...usage, outcome: 'failed' } } as unknown as Settled, productionPlannerRoute), /claimed_planning_author_unavailable/u);
});
