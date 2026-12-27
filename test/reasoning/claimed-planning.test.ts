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
import { gogo } from '../contracts/fixtures.ts';
import { planningTestTurnContext } from '../fixtures/telegram-planning-manifest.ts';

// The ports are fakes: PostgreSQL's start-once, fence and settlement checks are the PG-A case's job (NOT RUN here).
const turn = { role: 'synthesis', slot: 'synthesis', context: planningTestTurnContext() } as ClaimedStart['turn'];
const input = { turn, route: productionPlannerRoute, signal: AbortSignal.timeout(5_000) } as ClaimedStart;
type Settled = NonNullable<Awaited<ReturnType<ClaimedPlanningStore['settle']>>>;
const settledAs = (outcome: 'succeeded' | 'failed', output: unknown) =>
  ({ usage: { outcome }, output, outputDigest: canonicalDigest(output), observationDigest: 'o'.repeat(64) } as unknown as Settled);

function ports(options: { before?: Settled; after?: Settled; refused?: boolean; lostAck?: boolean; planner?: PlannerResult;
  parked?: boolean; noRequestId?: boolean }) {
  const log: string[] = [];
  let settles = 0;
  const value: ClaimedSynthesisPorts = {
    start: () => { log.push('start'); return Promise.resolve({ deadline: performance.now() + 60_000, leaseId: 'lease', leaseEpoch: 1,
      attemptId: 'invocation', invocation: {} as never, checkLease: () => { log.push('check'); return Promise.resolve(undefined); } }); },
    store: {
      observe: observation => { log.push(`observe:${observation.output === null ? 'null' : 'reply'}:${observation.billedUsd ?? '-'}`);
        return Promise.resolve(undefined); },
      settle: () => { log.push('settle'); settles += 1;
        if (settles === 1 && options.parked) return Promise.reject(new DomainDenial('claimed_planning_reconciliation_required'));
        return Promise.resolve(settles === 1 ? options.before : options.after); },
      author: (replyDigest, settled) => { log.push(`author:${replyDigest === settled.outputDigest}`);
        return Promise.resolve({ replyDigest, usage: settled.usage }); },
    },
    // The provider adapter over IPC: its compare-and-set, the one POST and the request-ID bind all happen behind it.
    dispatch: (_turn, leaseId) => {
      log.push(`adapter:${leaseId}`);
      if (options.lostAck) return Promise.reject(new Error('unavailable'));
      if (options.refused) return Promise.resolve({ kind: 'refused' as const });
      if (options.noRequestId) return Promise.resolve({ kind: 'parked' as const });
      return Promise.resolve({ kind: 'answered' as const, result: options.planner
        ?? { ok: true, receipt: lost, proposal: { candidate: {} }, billedMicros: 50_000 } });
    },
  };
  return { value, log };
}

void test('#574 claimed synthesis: start, then one adapter dispatch (its CAS and POST), then seal only after settlement', async () => {
  const { value, log } = ports({ after: settledAs('succeeded', { candidate: {} }) });
  const result = await runClaimedSynthesis(input, value, 'Plan this objective');
  assert.equal(result.kind, 'sealed');
  assert.deepEqual(log, ['settle', 'start', 'adapter:lease', 'observe:reply:0.05', 'settle', 'author:true']);
});

void test('#574 claimed synthesis: a started turn is settled from storage and never calls the provider again', async () => {
  const { value, log } = ports({ before: settledAs('succeeded', { candidate: {} }) });
  assert.equal((await runClaimedSynthesis(input, value, 'Plan this objective')).kind, 'sealed');
  assert.deepEqual(log, ['settle', 'author:true']);
  const failed = ports({ before: settledAs('failed', null) });
  assert.equal((await runClaimedSynthesis(input, failed.value, 'Plan this objective')).kind, 'failed');
  assert.deepEqual(failed.log, ['settle']);
});

void test('#574 claimed synthesis: a dispatch the adapter refused records no observation', async () => {
  const { value, log } = ports({ refused: true });
  await assert.rejects(runClaimedSynthesis(input, value, 'Plan this objective'), /claimed_planning_dispatch_refused/u);
  assert.deepEqual(log, ['settle', 'start', 'adapter:lease']);
});

void test('#574 claimed synthesis: a dispatch parked for a missing request ID records no observation (tgp1b-3c.md Q2)', async () => {
  const { value, log } = ports({ noRequestId: true });
  await assert.rejects(runClaimedSynthesis(input, value, 'Plan this objective'), /claimed_planning_reconciliation_required/u);
  assert.deepEqual(log, ['settle', 'start', 'adapter:lease']);
});

// I6c-2 (0133): status and IDs only belong to a critic slot; the synthesis turn refuses an `observed` reply unobserved.
void test('#574 claimed synthesis: an observed (critic-only) reply is refused and records no observation', async () => {
  const { value, log } = ports({});
  const observed = { ...value, dispatch: (_turn: unknown, leaseId: string) => { log.push(`adapter:${leaseId}`);
    return Promise.resolve({ kind: 'observed' as const, turnId: 'tgp-turn-x', sessionId: '00000000-0000-4000-8000-000000000001' }); } };
  await assert.rejects(runClaimedSynthesis(input, observed, 'Plan this objective'), /claimed_planning_observed_refused/u);
  assert.deepEqual(log, ['settle', 'start', 'adapter:lease']);
});

void test('#574 claimed synthesis: a lost adapter answer records no observation and is not retried by the worker', async () => {
  const { value, log } = ports({ lostAck: true });
  await assert.rejects(runClaimedSynthesis(input, value, 'Plan this objective'), /unavailable/u);
  assert.deepEqual(log, ['settle', 'start', 'adapter:lease']);
});

void test('#574 claimed synthesis: a refused planner reply settles as failed and is never sealed', async () => {
  const { value, log } = ports({ planner: { ok: false, code: 'planner_over_cap', receipt: lost }, after: settledAs('failed', null) });
  assert.equal((await runClaimedSynthesis(input, value, 'Plan this objective')).kind, 'failed');
  assert.deepEqual(log, ['settle', 'start', 'adapter:lease', 'observe:null:-', 'settle']);
});

void test('#574 claimed synthesis: a dispatched start with a lost reply stays parked; the worker never reconciles it', async () => {
  // tgp1b-budget.md §3: only the trusted reconciler closes such a start, with a stored terminal proof. The worker run
  // neither starts again, nor calls the provider, nor brings a proof of its own.
  const parked = ports({ parked: true });
  await assert.rejects(runClaimedSynthesis(input, parked.value, 'Plan this objective'), /claimed_planning_reconciliation_required/u);
  assert.deepEqual(parked.log, ['settle']);
  assert.equal('reconcile' in parked.value.store, false);
});

void test('#574 claimed store: settle reads its turn by ID and parks a lost reply without any worker reconcile', async () => {
  const invocation = { version: 1, invocationId: 'tgp-invocation-1', scope: gogo, costCenterId: 'cost-center-1', brainId: null,
    work: { kind: 'planning', planningWorkId: 'tgp-turn-1', goalId: 'goal-1' }, issueId: null, agentRole: 'synthesis',
    phase: 'plan', traceId: 'trace-1', correlationId: 'tgp-invocation-1',
    requested: { provider: 'openrouter', model: 'openai/gpt-6.2-astra', family: 'gpt' }, route: 'api', billingAccountId: 'account-1',
    reservedAt: '2026-12-26T00:00:00.000Z' };
  const claimed = { ...turn, turnId: 'tgp-turn-1', invocation } as unknown as ClaimedStart['turn'];
  let state: Record<string, unknown> | null = null;
  const queries: string[] = [];
  const sql = { query: (text: string) => { queries.push(text);
    return Promise.resolve({ rows: [text.includes('claimed_turn_state') ? { state } : { record: null }] }); } };
  const broker = { run: (_context: unknown, _access: unknown, work: (s: typeof sql) => Promise<unknown>) => work(sql) };
  const receipts = { verify: () => Promise.reject(new Error('receipt verified without an observation')) };
  const store = new ClaimedPlanningStore(broker as never, {} as never, claimed, {} as never, 'key-1', receipts);
  // Never started: nothing to settle and no settlement definer called.
  assert.equal(await store.settle(), undefined);
  assert.ok(!queries.some(text => text.includes('settle_claimed_turn')));
  // Dispatched, lease still running, nothing settled by the definer: in progress.
  state = { dispatchState: 'dispatched', observation: null, author: null, reconciled: false, invocation, settlement: null,
    receipt: false, leaseRemainingMs: 900 };
  await assert.rejects(store.settle(), /claimed_planning_in_progress/u);
  // Lease over, no verified stop stored by the trusted reconciler: parked.
  state = { ...state, leaseRemainingMs: 0 };
  await assert.rejects(store.settle(), /claimed_planning_reconciliation_required/u);
  // Another invocation under this turn ID is refused before any settlement.
  state = { ...state, invocation: { ...invocation, invocationId: 'tgp-invocation-2' } };
  await assert.rejects(store.settle(), /claimed_turn_binding/u);
  // The worker store has no reconcile entry point, and never reaches a finance table or a reconcile definer directly.
  assert.equal('reconcile' in store, false);
  assert.ok(!queries.some(text => /reconcile|usage_reservations|usage_ledger|g3_reservations/u.test(text)));
});

void test('#574 claimed synthesis: only the synthesis slot, and the prompt bound applies before any start', async () => {
  const { value, log } = ports({});
  await assert.rejects(runClaimedSynthesis({ ...input, turn: { ...turn, role: 'challenger' } }, value, 'x'),
    /claimed_turn_binding/u);
  const oversize = 'x'.repeat(24 * 1024 + 1);
  await assert.rejects(runClaimedSynthesis({ ...input, turn: { ...turn, context: planningTestTurnContext(oversize) } }, value, oversize),
    /context_prompt_too_large/u);
  assert.deepEqual(log, []);
});

// tgp1b-intake-design.md §1: the prompt sent is the one whose digest the stored turn binds. Another prompt, or a synthesis
// turn without a bound context, is refused before the start: no lease, no dispatch, no observation.
void test('#574 claimed synthesis: a prompt other than the bound one is refused before any start', async () => {
  const { value, log } = ports({});
  await assert.rejects(runClaimedSynthesis(input, value, 'Plan this objective, and also spend more'), /claimed_turn_prompt_binding/u);
  const unbound: ClaimedStart['turn'] = { ...turn };
  delete unbound.context;
  await assert.rejects(runClaimedSynthesis({ ...input, turn: unbound }, value, 'Plan this objective'),
    /claimed_turn_prompt_binding/u);
  assert.deepEqual(log, []);
});

void test('#574 claimed store: authorship refuses an unverified or other served model without touching storage', async () => {
  const broker = { run: () => Promise.reject(new Error('storage touched')) };
  const store = new ClaimedPlanningStore(broker, {} as never, turn, {} as never, 'key-1',
    { verify: () => Promise.reject(new Error('storage touched')) });
  const usage = { kind: 'settlement', outcome: 'succeeded', invocation: { invocationId: 'i' }, providerRequestId: 'gen-1',
    cost: { kind: 'provider_billed', amount: '0.05' }, servedSource: 'provider_reported',
    served: { provider: 'openrouter', model: 'openai/gpt-6.2-sol', family: 'gpt' } };
  await assert.rejects(store.author('r'.repeat(64), { ...settledAs('succeeded', {}), usage } as unknown as Settled, productionPlannerRoute),
    /claimed_planning_author_unavailable/u);
  await assert.rejects(store.author('r'.repeat(64), { ...settledAs('succeeded', {}),
    usage: { ...usage, outcome: 'failed' } } as unknown as Settled, productionPlannerRoute), /claimed_planning_author_unavailable/u);
});
