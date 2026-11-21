import assert from 'node:assert/strict';
import { AsyncLocalStorage } from 'node:async_hooks';
import { randomUUID } from 'node:crypto';
import { setImmediate } from 'node:timers/promises';
import { test } from 'node:test';
import { ProviderSlots } from '../../src/launcher/slots.ts';
import type { Operation, Snapshot } from '../../src/temporal/workflows/protocol.ts';
import type { WorkflowTestTiming } from '../../src/temporal/workflows/timing.ts';

// Run the marked entry point up to its next SDK command, without starting a server.
Object.defineProperty(globalThis, 'AsyncLocalStorage', { configurable: true, value: AsyncLocalStorage });
const { RootCancellationScope } = await import('@temporalio/workflow/lib/cancellation-scope');
const { goalWorkflow } = await import('../../src/temporal/workflows/goal.ts');
const ref = { goal: 'a'.repeat(64), lineage: 'ecb34119-0dfa-4628-85aa-b241ed6bd4ba' };
const cursor = { sequence: 4, token: 'b'.repeat(64) };
const turn = { trigger: cursor, generation: 1, incidentId: '1ea44958-04b0-4efc-b14e-10275b86b1f4' };
const anchor = { ref, cursor };
const base: Snapshot = { ...ref, cursor, phase: 'reasoning', reasoning: true, reasoningTrigger: cursor,
  reasoningQueue: 'fixture', wait: null, admission: false, pending: null, pausedFrom: null, wake: 4, fence: false };
const reason = { kind: 'reason', anchor, turn } as const;
const budget = { failures: 3, eligibleAt: 0, warned: true, probeUsed: false };

async function activate(snapshot: Snapshot, reply?: (name: string) => unknown, testTiming?: WorkflowTestTiming) {
  const pending = new Promise<never>(() => {});
  const calls: string[] = [];
  const activator = { queryHandlers: new Map(), signalHandlers: new Map(), blockedConditions: new Map(),
    nextSeqs: { activity: 1, timer: 1, condition: 1 }, info: { runId: ref.lineage, historyLength: 12, historySize: 2_048 },
    rootScope: new RootCancellationScope(),
    bindCurrentRandom: (next: unknown) => next, dispatchBufferedSignals() {}, patchInternal: () => true, currentRandom: () => 0.25,
    interceptors: { outbound: [{ scheduleActivity({ activityType }: { activityType: string }) {
      calls.push(activityType);
      return Promise.resolve(reply?.(activityType) ?? pending);
    }, startTimer: () => pending }] },
  };
  Object.defineProperty(globalThis, '__TEMPORAL_ACTIVATOR__', { configurable: true, value: activator });
  try {
    const start = { goal: base.goal, reasoningQueue: base.reasoningQueue, continuation: snapshot, testTiming };
    await Promise.race([goalWorkflow(start), setImmediate()]);
    return calls;
  } finally { Reflect.deleteProperty(globalThis, '__TEMPORAL_ACTIVATOR__'); }
}

void test('production goal workflow ignores a timing override in its start input', async () => {
  const state: Snapshot = { ...base, phase: 'intake', reasoning: false };
  assert.deepEqual(await activate(state, undefined, { rolloverEvents: 1 }), ['poll']);
});

void test('legacy permanent write denial converts to an Owner-redrivable generation', async () => {
  const state: Snapshot = { ...base, phase: 'intake', reasoning: false, fence: true, blockRetryAt: null,
    blocked: { id: turn.incidentId, reason: 'GOAL_SCHEMA_MISMATCH' } };
  assert.deepEqual(await activate(state), []);
  assert.equal(state.recovery?.kind, 'Parked');
  assert.equal(state.recovery.incident?.id, turn.incidentId);
  assert.equal(state.recovery.parkGeneration, 1);
});

void test('rollover preserves an outstanding control retry alongside the interrupted reasoning claim', async () => {
  const operation: Operation = { kind: 'commit', step: { ref, before: cursor, wait: null, admission: false,
    phase: 'paused', pending: { kind: 'event', sequence: 5, fingerprint: 'c'.repeat(64), control: { kind: 'stop' } } } };
  const state: Snapshot = { ...base, pending: operation.step.pending, recovery: { kind: 'Retrying',
    generation: 1, parkGeneration: 0, turn, reasonOperation: reason, budget, operation } };
  assert.deepEqual(await activate(state), ['commit']);
  assert.deepEqual(state.recovery?.kind === 'Retrying' && state.recovery.budget, budget);
});

void test('service cancellation records cleanup for a queued turn between activity invocations', async () => {
  const state: Snapshot = { ...base, recovery: { kind: 'Active', cancelIntent: true, turn, generation: 1, parkGeneration: 0 } };
  await activate(state, name => name === 'inspectTurn' ? { kind: 'unclaimed' } : undefined);
  assert.deepEqual(state.recovery?.cleanup, { anchor, turn });
});

void test('a queued Goal retires its waiter before the workflow publishes paused', async t => {
  const slots = new ProviderSlots(':memory:');
  t.after(() => slots.close());
  const active = slots.claim('codex', 'd'.repeat(64), 'active', randomUUID());
  assert.ok(active);
  const waiter = `${ref.goal}/${turn.trigger.sequence}/${turn.generation}`;
  assert.equal(slots.enqueue('codex', ref.goal, waiter), false);
  const state: Snapshot = { ...base, pending: { kind: 'event', sequence: 5, fingerprint: 'c'.repeat(64), control: { kind: 'stop' } },
    recovery: { kind: 'Active', generation: 1, parkGeneration: 0, turn } };
  let released = false;
  let eligible = false;
  const observePause = () => {
    if (released || state.phase !== 'paused') return;
    released = true;
    slots.release(active);
    eligible = !!slots.claim('codex', ref.goal, 'eligible', randomUUID());
  };
  await activate(state, name => {
    observePause();
    if (name === 'commit') return { kind: 'ok', cursor: { sequence: 5, token: 'e'.repeat(64) } };
    if (name === 'inspectTurn') return { kind: 'unclaimed' };
    if (name === 'cleanupRecovery') {
      slots.cancelQueued('codex', ref.goal, waiter);
      return Promise.resolve();
    }
    return undefined;
  });
  assert.equal(state.phase, 'paused');
  assert.ok(eligible, 'stopped Goal blocked the next eligible waiter');
  assert.equal(state.recovery?.incident, undefined);
});

void test('unverifiable inspection requires inspection redrive before disposition', async () => {
  const state: Snapshot = { ...base, recovery: { kind: 'InspectingTurn', generation: 1, parkGeneration: 0,
    inspection: { reason: 'GOAL_INVALID_INPUT', abandoned: false }, operation: { kind: 'inspect', anchor, turn, seal: true } } };
  await activate(state, name => name === 'inspectTurn' ? { kind: 'readback' } : undefined);
  assert.equal(state.recovery?.incident?.inspectRequired, true);
  assert.equal(state.recovery.afterRecording?.operation.kind, 'inspect');
});

void test('service cancellation records cleanup for an interrupted turn carried into the successor', async () => {
  const state: Snapshot = { ...base, recovery: { kind: 'Active', cancelIntent: true,
    turn, reasonOperation: reason, generation: 1, parkGeneration: 0 } };
  await activate(state, name => name === 'inspectTurn' ? { kind: 'unclaimed' } : undefined);
  assert.deepEqual(state.recovery?.cleanup, { anchor, turn });
});

void test('a lost control operation remains actionable when inspection finds a completed turn', async () => {
  const state: Snapshot = { ...base, recovery: { kind: 'Active', generation: 1, parkGeneration: 0, turn } };
  const { ApplicationFailure } = await import('@temporalio/common');
  let polls = 0;
  await activate(state, name => {
    if (name === 'poll' && polls++ === 0) throw ApplicationFailure.nonRetryable('fixture', 'GOAL_SCHEMA_MISMATCH');
    if (name === 'inspectTurn') return { kind: 'completed', sequence: 5 };
    return undefined;
  });
  assert.equal(state.recovery?.incident?.operation, 'poll');
  assert.equal(state.recovery.incident.reason, 'GOAL_SCHEMA_MISMATCH');
  assert.equal(polls, 1);
});

void test('completed reasoning stays fenced until its exact result is projected', async () => {
  const state: Snapshot = { ...base, recovery: { kind: 'InspectingTurn', generation: 1, parkGeneration: 0, turn,
    inspection: { reason: 'GOAL_INVALID_INPUT', abandoned: false }, operation: { kind: 'inspect', anchor, turn, seal: true } } };
  await activate(state, name => name === 'inspectTurn' ? { kind: 'completed', sequence: 5 } : undefined);
  assert.equal(state.recovery?.kind, 'CatchingUp');
  assert.equal(state.recovery.through, 5);
  assert.equal(state.recovery.incident, undefined);
});

void test('idle below a promised disposition sequence requires joint restore', async () => {
  const state: Snapshot = { ...base, recovery: { kind: 'CatchingUp', through: 5, generation: 2, parkGeneration: 0 } };
  let polls = 0;
  await activate(state, name => name === 'poll' && polls++ === 0 ? { kind: 'idle' } : undefined);
  assert.equal(state.recovery?.incident?.mode, 'restore');
  assert.equal(state.recovery.incident.reason, 'GOAL_RESTORE_DIVERGENCE');
});
