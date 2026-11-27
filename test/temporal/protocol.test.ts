import { recordedIncidentSnapshot } from './fixtures/recorded-incident.ts';
import { goalStartSchema } from '../../src/temporal/workflows/schema.ts';
import assert from 'node:assert/strict';
import { WorkflowClient } from '@temporalio/client';
import type { Client } from '@temporalio/client';
import { defaultPayloadConverter } from '@temporalio/common';
import { listParkedGoalWorkflows, workflowDispatchCheck } from '../../src/temporal/ingress.ts';
import { test } from 'node:test';
import { project, ensureEnvelope, workflowQueues } from '../../src/temporal/wire.ts';
import { allowsWorkflowDispatch, POLL_MS, RECOVERY_POLL_MS, reduce, shouldRollover } from '../../src/temporal/workflows/protocol.ts';
import type { Recovery, Snapshot, WaitRef } from '../../src/temporal/workflows/protocol.ts';
import { transitionRetry } from '../../src/temporal/workflows/retry.ts';
import { activityDefaults } from '../../src/temporal/workflows/timing.ts';
import { gogo, productB } from '../contracts/fixtures.ts';

const initial: Snapshot = {
  goal: 'a'.repeat(64), reasoningQueue: 'reasoning', lineage: null, cursor: { sequence: 0, token: null },
  phase: 'intake', wait: null, admission: false, reasoning: false, pausedFrom: null, fence: false, pending: null, wake: 0,
};
const wait: WaitRef = { kind: 'question', digest: 'b'.repeat(64), epoch: 4, deadlineMs: 1_900_000_000_000 };

void test('inventory 109: workflow rejects malformed starts and invalid continuations before SDK commands', async t => {
  const { goalWorkflow } = await import('../../src/temporal/workflows/goal.ts');
  const commands: string[] = [];
  const activator = { info: { runId: '50acd9c5-395e-46d0-b82d-f729ca9356eb' }, patchInternal: (marker: string) => {
    commands.push(marker);
    return false;
  } };
  Object.defineProperty(globalThis, '__TEMPORAL_ACTIVATOR__', { configurable: true, value: activator });
  const start = { goal: initial.goal, reasoningQueue: initial.reasoningQueue };
  const lineage = activator.info.runId;
  const ref = { goal: start.goal, lineage };
  const anchor = { ref, cursor: initial.cursor };
  const otherGoal = { ...anchor, ref: { ...ref, goal: 'b'.repeat(64) } };
  const otherLineage = { ...anchor, ref: { ...ref, lineage: 'd87530fc-b452-4f5c-8638-1f66990ce659' } };
  const progress = { generation: 1, parkGeneration: 0 };
  const budget = { failures: 1, warned: false, eligibleAt: 0, probeUsed: false };
  const turn = { trigger: initial.cursor, generation: 1, incidentId: lineage };
  const poll = { kind: 'poll', anchor } as const;
  const reason = 'GOAL_INVALID_INPUT';
  const retry = { ...progress, kind: 'Retrying', operation: poll, budget } as const;
  const withRecovery = (recovery: Recovery, snapshotLineage: string | null = lineage) =>
    ({ ...start, continuation: { ...initial, lineage: snapshotLineage, recovery } });
  try {
    for (const [name, input] of [
      ['start', { ...start, reasoningQueue: false }],
      ['snapshot', { ...start, continuation: { ...initial, fence: 'false' } }],
      ['goal binding', { ...start, continuation: { ...initial, goal: 'b'.repeat(64) } }],
      ['queue binding', { ...start, continuation: { ...initial, reasoningQueue: 'other-queue' } }],
      ['operation anchor goal', withRecovery({ ...retry, operation: { ...poll, anchor: otherGoal } })],
      ['operation anchor lineage', withRecovery({ ...retry, operation: { ...poll, anchor: otherLineage } })],
      ['operation anchor with null snapshot lineage', withRecovery(retry, null)],
      ['commit step ref', withRecovery({ ...retry, operation: { kind: 'commit', step: {
        ref: otherGoal.ref, before: initial.cursor, phase: 'intake', wait: null, admission: false,
        pending: { kind: 'event', sequence: 1, fingerprint: ref.goal, control: { kind: 'create' } },
      } } })],
      ['direct operation ref', withRecovery({ ...retry, operation: { kind: 'restoreCancellation', ref: otherLineage.ref } })],
      ['cleanup anchor', withRecovery({ ...retry, cleanup: { anchor: otherGoal, turn } })],
      ['inspection source', withRecovery({ ...retry, inspection: {
        reason, abandoned: false, source: { ...poll, anchor: otherLineage },
      } })],
      ['inspection retry', withRecovery({ ...retry, inspection: {
        reason, abandoned: false, retry: { operation: { ...poll, anchor: otherGoal }, budget },
      } })],
      ['reason operation', withRecovery({ ...retry, reasonOperation: { kind: 'reason', anchor: otherLineage, turn } })],
      ['after recording operation', withRecovery({ ...retry, afterRecording: {
        operation: { ...poll, anchor: otherGoal }, failure: { kind: 'permanent', reason },
      } })],
    ] as const) {
      await t.test(name, async () => {
        commands.length = 0;
        const error = await goalWorkflow(input).then(
          () => assert.fail('invalid start accepted'), (failure: unknown) => failure);
        assert.deepEqual(commands, [], 'invalid start reached workflow SDK commands');
        assert.equal((error as { type: string }).type, 'GOAL_INVALID_INPUT');
        assert.equal((error as { nonRetryable: boolean }).nonRetryable, true);
      });
    }
  } finally { Reflect.deleteProperty(globalThis, '__TEMPORAL_ACTIVATOR__'); }
});

void test('recorded incident cleanup continuation passes workflow start validation', () => {
  const continuation = recordedIncidentSnapshot('cleanup', 'operator');
  const { goal, reasoningQueue, recovery } = continuation;
  goalStartSchema.parse({ goal, reasoningQueue, continuation });
  assert.deepEqual(recovery.cleanup?.anchor.ref, { goal, lineage: continuation.lineage });
  assert.notEqual(continuation.lineage, recovery.incident.id);
});

void test('inventory 114: dispatch query denies an incomplete snapshot and accepts a legacy snapshot', async () => {
  const ref = { goal: initial.goal, lineage: '50acd9c5-395e-46d0-b82d-f729ca9356eb' };
  const partial = { ...ref, phase: 'executing' };
  let reply: unknown = partial;
  const queries: unknown[] = [];
  const connection = {
    withDeadline: (_deadline: number, work: () => Promise<unknown>) => work(),
    workflowService: { queryWorkflow: (request: unknown) => {
      queries.push(request);
      return Promise.resolve({ queryResult: { payloads: [defaultPayloadConverter.toPayload(reply)] } });
    } },
  } as unknown as Client['connection'];
  const check = workflowDispatchCheck({ connection, workflow: new WorkflowClient({ connection }) } as Client);
  assert.equal(await check(ref), false, 'partial reply permitted dispatch');
  reply = { ...initial, ...partial };
  assert.equal(await check(ref), true);
  assert.equal(queries.length, 2);
});

void test('inventory 115: parked visibility skips malformed rows before querying', async () => {
  const workflowId = 'goal-' + initial.goal;
  const calls: unknown[][] = [];
  const client = {
    connection: { withDeadline: (_deadline: number, work: () => Promise<unknown>) => work() },
    workflow: {
      list: () => [{ workflowId }, { workflowId, runId: 4 }, { workflowId, runId: 'bad-id' },
        { workflowId: '', runId: '50acd9c5-395e-46d0-b82d-f729ca9356eb' }],
      getHandle: (...ids: unknown[]) => {
        calls.push(ids);
        return { query: () => Promise.resolve(null) };
      },
    },
  } as unknown as Client;
  const entries = [];
  for await (const entry of listParkedGoalWorkflows(client, 'dev', gogo)) entries.push(entry);
  assert.deepEqual(calls, []);
  assert.deepEqual(entries, []);
});

void test('inventory 115: parked query projects only a valid snapshot', async () => {
  const row = { workflowId: 'goal-' + initial.goal, runId: '50acd9c5-395e-46d0-b82d-f729ca9356eb' };
  const block = { id: row.runId, reason: 'GOAL_INVALID_INPUT' } as const;
  const legacy = { ...initial, lineage: row.runId, fence: true, blocked: block };
  let reply: unknown = { ...legacy, blocked: { id: row.runId } };
  const client = {
    connection: { withDeadline: (_deadline: number, work: () => Promise<unknown>) => work() },
    workflow: { list: () => [row], getHandle: () => ({ query: () => Promise.resolve(reply) }) },
  } as unknown as Client;
  const list = async () => {
    const entries = [];
    for await (const entry of listParkedGoalWorkflows(client, 'dev', gogo)) entries.push(entry);
    return entries;
  };
  assert.deepEqual(await list(), [{ workflowId: row.workflowId, kind: 'unavailable' }]);
  reply = legacy;
  assert.deepEqual(await list(), [{ workflowId: row.workflowId, kind: 'parked', block }]);
  const ref = { goal: initial.goal, lineage: row.runId };
  const recovery = { kind: 'Parked', generation: 1, parkGeneration: 1, action: 'redrive',
    operation: { kind: 'poll', anchor: { ref, cursor: initial.cursor } },
    failure: { kind: 'permanent', reason: block.reason },
  } as const;
  reply = { ...initial, ...ref, recovery };
  assert.deepEqual(await list(), [{ workflowId: row.workflowId, kind: 'unavailable' }]);
  const incident = { ...block, generation: 1, mode: 'hard', operation: 'poll', hold: true, notice: null };
  reply = { ...initial, ...ref, recovery: { ...recovery, incident } };
  assert.deepEqual(await list(), [{ workflowId: row.workflowId, kind: 'parked', block, incident, stage: 'Parked',
    operation: 'poll', parkGeneration: 1, pendingSequence: null, lastFailure: recovery.failure, permittedAction: 'redrive',
    cancellationPending: false, priorIncident: null }]);
});

void test('production workflow timing and retry budgets retain their original defaults', () => {
  assert.deepEqual(activityDefaults, {
    control: {
      startToCloseTimeout: '10 seconds', scheduleToCloseTimeout: '45 seconds',
      retry: { maximumAttempts: 3, initialInterval: '1 second', maximumInterval: '5 seconds' },
    },
    reasoning: {
      heartbeatTimeout: '5 seconds', startToCloseTimeout: '2 minutes', scheduleToCloseTimeout: '3 minutes',
      retry: { maximumAttempts: 3, initialInterval: '2 seconds', maximumInterval: '10 seconds' },
    },
    cleanup: {
      startToCloseTimeout: '10 seconds', scheduleToCloseTimeout: '20 seconds', retry: { maximumAttempts: 3 },
    },
  });
  assert.deepEqual(transitionRetry, { attempts: 4, warnAt: 2, initialDelayMs: 1_000, maxDelayMs: 4_000 });
  assert.equal(POLL_MS, 15_000);
  assert.equal(RECOVERY_POLL_MS, 30_000);
  assert.equal(shouldRollover(4_799, 3_749_999), false);
  assert.equal(shouldRollover(4_800, 0), true);
  assert.equal(shouldRollover(0, 3_750_000), true);
});

void test('phase order preserves stop, cancel, verification and approval invariants', () => {
  const started = reduce(initial, { kind: 'start_reasoning' });
  const pending = reduce(started, { kind: 'reasoned', wait });
  const stopped = reduce(pending, { kind: 'stop' });
  assert.equal(stopped.phase, 'paused');
  assert.deepEqual(stopped.wait, wait);
  const replanned = reduce(stopped, { kind: 'material_replan' });
  assert.equal(replanned.wait, null);
  assert.equal(reduce(replanned, { kind: 'resume' }).phase, 'replanning');
  assert.equal(reduce(stopped, { kind: 'admitted' }), stopped);
  const resumed = reduce(stopped, { kind: 'resume' });
  assert.equal(resumed.phase, 'waiting_input');
  assert.equal(reduce(resumed, { kind: 'answer', digest: wait.digest, epoch: wait.epoch - 1 }), resumed);
  assert.equal(reduce(resumed, { kind: 'answer', digest: wait.digest, epoch: wait.epoch }).phase, 'reasoning');
  assert.equal(reduce(resumed, { kind: 'expire', digest: wait.digest, epoch: wait.epoch }).phase, 'paused');
  const cancelling = reduce(resumed, { kind: 'cancel' });
  assert.equal(cancelling.wait, null);
  assert.equal(reduce(cancelling, { kind: 'resume' }), cancelling);
  const cancelled = reduce(cancelling, { kind: 'finish_cancel' });
  assert.equal(cancelled.phase, 'cancelled');
  assert.equal(reduce(cancelled, { kind: 'start_reasoning' }), cancelled);
  const plan = reduce(initial, { kind: 'plan' });
  const approved = reduce(plan, { kind: 'approve' });
  const running = reduce(approved, { kind: 'admitted' });
  assert.equal(running.phase, 'executing');
  assert.equal(reduce(running, { kind: 'material_replan' }).admission, false);
  assert.equal(reduce(running, { kind: 'complete' }), running);
  assert.equal(reduce(reduce(running, { kind: 'verify' }), { kind: 'complete' }).phase, 'completed');
});

void test('R48-07 final start requires the matching live phase and an open dispatch path', () => {
  const ref = { goal: initial.goal, lineage: 'run-1' };
  const active: Snapshot = { ...initial, ...ref, phase: 'reasoning', reasoning: true };
  assert.equal(allowsWorkflowDispatch(active, ref, 'reasoning'), true);
  assert.equal(allowsWorkflowDispatch(active, ref, 'executing'), false);
  assert.equal(allowsWorkflowDispatch({ ...active, phase: 'executing' }, ref), true);
  for (const state of [null, { ...active, lineage: 'old' }, { ...active, fence: true },
    { ...active, reasoning: false }, { ...active, reconciliationPending: true },
    { ...active, recoveryThrough: 3 }, { ...active, admission: true }]) {
    assert.equal(allowsWorkflowDispatch(state, ref, 'reasoning'), false);
  }
});

void test('scope-derived queue isolation and envelope and history caps', () => {
  const queues = workflowQueues('fixture', gogo);
  assert.notEqual(queues.control, queues.reasoning);
  assert.notEqual(queues.control, workflowQueues('fixture', productB).control);
  assert.notEqual(queues.control, workflowQueues('other-env', gogo).control);
  assert.throws(() => ensureEnvelope('é'.repeat(2500)), /workflow_envelope_too_large/);
  assert.equal(shouldRollover(4_800, 1), true);
  assert.equal(shouldRollover(10, 3_750_000), true);
  assert.equal(shouldRollover(4_799, 3_749_999), false);
});

void test('workflow projections discard even ID-shaped payload data', () => {
  const secret = 'Opaque-looking-Company-canary';
  const reference = { evidenceId: secret, digest: 'a'.repeat(64), revision: 1 };
  const event = {
    version: 1, kind: 'goal_phase', path: { scope: gogo, goalId: secret }, sequence: 1, scopeEpoch: 1, eventId: secret,
    commandId: secret, reference, correlationId: secret, occurredAt: '2026-01-01T00:00:00Z',
  } as const;
  const start = project(event, { kind: 'start_reasoning', question: secret });
  assert.deepEqual(start.control, { kind: 'start_reasoning' });
  assert.ok(!JSON.stringify(start).includes(secret));
  const projected = project(event, { kind: 'reasoned', checkpoint: reference, wait: {
    kind: 'question', reference, epoch: 1, deadline: '2026-01-02T00:00:00Z',
  } });
  assert.ok(!JSON.stringify(projected).includes(secret));
  assert.equal(projected.control.kind, 'reasoned');
});

void test('V2-011 an exact plan question pauses admission and rejection returns it to replanning', () => {
  const pending = reduce(initial, { kind: 'plan', wait });
  assert.equal(pending.phase, 'waiting_input');
  assert.deepEqual(pending.wait, wait);
  assert.equal(reduce(pending, { kind: 'approve' }).admission, false);
  const replanning = reduce(pending, { kind: 'reject' });
  assert.equal(replanning.phase, 'replanning');
  assert.equal(replanning.wait, null);
  assert.equal(reduce(replanning, { kind: 'material_replan', wait }).phase, 'waiting_input');
});

void test('G2-04 an approved wait resumed after stop orders reauthorization after accepting the answer', () => {
  const answer = { kind: 'answer', digest: wait.digest, epoch: wait.epoch } as const;
  for (const kind of ['question', 'handoff'] as const) {
    const waiting: Snapshot = { ...initial, phase: 'waiting_input', approvedReasoning: true, wait: { ...wait, kind } };
    const resumed = reduce(reduce(waiting, { kind: 'stop' }), { kind: 'resume' });
    assert.deepEqual(resumed.wait, waiting.wait);
    const answered = reduce(resumed, answer);
    assert.equal(answered.phase, 'executing');
    assert.equal(answered.wait, null);
    assert.equal(answered.reasoning, true);
    assert.equal(answered.admission, true);
    assert.equal(reduce(answered, { kind: 'admitted' }).admission, false);
  }
});

void test('G2-13 and V2-R01 markerless replay refuses to register handlers or resume the Goal', async () => {
  const { goalWorkflow } = await import('../../src/temporal/workflows/goal.ts');
  const handlers = new Map<string, unknown>();
  let missing = '';
  const activator = { info: { runId: 'legacy' }, queryHandlers: handlers, signalHandlers: handlers,
    patchInternal: (marker: string) => marker !== missing,
    dispatchBufferedSignals() { throw new Error('markerless workflow installed its wake handler'); } };
  Object.defineProperty(globalThis, '__TEMPORAL_ACTIVATOR__', { configurable: true, value: activator });
  try {
    for (const [marker, reason] of [
      ['v2-reasoning-trigger', /unsupported_reasoning_history/],
      ['v2-workflow-retry-budget', /unsupported_workflow_retry_history/],
    ] as const) {
      missing = marker;
      for (const continuation of [
        { ...initial, phase: 'waiting_input', approvedReasoning: true, wait },
        { ...initial, phase: 'executing', reasoning: true, cursor: { sequence: 5, token: 'e'.repeat(64) } },
      ] satisfies Snapshot[]) {
        await assert.rejects(goalWorkflow({ goal: initial.goal, reasoningQueue: initial.reasoningQueue, continuation }), reason);
      }
    }
    assert.equal(handlers.size, 0);
  } finally { Reflect.deleteProperty(globalThis, '__TEMPORAL_ACTIVATOR__'); }
});

void test('ApprovedReasoningStartRejectsStaleTriggerAndGeneration', async t => {
  const ref = { goal: 'a'.repeat(64), lineage: '50acd9c5-395e-46d0-b82d-f729ca9356eb' };
  const trigger = { sequence: 3, token: 'b'.repeat(64) };
  const turn = { trigger, generation: 4, incidentId: '7cedc769-ada3-4dbf-b669-405c456a2667' };
  const state = { ...ref, reasoningQueue: 'reasoning', cursor: trigger, phase: 'executing' as const, wait: null,
    admission: false, fence: false, pending: null, wake: 3, pausedFrom: null, reasoning: true, approvedReasoning: true,
    reasoningTrigger: trigger, recovery: { kind: 'Active' as const, generation: 4, parkGeneration: 0, turn } };
  const check: (snapshot: Snapshot, goal: typeof ref, phase: 'approved_reasoning', proof: typeof turn) => boolean = allowsWorkflowDispatch;
  assert.equal(check(state, ref, 'approved_reasoning', turn), true);
  await t.test('ordinary execution cannot consume a reasoning proof', () => {
    assert.equal(allowsWorkflowDispatch(state, ref, 'executing', turn), false);
  });
  await t.test('stale trigger', () => {
    assert.equal(check(state, ref, 'approved_reasoning', { ...turn, trigger: { ...trigger, sequence: 2 } }), false);
  });
  await t.test('projected trigger differs from retained turn', () => {
    assert.equal(check({ ...state, reasoningTrigger: { ...trigger, sequence: 5 } }, ref, 'approved_reasoning', turn), false);
  });
  await t.test('stale generation', () => {
    assert.equal(check(state, ref, 'approved_reasoning', { ...turn, generation: 3 }), false);
  });
});
