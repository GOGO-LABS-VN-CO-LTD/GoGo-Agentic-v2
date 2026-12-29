import assert from 'node:assert/strict';
import { historyFromJSON } from '@temporalio/common/proto-utils';
import { test } from 'node:test';
import { readFile } from 'node:fs/promises';
import { defaultPayloadConverter } from '@temporalio/common';
import { WORKFLOW_TYPE } from '../../src/temporal/workflows/protocol.ts';
import type { Snapshot } from '../../src/temporal/workflows/protocol.ts';

void test('offline Temporal replay accepts a legacy continue-as-new snapshot', async () => {
  const [{ Worker }, { workflowsPath }] = await Promise.all([
    import('@temporalio/worker'), import('../../src/temporal/worker.ts'),
  ]);
  // A continued run carries finish_cancel before the Recovery driver was introduced.
  const goal = 'a'.repeat(64);
  const lineage = '50acd9c5-395e-46d0-b82d-f729ca9356eb';
  const previousRun = '24dea6c4-0c1c-4d1e-8fba-6a59fc784797';
  const currentRun = '7cedc769-ada3-4dbf-b669-405c456a2667';
  const taskQueue = { name: 'legacy-replay' };
  const continuation: Snapshot = { goal, lineage, reasoningQueue: taskQueue.name, phase: 'cancelling',
    cursor: { sequence: 4, token: goal }, wait: null, pausedFrom: null, admission: false, reasoning: false,
    fence: false, wake: 5, pending: { kind: 'event', sequence: 5, fingerprint: goal, control: { kind: 'finish_cancel' } } };
  const payloads = (value: unknown) => {
    const payload = defaultPayloadConverter.toPayload(value);
    return { payloads: [{ metadata: { encoding: Buffer.from(payload.metadata!.encoding!).toString('base64') },
      data: Buffer.from(payload.data ?? []).toString('base64') }] };
  };
  const markPatch = (id: string) => ({ markerRecordedEventAttributes: {
    markerName: 'core_patch', workflowTaskCompletedEventId: '4', details: { 'patch-data': payloads({ id, deprecated: false }) },
  } });
  const events = [
    { workflowExecutionStartedEventAttributes: { workflowType: { name: WORKFLOW_TYPE }, taskQueue, continuedExecutionRunId: previousRun,
      originalExecutionRunId: currentRun, firstExecutionRunId: lineage, workflowTaskTimeout: '10s',
      input: payloads({ goal, reasoningQueue: taskQueue.name, continuation }) } },
    { workflowTaskScheduledEventAttributes: { taskQueue, startToCloseTimeout: '10s' } },
    { workflowTaskStartedEventAttributes: { scheduledEventId: '2' } },
    { workflowTaskCompletedEventAttributes: { scheduledEventId: '2', startedEventId: '3' } },
    markPatch('v2-goal-history-limits'),
    markPatch('v2-reasoning-trigger'),
    markPatch('v2-workflow-retry-budget'),
    { activityTaskScheduledEventAttributes: { activityId: '1', activityType: { name: 'commit' }, taskQueue,
      workflowTaskCompletedEventId: '4', startToCloseTimeout: '10s', scheduleToCloseTimeout: '45s' } },
    { activityTaskStartedEventAttributes: { scheduledEventId: '8', attempt: 1 } },
    { activityTaskCompletedEventAttributes: { scheduledEventId: '8', startedEventId: '9',
      result: payloads({ kind: 'ok', cursor: { sequence: 5, token: goal } }) } },
    { workflowTaskScheduledEventAttributes: { taskQueue, startToCloseTimeout: '10s' } },
    { workflowTaskStartedEventAttributes: { scheduledEventId: '11' } },
    { workflowTaskCompletedEventAttributes: { scheduledEventId: '11', startedEventId: '12' } },
    { workflowExecutionCompletedEventAttributes: { workflowTaskCompletedEventId: '13' } },
  ].map((attributes, index) => {
    const field = Object.keys(attributes)[0]!;
    const eventType = field.replace(/EventAttributes$/, '').replace(/[A-Z]/g, letter => '_' + letter.toUpperCase()).toUpperCase();
    return { eventId: String(index + 1), eventTime: '2026-11-20T00:00:00Z', eventType: 'EVENT_TYPE_' + eventType, ...attributes };
  });
  await Worker.runReplayHistory({ workflowsPath }, { events }, taskQueue.name);
});

void test('offline Temporal replay preserves pre-validation Goal commands', async t => {
  const [{ Worker, bundleWorkflowCode, DefaultLogger }, { workflowsPath }] = await Promise.all([
    import('@temporalio/worker'), import('../../src/temporal/worker.ts'),
  ]);
  const workflowBundle = await bundleWorkflowCode({ workflowsPath, logger: new DefaultLogger('ERROR') });
  // Old worker 1cebf91, CI run 46040710823, job 140647673233.
  for (const name of ['legacy-restore-retry', 'legacy-commit-reply', 'recovery-commit-reply']) {
    await t.test(name, async () => {
      const history = historyFromJSON(JSON.parse(await readFile(new URL(`./fixtures/${name}.json`, import.meta.url), 'utf8')));
      const { events } = history;
      assert.ok(events);
      const markers = events.flatMap(({ markerRecordedEventAttributes: marker }) => marker?.markerName === 'core_patch'
        ? [defaultPayloadConverter.fromPayload<{ id: string }>(marker.details!['patch-data']!.payloads![0]!).id] : []);
      const expectedMarkers = ['v2-goal-history-limits', 'v2-reasoning-trigger', 'v2-workflow-retry-budget'];
      if (name === 'legacy-restore-retry') {
        expectedMarkers.push('v2-restore-cancellation-via-activity');
        const sequence = events.flatMap(event => {
          if (event.activityTaskScheduledEventAttributes) return [event.activityTaskScheduledEventAttributes.activityType!.name];
          if (event.activityTaskFailedEventAttributes) return ['failed'];
          const signal = event.workflowExecutionSignaledEventAttributes;
          if (!signal) return [];
          assert.equal(signal.input?.payloads?.length ?? 0, 0);
          return [signal.signalName];
        });
        assert.deepEqual(sequence, ['restoreCancellation', 'failed', 'goalRetryFence', 'restoreCancellation']);
        assert.equal(events.at(-1)?.activityTaskScheduledEventAttributes?.activityType?.name, 'restoreCancellation');
      } else {
        if (name === 'recovery-commit-reply') expectedMarkers.push('v2-goal-recovery-driver');
        const schedules = events.flatMap(event => event.activityTaskScheduledEventAttributes ?? []);
        assert.deepEqual(schedules.map(activity => activity.activityType?.name), ['commit']);
        const step = defaultPayloadConverter.fromPayload<{ before: { sequence: number }, pending: { sequence: number } }>(
          schedules[0]!.input!.payloads![0]!);
        assert.equal(step.before.sequence, 4);
        assert.equal(step.pending.sequence, 5);
        const reply = events.find(event => event.activityTaskCompletedEventAttributes)?.activityTaskCompletedEventAttributes;
        assert.deepEqual(defaultPayloadConverter.fromPayload(reply!.result!.payloads![0]!), { kind: 'ok', cursor: step.before, legacy: true });
        assert.ok(events.at(-1)?.workflowExecutionCompletedEventAttributes);
      }
      assert.deepEqual(markers, expectedMarkers);
      await Worker.runReplayHistory({ workflowBundle }, history, name);
    });
  }
});

// I6c-3 step 3 (#574): the claimed planning schedule is gated twice, by the Goal's pinned `planning: 'claimed'` and by
// `patched('telegram-claimed-planning-v1')`. A Goal at intake after its create (cursor 1) polls idle, then: a history
// without the flag, and a claimed history recorded before the patch (no marker), wait on the timer and never schedule the
// claimed step; a claimed history with the marker schedules `claimedPlanningStep`. Each history replays only against the
// command it recorded.
void test('offline Temporal replay keeps pre-patch Goals off the claimed planning schedule', async t => {
  const [{ Worker, bundleWorkflowCode, DefaultLogger }, { workflowsPath }] = await Promise.all([
    import('@temporalio/worker'), import('../../src/temporal/worker.ts'),
  ]);
  const workflowBundle = await bundleWorkflowCode({ workflowsPath, logger: new DefaultLogger('ERROR') });
  const goal = 'a'.repeat(64);
  const lineage = '50acd9c5-395e-46d0-b82d-f729ca9356eb';
  const taskQueue = { name: 'claimed-replay' };
  const payloads = (value: unknown) => {
    const payload = defaultPayloadConverter.toPayload(value);
    return { payloads: [{ metadata: { encoding: Buffer.from(payload.metadata!.encoding!).toString('base64') },
      data: Buffer.from(payload.data ?? []).toString('base64') }] };
  };
  const base = ['v2-goal-history-limits', 'v2-reasoning-trigger', 'v2-workflow-retry-budget', 'v2-goal-recovery-driver'];
  const history = (planning: boolean, patches: string[], next: 'timer' | 'claimedPlanningStep') => {
    const continuation: Snapshot = { goal, lineage, reasoningQueue: taskQueue.name, phase: 'intake', cursor: { sequence: 1, token: 'c'.repeat(64) },
      wait: null, pausedFrom: null, admission: false, reasoning: false, fence: false, wake: 1, pending: null, ...(planning ? { planning: 'claimed' } : {}) };
    const markers = patches.map(id => ({ markerRecordedEventAttributes: { markerName: 'core_patch', workflowTaskCompletedEventId: '4',
      details: { 'patch-data': payloads({ id, deprecated: false }) } } }));
    const poll = 5 + markers.length;
    const task = poll + 3;
    const attributes: Record<string, unknown>[] = [
      { workflowExecutionStartedEventAttributes: { workflowType: { name: WORKFLOW_TYPE }, taskQueue, originalExecutionRunId: lineage,
        firstExecutionRunId: lineage, workflowTaskTimeout: '10s', input: payloads({ goal, reasoningQueue: taskQueue.name, continuation }) } },
      { workflowTaskScheduledEventAttributes: { taskQueue, startToCloseTimeout: '10s' } },
      { workflowTaskStartedEventAttributes: { scheduledEventId: '2' } },
      { workflowTaskCompletedEventAttributes: { scheduledEventId: '2', startedEventId: '3' } },
      ...markers,
      { activityTaskScheduledEventAttributes: { activityId: '1', activityType: { name: 'poll' }, taskQueue, workflowTaskCompletedEventId: '4',
        startToCloseTimeout: '10s' } },
      { activityTaskStartedEventAttributes: { scheduledEventId: String(poll), attempt: 1 } },
      { activityTaskCompletedEventAttributes: { scheduledEventId: String(poll), startedEventId: String(poll + 1), result: payloads({ kind: 'idle' }) } },
      { workflowTaskScheduledEventAttributes: { taskQueue, startToCloseTimeout: '10s' } },
      { workflowTaskStartedEventAttributes: { scheduledEventId: String(task) } },
      { workflowTaskCompletedEventAttributes: { scheduledEventId: String(task), startedEventId: String(task + 1) } },
      next === 'timer'
        ? { timerStartedEventAttributes: { timerId: '1', startToFireTimeout: '1s', workflowTaskCompletedEventId: String(task + 2) } }
        : { activityTaskScheduledEventAttributes: { activityId: '2', activityType: { name: next }, taskQueue,
          workflowTaskCompletedEventId: String(task + 2), startToCloseTimeout: '10s' } },
    ];
    return { events: attributes.map((entry, index) => {
      const field = Object.keys(entry)[0]!;
      const eventType = field.replace(/EventAttributes$/, '').replace(/[A-Z]/g, letter => '_' + letter.toUpperCase()).toUpperCase();
      return { eventId: String(index + 1), eventTime: '2026-12-28T00:00:00Z', eventType: 'EVENT_TYPE_' + eventType, ...entry };
    }) };
  };
  const cases = [
    { name: 'unflagged Goal', planning: false, patches: base, recorded: 'timer', other: 'claimedPlanningStep' },
    { name: 'claimed Goal before the patch', planning: true, patches: base, recorded: 'timer', other: 'claimedPlanningStep' },
    { name: 'claimed Goal with the patch', planning: true, patches: [...base, 'telegram-claimed-planning-v1'], recorded: 'claimedPlanningStep',
      other: 'timer' },
  ] as const;
  for (const { name, planning, patches, recorded, other } of cases) {
    await t.test(name, async () => {
      await Worker.runReplayHistory({ workflowBundle }, history(planning, [...patches], recorded), name);
      await assert.rejects(Worker.runReplayHistory({ workflowBundle }, history(planning, [...patches], other), name),
        (error: Error) => error.name === 'DeterminismViolationError', `${name} replayed against ${other}`);
    });
  }
});

// I6c-3 step 3 (#574): a fresh Goal started by the production ingress with `planning: 'claimed'` pins the flag in its
// snapshot, records the patch marker, projects and commits its create (cursor 1), then schedules the claimed step; the
// same history without the claimed step does not replay.
void test('offline Temporal replay schedules the claimed step for a fresh claimed Goal after its create', async () => {
  const [{ Worker, bundleWorkflowCode, DefaultLogger }, { workflowsPath }] = await Promise.all([
    import('@temporalio/worker'), import('../../src/temporal/worker.ts'),
  ]);
  const workflowBundle = await bundleWorkflowCode({ workflowsPath, logger: new DefaultLogger('ERROR') });
  const goal = 'a'.repeat(64);
  const lineage = '50acd9c5-395e-46d0-b82d-f729ca9356eb';
  const taskQueue = { name: 'claimed-fresh-replay' };
  const token = '1'.padStart(64, '0');
  const payloads = (value: unknown) => {
    const payload = defaultPayloadConverter.toPayload(value);
    return { payloads: [{ metadata: { encoding: Buffer.from(payload.metadata!.encoding!).toString('base64') },
      data: Buffer.from(payload.data ?? []).toString('base64') }] };
  };
  const history = (next: 'claimedPlanningStep' | 'timer') => {
    const entries: Record<string, unknown>[] = [{ workflowExecutionStartedEventAttributes: { workflowType: { name: WORKFLOW_TYPE }, taskQueue,
      originalExecutionRunId: lineage, firstExecutionRunId: lineage, workflowTaskTimeout: '10s',
      input: payloads({ goal, reasoningQueue: taskQueue.name, planning: 'claimed' }) } }];
    let completed = 0;
    let scheduled = 0;
    let activityId = 0;
    const task = () => {
      entries.push({ workflowTaskScheduledEventAttributes: { taskQueue, startToCloseTimeout: '10s' } });
      const at = entries.length;
      entries.push({ workflowTaskStartedEventAttributes: { scheduledEventId: String(at) } });
      entries.push({ workflowTaskCompletedEventAttributes: { scheduledEventId: String(at), startedEventId: String(at + 1) } });
      completed = entries.length;
    };
    const activity = (name: string, result?: unknown) => {
      entries.push({ activityTaskScheduledEventAttributes: { activityId: String(++activityId), activityType: { name }, taskQueue,
        workflowTaskCompletedEventId: String(completed), startToCloseTimeout: '10s' } });
      scheduled = entries.length;
      if (result === undefined) return;
      entries.push({ activityTaskStartedEventAttributes: { scheduledEventId: String(scheduled), attempt: 1 } });
      entries.push({ activityTaskCompletedEventAttributes: { scheduledEventId: String(scheduled), startedEventId: String(scheduled + 1),
        result: payloads(result) } });
      task();
    };
    task();
    for (const id of ['v2-goal-history-limits', 'v2-reasoning-trigger', 'v2-workflow-retry-budget', 'v2-goal-recovery-driver',
      'telegram-claimed-planning-v1']) {
      entries.push({ markerRecordedEventAttributes: { markerName: 'core_patch', workflowTaskCompletedEventId: String(completed),
        details: { 'patch-data': payloads({ id, deprecated: false }) } } });
    }
    activity('poll', { kind: 'event', sequence: 1, fingerprint: token, control: { kind: 'create' } });
    activity('commit', { kind: 'ok', cursor: { sequence: 1, token } });
    activity('poll', { kind: 'idle' });
    if (next === 'timer') entries.push({ timerStartedEventAttributes: { timerId: '1', startToFireTimeout: '1s', workflowTaskCompletedEventId: String(completed) } });
    else activity(next);
    return { events: entries.map((entry, index) => {
      const field = Object.keys(entry)[0]!;
      const eventType = field.replace(/EventAttributes$/, '').replace(/[A-Z]/g, letter => '_' + letter.toUpperCase()).toUpperCase();
      return { eventId: String(index + 1), eventTime: '2026-12-28T00:00:00Z', eventType: 'EVENT_TYPE_' + eventType, ...entry };
    }) };
  };
  await Worker.runReplayHistory({ workflowBundle }, history('claimedPlanningStep'), 'claimed-fresh');
  await assert.rejects(Worker.runReplayHistory({ workflowBundle }, history('timer'), 'claimed-fresh'),
    (error: Error) => error.name === 'DeterminismViolationError');
});

// I6d 5b-2A (tgp1b-i6d5b2a-qab.md Q-B): a claimed Goal never schedules ordinary reasoning under
// `telegram-claimed-ordinary-refused-v1`. Each history is a continued run (the continue-as-new snapshot carries the pinned
// `planning: 'claimed'`, so the flag survives the rollover) whose Goal holds an ordinary reasoning trigger and polls idle.
// Both ordinary triggers are covered on the Recovery driver: a new turn (the scheduling branch) and a turn already
// recorded in the snapshot (the shared dispatch a retry or redrive reaches). Without the marker (an ordinary Goal, or a
// claimed Goal recorded before it) both schedule `runRecoveryTurn` and replay unchanged; with it the workflow records the
// hard fence (`holdRecovery`, then `recordRecovery`) and never schedules an ordinary activity. Legacy driver (no
// recovery-driver marker): before the marker it schedules `reason`; with it, it writes the block (`block`) and then checks
// for resume (`resumeBlocked`), never `cancelWaiter`. Each history replays only against the commands it recorded.
void test('offline Temporal replay fences ordinary reasoning off claimed Goals under the 5b-2A marker', async t => {
  const [{ Worker, bundleWorkflowCode, DefaultLogger }, { workflowsPath }] = await Promise.all([
    import('@temporalio/worker'), import('../../src/temporal/worker.ts'),
  ]);
  const workflowBundle = await bundleWorkflowCode({ workflowsPath, logger: new DefaultLogger('ERROR') });
  const goal = 'a'.repeat(64);
  const lineage = '50acd9c5-395e-46d0-b82d-f729ca9356eb';
  const taskQueue = { name: 'claimed-ordinary-replay' };
  const token = 'c'.repeat(64);
  const payloads = (value: unknown) => {
    const payload = defaultPayloadConverter.toPayload(value);
    return { payloads: [{ metadata: { encoding: Buffer.from(payload.metadata!.encoding!).toString('base64') },
      data: Buffer.from(payload.data ?? []).toString('base64') }] };
  };
  type Step = Readonly<{ name: string; result?: unknown; marker?: string }>;
  const recoveryDriver = ['v2-goal-history-limits', 'v2-reasoning-trigger', 'v2-workflow-retry-budget', 'v2-goal-recovery-driver'];
  const legacyDriver = ['v2-goal-history-limits', 'v2-reasoning-trigger', 'v2-workflow-retry-budget'];
  const recordedTurn = { trigger: { sequence: 1, token }, generation: 1, incidentId: '6f1d3f0e-8a4b-4c1e-9d2a-3b5c7e9f1a2b' };
  const history = (input: { planning: boolean; recovery: boolean; turn: boolean; patches: readonly string[]; fence: boolean;
    steps: readonly Step[]; trigger?: 'start_reasoning' | 'start_approved_reasoning'; allocationPatch?: boolean }) => {
    const continuation: Snapshot = { goal, lineage, reasoningQueue: taskQueue.name, phase: 'reasoning', cursor: { sequence: 1, token },
      wait: null, pausedFrom: null, admission: false, reasoning: true, reasoningTrigger: { sequence: 1, token }, fence: false, wake: 1,
      pending: null, ...(input.recovery ? { recovery: { kind: 'Active', generation: input.turn ? 1 : 0, parkGeneration: 0,
        ...(input.turn ? { turn: recordedTurn } : {}) } } : {}),
      ...(input.planning ? { planning: 'claimed' } : {}) };
    if (input.trigger) {
      continuation.phase = input.trigger === 'start_reasoning' ? 'intake' : 'executing';
      continuation.reasoning = false;
      continuation.reasoningTrigger = null;
    }
    const entries: Record<string, unknown>[] = [{ workflowExecutionStartedEventAttributes: { workflowType: { name: WORKFLOW_TYPE }, taskQueue,
      originalExecutionRunId: lineage, firstExecutionRunId: lineage, workflowTaskTimeout: '10s',
      input: payloads({ goal, reasoningQueue: taskQueue.name, continuation }) } }];
    let completed = 0;
    let activityId = 0;
    const task = () => {
      entries.push({ workflowTaskScheduledEventAttributes: { taskQueue, startToCloseTimeout: '10s' } });
      const at = entries.length;
      entries.push({ workflowTaskStartedEventAttributes: { scheduledEventId: String(at) } });
      entries.push({ workflowTaskCompletedEventAttributes: { scheduledEventId: String(at), startedEventId: String(at + 1) } });
      completed = entries.length;
    };
    const marker = (id: string) => entries.push({ markerRecordedEventAttributes: { markerName: 'core_patch',
      workflowTaskCompletedEventId: String(completed), details: { 'patch-data': payloads({ id, deprecated: false }) } } });
    const activity = ({ name, result, marker: recorded }: Step) => {
      if (recorded) marker(recorded);
      entries.push({ activityTaskScheduledEventAttributes: { activityId: String(++activityId), activityType: { name }, taskQueue,
        workflowTaskCompletedEventId: String(completed), startToCloseTimeout: '10s' } });
      const scheduled = entries.length;
      if (result === undefined) return;
      entries.push({ activityTaskStartedEventAttributes: { scheduledEventId: String(scheduled), attempt: 1 } });
      entries.push({ activityTaskCompletedEventAttributes: { scheduledEventId: String(scheduled), startedEventId: String(scheduled + 1),
        result: payloads(result) } });
      task();
    };
    task();
    for (const id of input.patches) marker(id);
    if (input.trigger) {
      activity({ name: 'poll', result: { kind: 'event', sequence: 2, fingerprint: token, control: { kind: input.trigger } } });
      activity({ name: 'commit', result: { kind: 'ok', cursor: { sequence: 2, token } } });
      if (input.allocationPatch) marker('telegram-claimed-turn-allocation-v2');
      else activity({ name: 'poll', result: { kind: 'idle' } });
    } else activity({ name: 'poll', result: { kind: 'idle' } });
    if (input.fence) marker('telegram-claimed-ordinary-refused-v1');
    for (const step of input.steps) activity(step);
    return { events: entries.map((entry, index) => {
      const field = Object.keys(entry)[0]!;
      const eventType = field.replace(/EventAttributes$/, '').replace(/[A-Z]/g, letter => '_' + letter.toUpperCase()).toUpperCase();
      return { eventId: String(index + 1), eventTime: '2026-12-28T00:00:00Z', eventType: 'EVENT_TYPE_' + eventType, ...entry };
    }) };
  };
  const claimed = [...recoveryDriver, 'telegram-claimed-planning-v1'];
  const turn = [{ name: 'runRecoveryTurn' }];
  const held = [{ name: 'holdRecovery', result: 'held' }, { name: 'recordRecovery' }];
  for (const trigger of ['start_reasoning', 'start_approved_reasoning'] as const) {
    await t.test(`claimed commit of ${trigger} before and after the allocation patch`, async () => {
      const input = { planning: true, recovery: true, turn: false, patches: claimed, fence: true, trigger };
      await Worker.runReplayHistory({ workflowBundle }, history({ ...input, steps: held }), trigger);
      await Worker.runReplayHistory({ workflowBundle }, history({ ...input, allocationPatch: true, steps: held }), trigger);
      await assert.rejects(Worker.runReplayHistory({ workflowBundle },
        history({ ...input, allocationPatch: true, steps: [{ name: 'poll' }] }), trigger),
      (error: Error) => error.name === 'DeterminismViolationError');
    });
  }
  const heldThenTurn = [{ name: 'holdRecovery', result: 'held' }, { name: 'runRecoveryTurn' }];
  const blocked = [{ name: 'block', result: 'recorded' }, { name: 'resumeBlocked' }];
  // Without the 5b-2A waiter guard, a new execution records `v2-reasoning-waiter-cleanup` and schedules `cancelWaiter`.
  const blockedThenWaiter = [{ name: 'block', result: 'recorded' }, { name: 'cancelWaiter', marker: 'v2-reasoning-waiter-cleanup' }];
  const cases: { name: string; planning: boolean; recovery: boolean; turn: boolean; patches: readonly string[]; fence: boolean;
    recorded: readonly Step[]; others: readonly (readonly Step[])[] }[] = [
    { name: 'recovery driver, new turn, ordinary Goal', planning: false, recovery: true, turn: false, patches: recoveryDriver, fence: false,
      recorded: turn, others: [held] },
    { name: 'recovery driver, new turn, claimed Goal before the marker', planning: true, recovery: true, turn: false, patches: claimed,
      fence: false, recorded: turn, others: [held] },
    { name: 'recovery driver, new turn, claimed Goal with the marker', planning: true, recovery: true, turn: false, patches: claimed,
      fence: true, recorded: held, others: [turn, heldThenTurn] },
    { name: 'recovery driver, recorded turn, claimed Goal before the marker', planning: true, recovery: true, turn: true, patches: claimed,
      fence: false, recorded: turn, others: [held] },
    { name: 'recovery driver, recorded turn (redrive), claimed Goal with the marker', planning: true, recovery: true, turn: true,
      patches: claimed, fence: true, recorded: held, others: [turn, heldThenTurn] },
    { name: 'legacy driver, claimed Goal before the marker', planning: true, recovery: false, turn: false, patches: legacyDriver, fence: false,
      recorded: [{ name: 'reason' }], others: [[{ name: 'block' }]] },
    { name: 'legacy driver, claimed Goal with the marker', planning: true, recovery: false, turn: false, patches: legacyDriver, fence: true,
      recorded: blocked, others: [[{ name: 'reason' }], blockedThenWaiter] },
  ];
  for (const { name, recorded, others, ...input } of cases) {
    await t.test(name, async () => {
      await Worker.runReplayHistory({ workflowBundle }, history({ ...input, steps: recorded }), name);
      for (const steps of others) {
        await assert.rejects(Worker.runReplayHistory({ workflowBundle }, history({ ...input, steps }), name),
          (error: Error) => error.name === 'DeterminismViolationError', `${name} replayed against ${steps.map(step => step.name).join(', ')}`);
      }
    });
  }
});
