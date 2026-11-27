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
