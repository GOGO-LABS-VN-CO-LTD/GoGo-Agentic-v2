import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { Context } from '@temporalio/activity';
import { Client } from '@temporalio/client';
import type { Connection } from '@temporalio/client';
import { defaultPayloadConverter } from '@temporalio/common';
import { msToTs } from '@temporalio/common/time';
import { fixtureGate, fastProcessHandoff } from '../fixtures/temporal-timing.ts';
import { workflowDescriptor, workflowRPC } from './br20-rpc.ts';
import type { br20TLS } from './br20-tls.ts';

const workflowType = 'br20Workflow';
const resetType = 'br20ResetWorkflow';
export const taskQueue = 'br20-worker';
export const declaredWorkflows = Object.freeze({
  'br20-positive': workflowType,
  'br20-reset-source': resetType,
  'br20-fail-task': 'br20FailTaskWorkflow',
  'br20-cancel': 'br20CancelWorkflow',
});

// `resetNamespace` is a disposable fixture of its own: the reset source run lives there so the
// workflow-reset probe never adds runs to the positive namespace (review F-05).
export async function br20Worker(
  namespace: string, resetNamespace: string, address: string, tls: ReturnType<typeof br20TLS>['suite'],
  control: Connection, query: Connection, diagnostic: (evidence: { namespace: string } & Record<string, unknown>) => void,
) {
  const { MetricsBuffer, NativeConnection, Runtime, Worker } = await import('@temporalio/worker');
  const metrics = new MetricsBuffer();
  Runtime.install({
    shutdownSignals: [], telemetryOptions: { metrics: { buffer: metrics } }, workerHeartbeatInterval: 0,
  });
  const native = await NativeConnection.connect({ address, tls });
  // Core counts `request` when a call is sent and records `request_latency` when it returns, so a
  // long poll still in flight is a request but not a completion. Success = completions - failures.
  type Calls = { requests: number; completions: number; failures: Record<string, number> };
  const succeeded = ({ completions, failures }: Calls) => completions - Object.values(failures).reduce((a, b) => a + b, 0);
  async function trace(phase: string, required: string[] = [], ns = namespace) {
    const operations = new Map<string, Calls>();
    const drain = () => {
      for (const { metric, attributes, value } of metrics.retrieveUpdates()) {
        const operation = attributes.operation;
        if (typeof operation !== 'string') continue;
        const row = operations.get(operation) ?? { requests: 0, completions: 0, failures: {} };
        if (metric.name.endsWith('request')) row.requests += value;
        if (metric.name.endsWith('request_latency')) row.completions += 1;
        if (metric.name.endsWith('request_failure')) {
          const code = String(attributes.status_code ?? 'unknown');
          row.failures[code] = (row.failures[code] ?? 0) + value;
        }
        operations.set(operation, row);
      }
    };
    const missing = () => required.filter(method => {
      const row = operations.get(method);
      return !row || succeeded(row) < 1;
    });
    // The client records a completion just after the server commits it, so allow a short settle.
    const deadline = Date.now() + 5_000;
    drain();
    while (missing().length && Date.now() < deadline) {
      await delay(100);
      drain();
    }
    diagnostic({
      phase, namespace: ns,
      operations: [...operations].map(([method, calls]) => {
        // An operation outside the pinned WorkflowService descriptors is recorded, not dropped.
        return { rpc: workflowDescriptor(method) ?? { method, source: 'unpinned' }, ...calls, succeeded: succeeded(calls) };
      }),
    });
    assert.deepEqual(missing(), [], `No successful native SDK call during ${phase}`);
  }

  const firstAttempt = fixtureGate();
  const cancelStarted = fixtureGate();
  const attempts: number[] = [];
  const activities = {
    async work() {
      const ctx = Context.current();
      attempts.push(ctx.info.attempt);
      ctx.heartbeat('br20-heartbeat-' + String(ctx.info.attempt));
      if (ctx.info.attempt === 1) {
        await firstAttempt.wait;
        throw new Error('br20-fixture-retry');
      }
      return 'br20-completed';
    },
    async waitForCancellation() {
      const ctx = Context.current();
      const heartbeats = setInterval(() => ctx.heartbeat('br20-cancel-pending'), 250);
      cancelStarted.release();
      try { return await ctx.cancelled; }
      finally { clearInterval(heartbeats); }
    },
  };
  const clientFor = (ns: string) => new Client({ connection: control, namespace: ns });
  const suite = new Client({ connection: query, namespace });
  const boundDeadline = <T>(use: () => Promise<T>) => control.withDeadline(Date.now() + 20_000, use);
  async function start(workflowId: keyof typeof declaredWorkflows, timeout: '3 minutes' | '45 seconds', ns = namespace) {
    const requestId = randomUUID();
    const workflowType = declaredWorkflows[workflowId];
    const sentAt = new Date().toISOString();
    const { runId, started } = await boundDeadline(() => control.workflowService.startWorkflowExecution({
      namespace: ns, workflowId, requestId, workflowType: { name: workflowType },
      taskQueue: { name: taskQueue }, workflowExecutionTimeout: msToTs(timeout),
    }));
    assert.ok(runId && started);
    // `temporalRunId`, never `runId`: the admission binding owns that key (review F-01).
    diagnostic({ phase: 'control-start', namespace: ns, workflowId, workflowType, taskQueue, requestId, temporalRunId: runId,
      sentAt, ackAt: new Date().toISOString(), rpc: workflowRPC('StartWorkflowExecution').descriptor });
    return { handle: clientFor(ns).workflow.getHandle(workflowId, runId), runId };
  }

  async function observe<T>(description: string, read: () => Promise<T | undefined>) {
    const deadline = Date.now() + 25_000;
    do {
      const value = await read();
      if (value !== undefined) return value;
      await delay(200);
    } while (Date.now() < deadline);
    return assert.fail('Missing Worker evidence: ' + description);
  }

  async function run<T>(use: () => Promise<T>, phase: string, expected: string[] = [], ns = namespace) {
    const worker = await Worker.create({
      connection: native, namespace: ns, taskQueue, activities, ...fastProcessHandoff,
      workflowsPath: fileURLToPath(new URL('./fixtures/br20-workflow.ts', import.meta.url)),
      maxCachedWorkflows: 0, maxEagerActivityReservationsPerWorkflowTask: 0,
      // Cancellation reaches an Activity only through a heartbeat response; the default throttle is
      // 80% of the 15 s heartbeat timeout.
      maxHeartbeatThrottleInterval: '1 second',
    });
    await trace(phase + '-startup', [], ns);
    let completed = false;
    try {
      const result = await worker.runUntil(async () => {
        try {
          const value = await use();
          await trace(phase, expected, ns);
          return value;
        } finally {
          firstAttempt.release();
        }
      });
      completed = true;
      return result;
    } finally {
      // Core awaits the ShutdownWorker RPC inside Worker shutdown, before runUntil settles.
      await trace(phase + '-drain', completed ? ['ShutdownWorker'] : [], ns);
    }
  }

  try {
    await trace('native-connect', ['GetSystemInfo']);
    const { handle, runId } = await start('br20-positive', '3 minutes');
    const execution = { workflowId: handle.workflowId, runId };
    const suiteHandle = suite.workflow.getHandle(execution.workflowId, execution.runId);
    const heartbeat = await run(async () => {
      const observed = await observe('attempt 1 heartbeat', async () => {
        const { pendingActivities } = await boundDeadline(() => control.workflowService.describeWorkflowExecution({ namespace, execution }));
        return pendingActivities.find(activity => activity.activityId === 'br20-work' && activity.attempt === 1 && activity.lastHeartbeatTime);
      });
      const heartbeatPayload = observed.heartbeatDetails?.payloads?.[0];
      assert.ok(heartbeatPayload);
      assert.equal(defaultPayloadConverter.fromPayload(heartbeatPayload), 'br20-heartbeat-1');
      firstAttempt.release();
      // Query while the run is open, then wait for the second attempt to commit in history.
      assert.ok(['working', 'worked'].includes(await query.withDeadline(Date.now() + 20_000, () => suiteHandle.query<string>('goalState'))));
      // Wait for the Workflow Task that follows the Activity result, so no task is pending when the next
      // phase queries: that query must then travel as a query task, not piggyback on a Workflow Task.
      await observe('Workflow Task after Activity completion', async () => {
        const events = (await boundDeadline(() => handle.fetchHistory())).events ?? [];
        const done = events.findIndex(event => event.activityTaskCompletedEventAttributes);
        return done >= 0 ? events.slice(done).find(event => event.workflowTaskCompletedEventAttributes) : undefined;
      });
      return observed;
    }, 'work-retry-query', [
      'PollWorkflowTaskQueue', 'PollActivityTaskQueue', 'RecordActivityTaskHeartbeat',
      'RespondActivityTaskFailed', 'RespondActivityTaskCompleted', 'RespondWorkflowTaskCompleted',
    ]);
    assert.deepEqual(attempts, [1, 2]);
    await run(async () => {
      assert.equal(await query.withDeadline(Date.now() + 20_000, () => suiteHandle.query<string>('goalState')), 'worked');
      await boundDeadline(() => handle.signal('finish'));
      assert.equal(await boundDeadline(() => handle.result()), 'br20-completed');
    }, 'replay-query-complete', ['PollWorkflowTaskQueue', 'RespondQueryTaskCompleted', 'RespondWorkflowTaskCompleted']);

    await run(async () => {
      const { handle: failed, runId: failedRunId } = await start('br20-fail-task', '45 seconds');
      const failedTask = await observe('Workflow Task failure', async () =>
        (await boundDeadline(() => failed.fetchHistory())).events?.find(event => event.workflowTaskFailedEventAttributes));
      assert.ok(failedTask?.eventId);
      assert.equal(failedTask.workflowTaskFailedEventAttributes?.failure?.message, 'br20-fixture-workflow-task-failure');
      // No terminate (review F-04): §2 gives control only the locked signal/cancel steps. The run ends by
      // its declared 45 s execution timeout, or with the disposable fixture.
      diagnostic({ phase: 'workflow-task-failed', namespace, workflowId: failed.workflowId, temporalRunId: failedRunId,
        eventId: failedTask.eventId.toString(), eventType: failedTask.eventType });

      const { handle: canceled, runId: canceledRunId } = await start('br20-cancel', '45 seconds');
      await Promise.race([cancelStarted.wait, delay(20_000, undefined, { ref: false }).then(() => assert.fail('Cancel Activity never polled'))]);
      await boundDeadline(() => canceled.signal('cancelActivity'));
      assert.equal(await boundDeadline(() => canceled.result()), 'br20-canceled');
      const cancelEvent = (await boundDeadline(() => canceled.fetchHistory())).events?.find(event => event.activityTaskCanceledEventAttributes);
      assert.ok(cancelEvent?.eventId);
      diagnostic({ phase: 'activity-task-canceled', namespace, workflowId: canceled.workflowId, temporalRunId: canceledRunId,
        eventId: cancelEvent.eventId.toString(), eventType: cancelEvent.eventType });
    }, 'terminal-task-reports', ['RespondWorkflowTaskFailed', 'RespondActivityTaskCanceled']);

    const reset = await run(async () => {
      const { handle: source, runId: sourceRunId } = await start('br20-reset-source', '3 minutes', resetNamespace);
      assert.equal(await boundDeadline(() => source.result()), 'reset-source');
      const sourceHistory = await boundDeadline(() => source.fetchHistory());
      const resetPoint = sourceHistory.events?.find(event => event.workflowTaskCompletedEventAttributes)?.eventId;
      assert.ok(resetPoint && Number(resetPoint.toString()) > 0);
      return { execution: { workflowId: source.workflowId, runId: sourceRunId }, resetPoint };
    }, 'reset-source', ['PollWorkflowTaskQueue', 'RespondWorkflowTaskCompleted'], resetNamespace);

    assert.ok(heartbeat.lastHeartbeatTime);
    const history = await boundDeadline(() => handle.fetchHistory());
    const scheduled = history.events?.find(event => event.activityTaskScheduledEventAttributes);
    const started = history.events?.find(event => event.activityTaskStartedEventAttributes);
    const completed = history.events?.find(event => event.activityTaskCompletedEventAttributes);
    const terminal = history.events?.at(-1);
    assert.equal(scheduled?.activityTaskScheduledEventAttributes?.activityId, 'br20-work');
    assert.equal(scheduled?.activityTaskScheduledEventAttributes?.taskQueue?.name, taskQueue);
    assert.equal(started?.activityTaskStartedEventAttributes?.attempt, 2);
    assert.equal(started?.activityTaskStartedEventAttributes?.scheduledEventId?.toString(), scheduled?.eventId?.toString());
    assert.equal(completed?.activityTaskCompletedEventAttributes?.startedEventId?.toString(), started?.eventId?.toString());
    assert.ok(terminal?.workflowExecutionCompletedEventAttributes);
    diagnostic({
      phase: 'positive-worker', namespace, workflowId: execution.workflowId, temporalRunId: execution.runId, taskQueue, attempts,
      heartbeat: { attempt: heartbeat.attempt, activityId: heartbeat.activityId, time: heartbeat.lastHeartbeatTime },
      events: history.events?.map(event => ({ id: event.eventId?.toString(), type: event.eventType })),
      result: 'br20-completed',
    });
    return { positive: execution, reset };
  } finally {
    await native.close();
  }
}
