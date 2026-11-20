import { once } from 'node:events';
import { setInterval } from 'node:timers';
import { NativeConnection, Worker } from '@temporalio/worker';
import { postgresPool } from '../../src/persistence/postgres.ts';
import { controlActivities, reasoningActivities } from '../../src/temporal/activities.ts';
import { GoalOrder } from '../../src/temporal/store.ts';
import { runGoalWorkers, workflowsPath } from '../../src/temporal/worker.ts';
import { workflowQueues } from '../../src/temporal/wire.ts';
import type { ControlActivities } from '../../src/temporal/workflows/protocol.ts';
import { evidence, gogo } from '../contracts/fixtures.ts';
import { dependencies, environmentId, markers, namespace, question, retryScope, retryWorkerContext,
  testEpoch, workerContext } from './temporal-fixture.ts';

const { FIXTURE_APP_DB, FIXTURE_TEMPORAL, FIXTURE_MODE, FIXTURE_BUILD } = process.env;
if (!FIXTURE_APP_DB || !FIXTURE_TEMPORAL || !FIXTURE_BUILD) throw new Error('missing Temporal process configuration');
// The file watchdog can terminate the test runner before its child cleanup runs.
const exitOnParentDisconnect = () => { process.exit(1); };
process.once('disconnect', exitOnParentDisconnect);
const pool = postgresPool(FIXTURE_APP_DB, 2);
try {
  const connection = await NativeConnection.connect({ address: FIXTURE_TEMPORAL });
  try { await runFixture(connection, FIXTURE_BUILD); }
  finally { await connection.close(); }
} finally {
  try { await pool.end(); }
  finally {
    process.off('disconnect', exitOnParentDisconnect);
    if (process.connected) process.disconnect?.();
  }
}

async function runFixture(connection: NativeConnection, buildId: string) {
  const { broker, commands } = dependencies(pool);
  const reasoningOnly = FIXTURE_MODE === 'reasoning-only';
  const scope = reasoningOnly ? retryScope : gogo;
  const order = new GoalOrder(broker, reasoningOnly ? retryWorkerContext : workerContext, scope, commands);
  const queues = workflowQueues(environmentId, scope);
  const activities = controlActivities(order);
  const commit: ControlActivities['commit'] = async step => {
    const result = await activities.commit(step);
    if (FIXTURE_MODE === 'kill-after-commit' && result.kind === 'ok') {
      process.send?.({ event: 'committed' });
      await new Promise<void>(() => {});
    }
    return result;
  };
  const heartbeatLoss = FIXTURE_MODE === 'heartbeat-loss';
  const common = { connection, namespace, buildId, shutdownGraceTime: '20 seconds' as const,
    shutdownForceTime: '30 seconds' as const };
  const reasoning = await Worker.create({ ...common, taskQueue: queues.reasoning,
    // Let Temporal dispatch the retry while the original runner is still held.
    maxConcurrentActivityTaskExecutions: heartbeatLoss ? 2 : 1,
    activities: reasoningActivities(order, async input => {
      input.progress();
      process.send?.({ event: 'reasoning' });
      if (reasoningOnly) {
        const heartbeat = setInterval(() => {
          if (!input.signal.aborted) input.progress();
        }, 250);
        try { await once(process, 'message', { signal: input.signal }); }
        finally { clearInterval(heartbeat); }
        throw new Error('fixture reasoning exited without a result');
      }
      if (heartbeatLoss) {
        try { await once(process, 'message', { signal: input.signal }); }
        finally { process.send?.({ event: 'reasoning-exit' }); }
        throw new Error('fixture reasoning exited without a result');
      }
      if (FIXTURE_MODE === 'raw-error') throw new Error(markers.join(' '));
      return { kind: 'reasoned', checkpoint: evidence, wait: { kind: 'question', reference: question,
        epoch: testEpoch, deadline: new Date(Date.now() + 60 * 60_000).toISOString() } };
    }) });
  try {
    if (reasoningOnly) {
      const runs = runGoalWorkers([reasoning]);
      process.send?.({ event: 'ready' });
      await runs;
      return;
    }
    const control = await Worker.create({ ...common, taskQueue: queues.control, workflowsPath,
      activities: { ...activities, commit } });
    const runs = runGoalWorkers([control, reasoning]);
    process.send?.({ event: 'ready' });
    await runs;
  } finally {
    // If control worker creation failed, drain the already-created reasoning worker.
    if (reasoning.getState() === 'INITIALIZED') await reasoning.runUntil(Promise.resolve());
  }
}
