import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import type { TestContext } from 'node:test';
import type { Client } from '@temporalio/client';
import { genesis } from '../../src/persistence/journal.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { schedulerClaimActivities } from '../../src/temporal/scheduler-claim.ts';
import { schedulerFixture } from './scheduler-claim.ts';
import { namespace } from './temporal-fixture.ts';

export async function temporalSchedulerClaimCase(t: TestContext, admin: ConnectionPool, app: ConnectionPool,
  client: Client, address: string) {
  const { NativeConnection, Worker } = await import('@temporalio/worker');
  const { scheduler, workerContext, queue, rows } = await schedulerFixture(admin, app,
    { head: () => Promise.resolve(genesis) }, 'scheduler-temporal');
  const fixture = await queue('temporal-retry', [[], []]);
  await fixture.approve();
  const taskQueue = 'scheduler-claim-fixture';
  const connection = await NativeConnection.connect({ address });
  t.after(() => connection.close());
  const attempts: number[] = [];
  const worker = await Worker.create({
    connection, namespace, taskQueue,
    workflowsPath: fileURLToPath(new URL('./fixtures/scheduler-workflow.ts', import.meta.url)),
    activities: schedulerClaimActivities(scheduler, workerContext),
    interceptors: { activity: [context => ({
      inbound: { async execute(input, next) {
        const result = await next(input);
        if (context.info.activityType === 'claimScheduledTask') {
          attempts.push(context.info.attempt);
          // The first claim committed. Lose its reply so the server reschedules the same Activity.
          if (context.info.attempt === 1) throw new Error('claim reply lost after commit');
        }
        return result;
      } },
    })] },
  });
  await worker.runUntil(async () => {
    const result = await client.workflow.execute<typeof import('./fixtures/scheduler-workflow.ts').schedulerClaimWorkflow>(
      'schedulerClaimWorkflow', {
        workflowId: 'scheduler-retry-fixture', taskQueue, args: [{ queues: [fixture.planBinding] }],
        workflowExecutionTimeout: '1 minute',
      });
    assert.deepEqual(attempts, [1, 2]);
    assert.ok(result.claim);
    assert.equal(result.admitted, true);
    assert.equal(result.claim.path.taskId, 'task-0');
    const durable = await rows();
    assert.deepEqual(durable, [{ goal_id: 'temporal-retry', plan_id: 'original', task_id: 'task-0', request_id: result.claim.requestId }]);
    t.diagnostic(JSON.stringify({ attempts, durable }));
  });
}
