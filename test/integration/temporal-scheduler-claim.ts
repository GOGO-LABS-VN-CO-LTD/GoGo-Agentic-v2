import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import type { TestContext } from 'node:test';
import { activityInfo } from '@temporalio/activity';
import { Client, Connection } from '@temporalio/client';
import { genesis } from '../../src/persistence/journal.ts';
import { workflowKey } from '../../src/persistence/commands.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { schedulerClaimActivities } from '../../src/temporal/scheduler-claim.ts';
import { opaqueWorkflowId } from '../../src/temporal/wire.ts';
import type { PilotConfig } from '../../tools/g5-pilot.ts';
import { pilotPlanPath } from '../../tools/g5-pilot-dispatch.ts';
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

export async function retryPilotClaimAfterWorkerRestart(t: TestContext, config: PilotConfig,
  command: { resume(): Promise<unknown>; handover(result: unknown): Promise<unknown>; status(result: unknown): Promise<unknown> }) {
  const { NativeConnection, Worker } = await import('@temporalio/worker');
  const address = config.temporal.frontendAddress;
  const namespace = config.dispatch!.namespace;
  const connection = await NativeConnection.connect({ address });
  const clientConnection = await Connection.connect({ address });
  const client = new Client({ connection: clientConnection, namespace });
  const taskQueue = 'pilot-claim-successor-restart';
  const { scope, goalId } = pilotPlanPath(config, config.dispatch!.runId);
  const goalWorkflowId = opaqueWorkflowId(workflowKey(config.environmentId, { scope, goalId }));
  const goalWorkflow = client.workflow.getHandle(goalWorkflowId);
  const options = { connection, namespace, taskQueue,
    workflowsPath: fileURLToPath(new URL('./fixtures/scheduler-workflow.ts', import.meta.url)) };
  let committed: { result: unknown; received: unknown } | undefined;
  try {
    const initialGoalRun = (await goalWorkflow.describe()).runId;
    const workerA = await Worker.create({ ...options, activities: {
      async resumePilotClaim() {
        try {
          assert.equal(activityInfo().attempt, 1);
          const result = await command.resume();
          committed = { result, received: await command.handover(result) };
        } finally { workerA.shutdown(); }
        throw new Error('Worker A lost the reply after claim and custody commit');
      },
    } });
    const handle = await client.workflow.start<typeof import('./fixtures/scheduler-workflow.ts').pilotClaimSuccessorWorkflow>(
      'pilotClaimSuccessorWorkflow', { workflowId: taskQueue, taskQueue, workflowExecutionTimeout: '2 minutes' });
    await workerA.run();
    assert.ok(committed);
    const workerB = await Worker.create({ ...options, activities: {
      async resumePilotClaim() {
        assert.equal(activityInfo().attempt, 2);
        const result = await command.resume();
        return { result, received: await command.status(result) };
      },
    } });
    const recovered = await workerB.runUntil(() => handle.result());
    assert.deepEqual(recovered, committed);
    assert.equal((await handle.describe()).runId, handle.firstExecutionRunId);
    assert.equal((await goalWorkflow.describe()).runId, initialGoalRun);
    t.diagnostic(JSON.stringify({ workflowId: handle.workflowId, runId: handle.firstExecutionRunId,
      goalWorkflowId, goalRunId: initialGoalRun, recovered }));
    return recovered;
  } finally {
    await clientConnection.close();
    await connection.close();
  }
}
