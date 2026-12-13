import { AsyncLocalStorage } from 'node:async_hooks';
import { access, readFile, rename, writeFile } from 'node:fs/promises';
import { setTimeout as delay } from 'node:timers/promises';
import { isMainThread } from 'node:worker_threads';

if (isMainThread) {
  const { GrantRefSchema } = await import('../../../src/contracts/expansion.ts');
  const { configurePilotDispatch } = await import('../../../src/entry/g5-pilot-dispatch-config.ts');
  const { G5_TEST_PREPLAN_GRANT, G5_TEST_PREPLAN_BARRIER, G5_TEST_PREPLAN_GOAL } = process.env;
  configurePilotDispatch({
    dispatch: () => Promise.reject(new Error('preplan_fixture_requires_lifecycle_only')),
    cancelGrant: async () => {
      const ref = G5_TEST_PREPLAN_GRANT
        ? GrantRefSchema.parse(JSON.parse(await readFile(G5_TEST_PREPLAN_GRANT, 'utf8'))) : undefined;
      return (_context, request) => Promise.resolve(request.operation === 'goal.control.owner' ? ref : undefined);
    },
  });

  const queryFixture = process.env.G5_TEST_PREPLAN_QUERY;
  if (queryFixture) {
    const { WorkflowClient, ServiceError, isGrpcServiceError } = await import('@temporalio/client');
    const { Worker } = await import('@temporalio/worker');
    const { STATE_QUERY } = await import('../../../src/temporal/workflows/protocol.ts');
    const { reached, release, mismatchUnderLock } = JSON.parse(await readFile(queryFixture, 'utf8')) as {
      reached?: string; release?: string; mismatchUnderLock?: boolean;
    };
    const cancelCommand = new AsyncLocalStorage<boolean>();
    if (mismatchUnderLock) {
      const { Commands, CommandSchema, workflowKey } = await import('../../../src/persistence/commands.ts');
      const execute = Object.getOwnPropertyDescriptor(Commands.prototype, 'execute')?.value as InstanceType<typeof Commands>['execute'];
      Commands.prototype.execute = async function (context, input, environmentId) {
        const command = CommandSchema.parse(input);
        if (environmentId && command.kind === 'goal_control' && command.control.kind === 'cancel'
            && workflowKey(environmentId, command.path) === G5_TEST_PREPLAN_GOAL) {
          return cancelCommand.run(true, () => execute.call(this, context, input, environmentId));
        }
        return execute.call(this, context, input, environmentId);
      };
    }
    const prototype = WorkflowClient.prototype as unknown as {
      _queryWorkflowHandler: (input: import('@temporalio/client').WorkflowQueryInput) => Promise<unknown>;
    };
    const query = prototype._queryWorkflowHandler;
    let marked = false;
    prototype._queryWorkflowHandler = async function (input) {
      if (input.queryType !== STATE_QUERY || input.workflowExecution.workflowId !== 'goal-' + G5_TEST_PREPLAN_GOAL) {
        return query.call(this, input);
      }
      if (!marked && reached) {
        marked = true;
        await writeFile(reached + '.tmp', JSON.stringify({ at: Date.now(), runId: input.workflowExecution.runId }), { mode: 0o600 });
        await rename(reached + '.tmp', reached);
      }
      const result = await query.call(this, input).catch((error: unknown) => {
        const rpc = error instanceof ServiceError ? error.cause : error;
        if (!release && isGrpcServiceError(rpc)) console.error('no-poll goalState RPC', rpc.code, rpc.details);
        throw error;
      });
      // The cancel command queries Temporal only from its guard under the Goal lock.
      if (cancelCommand.getStore()) {
        return { ...(result as object), cursor: { sequence: 0, token: null } };
      }
      return result;
    };
    const create = Worker.create.bind(Worker);
    if (release) {
      Worker.create = async options => {
        const worker = await create(options);
        const native = Reflect.get(worker, 'nativeWorker') as { pollWorkflowActivation(): Promise<Buffer> };
        const poll = native.pollWorkflowActivation.bind(native);
        native.pollWorkflowActivation = async () => {
          // Hold the local worker at the actual poll boundary while real queries reach the server.
          while (worker.getState() === 'RUNNING' && !await access(release).then(() => true, () => false)) await delay(25);
          return poll();
        };
        return worker;
      };
    } else {
      // Isolate the native poller while the real client queries the original workflow.
      Worker.create = options => create({ ...options, taskQueue: options.taskQueue + '-no-poll' });
    }
  }

  if (G5_TEST_PREPLAN_BARRIER) {
    const { sequence, after, reached, release } = JSON.parse(await readFile(G5_TEST_PREPLAN_BARRIER, 'utf8')) as {
      sequence: number; after: boolean; reached: string; release?: string;
    };
    if (release) {
      const { Commands, CommandSchema, workflowKey } = await import('../../../src/persistence/commands.ts');
      const execute = Object.getOwnPropertyDescriptor(Commands.prototype, 'execute')?.value as InstanceType<typeof Commands>['execute'];
      Commands.prototype.execute = async function (context, input, environmentId) {
        const command = CommandSchema.parse(input);
        if (environmentId && command.kind === 'goal_control' && command.control.kind === 'finish_cancel'
            && workflowKey(environmentId, command.path) === G5_TEST_PREPLAN_GOAL) {
          await writeFile(reached, '', { mode: 0o600 });
          const signal = AbortSignal.timeout(15_000);
          while (!await access(release).then(() => true, () => false)) await delay(50, undefined, { signal });
        }
        return execute.call(this, context, input, environmentId);
      };
    } else {
      const { GoalOrder } = await import('../../../src/temporal/store.ts');
      const commit = Object.getOwnPropertyDescriptor(GoalOrder.prototype, 'commit')?.value as InstanceType<typeof GoalOrder>['commit'];
      GoalOrder.prototype.commit = async function (step) {
        if (step.ref.goal !== G5_TEST_PREPLAN_GOAL || step.pending.sequence !== sequence) return commit.call(this, step);
        if (after) await commit.call(this, step);
        await writeFile(reached, '', { mode: 0o600 });
        // The parent observes the durable state, then kills this CLI before the activity responds.
        return new Promise(() => {});
      };
    }
  }
}
