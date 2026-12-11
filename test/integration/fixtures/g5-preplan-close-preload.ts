import { access, readFile, writeFile } from 'node:fs/promises';
import { setTimeout as delay } from 'node:timers/promises';
import { isMainThread } from 'node:worker_threads';
import { GrantRefSchema } from '../../../src/contracts/expansion.ts';
import { configurePilotDispatch } from '../../../src/entry/g5-pilot-dispatch-config.ts';
import { Commands, CommandSchema, workflowKey } from '../../../src/persistence/commands.ts';
import { GoalOrder } from '../../../src/temporal/store.ts';

if (isMainThread) {
  const { G5_TEST_PREPLAN_GRANT, G5_TEST_PREPLAN_BARRIER, G5_TEST_PREPLAN_GOAL } = process.env;
  configurePilotDispatch({
    dispatch: () => Promise.reject(new Error('preplan_fixture_requires_lifecycle_only')),
    cancelGrant: async () => {
      const ref = G5_TEST_PREPLAN_GRANT
        ? GrantRefSchema.parse(JSON.parse(await readFile(G5_TEST_PREPLAN_GRANT, 'utf8'))) : undefined;
      return (_context, request) => Promise.resolve(request.operation === 'goal.control.owner' ? ref : undefined);
    },
  });

  if (G5_TEST_PREPLAN_BARRIER) {
    const { sequence, after, reached, release } = JSON.parse(await readFile(G5_TEST_PREPLAN_BARRIER, 'utf8')) as {
      sequence: number; after: boolean; reached: string; release?: string;
    };
    if (release) {
      const execute = Object.getOwnPropertyDescriptor(Commands.prototype, 'execute')?.value as Commands['execute'];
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
      const commit = Object.getOwnPropertyDescriptor(GoalOrder.prototype, 'commit')?.value as GoalOrder['commit'];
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
