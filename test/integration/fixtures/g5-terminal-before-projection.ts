import { writeFile } from 'node:fs/promises';
import { setTimeout as delay } from 'node:timers/promises';
import { isMainThread } from 'node:worker_threads';

if (isMainThread) {
  const { GoalOrder } = await import('../../../src/temporal/store.ts');
  const commit = Object.getOwnPropertyDescriptor(GoalOrder.prototype, 'commit')?.value as InstanceType<typeof GoalOrder>['commit'] | undefined;
  if (!commit) throw new Error('fixture_commit_unavailable');

  GoalOrder.prototype.commit = async function (this: InstanceType<typeof GoalOrder>, input) {
    if (input.phase === 'completed') {
      await writeFile(process.env.G5_TEST_TERMINAL_BARRIER!, String(input.pending.sequence), { mode: 0o600 });
      await delay(120_000);
    }
    return commit.call(this, input);
  };
}
