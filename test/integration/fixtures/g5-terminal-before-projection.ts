import { writeFile } from 'node:fs/promises';
import { setTimeout as delay } from 'node:timers/promises';
import { isMainThread } from 'node:worker_threads';

if (isMainThread) {
  const { GoalOrder } = await import('../../../src/temporal/store.ts');
  const commit = Object.getOwnPropertyDescriptor(GoalOrder.prototype, 'commit')?.value as InstanceType<typeof GoalOrder>['commit'] | undefined;
  if (!commit) throw new Error('fixture_commit_unavailable');

  GoalOrder.prototype.commit = async function (this: InstanceType<typeof GoalOrder>, input) {
    if (input.phase !== (process.env.G5_TEST_TERMINAL_PHASE ?? 'completed')) return commit.call(this, input);
    // Pause after the real SQL commit to lose the activity ACK when this process is killed.
    const result = process.env.G5_TEST_TERMINAL_AFTER_PROJECTION === '1' ? await commit.call(this, input) : undefined;
    if (result && result.kind !== 'ok') throw new Error('fixture_terminal_projection_failed');
    await writeFile(process.env.G5_TEST_TERMINAL_BARRIER!, String(input.pending.sequence), { mode: 0o600 });
    await delay(120_000);
    return result ?? commit.call(this, input);
  };
}
