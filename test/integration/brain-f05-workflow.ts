// #576 B1 F-05 4b qualification Workflow (night/brainb1-4b-design-r2.md): schedules exactly the production recovery
// turn, `runRecoveryTurn(anchor, turn)`, on the reasoning queue with the production `activityDefaults.reasoning`
// (heartbeat 5 s, start-to-close 2 min, schedule-to-close 3 min, three attempts), as recovery.ts does. The terminal
// Activity failure type is returned as data so the oracle reads it from the Workflow result; a cancellation is not
// caught, so a cancelled run closes as cancelled.
import { ActivityFailure, ApplicationFailure, proxyActivities } from '@temporalio/workflow';
import type { Anchor, RecoveryActivities, Turn } from '../../src/temporal/workflows/protocol.ts';
import { activityDefaults } from '../../src/temporal/workflows/timing.ts';

export type F05TurnInput = Readonly<{ taskQueue: string; anchor: Anchor; turn: Turn }>;

export async function f05ReasoningTurn(input: F05TurnInput): Promise<string> {
  const { runRecoveryTurn } = proxyActivities<Pick<RecoveryActivities, 'runRecoveryTurn'>>({
    taskQueue: input.taskQueue, ...activityDefaults.reasoning,
  });
  try {
    return await runRecoveryTurn(input.anchor, input.turn);
  } catch (error) {
    if (error instanceof ActivityFailure && error.cause instanceof ApplicationFailure) {
      return `failed:${error.cause.type ?? 'unknown'}:${error.cause.nonRetryable ? 'non-retryable' : 'retryable'}`;
    }
    throw error;
  }
}
