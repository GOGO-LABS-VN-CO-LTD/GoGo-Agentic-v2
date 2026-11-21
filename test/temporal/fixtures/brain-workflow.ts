import { ActivityFailure, ApplicationFailure, condition, defineSignal, proxyActivities, setHandler } from '@temporalio/workflow';
import type { ReasoningActivities, ReasoningAnchor } from '../../../src/temporal/workflows/protocol.ts';

export const nextTurn = defineSignal('next-brain-turn');

// Test-only Workflow: one reasoning turn per step, each on the participant's queue.
// The test changes live grants between steps and signals the next one.
export async function brainTurns(steps: { taskQueue: string; anchor: ReasoningAnchor; maximumAttempts?: number }[]): Promise<string[]> {
  let released = 0;
  setHandler(nextTurn, () => { released++; });
  const results: string[] = [];
  for (const [index, step] of steps.entries()) {
    await condition(() => released > index);
    const { reason } = proxyActivities<Pick<ReasoningActivities, 'reason'>>({
      taskQueue: step.taskQueue, startToCloseTimeout: '30 seconds',
      retry: { maximumAttempts: step.maximumAttempts ?? 1, initialInterval: '100 milliseconds' },
    });
    try {
      results.push(await reason(step.anchor));
    } catch (error) {
      const cause = error instanceof ActivityFailure ? error.cause : undefined;
      results.push(`failed:${cause instanceof ApplicationFailure ? cause.type ?? 'unknown' : 'unknown'}`);
    }
  }
  return results;
}
