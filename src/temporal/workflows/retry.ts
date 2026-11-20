import { ActivityFailure, ApplicationFailure, isCancellation, log, sleep } from '@temporalio/workflow';
import { blockReasons } from './protocol.ts';
import type { BlockReason, RetryProgress } from './protocol.ts';

// PROVISIONAL / OWNER DECISION PENDING. Counts Activity invocations, each
// independently limited by its own Temporal retry policy and timeouts.
export const transitionRetry = { attempts: 4, warnAt: 2, initialDelayMs: 1_000, maxDelayMs: 4_000 } as const;

export class TransitionBlocked extends Error {
  constructor(readonly reason: BlockReason) { super(reason); }
}

export async function retryTransition<T>(operation: string, run: () => Promise<T>,
  progress: RetryProgress = { failures: 0, retryAt: 0 }, attempts: number = transitionRetry.attempts): Promise<T> {
  while (!progress.reason) {
    const delay = progress.retryAt - Date.now();
    if (delay > 0) await sleep(delay);
    try {
      return await run();
    } catch (error) {
      if (isCancellation(error)) throw error;
      const failure = error instanceof ActivityFailure ? error.cause : error;
      if (failure instanceof ApplicationFailure && failure.nonRetryable) {
        progress.reason = blockReasons.find(code => code === failure.type) ?? 'GOAL_PERMANENT_FAILURE';
        break;
      }
      const attempt = ++progress.failures;
      if (attempt >= attempts) {
        progress.reason = 'GOAL_RETRY_BUDGET_EXHAUSTED';
        break;
      }
      if (attempt === transitionRetry.warnAt) log.warn('Goal transition retry threshold reached', { operation, attempt });
      progress.retryAt = Date.now() + Math.min(transitionRetry.initialDelayMs * 2 ** (attempt - 1), transitionRetry.maxDelayMs);
    }
  }
  throw new TransitionBlocked(progress.reason);
}
