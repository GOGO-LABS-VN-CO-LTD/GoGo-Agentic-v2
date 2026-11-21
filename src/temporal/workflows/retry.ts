import { ActivityFailure, ApplicationFailure, isCancellation, log, sleep, TimeoutFailure } from '@temporalio/workflow';
import { blockReasons, classifyRecoveryFailure, REASONING_RECONCILIATION_REQUIRED } from './protocol.ts';
import type { BlockReason, InvocationBudget, Operation, OperationKey, RecoveryFailure, RetryProgress } from './protocol.ts';
import type { InvocationTiming } from './timing.ts';

// Owner-approved through the checkpoint. Count workflow invocations separately
// from the SDK attempts allowed by each activity's retry policy.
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

export function nextInvocationFailure(budget: InvocationBudget, operation: OperationKey, now: number,
  timing: InvocationTiming = transitionRetry): InvocationBudget {
  const failures = budget.failures + 1;
  const warned = budget.warned || failures >= transitionRetry.warnAt;
  if (warned && !budget.warned) log.warn('Goal transition retry threshold reached', { operation: operation.kind, attempt: failures });
  return { ...budget, failures, warned,
    eligibleAt: now + Math.min(timing.initialDelayMs * 2 ** (failures - 1), timing.maxDelayMs) };
}

export function workflowFailure(error: unknown, operation: Operation['kind'], cancelling: boolean): RecoveryFailure {
  const cause = error instanceof ActivityFailure ? error.cause : error;
  const reportedUncertainty = cause instanceof ApplicationFailure && cause.type === REASONING_RECONCILIATION_REQUIRED;
  const uncertain = reportedUncertainty || (cause instanceof TimeoutFailure &&
    (cause.timeoutType === 'HEARTBEAT' || cause.timeoutType === 'START_TO_CLOSE'));
  const primary = reportedUncertainty ? blockReasons.find(code => code === cause.details?.[0]) : undefined;
  return classifyRecoveryFailure({
    cancelled: isCancellation(error), possibleClaim: uncertain,
    ...(cause instanceof ApplicationFailure && cause.nonRetryable && {
      reason: primary ?? blockReasons.find(code => code === cause.type) ?? 'GOAL_PERMANENT_FAILURE',
    }),
  }, operation, cancelling);
}
