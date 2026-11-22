import type { ActivityOptions, RetryPolicy } from '@temporalio/workflow';

export const activityDefaults = {
  control: {
    startToCloseTimeout: '10 seconds', scheduleToCloseTimeout: '45 seconds',
    retry: { maximumAttempts: 3, initialInterval: '1 second', maximumInterval: '5 seconds' },
  },
  reasoning: {
    heartbeatTimeout: '5 seconds', startToCloseTimeout: '2 minutes', scheduleToCloseTimeout: '3 minutes',
    retry: { maximumAttempts: 3, initialInterval: '2 seconds', maximumInterval: '10 seconds' },
  },
  cleanup: {
    startToCloseTimeout: '10 seconds', scheduleToCloseTimeout: '20 seconds', retry: { maximumAttempts: 3 },
  },
} as const satisfies Record<string, ActivityOptions>;

type ActivityTiming = Pick<ActivityOptions, 'heartbeatTimeout' | 'startToCloseTimeout' | 'scheduleToCloseTimeout'>;
type ActivityRetryTiming = Pick<RetryPolicy, 'initialInterval' | 'maximumInterval'>;
export type InvocationTiming = { initialDelayMs: number; maxDelayMs: number };

// The test entry point passes overrides through Continue-As-New for deterministic replay.
// Keep retry budgets and backoff coefficients out of this configuration.
export type WorkflowTestTiming = {
  control?: Pick<ActivityTiming, 'startToCloseTimeout' | 'scheduleToCloseTimeout'>;
  controlRetry?: ActivityRetryTiming;
  reasoning?: ActivityTiming;
  reasoningRetry?: ActivityRetryTiming;
  invocation?: InvocationTiming;
  pollMs?: number;
  recoveryProbeMs?: number;
  rolloverEvents?: number;
};
