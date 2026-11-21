import type { WorkerOptions } from '@temporalio/worker';
import type { WorkflowTestTiming } from '../../src/temporal/workflows/timing.ts';

export const fastControlRetry = {
  controlRetry: { initialInterval: 200, maximumInterval: 1_000 },
  invocation: { initialDelayMs: 200, maxDelayMs: 800 },
} as const satisfies WorkflowTestTiming;

export const fastPollMs = 500;
export const fastStickyTimeout = { stickyQueueScheduleToStartTimeout: '1 second' } as const;
export const fastProcessHandoff = {
  ...fastStickyTimeout, shutdownGraceTime: '1 second', shutdownForceTime: '10 seconds',
} as const satisfies Partial<WorkerOptions>;
