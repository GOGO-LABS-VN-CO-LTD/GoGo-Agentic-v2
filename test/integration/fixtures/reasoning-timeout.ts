import type { WorkflowTestTiming } from '../../../src/temporal/workflows/timing.ts';

export const reasoningTimeout = {
  reasoning: { heartbeatTimeout: '2 seconds', startToCloseTimeout: '12 seconds', scheduleToCloseTimeout: '12 seconds' },
} as const satisfies WorkflowTestTiming;

// Allow the real server to detect a killed worker and retry on its empty queue.
// Leave time for the fixture to commit the durable start before the Activity closes.
export const reasoningCrashTiming = {
  reasoning: { heartbeatTimeout: '1 second', startToCloseTimeout: '6 seconds', scheduleToCloseTimeout: '6 seconds' },
  reasoningRetry: { initialInterval: 200, maximumInterval: 1_000 },
} as const satisfies WorkflowTestTiming;
