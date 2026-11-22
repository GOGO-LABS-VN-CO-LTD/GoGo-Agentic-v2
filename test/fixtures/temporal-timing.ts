import { fileURLToPath } from 'node:url';
import type { WorkerOptions } from '@temporalio/worker';
import type { WorkflowTestTiming } from '../../src/temporal/workflows/timing.ts';

export const fastControlRetry = {
  controlRetry: { initialInterval: 200, maximumInterval: 1_000 },
  invocation: { initialDelayMs: 200, maxDelayMs: 800 },
} as const satisfies WorkflowTestTiming;

export const fastPollMs = 500;
export const testWorkflowsPath = fileURLToPath(new URL('./goal-workflows.ts', import.meta.url));
export const TEST_GOAL_WORKFLOW_TYPE = 'testGoalWorkflow';
// Gated activities can wait for the fixture as long as the suite is running.
export const fixtureGateTimeouts = { startToCloseTimeout: '8 minutes', scheduleToCloseTimeout: '8 minutes' } as const;
export function fixtureGate() {
  let release!: () => void;
  const wait = new Promise<void>(resolve => { release = resolve; });
  return { wait, release };
}

export const fastStickyTimeout = { stickyQueueScheduleToStartTimeout: '1 second' } as const;
export const fastProcessHandoff = {
  ...fastStickyTimeout, shutdownGraceTime: '1 second', shutdownForceTime: '10 seconds',
} as const satisfies Partial<WorkerOptions>;
