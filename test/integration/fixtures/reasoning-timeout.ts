import type { WorkflowInterceptorsFactory } from '@temporalio/workflow';

// Keep the production retry counts and use a shorter schedule-to-close window.
export const interceptors: WorkflowInterceptorsFactory = () => ({
  outbound: [{
    scheduleActivity: (input, next) => next((input.activityType === 'reason' || input.activityType === 'runRecoveryTurn') ? {
      ...input, options: { ...input.options, heartbeatTimeout: '2 seconds',
        startToCloseTimeout: '12 seconds', scheduleToCloseTimeout: '12 seconds' },
    } : input),
  }],
});
