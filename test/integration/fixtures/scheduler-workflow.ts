import { proxyActivities } from '@temporalio/workflow';
import type { SchedulerRequest } from '../../../src/scheduler/claim.ts';
import type { schedulerClaimActivities } from '../../../src/temporal/scheduler-claim.ts';

const activities = proxyActivities<ReturnType<typeof schedulerClaimActivities>>({
  startToCloseTimeout: '15 seconds', retry: { initialInterval: '100 milliseconds', maximumAttempts: 2 },
});

export async function schedulerClaimWorkflow(input: SchedulerRequest) {
  const claim = await activities.claimScheduledTask(input);
  return { claim, admitted: claim !== null && await activities.admitScheduledTask(claim) };
}

const successor = proxyActivities<{ resumePilotClaim(): Promise<{ result: unknown; received: unknown }> }>({
  startToCloseTimeout: '60 seconds', retry: { initialInterval: '2 seconds', maximumAttempts: 2 },
});

export function pilotClaimSuccessorWorkflow() {
  return successor.resumePilotClaim();
}
