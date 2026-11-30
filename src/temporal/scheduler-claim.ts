import { activityInfo } from '@temporalio/activity';
import { canonicalDigest } from '../contracts/digests.ts';
import type { TenantContext } from '../contracts/identity.ts';
import type { Scheduler, SchedulerClaim, SchedulerRequest } from '../scheduler/claim.ts';

export function schedulerClaimActivities(scheduler: Scheduler, context: TenantContext) {
  return {
    claimScheduledTask(input: SchedulerRequest) {
      const { activityId, workflowExecution, workflowNamespace } = activityInfo();
      // An Activity retry keeps its identity even if another worker receives it.
      const requestId = canonicalDigest({ workflowNamespace, workflowExecution, activityId });
      return scheduler.claim(context, input, requestId);
    },
    admitScheduledTask(claim: SchedulerClaim) {
      return scheduler.admit(context, claim);
    },
  };
}
