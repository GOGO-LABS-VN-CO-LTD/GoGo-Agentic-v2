import { activityInfo } from '@temporalio/activity';
import { canonicalDigest } from '../contracts/digests.ts';
import type { TenantContext } from '../contracts/identity.ts';
import type { Scheduler, SchedulerClaim, SchedulerRequest } from '../scheduler/claim.ts';

// Registered only by the Temporal integration fixture. A production execution caller must
// bind the returned claim's requestId to ExecutionRequest.claimRequestId and use only its own ID.
export function schedulerClaimActivities(scheduler: Scheduler, context: TenantContext) {
  return {
    claimScheduledTask(input: SchedulerRequest) {
      const { activityId, workflowExecution, namespace } = activityInfo();
      // An Activity retry keeps its identity even if another worker receives it.
      if (!workflowExecution) throw new Error('Scheduler claim requires a Workflow execution');
      const { workflowId, runId } = workflowExecution;
      const requestId = canonicalDigest({ workflowNamespace: namespace, workflowExecution: { workflowId, runId }, activityId });
      return scheduler.claim(context, input, requestId);
    },
    admitScheduledTask(claim: SchedulerClaim) {
      return scheduler.admit(context, claim);
    },
  };
}
