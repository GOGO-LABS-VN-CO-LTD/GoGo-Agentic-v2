import { workflowInfo } from '@temporalio/workflow';
import type { WorkflowInterceptorsFactory } from '@temporalio/workflow';
import { WAKE_SIGNAL } from '../../src/temporal/workflows/protocol.ts';

export const interceptors: WorkflowInterceptorsFactory = () => {
  let rolloverRequested = false;
  return {
    inbound: [{
      handleSignal(input, next) {
        // Exercise the production continue-as-new branch on a real server.
        if (input.signalName === WAKE_SIGNAL && input.args[0] === -1) {
          rolloverRequested = true;
          Object.assign(workflowInfo(), { continueAsNewSuggested: true });
        }
        return next(input);
      },
    }],
    internals: [{
      activate(input, next) {
        // The SDK refreshes the suggestion on each activation. Keep it set while an activity is in flight.
        if (rolloverRequested) Object.assign(workflowInfo(), { continueAsNewSuggested: true });
        next(input);
      },
    }],
  };
};
