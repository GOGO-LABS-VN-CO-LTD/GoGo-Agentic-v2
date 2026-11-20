import { workflowInfo } from '@temporalio/workflow';
import type { WorkflowInterceptorsFactory } from '@temporalio/workflow';
import { WAKE_SIGNAL } from '../../src/temporal/workflows/protocol.ts';

export const interceptors: WorkflowInterceptorsFactory = () => ({
  inbound: [{
    handleSignal(input, next) {
      // Exercise the production continue-as-new branch on a real server.
      if (input.signalName === WAKE_SIGNAL && input.args[0] === -1) {
        Object.assign(workflowInfo(), { continueAsNewSuggested: true });
      }
      return next(input);
    },
  }],
});
