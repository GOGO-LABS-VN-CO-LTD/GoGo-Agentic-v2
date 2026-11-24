import type { BrainInvocation } from '../../src/brain/invocation.ts';

export const invocationVector: BrainInvocation = {
  environmentId: 'dev-fixture', callerScopeId: 'organization|gogo|main|mobile', goalId: 'goal',
  workflowId: 'wf-漢', runId: 'run-é', activityId: 'a🧠', attempt: 513,
  participantId: 'builder:qa', deliveryAttemptId: 'delivery-1', brainScopeId: 'organization|gogo||', brainId: 'brain',
};
export const invocationHex = '676f676f2e627261696e2e726561642e696e766f636174696f6e2e7631000000000b6465762d66697874757265'
  + '0000001d6f7267616e697a6174696f6e7c676f676f7c6d61696e7c6d6f62696c6500000004676f616c0000000677662de6bca2'
  + '0000000672756e2dc3a90000000561f09fa7a0000002010000000a6275696c6465723a71610000000a64656c69766572792d31'
  + '000000136f7267616e697a6174696f6e7c676f676f7c7c00000005627261696e';
export const invocationHash = '6fad38b09bba7cbddd299a8b849bba244fe0b96e5bb9e88ee35af333303fe404';
