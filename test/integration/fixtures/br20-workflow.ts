import {
  ActivityCancellationType, CancellationScope, condition, defineQuery, defineSignal, isCancellation, proxyActivities, setHandler,
} from '@temporalio/workflow';

export const goalState = defineQuery<string>('goalState');
export const finish = defineSignal('finish');

const { work } = proxyActivities<{ work(): Promise<string> }>({
  activityId: 'br20-work',
  startToCloseTimeout: '45 seconds',
  heartbeatTimeout: '15 seconds',
  retry: { maximumAttempts: 2, initialInterval: '1 second' },
});

export async function br20Workflow() {
  let state = 'working';
  let finished = false;
  setHandler(goalState, () => state);
  setHandler(finish, () => { finished = true; });
  const result = await work();
  state = 'worked';
  await condition(() => finished);
  return result;
}

export function br20ResetWorkflow() {
  return 'reset-source';
}

export function br20FailTaskWorkflow() {
  throw new Error('br20-fixture-workflow-task-failure');
}

const { waitForCancellation } = proxyActivities<{ waitForCancellation(): Promise<never> }>({
  activityId: 'br20-cancel',
  startToCloseTimeout: '45 seconds',
  heartbeatTimeout: '15 seconds',
  cancellationType: ActivityCancellationType.WAIT_CANCELLATION_COMPLETED,
});

export async function br20CancelWorkflow() {
  const scope = new CancellationScope();
  setHandler(defineSignal('cancelActivity'), () => scope.cancel());
  try {
    await scope.run(waitForCancellation);
    throw new Error('br20 fixture Activity unexpectedly returned');
  } catch (error) {
    if (!isCancellation(error)) throw error;
  }
  return 'br20-canceled';
}
