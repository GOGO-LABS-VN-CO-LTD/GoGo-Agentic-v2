import { asyncLocalStorage, Context } from '@temporalio/activity';
import type { Info } from '@temporalio/activity';
import { noopMetricMeter } from '@temporalio/common';
import type { Logger } from '@temporalio/common';

// The brain-real suite runs on node:alpine (musl). @temporalio/testing pulls @temporalio/worker,
// whose core-bridge ships only a glibc binary for arm64 Linux, so MockActivityEnvironment cannot
// load there. This runs a function inside a Temporal Activity context using @temporalio/activity
// only (pure JS), with the identity fields the trusted Brain composition reads. It is still not a
// Temporal server: receipts keep the harness label `mock_activity_environment`.
export type ActivityIdentity = { workflowId: string; runId: string; activityId: string; attempt: number };

const silent: Logger = { log() {}, trace() {}, debug() {}, info() {}, warn() {}, error() {} };

export function runInActivity<A extends unknown[], R>(identity: ActivityIdentity, fn: (...args: A) => Promise<R>, ...args: A): Promise<R> {
  const { workflowId, runId, activityId, attempt } = identity;
  // Only the fields the composition reads are real; the rest of Info is not used by it.
  const info = { workflowExecution: { workflowId, runId }, activityId, attempt } as unknown as Info;
  const controller = new AbortController();
  const cancelled = new Promise<never>(() => {});
  const context = new Context(info, cancelled, controller.signal, () => {}, undefined, silent, noopMetricMeter, {});
  return asyncLocalStorage.run(context, () => fn(...args));
}
