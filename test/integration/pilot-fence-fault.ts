import assert from 'node:assert/strict';
import { AsyncLocalStorage } from 'node:async_hooks';
import type { MockTracker } from 'node:test';
import { status } from '@grpc/grpc-js';
import { WorkflowClient } from '@temporalio/client';
import { STATE_QUERY } from '../../src/temporal/workflows/protocol.ts';

// One fenced check: every STATE_QUERY it sends, in order.
export type FenceQueryAttempt = { queries: ('injected' | 'sent' | 'answered')[] };

// The first STATE_QUERY of a check run inside the returned context fails with a gRPC deadline.
// Queries outside the context (lease monitors, other checks) reach Temporal untouched.
export function injectFirstStateQueryFault(mock: MockTracker) {
  const context = new AsyncLocalStorage<FenceQueryAttempt>();
  type GetHandle = InstanceType<typeof WorkflowClient>['getHandle'];
  const getHandle = Reflect.get(WorkflowClient.prototype, 'getHandle');
  mock.method(WorkflowClient.prototype, 'getHandle', function (this: InstanceType<typeof WorkflowClient>,
    ...args: Parameters<GetHandle>) {
    const handle = getHandle.apply(this, args);
    const query = handle.query.bind(handle);
    handle.query = <Ret, Args extends unknown[] = []>(name: Parameters<typeof query<Ret, Args>>[0], ...args: Args) => {
      const attempt = context.getStore();
      if (!attempt || name !== STATE_QUERY) return query<Ret, Args>(name, ...args);
      const index = attempt.queries.length;
      if (index === 0) {
        attempt.queries.push('injected');
        return Promise.reject(Object.assign(new Error('fixture query deadline'), {
          code: status.DEADLINE_EXCEEDED, details: 'fixture query deadline',
        }));
      }
      attempt.queries.push('sent');
      return query<Ret, Args>(name, ...args).then(value => {
        attempt.queries[index] = 'answered';
        return value;
      });
    };
    return handle;
  });
  return context;
}

// The fault hit only the first query, and the check passed on a later Temporal answer. A real query
// that outlives the per-query cap is itself indeterminate and is retried until the lease deadline
// (#534), so the number of real queries depends on Temporal latency and is not a fixed count.
export function assertInjectedFenceRetry(attempt: FenceQueryAttempt) {
  assert.equal(attempt.queries[0], 'injected', attempt.queries.join());
  assert.equal(attempt.queries.filter(query => query === 'injected').length, 1, attempt.queries.join());
  assert.equal(attempt.queries.at(-1), 'answered', attempt.queries.join());
}
