import { ApplicationFailure, Context, heartbeat } from '@temporalio/activity';
import { WorkerControlSchema } from '../contracts/lifecycle.ts';
import type { WorkerControl } from '../contracts/lifecycle.ts';
import type { GoalPath } from '../contracts/scope.ts';
import type { GoalOrder } from './store.ts';
import { ensureEnvelope, goalRefSchema, reasoningAnchorSchema } from './wire.ts';
import type { ControlActivities, ReasoningActivities, ReasoningAnchor } from './workflows/protocol.ts';

type Outcome = Extract<WorkerControl, { kind: 'reasoned' }>;
type ReasoningInput = { path: GoalPath; commandId: string; expectedRevision: number; signal: AbortSignal; progress(): void };
export type RunReasoning = ((input: ReasoningInput) => Promise<Outcome | 'queued' | 'rejected' | 'reconciliation_required'>) & {
  relayNotices?: (environmentId: string, signal: AbortSignal) => Promise<void>;
  cancelWaiter?: (commandId: string) => void;
  prepare?: (input: ReasoningInput) => Promise<boolean | 'reconciliation_required'>;
};

async function bounded<T>(work: () => Promise<T>): Promise<T> {
  try {
    return ensureEnvelope(await work());
  } catch {
    // Do not attach the caught exception, raw inputs, logs or failure details.
    throw ApplicationFailure.retryable('Goal activity unavailable', 'GOAL_ACTIVITY_UNAVAILABLE');
  }
}

export function controlActivities(order: GoalOrder): ControlActivities {
  return {
    poll: input => bounded(() => order.poll(input)),
    commit: input => bounded(() => order.commit(input)),
    admit: input => bounded(() => order.admit(input)),
    timer: (input, wait) => bounded(() => order.timer(input, wait)),
    stall: input => bounded(() => order.stall(input)),
    fence: input => bounded(() => order.fence(goalRefSchema.parse(input))),
  };
}

export function reasoningActivities(order: GoalOrder, run: RunReasoning): ReasoningActivities {
  return {
    cancelWaiter: input => bounded(() => {
      const { ref, trigger } = reasoningAnchorSchema.parse(input);
      if (!trigger) throw new Error('missing_reasoning_trigger');
      run.cancelWaiter?.(`${ref.goal}/${trigger.sequence}`);
      return Promise.resolve();
    }),
    reason: async (input: ReasoningAnchor) => {
      const outcome = await bounded<Awaited<ReturnType<ReasoningActivities['reason']>> | 'uncertain'>(async () => {
        heartbeat();
        const expectedRevision = (input.trigger ?? input.cursor).sequence;
        const signal = Context.current().cancellationSignal;
        const args = { commandId: `${input.ref.goal}/${expectedRevision}`, expectedRevision, signal,
          progress: () => { heartbeat(); signal.throwIfAborted(); } };
        if (run.prepare) {
          const candidate = await order.candidate(input);
          if (candidate.status === 'uncertain') return 'uncertain';
          if (candidate.status !== 'ready') return 'queued';
          const prepared = await run.prepare({ ...args, path: candidate.path });
          if (prepared === 'reconciliation_required') return 'uncertain';
          if (!prepared) return 'queued';
        }
        signal.throwIfAborted();
        const claim = await order.claim(input);
        if (claim.status === 'busy' || claim.status === 'superseded') return 'queued';
        if (claim.status !== 'ready') return 'uncertain';
        const response = await run({ ...args, path: claim.path });
        if (response === 'queued' || response === 'rejected' || response === 'reconciliation_required') {
          const release = await order.defer(input);
          if (response === 'reconciliation_required') return 'uncertain';
          return response === 'rejected' ? 'superseded' : release;
        }
        signal.throwIfAborted();
        const result = WorkerControlSchema.parse(response);
        if (result.kind !== 'reasoned') throw new Error('invalid_reasoning_result');
        return order.finish(input, claim.path, result);
      });
      if (outcome === 'uncertain') {
        throw ApplicationFailure.nonRetryable('Goal reasoning requires reconciliation', 'GOAL_REASONING_FENCED');
      }
      return outcome;
    },
  };
}
