import { ApplicationFailure, Context, heartbeat } from '@temporalio/activity';
import { WorkerControlSchema } from '../contracts/lifecycle.ts';
import type { WorkerControl } from '../contracts/lifecycle.ts';
import type { GoalPath } from '../contracts/scope.ts';
import type { GoalOrder } from './store.ts';
import { ensureEnvelope, goalRefSchema } from './wire.ts';
import type { Anchor, ControlActivities, ReasoningActivities } from './workflows/protocol.ts';

type Outcome = Extract<WorkerControl, { kind: 'reasoned' }>;
export type RunReasoning = (input: {
  path: GoalPath; commandId: string; expectedRevision: number; signal: AbortSignal; progress(): void;
}) => Promise<Outcome | 'queued'>;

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
    reason: async (input: Anchor) => {
      const outcome = await bounded<Awaited<ReturnType<ReasoningActivities['reason']>> | 'uncertain'>(async () => {
        heartbeat();
        const claim = await order.claim(input);
        if (claim.status === 'busy' || claim.status === 'superseded') return 'queued';
        if (claim.status !== 'ready') return 'uncertain';
        const signal = Context.current().cancellationSignal;
        const commandId = `${input.ref.goal}/${input.cursor.sequence}`;
        signal.throwIfAborted();
        const response = await run({
          path: claim.path, commandId, expectedRevision: input.cursor.sequence, signal,
          progress: () => { heartbeat(); signal.throwIfAborted(); },
        });
        signal.throwIfAborted();
        if (response === 'queued') return order.defer(input);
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
