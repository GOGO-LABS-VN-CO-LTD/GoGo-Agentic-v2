import { setTimeout as delay } from 'node:timers/promises';
import type { readGoalHead } from '../persistence/commands.ts';
import type { PilotFenceQuery, PilotFenceResult } from './ingress.ts';

// A healthy prepare may outlive projection (e.g. a long planner turn). Its normal
// single query is still required. Only retries spend the remaining projection budget.
export function preLeaseFenceBound(signal: AbortSignal, projectionDeadline?: number): PilotFenceQuery {
  return projectionDeadline !== undefined && performance.now() < projectionDeadline
    ? { signal, deadline: projectionDeadline } : { signal };
}

type Head = Awaited<ReturnType<typeof readGoalHead>>;

export async function readPilotFence(read: () => Promise<Head>, check: (head: Head, bound: PilotFenceQuery) => Promise<PilotFenceResult>,
  bound: PilotFenceQuery) {
  const { signal, deadline } = bound;
  const live = () => !signal.aborted && (deadline === undefined || performance.now() < deadline);
  let first: Head | undefined;
  while (live()) {
    const head = await read();
    if (!live()) break;
    if (first && (head.workflow_key !== first.workflow_key || head.workflow_lineage !== first.workflow_lineage
        || head.workflow_sequence !== first.workflow_sequence || head.workflow_token !== first.workflow_token
        || head.recovery_generation !== first.recovery_generation)) return { result: 'moved' } as const;
    first ??= head;
    const result = await check(head, bound);
    if (!live()) break;
    if (result === 'match') return { result, head } as const;
    if (result === 'moved') return { result } as const;
    if (deadline === undefined) break;
    await delay(Math.min(150, Math.max(0, deadline - performance.now())), undefined, { signal })
      .catch(error => { if (!signal.aborted) throw error; });
  }
  return { result: 'indeterminate' } as const;
}
