import {
  CancellationScope, condition, continueAsNew, defineQuery, defineSignal, isCancellation, patched,
  proxyActivities, setHandler, sleep, workflowInfo,
} from '@temporalio/workflow';
import { POLL_MS, reduce, shouldRollover, STATE_QUERY, terminal, WAKE_SIGNAL } from './protocol.ts';
import type { Anchor, ControlActivities, ReasoningActivities, Snapshot } from './protocol.ts';

export const goalWake = defineSignal<[number]>(WAKE_SIGNAL);
export const goalState = defineQuery<Snapshot>(STATE_QUERY);

type Start = { goal: string; reasoningQueue: string; continuation?: Snapshot };

export async function goalWorkflow(start: Start): Promise<void> {
  const state: Snapshot = start.continuation ?? {
    goal: start.goal, reasoningQueue: start.reasoningQueue, lineage: null,
    cursor: { sequence: 0, token: null }, phase: 'intake', wait: null, fence: false,
    pending: null, wake: 0, admission: false, reasoning: false, pausedFrom: null,
  };
  const lineage = state.lineage ?? workflowInfo().runId;
  state.lineage = lineage;
  const ref = { goal: state.goal, lineage };
  // Preserve this marker while compatible workers can replay these histories.
  const localHistoryLimits = patched('v2-goal-history-limits');
  if (!patched('v2-reasoning-trigger')) throw new Error('unsupported_reasoning_history: missing v2-reasoning-trigger');
  const control = proxyActivities<ControlActivities>({
    startToCloseTimeout: '10 seconds', scheduleToCloseTimeout: '45 seconds',
    retry: { maximumAttempts: 3, initialInterval: '1 second', maximumInterval: '5 seconds' },
  });
  const actions = proxyActivities<ReasoningActivities>({
    taskQueue: state.reasoningQueue, heartbeatTimeout: '5 seconds', startToCloseTimeout: '2 minutes',
    scheduleToCloseTimeout: '3 minutes', retry: { maximumAttempts: 3, initialInterval: '2 seconds', maximumInterval: '10 seconds' },
  });
  let work: { scope: CancellationScope; done: boolean; stalled: boolean; startSequence: number } | undefined;
  let nextReasoningAt = 0;
  setHandler(goalState, () => state);
  setHandler(goalWake, (sequence: number) => {
    if (Number.isSafeInteger(sequence) && sequence > state.wake) state.wake = sequence;
  });

  const anchor = (): Anchor => ({ ref, cursor: state.cursor });
  while (!terminal(state.phase)) {
    const scope = CancellationScope.current();
    const info = workflowInfo();
    if (!scope.consideredCancelled && (info.continueAsNewSuggested
        || (localHistoryLimits && shouldRollover(info.historyLength, info.historySize)))) {
      work?.scope.cancel();
      await continueAsNew<typeof goalWorkflow>({ goal: state.goal, reasoningQueue: state.reasoningQueue, continuation: state });
    }
    try {
      if (scope.consideredCancelled) await scope.cancelRequested;
      if (state.fence) {
        await condition(() => false, POLL_MS);
        continue;
      }
      const observedWake = state.wake;
      if (!state.pending) {
        const result = await control.poll(anchor());
        if (result.kind === 'fenced') {
          state.fence = true;
          work?.scope.cancel();
          continue;
        }
        if (result.kind === 'event') {
          state.pending = result;
          continue;
        }
      }
      if (state.pending) {
        const kind = state.pending.control.kind;
        const next = reduce(state, state.pending.control);
        const result = await control.commit({ ref, before: state.cursor, pending: state.pending, phase: next.phase,
          wait: next.wait, admission: next.admission });
        if (result.kind === 'fenced') {
          state.fence = true;
          work?.scope.cancel();
          continue;
        }
        if (state.reasoningTrigger && (kind === 'stop' || kind === 'cancel' || kind === 'stall'
            || kind === 'material_replan' || kind === 'reject') && patched('v2-reasoning-waiter-cleanup')) {
          work?.scope.cancel();
          await actions.cancelWaiter({ ...anchor(), trigger: state.reasoningTrigger });
        }
        if (!next.reasoning) next.reasoningTrigger = null;
        else if (kind === 'start_reasoning' || kind === 'start_approved_reasoning'
              || (kind === 'answer' && !state.reasoning) || kind === 'resume') next.reasoningTrigger = result.cursor;
        Object.assign(state, next, { cursor: result.cursor, pending: null });
        if (!state.reasoning && work) {
          work.scope.cancel();
          work = undefined;
        }
        continue;
      }
      if (state.admission) {
        if (await control.admit(anchor()) === 'ok') continue;
      }
      if (work?.done) {
        const stalled = work.stalled && state.reasoning && work.startSequence <= state.cursor.sequence;
        work = undefined;
        if (stalled) {
          await control.stall(anchor());
          continue;
        }
      }
      if (state.reasoning && !state.admission && !work && Date.now() >= nextReasoningAt) {
        const current = { scope: new CancellationScope(), done: false, stalled: false, startSequence: state.cursor.sequence };
        work = current;
        void current.scope.run(() => actions.reason(state.reasoningTrigger
          ? { ...anchor(), trigger: state.reasoningTrigger } : anchor())).then((result: Awaited<ReturnType<ReasoningActivities['reason']>>) => {
          current.stalled = result === 'superseded';
          if (result === 'queued' && work === current) nextReasoningAt = Date.now() + POLL_MS;
        }, () => {
          current.stalled = true;
        }).finally(() => { current.done = true; });
      }
      const remaining = state.phase === 'waiting_input' && state.wait ? state.wait.deadlineMs - Date.now() : POLL_MS;
      if (state.wait && state.phase === 'waiting_input' && remaining <= 0) {
        if (await control.timer(anchor(), state.wait) === 'ok') continue;
        await condition(() => state.wake !== observedWake, 1000);
        continue;
      }
      await condition(() => state.wake !== observedWake || work?.done === true, Math.min(POLL_MS, remaining));
    } catch (error) {
      if (!isCancellation(error)) {
        // Retry the same pending transition after a transient outage. The
        // Activity itself still has bounded attempts and timeouts.
        await sleep(POLL_MS).catch(() => undefined);
        continue;
      }
      work?.scope.cancel();
      await CancellationScope.nonCancellable(async () => {
        for (;;) {
          try {
            await control.fence(ref);
            if (state.reasoningTrigger && patched('v2-reasoning-waiter-cleanup')) {
              await actions.cancelWaiter({ ...anchor(), trigger: state.reasoningTrigger });
            }
            return;
          } catch {
            await sleep(POLL_MS);
          }
        }
      });
      throw error;
    }
  }
}
