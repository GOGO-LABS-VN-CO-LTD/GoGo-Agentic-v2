import {
  ActivityFailure, ApplicationFailure, CancellationScope, condition, continueAsNew, defineQuery, defineSignal, isCancellation, log, patched,
  getExternalWorkflowHandle, proxyActivities, setHandler, uuid4, workflowInfo,
} from '@temporalio/workflow';
import { POLL_MS, REASONING_RECONCILIATION_REQUIRED, RECOVERY_POLL_MS, reduce, RETRY_FENCE_SIGNAL, shouldRollover, STATE_QUERY, terminal, WAKE_SIGNAL } from './protocol.ts';
import type { Anchor, BlockReason, ControlActivities, ReasoningActivities, ReasoningAnchor, Snapshot, WorkflowBlock } from './protocol.ts';
import { goalStartSchema, validateActivityReply, validateCommitReply } from './schema.ts';
import { recoveryDriver } from './recovery.ts';
import { retryTransition, TransitionBlocked } from './retry.ts';
import { activityDefaults } from './timing.ts';
import type { WorkflowTestTiming } from './timing.ts';

const goalWake = defineSignal<[number]>(WAKE_SIGNAL);
const goalRetryFence = defineSignal<[string]>(RETRY_FENCE_SIGNAL);
const goalState = defineQuery<Snapshot>(STATE_QUERY);

export type GoalStart = { goal: string; reasoningQueue: string; continuation?: Snapshot; cancelling?: boolean; planning?: 'claimed' };
type ReasoningWork = { scope: CancellationScope; done: boolean; stalled: boolean; failure?: TransitionBlocked; input: ReasoningAnchor };

export async function runGoal(input: unknown, testTiming?: WorkflowTestTiming): Promise<void> {
  const parsed = goalStartSchema.safeParse(input);
  if (!parsed.success) throw ApplicationFailure.nonRetryable('Invalid Goal workflow start', 'GOAL_INVALID_INPUT');
  const start = parsed.data;
  const state: Snapshot = start.continuation ?? {
    goal: start.goal, reasoningQueue: start.reasoningQueue, lineage: null,
    cursor: { sequence: 0, token: null }, phase: 'intake', wait: null, fence: false,
    pending: null, wake: 0, admission: false, reasoning: false, pausedFrom: null,
    ...(start.planning ? { planning: start.planning } : {}),
  };
  const lineage = state.lineage ?? workflowInfo().runId;
  state.lineage = lineage;
  const ref = { goal: state.goal, lineage };
  // Preserve this marker while compatible workers can replay these histories.
  const localHistoryLimits = patched('v2-goal-history-limits');
  if (!patched('v2-reasoning-trigger')) throw new Error('unsupported_reasoning_history: missing v2-reasoning-trigger');
  if (!patched('v2-workflow-retry-budget')) throw new Error('unsupported_workflow_retry_history: missing v2-workflow-retry-budget');
  if (patched('v2-goal-recovery-driver')) {
    return recoveryDriver(state, start.cancelling ?? false, { state: goalState, wake: goalWake }, testTiming);
  }
  const control = proxyActivities<ControlActivities>(activityDefaults.control);
  const actions = proxyActivities<ReasoningActivities>({
    taskQueue: state.reasoningQueue, ...activityDefaults.reasoning,
  });
  let work: ReasoningWork | undefined;
  let nextReasoningAt = 0;
  let nextReconciliationAt = 0;
  let repairWake = 0;
  setHandler(goalState, () => state.fence ? { ...state, admission: false } : state);
  setHandler(goalWake, (sequence: number) => {
    if (Number.isSafeInteger(sequence) && sequence > state.wake) state.wake = sequence;
  });
  setHandler(goalRetryFence, blockId => {
    // Unmarked histories could match an omitted ID before a block existed.
    if (state.blocked?.id === blockId && (state.blocked || !patched('v2-goal-retry-fence-block-id'))) {
      repairWake++;
      delete state.blockRetryAt;
    }
  });

  const anchor = (): Anchor => ({ ref, cursor: state.cursor });
  const stopWork = () => {
    work?.scope.cancel();
    work = undefined;
  };
  const beginBlock = (reason: BlockReason): WorkflowBlock => {
    const block = { id: uuid4(), reason };
    delete state.blockRetryAt;
    delete state.blockWriteFailure;
    Object.assign(state, { blocked: block, blockRecorded: false, fence: true });
    stopWork();
    return block;
  };
  const needsRollover = () => {
    const info = workflowInfo();
    return info.continueAsNewSuggested || (localHistoryLimits && shouldRollover(info.historyLength, info.historySize));
  };
  const rollover = (cancelling = false) => {
    stopWork();
    return continueAsNew<(start: GoalStart) => Promise<void>>({ goal: state.goal, reasoningQueue: state.reasoningQueue,
      continuation: state, ...(cancelling ? { cancelling } : {}) });
  };
  const persistBlock = async (block: WorkflowBlock, cancelling = false) => {
    while (!state.blockRecorded) {
      const retryAt = state.blockRetryAt;
      const redrive = () => state.blockRetryAt === undefined || needsRollover();
      if (retryAt === null) await condition(redrive);
      else if (retryAt !== undefined && retryAt > Date.now()) await condition(redrive, retryAt - Date.now());
      if (needsRollover() && patched('v2-bounded-fence-write')) await rollover(cancelling);
      const probe = state.blockRetryAt !== undefined;
      const observedRepair = repairWake;
      try {
        if (await retryTransition('fence', () => validateActivityReply('block', control.block(ref, block)), undefined, probe ? 1 : undefined) === 'fenced') {
          return 'fenced';
        }
        state.blockRecorded = true;
        delete state.blockWriteFailure;
        delete state.blockRetryAt;
      } catch (error) {
        if (!(error instanceof TransitionBlocked)) throw error;
        log.error('Goal fence could not be persisted', { blockId: block.id, reason: error.reason });
        if (!patched('v2-bounded-fence-write')) {
          // Match waits already present in histories produced by the previous bundle.
          if (patched('v2-goal-fence-recovery-timer')) {
            await condition(() => repairWake !== observedRepair, RECOVERY_POLL_MS);
            if (!cancelling) return 'retry';
          } else await condition(() => repairWake !== observedRepair);
          continue;
        }
        state.blockWriteFailure = error.reason;
        if (observedRepair === repairWake) {
          state.blockRetryAt = !probe && error.reason === 'GOAL_RETRY_BUDGET_EXHAUSTED' ? Date.now() + RECOVERY_POLL_MS : null;
        }
      }
    }
    return 'recorded';
  };
  // I6d 5b-2A (Q-B): a claimed Goal has no ordinary reasoning waiter, and its claimed-only poller refuses `cancelWaiter`;
  // under the marker the fence write is followed by the resume check, never a waiter cleanup.
  const claimedOrdinaryFenced = () => state.planning === 'claimed' && patched('telegram-claimed-ordinary-refused-v1');
  const cleanupWaiter = async () => {
    const trigger = state.reasoningTrigger;
    if (trigger && claimedOrdinaryFenced()) return;
    if (trigger && patched('v2-reasoning-waiter-cleanup')) {
      await retryTransition('cancelWaiter', () => validateActivityReply('cancelWaiter', actions.cancelWaiter({ ...anchor(), trigger })));
    }
  };
  const cleanupBlockedWaiter = async () => {
    try {
      await cleanupWaiter();
    } catch (error) {
      if (!(error instanceof TransitionBlocked)) throw error;
      log.error('Goal waiter cleanup failed while fenced', { reason: error.reason });
    }
  };
  // Continue-as-new starts a new root cancellation scope. Restore the service
  // cancellation before running any normal work in that execution.
  const root = CancellationScope.current();
  if (start.cancelling && !root.consideredCancelled) {
    await CancellationScope.nonCancellable(async () => {
      if (!patched('v2-restore-cancellation-via-activity')) {
        await getExternalWorkflowHandle(workflowInfo().workflowId).cancel();
        return;
      }
      while (!root.consideredCancelled) {
        const observedRepair = repairWake;
        try {
          await retryTransition('restoreCancellation', () => validateActivityReply('restoreCancellation', control.restoreCancellation()));
          return;
        } catch (error) {
          if (!(error instanceof TransitionBlocked)) throw error;
          log.error('Goal cancellation request could not be restored', { blockId: state.blocked?.id, reason: error.reason });
          await condition(() => root.consideredCancelled || repairWake !== observedRepair || needsRollover());
          if (!root.consideredCancelled && needsRollover()) await rollover(true);
        }
      }
    });
  }
  while (!terminal(state.phase) || state.fence || state.cursor.sequence < (state.recoveryThrough ?? 0)) {
    const scope = CancellationScope.current();
    if (!scope.consideredCancelled && !start.cancelling && needsRollover()) await rollover();
    try {
      if (scope.consideredCancelled || start.cancelling) await scope.cancelRequested;
      const reconciliationDelay = nextReconciliationAt - Date.now();
      if (reconciliationDelay > 0) await condition(() => false, reconciliationDelay);
      const block = state.blocked;
      if (block) {
        if (!state.blockRecorded) {
          const persisted = await persistBlock(block);
          if (persisted === 'retry') continue;
          if (persisted === 'fenced') {
            state.blocked = null;
            continue;
          }
          await cleanupBlockedWaiter();
        }
        const observedWake = state.wake;
        const observedRepair = repairWake;
        const woken = () => state.wake !== observedWake || repairWake !== observedRepair;
        let sequence: number | null;
        try {
          sequence = await retryTransition('resumeBlocked', () => validateActivityReply('resumeBlocked', control.resumeBlocked(ref, block.id)));
        } catch (error) {
          if (!(error instanceof TransitionBlocked)) throw error;
          log.error('Goal resume check failed', { blockId: block.id, reason: error.reason });
          await condition(woken);
          continue;
        }
        if (sequence === null) await condition(woken, POLL_MS);
        else {
          Object.assign(state, { fence: false, blocked: null, blockRecorded: false, recoveryThrough: sequence });
          delete state.reasoningRetry;
          delete state.reconciliationPending;
        }
        continue;
      }
      if (state.fence) {
        await condition(() => false);
        continue;
      }
      const observedWake = state.wake;
      if (!state.pending) {
        const result = await retryTransition('poll', () => validateActivityReply('poll', control.poll(anchor())));
        if (result.kind === 'fenced') {
          state.fence = true;
          stopWork();
          continue;
        }
        if (result.kind === 'event') {
          state.pending = result;
          continue;
        }
      }
      const pending = state.pending;
      if (pending) {
        const kind = pending.control.kind;
        const next = reduce(state, pending.control, true, false);
        const result = await retryTransition('commit', () => validateCommitReply(
          control.commit({ ref, before: state.cursor, pending, phase: next.phase, wait: next.wait, admission: next.admission }), pending.sequence));
        if (result.kind === 'fenced') {
          state.fence = true;
          stopWork();
          continue;
        }
        if (kind === 'stop' || kind === 'cancel' || kind === 'stall' || kind === 'material_replan' || kind === 'reject') {
          stopWork();
          if (kind !== 'stall' || !state.reconciliationPending) await cleanupWaiter();
        }
        if (!next.reasoning) next.reasoningTrigger = null;
        else if (kind === 'start_reasoning' || kind === 'start_approved_reasoning'
              || (kind === 'answer' && !state.reasoning) || kind === 'resume') next.reasoningTrigger = result.cursor;
        if (!next.reasoning || next.reasoningTrigger !== state.reasoningTrigger) {
          stopWork();
          delete next.reasoningRetry;
          delete state.reasoningRetry;
          delete next.reconciliationPending;
          delete state.reconciliationPending;
          next.stallPending = false;
        }
        Object.assign(state, next, { cursor: result.cursor, pending: null });
        if (result.cursor.sequence >= (state.recoveryThrough ?? Infinity)) delete state.recoveryThrough;
        continue;
      }
      if (work?.done && work.failure) {
        const { failure, input } = work;
        if (failure.reason !== 'GOAL_RETRY_BUDGET_EXHAUSTED' || !patched('v2-goal-read-exhausted-claim')) throw failure;
        const claim = await retryTransition('readReasoningClaim', () => validateActivityReply('readReasoningClaim', control.readReasoningClaim(input)));
        if (claim === 'unclaimed') {
          delete state.reasoningRetry;
          throw failure;
        }
        if (claim === 'running') state.reconciliationPending = true;
        delete state.reasoningRetry;
        stopWork();
        continue;
      }
      if (state.reconciliationPending) {
        if (await retryTransition('pauseForReconciliation', () => validateActivityReply('pauseForReconciliation', control.pauseForReconciliation(anchor()))) === 'blocked') {
          await condition(() => state.wake !== observedWake, POLL_MS);
        }
        continue;
      }
      if (state.admission) {
        if (await retryTransition('admit', () => validateActivityReply('admit', control.admit(anchor()))) === 'ok') continue;
      }
      if (work?.done) {
        state.stallPending = work.stalled && state.reasoning;
        work = undefined;
      }
      if (state.stallPending) {
        await retryTransition('stall', () => validateActivityReply('stall', control.stall(anchor())));
        state.stallPending = false;
        continue;
      }
      if (state.reasoning && !state.admission && !work && Date.now() >= nextReasoningAt) {
        // I6d 5b-2A (tgp1b-i6d5b2a-qab.md Q-B): a claimed Goal never runs ordinary reasoning on this driver either. The
        // marker is read only for a claimed snapshot, so every other history replays unchanged.
        if (claimedOrdinaryFenced()) {
          beginBlock('GOAL_REASONING_FENCED');
          continue;
        }
        const trigger = state.reasoningTrigger;
        const current: ReasoningWork = { scope: new CancellationScope(), done: false, stalled: false,
          input: trigger ? { ...anchor(), trigger } : anchor() };
        const progress = state.reasoningRetry ??= { failures: 0, retryAt: 0 };
        work = current;
        void current.scope.run(() => retryTransition('reason', async () => {
          try {
            return await validateActivityReply('reason', actions.reason(trigger ? { ...anchor(), trigger } : anchor()));
          } catch (error) {
            if (error instanceof ActivityFailure && error.cause instanceof ApplicationFailure
                && error.cause.type === REASONING_RECONCILIATION_REQUIRED) return 'reconciliation_required';
            throw error;
          }
        }, progress)).then(result => {
          const reconcile = result === 'reconciliation_required' && patched('v2-ordered-reconciliation-notice');
          current.stalled = result === 'superseded' || (result === 'reconciliation_required' && !reconcile);
          if (work === current) {
            if (reconcile) state.reconciliationPending = true;
            delete state.reasoningRetry;
            if (result === 'queued') nextReasoningAt = Date.now() + POLL_MS;
          }
        }, (error: unknown) => {
          if (error instanceof TransitionBlocked) current.failure = error;
        }).finally(() => { current.done = true; });
      }
      const remaining = state.phase === 'waiting_input' && state.wait ? state.wait.deadlineMs - Date.now() : POLL_MS;
      if (state.wait && state.phase === 'waiting_input' && remaining <= 0) {
        const wait = state.wait;
        if (await retryTransition('timer', () => validateActivityReply('timer', control.timer(anchor(), wait))) === 'ok') continue;
        await condition(() => state.wake !== observedWake, 1000);
        continue;
      }
      await condition(() => state.wake !== observedWake || work?.done === true, Math.min(POLL_MS, remaining));
    } catch (error) {
      if (error instanceof TransitionBlocked) {
        if (!patched('v2-bounded-claim-recovery') && (state.reconciliationPending
            || (state.reasoningRetry?.reason === 'GOAL_RETRY_BUDGET_EXHAUSTED' && patched('v2-goal-recover-claim-read')))) {
          log.error('Goal reasoning reconciliation is waiting for the control store', { reason: error.reason });
          nextReconciliationAt = Date.now() + RECOVERY_POLL_MS;
          continue;
        }
        beginBlock(error.reason);
        continue;
      }
      if (!isCancellation(error)) throw error;
      await CancellationScope.nonCancellable(async () => {
        const previous = state.blocked;
        if (previous && previous.reason !== 'GOAL_WORKFLOW_CANCELLED' && !state.blockRecorded && patched('v2-bounded-fence-write')) {
          await persistBlock(previous, true);
        }
        const block = previous?.reason === 'GOAL_WORKFLOW_CANCELLED' ? previous : beginBlock('GOAL_WORKFLOW_CANCELLED');
        await persistBlock(block, true);
        await cleanupBlockedWaiter();
      });
      throw error;
    }
  }
}
