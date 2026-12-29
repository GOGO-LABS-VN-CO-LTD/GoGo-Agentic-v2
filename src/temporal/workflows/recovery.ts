import { CancellationScope, condition, continueAsNew, defineSignal, isCancellation, log, patched, proxyActivities, setHandler, uuid4, workflowInfo } from '@temporalio/workflow';
import type { QueryDefinition, SignalDefinition } from '@temporalio/workflow';
import { POLL_MS, RECOVERY_POLL_MS, REDRIVE_SIGNAL, reduce, shouldRollover, terminal } from './protocol.ts';
import type { Anchor, BlockReason, ClaimedActivities, ControlActivities, Incident, InvocationBudget, Operation, Pending, Recovery, RecoveryActivities,
  RecoveryFailure, RecoveryProgress, Snapshot, Turn } from './protocol.ts';
import { validateActivityReply, validateCommitReply } from './schema.ts';
import { claimedDue, claimedNext, recordClaimedFailure, recordClaimedStep } from './claimed-planning.ts';
import type { ClaimedStepAsk } from './claimed-planning.ts';
import { nextInvocationFailure, transitionRetry, workflowFailure } from './retry.ts';
import type { GoalStart } from './goal-driver.ts';
import { activityDefaults } from './timing.ts';
import type { WorkflowTestTiming } from './timing.ts';

export type RecoveryRedrive = { incidentId: string; parkGeneration: number };
export const goalRedrive = defineSignal<[RecoveryRedrive]>(REDRIVE_SIGNAL);
type Frame = { operation: Operation; budget: InvocationBudget };
const initialBudget: InvocationBudget = { failures: 0, warned: false, eligibleAt: 0, probeUsed: false };
const divergence: RecoveryFailure = { kind: 'permanent', reason: 'GOAL_RESTORE_DIVERGENCE' };

function progress(state: Recovery): RecoveryProgress {
  const fields: RecoveryProgress = { ...state };
  const transient = fields as Partial<Record<'kind' | 'operation' | 'budget' | 'action' | 'failure' | 'probeAt' | 'redriven', unknown>>;
  delete transient.kind;
  delete transient.operation;
  delete transient.budget;
  delete transient.action;
  delete transient.failure;
  delete transient.probeAt;
  delete transient.redriven;
  return fields;
}

export async function recoveryDriver(state: Snapshot, carriedCancellation: boolean, handlers: {
  state: QueryDefinition<Snapshot, []>;
  wake: SignalDefinition<[number]>;
}, testTiming?: WorkflowTestTiming): Promise<void> {
  const ref = { goal: state.goal, lineage: state.lineage ?? workflowInfo().runId };
  const anchor = (): Anchor => ({ ref, cursor: state.cursor });
  const root = CancellationScope.current();
  const pollMs = testTiming?.pollMs ?? POLL_MS;
  const recoveryProbeMs = testTiming?.recoveryProbeMs ?? RECOVERY_POLL_MS;
  const control = proxyActivities<ControlActivities & RecoveryActivities>({
    ...activityDefaults.control, ...testTiming?.control, retry: { ...activityDefaults.control.retry, ...testTiming?.controlRetry },
  });
  const reasoning = proxyActivities<RecoveryActivities>({
    taskQueue: state.reasoningQueue, ...activityDefaults.reasoning, ...testTiming?.reasoning,
    retry: { ...activityDefaults.reasoning.retry, ...testTiming?.reasoningRetry },
  });
  const cleanup = proxyActivities<RecoveryActivities>({
    taskQueue: state.reasoningQueue, ...activityDefaults.cleanup,
  });
  // TGP-P1b I6c-3 step 3 (tgp1b-i6c-design.md §3): a Goal started on the claimed planning path (pinned in the snapshot
  // at start) plans through the claimed steps on the reasoning queue, under this marker. A history without the snapshot
  // field never calls it, so pilot and earlier histories replay unchanged.
  const claimedPath = state.planning === 'claimed' && patched('telegram-claimed-planning-v1');
  // I6d 5b-2A (tgp1b-i6d5b2a-qab.md Q-B): a claimed Goal plans only through the claimed steps. Under this marker an ordinary
  // reasoning trigger (start_reasoning, start_approved_reasoning) records a durable hard incident GOAL_REASONING_FENCED
  // before any turn exists, and the shared dispatch never schedules runRecoveryTurn for it (retry and redrive included).
  // Inspection and readback of a turn dispatched before the marker are unchanged; a history without it replays unchanged.
  // Read only where ordinary work would start, so a claimed Goal that never meets an ordinary trigger records no marker.
  const claimedOrdinaryFenced = () => claimedPath && patched('telegram-claimed-ordinary-refused-v1');
  const claimed = proxyActivities<ClaimedActivities>({
    taskQueue: state.reasoningQueue, ...activityDefaults.reasoning, ...testTiming?.reasoning,
    retry: { ...activityDefaults.reasoning.retry, ...testTiming?.reasoningRetry },
  });

  let current: Recovery = state.recovery ?? { kind: 'Active', generation: 0, parkGeneration: 0 };
  const legacy = !state.recovery;
  const legacyNoticeRecorded = state.blockRecorded;
  const transition = (next: Recovery) => { state.recovery = current = next; };
  const fields = () => progress(current);
  const quiescent = (updated = fields()) => transition({ ...updated,
    kind: updated.cancelIntent ? 'ClosingCancellation' : updated.through ? 'CatchingUp' : 'Active' });
  const begin = (operation: Operation, reason: BlockReason, mode: Incident['mode'], turn?: Turn, retained?: Incident['retained'], inspectRequired = false) => {
    const generation = current.generation + 1;
    const incident: Incident = { id: mode === 'cancellation' || mode === 'restore' ? uuid4() : turn?.incidentId ?? uuid4(),
      reason, generation, mode, operation: operation.kind, ...(turn ? { turn } : {}), ...(retained ? { retained } : {}), ...(inspectRequired ? { inspectRequired } : {}),
      hold: false, notice: null };
    if (current.incident && current.incident.id !== incident.id) current.priorIncident = current.incident;
    delete current.reasonOperation;
    delete current.reasonBudget;
    delete current.through;
    delete current.inspection;
    delete current.fenceProbeUsed;
    transition({ ...fields(), generation, incident, kind: 'Recording', operation: { kind: 'hold', ref, incident } });
  };
  if (legacy) {
    const ambiguous = state.fence && !state.blocked || state.reasoning || !!state.reasoningRetry || !!state.stallPending
      || !!state.reconciliationPending;
    const blocked = state.blocked;
    const deadline = state.blockRetryAt;
    const failure = state.blockWriteFailure;
    const through = state.recoveryThrough;
    delete state.blocked;
    delete state.blockRecorded;
    delete state.blockRetryAt;
    delete state.blockWriteFailure;
    delete state.reasoningRetry;
    delete state.stallPending;
    delete state.reconciliationPending;
    delete state.recoveryThrough;
    state.fence = false;
    if (through) current.through = through;
    if (blocked || ambiguous) {
      const operation = { kind: 'poll', anchor: anchor() } as const;
      begin(operation, blocked?.reason ?? 'GOAL_RESTORE_DIVERGENCE', ambiguous ? 'restore' :
        blocked?.reason === 'GOAL_WORKFLOW_CANCELLED' ? 'cancellation' : 'hard');
      const incident = current.incident;
      if (blocked && incident) {
        incident.id = blocked.id;
        incident.legacyReceipt = true;
        if (legacyNoticeRecorded) incident.hold = true;
        if (deadline !== undefined) {
          transition({ ...fields(), kind: 'Parked', parkGeneration: 1, operation: { kind: 'hold', ref, incident }, action: 'redrive',
            failure: { kind: deadline === null ? 'permanent' : 'transient', reason: failure ?? incident.reason },
            ...(deadline === null ? {} : { probeAt: deadline }) });
        }
      }
    }
  }
  if (carriedCancellation) current.cancelIntent = true;
  if (current.cancelIntent && current.kind === 'Parked' && current.action === 'disposition') quiescent();
  state.recovery = current;

  setHandler(handlers.state, () => {
    const incident = current.incident;
    const fenced = incident?.mode !== undefined && incident.mode !== 'readback' && !current.through;
    return fenced ? { ...state, fence: true, admission: false } : state;
  });
  setHandler(handlers.wake, sequence => {
    if (Number.isSafeInteger(sequence) && sequence > state.wake) state.wake = sequence;
  });
  setHandler(goalRedrive, request => {
    if (current.kind === 'Parked' && current.action === 'redrive' && request?.incidentId === current.incident?.id
        && request?.parkGeneration === current.parkGeneration && !current.redriven) current.redriven = true;
  });

  const rollover = () => {
    const { continueAsNewSuggested, historyLength, historySize } = workflowInfo();
    return continueAsNewSuggested || shouldRollover(historyLength, historySize, testTiming?.rolloverEvents);
  };
  const continueRun = () => continueAsNew<(start: GoalStart & { testTiming?: WorkflowTestTiming }) => Promise<void>>({
    goal: state.goal, reasoningQueue: state.reasoningQueue, continuation: state, ...(testTiming && { testTiming }),
  });
  const fenceFreshTurn = () => {
    if (current.turn || !claimedOrdinaryFenced()) return false;
    begin({ kind: 'poll', anchor: anchor() }, 'GOAL_REASONING_FENCED', 'hard');
    return true;
  };
  const newTurn = (trigger: Turn['trigger']) => {
    const generation = ++current.generation;
    current.turn = { trigger, generation, incidentId: uuid4() };
  };
  // One claimed step: its reply is recorded in the snapshot (claimed-planning.ts recordClaimedStep). Not before the step is
  // due: its retry backoff and, for a synthesis readback, the live lease's check (a wake re-runs the lifecycle but never
  // moves either deadline). A failure after the activity's own SDK retries (transport, worker restart, timeout) is one
  // failure of this exact ask in the workflow's invocation budget (retry.ts transitionRetry: four invocations, 1/2/4 s),
  // persisted in the snapshot; the last one records the attempt's terminal park (tgp1b-step3-gaps-decision.md 1). Service
  // cancellation reaches the activity (it heartbeats) and propagates.
  const claimedStep = async (ask: ClaimedStepAsk, observedWake: number) => {
    state.claimedPlanning ??= { attemptId: null, park: null, create: ask.create };
    const due = claimedDue(state.claimedPlanning, ask);
    if (due > Date.now()) {
      await condition(() => state.wake !== observedWake || rollover(), due - Date.now());
      return;
    }
    try {
      const reply = await validateActivityReply('claimedPlanningStep', claimed.claimedPlanningStep(ref, ask));
      const before = state.claimedPlanning;
      state.claimedPlanning = recordClaimedStep(before, ask, reply, Date.now());
      // No progress (a readback still pending): ask again only after the poll interval, a wake or a rollover.
      if (state.claimedPlanning === before) await condition(() => state.wake !== observedWake || rollover(), pollMs);
    } catch (error) {
      if (isCancellation(error) || root.consideredCancelled) throw error;
      log.warn('Goal claimed planning step failed', { step: ask.kind });
      // Tests may shorten the delays (testTiming.invocation, as for the other invocation budgets); the count stays four.
      const delays = testTiming?.invocation ?? transitionRetry;
      state.claimedPlanning = recordClaimedFailure(state.claimedPlanning, ask, Date.now(),
        { attempts: transitionRetry.attempts, initialDelayMs: delays.initialDelayMs, maxDelayMs: delays.maxDelayMs });
    }
  };
  let task: { scope: CancellationScope; operation: NonNullable<RecoveryProgress['reasonOperation']>;
    outcome?: 'complete' | 'superseded' | 'queued' | 'deferred'; failure?: RecoveryFailure } | undefined;

  const inspect = (operation: NonNullable<RecoveryProgress['reasonOperation']>, failure: RecoveryFailure,
    abandoned: boolean, retry?: Frame, source?: Operation) => {
    task?.scope.cancel();
    task = undefined;
    delete current.reasonOperation;
    delete current.reasonBudget;
    const input = { kind: 'inspect', anchor: operation.anchor, turn: operation.turn, seal: !retry } as const;
    transition({ ...fields(), inspection: { reason: failure.reason, abandoned, ...(source ? { source } : {}), ...(retry ? { retry } : {}) },
      kind: 'InspectingTurn', operation: input });
  };
  const park = (operation: Operation, failure: RecoveryFailure, action: 'redrive' | 'disposition' | 'joint_restore', probeAt?: number) => {
    transition({ ...fields(), kind: 'Parked', parkGeneration: current.parkGeneration + 1, operation, failure, action,
      ...(probeAt === undefined ? {} : { probeAt }) });
  };
  const fail = (operation: Operation, failure: RecoveryFailure, budget: InvocationBudget) => {
    const next = failure.kind === 'transient' ? nextInvocationFailure(budget, operation, Date.now(), testTiming?.invocation) : budget;
    if (operation.kind === 'reason') {
      inspect(operation, failure, false, failure.kind === 'transient' && next.failures < transitionRetry.attempts
        ? { operation, budget: next } : undefined);
    } else if (failure.kind === 'transient' && next.failures < transitionRetry.attempts && !next.probeUsed) {
      transition({ ...fields(), kind: 'Retrying', operation, budget: next });
    } else if (current.incident) {
      if (operation.kind === 'inspect') current.readback = operation.turn;
      park(operation, failure, 'redrive', (operation.kind === 'hold' || operation.kind === 'record')
        && failure.kind === 'transient' && !budget.probeUsed && !current.fenceProbeUsed ? Date.now() + recoveryProbeMs : undefined);
    } else if (operation.kind === 'inspect') {
      current.readback = operation.turn;
      current.afterRecording = { operation: { ...operation, seal: true }, failure };
      begin(current.inspection?.source ?? operation, current.inspection?.reason ?? failure.reason, 'readback', operation.turn, undefined, true);
    } else if (operation.kind === 'cleanup') {
      current.afterRecording = { operation, failure };
      begin(operation, failure.reason, 'hard', operation.turn);
    } else if (task || current.turn) {
      const turn = task?.operation.turn ?? current.turn;
      if (!turn) throw new Error('missing_recovery_turn');
      const interrupted = task?.operation ?? current.reasonOperation ?? { kind: 'reason' as const, anchor: anchor(), turn };
      current.readback = interrupted.turn;
      inspect(interrupted, failure, false, undefined, operation);
    } else {
      begin(operation, failure.reason, 'hard');
    }
  };

  const advance = async (operation: Operation) => {
    switch (operation.kind) {
      case 'poll': {
        const result = await validateActivityReply('poll', control.poll(operation.anchor));
        const promised = Math.max(current.through ?? 0, current.afterNotice ?? 0);
        if (result.kind === 'fenced' || (result.kind === 'idle' && promised > state.cursor.sequence)) {
          begin(operation, divergence.reason, 'restore');
          return { kind: 'fenced' } as const;
        }
        if (result.kind === 'event') state.pending = result;
        return result;
      }
      case 'commit': {
        const { step } = operation;
        const result = await validateCommitReply(control.commit(step), step.pending.sequence);
        if (result.kind === 'fenced') {
          begin(operation, divergence.reason, 'restore');
          break;
        }
        const next = reduceStep(step.pending);
        const kind = step.pending.control.kind;
        if (!next.reasoning) next.reasoningTrigger = null;
        else if (kind === 'start_reasoning' || kind === 'start_approved_reasoning' || kind === 'resume'
            || (kind === 'answer' && !state.reasoning)) next.reasoningTrigger = result.cursor;
        const prior = current.turn;
        if (!next.reasoning && prior) {
          delete current.turn;
          if (kind === 'reasoned') {
            task?.scope.cancel();
            task = undefined;
            delete current.reasonOperation;
            delete current.reasonBudget;
          }
          const heldForReadback = current.incident?.mode === 'readback' && current.incident.turn?.generation === prior.generation;
          if (kind !== 'reasoned' && !heldForReadback) {
            const interrupted = task?.operation ?? current.reasonOperation ?? { kind: 'reason' as const, anchor: { ref, cursor: step.before }, turn: prior };
            current.cleanup = { anchor: interrupted.anchor, turn: prior };
            inspect(interrupted, { kind: 'uncertain', reason: 'GOAL_REASONING_RECONCILIATION_REQUIRED' }, true);
            // Keep the stop pending until inspection and waiter retirement finish.
            // Reapplying this exact step verifies its existing projection receipt.
            if (kind === 'stop' && patched('v2-stop-retires-recovery-waiter')) break;
          }
        }
        Object.assign(state, next, { cursor: result.cursor, pending: null, recovery: current });
        if (next.reasoning && next.reasoningTrigger && (next.reasoningTrigger.sequence !== prior?.trigger.sequence
            || next.reasoningTrigger.token !== prior?.trigger.token)) {
          delete current.nextTurnAt;
          // Older histories allocated here, polled again, then fenced at dispatch.
          // Preserve that command order unless this commit records the new patch.
          if (!prior && !current.incident && !current.through && claimedPath
              && patched('telegram-claimed-turn-allocation-v2') && fenceFreshTurn()) break;
          newTurn(next.reasoningTrigger);
        }
        break;
      }
      case 'admit':
      case 'timer': {
        const wake = state.wake;
        const result = operation.kind === 'admit' ? await validateActivityReply('recoveryAdmit', control.recoveryAdmit(operation.anchor))
          : await validateActivityReply('recoveryTimer', control.recoveryTimer(operation.anchor, operation.wait));
        if (result.kind === 'integrity_failure') begin(operation, divergence.reason, 'restore');
        if (result.kind === 'authorization_expired' && patched('v2-goal-authorization-wait')) {
          begin(operation, 'GOAL_AUTHORIZATION_EXPIRED', 'hard');
        }
        if (result.kind === 'disposition_required') {
          if (result.reason) begin(operation, result.reason, 'hard');
          else begin(operation, divergence.reason, 'restore');
        }
        if (result.kind === 'awaiting_authorization') await condition(() => state.wake !== wake || rollover(), pollMs);
        if (result.kind === 'not_due') await condition(() => state.wake !== wake || rollover(),
          Math.min(pollMs, Math.max(1000, result.eligibleAt - Date.now())));
        break;
      }
      case 'inspect': {
        const result = await validateActivityReply('inspectTurn', control.inspectTurn(operation.anchor, operation.turn, operation.seal));
        if (current.incident?.inspectRequired) {
          const retained = result.kind === 'readback' ? result.retained
            : { sequence: operation.turn.trigger.sequence, generation: operation.turn.generation };
          if (!retained) {
            park(operation, { kind: 'uncertain', reason: 'GOAL_REASONING_RECONCILIATION_REQUIRED' }, 'redrive');
            break;
          }
          const incident = { ...current.incident, retained, inspectRequired: false };
          const refinement = { kind: 'hold', ref, incident } as const;
          transition({ ...fields(), incident, kind: 'Recording', operation: refinement });
          break;
        }
        const inspection = current.inspection;
        delete current.inspection;
        const source = inspection?.source ?? { kind: 'reason' as const, anchor: operation.anchor, turn: operation.turn };
        if (result.kind === 'readback') {
          current.readback = operation.turn;
          if (current.cancelIntent || !result.retained) current.cleanup ??= { anchor: operation.anchor, turn: operation.turn };
          if (!result.retained) {
            const failure = { kind: 'uncertain', reason: 'GOAL_REASONING_RECONCILIATION_REQUIRED' } as const;
            current.afterRecording = { operation: { ...operation, seal: true }, failure };
          }
          if (current.cancelIntent && !current.incident) {
            begin(operation, 'GOAL_WORKFLOW_CANCELLED', 'cancellation', operation.turn, result.retained, !result.retained);
          } else {
            const reason = inspection?.reason;
            begin(source, reason && (inspection?.source || reason !== 'GOAL_RETRY_BUDGET_EXHAUSTED') ? reason : 'GOAL_REASONING_RECONCILIATION_REQUIRED',
              'readback', operation.turn, result.retained, !result.retained);
          }
        } else if (current.cancelIntent && inspection?.reason === 'GOAL_WORKFLOW_CANCELLED') {
          begin(operation, 'GOAL_WORKFLOW_CANCELLED', 'cancellation', operation.turn,
            result.kind === 'unclaimed' ? { sequence: operation.turn.trigger.sequence, generation: operation.turn.generation } : undefined);
        } else if (result.kind === 'completed') {
          if (inspection?.source) begin(source, inspection.reason, 'hard', operation.turn);
          else current.through = Math.max(current.through ?? 0, result.sequence);
        } else if (result.kind === 'unclaimed' && inspection?.retry) {
          transition({ ...fields(), kind: 'Retrying', ...inspection.retry });
        } else if (result.kind === 'unclaimed' && !inspection?.abandoned) {
          const reason = inspection?.reason ?? 'GOAL_RETRY_BUDGET_EXHAUSTED';
          const mode = reason === 'GOAL_REASONING_RECONCILIATION_REQUIRED' ? 'readback' : 'hard';
          begin(source, reason, mode, operation.turn,
            { sequence: operation.turn.trigger.sequence, generation: operation.turn.generation });
        }
        break;
      }
      case 'hold': {
        const result = await validateActivityReply('holdRecovery', control.holdRecovery(operation.ref, operation.incident));
        if (typeof result === 'object') {
          if (operation.incident.reason !== 'GOAL_AUTHORIZATION_EXPIRED' || result.sequence <= state.cursor.sequence) {
            park(operation, divergence, 'joint_restore');
            break;
          }
          delete current.incident;
          quiescent({ ...fields(), through: result.sequence });
        } else if (result === 'conflict' || (result === 'stale' &&
            !(operation.incident.legacyReceipt && operation.incident.mode === 'hard'))) park(operation, divergence, 'joint_restore');
        else if (result === 'stale') {
          // A disposition may commit before the reply. Verify the record and
          // lookup against this incident before catching up.
          transition({ ...fields(), kind: 'Recording', operation: { kind: 'record', ref, incident: operation.incident } });
        } else {
          const incident = { ...operation.incident, hold: true };
          if (incident.notice) quiescent({ ...fields(), incident });
          else transition({ ...fields(), incident, kind: 'Recording', operation: { kind: 'record', ref, incident } });
        }
        break;
      }
      case 'record': {
        const result = await validateActivityReply('recordRecovery', control.recordRecovery(operation.ref, operation.incident));
        if (result.kind === 'conflict') park(operation, divergence, 'joint_restore');
        else {
          const incident = { ...operation.incident, notice: result.eventId };
          current.incident = incident;
          current.afterNotice = result.sequence;
          const deferred = current.afterRecording;
          if (deferred) {
            delete current.afterRecording;
            park(deferred.operation, deferred.failure, 'redrive');
          } else if (incident.mode === 'restore') park({ kind: 'lookup', ref, incident }, divergence, 'joint_restore');
        }
        break;
      }
      case 'lookup': {
        const sequence = await validateActivityReply('lookupRecovery', control.lookupRecovery(operation.ref, operation.incident));
        if (sequence === 'conflict') park(operation, divergence, 'joint_restore');
        else if (sequence !== null) {
          current.through = sequence;
          if (operation.incident.mode !== 'readback') delete current.afterNotice;
        } else if (operation.incident.mode !== 'readback' || state.cursor.sequence >= (current.afterNotice ?? 0)) {
          park(operation, { kind: 'permanent', reason: operation.incident.reason }, 'disposition');
        }
        break;
      }
      case 'cleanup':
        await validateActivityReply('cleanupRecovery', cleanup.cleanupRecovery(operation.anchor, operation.turn));
        delete current.cleanup;
        break;
      case 'restoreCancellation':
        await validateActivityReply('restoreCancellation', control.restoreCancellation());
        await condition(() => root.consideredCancelled, pollMs);
        if (!root.consideredCancelled) throw new Error('missing_root_cancellation');
        break;
      case 'reason': {
        if (claimedOrdinaryFenced()) {
          begin(operation, 'GOAL_REASONING_FENCED', 'hard', operation.turn);
          break;
        }
        const started: NonNullable<typeof task> = { scope: new CancellationScope(), operation };
        current.reasonOperation = operation;
        task = started;
        void started.scope.run(() => validateActivityReply('runRecoveryTurn', reasoning.runRecoveryTurn(operation.anchor, operation.turn)))
          .then(outcome => { started.outcome = outcome; }, (error: unknown) => {
            started.failure = workflowFailure(error, 'reason', root.consideredCancelled);
          });
        break;
      }
    }
  };

  const execute = async ({ operation, budget }: Frame) => {
    const before = current;
    if (budget.eligibleAt > Date.now()) await condition(() => rollover(), budget.eligibleAt - Date.now());
    if (rollover() && !task) {
      transition({ ...fields(), kind: 'Retrying', operation, budget });
      await continueRun();
    }
    try {
      if (operation.kind === 'reason') current.reasonBudget = budget;
      const result = await advance(operation);
      if (current === before) quiescent();
      return result;
    } catch (error) {
      const failure = workflowFailure(error, operation.kind, root.consideredCancelled && !current.cancelIntent);
      if (failure.kind === 'cancelled' || (isCancellation(error) && root.consideredCancelled && !current.cancelIntent)) throw error;
      fail(operation, failure, budget);
      return undefined;
    }
  };

  const reduceStep = ({ control }: Pending) => {
    const affected = state.pausedAdmission === true || (state.phase === 'awaiting_approval' && state.admission
      && (control.kind === 'stop' || control.kind === 'stall'));
    return reduce(state, control, true, affected && patched('v2-resume-pending-admission'));
  };
  const pendingCommit = (): Operation => {
    const pending = state.pending;
    if (!pending) throw new Error('missing_pending_command');
    const next = reduceStep(pending);
    return { kind: 'commit', step: { ref, before: state.cursor, pending, phase: next.phase, wait: next.wait, admission: next.admission } };
  };
  async function drive(closing: boolean) {
    for (;;) {
      if (!closing && root.consideredCancelled) await root.cancelRequested;
      if (rollover()) {
        task?.scope.cancel();
        await continueRun();
      }
      const observedWake = state.wake;
      if (current.kind === 'Parked') {
        const parked = current;
        if (parked.action === 'joint_restore') {
          await condition(rollover, pollMs);
          continue;
        }
        if (parked.action === 'disposition' && !closing) {
          await condition(() => state.wake !== observedWake || rollover(), pollMs);
          if (!rollover()) {
            await execute({ operation: parked.operation, budget: initialBudget });
            if (current.kind === 'Parked' && current.action === 'disposition' && current.incident?.mode === 'readback') {
              const waiting = current;
              quiescent();
              const result = await execute({ operation: state.pending ? pendingCommit() : { kind: 'poll', anchor: anchor() },
                budget: initialBudget });
              if (result?.kind === 'idle') transition(waiting);
            }
          }
          continue;
        }
        if (parked.action === 'redrive') {
          const delay = parked.probeAt === undefined ? pollMs : Math.max(0, parked.probeAt - Date.now());
          await condition(() => !!parked.redriven || rollover(), delay);
          if (!rollover() && (parked.redriven || (parked.probeAt !== undefined && parked.probeAt <= Date.now()))) {
            if (!parked.redriven) current.fenceProbeUsed = true;
            await execute({ operation: parked.operation, budget: { ...initialBudget, probeUsed: !parked.redriven } });
          }
          continue;
        }
      }
      if (current.kind === 'Retrying' || current.kind === 'InspectingTurn' || current.kind === 'Recording') {
        await execute({ operation: current.operation, budget: current.kind === 'Retrying' ? current.budget : initialBudget });
        continue;
      }
      // A rollover can interrupt a reasoning activity while an independent control
      // operation is retrying. Finish the saved control step before inspecting.
      if (!task && current.reasonOperation) {
        const operation = current.reasonOperation;
        if (closing) current.cleanup ??= { anchor: operation.anchor, turn: operation.turn };
        if (current.reasonBudget && !closing) fail(operation, { kind: 'transient', reason: 'GOAL_RETRY_BUDGET_EXHAUSTED' }, current.reasonBudget);
        else inspect(operation, { kind: 'uncertain', reason: closing ? 'GOAL_WORKFLOW_CANCELLED' : 'GOAL_REASONING_RECONCILIATION_REQUIRED' }, closing);
        continue;
      }
      const incident = current.incident;
      if (closing && incident?.mode !== 'cancellation') {
        if (incident) {
          current.priorIncident = incident;
          delete current.incident;
        }
        const turn = task?.operation.turn ?? current.turn ?? current.readback;
        if (turn) current.cleanup ??= { anchor: task?.operation.anchor ?? anchor(), turn };
        if (turn && (task || (!incident && !current.readback))) {
          const interrupted = task?.operation ?? { kind: 'reason' as const, anchor: anchor(), turn };
          inspect(interrupted, { kind: 'uncertain', reason: 'GOAL_WORKFLOW_CANCELLED' }, true);
          continue;
        }
        begin({ kind: 'restoreCancellation', ref }, 'GOAL_WORKFLOW_CANCELLED', 'cancellation', turn,
          incident?.retained ?? (turn ? { sequence: turn.trigger.sequence, generation: turn.generation } : undefined));
        continue;
      }
      if (current.cleanup && (closing || incident?.mode !== 'readback')) {
        await execute({ operation: { kind: 'cleanup', ...current.cleanup }, budget: initialBudget });
        continue;
      }
      if (closing && incident?.notice) {
        if (root.consideredCancelled) return;
        await execute({ operation: { kind: 'restoreCancellation', ref }, budget: initialBudget });
        continue;
      }
      if (current.through && state.cursor.sequence >= current.through && !state.pending) {
        const turn = current.readback ?? current.incident?.turn;
        delete current.through;
        delete current.afterNotice;
        delete current.incident;
        delete current.readback;
        if (turn && state.reasoning && state.reasoningTrigger) newTurn(state.reasoningTrigger);
        quiescent();
        continue;
      }
      if (incident?.notice && !current.through && (!state.pending || incident.mode !== 'readback')
          && (incident.mode !== 'readback' || state.cursor.sequence >= (current.afterNotice ?? 0))) {
        await execute({ operation: { kind: 'lookup', ref, incident }, budget: initialBudget });
        continue;
      }
      if (state.pending) {
        await execute({ operation: pendingCommit(), budget: initialBudget });
        continue;
      }
      if (task?.failure) {
        const { operation, failure } = task;
        fail(operation, failure, current.reasonBudget ?? initialBudget);
        continue;
      }
      if (task?.outcome) {
        const { operation, outcome } = task;
        task = undefined;
        delete current.reasonOperation;
        delete current.reasonBudget;
        current.nextTurnAt = Date.now() + pollMs;
        if (outcome === 'deferred') newTurn(operation.turn.trigger);
        if (outcome === 'superseded') inspect(operation,
          { kind: 'permanent', reason: 'GOAL_REASONING_FENCED' }, false);
        continue;
      }
      if (terminal(state.phase) && !current.incident && !current.through) return;
      const result = await execute({ operation: { kind: 'poll', anchor: anchor() }, budget: initialBudget });
      if (result?.kind !== 'idle') continue;
      if (state.admission && (!current.incident || current.through)) {
        await execute({ operation: { kind: 'admit', anchor: anchor() }, budget: initialBudget });
        continue;
      }
      const claimedAsk = claimedPath && !current.incident && !current.through && !current.cancelIntent && !task ? claimedNext(state) : null;
      if (claimedAsk) {
        await claimedStep(claimedAsk, observedWake);
        continue;
      }
      if (!current.incident && !current.through && state.reasoning && !task && (current.nextTurnAt ?? 0) <= Date.now()) {
        if (fenceFreshTurn()) continue;
        if (!current.turn && state.reasoningTrigger) newTurn(state.reasoningTrigger);
        if (current.turn) {
          await execute({ operation: { kind: 'reason', anchor: anchor(), turn: current.turn }, budget: initialBudget });
          continue;
        }
        begin({ kind: 'poll', anchor: anchor() }, divergence.reason, 'restore');
        continue;
      }
      const wait = state.phase === 'waiting_input' ? state.wait : null;
      if (wait && wait.deadlineMs <= Date.now()) {
        await execute({ operation: { kind: 'timer', anchor: anchor(), wait }, budget: initialBudget });
        continue;
      }
      await condition(() => state.wake !== observedWake || !!task?.outcome || !!task?.failure || rollover(),
        wait ? Math.min(pollMs, wait.deadlineMs - Date.now()) : pollMs);
    }
  }

  if (current.cancelIntent) {
    await CancellationScope.nonCancellable(() => drive(true));
    await root.cancelRequested;
    return;
  }
  try {
    await drive(false);
  } catch (error) {
    if (!root.consideredCancelled || !isCancellation(error)) throw error;
    await CancellationScope.nonCancellable(async () => {
      current.cancelIntent = true;
      if ((current.kind === 'Parked' && current.action === 'disposition')
          || (current.kind === 'Retrying' && !current.incident && current.operation.kind !== 'inspect')) quiescent();
      log.info('Goal service cancellation started');
      await drive(true);
    });
    throw error;
  }
}
