import { goalEdges } from './goal-edges.ts';
import type { Goal } from '../../contracts/domain.ts';

export type Cursor = { sequence: number; token: string | null };
export type GoalRef = { goal: string; lineage: string };
export type WaitRef = { kind: 'question' | 'handoff' | 'approval' | 'timer'; digest: string; epoch: number; deadlineMs: number; recipientDigest?: string | undefined };
export type Control =
  | { kind: 'reasoned'; wait: WaitRef | null }
  | { kind: 'plan' | 'material_replan'; wait?: WaitRef | undefined }
  | { kind: 'reassign_handoff'; digest: string; epoch: number; recipientDigest: string }
  | { kind: 'answer' | 'expire'; digest: string; epoch: number }
  | { kind: 'create' | 'approve' | 'admitted' | 'reject' | 'other'
      | 'start_reasoning' | 'start_approved_reasoning' | 'stop' | 'cancel' | 'resume' | 'resume_admission' | 'resume_blocked'
      | 'finish_cancel' | 'critique' | 'verify' | 'complete' | 'abandon' | 'stall' };

export const REASONING_RECONCILIATION_REQUIRED = 'GOAL_REASONING_RECONCILIATION_REQUIRED';
export const blockReasons = [
  'GOAL_PLAN_REVIEW_REQUIRED', 'GOAL_SCHEMA_MISMATCH', 'GOAL_INVALID_INPUT', 'GOAL_AUTHORITY_REVOKED', 'GOAL_UNSUPPORTED_REASONING_HISTORY',
  'GOAL_REASONING_FENCED', 'GOAL_PERMANENT_FAILURE', 'GOAL_RETRY_BUDGET_EXHAUSTED', 'GOAL_WORKFLOW_CANCELLED',
  'GOAL_ADMISSION_RECONCILIATION_REQUIRED', 'GOAL_AUTHORIZATION_EXPIRED', 'GOAL_RESTORE_DIVERGENCE', REASONING_RECONCILIATION_REQUIRED,
] as const;
export type BlockReason = typeof blockReasons[number];
export type WorkflowBlock = { id: string; reason: BlockReason; generation?: number | undefined;
  legacyReceipt?: true | undefined; mode?: 'hard' | 'readback' | 'restore' | 'cancellation' | undefined; retained?: Readback | undefined; inspectRequired?: boolean | undefined };
export type RetryProgress = { failures: number; retryAt: number; reason?: BlockReason };

export type Pending = { kind: 'event'; sequence: number; fingerprint: string; control: Control };
export type Poll = Pending | { kind: 'idle' } | { kind: 'fenced' };
export type Turn = { trigger: Cursor; generation: number; incidentId: string };
export type Readback = { sequence: number; generation: number | null };
export type Incident = WorkflowBlock & {
  generation: number;
  operation: Operation['kind'];
  mode: 'hard' | 'readback' | 'restore' | 'cancellation';
  turn?: Turn | undefined;
  retained?: Readback | undefined;
  hold: boolean;
  notice: string | null;
};
export type Operation =
  | { kind: 'poll'; anchor: Anchor }
  | { kind: 'admit'; anchor: Anchor }
  | { kind: 'commit'; step: Step }
  | { kind: 'timer'; anchor: Anchor; wait: WaitRef }
  | { kind: 'reason'; anchor: Anchor; turn: Turn }
  | { kind: 'cleanup'; anchor: Anchor; turn: Turn }
  | { kind: 'inspect'; anchor: Anchor; turn: Turn; seal: boolean }
  | { kind: 'hold' | 'record' | 'lookup'; ref: GoalRef; incident: Incident }
  | { kind: 'restoreCancellation'; ref: GoalRef };
export type OperationKey = Readonly<Operation>;
export type RecoveryFailure = { kind: 'transient' | 'permanent' | 'uncertain' | 'cancelled'; reason: BlockReason };
export type InvocationBudget = { failures: number; warned: boolean; eligibleAt: number; probeUsed: boolean };
export type RecoveryProgress = {
  generation: number;
  parkGeneration: number;
  turn?: Turn;
  incident?: Incident;
  priorIncident?: Incident;
  cancelIntent?: boolean;
  through?: number;
  readback?: Turn;
  nextTurnAt?: number;
  afterNotice?: number;
  cleanup?: { anchor: Anchor; turn: Turn };
  inspection?: { source?: Operation; reason: BlockReason; abandoned: boolean; retry?: { operation: OperationKey; budget: InvocationBudget } };
  reasonBudget?: InvocationBudget;
  reasonOperation?: Extract<Operation, { kind: 'reason' }>;
  fenceProbeUsed?: boolean;
  afterRecording?: { operation: OperationKey; failure: RecoveryFailure };
};
export type Recovery = RecoveryProgress & (
  | { kind: 'Active' | 'CatchingUp' | 'ClosingCancellation' }
  | { kind: 'Retrying'; operation: OperationKey; budget: InvocationBudget }
  | { kind: 'InspectingTurn' | 'Recording'; operation: OperationKey }
  | { kind: 'Parked'; operation: OperationKey; failure: RecoveryFailure; action: 'redrive' | 'disposition' | 'joint_restore';
      probeAt?: number; redriven?: boolean }
);
export type OrderedOutcome =
  | { kind: 'applied'; sequence: number }
  | { kind: 'advanced'; sequence: number }
  | { kind: 'not_due'; eligibleAt: number }
  | { kind: 'awaiting_authorization' }
  | { kind: 'authorization_expired' }
  | { kind: 'disposition_required'; reason?: 'GOAL_ADMISSION_RECONCILIATION_REQUIRED' | 'GOAL_PLAN_REVIEW_REQUIRED' | 'GOAL_AUTHORITY_REVOKED' }
  | { kind: 'integrity_failure' };
export type ClaimInspection =
  | { kind: 'unclaimed' }
  | { kind: 'completed'; sequence: number }
  | { kind: 'readback'; retained?: Readback };
export type HoldOutcome = 'held' | 'stale' | 'conflict' | { kind: 'advanced'; sequence: number };
export type NoticeReceipt = { kind: 'recorded'; eventId: string; sequence: number } | { kind: 'conflict' };
export type RecoveryActivities = {
  recoveryAdmit: (anchor: Anchor) => Promise<OrderedOutcome>;
  recoveryTimer: (anchor: Anchor, wait: WaitRef) => Promise<OrderedOutcome>;
  inspectTurn: (anchor: Anchor, turn: Turn, seal: boolean) => Promise<ClaimInspection>;
  holdRecovery: (ref: GoalRef, incident: Incident) => Promise<HoldOutcome>;
  recordRecovery: (ref: GoalRef, incident: Incident) => Promise<NoticeReceipt>;
  lookupRecovery: (ref: GoalRef, incident: Incident) => Promise<number | null | 'conflict'>;
  cleanupRecovery: (anchor: Anchor, turn: Turn) => Promise<void>;
  runRecoveryTurn: (anchor: Anchor, turn: Turn) => Promise<'complete' | 'superseded' | 'queued' | 'deferred'>;
};

// #246 B1b: the opted-in Goal's Run window reservation, as the delegation activity returned it. References only.
export type DelegationReservationRef = {
  logicalRunId: string; generation: number; envelopeDigest: string; revokeEpoch: number; approvalId: string;
  runVerdict: 'eligible' | 'confirm_run'; requestDigest: string;
};
export const delegationWaitReasons = ['disabled', 'goal_unbound', 'approval_stale', 'run_unconfirmed', 'unavailable', 'window',
  'denied', 'conflict'] as const;
export type DelegationWaitReason = typeof delegationWaitReasons[number];
// awaiting_claim: one reservation, zero grants. B2 creates the claim and asks the issuer again.
export type DelegationOutcome = { status: 'awaiting_claim'; reservation: DelegationReservationRef }
  | { status: 'waiting'; reason: DelegationWaitReason };
export type DelegationActivities = { reserveDelegation: (ref: GoalRef) => Promise<DelegationOutcome> };
export const DELEGATION_PATCH = 'v2-goal-delegation-reserve';

export type Snapshot = {
  goal: string;
  reasoningQueue: string;
  lineage: string | null;
  cursor: Cursor;
  phase: Goal['phase'];
  wait: WaitRef | null;
  admission: boolean;
  reasoning: boolean;
  approvedReasoning?: boolean;
  reauthorizeAnswer?: boolean;
  reasoningTrigger?: Cursor | null;
  pausedFrom: Goal['phase'] | null;
  pausedAdmission?: boolean;
  fence: boolean;
  blocked?: WorkflowBlock | null;
  blockRecorded?: boolean;
  // A timestamp allows one delayed probe. Null parks writes until an incident-specific redrive.
  blockRetryAt?: number | null;
  blockWriteFailure?: BlockReason;
  recoveryThrough?: number;
  reasoningRetry?: RetryProgress;
  reconciliationPending?: boolean;
  stallPending?: boolean;
  recovery?: Recovery;
  pending: Pending | null;
  wake: number;
  // Present only for a Goal started with the delegation opt-in; such a Goal never admits itself.
  delegation?: { mode: 'reserve'; reservation: DelegationReservationRef | null };
};

export type DispatchPhase = 'executing' | 'reasoning' | 'approved_reasoning';

export function allowsWorkflowDispatch(state: Snapshot | null, ref: GoalRef, phase: DispatchPhase = 'executing',
  proof?: Turn): boolean {
  if (phase === 'executing' && proof) return false;
  const approvedReasoning = phase === 'approved_reasoning';
  const reasoning = phase === 'reasoning' || approvedReasoning;
  if (state?.goal !== ref.goal || state.lineage !== ref.lineage || state.phase !== (approvedReasoning ? 'executing' : phase)
      || state.fence || state.admission || state.stallPending || state.recoveryThrough || state.reconciliationPending
      || state.reasoningRetry?.reason || (reasoning && (!state.reasoning || (approvedReasoning && !state.approvedReasoning)))) return false;
  const recovery = state.recovery;
  if (!recovery) return !proof;
  if (recovery.cancelIntent || recovery.incident || recovery.readback || recovery.through || recovery.kind !== 'Active') return false;
  if (!reasoning) return true;
  const turn = recovery.turn;
  return !!proof && !!turn && proof.generation === turn.generation && proof.incidentId === turn.incidentId
    && proof.trigger.sequence === turn.trigger.sequence && proof.trigger.token === turn.trigger.token
    && turn.trigger.sequence === state.reasoningTrigger?.sequence && turn.trigger.token === state.reasoningTrigger.token;
}

export type Step = {
  ref: GoalRef;
  before: Cursor;
  pending: Pending;
  phase: Goal['phase'];
  wait: WaitRef | null;
  admission: boolean;
};
export type Anchor = { ref: GoalRef; cursor: Cursor };
export type ControlActivities = {
  restoreCancellation: () => Promise<void>;
  poll: (anchor: Anchor) => Promise<Poll>;
  commit: (step: Step) => Promise<{ kind: 'ok'; cursor: Cursor } | { kind: 'fenced' }>;
  admit: (anchor: Anchor) => Promise<'ok' | 'blocked'>;
  timer: (anchor: Anchor, wait: WaitRef) => Promise<'ok' | 'blocked'>;
  stall: (anchor: Anchor) => Promise<void>;
  pauseForReconciliation: (anchor: Anchor) => Promise<'ok' | 'blocked'>;
  readReasoningClaim: (anchor: ReasoningAnchor) => Promise<'running' | 'finished' | 'unclaimed'>;
  block: (ref: GoalRef, block: WorkflowBlock) => Promise<'recorded' | 'fenced'>;
  resumeBlocked: (ref: GoalRef, blockId: string) => Promise<number | null>;
};
export type ReasoningAnchor = Anchor & { trigger?: Cursor; turn?: Turn };
export type ReasoningActivities = { cancelWaiter: (anchor: ReasoningAnchor) => Promise<void>; reason: (anchor: ReasoningAnchor) => Promise<'complete' | 'superseded' | 'queued'> };

export const ENVELOPE_BYTES = 4096;
export const WORKFLOW_TYPE = 'goalWorkflow';
export const WAKE_SIGNAL = 'goalWake';
export const RETRY_FENCE_SIGNAL = 'goalRetryFence';
export const REDRIVE_SIGNAL = 'goalRedrive';
export const STATE_QUERY = 'goalState';
export const POLL_MS = 15_000;
export const RECOVERY_POLL_MS = 30_000;

// Reserve room for the current activity, a wake-up batch, and the rollover.
export function shouldRollover(events: number, bytes: number, eventLimit = 4_800): boolean {
  return events >= eventLimit || bytes >= 3_750_000;
}

export function terminal(phase: Goal['phase']): boolean {
  return phase === 'cancelled' || phase === 'completed' || phase === 'abandoned';
}

function propose(state: Snapshot, control: Control, orderedTurns: boolean, retainPendingAdmission: boolean): Snapshot {
  if (terminal(state.phase)) return state;
  const phase = state.phase;
  switch (control.kind) {
    case 'create':
    case 'other':
      return state;
    case 'start_reasoning':
      return phase === 'intake' || phase === 'replanning' || phase === 'planning'
        ? { ...state, phase: 'reasoning', reasoning: true } : state;
    case 'start_approved_reasoning':
      return phase === 'executing' ? { ...state, reasoning: true, approvedReasoning: true } : state;
    case 'reasoned':
      if (phase === 'executing' && state.approvedReasoning && state.reasoning) {
        return { ...state, phase: control.wait ? 'waiting_input' : 'executing', wait: control.wait,
          reasoning: false, approvedReasoning: Boolean(control.wait), ...(orderedTurns ? { reauthorizeAnswer: false } : {}) };
      }
      return phase === 'reasoning'
        ? { ...state, phase: control.wait ? 'waiting_input' : 'planning', wait: control.wait, reasoning: false } : state;
    case 'reassign_handoff':
      if (phase !== 'waiting_input' || state.wait?.kind !== 'handoff' || state.wait.digest !== control.digest
          || state.wait.epoch !== control.epoch) return state;
      return { ...state, wait: { ...state.wait, epoch: control.epoch + 1, recipientDigest: control.recipientDigest } };
    case 'answer':
    case 'expire':
      if (phase !== 'waiting_input' || state.wait?.digest !== control.digest || state.wait.epoch !== control.epoch) return state;
      return control.kind === 'answer'
        ? { ...state, phase: state.approvedReasoning ? 'executing' : 'reasoning', wait: null, reasoning: true,
          ...(orderedTurns && state.approvedReasoning && state.reauthorizeAnswer ? { admission: true, reauthorizeAnswer: false } : {}) }
        : { ...state, phase: 'paused', wait: null, approvedReasoning: false, pausedFrom: state.approvedReasoning ? 'executing' : 'reasoning' };
    case 'plan':
      return phase === 'intake' || phase === 'planning' || phase === 'critiquing' || phase === 'replanning'
        ? { ...state, phase: control.wait ? 'waiting_input' : 'awaiting_approval', wait: control.wait ?? null, admission: false } : state;
    case 'approve':
      return phase === 'awaiting_approval' || phase === 'replanning'
        ? { ...state, phase: 'awaiting_approval', admission: true } : state;
    case 'admitted':
      if (orderedTurns && state.phase === 'verifying' && state.admission) return { ...state, admission: false };
      return phase === 'awaiting_approval' || (orderedTurns && phase === 'executing' && state.admission)
        ? { ...state, phase: 'executing', admission: false } : state;
    case 'reject':
    case 'material_replan':
      if (phase === 'cancelling') return state;
      {
        const wait = control.kind === 'material_replan' ? control.wait ?? null : null;
        if (phase === 'paused') return { ...state, wait, pausedFrom: 'replanning', admission: false,
          ...(retainPendingAdmission && { pausedAdmission: false }),
          ...(wait && { approvedReasoning: false }) };
        return { ...state, phase: wait ? 'waiting_input' : 'replanning', wait, approvedReasoning: false, admission: false, reasoning: false };
      }
    case 'stop':
    case 'stall':
      return phase === 'paused' || phase === 'cancelling' ? state : {
        ...state, phase: 'paused', admission: false, reasoning: false, pausedFrom: phase,
        ...(retainPendingAdmission && phase === 'awaiting_approval' && state.admission && { pausedAdmission: true }),
      };
    case 'cancel':
      return { ...state, phase: 'cancelling', wait: null, admission: false, reasoning: false, pausedFrom: null,
        ...(retainPendingAdmission && state.pausedAdmission && { pausedAdmission: false }) };
    case 'resume':
    case 'resume_admission': {
      if (phase !== 'paused') return state;
      if (state.wait) return { ...state, phase: 'waiting_input', pausedFrom: null,
        ...(orderedTurns && state.approvedReasoning ? { reauthorizeAnswer: true } : {}) };
      const next = state.pausedFrom ?? 'intake';
      return { ...state, phase: next === 'executing' || next === 'verifying' ? 'awaiting_approval' : next,
        reasoning: next === 'reasoning', pausedFrom: null,
        admission: next === 'executing' || next === 'verifying'
          || (next === 'awaiting_approval' && (control.kind === 'resume_admission'
            || (retainPendingAdmission && state.pausedAdmission === true))),
        ...(retainPendingAdmission && state.pausedAdmission && { pausedAdmission: false }) };
    }
    case 'resume_blocked':
      return { ...state, admission: state.admission || phase === 'executing' || phase === 'verifying',
        ...(state.approvedReasoning && state.wait ? { reauthorizeAnswer: true } : {}) };
    case 'abandon':
      return { ...state, phase: 'abandoned', wait: null, admission: false, reasoning: false, pausedFrom: null,
        ...(state.pausedAdmission && { pausedAdmission: false }) };
    case 'finish_cancel':
      return phase === 'cancelling' ? { ...state, phase: 'cancelled' } : state;
    case 'critique':
      return phase === 'planning' ? { ...state, phase: 'critiquing' } : state;
    case 'verify':
      return phase === 'executing' ? { ...state, phase: 'verifying', reasoning: false } : state;
    case 'complete':
      return phase === 'verifying' ? { ...state, phase: 'completed' } : state;
  }
}

export function reduce(state: Snapshot, control: Control, orderedTurns = true, retainPendingAdmission = orderedTurns): Snapshot {
  const proposed = propose(state, control, orderedTurns, retainPendingAdmission);
  const next = proposed.phase === state.phase || goalEdges[state.phase].includes(proposed.phase) ? proposed : state;
  // #246 B1b review F-03: a reservation names one approval. An accepted reject, material replan or new plan
  // withdraws that approval, so the receipt goes too; the next approval asks the issuer again.
  return next !== state && next.delegation?.reservation && ['reject', 'material_replan', 'plan'].includes(control.kind)
    ? { ...next, delegation: { mode: 'reserve', reservation: null } } : next;
}

export function classifyRecoveryFailure(facts: { cancelled?: boolean; reason?: BlockReason | undefined; possibleClaim?: boolean },
  operation: Operation['kind'], serviceCancellation = false): RecoveryFailure {
  const { cancelled, reason, possibleClaim } = facts;
  if (cancelled && serviceCancellation) return { kind: 'cancelled', reason: 'GOAL_WORKFLOW_CANCELLED' };
  if (reason === REASONING_RECONCILIATION_REQUIRED || (operation === 'reason' && (cancelled || possibleClaim))) {
    return { kind: 'uncertain', reason: reason ?? REASONING_RECONCILIATION_REQUIRED };
  }
  if (reason) return { kind: 'permanent', reason };
  return { kind: 'transient', reason: 'GOAL_RETRY_BUDGET_EXHAUSTED' };
}
