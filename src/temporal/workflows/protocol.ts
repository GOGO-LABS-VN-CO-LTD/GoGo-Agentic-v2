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
      | 'start_reasoning' | 'start_approved_reasoning' | 'stop' | 'cancel' | 'resume' | 'finish_cancel' | 'critique' | 'verify' | 'complete' | 'stall' };

export type Pending = { kind: 'event'; sequence: number; fingerprint: string; control: Control };
export type Poll = Pending | { kind: 'idle' } | { kind: 'fenced' };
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
  fence: boolean;
  pending: Pending | null;
  wake: number;
};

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
  poll: (anchor: Anchor) => Promise<Poll>;
  commit: (step: Step) => Promise<{ kind: 'ok'; cursor: Cursor } | { kind: 'fenced' }>;
  admit: (anchor: Anchor) => Promise<'ok' | 'blocked'>;
  timer: (anchor: Anchor, wait: WaitRef) => Promise<'ok' | 'blocked'>;
  stall: (anchor: Anchor) => Promise<void>;
  fence: (ref: GoalRef) => Promise<void>;
};
export type ReasoningAnchor = Anchor & { trigger?: Cursor };
export type ReasoningActivities = { cancelWaiter: (anchor: ReasoningAnchor) => Promise<void>; reason: (anchor: ReasoningAnchor) => Promise<'complete' | 'superseded' | 'queued'> };

export const ENVELOPE_BYTES = 4096;
export const WORKFLOW_TYPE = 'goalWorkflow';
export const WAKE_SIGNAL = 'goalWake';
export const STATE_QUERY = 'goalState';
export const POLL_MS = 15_000;

// Reserve room for the current activity, a wake-up batch, and the rollover.
export function shouldRollover(events: number, bytes: number): boolean {
  return events >= 4_800 || bytes >= 3_750_000;
}

export function terminal(phase: Goal['phase']): boolean {
  return phase === 'cancelled' || phase === 'completed' || phase === 'abandoned';
}

function propose(state: Snapshot, control: Control, orderedTurns: boolean): Snapshot {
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
      return phase === 'awaiting_approval' || (orderedTurns && phase === 'executing' && state.admission)
        ? { ...state, phase: 'executing', admission: false } : state;
    case 'reject':
    case 'material_replan':
      if (phase === 'cancelling') return state;
      {
        const wait = control.kind === 'material_replan' ? control.wait ?? null : null;
        if (phase === 'paused') return { ...state, wait, pausedFrom: 'replanning', admission: false,
          ...(wait && { approvedReasoning: false }) };
        return { ...state, phase: wait ? 'waiting_input' : 'replanning', wait, approvedReasoning: false, admission: false, reasoning: false };
      }
    case 'stop':
    case 'stall':
      return phase === 'paused' || phase === 'cancelling' ? state : {
        ...state, phase: 'paused', admission: false, reasoning: false, pausedFrom: phase,
      };
    case 'cancel':
      return { ...state, phase: 'cancelling', wait: null, admission: false, reasoning: false, pausedFrom: null };
    case 'resume': {
      if (phase !== 'paused') return state;
      if (state.wait) return { ...state, phase: 'waiting_input', pausedFrom: null,
        ...(orderedTurns && state.approvedReasoning ? { reauthorizeAnswer: true } : {}) };
      const next = state.pausedFrom ?? 'intake';
      return { ...state, phase: next === 'executing' || next === 'verifying' ? 'awaiting_approval' : next,
        reasoning: next === 'reasoning', pausedFrom: null, admission: next === 'executing' || next === 'verifying' };
    }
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

export function reduce(state: Snapshot, control: Control, orderedTurns = true): Snapshot {
  const next = propose(state, control, orderedTurns);
  return next.phase === state.phase || goalEdges[state.phase].includes(next.phase) ? next : state;
}
