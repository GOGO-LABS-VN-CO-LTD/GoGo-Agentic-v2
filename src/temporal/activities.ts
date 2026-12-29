import { ApplicationFailure, CancelledFailure, Context, heartbeat } from '@temporalio/activity';
import { status as grpcStatus } from '@grpc/grpc-js';
import { ServiceError, isGrpcServiceError } from '@temporalio/client';
import { ZodError, z } from 'zod';
import type { GoalPath } from '../contracts/scope.ts';
import type { GoalOrder } from './store.ts';
import { claimedStepAskSchema, incidentSchema, WorkflowBlockSchema } from './workflows/schema.ts';
import type { CheckWorkflowDispatch } from '../persistence/effects.ts';
import { PolicyDenied } from '../persistence/policy.ts';
import { anchorSchema, ensureEnvelope, goalRefSchema, reasoningAnchorSchema, reasoningResultSchema, stepSchema, turnSchema, waitRefSchema } from './wire.ts';
import { blockReasons, classifyRecoveryFailure, REASONING_RECONCILIATION_REQUIRED } from './workflows/protocol.ts';
import type { BlockReason, ClaimedActivities, ControlActivities, Operation, ReasoningActivities, RecoveryActivities, Turn } from './workflows/protocol.ts';
import type { ClaimedStepAsk, ClaimedStepReply } from './workflows/claimed-planning.ts';
import type { PlanningClaimInput } from '../persistence/telegram-planning-claim.ts';

type ReasoningInput = {
  path: GoalPath; commandId: string; expectedRevision: number; signal: AbortSignal; progress(): void;
  checkWorkflowDispatch?: CheckWorkflowDispatch;
  turn?: Turn;
};
export type RunReasoning = ((input: ReasoningInput) => Promise<z.infer<typeof reasoningResultSchema>>) & {
  relayNotices?: (environmentId: string, signal: AbortSignal) => Promise<void>;
  cancelWaiter?: (commandId: string) => void;
  prepare?: (input: ReasoningInput) => Promise<boolean | 'reconciliation_required'>;
};

const authorityErrors = new Set([
  'grant_unavailable', 'grant_invalid_or_expired', 'invalid_or_stale_scope', 'approval_grant_mismatch',
  'current_owner_approval_required', 'stale_plan_binding', 'stale_reasoning_grant_epoch', 'grant_subject_action_resource_mismatch',
  'workflow_approval_missing', 'workflow_admission_unavailable', 'workflow_recovery_required', 'stale_reasoning_claim',
  'reasoning_outside_approved_plan', 'stale_reasoning_request', 'stale_reasoning_turn', 'admission_worker_required',
]);
const schemaErrors = new Set(['plan_unavailable', 'plan_digest_mismatch']);
const invalidInputs = new Set([
  'invalid_transition', 'missing_reasoning_trigger', 'invalid_reasoning_result', 'workflow_envelope_too_large',
  'invalid_reasoning_retry', 'invalid_reasoning_origin', 'reasoning_checkpoint_was_not_answered', 'reasoning_answer_evidence_unavailable',
]);
const uncertainReasoning = new Set(['reasoning_effect_reconciliation_required', 'reasoning_cleanup_requires_reconciliation',
  'reasoning_reconciliation_required']);
const blockIdSchema = z.uuid();
const sealSchema = z.boolean();

function permanentReason(error: unknown): BlockReason | undefined {
  if (error instanceof PolicyDenied) return 'GOAL_AUTHORITY_REVOKED';
  const rpc = error instanceof ServiceError ? error.cause : error;
  if (isGrpcServiceError(rpc)) {
    if (rpc.code === grpcStatus.PERMISSION_DENIED || rpc.code === grpcStatus.UNAUTHENTICATED) return 'GOAL_AUTHORITY_REVOKED';
    if (rpc.code === grpcStatus.INVALID_ARGUMENT) return 'GOAL_INVALID_INPUT';
  }
  if (error instanceof ApplicationFailure && error.nonRetryable) {
    return blockReasons.find(code => code === error.type) ?? 'GOAL_PERMANENT_FAILURE';
  }
  if (error instanceof ZodError) return 'GOAL_SCHEMA_MISMATCH';
  if (!(error instanceof Error)) return undefined;
  if (error.message === 'GOAL_PLAN_REVIEW_REQUIRED' || error.message === 'GOAL_AUTHORITY_REVOKED') return error.message;
  if (authorityErrors.has(error.message)) return 'GOAL_AUTHORITY_REVOKED';
  if (schemaErrors.has(error.message)) return 'GOAL_SCHEMA_MISMATCH';
  if (invalidInputs.has(error.message)) return 'GOAL_INVALID_INPUT';
  if (error.message === 'unsupported_reasoning_history' || error.message.startsWith('unsupported_reasoning_history:')) {
    return 'GOAL_UNSUPPORTED_REASONING_HISTORY';
  }
  if ('code' in error && typeof error.code === 'string') {
    if (/^28[A-Z0-9]{3}$/.test(error.code) || error.code === '42501') return 'GOAL_AUTHORITY_REVOKED';
    if (/^(22|23|42)[A-Z0-9]{3}$/.test(error.code)) return 'GOAL_SCHEMA_MISMATCH';
  }
  return undefined;
}

function parseInput<T>(schema: z.ZodType<T>, input: unknown): T {
  const parsed = schema.safeParse(input);
  if (!parsed.success) throw ApplicationFailure.nonRetryable('Invalid Goal activity input', 'GOAL_INVALID_INPUT');
  return parsed.data;
}

async function bounded<T>(work: () => Promise<T>, operation: Operation['kind'] = 'poll', possibleClaim = () => false): Promise<T> {
  try {
    return ensureEnvelope(await work());
  } catch (error) {
    // Do not attach the caught exception, raw inputs, logs or failure details.
    const cancelled = error instanceof CancelledFailure;
    if (cancelled && operation !== 'reason') throw new CancelledFailure('Goal activity cancelled');
    const reason = error instanceof Error && uncertainReasoning.has(error.message)
      ? REASONING_RECONCILIATION_REQUIRED : permanentReason(error);
    const failure = classifyRecoveryFailure({ cancelled, reason, possibleClaim: possibleClaim() }, operation);
    if (failure.kind === 'uncertain') {
      throw ApplicationFailure.nonRetryable('Goal activity unavailable', REASONING_RECONCILIATION_REQUIRED,
        ...(reason && reason !== REASONING_RECONCILIATION_REQUIRED ? [reason] : []));
    }
    if (failure.kind === 'permanent') throw ApplicationFailure.nonRetryable('Goal activity requires operator recovery', failure.reason);
    throw ApplicationFailure.retryable('Goal activity unavailable', 'GOAL_ACTIVITY_UNAVAILABLE');
  }
}

export function restoreCancellation(): Promise<void> {
  return bounded(async () => {
    const { info, client } = Context.current();
    const run = info.workflowExecution;
    if (!run) throw ApplicationFailure.nonRetryable('Missing Goal workflow execution', 'GOAL_INVALID_INPUT');
    await client.workflow.getHandle(run.workflowId, run.runId).cancel();
  }, 'restoreCancellation');
}

export function controlActivities(order: GoalOrder): ControlActivities & Omit<RecoveryActivities, 'runRecoveryTurn' | 'cleanupRecovery'> {
  return {
    restoreCancellation,
    recoveryAdmit: input => bounded(() => order.recoveryAdmit(parseInput(anchorSchema, input)), 'admit'),
    recoveryTimer: (input, wait) => bounded(() => order.recoveryTimer(parseInput(anchorSchema, input), parseInput(waitRefSchema, wait)), 'timer'),
    inspectTurn: (input, turn, seal) => bounded(() => order.inspectTurn(
      parseInput(anchorSchema, input), parseInput(turnSchema, turn), parseInput(sealSchema, seal)), 'inspect'),
    holdRecovery: (ref, incident) => bounded(() => order.holdRecovery(parseInput(goalRefSchema, ref), parseInput(incidentSchema, incident)), 'hold'),
    recordRecovery: (ref, incident) => bounded(() => order.recordRecovery(parseInput(goalRefSchema, ref), parseInput(incidentSchema, incident)), 'record'),
    lookupRecovery: (ref, incident) => bounded(() => order.lookupRecovery(parseInput(goalRefSchema, ref), parseInput(incidentSchema, incident)), 'lookup'),
    poll: input => bounded(() => order.poll(parseInput(anchorSchema, input))),
    commit: input => bounded(() => order.commit(parseInput(stepSchema, input))),
    admit: input => bounded(async () => {
      try {
        return await order.admit(parseInput(anchorSchema, input));
      } catch (error) {
        if (error instanceof Error && error.message === 'reconciliation_required') {
          throw ApplicationFailure.nonRetryable('Goal admission requires reconciliation', 'GOAL_ADMISSION_RECONCILIATION_REQUIRED');
        }
        throw error;
      }
    }),
    timer: (input, wait) => bounded(() => order.timer(parseInput(anchorSchema, input), parseInput(waitRefSchema, wait))),
    stall: input => bounded(() => order.stall(parseInput(anchorSchema, input))),
    pauseForReconciliation: input => bounded(() => order.pauseForReconciliation(parseInput(anchorSchema, input))),
    readReasoningClaim: input => bounded(() => {
      parseInput(reasoningAnchorSchema, input);
      return order.readReasoningClaim(input);
    }),
    block: (input, block) => bounded(() => order.block(parseInput(goalRefSchema, input), parseInput(WorkflowBlockSchema, block))),
    resumeBlocked: (input, blockId) => bounded(() => order.resumeBlocked(parseInput(goalRefSchema, input), parseInput(blockIdSchema, blockId))),
  };
}

// I6c-3 step 3: the claimed planning step runner (src/reasoning/claimed-step.ts runClaimedStep over the worker's ports).
export type ClaimedStepRunner = (create: PlanningClaimInput, ask: ClaimedStepAsk, signal: AbortSignal) => Promise<ClaimedStepReply>;
const CLAIMED_HEARTBEAT_MS = 1_000;

// Registered on every reasoning worker; only a Goal started on the claimed path calls it. A worker without the claimed
// bundle answers a durable park instead of an unregistered activity, so the workflow stops rather than retrying.
export function claimedActivities(order: Pick<GoalOrder, 'claimedCreate'>, runner?: ClaimedStepRunner): ClaimedActivities {
  return {
    claimedPlanningStep: (rawRef, rawAsk) => bounded(async () => {
      const ref = parseInput(goalRefSchema, rawRef);
      const ask = parseInput(claimedStepAskSchema, rawAsk);
      if (!runner) return { kind: 'parked', stage: 'handoff', code: 'claimed_planning_disabled' } as const;
      const create = await order.claimedCreate(ref, ask.create);
      if (!create) return { kind: 'parked', stage: 'handoff', code: 'unclaimable' } as const;
      // Heartbeats carry cancellation into the step (pause, cancel, a rollover's scope cancel).
      const { cancellationSignal } = Context.current();
      heartbeat({ step: ask.kind });
      const beat = setInterval(() => heartbeat({ step: ask.kind }), CLAIMED_HEARTBEAT_MS);
      try {
        return await runner(create, ask, cancellationSignal);
      } finally {
        clearInterval(beat);
      }
    }),
  };
}

export function reasoningActivities(order: GoalOrder, run: RunReasoning, checkWorkflowDispatch?: CheckWorkflowDispatch,
  claimed?: ClaimedStepRunner): ReasoningActivities & Pick<RecoveryActivities, 'runRecoveryTurn' | 'cleanupRecovery'> & ClaimedActivities {
  const actions: ReasoningActivities = {
    cancelWaiter: input => bounded(() => {
      const { ref, trigger } = parseInput(reasoningAnchorSchema, input);
      if (!trigger) throw new Error('missing_reasoning_trigger');
      run.cancelWaiter?.(`${ref.goal}/${trigger.sequence}`);
      return Promise.resolve();
    }),
    reason: async raw => {
      const { ref, cursor, trigger, turn } = parseInput(reasoningAnchorSchema, raw);
      const result = await reason({ ref, cursor, ...(trigger && { trigger }), ...(turn && { turn }) });
      return result === 'deferred' ? 'queued' : result;
    },
  };
  async function reason(input: Parameters<ReasoningActivities['reason']>[0]) {
    let possibleClaim = false;
    const outcome = await bounded<Awaited<ReturnType<ReasoningActivities['reason']>> | 'uncertain' | 'deferred'>(async () => {
      const progress = { cursor: input.cursor, ...(input.turn && { generation: input.turn.generation }) };
      heartbeat(progress);
      const expectedRevision = (input.trigger ?? input.cursor).sequence;
      const signal = Context.current().cancellationSignal;
      const args = { commandId: `${input.ref.goal}/${expectedRevision}${input.turn ? `/${input.turn.generation}` : ''}`,
        expectedRevision, signal, ...(input.turn ? { turn: input.turn } : {}),
        ...(checkWorkflowDispatch ? { checkWorkflowDispatch } : {}),
        progress: () => { heartbeat(progress); signal.throwIfAborted(); } };
      if (run.prepare) {
        const candidate = await order.candidate(input);
        if (candidate.status === 'uncertain') return 'uncertain';
        if (candidate.status !== 'ready') return input.turn && candidate.status === 'superseded' ? 'superseded' : 'queued';
        const prepared = await run.prepare({ ...args, path: candidate.path });
        if (prepared === 'reconciliation_required') return 'uncertain';
        if (!prepared) return 'queued';
      }
      signal.throwIfAborted();
      // The transaction can acquire the slot and lose its reply.
      possibleClaim = Boolean(input.turn);
      const claim = await order.claim(input);
      if (claim.status === 'busy') return 'queued';
      if (claim.status === 'superseded') return input.turn ? 'superseded' : 'queued';
      if (claim.status !== 'ready') return 'uncertain';
      const response = reasoningResultSchema.parse(await run({ ...args, path: claim.path }));
      if (typeof response === 'object' && response.kind === 'invalid_input') {
        if (await order.defer(input) !== 'queued') return 'uncertain';
        possibleClaim = false;
        const reason = response.code === 'context_prompt_too_large' ? 'GOAL_INVALID_INPUT'
          : response.code === 'evidence_denied' ? 'GOAL_AUTHORITY_REVOKED' : 'GOAL_PLAN_REVIEW_REQUIRED';
        throw ApplicationFailure.nonRetryable('Critique input requires correction', reason);
      }
      if (response === 'reconciliation_required') return 'uncertain';
      if (response === 'queued' || response === 'rejected') {
        const release = await order.defer(input);
        if (response === 'rejected') return 'superseded';
        if (input.turn && release === 'queued') {
          run.cancelWaiter?.(args.commandId);
          return 'deferred';
        }
        return release;
      }
      signal.throwIfAborted();
      return order.finish(input, claim.path, response);
    }, input.turn ? 'reason' : 'poll', () => possibleClaim);
    if (outcome === 'uncertain') {
      throw ApplicationFailure.nonRetryable('Goal reasoning requires reconciliation', REASONING_RECONCILIATION_REQUIRED);
    }
    return outcome;
  }
  return { ...actions, ...claimedActivities(order, claimed),
    runRecoveryTurn: async (anchor, turn) => {
      const input = parseInput(anchorSchema, anchor);
      const proof = parseInput(turnSchema, turn);
      return reason({ ...input, trigger: proof.trigger, turn: proof });
    },
    cleanupRecovery: (anchor, turn) => bounded(() => {
      const { ref } = parseInput(anchorSchema, anchor);
      const proof = parseInput(turnSchema, turn);
      run.cancelWaiter?.(`${ref.goal}/${proof.trigger.sequence}/${proof.generation}`);
      return Promise.resolve();
    }, 'cleanup'),
  };
}

// I6d 5b-2A (tgp1b-i6d5b2a-qab.md Q-B): the production Telegram claimed-only reasoning poller. It runs the real claimed
// planning step and nothing else. The workflow never schedules ordinary work for a claimed Goal (the
// `telegram-claimed-ordinary-refused-v1` fence); should an ordinary activity still reach this queue, each one refuses
// non-retryably before any claim, read or side effect, so the Goal blocks as fenced instead of waiting on it.
export const claimedOrdinaryRefusal = 'telegram_claimed_ordinary_refused';
const refuseOrdinary = (): Promise<never> =>
  Promise.reject(ApplicationFailure.nonRetryable(claimedOrdinaryRefusal, 'GOAL_REASONING_FENCED'));
export function claimedOnlyActivities(order: Pick<GoalOrder, 'claimedCreate'>, runner: ClaimedStepRunner)
  : ReasoningActivities & Pick<RecoveryActivities, 'runRecoveryTurn' | 'cleanupRecovery'> & ClaimedActivities {
  return { ...claimedActivities(order, runner), reason: refuseOrdinary, cancelWaiter: refuseOrdinary,
    runRecoveryTurn: refuseOrdinary, cleanupRecovery: refuseOrdinary };
}
