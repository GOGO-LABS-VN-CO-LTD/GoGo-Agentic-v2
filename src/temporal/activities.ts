import { ApplicationFailure, CancelledFailure, Context, heartbeat } from '@temporalio/activity';
import { ZodError, z } from 'zod';
import { WorkerControlSchema } from '../contracts/lifecycle.ts';
import type { WorkerControl } from '../contracts/lifecycle.ts';
import type { GoalPath } from '../contracts/scope.ts';
import type { GoalOrder } from './store.ts';
import { WorkflowBlockSchema } from '../persistence/commands.ts';
import type { CheckWorkflowDispatch } from '../persistence/effects.ts';
import { anchorSchema, ensureEnvelope, goalRefSchema, reasoningAnchorSchema, stepSchema, waitRefSchema } from './wire.ts';
import { blockReasons, REASONING_RECONCILIATION_REQUIRED } from './workflows/protocol.ts';
import type { BlockReason, ControlActivities, ReasoningActivities } from './workflows/protocol.ts';

type Outcome = Extract<WorkerControl, { kind: 'reasoned' }>;
type ReasoningInput = {
  path: GoalPath; commandId: string; expectedRevision: number; signal: AbortSignal; progress(): void;
  checkWorkflowDispatch?: CheckWorkflowDispatch;
};
export type RunReasoning = ((input: ReasoningInput) => Promise<Outcome | 'queued' | 'rejected' | 'reconciliation_required'>) & {
  relayNotices?: (environmentId: string, signal: AbortSignal) => Promise<void>;
  cancelWaiter?: (commandId: string) => void;
  prepare?: (input: ReasoningInput) => Promise<boolean | 'reconciliation_required'>;
};

const authorityErrors = new Set([
  'grant_unavailable', 'grant_invalid_or_expired', 'invalid_or_stale_scope', 'approval_grant_mismatch',
  'current_owner_approval_required', 'stale_plan_binding', 'stale_reasoning_grant_epoch', 'grant_subject_action_resource_mismatch',
  'workflow_approval_missing', 'workflow_admission_unavailable',
  'reasoning_outside_approved_plan', 'stale_reasoning_request',
]);
const schemaErrors = new Set(['plan_unavailable', 'plan_digest_mismatch']);
const invalidInputs = new Set([
  'invalid_transition', 'missing_reasoning_trigger', 'invalid_reasoning_result', 'workflow_envelope_too_large',
  'invalid_reasoning_retry', 'invalid_reasoning_origin', 'reasoning_checkpoint_was_not_answered', 'reasoning_answer_evidence_unavailable',
]);
const uncertainReasoning = new Set(['reasoning_effect_reconciliation_required', 'reasoning_cleanup_requires_reconciliation',
  'reasoning_reconciliation_required']);
const blockIdSchema = z.uuid();

function permanentReason(error: unknown): BlockReason | undefined {
  if (error instanceof ApplicationFailure && error.nonRetryable) {
    return blockReasons.find(code => code === error.type) ?? 'GOAL_PERMANENT_FAILURE';
  }
  if (error instanceof ZodError) return 'GOAL_SCHEMA_MISMATCH';
  if (!(error instanceof Error)) return undefined;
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

async function bounded<T>(work: () => Promise<T>): Promise<T> {
  try {
    return ensureEnvelope(await work());
  } catch (error) {
    // Do not attach the caught exception, raw inputs, logs or failure details.
    if (error instanceof CancelledFailure) throw new CancelledFailure('Goal activity cancelled');
    if (error instanceof Error && uncertainReasoning.has(error.message)) {
      throw ApplicationFailure.nonRetryable('Goal activity unavailable', REASONING_RECONCILIATION_REQUIRED);
    }
    const reason = permanentReason(error);
    if (reason) throw ApplicationFailure.nonRetryable('Goal activity requires operator recovery', reason);
    throw ApplicationFailure.retryable('Goal activity unavailable', 'GOAL_ACTIVITY_UNAVAILABLE');
  }
}

export function restoreCancellation(): Promise<void> {
  return bounded(async () => {
    const { info, client } = Context.current();
    const run = info.workflowExecution;
    if (!run) throw ApplicationFailure.nonRetryable('Missing Goal workflow execution', 'GOAL_INVALID_INPUT');
    await client.workflow.getHandle(run.workflowId, run.runId).cancel();
  });
}

export function controlActivities(order: GoalOrder): ControlActivities {
  return {
    restoreCancellation,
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

export function reasoningActivities(order: GoalOrder, run: RunReasoning, checkWorkflowDispatch?: CheckWorkflowDispatch): ReasoningActivities {
  return {
    cancelWaiter: input => bounded(() => {
      const { ref, trigger } = parseInput(reasoningAnchorSchema, input);
      if (!trigger) throw new Error('missing_reasoning_trigger');
      run.cancelWaiter?.(`${ref.goal}/${trigger.sequence}`);
      return Promise.resolve();
    }),
    reason: async raw => {
      const outcome = await bounded<Awaited<ReturnType<ReasoningActivities['reason']>> | 'uncertain'>(async () => {
        parseInput(reasoningAnchorSchema, raw);
        const input = raw;
        heartbeat();
        const expectedRevision = (input.trigger ?? input.cursor).sequence;
        const signal = Context.current().cancellationSignal;
        const args = { commandId: `${input.ref.goal}/${expectedRevision}`, expectedRevision, signal,
          ...(checkWorkflowDispatch ? { checkWorkflowDispatch } : {}),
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
        if (response === 'reconciliation_required') return 'uncertain';
        if (response === 'queued' || response === 'rejected') {
          const release = await order.defer(input);
          return response === 'rejected' ? 'superseded' : release;
        }
        signal.throwIfAborted();
        const result = WorkerControlSchema.parse(response);
        if (result.kind !== 'reasoned') throw new Error('invalid_reasoning_result');
        return order.finish(input, claim.path, result);
      });
      if (outcome === 'uncertain') {
        throw ApplicationFailure.nonRetryable('Goal reasoning requires reconciliation', REASONING_RECONCILIATION_REQUIRED);
      }
      return outcome;
    },
  };
}
