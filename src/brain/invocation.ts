import { z } from 'zod';
import { sha256 } from '../contracts/digests.ts';
import { id } from '../contracts/scope.ts';

const temporalId = z.string().refine(value => {
  const characters = [...value].length;
  return characters >= 1 && characters <= 256 && !value.includes('\0')
    && Buffer.from(value, 'utf8').toString('utf8') === value;
});
const scopeId = (pattern: RegExp) => z.string().regex(pattern).refine(value => !value.includes('\n'));
const part = '[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}';
const productScope = scopeId(new RegExp(`^organization\\|${part}\\|${part}\\|${part}$`));
const brainScope = scopeId(new RegExp(`^organization\\|${part}\\|(?:\\||${part}\\|(?:${part})?)$`));

export const BrainInvocationSchema = z.strictObject({
  environmentId: id, callerScopeId: productScope, goalId: id, workflowId: temporalId,
  runId: temporalId, activityId: temporalId, attempt: z.int().min(1).max(2_147_483_647),
  participantId: id, deliveryAttemptId: id, brainScopeId: brainScope, brainId: id,
});

export function brainInvocationBytes(input: z.input<typeof BrainInvocationSchema>): Buffer {
  const i = BrainInvocationSchema.parse(input);
  const encode = (value: string | number) => {
    const frame = Buffer.alloc(4);
    if (typeof value === 'number') {
      frame.writeUInt32BE(value);
      return frame;
    }
    const bytes = Buffer.from(value, 'utf8');
    frame.writeUInt32BE(bytes.length);
    return Buffer.concat([frame, bytes]);
  };
  return Buffer.concat([
    Buffer.from('gogo.brain.read.invocation.v1\0', 'ascii'),
    ...[i.environmentId, i.callerScopeId, i.goalId, i.workflowId, i.runId, i.activityId, i.attempt,
      i.participantId, i.deliveryAttemptId, i.brainScopeId, i.brainId].map(encode),
  ]);
}

export const brainInvocationDigest = (input: z.input<typeof BrainInvocationSchema>) => sha256(brainInvocationBytes(input));

export type BrainInvocation = z.infer<typeof BrainInvocationSchema>;

export function brainInvocationRow(input: BrainInvocation) {
  const i = BrainInvocationSchema.parse(input);
  return {
    environment_id: i.environmentId, caller_scope_id: i.callerScopeId, goal_id: i.goalId, workflow_id: i.workflowId,
    run_id: i.runId, activity_id: i.activityId, attempt: i.attempt, participant_id: i.participantId,
    delivery_attempt_id: i.deliveryAttemptId, brain_scope_id: i.brainScopeId, brain_id: i.brainId,
  };
}
