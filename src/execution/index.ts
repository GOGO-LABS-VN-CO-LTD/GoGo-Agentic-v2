import { ExecutionRequestSchema } from '../contracts/execution.ts';
import type { ExecutionDenialReason } from '../contracts/execution.ts';
import { denyExecutionPolicy } from './policy.ts';

export { ExecutionRequestSchema, ProcessIdentitySchema, StopResultSchema } from '../contracts/execution.ts';
export type { ExecutionRequest, ProcessIdentity, StopResult } from '../contracts/execution.ts';
export { denyExecutionPolicy } from './policy.ts';
export type { Admission, ExecutionPolicyPort, PolicyDecision } from './policy.ts';

export type ExecutionOutcome = { status: 'denied' | 'rejected'; reason: ExecutionDenialReason };

// Public G5 entry. Production composes the deny binding only: no flag, parameter or environment
// variable selects another policy, and nothing under ./internal is reachable from here.
export async function submitExecution(input: unknown): Promise<ExecutionOutcome> {
  const parsed = ExecutionRequestSchema.safeParse(input);
  if (!parsed.success) return { status: 'rejected', reason: 'invalid_request' };
  const decision = await denyExecutionPolicy.authorize(parsed.data, () => Promise.reject(new Error('execution_effect_unreachable')));
  if (decision.admitted) throw new Error('production_execution_policy_admitted');
  return { status: 'denied', reason: decision.reason };
}
