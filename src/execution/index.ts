import { ExecutionRequestSchema } from '../contracts/execution.ts';
import type { ExecutionDenialReason } from '../contracts/execution.ts';
import { executionBinding } from './adapter.ts';

export { ExecutionRequestSchema, ProcessIdentitySchema, StopResultSchema } from '../contracts/execution.ts';
export type { ExecutionRequest, ProcessIdentity, StopResult } from '../contracts/execution.ts';
export { denyExecutionPolicy } from './policy.ts';
export type { Admission, ExecutionPolicyPort, PolicyDecision } from './policy.ts';

export type ExecutionSuccess = { status: 'published'; number: number; url: string; sha: string };
export type ExecutionOutcome = ExecutionSuccess
  | { status: 'denied' | 'rejected'; reason: ExecutionDenialReason }
  | { status: 'denied'; reason: 'workspace_path_denied' }
  | { status: 'busy'; holder: string; epoch: number }
  | { status: 'blocked'; reason: string };

export async function submitExecution(input: unknown): Promise<ExecutionOutcome> {
  const parsed = ExecutionRequestSchema.safeParse(input);
  if (!parsed.success) return { status: 'rejected', reason: 'invalid_request' };
  const { policy, execute } = executionBinding();
  const decision = await policy.authorize(parsed.data, execute);
  if (decision.admitted) return decision.value;
  return decision.reason === 'workflow_projection_lag'
    ? { status: 'blocked', reason: decision.reason }
    : { status: 'denied', reason: decision.reason };
}
