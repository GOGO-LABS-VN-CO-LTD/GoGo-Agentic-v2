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

export function submitExecution(input: unknown): Promise<ExecutionOutcome> {
  return executionBinding().submitExecution(input);
}
