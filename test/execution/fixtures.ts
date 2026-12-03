import { canonicalDigest } from '../../src/contracts/digests.ts';
import type { ExecutionOperation, ExecutionRequest } from '../../src/contracts/execution.ts';
import type { Admission } from '../../src/execution/policy.ts';
import { gogo, hash, productB, run } from '../contracts/fixtures.ts';

export const gogoTenant = canonicalDigest(gogo);
export const productBTenant = canonicalDigest(productB);

export function executionRequest(overrides: Partial<ExecutionRequest> = {}): ExecutionRequest {
  return {
    version: 2, path: run, planDigest: hash, scopeEpoch: 3, approvalId: 'approval-1', claimRequestId: 'g5-schedule', invocationId: 'invocation-1',
    attemptId: 'attempt-1', reservationId: 'reservation-1', provider: 'codex', role: 'builder', sessionId: 'session-1',
    repositoryId: 'example-repo', worktreeId: 'tree-1', leaseId: 'lease-1', leaseEpoch: 1, operation: 'start', ...overrides,
  };
}

export const operations: readonly ExecutionOperation[] = ['claim_lease', 'create_worktree', 'restore_artifact', 'grant_mount', 'start'];

// Fixture-only allow binding. It lives under test/ and the execution boundary guard keeps
// production from importing it. The admission can be revoked to model cancellation.
export function fixtureAdmission(request: ExecutionRequest): Admission & { revoke(): void } {
  let open = true;
  return { request, active: () => open, revoke: () => { open = false; } };
}
