import type { ExecutionRequest } from '../contracts/execution.ts';

// An admission is valid only inside the adapter callback that received it.
export type Admission = Readonly<{ request: ExecutionRequest; active(): boolean; check?(): Promise<void> }>;
export class WorkflowProjectionLag extends Error {
  constructor() { super('workflow_projection_lag'); }
}

export type PolicyDecision<T> = { admitted: false; reason: 'policy_unavailable' | 'approval_required' | 'g5_unverified_base_refresh' | 'workflow_projection_lag' }
  | { admitted: true; value: T };

export interface ExecutionPolicyPort {
  authorize<T>(request: ExecutionRequest, effect: (admission: Admission) => Promise<T>): Promise<PolicyDecision<T>>;
}

export const denyExecutionPolicy: ExecutionPolicyPort = {
  authorize: () => Promise.resolve({ admitted: false, reason: 'policy_unavailable' }),
};

export async function withAdmission<T>(request: ExecutionRequest, effect: (admission: Admission) => Promise<T>,
  recheck?: () => Promise<void>): Promise<T> {
  let open = true;
  try {
    return await effect(Object.freeze({ request, active: () => open, ...(recheck && { check: async () => {
      if (!open) throw new Error('execution_admission_expired');
      await recheck();
    } }) }));
  } finally {
    open = false;
  }
}
