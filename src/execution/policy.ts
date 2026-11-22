import type { ExecutionRequest } from '../contracts/execution.ts';

// An admission is valid only inside the adapter callback that received it.
export type Admission = Readonly<{ request: ExecutionRequest; active(): boolean }>;
export type PolicyDecision<T> = { admitted: false; reason: 'policy_unavailable' } | { admitted: true; value: T };

export interface ExecutionPolicyPort {
  authorize<T>(request: ExecutionRequest, effect: (admission: Admission) => Promise<T>): Promise<PolicyDecision<T>>;
}

// The only production binding until V2-014 is accepted on #74. It never runs the effect.
export const denyExecutionPolicy: ExecutionPolicyPort = {
  authorize: () => Promise.resolve({ admitted: false, reason: 'policy_unavailable' }),
};

// Adapters call this from inside authorize. The token expires when the callback settles.
export async function withAdmission<T>(request: ExecutionRequest, effect: (admission: Admission) => Promise<T>): Promise<T> {
  let open = true;
  try {
    return await effect(Object.freeze({ request, active: () => open }));
  } finally {
    open = false;
  }
}
