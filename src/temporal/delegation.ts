// #246 B1b: the Goal driver's delegation activity. After the Owner's whole-plan approval (and the Run press when policy
// requires it) an opted-in Goal asks the B1a issuer for its Run window reservation. The activity sends references only;
// the issuer re-reads the approval, the Run receipt, the enrolled envelope, its revoke epoch and the kill fence itself.
// Nothing here creates a claim, issues a leaf or dispatches: B2 owns the claim and calls the issuer again.
import type { DelegationReserveRequest } from '../contracts/delegation-envelope.ts';
import type { GoalPath } from '../contracts/scope.ts';
import type { DelegationIssuer } from '../persistence/delegation.ts';
import type { DelegationOutcome, DelegationWaitReason, GoalRef } from './workflows/protocol.ts';

export type GoalDelegationPort = { reserve(ref: GoalRef): Promise<DelegationOutcome> };
export type DelegationGoal = { path: GoalPath; logicalRunId: string };

// Each B1a refusal is a reason to wait for the Owner or the operator, never a Goal fence. Anything else (connection,
// schema) is an infrastructure failure the activity retry and the next poll handle.
const waits: Readonly<Record<string, DelegationWaitReason>> = {
  delegation_run_unconfirmed: 'run_unconfirmed',
  delegation_approval_stale: 'approval_stale',
  delegation_scope_epoch_stale: 'approval_stale',
  delegation_unavailable: 'unavailable',
  delegation_issuer_key: 'unavailable',
  delegation_window_unbound: 'window',
  delegation_window_closed: 'window',
  delegation_cap_exhausted: 'window',
  delegation_concurrency: 'window',
  delegation_billing_mismatch: 'denied',
  delegation_run_unbound: 'denied',
  delegation_target_unbound: 'denied',
  delegation_scope_denied: 'denied',
  delegation_renewal_exhausted: 'denied',
  delegation_renewal_not_equivalent: 'conflict',
  delegation_reservation_conflict: 'conflict',
};

export class GoalDelegation implements GoalDelegationPort {
  constructor(private readonly issuer: Pick<DelegationIssuer, 'reserve'>,
    private readonly binding: Pick<DelegationReserveRequest, 'environmentId' | 'envelopeId'>,
    private readonly resolve: (ref: GoalRef) => Promise<DelegationGoal | null>) {}

  async reserve(ref: GoalRef): Promise<DelegationOutcome> {
    const goal = await this.resolve(ref);
    if (!goal) return { status: 'waiting', reason: 'goal_unbound' };
    try {
      // Generation 0 is the Run's first window. A replay with the same input returns the committed receipt.
      const receipt = await this.issuer.reserve({ environmentId: this.binding.environmentId, envelopeId: this.binding.envelopeId,
        logicalRunId: goal.logicalRunId, windowPurpose: 'run', generation: 0, goal: goal.path });
      return { status: 'awaiting_claim', reservation: {
        logicalRunId: receipt.logicalRunId, generation: receipt.generation, envelopeDigest: receipt.envelopeDigest,
        revokeEpoch: receipt.revokeEpoch, approvalId: receipt.approvalId, runVerdict: receipt.runVerdict,
        requestDigest: receipt.requestDigest,
      } };
    } catch (error) {
      const reason = error instanceof Error && Object.hasOwn(waits, error.message) ? waits[error.message] : undefined;
      if (reason) return { status: 'waiting', reason };
      throw error;
    }
  }
}
