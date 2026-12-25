// #246 B1b review F-01: the control worker's delegation profile. Default off: a deployment that does not call this
// registers reserveDelegation without a port and every opted-in Goal waits with reason `disabled`. The issuer is the
// B1a service identity (DelegationIssuer with its own login, key and decision reader); the Goal and logical Run come
// from the worker's own GoalOrder, so the activity input stays a workflow reference.
import type { DelegationReserveRequest } from '../contracts/delegation-envelope.ts';
import type { DelegationIssuer } from '../persistence/delegation.ts';
import { GoalDelegation } from './delegation.ts';
import type { GoalDelegationPort } from './delegation.ts';
import type { GoalOrder } from './store.ts';

export type GoalDelegationProfile = Pick<DelegationReserveRequest, 'environmentId' | 'envelopeId'> & {
  issuer: Pick<DelegationIssuer, 'reserve'>;
};

/** The `delegation` port for createGoalWorker; pair it with GoalIngress `{ delegation: 'reserve' }` at Goal creation. */
export function goalDelegationPort(order: Pick<GoalOrder, 'delegationGoal'>, profile: GoalDelegationProfile): GoalDelegationPort {
  return new GoalDelegation(profile.issuer, { environmentId: profile.environmentId, envelopeId: profile.envelopeId },
    ref => order.delegationGoal(ref));
}
