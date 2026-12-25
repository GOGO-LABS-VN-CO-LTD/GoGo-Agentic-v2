import { OPERATION_REGISTRY, type Operation, type OperationId, type RolePolicy } from './policy.ts';

type Restriction = Pick<Operation, 'channels' | 'roles' | 'resourceKinds' | 'purposes'> & Pick<Partial<Operation>, 'sharedRead'>;

function owner(resourceKinds: Restriction['resourceKinds'], purpose: string): Restriction {
  return { channels: ['cli'], roles: ['owner'], resourceKinds, purposes: [purpose] };
}

function worker(resourceKinds: Restriction['resourceKinds'], purpose: string): Restriction {
  return { channels: ['worker'], roles: ['service'], resourceKinds, purposes: [purpose] };
}

function planningEvidence(purpose: string): Restriction {
  return { channels: ['cli', 'worker'], roles: ['owner', 'service'], resourceKinds: ['brain'], purposes: [purpose], sharedRead: false };
}

const allowlist: Partial<Record<OperationId, Restriction>> = {
  'goal.create': owner(['goal'], 'planning'),
  'goal.read': owner(['goal'], 'owner-review'),
  'goal.control.owner': owner(['goal'], 'execution'),
  'plan.publish': worker(['plan'], 'planning'),
  'plan.admit': worker(['approval'], 'execution'),
  'owner_review.open': owner(['approval'], 'owner-review'),
  'owner_review.respond': owner(['approval'], 'owner-review'),
  'effect.dispatch': worker(['repository'], 'execution'),
  'effect.preplan_read': worker(['tool'], 'reason'),
  'evidence.read': planningEvidence('reason'),
  'evidence.export': planningEvidence('verify'),
  'agent.use': worker(['agent'], 'execution'),
  'usage.append': worker(['usage'], 'metering'),
  'grant.issue_root': owner(['agent', 'repository', 'task', 'usage'], 'access-control'),
  'grant.revoke': owner(['agent', 'repository'], 'access-control'),
};

const telegramGoal: Restriction = { ...owner(['goal'], 'owner-review'), channels: ['gogo_telegram'] };
const telegramV3Allowlist: typeof allowlist = {
  ...allowlist,
  'goal.read': { ...telegramGoal, channels: ['cli', 'gogo_telegram'] },
  'telegram.command.goal-status': telegramGoal,
  'telegram.command.goal-question': telegramGoal,
};

// #269: v3 plus Goal creation from the Owner's Telegram intake Topic. v3 keeps its pinned digest.
const telegramV4Allowlist: typeof allowlist = {
  ...telegramV3Allowlist,
  'goal.create': { ...owner(['goal'], 'planning'), channels: ['cli', 'gogo_telegram'] },
};

export const pilotEnvironmentId = 'g5-macmini-pilot';
export type PilotPolicyProfile = 'telegram-v3' | 'telegram-v4';

export function pilotRolePolicy(policyProfile?: PilotPolicyProfile): RolePolicy {
  const profile = policyProfile === 'telegram-v4' ? telegramV4Allowlist
    : policyProfile === 'telegram-v3' ? telegramV3Allowlist : allowlist;
  return {
    version: 1, policyId: pilotEnvironmentId,
    operations: OPERATION_REGISTRY.flatMap(row => {
      const restriction = profile[row.operationId];
      return restriction ? [{ ...row, ...restriction }] : [];
    }),
  };
}
