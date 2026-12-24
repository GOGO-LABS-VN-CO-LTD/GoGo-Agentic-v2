import {
  OPERATION_REGISTRY, policyRegistry, TELEGRAM_CALLBACK_REGISTRY_ID, TELEGRAM_RESPOND_OPERATION,
  type Operation, type OperationId, type RolePolicy,
} from './policy.ts';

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

// Issues #12/#356 (decision 2026-12-22): v3 plus the four whole-plan Telegram decisions. Their gates use the versioned
// registry's `telegram_owner_callback` class. `/goal-review@Bot` opens the Telegram ticket the buttons belong to.
// `owner_review.respond` stays CLI-only: the Telegram write is its own operation, reachable only from the poll entry.
// Task approval, question/answer, repair/end and `/goal-review-node` stay closed on Telegram.
const telegramCallbackAllowlist: typeof allowlist = {
  ...telegramV3Allowlist,
  'owner_review.open': { ...owner(['approval'], 'owner-review'), channels: ['cli', 'gogo_telegram'] },
  [TELEGRAM_RESPOND_OPERATION]: { ...owner(['approval'], 'owner-review'), channels: ['gogo_telegram'] },
  'telegram.command.goal-review': telegramGoal,
  'telegram.command.goal-approve': telegramGoal,
  'telegram.command.goal-reject': telegramGoal,
  'telegram.command.goal-request-changes': telegramGoal,
  'telegram.command.goal-run': telegramGoal,
};

export const pilotEnvironmentId = 'g5-macmini-pilot';
export const PILOT_POLICY_PROFILES = ['telegram-v3', 'telegram-callback-v1'] as const;
export type PilotPolicyProfile = typeof PILOT_POLICY_PROFILES[number];

export function pilotRolePolicy(policyProfile?: PilotPolicyProfile): RolePolicy {
  const callback = policyProfile === 'telegram-callback-v1';
  const profile = callback ? telegramCallbackAllowlist : policyProfile === 'telegram-v3' ? telegramV3Allowlist : allowlist;
  // The registry marker is present only on the callback profile, so earlier profiles keep their pinned digests.
  const registry = callback ? { registry: TELEGRAM_CALLBACK_REGISTRY_ID } as const : {};
  return {
    version: 1, policyId: pilotEnvironmentId, ...registry,
    operations: (callback ? policyRegistry(registry) : OPERATION_REGISTRY).flatMap(row => {
      const restriction = profile[row.operationId];
      return restriction ? [{ ...row, ...restriction }] : [];
    }),
  };
}
