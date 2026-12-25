import {
  policyRegistry, TELEGRAM_CALLBACK_REGISTRY_ID, TELEGRAM_RESPOND_OPERATION,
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

// #269: v3 plus Goal creation from the Owner's Telegram intake Topic. v3 keeps its pinned digest.
const telegramV4Allowlist: typeof allowlist = {
  ...telegramV3Allowlist,
  'goal.create': { ...owner(['goal'], 'planning'), channels: ['cli', 'gogo_telegram'] },
};

// Issues #12/#356 (decision 2026-12-22): the four whole-plan Telegram decisions. Their gates use the versioned
// registry's `telegram_owner_callback` approval class. `/goal-review@Bot` opens the Telegram ticket the buttons belong
// to. `owner_review.respond` stays CLI-only: the Telegram write is its own operation, reachable only from the poll
// entry. Task approval, question/answer, repair/end and `/goal-review-node` stay closed on Telegram.
// These rows are never a G5 pilot profile (tgprofile-design §1): the pilot chain is default → v3 → v4.
const telegramCallbackRows: typeof allowlist = {
  'owner_review.open': { ...owner(['approval'], 'owner-review'), channels: ['cli', 'gogo_telegram'] },
  [TELEGRAM_RESPOND_OPERATION]: { ...owner(['approval'], 'owner-review'), channels: ['gogo_telegram'] },
  'telegram.command.goal-review': telegramGoal,
  'telegram.command.goal-approve': telegramGoal,
  'telegram.command.goal-reject': telegramGoal,
  'telegram.command.goal-request-changes': telegramGoal,
  'telegram.command.goal-run': telegramGoal,
};

// The production Telegram deployment: one explicit allowlist for the intake/status lane (P1) and the whole-plan
// decisions (P2) on the same lane. It is its own deployment with its own policyId, so its digest never meets the pilot
// transition chain, and it is commissioned on its own database.
const telegramProductionAllowlist: typeof allowlist = {
  ...allowlist,
  'goal.create': { ...owner(['goal'], 'planning'), channels: ['cli', 'gogo_telegram'] },
  'goal.read': { ...telegramGoal, channels: ['cli', 'gogo_telegram'] },
  'telegram.command.goal-status': telegramGoal,
  'telegram.command.goal-question': telegramGoal,
  ...telegramCallbackRows,
};

export const pilotEnvironmentId = 'g5-macmini-pilot';
export const PILOT_POLICY_PROFILES = ['telegram-v3', 'telegram-v4'] as const;
export type PilotPolicyProfile = typeof PILOT_POLICY_PROFILES[number];
export const telegramProductionPolicyId = 'telegram-production';

function rolePolicyFrom(policyId: string, profile: typeof allowlist, callbackRegistry: boolean): RolePolicy {
  // The registry marker is present only on callback policies, so every pilot profile keeps its pinned digest.
  const registry = callbackRegistry ? { registry: TELEGRAM_CALLBACK_REGISTRY_ID } as const : {};
  return {
    version: 1, policyId, ...registry,
    operations: policyRegistry(registry).flatMap(row => {
      const restriction = profile[row.operationId];
      return restriction ? [{ ...row, ...restriction }] : [];
    }),
  };
}

export function pilotRolePolicy(policyProfile?: PilotPolicyProfile): RolePolicy {
  const profile = policyProfile === 'telegram-v4' ? telegramV4Allowlist
    : policyProfile === 'telegram-v3' ? telegramV3Allowlist : allowlist;
  return rolePolicyFrom(pilotEnvironmentId, profile, false);
}

export function telegramProductionRolePolicy(): RolePolicy {
  return rolePolicyFrom(telegramProductionPolicyId, telegramProductionAllowlist, true);
}

// Regression fixture only: the bytes of #565's pilot callback profile (bb62472), so its pinned digests stay provable.
// Not a pilot profile, not a transition target, not reachable from the config generator.
export function legacyPilotCallbackRolePolicyFixture(): RolePolicy {
  return rolePolicyFrom(pilotEnvironmentId, { ...telegramV3Allowlist, ...telegramCallbackRows }, true);
}
