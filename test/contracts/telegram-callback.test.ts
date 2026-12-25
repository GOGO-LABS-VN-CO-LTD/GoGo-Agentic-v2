import assert from 'node:assert/strict';
import test from 'node:test';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import type { Resource } from '../../src/contracts/expansion.ts';
import {
  legacyPilotCallbackRolePolicyFixture, pilotRolePolicy, telegramProductionPolicyId, telegramProductionRolePolicy,
} from '../../src/contracts/g5-pilot-policy.ts';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import {
  decide, OPERATION_REGISTRY, OperationSchema, policyRegistry, rolePolicyDigest, RolePolicySchema, TELEGRAM_CALLBACK_COMMANDS,
  TELEGRAM_CALLBACK_REGISTRY, TELEGRAM_RESPOND_OPERATION,
} from '../../src/contracts/policy.ts';
import type { OperationId, PolicyAuthority, PolicyRequest } from '../../src/contracts/policy.ts';
import { requireTelegramPolicyPair } from '../../src/persistence/deployment-transition.ts';
import { TelegramOutboxPayload } from '../../src/telegram/outbox.ts';
import { epoch, gogo, grant, grantAuthority, grantRef, hash, now, owner, session } from './fixtures.ts';

// Digests every deployed or pinned profile had before #356. The callback registry must leave each byte-identical.
const PINNED = {
  default: '6ec0090ac661eb837389c0a51e35af9d2fc436019ce4e7f81f00d760ab91dac8',
  telegramV3: '4d875b5671cbce6bdc9e82914646248253ce0745e3d3109a56fb0e7ed4015773',
  defaultLegacy: '26567b1fc5561be500d941dbbad3deea333b54cbabb8b3d7c6cd89d394b644f1',
  telegramV3Legacy: 'c2242c5780389331268d5abd16f10725fe7f6cbd1aca38212b4e2d6b39765804',
  fixture: 'f048240d720b2423da00da8bba283e46318180d643d0a3ff165c0a50e2e16376',
  registry: '8898f1191c825110451f084b233a6567d7416c5cc4b48b4567fbcba8d28476d2',
} as const;
// Regression fixture: the pilot callback profile exactly as #565 (bb62472) shipped it. Not a deployable profile.
const LEGACY_PILOT_CALLBACK_DIGEST = 'e923e867af999220747d18a403f6892ca9897896049d26fe98860a79ef62c3f9';
const LEGACY_PILOT_CALLBACK_LEGACY_DIGEST = '3c986559274d65551512da4a749b6440dccc11e15a4265473e556f8fc39432ea';
// The production Telegram policy (tgprofile-design §1) and the registry it is decided against.
const PRODUCTION_DIGEST = 'd1b61af129f941e88ac8b1c7a3e501e6c48fa392f1b922ad8baac63bc5619c1a';
const PRODUCTION_REGISTRY_DIGEST = '3fdf979ddce330423a395ced7e5b23b0ea2d4c3e922dabb1481ea32ec9d30c0e';

void test('#356 earlier registries and profile digests stay byte-identical', () => {
  assert.equal(canonicalDigest(OPERATION_REGISTRY), PINNED.registry);
  assert.equal(rolePolicyDigest(pilotRolePolicy()), PINNED.default);
  assert.equal(rolePolicyDigest(pilotRolePolicy('telegram-v3')), PINNED.telegramV3);
  assert.equal(rolePolicyDigest(pilotRolePolicy(), true), PINNED.defaultLegacy);
  assert.equal(rolePolicyDigest(pilotRolePolicy('telegram-v3'), true), PINNED.telegramV3Legacy);
  const fixture = RolePolicySchema.parse({ version: 1, policyId: 'role-policy-1', operations: OPERATION_REGISTRY });
  assert.equal(rolePolicyDigest(fixture), PINNED.fixture);
  assert.equal(policyRegistry(fixture), OPERATION_REGISTRY);
  assert.ok(!OPERATION_REGISTRY.map(row => row.operationId as string).includes(TELEGRAM_RESPOND_OPERATION));
  assert.equal(policyRegistry(pilotRolePolicy('telegram-v4')), OPERATION_REGISTRY, 'no pilot profile names the callback registry');
});

void test('#356 the callback registry changes only the four decisions and adds one Telegram-only write', () => {
  const changed = TELEGRAM_CALLBACK_REGISTRY.filter(row => {
    const base = OPERATION_REGISTRY.find(entry => entry.operationId === row.operationId);
    return canonicalDigest(base ?? null) !== canonicalDigest(row);
  }).map(row => row.operationId);
  assert.deepEqual(changed, [...TELEGRAM_CALLBACK_COMMANDS, TELEGRAM_RESPOND_OPERATION]);
  for (const row of TELEGRAM_CALLBACK_REGISTRY.filter(entry => changed.includes(entry.operationId))) {
    assert.deepEqual([row.approvalClass, row.roles, row.channels, row.grantSubject, row.sharedRead],
      ['telegram_owner_callback', ['owner'], ['gogo_telegram'], 'caller', false], row.operationId);
  }
});

void test('#356 the bb62472 pilot callback bytes stay provable as a regression fixture', () => {
  const policy = legacyPilotCallbackRolePolicyFixture();
  assert.equal(policy.registry, 'telegram-callback-v1');
  assert.equal(rolePolicyDigest(policy), LEGACY_PILOT_CALLBACK_DIGEST);
  assert.equal(rolePolicyDigest(policy, true), LEGACY_PILOT_CALLBACK_LEGACY_DIGEST);
});

void test('#356 the production policy is its own deployment on the callback registry', () => {
  const policy = telegramProductionRolePolicy();
  assert.equal(policy.policyId, telegramProductionPolicyId);
  assert.equal(policy.registry, 'telegram-callback-v1');
  assert.equal(policyRegistry(policy), TELEGRAM_CALLBACK_REGISTRY);
  const digest = rolePolicyDigest(policy);
  assert.equal(digest, PRODUCTION_DIGEST);
  assert.equal(canonicalDigest(policyRegistry(policy)), PRODUCTION_REGISTRY_DIGEST);
  // The legacy pre-#440 branch applies only to the G5 pilot policy id.
  assert.equal(rolePolicyDigest(policy, true), digest);
  for (const pinned of [...Object.values(PINNED), LEGACY_PILOT_CALLBACK_DIGEST]) assert.notEqual(digest, pinned);
  const rows = new Map(policy.operations.map(row => [row.operationId, row]));
  // P1 intake/status and P2 whole-plan decisions share the lane.
  assert.deepEqual(rows.get('goal.create')?.channels, ['cli', 'gogo_telegram']);
  assert.deepEqual(rows.get('telegram.command.goal-status')?.channels, ['gogo_telegram']);
  for (const operation of [...TELEGRAM_CALLBACK_COMMANDS, 'telegram.command.goal-review'] as const) {
    assert.deepEqual(rows.get(operation)?.channels, ['gogo_telegram'], operation);
  }
  assert.deepEqual(rows.get('owner_review.open')?.channels, ['cli', 'gogo_telegram']);
  assert.deepEqual(rows.get(TELEGRAM_RESPOND_OPERATION)?.channels, ['gogo_telegram']);
  assert.deepEqual(rows.get('owner_review.respond')?.channels, ['cli'], 'the signed respond stays CLI-only');
  assert.equal(rows.get('telegram.command.goal-review-node'), undefined, 'task review stays closed');
  assert.equal(rows.get('telegram.command.goal-answer'), undefined, 'answers stay closed');
  // A policy that names a registry it does not use cannot parse into a digest.
  assert.throws(() => RolePolicySchema.parse({ ...policy, registry: 'telegram-callback-v2' }));
});

void test('#356 the pilot transition keeps default → v3 → v4 and refuses every cross-family pair', () => {
  const [v2, v3, v4] = [pilotRolePolicy(), pilotRolePolicy('telegram-v3'), pilotRolePolicy('telegram-v4')];
  const production = telegramProductionRolePolicy();
  const legacyCallback = legacyPilotCallbackRolePolicyFixture();
  assert.doesNotThrow(() => requireTelegramPolicyPair(v2, v3));
  assert.doesNotThrow(() => requireTelegramPolicyPair(v3, v4));
  for (const [from, to] of [[v3, legacyCallback], [v4, legacyCallback], [v3, production], [v4, production],
    [production, v4], [legacyCallback, v3], [v2, production]] as const) {
    assert.throws(() => requireTelegramPolicyPair(from, to), /transition_policy_delta/u);
  }
});

const address = { botId: '1001', chatId: '-2001', topicId: '301', userId: '401' } as const;
const goalId = 'goal-1';
const planPath = { scope: gogo, goalId, planId: 'plan-1' } as const;
const goalResource: Resource = { kind: 'goal', scope: gogo, resourceId: goalId };
const approvalResource: Resource = { ...planPath, kind: 'approval', taskId: null, resourceId: planPath.planId };
const binding = { kind: 'command', goalId, commandId: 'telegram-update' } as const;

function scenario(operation: OperationId, resource: Resource, options: { telegram?: typeof address | null; sessionId?: string } = {}) {
  const rolePolicy = telegramProductionRolePolicy();
  const row = OperationSchema.parse(TELEGRAM_CALLBACK_REGISTRY.find(entry => entry.operationId === operation));
  const purpose = row.purposes[0] ?? 'owner-review';
  const context = createTrustedAdapter(() => ({ ...session(owner, gogo, 'owner'), channel: 'gogo_telegram',
    sessionId: options.sessionId ?? 'telegram-session', ...(options.telegram !== null && { telegram: options.telegram ?? address }) }), gogo)(null);
  const permission = grant(owner, { version: 1, capabilityId: 'callback-test', action: row.action, resource, purpose, exportAllowed: false },
    'callback-test-grant', gogo);
  const authority: PolicyAuthority = {
    version: 1, now, channel: 'gogo_telegram', environmentId: 'dev', rolePolicy, registryRow: row,
    epoch: { version: 1, scopeEpoch: epoch, denyWatermark: 4, denyHead: hash, rolePolicyDigest: rolePolicyDigest(rolePolicy), environmentId: 'dev' },
    membership: { principal: context.principal, active: true, scopeEpoch: epoch, purposes: [purpose], privileges: [row.privilege] },
    grants: grantAuthority([permission]), goalOwner: owner,
    telegramCallback: { bindingId: 'topic-301', address, sessionId: 'telegram-session', goalId, updateId: 7, generation: '0',
      commandId: binding.commandId, reviewId: '00000000-0000-4000-8000-000000000001', kind: 'approve', textDigest: null },
  };
  const request: PolicyRequest = { version: 1, operation, resource, purpose, correlationId: binding.commandId, grant: grantRef(permission.grantId) };
  return { context, request, authority };
}

void test('#356 a Telegram decision needs the poll binding evidence for this sender, session and whole plan', () => {
  for (const [operation, resource] of [
    ['telegram.command.goal-approve', goalResource], ['telegram.command.goal-reject', goalResource],
    ['telegram.command.goal-request-changes', goalResource], ['telegram.command.goal-run', goalResource],
    [TELEGRAM_RESPOND_OPERATION, approvalResource],
  ] as const) {
    const { context, request, authority } = scenario(operation, resource);
    assert.equal(decide(context, request, authority, binding).code, 'allow', operation);
    assert.equal(decide(context, request, { ...authority, telegramCallback: undefined }, binding).code, 'telegram_callback_required', operation + ' direct');
    const evidence = authority.telegramCallback!;
    for (const [label, changed] of [
      ['sender', { ...evidence, address: { ...address, userId: '402' } }],
      ['topic', { ...evidence, address: { ...address, topicId: '302' } }],
      ['session', { ...evidence, sessionId: 'other-session' }],
      ['goal', { ...evidence, goalId: 'goal-2' }],
      // F-01: the evidence is for one received update; another update's evidence does not authorize this command.
      ['update', { ...evidence, commandId: 'other-telegram-update' }],
    ] as const) {
      assert.equal(decide(context, request, { ...authority, telegramCallback: changed }, binding).code,
        'telegram_callback_required', `${operation} ${label}`);
    }
    assert.equal(decide(context, request, { ...authority, goalOwner: undefined }, binding).code, 'goal_owner_required', operation);
  }
  const task = scenario(TELEGRAM_RESPOND_OPERATION, { ...approvalResource, taskId: 'task-a', resourceId: 'task-a' });
  assert.notEqual(decide(task.context, task.request, task.authority, binding).code, 'allow', 'a task approval cannot be decided');
  const cli = scenario('telegram.command.goal-approve', goalResource, { telegram: null });
  assert.notEqual(decide(cli.context, cli.request, cli.authority, binding).code, 'allow');
  // The action gate's read allow is recorded under the update's command id, which the Telegram write then requires.
  const gate = scenario('telegram.command.goal-approve', goalResource);
  assert.equal(decide(gate.context, gate.request, gate.authority, { kind: 'read' }).code, 'allow');
  assert.equal(decide(gate.context, { ...gate.request, correlationId: 'other-update' }, gate.authority, { kind: 'read' }).code,
    'telegram_callback_required');
});

void test('#356 the outbox carries a ForceReply prompt and nothing looser', () => {
  assert.deepEqual(TelegramOutboxPayload.parse({ text: 'Reply', reply_markup: { force_reply: true } }).reply_markup,
    { force_reply: true });
  for (const reply_markup of [{ force_reply: false }, { force_reply: true, selective: true },
    { force_reply: true, input_field_placeholder: 'x' }, { force_reply: true, inline_keyboard: [] }]) {
    assert.throws(() => TelegramOutboxPayload.parse({ text: 'Reply', reply_markup }));
  }
});
