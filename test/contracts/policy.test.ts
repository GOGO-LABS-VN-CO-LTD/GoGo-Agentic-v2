import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { recordOwnerDecision } from '../../src/contracts/admission.ts';
import { canonicalDigest, planDigest } from '../../src/contracts/digests.ts';
import type { Resource } from '../../src/contracts/expansion.ts';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import {
  COMMAND_OPERATIONS, createOperationAuthorizer, decide, mapV1Acl, OPERATION_REGISTRY, OperationSchema,
  PolicyDecisionSchema, rolePolicyDigest,
} from '../../src/contracts/policy.ts';
import type { OperationId, PolicyAuthority, PolicyRequest } from '../../src/contracts/policy.ts';
import { CommandSchema } from '../../src/persistence/commands.ts';
import {
  args, authenticate, callback, decisionAuthority, effectAuthority, epoch, gogo, grant, grantAuthority, grantRef,
  hash, now, organization, owner, ownerGrant, personal, planAuthority, productB, seeded, session, worker, workerGrant, workspace,
} from './fixtures.ts';

function scenario(operation: OperationId, resource: Resource, options: {
  channel?: PolicyAuthority['channel']; role?: PolicyAuthority['membership']['principal']['role'];
  scope?: Resource['scope']; subject?: PolicyAuthority['membership']['principal']['subject']; purpose?: string;
} = {}) {
  const row = OperationSchema.parse(OPERATION_REGISTRY.find(entry => entry.operationId === operation));
  const scope = options.scope ?? gogo;
  const subject = options.subject ?? owner;
  const channel = options.channel ?? row.channels[0] ?? 'api';
  const context = createTrustedAdapter(() => ({
    ...session(subject, scope, options.role ?? 'owner'), channel,
  }), gogo)(null);
  const purpose = options.purpose ?? row.purposes[0] ?? 'planning';
  const permission = grant(subject, {
    version: 1, capabilityId: 'policy-test', action: row.action, resource, purpose, exportAllowed: row.action === 'export',
  }, 'policy-test-grant', scope);
  const rolePolicy = { version: 1, policyId: 'role-policy-1', operations: OPERATION_REGISTRY.map(row => OperationSchema.parse(row)) } as const;
  const authority: PolicyAuthority = {
    version: 1, now, channel, environmentId: 'dev', rolePolicy, registryRow: row,
    epoch: { version: 1, scopeEpoch: epoch, denyWatermark: 4, denyHead: hash,
      rolePolicyDigest: rolePolicyDigest(rolePolicy), environmentId: 'dev' },
    membership: { principal: context.principal, active: true, scopeEpoch: epoch, purposes: [purpose], privileges: [row.privilege] },
    grants: grantAuthority([permission]),
  };
  const request: PolicyRequest = {
    version: 1, operation, resource, purpose, correlationId: 'policy-test', grant: grantRef(permission.grantId),
  };
  return { context, request, authority, permission, row };
}

const goal = { kind: 'goal', scope: gogo, resourceId: 'goal-1' } as const;

await test('U-DEC-1/2 deny unknown inputs and evaluate failures in order', () => {
  const { context, request, authority } = scenario('goal.create', goal);
  const allowed = PolicyDecisionSchema.parse(decide(context, request, authority));
  assert.equal(allowed.code, 'allow');
  const { decisionId, ...fields } = allowed;
  assert.equal(decisionId, canonicalDigest(fields));
  assert.equal(allowed.requestDigest?.length, 64);
  assert.equal(allowed.targetDigest, canonicalDigest(request.resource));

  const unknown = { ...request, operation: 'missing.operation' };
  const stale = { ...authority, membership: { ...authority.membership, scopeEpoch: epoch + 1 } };
  assert.equal(decide(context, unknown, stale).code, 'invalid_or_stale_scope');
  assert.equal(decide({ ...context }, request, authority).code, 'invalid_or_stale_scope');
  assert.equal(decide(context, unknown, { ...authority, channel: 'worker' }).code, 'unregistered_operation');
  assert.equal(decide(context, request, { ...authority, registryRow: undefined }).code, 'unregistered_operation');
  assert.equal(decide(context, request, { ...authority, channel: 'worker', environmentId: 'other' }).code, 'channel_not_allowed');
  assert.equal(decide(context, request, { ...authority, environmentId: 'other', grants: null }).code, 'environment_mismatch');
  assert.equal(decide(context, request, { ...authority, membership: { ...authority.membership, purposes: [] },
    grants: null }).code, 'role_not_allowed');
  const foreign = { ...request, resource: { ...goal, scope: productB } };
  let grantReads = 0;
  assert.equal(decide(context, foreign, { ...authority, get grants() { grantReads++; return null; } }).code, 'cross_scope_resource');
  assert.equal(grantReads, 0);
  assert.equal(decide(context, { ...foreign, resource: { ...foreign.resource, resourceId: 'absent-goal' } },
    authority).code, 'cross_scope_resource');
  assert.equal(decide(context, { ...request, environmentId: 'dev' }, authority).code, 'invalid_policy_request');
  assert.equal(decide(context, { ...request, resource: { ...goal, scope: undefined } }, authority).outcome, 'deny');
  for (const malformed of [null, undefined, 0, [], { version: 2 }, { get operation() { throw new Error('untrusted'); } }]) {
    assert.equal(PolicyDecisionSchema.parse(decide(context, malformed, authority)).outcome, 'deny');
    assert.equal(PolicyDecisionSchema.parse(decide(context, request, malformed)).outcome, 'deny');
  }
});

await test('U-DEC-3/4 decisions are deterministic and removing authority cannot create an allow', () => {
  const next = seeded(41);
  for (let i = 0; i < 64; i++) {
    const resource = { ...goal, resourceId: 'goal-' + next() };
    const { context, request, authority, permission, row } = scenario('goal.create', resource);
    assert.equal(decide(context, request, authority).outcome, 'allow');
    const rolePolicy = { ...authority.rolePolicy, operations: authority.rolePolicy.operations.filter(
      operation => operation.operationId !== row.operationId,
    ) };
    for (const input of [request, { ...request, purpose: 'other-purpose' },
      { ...request, resource: { ...resource, scope: productB } }, { ...request, grant: grantRef('wrong-grant') }]) {
      const original = decide(context, input, authority);
      assert.deepEqual(decide(context, structuredClone(input), structuredClone(authority)), original);
      for (const narrowed of [
        { ...authority, grants: grantAuthority([]) },
        { ...authority, rolePolicy, epoch: { ...authority.epoch, rolePolicyDigest: rolePolicyDigest(rolePolicy) } },
        { ...authority, registryRow: undefined },
      ]) assert.equal(decide(context, input, narrowed).outcome, 'deny');
    }
    const changed = decide(context, { ...request, resource: { ...resource, resourceId: 'other-goal' } }, authority);
    assert.equal(changed.code, 'grant_subject_action_resource_mismatch');
    assert.equal(decide(context, request, { ...authority, grants: grantAuthority([
      { ...permission, grantee: worker },
    ]) }).code, 'grant_subject_action_resource_mismatch');
  }
  const { context, request, authority } = scenario('goal.create', goal, { role: 'service' });
  const widened = { ...authority.rolePolicy, operations: authority.rolePolicy.operations.map(row =>
    row.operationId === request.operation ? { ...row, roles: [...row.roles, 'service' as const] } : row) };
  assert.equal(decide(context, request, { ...authority, rolePolicy: widened,
    epoch: { ...authority.epoch, rolePolicyDigest: rolePolicyDigest(widened) } }).code, 'role_not_allowed');
});

await test('U-DEC checks live grant refs, deny watermark, revocation and attenuation', () => {
  const { context, request, authority, permission } = scenario('evidence.read', { scope: gogo, kind: 'brain', resourceId: 'brain-1' });
  assert.equal(decide(context, request, authority).code, 'allow');
  const parent = { ...permission, ...grantRef('parent'), grantee: worker, delegationAllowed: true };
  const child = { ...permission, kind: 'delegated' as const, parent: grantRef(parent.grantId), grantor: worker };
  const liveGrants = grantAuthority([parent, child]);
  assert.equal(decide(context, request, { ...authority, grants: liveGrants }).code, 'allow');
  for (const grants of [
    { ...liveGrants, revokedGrantIds: [parent.grantId] },
    { ...liveGrants, revokedGrantIds: [child.grantId] },
    { ...liveGrants, grants: [parent, { ...child, revision: child.revision + 1 }] },
    { ...liveGrants, grants: [parent, { ...child, revokeEpoch: child.revokeEpoch + 1 }] },
    { ...liveGrants, grants: [parent, { ...child, expiresAt: now }] },
  ]) assert.equal(decide(context, request, { ...authority, grants }).code, 'grant_invalid_or_expired');
  assert.equal(decide(context, request, { ...authority,
    grants: { ...liveGrants, replayedDenyWatermark: authority.epoch.denyWatermark - 1 } }).code, 'grant_authority_unavailable');
  assert.equal(decide(context, request, { ...authority,
    grants: grantAuthority([parent, { ...child, capability: { ...child.capability, exportAllowed: true } }]) }).code,
  'delegation_not_attenuated');
  assert.equal(decide(context, request, { ...authority,
    epoch: { ...authority.epoch, rolePolicyDigest: 'b'.repeat(64) } }).code, 'role_not_allowed');
});

await test('U-REG-1 all current commands, dispatch/read operations and Telegram commands have unique rows', () => {
  for (const row of OPERATION_REGISTRY) assert.deepEqual(OperationSchema.parse(row), row);
  const ids = OPERATION_REGISTRY.map(row => row.operationId);
  assert.equal(ids.length, new Set(ids).size);
  const kinds = CommandSchema.options.map(schema => schema.shape.kind.value);
  assert.deepEqual(Object.keys(COMMAND_OPERATIONS).sort(), kinds.sort());
  assert.equal(new Set(Object.values(COMMAND_OPERATIONS)).size, kinds.length);
  for (const id of Object.values(COMMAND_OPERATIONS)) assert.equal(ids.filter(value => value === id).length, 1, id);

  // The Telegram ingress schema is local to its handler. Use its literals until 015 exposes the catalog.
  const ingress = readFileSync(new URL('../../src/planning/review-ingress.ts', import.meta.url), 'utf8');
  const telegramCommands = new Set(Array.from(ingress.matchAll(/'(\/goal-[a-z-]+)'/g), match => match[1]?.slice(1)));
  assert.ok(telegramCommands.size > 0);
  assert.deepEqual(ids.filter(id => id.startsWith('telegram.command.')).sort(),
    [...telegramCommands].sort().map(command => 'telegram.command.' + command));

  // ContextCollector.use and BrainQueries.documents/export share the evidence operations.
  const required = ['effect.dispatch', 'effect.preplan_read', 'effect.reconcile', 'evidence.read', 'evidence.export',
    'goal.read', 'model.dispatch', 'handoff.accept', 'grant.delegate', 'grant.revoke'];
  for (const id of required) assert.equal(ids.filter(value => value === id).length, 1, id);
});

await test('U-REG-2 each resource class requires a grant for the exact target', () => {
  const vectors = [
    ['scope.read', { scope: organization, kind: 'organization', resourceId: organization.organizationId }],
    ['scope.read', { scope: personal, kind: 'personal_domain', resourceId: personal.personalDomainId }],
    ['scope.read', { scope: workspace, kind: 'workspace', resourceId: workspace.workspaceId }],
    ['scope.read', { scope: gogo, kind: 'product', resourceId: gogo.productId }],
    ['goal.read', goal],
    ['plan.answer', { scope: gogo, kind: 'plan', resourceId: 'plan-1' }],
    ['handoff.accept', { scope: gogo, kind: 'task', resourceId: 'task-1' }],
    ['evidence.read', { scope: gogo, kind: 'brain', resourceId: 'brain-1' }],
    ['evidence.read', { scope: gogo, kind: 'source', resourceId: 'source-1' }],
    ['evidence.read', { scope: gogo, kind: 'document', resourceId: 'document-1' }],
    ['evidence.read', { scope: gogo, kind: 'memory', resourceId: 'memory-1' }],
    ['agent.use', { scope: gogo, kind: 'agent', resourceId: 'reviewer' }],
    ['connector.read', { scope: gogo, kind: 'tool', resourceId: 'github-connector' }],
    ['cli.read', { scope: gogo, kind: 'tool', resourceId: 'codex' }],
    ['repository.read', { scope: gogo, kind: 'repository', resourceId: 'repo-123' }],
    ['plan.decide', { ...planAuthority().plan.path, kind: 'approval', resourceId: 'plan-1', taskId: null }],
  ] satisfies [OperationId, Resource][];
  for (const [operation, resource] of vectors) {
    const { context, request, authority } = scenario(operation, resource, { scope: resource.scope });
    assert.equal(decide(context, request, authority).code, 'allow', operation + '/' + resource.kind);
    assert.equal(decide(context, { ...request, grant: undefined }, authority).code, 'grant_invalid_or_expired');
  }
  const sharedResource = { scope: organization, kind: 'document', resourceId: 'shared-document' } as const;
  const shared = scenario('evidence.read', sharedResource);
  assert.equal(decide(shared.context, shared.request, shared.authority).code, 'allow');
  const exported = scenario('evidence.export', sharedResource);
  assert.equal(decide(exported.context, exported.request, exported.authority).code, 'allow');
  assert.equal(decide(exported.context, exported.request, { ...exported.authority, grants: grantAuthority([
    { ...exported.permission, capability: { ...exported.permission.capability, exportAllowed: false } },
  ]) }).code, 'cross_scope_resource');
  const privateRead = scenario('evidence.read', { ...sharedResource, scope: personal });
  assert.equal(decide(privateRead.context, privateRead.request, { ...privateRead.authority,
    grants: grantAuthority([]) }).code, 'grant_invalid_or_expired');
});

await test('U-DEC current Owner approval is bound to the plan, with the grant guard before the approval guard', () => {
  const live = planAuthority();
  const ownerContext = authenticate('owner');
  const approval = recordOwnerDecision(ownerContext, callback(live), decisionAuthority(live));
  const binding = { path: live.plan.path, planDigest: planDigest(live.plan), taskId: null };
  const admission = scenario('plan.admit', { ...binding.path, kind: 'approval', resourceId: binding.path.planId, taskId: null });
  const request = { ...admission.request, approval: binding };
  const authority = { ...admission.authority, grants: grantAuthority([admission.permission, ownerGrant]),
    approval: { kind: 'plan' as const, approval, live } };
  assert.equal(decide(admission.context, request, authority).code, 'allow');
  assert.equal(decide(admission.context, request, { ...authority,
    grants: { ...authority.grants, revokedGrantIds: [ownerGrant.grantId] } }).code, 'current_owner_approval_required');
  assert.equal(decide(admission.context, request, { ...authority, approval: undefined, grants: grantAuthority([]) }).code,
    'grant_invalid_or_expired');
  assert.equal(decide(admission.context, request, { ...authority, approval: 'forged', grants: grantAuthority([]) }).code,
    'grant_invalid_or_expired');
  assert.equal(decide(admission.context, { ...request, approval: { ...binding, planDigest: 'b'.repeat(64) } },
    authority).code, 'current_owner_approval_required');
  for (const role of ['employee', 'admin', 'specialist', 'service', 'external_agent'] as const) {
    const nonOwner = scenario('plan.admit', admission.request.resource, { role });
    assert.equal(decide(nonOwner.context, request, { ...nonOwner.authority, approval: authority.approval }).code,
      'role_not_allowed');
  }

  const effect = effectAuthority(live, approval);
  const { recordedIntent: intent } = effect;
  const dispatch = scenario('effect.dispatch', intent.approvedAction.capability.resource, { role: 'service', subject: worker });
  const dispatchRequest = { ...dispatch.request, approval: { ...binding, taskId: intent.path.taskId } };
  const dispatchAuthority = { ...dispatch.authority, grants: grantAuthority([dispatch.permission, ownerGrant, workerGrant]),
    approval: { kind: 'effect' as const, effect, arguments: args } };
  assert.equal(decide(dispatch.context, dispatchRequest, dispatchAuthority).code, 'allow');
  assert.equal(decide(dispatch.context, dispatchRequest, { ...dispatchAuthority,
    approval: { ...dispatchAuthority.approval, arguments: { ...args, path: 'src/substituted.ts' } } }).code,
  'current_owner_approval_required');
  assert.equal(decide(dispatch.context, dispatchRequest, { ...dispatchAuthority,
    approval: { ...dispatchAuthority.approval, effect: { ...effect, approval: null } } }).code, 'current_owner_approval_required');
});

await test('U-AUTH-1 only the live rechecked token authorizes its operation, target and epoch', async () => {
  const { context, request, authority } = scenario('goal.create', goal);
  const receipt = decide(context, request, authority);
  const deadline = Date.now() + 30_000;
  const { authorize, requireAuthorizedOperation } = createOperationAuthorizer(() => Promise.resolve(true));
  const assertToken = (value: unknown) => requireAuthorizedOperation(value, 'goal.create', goal, authority.epoch);
  const unrelatedGate = createOperationAuthorizer(() => Promise.resolve(false));
  const uncalled = () => assert.fail('must not start unauthorized work');
  await assert.rejects(unrelatedGate.authorize(context, 'goal.create', request, authority, deadline, uncalled), /operation_not_authorized/);
  await assert.rejects(authorize(context, 'goal.create', request, authority, Date.now(), uncalled), /operation_not_authorized/);
  await assert.rejects(authorize(context, 'goal.create', receipt, authority, deadline, uncalled), /operation_not_authorized/);
  const saved = await authorize(context, 'goal.create', request, authority, deadline, token => {
    assert.equal(Object.isFrozen(token), true);
    assertToken(token);
    const unrelatedInspector = unrelatedGate.requireAuthorizedOperation;
    assert.throws(() => unrelatedInspector(token, 'goal.create', goal, authority.epoch), /invalid_authorized_operation/);
    assert.throws(() => JSON.stringify(token), /authorized_operation_not_serializable/);
    const serialized: unknown = JSON.parse(JSON.stringify({ operation: 'goal.create', resource: goal, epoch: authority.epoch }));
    for (const forgery of [structuredClone(token), { ...token }, serialized, receipt, receipt.decisionId]) {
      assert.throws(() => assertToken(forgery), /invalid_authorized_operation/);
    }
    assert.throws(() => requireAuthorizedOperation(token, 'goal.read', goal, authority.epoch), /invalid_authorized_operation/);
    assert.throws(() => requireAuthorizedOperation(token, 'goal.create', { ...goal, resourceId: 'other' }, authority.epoch),
      /invalid_authorized_operation/);
    assert.throws(() => requireAuthorizedOperation(token, 'goal.create', goal, { ...authority.epoch, denyHead: 'b'.repeat(64) }),
      /invalid_authorized_operation/);
    return Promise.resolve(token);
  });
  assert.throws(() => assertToken(saved), /invalid_authorized_operation/);
});

await test('U-V1-1 ACL mapping preserves Owner/member/viewer and never derives admin', () => {
  const acl = { users: [
    { id: '123456789', role: 'owner' }, { id: '987654321', role: 'member' }, { id: '555555555', role: 'viewer' },
  ] };
  const mapped = mapV1Acl(acl);
  assert.deepEqual(mapped, mapV1Acl(structuredClone(acl)));
  assert.deepEqual(mapped, [
    { externalId: '123456789', role: 'owner', privileges: ['command', 'goal_read'] },
    { externalId: '987654321', role: 'employee', privileges: ['command', 'goal_read'] },
    { externalId: '555555555', role: 'employee', privileges: ['goal_read'] },
  ]);
  for (const user of mapped) {
    const read = scenario('telegram.command.goal-status', goal, { role: user.role });
    const write = scenario('goal.create', goal, { channel: 'gogo_telegram', role: user.role });
    assert.equal(decide(read.context, read.request, { ...read.authority,
      membership: { ...read.authority.membership, privileges: [...user.privileges] } }).code, 'allow');
    assert.equal(decide(write.context, write.request, { ...write.authority,
      membership: { ...write.authority.membership, privileges: [...user.privileges] } }).code,
    user.externalId === '555555555' ? 'role_not_allowed' : 'allow');
  }
  for (const role of ['admin', 'AgentManager', 'unknown']) assert.throws(() => mapV1Acl({ users: [{ id: '123', role }] }));
  assert.throws(() => mapV1Acl({ users: [...acl.users, { id: '555555555', role: 'owner' }] }), /duplicate_telegram_identity/);
});
