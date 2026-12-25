import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { recordOwnerDecision } from '../../src/contracts/admission.ts';
import { canonicalDigest, planDigest } from '../../src/contracts/digests.ts';
import type { Resource } from '../../src/contracts/expansion.ts';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import {
  commandOperation, createOperationAuthorizer, decide as decideRaw, IdentityBindingSchema, LegacyBindingSchema, mapV1Acl, registryInvariantViolations,
  OPERATION_REGISTRY, OperationSchema, PolicyBindingSchema, PolicyDecisionSchema, rolePolicyDigest,
} from '../../src/contracts/policy.ts';
import type { Operation, OperationId, PolicyAuthority, PolicyRequest } from '../../src/contracts/policy.ts';
import { CommandSchema } from '../../src/persistence/commands.ts';
import { PolicyGate } from '../../src/persistence/policy.ts';
import { ConnectionBroker, transaction } from '../../src/persistence/postgres.ts';
import {
  args, authenticate, callback, decisionAuthority, effectAuthority, epoch, gogo, grant, grantAuthority, grantRef,
  hash, now, organization, owner, ownerCapability, ownerGrant, personal, planAuthority, productB, reviewer, seeded, session, worker,
  workspace,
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
    // Trusted facts: the Goal Owner of the target goal and the current workflow-order proof.
    goalOwner: owner, workflowOrder: { current: true },
  };
  const request: PolicyRequest = {
    version: 1, operation, resource, purpose, correlationId: 'policy-test',
    ...(row.grantSubject === 'caller' && { grant: grantRef(permission.grantId) }),
  };
  return { context, request, authority, permission, row };
}

const goal = { kind: 'goal', scope: gogo, resourceId: 'goal-1' } as const;
// Trusted receipt binding supplied by the gate. Tests that exercise a missing binding call decideRaw directly.
const readBinding = { kind: 'read' } as const;
function decide(context: Parameters<typeof decideRaw>[0], request: unknown, authority: unknown, binding: unknown = readBinding) {
  return decideRaw(context, request, authority, binding);
}

await test('#450 legacy policy authorizes only Owner Goal control with a live grant', () => {
  const legacy = (authority: PolicyAuthority): PolicyAuthority => {
    const rolePolicy = { ...authority.rolePolicy, policyId: 'g5-macmini-pilot',
      operations: authority.rolePolicy.operations.filter(row => row.operationId !== 'usage.append') };
    return { ...authority, legacyPreplanClose: true, rolePolicy,
      epoch: { ...authority.epoch, rolePolicyDigest: rolePolicyDigest(rolePolicy, true) } };
  };
  const control = scenario('goal.control.owner', goal, { channel: 'cli' });
  const authority = legacy(control.authority);
  const binding = { kind: 'command', goalId: goal.resourceId, commandId: 'close-command' };
  assert.equal(decide(control.context, control.request, authority, binding).code, 'allow');
  assert.equal(decide(control.context, control.request, { ...authority, grants: grantAuthority([]) }, binding).code,
    'grant_invalid_or_expired');
  const create = scenario('goal.create', goal, { channel: 'cli' });
  assert.equal(decide(create.context, create.request, legacy(create.authority), binding).code, 'role_not_allowed');
});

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
  const mapped = kinds.flatMap(kind => kind === 'goal_control'
    ? [[kind + '/stop', commandOperation({ kind, control: { kind: 'stop' } })] as const,
      [kind + '/stall', commandOperation({ kind, control: { kind: 'stall' } })] as const]
    : kind === 'record_decision'
      ? ['approve', 'reject', 'answer'].map(action => [kind + '/' + action, commandOperation({ kind, callback: { action } })] as const)
      : [[kind, commandOperation({ kind })] as const]);
  for (const [kind, id] of mapped) {
    assert.equal(ids.filter(value => value === id).length, 1, 'command kind without a registry row: ' + kind);
  }
  assert.equal(new Set(mapped.map(([, id]) => id)).size, mapped.length);
  assert.equal(commandOperation({ kind: 'unknown_command' }), undefined);
  assert.equal(commandOperation({ kind: 'toString' }), undefined);
  assert.equal(commandOperation(null), undefined);

  // The Telegram ingress schema is local to its handler. Use its literals until 015 exposes the catalog.
  const ingress = readFileSync(new URL('../../src/planning/review-ingress.ts', import.meta.url), 'utf8');
  const telegramCommands = new Set(Array.from(ingress.matchAll(/'(\/goal-[a-z-]+)'/g), match => match[1]?.slice(1)));
  assert.ok(telegramCommands.size > 0);
  assert.deepEqual(ids.filter(id => id.startsWith('telegram.command.')).sort(),
    [...telegramCommands].sort().map(command => 'telegram.command.' + command));

  // ContextCollector.use and BrainQueries.documents/export share the evidence operations.
  const required = ['effect.dispatch', 'effect.preplan_read', 'effect.reconcile', 'evidence.read', 'evidence.export',
    'goal.read', 'model.dispatch', 'handoff.accept', 'grant.delegate', 'grant.revoke', 'grant.issue_root', 'identity.bind'];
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

function admission() {
  const live = planAuthority();
  const approval = recordOwnerDecision(authenticate('owner'), callback(live), decisionAuthority(live));
  const binding = { path: live.plan.path, planDigest: planDigest(live.plan), taskId: null };
  const resource = { ...binding.path, kind: 'approval', resourceId: binding.path.planId, taskId: null } as const;
  const base = scenario('plan.admit', resource, { role: 'service', subject: worker });
  const request = { ...base.request, approval: binding };
  const authority = { ...base.authority, grants: grantAuthority([ownerGrant]), approval: { kind: 'plan' as const, approval, live } };
  return { ...base, live, approval, binding, resource, request, authority };
}

await test('D-4 the real service worker admits with the Owner\'s current approval; nobody else can', () => {
  const { context, request, authority, resource } = admission();
  assert.equal(decide(context, request, authority).code, 'allow', 'service worker admits with Owner approval');
  const human = scenario('plan.admit', resource, { channel: 'cli' });
  assert.equal(decide(human.context, request, { ...human.authority, approval: authority.approval }).code,
    'channel_not_allowed', 'Owner on a human channel cannot admit');
  for (const role of ['owner', 'employee', 'admin', 'specialist', 'external_agent'] as const) {
    const other = scenario('plan.admit', resource, { role });
    assert.equal(decide(other.context, request, { ...other.authority, approval: authority.approval }).code,
      'role_not_allowed', role + ' on the worker channel cannot admit');
  }
});

await test('D-8/D-22 approval_owner checks the Owner\'s grant in the approval stage, never a caller grant', () => {
  const { context, request, authority, permission } = admission();
  assert.equal(decide(context, { ...request, grant: grantRef(permission.grantId) }, {
    ...authority, grants: grantAuthority([ownerGrant, permission]) }).code, 'invalid_policy_request', 'caller grant on approval_owner');
  assert.equal(decide(context, request, { ...authority,
    grants: { ...authority.grants, revokedGrantIds: [ownerGrant.grantId] } }).code, 'current_owner_approval_required',
  'revoked Owner grant');
  assert.equal(decide(context, request, { ...authority, grants: grantAuthority([]) }).code, 'current_owner_approval_required');
  assert.equal(decide(context, request, { ...authority, approval: undefined }).code, 'current_owner_approval_required');
  assert.equal(decide(context, request, { ...authority, approval: 'forged' }).code, 'current_owner_approval_required');
  assert.equal(decide(context, { ...request, approval: { ...request.approval, planDigest: 'b'.repeat(64) } },
    authority).code, 'current_owner_approval_required');
  const issue = scenario('grant.issue_root', { scope: gogo, kind: 'tool', resourceId: 'tool-1' });
  assert.equal(decide(issue.context, { ...issue.request, grant: grantRef(issue.permission.grantId) }, issue.authority).code,
    'invalid_policy_request', 'caller grant on grantSubject none');
});

await test('D-10 workflow order is a trusted fact; missing or false denies', () => {
  const { context, request, authority } = admission();
  assert.equal(decide(context, request, { ...authority, workflowOrder: { current: false } }).code, 'workflow_order_required',
    'admit with a stale order proof');
  assert.equal(decide(context, request, { ...authority, workflowOrder: undefined }).code, 'workflow_order_required');
  const control = scenario('goal.control.worker', goal, { role: 'service', subject: worker });
  assert.equal(decide(control.context, control.request, control.authority).code, 'allow');
  assert.equal(decide(control.context, control.request, { ...control.authority, workflowOrder: { current: false } }).code,
    'workflow_order_required', 'worker command without workflow order');
  assert.equal(decide(control.context, control.request, { ...control.authority, workflowOrder: { current: 'yes' } }).code,
    'invalid_policy_authority');
});

await test('D-7 effect.dispatch consumes the Owner approval with the caller\'s grant checked first', () => {
  const { live, approval, binding } = admission();
  const row = OPERATION_REGISTRY.find(entry => entry.operationId === 'effect.dispatch');
  assert.equal(row?.approvalClass, 'consumes_owner_approval');
  assert.equal(row.grantSubject, 'caller');
  const effect = effectAuthority(live, approval);
  const { recordedIntent: intent } = effect;
  const dispatch = scenario('effect.dispatch', intent.approvedAction.capability.resource, { role: 'service', subject: worker });
  const dispatchRequest = { ...dispatch.request, approval: { ...binding, taskId: intent.path.taskId } };
  const dispatchAuthority = { ...dispatch.authority, grants: grantAuthority([dispatch.permission]),
    approval: { kind: 'effect' as const, effect, arguments: args } };
  assert.equal(decide(dispatch.context, dispatchRequest, dispatchAuthority).code, 'allow');
  assert.equal(decide(dispatch.context, { ...dispatchRequest, grant: undefined }, { ...dispatchAuthority, approval: undefined }).code,
    'grant_invalid_or_expired', 'grant guard runs before the approval guard');
  assert.equal(decide(dispatch.context, dispatchRequest, { ...dispatchAuthority,
    approval: { ...dispatchAuthority.approval, arguments: { ...args, path: 'src/substituted.ts' } } }).code,
  'current_owner_approval_required');
  assert.equal(decide(dispatch.context, dispatchRequest, { ...dispatchAuthority,
    approval: { ...dispatchAuthority.approval, effect: { ...effect, approval: null } } }).code, 'current_owner_approval_required');
  assert.equal(decide(dispatch.context, dispatchRequest, { ...dispatchAuthority, approval: { ...dispatchAuthority.approval,
    effect: { ...effect, grants: { ...effect.grants, denyWatermark: 3, replayedDenyWatermark: 3 } },
  } }).code, 'current_owner_approval_required', 'an earlier domain grant snapshot cannot authorize start');
});

await test('I-EFF-1 a recorded allow can mint a start token once in its own transaction', async () => {
  const { context, request, authority, permission } = scenario('goal.create', goal);
  const head = { sequence: authority.epoch.denyWatermark, hash: authority.epoch.denyHead };
  const unused = () => assert.fail('unexpected checkout');
  const gate = new PolicyGate({ join: () => Promise.resolve(head), authority: () => Promise.resolve(authority),
    environmentId: authority.environmentId, policyDigest: authority.epoch.rolePolicyDigest,
    bind: () => Promise.resolve(), head: () => Promise.resolve(head), recordDenial: () => assert.fail('unexpected deny receipt'),
    transactions: new ConnectionBroker({ connect: unused, end: unused }, { head: () => Promise.resolve(head) }),
  });
  const client = {
    query: (statement: string) => Promise.resolve({
      rows: statement.startsWith('SELECT body FROM v2.policy_caller_grants') ? [{ body: permission }] : [], rowCount: 1,
    }),
    release() {},
  };
  await transaction(client, async start => {
    const decision = await gate.authorizeIn(start, context, request, { kind: 'command', goalId: 'goal-1', commandId: 'command-1' });
    const work = () => assert.fail('unbound token reached work');
    await transaction({ ...client }, other => assert.rejects(gate.withAuthorizedIn(other, 'goal.create', decision, work), /operation_not_authorized/));
    await assert.rejects(gate.withAuthorizedIn(start, 'goal.create', { ...decision }, work), /operation_not_authorized/);
    const requireOperation: PolicyGate['requireAuthorizedOperation'] = gate.requireAuthorizedOperation;
    assert.equal(await gate.withAuthorizedIn(start, 'goal.create', decision, token => {
      requireOperation(token, 'goal.create', goal, authority.epoch);
      return Promise.resolve('used');
    }), 'used');
    await assert.rejects(gate.withAuthorizedIn(start, 'goal.create', decision, work), /operation_not_authorized/);
  });
});

const signing = ['plan.decide', 'owner_review.respond', 'plan.answer', 'replan.resolve_exhaustion', 'goal.control.owner',
  'telegram.command.goal-approve', 'telegram.command.goal-reject', 'telegram.command.goal-request-changes',
  'telegram.command.goal-answer', 'telegram.command.goal-run', 'telegram.command.goal-repair', 'telegram.command.goal-end',
] as const satisfies OperationId[];
function signingResource(operation: OperationId): Resource {
  const kind = OPERATION_REGISTRY.find(row => row.operationId === operation)?.resourceKinds[0];
  return kind === 'approval' ? { ...planAuthority().plan.path, kind, resourceId: 'plan-1', taskId: null }
    : kind === 'plan' ? { scope: gogo, kind, resourceId: 'plan-1' } : goal;
}

await test('D-5/D-9 only the Goal Owner signs; a second owner, a missing fact and a service principal cannot', () => {
  const secondOwner = { actorId: 'human-2', principalId: 'gogo-owner-2' };
  for (const operation of signing) {
    const resource = signingResource(operation);
    const row = OPERATION_REGISTRY.find(entry => entry.operationId === operation);
    assert.equal(row?.approvalClass, 'owner_signature', operation);
    const signed = scenario(operation, resource);
    assert.equal(decide(signed.context, signed.request, signed.authority).code, 'allow', operation);
    const other = scenario(operation, resource, { subject: secondOwner });
    assert.equal(decide(other.context, other.request, other.authority).code, 'goal_owner_required',
      operation + ': a non-Goal-Owner owner cannot sign');
    assert.equal(decide(signed.context, signed.request, { ...signed.authority, goalOwner: undefined }).code,
      'goal_owner_required', operation + ': missing goalOwner');
    const service = scenario(operation, resource, { role: 'service', subject: worker });
    assert.equal(decide(service.context, service.request, service.authority).code, 'role_not_allowed', operation + ': service signing');
  }
  for (const operation of ['telegram.command.goal-review', 'telegram.command.goal-review-node', 'telegram.command.goal-question'] as const) {
    assert.equal(OPERATION_REGISTRY.find(row => row.operationId === operation)?.approvalClass, 'none', operation);
  }
});

await test('D-6 goal_control splits by control kind and by channel', () => {
  assert.equal(commandOperation({ kind: 'goal_control', control: { kind: 'stop' } }), 'goal.control.owner');
  assert.equal(commandOperation({ kind: 'goal_control', control: { kind: 'stall' } }), 'goal.control.worker');
  assert.equal(commandOperation({ kind: 'goal_control', control: { kind: 'expire', wait: { evidenceId: 'w', revision: 1,
    digest: 'a'.repeat(64) }, epoch: 1 } }), 'goal.control.worker');
  assert.equal(commandOperation({ kind: 'goal_control', control: { kind: 'bogus' } }), undefined);
  const workerOnHuman = scenario('goal.control.worker', goal, { channel: 'cli', role: 'service', subject: worker });
  assert.equal(decide(workerOnHuman.context, workerOnHuman.request, workerOnHuman.authority).code, 'channel_not_allowed',
    'goal.control.worker on a human channel');
  const ownerOnWorker = scenario('goal.control.owner', goal, { channel: 'worker' });
  assert.equal(decide(ownerOnWorker.context, ownerOnWorker.request, ownerOnWorker.authority).code, 'channel_not_allowed');
  const serviceOwnerControl = scenario('goal.control.owner', goal, { role: 'service', subject: worker });
  assert.equal(decide(serviceOwnerControl.context, serviceOwnerControl.request, serviceOwnerControl.authority).code,
    'role_not_allowed');
});

await test('D-12/D-9 scope-Owner signing for root grants and identity binding needs no goalOwner', () => {
  const vectors = [
    ['grant.issue_root', { scope: gogo, kind: 'repository', resourceId: 'repo-123' }],
    ['grant.issue_root', { ...planAuthority().plan.path, kind: 'approval', resourceId: 'plan-1', taskId: null }],
    ['identity.bind', { scope: gogo, kind: 'product', resourceId: gogo.productId }],
    ['identity.bind', { scope: personal, kind: 'personal_domain', resourceId: personal.personalDomainId }],
  ] satisfies [OperationId, Resource][];
  for (const [operation, resource] of vectors) {
    const row = OPERATION_REGISTRY.find(entry => entry.operationId === operation);
    assert.deepEqual([row?.approvalClass, row?.grantSubject, row?.channels, row?.roles],
      ['scope_owner_signature', 'none', ['cli', 'api'], ['owner']]);
    const signed = scenario(operation, resource, { scope: resource.scope, subject: { actorId: 'human-9', principalId: 'scope-owner' } });
    assert.equal(decide(signed.context, signed.request, { ...signed.authority, goalOwner: undefined }).code, 'allow',
      operation + ' by the scope Owner without goalOwner');
    const admin = scenario(operation, resource, { scope: resource.scope, role: 'admin' });
    assert.equal(decide(admin.context, admin.request, admin.authority).code, 'role_not_allowed', operation + ' by admin');
    const foreign = scenario(operation, resource, { scope: productB });
    assert.equal(decide(foreign.context, foreign.request, foreign.authority).code, 'cross_scope_resource',
      operation + ' by the owner of another scope');
  }
  assert.deepEqual(OPERATION_REGISTRY.find(row => row.operationId === 'grant.issue_root')?.resourceKinds,
    ['agent', 'task', 'tool', 'brain', 'source', 'document', 'memory', 'repository', 'approval', 'usage']);
});

await test('D-16/D-17 grant.revoke: the active grantor or the scope Owner, nobody else', () => {
  const resource = { scope: gogo, kind: 'tool', resourceId: 'tool-1' } as const;
  const row = OPERATION_REGISTRY.find(entry => entry.operationId === 'grant.revoke');
  assert.deepEqual([row?.channels, row?.roles, row?.approvalClass, row?.grantSubject],
    [['cli', 'api', 'worker'], ['owner', 'admin', 'employee', 'specialist', 'service', 'external_agent'], 'none', 'none']);
  const grantor = scenario('grant.revoke', resource, { channel: 'worker', role: 'service', subject: worker });
  const byGrantor = { ...grantor.authority, revocation: { grantor: worker, grantorActive: true } };
  assert.equal(decide(grantor.context, grantor.request, byGrantor).code, 'allow', 'active grantor revokes');
  assert.equal(decide(grantor.context, grantor.request, { ...byGrantor, revocation: { grantor: worker, grantorActive: false } }).code,
    'revoke_not_authorized', 'inactive grantor');
  assert.equal(decide(grantor.context, grantor.request, grantor.authority).code, 'revoke_not_authorized', 'no revocation fact');
  const employee = scenario('grant.revoke', resource, { role: 'employee', subject: reviewer });
  assert.equal(decide(employee.context, employee.request, { ...employee.authority,
    revocation: { grantor: worker, grantorActive: true } }).code, 'revoke_not_authorized', 'unrelated employee');
  const scopeOwner = scenario('grant.revoke', resource);
  assert.equal(decide(scopeOwner.context, scopeOwner.request, { ...scopeOwner.authority,
    revocation: { grantor: worker, grantorActive: false } }).code, 'allow', 'scope Owner revokes');
});

await test('D-14/D-19 the trusted binding is part of the decision and its identity', () => {
  const { context, request, authority } = scenario('goal.create', goal);
  const bindings = [
    { kind: 'command', goalId: 'goal-1', commandId: 'command-1' },
    { kind: 'attempt', attemptId: 'attempt-1', leaseId: 'lease-1', leaseEpoch: 2 },
    { kind: 'invocation', invocationId: 'invocation-1' },
    { kind: 'policy_mutation', commandId: 'command-1' },
    { kind: 'read' },
  ] as const;
  const unbound = decideRaw(context, request, authority);
  assert.deepEqual([unbound.outcome, unbound.code, unbound.binding], ['deny', 'policy_binding_required', null]);
  assert.deepEqual(decideRaw(context, request, authority, null), unbound);
  const ids = new Set([unbound.decisionId]);
  for (const binding of bindings) {
    assert.deepEqual(PolicyBindingSchema.parse(binding), binding);
    const decision = PolicyDecisionSchema.parse(decide(context, request, authority, binding));
    assert.equal(decision.code, 'allow');
    assert.deepEqual(decision.binding, binding);
    const { decisionId, ...fields } = decision;
    assert.equal(decisionId, canonicalDigest(fields));
    ids.add(decisionId);
  }
  assert.equal(ids.size, bindings.length + 1, 'every binding kind changes decisionId');
  assert.notEqual(decide(context, request, authority, { ...bindings[1], leaseEpoch: 3 }).decisionId,
    decide(context, request, authority, bindings[1]).decisionId);
  assert.equal(decide(context, { ...request, binding: bindings[0] }, authority).code, 'invalid_policy_request',
    'binding inside the request');
  assert.equal(decide(context, request, authority, { kind: 'command', commandId: 'command-1' }).code, 'invalid_policy_authority');
  assert.equal(decide(context, request, authority, { kind: 'read', extra: true }).code, 'invalid_policy_authority');
});

await test('D-1/D-2/D-3/D-11/D-18 operation schema and role policy carry the authority class, grant subject and order', () => {
  const sample = OperationSchema.parse(OPERATION_REGISTRY[0]);
  for (const approvalClass of ['none', 'read_only', 'owner_signature', 'scope_owner_signature', 'consumes_owner_approval']) {
    assert.equal(OperationSchema.safeParse({ ...sample, approvalClass }).success, true, approvalClass);
  }
  assert.equal(OperationSchema.safeParse({ ...sample, approvalClass: 'owner_approval' }).success, false);
  const { grantSubject, order, ...rest } = sample;
  assert.deepEqual([grantSubject, order], ['caller', 'none']);
  assert.equal(OperationSchema.safeParse({ ...rest, order }).success, false);
  assert.equal(OperationSchema.safeParse({ ...rest, grantSubject }).success, false);
  assert.equal(OperationSchema.safeParse({ ...sample, grantRequired: true }).success, false);
  assert.equal(OperationSchema.safeParse({ ...sample, grantSubject: 'owner' }).success, false);
  assert.equal(OperationSchema.safeParse({ ...sample, order: 'any' }).success, false);

  // A role policy row cannot relax the grant subject, order or authority class of its registry row.
  const { context, request, authority } = admission();
  for (const change of [{ grantSubject: 'caller' }, { order: 'none' }, { approvalClass: 'none' }] as const) {
    const relaxed = { ...authority.rolePolicy, operations: authority.rolePolicy.operations.map(row =>
      row.operationId === 'plan.admit' ? { ...row, ...change } : row) };
    assert.equal(decide(context, request, { ...authority, rolePolicy: relaxed,
      epoch: { ...authority.epoch, rolePolicyDigest: rolePolicyDigest(relaxed) } }).code, 'role_not_allowed',
    'role policy relaxes ' + Object.keys(change)[0]);
  }
});

await test('D-1..D-26 rolePolicyDigest moves with the contract and is pinned', () => {
  // The registry is a contract: this digest moves only with a reviewed registry change (S1 was e8efd9b3…, S1b was 41dd6e55…, R3.1 was 68e669a7…).
  const pinned = { version: 1, policyId: 'role-policy-1', operations: OPERATION_REGISTRY.map(row => OperationSchema.parse(row)) } as const;
  assert.notEqual(rolePolicyDigest(pinned), 'e8efd9b30ed8bfcbc60bc38a35a5192863cd444a553b4205d75cd481d5d7a098');
  assert.notEqual(rolePolicyDigest(pinned), '41dd6e55875aacbbc8b1df8f412bf4a1df501f4c1317fa421dac145613368b8f');
  assert.notEqual(rolePolicyDigest(pinned), '68e669a7e67dd62f1c8cf49a20d6b2df8da69a976bd604c940f19b0642dfb021');
  assert.equal(rolePolicyDigest(pinned), 'f048240d720b2423da00da8bba283e46318180d643d0a3ff165c0a50e2e16376');
});

await test('D-20/D-21/D-26 signing rows state the Owner role once; scope signing has no shared read', () => {
  assert.deepEqual(registryInvariantViolations(OPERATION_REGISTRY), []);
  const signingRows = OPERATION_REGISTRY.filter(row => row.approvalClass === 'owner_signature' || row.approvalClass === 'scope_owner_signature');
  assert.ok(signingRows.length >= 14);
  for (const row of signingRows) assert.deepEqual(row.roles, ['owner'], row.operationId);
  const sample = OperationSchema.parse(OPERATION_REGISTRY.find(row => row.operationId === 'identity.bind'));
  const signed = OperationSchema.parse(OPERATION_REGISTRY.find(row => row.operationId === 'plan.decide'));
  for (const [name, row] of [
    ['owner_signature admits admin', { ...signed, roles: ['owner', 'admin'] }],
    ['owner_signature without owner', { ...signed, roles: ['admin'] }],
    ['scope_owner_signature admits employee', { ...sample, roles: ['owner', 'employee'] }],
    ['scope_owner_signature with shared read', { ...sample, sharedRead: true }],
    ['scope_owner_signature with a caller grant', { ...sample, grantSubject: 'caller' }],
  ] satisfies [string, Operation][]) {
    assert.deepEqual(registryInvariantViolations([row]), [row.operationId], name);
  }
});

await test('D-24 a handoff answer belongs to the wait recipient, selected from the trusted Goal head', () => {
  const answer = { kind: 'goal_control', control: { kind: 'answer', wait: { evidenceId: 'w', revision: 1, digest: hash }, epoch: 1,
    answer: { evidenceId: 'a', revision: 1, digest: hash } } } as const;
  const recipientDigest = canonicalDigest(reviewer);
  assert.equal(commandOperation(answer, { wait: { kind: 'handoff', recipientDigest } }), 'goal.control.handoff_answer');
  assert.equal(commandOperation(answer, { wait: { kind: 'handoff' } }), 'goal.control.owner');
  assert.equal(commandOperation(answer, { wait: { kind: 'question', recipientDigest } }), 'goal.control.owner');
  assert.equal(commandOperation(answer), 'goal.control.owner');
  assert.equal(commandOperation({ kind: 'goal_control', control: { kind: 'stop' } }, { wait: { kind: 'handoff', recipientDigest } }),
    'goal.control.owner');
  assert.equal(commandOperation(answer, { wait: { kind: 'handoff', recipientDigest: 'not-a-digest' } }), undefined);
  const row = OPERATION_REGISTRY.find(entry => entry.operationId === 'goal.control.handoff_answer');
  assert.deepEqual([row?.action, row?.resourceKinds, row?.channels, row?.roles, row?.privilege, row?.purposes, row?.approvalClass,
    row?.grantSubject, row?.order], ['control', ['goal'], ['cli', 'api', 'gogo_telegram', 'worker'],
    ['owner', 'admin', 'employee', 'specialist', 'service', 'external_agent'], 'command', ['execution'], 'none', 'none', 'none']);
  const recipient = scenario('goal.control.handoff_answer', goal, { channel: 'gogo_telegram', role: 'specialist', subject: reviewer });
  assert.equal(decide(recipient.context, recipient.request, { ...recipient.authority, handoffWait: { recipientDigest } }).code,
    'allow', 'the recipient answers');
  assert.equal(decide(recipient.context, recipient.request, recipient.authority).code, 'stale_handoff_recipient', 'missing wait fact');
  assert.equal(decide(recipient.context, recipient.request, { ...recipient.authority,
    handoffWait: { recipientDigest: canonicalDigest(owner) } }).code, 'stale_handoff_recipient', 'another recipient');
  const ownerAnswer = scenario('goal.control.handoff_answer', goal);
  assert.equal(decide(ownerAnswer.context, ownerAnswer.request, { ...ownerAnswer.authority, handoffWait: { recipientDigest } }).code,
    'stale_handoff_recipient', 'the Goal Owner is not the recipient');
});

await test('D-25 preserves revocation coverage and limits pilot usage to root issuance', () => {
  const kinds = (operation: OperationId) => OPERATION_REGISTRY.find(row => row.operationId === operation)?.resourceKinds ?? [];
  const revocable = new Set(kinds('grant.revoke'));
  assert.deepEqual(kinds('grant.issue_root').filter(kind => !revocable.has(kind)), ['usage']);
  assert.ok(kinds('grant.delegate').every(kind => revocable.has(kind)));
  assert.ok(!kinds('grant.delegate').includes('usage'));
  for (const resource of [{ scope: gogo, kind: 'repository', resourceId: 'repo-123' },
    { ...planAuthority().plan.path, kind: 'approval', resourceId: 'plan-1', taskId: null }] satisfies Resource[]) {
    const revoke = scenario('grant.revoke', resource);
    assert.equal(decide(revoke.context, revoke.request, revoke.authority).code, 'allow', 'scope Owner revokes ' + resource.kind);
  }
});

await test('D-15 identity bindings record who named an admin', () => {
  const binding = { version: 1, channel: 'gogo_telegram', externalDigest: 'a'.repeat(64), actorId: 'human-1', scopeId: 'gogo',
    principalId: 'gogo-owner', epoch: 3, active: true, namedBy: null } as const;
  assert.deepEqual(IdentityBindingSchema.parse(binding), binding);
  assert.equal(IdentityBindingSchema.parse({ ...binding, namedBy: 'owner-decision-1' }).namedBy, 'owner-decision-1');
  assert.equal(IdentityBindingSchema.safeParse({ ...binding, namedBy: undefined }).success, false);
});

await test('U-AUTH-1 only the live rechecked token authorizes its operation, target and epoch', async () => {
  const { context, request, authority } = scenario('goal.create', goal);
  const receipt = decide(context, request, authority);
  const deadline = Date.now() + 30_000;
  const { authorize, requireAuthorizedOperation } = createOperationAuthorizer(() => Promise.resolve(true));
  const assertToken = (value: unknown) => requireAuthorizedOperation(value, 'goal.create', goal, authority.epoch);
  const unrelatedGate = createOperationAuthorizer(() => Promise.resolve(false));
  const uncalled = () => assert.fail('must not start unauthorized work');
  await assert.rejects(unrelatedGate.authorize(context, 'goal.create', request, authority, readBinding, deadline, uncalled), /operation_not_authorized/);
  await assert.rejects(authorize(context, 'goal.create', request, authority, readBinding, Date.now(), uncalled), /operation_not_authorized/);
  await assert.rejects(authorize(context, 'goal.create', receipt, authority, readBinding, deadline, uncalled), /operation_not_authorized/);
  const saved = await authorize(context, 'goal.create', request, authority, readBinding, deadline, token => {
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

await test('U-V1-1/D-13 ACL mapping preserves Owner/member/viewer, never derives admin, refuses ambiguous shapes', () => {
  const acl = { users: [
    { id: '123456789', role: 'owner' }, { id: '987654321', role: 'member' }, { id: '555555555', role: 'viewer' },
  ] };
  for (const user of mapV1Acl(acl).bindings) assert.notEqual(user.role, 'admin', 'mapV1Acl yielded admin');
  const next = seeded(7);
  for (let i = 0; i < 64; i++) {
    const role = ['owner', 'member', 'viewer'][next() % 3];
    for (const user of mapV1Acl({ users: [{ id: String(1000 + (next() % 1_000_000)), role }] }).bindings) {
      assert.notEqual(user.role, 'admin', 'mapV1Acl yielded admin');
    }
  }
  const mapped = mapV1Acl(acl).bindings;
  assert.deepEqual(mapV1Acl(acl), { bindings: mapV1Acl(structuredClone(acl)).bindings });
  assert.deepEqual(mapped, [
    { externalId: '123456789', role: 'owner', privileges: ['command', 'goal_read'] },
    { externalId: '987654321', role: 'employee', privileges: ['command', 'goal_read'] },
    { externalId: '555555555', role: 'employee', privileges: ['goal_read'] },
  ]);
  // V1 compares String(u.id), so a numeric id is the same identity.
  assert.deepEqual(mapV1Acl({ users: [{ id: 987654321, role: 'member' }] }), { bindings: [mapped[1]] });
  // D-23: the same SSM document may also carry the agent-manager pair; chat_id is returned and binds nothing.
  for (const pair of [{ chat_id: '-1001234567', user_id: '123456789' }, { chat_id: -1001234567, user_id: 123456789 }]) {
    assert.deepEqual(mapV1Acl({ ...acl, ...pair }), { bindings: mapped, chatId: '-1001234567' }, JSON.stringify(pair));
  }
  assert.deepEqual(mapV1Acl({ ...acl, user_id: '123456789' }), { bindings: mapped });
  for (const user of mapped) {
    const read = scenario('telegram.command.goal-status', goal, { role: user.role });
    const write = scenario('goal.create', goal, { channel: 'gogo_telegram', role: user.role });
    assert.equal(decide(read.context, read.request, { ...read.authority,
      membership: { ...read.authority.membership, privileges: [...user.privileges] } }).code, 'allow');
    assert.equal(decide(write.context, write.request, { ...write.authority,
      membership: { ...write.authority.membership, privileges: [...user.privileges] } }).code,
    user.externalId === '555555555' ? 'role_not_allowed' : 'allow');
  }
  const ambiguous: unknown[] = [
    { users: [...acl.users, { id: '555555555', role: 'owner' }] },
    { users: [...acl.users, { id: '555555555', role: 'viewer' }] },
    { users: [{ id: '123', role: 'admin' }] }, { users: [{ id: '123', role: 'AgentManager' }] },
    { users: [{ id: '123', role: 'owner', roles: ['owner', 'member'] }] },
    { users: [{ id: '123', role: 'owner', name: 'Owner' }] },
    { chat_id: '-1001234567', user_id: '123456789' }, { chat_id: '-1001234567' }, { users: [] },
    { ...acl, user_id: '987654321' }, { ...acl, user_id: '111111111' }, { ...acl, chat_id: 'chat' },
    { ...acl, chat_id: '-1001234567', user_id: 1.5 }, { users: [{ id: '012', role: 'owner' }] },
    { users: [{ id: 1.5, role: 'owner' }] }, null,
  ];
  for (const input of ambiguous) assert.throws(() => mapV1Acl(input), /^Error: ambiguous_legacy_grant$/, JSON.stringify(input));

  const named = { externalId: '123456789', role: 'admin', namedBy: 'owner-decision-1' } as const;
  assert.deepEqual(LegacyBindingSchema.parse(named), named);
  for (const invalid of [{ ...named, namedBy: '' }, { ...named, role: 'owner' }, { externalId: named.externalId, role: 'admin' },
    { ...named, extra: true }]) assert.equal(LegacyBindingSchema.safeParse(invalid).success, false);
});

await test('Astra F-01 journal freshness is checked for operations that resolve no grant', () => {
  for (const [operation, resource] of [
    ['grant.issue_root', { scope: gogo, kind: 'repository', resourceId: 'repo-123' }],
    ['identity.bind', { scope: gogo, kind: 'product', resourceId: gogo.productId }],
    ['grant.revoke', { scope: gogo, kind: 'tool', resourceId: 'tool-1' }],
    ['goal.control.handoff_answer', goal],
  ] satisfies [OperationId, Resource][]) {
    const { context, request, authority } = scenario(operation, resource);
    const fresh = { ...authority, handoffWait: { recipientDigest: canonicalDigest(owner) } };
    assert.equal(decide(context, request, fresh).code, 'allow', operation);
    assert.equal(decide(context, request, { ...fresh,
      grants: { ...fresh.grants, replayedDenyWatermark: fresh.grants.denyWatermark - 1 } }).code, 'grant_authority_unavailable',
    operation + ' with a lagging journal replay');
  }
});

await test('Astra F-02 a decision is authorized by the Owner\'s grant for that decision, never by a generic one', () => {
  const resource = { ...planAuthority().plan.path, kind: 'approval', resourceId: 'plan-1', taskId: null } as const;
  const approve = scenario('plan.decide', resource);
  assert.equal(decide(approve.context, { ...approve.request, grant: grantRef(ownerGrant.grantId) }, { ...approve.authority,
    grants: grantAuthority([ownerGrant]) }).code, 'allow', 'existing approve grant');
  const generic = grant(owner, { ...ownerCapability, action: 'decide' }, 'decide-grant');
  assert.equal(decide(approve.context, { ...approve.request, grant: grantRef(generic.grantId) }, { ...approve.authority,
    grants: grantAuthority([generic]) }).code, 'grant_subject_action_resource_mismatch', 'a decide grant on the same target');
  for (const [action, operation] of [['approve', 'plan.decide'], ['reject', 'plan.decide.reject'], ['answer', 'plan.decide.answer']] as const) {
    assert.equal(commandOperation({ kind: 'record_decision', callback: { action } }), operation);
    const decision = grant(owner, { ...ownerCapability, action }, action + '-grant');
    const signed = scenario(operation, resource);
    assert.equal(decide(signed.context, { ...signed.request, grant: grantRef(decision.grantId) }, { ...signed.authority,
      grants: grantAuthority([decision]) }).code, 'allow', operation);
    const wrong = grant(owner, { ...ownerCapability, action: action === 'approve' ? 'reject' : 'approve' }, 'wrong-grant');
    assert.equal(decide(signed.context, { ...signed.request, grant: grantRef(wrong.grantId) }, { ...signed.authority,
      grants: grantAuthority([wrong]) }).code, 'grant_subject_action_resource_mismatch', operation + ' with another decision grant');
  }
  assert.equal(commandOperation({ kind: 'record_decision', callback: { action: 'request_changes' } }), undefined);
  assert.equal(commandOperation({ kind: 'record_decision' }), undefined);
});

await test('Astra F-03 an allow always carries its trusted binding, also through the authorizer', async () => {
  const { context, request, authority } = scenario('goal.create', goal);
  assert.equal(decideRaw(context, request, authority).code, 'policy_binding_required');
  assert.equal(decideRaw(context, request, authority, null).code, 'policy_binding_required');
  const binding = { kind: 'command', goalId: 'goal-1', commandId: 'command-1' } as const;
  const seen: unknown[] = [];
  const { authorize } = createOperationAuthorizer(decision => { seen.push(decision.binding); return Promise.resolve(true); });
  assert.equal(await authorize(context, 'goal.create', request, authority, binding, Date.now() + 30_000, () => Promise.resolve('ran')),
    'ran');
  assert.deepEqual(seen, [binding]);
  const uncalled = () => assert.fail('must not start unbound work');
  await assert.rejects(authorize(context, 'goal.create', request, authority, null as unknown as typeof binding,
    Date.now() + 30_000, uncalled), /operation_not_authorized/);
});

await test('Astra F-04 a malformed binding does not mask earlier failures', () => {
  const { context, request, authority } = scenario('goal.create', goal);
  const malformed = { kind: 'command', commandId: 'command-1' };
  assert.equal(decide(context, request, { ...authority, membership: { ...authority.membership, scopeEpoch: epoch + 1 } }, malformed).code,
    'invalid_or_stale_scope');
  assert.equal(decide(context, { ...request, operation: 'missing.operation' }, authority, malformed).code, 'unregistered_operation');
  assert.equal(decide(context, request, { ...authority, environmentId: 'other' }, malformed).code, 'environment_mismatch');
  assert.equal(decide(context, request, authority, malformed).code, 'invalid_policy_authority');
});

await test('D-29 an explain binding previews the decision but never authorizes work', async () => {
  const { context, request, authority } = scenario('goal.create', goal);
  const preview = decide(context, request, authority, { kind: 'explain' });
  assert.deepEqual([preview.outcome, preview.binding], ['allow', { kind: 'explain' }]);
  assert.notEqual(preview.decisionId, decide(context, request, authority, { kind: 'read' }).decisionId);
  assert.equal(decide(context, { ...request, purpose: 'other-purpose' }, authority, { kind: 'explain' }).code, 'role_not_allowed');
  let recheck = 0;
  let work = 0;
  const { authorize } = createOperationAuthorizer(() => { recheck++; return Promise.resolve(true); });
  await assert.rejects(authorize(context, 'goal.create', request, authority, { kind: 'explain' }, Date.now() + 30_000, () => {
    work++;
    return Promise.resolve();
  }), /operation_not_authorized/, 'explain reached work');
  assert.deepEqual([recheck, work], [0, 0]);
});

await test('Astra confirm F-04 early denials keep a valid binding and the first deny code', () => {
  const { context, request, authority } = scenario('goal.create', goal);
  const other = { ...authority, environmentId: 'other' };
  const first = { kind: 'command', goalId: 'goal-1', commandId: 'command-1' } as const;
  const second = { ...first, commandId: 'command-2' } as const;
  const denials = [decide(context, request, other, first), decide(context, request, other, second)];
  assert.deepEqual(denials.map(denial => [denial.code, denial.binding]),
    [['environment_mismatch', first], ['environment_mismatch', second]], 'early denial binding');
  assert.notEqual(denials[0]?.decisionId, denials[1]?.decisionId);
  const stale = { ...authority, membership: { ...authority.membership, scopeEpoch: epoch + 1 } };
  assert.deepEqual([decide(context, request, stale, first).code, decide(context, request, stale, first).binding],
    ['invalid_or_stale_scope', first]);
  const malformed = decide(context, request, other, { kind: 'command', commandId: 'command-1' });
  assert.deepEqual([malformed.code, malformed.binding], ['environment_mismatch', null]);
});

await test('D-38 a legacy attempt binding names only the attempt', () => {
  const { context, request, authority } = scenario('goal.create', goal);
  const legacy = { kind: 'legacy_attempt', attemptId: 'attempt-1' } as const;
  const decision = decide(context, request, authority, legacy);
  assert.deepEqual([decision.code, decision.binding], ['allow', legacy]);
  assert.notEqual(decision.decisionId, decide(context, request, authority, { ...legacy, attemptId: 'attempt-2' }).decisionId);
  assert.equal(decide(context, request, authority, { ...legacy, leaseId: 'lease-1' }).code, 'invalid_policy_authority');
  assert.equal(decide(context, request, authority, { kind: 'legacy_attempt' }).code, 'invalid_policy_authority');
});

await test('G4S3-F-01 holding an issuer does not mint a token for an allow decision its recheck refuses', async () => {
  const { context, request, authority } = scenario('goal.create', goal);
  const decision = decide(context, request, authority, { kind: 'read' });
  assert.equal(decision.outcome, 'allow');
  let work = 0;
  const refusing = createOperationAuthorizer(() => Promise.resolve(false));
  await assert.rejects(refusing.authorizeDecision('goal.create', decision, Date.now() + 30_000, () => {
    work++;
    return Promise.resolve();
  }), /operation_not_authorized/, 'forged allow minted a token');
  assert.equal(work, 0);
  const vouched = new WeakSet([decision]);
  const vouching = createOperationAuthorizer(candidate => Promise.resolve(vouched.has(candidate)));
  const inspect: (token: unknown) => void = token => vouching.requireAuthorizedOperation(token, 'goal.create', goal, authority.epoch);
  assert.equal(await vouching.authorizeDecision('goal.create', decision, Date.now() + 30_000, token => {
    inspect(token);
    return Promise.resolve('ran');
  }), 'ran');
  await assert.rejects(vouching.authorizeDecision('goal.create', { ...decision }, Date.now() + 30_000, () => Promise.resolve()),
    /operation_not_authorized/);
});

await test('#574 claimed_preplan admits only its stored turn on the slot launcher', () => {
  const tool = { kind: 'tool', scope: gogo, resourceId: 'reasoning-launcher-openrouter' } as const;
  const base = scenario('effect.preplan_read', tool, { channel: 'worker', role: 'service', subject: worker, purpose: 'reason' });
  const path = { scope: gogo, goalId: 'goal-1', planId: 'tgp-plan-' + '2'.repeat(64) };
  const turnDigest = 'b'.repeat(64);
  const approval = { kind: 'claimed_preplan', path, taskId: 'tgp-turn-' + 'c'.repeat(64), revision: 1, scopeEpoch: epoch,
    turnDigest, role: 'synthesis' } as const;
  const request = { ...base.request, expectedRevision: 1, approval: { path, taskId: approval.taskId, planDigest: turnDigest } };
  const binding = { kind: 'attempt', attemptId: 'tgp-invocation-' + 'd'.repeat(64), leaseId: 'tgp-lease-1', leaseEpoch: 1 };
  const code = (req: unknown, evidence: unknown) => decide(base.context, req, { ...base.authority, approval: evidence }, binding).code;
  assert.equal(code(request, approval), 'allow');
  // Another stored turn, another task, a stale revision or the other slot's launcher are refused.
  assert.equal(code(request, { ...approval, turnDigest: 'e'.repeat(64) }), 'current_owner_approval_required');
  assert.equal(code({ ...request, approval: { ...request.approval, taskId: 'tgp-turn-' + 'f'.repeat(64) } }, approval),
    'current_owner_approval_required');
  assert.equal(code({ ...request, expectedRevision: 2 }, approval), 'current_owner_approval_required');
  assert.equal(code(request, { ...approval, role: 'challenger' }), 'current_owner_approval_required');
  assert.equal(code(request, undefined), 'current_owner_approval_required');
});
