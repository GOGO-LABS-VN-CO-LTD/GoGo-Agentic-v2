import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ZodError } from 'zod';
import type { DeliveryAttempt } from '../../src/contracts/domain.ts';
import { canonicalDigest, planBytes, planDigest } from '../../src/contracts/digests.ts';
import { GrantRefSchema, sameResource } from '../../src/contracts/expansion.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import { PolicyRequestSchema } from '../../src/contracts/policy.ts';
import type { PolicyBinding, PolicyDecision } from '../../src/contracts/policy.ts';
import { Effects } from '../../src/persistence/effects.ts';
import { PolicyDenied } from '../../src/persistence/policy.ts';
import { ConnectionBroker } from '../../src/persistence/postgres.ts';
import type { Sql } from '../../src/persistence/postgres.ts';
import { reasoningApiReserveMicros, defaultSelection, modelIdentity } from '../../src/reasoning/routes.ts';
import type { UsageInvocation } from '../../src/contracts/usage.ts';
import { authenticate, effectAuthority, evidence, now, owner, planAuthority } from '../contracts/fixtures.ts';

void test('D-40 reconcile derives the receipt kind from the stored lease before readback', async () => {
  const { recordedIntent, lease } = effectAuthority(planAuthority(), null);
  const attempt: DeliveryAttempt = { version: 1, path: recordedIntent.path, logicalActionId: recordedIntent.logicalActionId,
    deliveryAttemptId: 'd40-attempt', sequence: 1, recordedAt: now };
  const caller = authenticate('worker');
  const unused = () => assert.fail('unexpected port');
  const stopped = new Error('readback denied by the test gate');
  for (const leased of [false, true]) {
    let checks = 0;
    const expected: PolicyBinding = leased
      ? { kind: 'attempt', attemptId: attempt.deliveryAttemptId, leaseId: lease.leaseId, leaseEpoch: lease.epoch }
      : { kind: 'legacy_attempt', attemptId: attempt.deliveryAttemptId };
    const sql: Sql = { query(statement) {
      if (statement.includes('FROM v2.goal_heads')) return Promise.resolve({ rowCount: 1, rows: [
        { revision: 1, sequence: 1, scope_epoch: caller.scopeEpoch, plan_id: attempt.path.planId, admission_open: false },
      ] });
      if (statement.includes('FROM v2.delivery_attempts')) return Promise.resolve({ rowCount: 1, rows: [{
        attempt_id: attempt.deliveryAttemptId, body: attempt, status: 'unknown', receipt_sequence: '1',
        lease_id: leased ? lease.leaseId : null, lease_epoch: leased ? String(lease.epoch) : null,
      }] });
      return assert.fail('unexpected query before readback');
    } };
    const broker = new class extends ConnectionBroker {
      override run<T>(_context: TenantContext, _request: Parameters<ConnectionBroker['run']>[1], work: (sql: Sql) => Promise<T>) {
        return work(sql);
      }
    }({ connect: unused, end: unused }, { head: unused });
    const effects = new Effects(broker, unused, unused, {
      grant: () => Promise.resolve(undefined), gate: {
        authorizeIn: (_sql, _context, _request, binding) => {
          assert.deepEqual(binding, expected);
          checks++;
          return Promise.reject(stopped);
        },
        checkIn: () => Promise.resolve(), withAuthorizedIn: unused, requireAuthorizedOperation: unused,
      },
    });
    await assert.rejects(effects.reconcile(caller, attempt, unused), stopped);
    assert.equal(checks, 1);
  }
});

void test('G4S4B-F-01 a reconcile grant applies to one Goal, Plan and Task', async t => {
  const { recordedIntent } = effectAuthority(planAuthority(), null);
  const { scope, goalId, planId, taskId } = recordedIntent.path;
  const resource = { kind: 'task', scope, resourceId: canonicalDigest({ goalId, planId, taskId }) } as const;
  const grant = GrantRefSchema.parse({ grantId: 'task-grant', revision: 1, revokeEpoch: 0 });
  const attempt: DeliveryAttempt = { version: 1, path: recordedIntent.path, logicalActionId: recordedIntent.logicalActionId,
    deliveryAttemptId: 'reconcile-task', sequence: 1, recordedAt: now };
  const caller = authenticate('worker');
  const unused = () => assert.fail('unexpected port');
  const denied = new PolicyDenied('grant-required');
  const stop = new Error('stop after authorized readback');
  let active = attempt;
  let commits = 0;
  let callbacks = 0;
  const broker = new class extends ConnectionBroker {
    override async run<T>(_context: TenantContext, _request: Parameters<ConnectionBroker['run']>[1], work: (sql: Sql) => Promise<T>) {
      const result = await work({ query(statement) {
        const rows = statement.includes('FROM v2.goal_heads')
          ? [{ revision: 1, sequence: 1, scope_epoch: caller.scopeEpoch, plan_id: active.path.planId, admission_open: false }]
          : [{ attempt_id: active.deliveryAttemptId, body: active, status: 'unknown', lease_id: null, lease_epoch: null }];
        return Promise.resolve({ rows, rowCount: rows.length });
      } });
      commits++;
      return result;
    }
  }({ connect: unused, end: unused }, { head: unused });
  const effects = new Effects(broker, unused, unused, {
    grant: (_, request) => Promise.resolve(sameResource(request.resource, resource) ? grant : undefined),
    gate: {
      checkIn: (_sql, _caller, request) => typeof request === 'object' && request && 'grant' in request
        ? Promise.resolve() : Promise.reject(denied),
      authorizeIn: (_sql, _caller, request) => {
        if (typeof request !== 'object' || !request || !('grant' in request)) return Promise.reject(denied);
        return Promise.resolve({} as PolicyDecision);
      },
      withAuthorizedIn: unused, requireAuthorizedOperation: unused,
    },
  });
  const readback = () => {
    assert.equal(commits, 1, 'allow must commit before the callback');
    callbacks++;
    return Promise.reject(stop);
  };
  await assert.rejects(effects.reconcile(caller, attempt, readback), stop);
  for (const path of [{ ...attempt.path, goalId: 'other-goal' }, { ...attempt.path, planId: 'other-plan' }]) {
    active = { ...attempt, path };
    await assert.rejects(effects.reconcile(caller, active, readback), denied);
  }
  assert.equal(callbacks, 1);
  active = attempt;

  await t.test('GAP 104: malformed attempt stops before any reconciliation transaction or readback', async t => {
    const run = t.mock.method(broker, 'run');
    await assert.rejects(effects.reconcile(caller, { ...attempt, sequence: '1' } as unknown as DeliveryAttempt,
      () => assert.fail('read back an invalid attempt')), ZodError);
    assert.equal(run.mock.callCount(), 0);
  });

  await t.test('GAP 104: malformed readback stops before commitReadback', async t => {
    type Observation = Awaited<ReturnType<Parameters<Effects['reconcile']>[2]>>;
    const malformed = { kind: 'single_match', receipt: { ...evidence, revision: '1' } };
    const readback = t.mock.fn(() => Promise.resolve(malformed as unknown as Observation));
    const commitReadback = t.mock.fn(() => Promise.resolve());
    await assert.rejects(effects.reconcile(caller, attempt, readback, commitReadback), ZodError);
    assert.equal(readback.mock.callCount(), 1);
    assert.equal(commitReadback.mock.callCount(), 0);
    assert.equal(commits, 2, 'only the authorization transaction committed');
  });
});

void test('G4S4B-F-04 reconcile without a grant rejects before any target lookup', async () => {
  const { recordedIntent } = effectAuthority(planAuthority(), null);
  const attempt: DeliveryAttempt = { version: 1, path: recordedIntent.path, logicalActionId: recordedIntent.logicalActionId,
    deliveryAttemptId: 'reconcile-no-grant', sequence: 1, recordedAt: now };
  const unused = () => assert.fail('unexpected port');
  const denied = new PolicyDenied('grant-required');
  const broker = new class extends ConnectionBroker {
    override run<T>(_context: TenantContext, _request: Parameters<ConnectionBroker['run']>[1], work: (sql: Sql) => Promise<T>) {
      return work({ query: () => assert.fail('looked up the target before checking its grant') });
    }
  }({ connect: unused, end: unused }, { head: unused });
  const effects = new Effects(broker, unused, unused, {
    grant: () => Promise.resolve(undefined),
    gate: {
      checkIn: () => Promise.reject(denied),
      authorizeIn: unused, withAuthorizedIn: unused, requireAuthorizedOperation: unused,
    },
  });
  await assert.rejects(effects.reconcile(authenticate('worker'), attempt, unused), denied);
});


void test('#459 effect fence checks the request cap from the prepared OpenRouter route', async () => {
  const caller = authenticate('worker');
  const { plan } = planAuthority();
  const { recordedIntent, execution, lease, isolation } = effectAuthority(planAuthority(), null);
  const intent = { ...recordedIntent, approvedAction: { ...recordedIntent.approvedAction,
    capability: { ...recordedIntent.approvedAction.capability, exportAllowed: true },
    tool: { ...recordedIntent.approvedAction.tool!, destination: 'openrouter' } } };
  const attempt: DeliveryAttempt = { version: 1, path: intent.path, logicalActionId: intent.logicalActionId,
    deliveryAttemptId: 'switched-attempt', sequence: 1, recordedAt: now };
  const route = defaultSelection('synthesis');
  assert.equal(route.provider, 'openrouter');
  const invocation: UsageInvocation = {
    version: 1, invocationId: execution.invocationId, scope: intent.path.scope, costCenterId: 'test', brainId: null,
    work: { kind: 'execution', run: intent.path, deliveryAttemptId: attempt.deliveryAttemptId, fixRoundId: intent.fixRoundId },
    issueId: null, agentRole: 'investigator', phase: 'plan', traceId: 'trace', correlationId: 'correlation',
    route: 'api', requested: modelIdentity(route), billingAccountId: 'fixture', reservedAt: now,
  };
  const unused = () => assert.fail('unexpected port');
  const reached = new Error('reached effect resolver after validating the G3 reservation');
  const broker = new class extends ConnectionBroker {
    override run<T>(_context: TenantContext, _request: Parameters<ConnectionBroker['run']>[1], work: (sql: Sql) => Promise<T>) {
      return work({ query(statement, parameters) {
        let rows: Record<string, unknown>[] = [];
        if (statement.includes('FROM v2.goal_heads')) rows = [{ revision: 1, sequence: 1, scope_epoch: caller.scopeEpoch,
          plan_id: null, admission_open: false, workflow_phase: 'reasoning' }];
        else if (statement.includes('FROM v2.plan_versions')) rows = [{ plan, digest: planDigest(plan),
          canonical_bytes: planBytes(plan), goal: { version: 1, path: { scope: intent.path.scope, goalId: intent.path.goalId },
            environmentId: 'dev', owner, phase: 'reasoning', workflowSequence: 1, projectionLag: 0, objective: 'Fixture', createdAt: now } }];
        else if (statement.includes('FROM v2.action_intents')) rows = [{ intent, execution, lease, isolation,
          invocation_id: invocation.invocationId, lease_state: 'held', lease_epoch: lease.epoch, lease_expiry: new Date('2030-01-01') }];
        else if (statement.includes('clock_timestamp() AS now')) rows = [{ now: new Date(now) }];
        else if (statement.includes('FROM v2.usage_reservations')) rows = [{ body: invocation }];
        else if (statement.includes('FROM v2.reasoning_turns')) rows = [{ route_binding: { route, revision: 1 } }];
        else if (statement.includes('FROM v2.g3_reservations')) {
          assert.deepEqual(parameters, [invocation.invocationId, reasoningApiReserveMicros(route)]);
          rows = [{ ends_at: new Date('2030-01-01') }];
        } else assert.match(statement, /FROM v2\.(delivery_attempts|task_fences|approvals|tool_manifests)/u);
        return Promise.resolve({ rows, rowCount: rows.length });
      } });
    }
  }({ connect: unused, end: unused }, { head: unused });
  const effects = new Effects(broker, () => Promise.reject(reached), unused, {
    grant: () => Promise.resolve(undefined),
    gate: {
      checkIn: async (sql, _context, request, _binding, loader) => {
        await loader?.load?.(sql, PolicyRequestSchema.parse(request), { now } as Parameters<NonNullable<typeof loader.load>>[2]);
      },
      authorizeIn: unused, withAuthorizedIn: unused, requireAuthorizedOperation: unused,
    },
  });
  await assert.rejects(effects.dispatch(caller, intent, attempt, {}, unused, { prePlan: true }), reached);
});
