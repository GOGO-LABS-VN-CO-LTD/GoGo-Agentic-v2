import { LegacyCommandsFixture as Commands } from '../fixtures/legacy-ingress.ts';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ApplicationFailure } from '@temporalio/activity';
import { Client, Connection } from '@temporalio/client';
import { Metadata } from '@grpc/grpc-js';
import { MockActivityEnvironment } from '@temporalio/testing';
import type { NativeConnection } from '@temporalio/worker';
import { z } from 'zod';
import { ConnectionBroker } from '../../src/persistence/postgres.ts';
import type { Sql } from '../../src/persistence/postgres.ts';
import { controlActivities, reasoningActivities, restoreCancellation } from '../../src/temporal/activities.ts';
import type { RunReasoning } from '../../src/temporal/activities.ts';
import { GoalOrder } from '../../src/temporal/store.ts';
import { goalWorkerOptions } from '../../src/temporal/worker.ts';
import { gogo } from '../contracts/fixtures.ts';
import { pathFor, workerContext } from '../integration/temporal-fixture.ts';

void test('#377 recovery store honors abandon receipts and yields expired admission to a committed command', async t => {
  const ref = { goal: 'a'.repeat(64), lineage: '50acd9c5-395e-46d0-b82d-f7295293556e' };
  const id = '417d4da7-ac7b-4a05-a616-adcae4dacdb0';
  const head = { revision: 4, sequence: 4, scope_epoch: 1, plan_id: null, admission_open: false,
    workflow_sequence: 3, workflow_lineage: ref.lineage };
  const testOrder = (query: Sql['query']) => {
    const broker = new ConnectionBroker({ connect: () => assert.fail('unexpected connection'), end: () => Promise.resolve() },
      { head: () => assert.fail('unexpected journal read') });
    t.mock.method(broker, 'run', async (_context: unknown, _request: unknown, use: (sql: Sql) => Promise<unknown>) =>
      use({ query }));
    return new GoalOrder(broker, workerContext, gogo, new Commands(broker));
  };
  for (const legacy of [false, true]) {
    await t.test(legacy ? 'recovers an existing abandon without a receipt pointer' : 'abandon releases readback', async () => {
      const incident = { id, reason: 'GOAL_REASONING_RECONCILIATION_REQUIRED', mode: 'readback', generation: 1,
        operation: 'reason', hold: true, notice: 'readback-notice' } as const;
      let readback: string | null = id;
      let resumeSequence: number | null = legacy ? null : 4;
      const order = testOrder((statement, parameters) => {
        if (statement.startsWith('SELECT goal_id')) return Promise.resolve({ rows: [{ goal_id: 'goal-a' }], rowCount: 1 });
        if (statement.includes('FOR UPDATE')) return Promise.resolve({ rows: [{ ...head, workflow_block: {
          id, reason: incident.reason, mode: incident.mode, generation: 1,
        }, recovery_generation: 1, recovery_readback: readback, workflow_resume_sequence: resumeSequence,
        workflow_terminal_pending: true }], rowCount: 1 });
        if (statement.includes('SELECT body')) return Promise.resolve({ rows: [{ body: {
          version: 1, path: { scope: gogo, goalId: 'goal-a' }, eventId: 'readback-notice', commandId: 'readback-notice',
          correlationId: 'readback-notice', kind: 'goal_phase', sequence: 3, scopeEpoch: 1, occurredAt: '2026-11-20T00:00:00Z',
          reference: { evidenceId: 'readback-notice', revision: 3, digest: ref.goal },
        } }], rowCount: 1 });
        if (statement.includes('SELECT sequence')) return Promise.resolve({ rows: [{ sequence: '4' }], rowCount: 1 });
        if (statement.includes('SELECT workflow_control')) {
          const reason = { evidenceId: 'reason', revision: 1, digest: ref.goal };
          return Promise.resolve({ rows: [{ workflow_control: { kind: 'abandon', reason,
            evidence: { ...reason, evidenceId: 'disposition' } } }], rowCount: 1 });
        }
        assert.match(statement, /SET workflow_fenced=false,recovery_readback=NULL,workflow_resume_sequence=\$3/);
        readback = null;
        resumeSequence = Number(parameters?.[2]);
        return Promise.resolve({ rows: [], rowCount: 1 });
      });
      assert.equal(await order.lookupRecovery(ref, incident), 4);
      assert.equal(readback, null);
      assert.equal(await order.lookupRecovery(ref, incident), 4, 'retry after a lost Activity reply');
    });
  }
  await t.test('expiry yields without writing a fence', async () => {
    const order = testOrder(statement => {
      if (statement.startsWith('SELECT goal_id')) return Promise.resolve({ rows: [{ goal_id: 'goal-a' }], rowCount: 1 });
      if (statement.includes('FOR UPDATE')) return Promise.resolve({ rows: [head], rowCount: 1 });
      return assert.fail('expiry attempted to write a fence');
    });
    assert.deepEqual(await order.holdRecovery(ref, { id, reason: 'GOAL_AUTHORIZATION_EXPIRED', mode: 'hard', generation: 1,
      operation: 'admit', hold: false, notice: null }), { kind: 'advanced', sequence: 4 });
  });
});

void test('production Goal workers do not register the scheduler claim fixture activities', async () => {
  const broker = new ConnectionBroker({ connect: () => assert.fail('unexpected DB operation'), end: () => Promise.resolve() },
    { head: () => assert.fail('unexpected journal read') });
  const connection = Connection.lazy();
  try {
    // Only inspect registrations. No worker is created and no client RPC runs.
    const config = { connection: connection as unknown as NativeConnection, namespace: 'default', environmentId: 'test',
      scope: gogo, buildId: 'test', order: new GoalOrder(broker, workerContext, gogo, new Commands(broker)),
      notifyWorkflow: () => Promise.resolve() };
    const control = goalWorkerOptions(config);
    const reasoning = goalWorkerOptions(config, () => assert.fail('unexpected reasoning call'));
    for (const options of [control, reasoning]) {
      assert.ok(options.activities);
      assert.equal(Object.hasOwn(options.activities, 'claimScheduledTask'), false);
      assert.equal(Object.hasOwn(options.activities, 'admitScheduledTask'), false);
    }
  } finally { await connection.close(); }
});

void test('V2-R01 Activity failures classify permanent causes and redact diagnostics', async () => {
  const anchor = { ref: { goal: 'a'.repeat(64), lineage: '50acd9c5-395e-46d0-b82d-f729ca9356eb' },
    cursor: { sequence: 0, token: null } };
  const canary = 'provider-token-must-stay-out-of-history';
  let inputError = new Error('uninitialized fixture');
  const broker = new ConnectionBroker({ connect: () => Promise.reject(inputError), end: () => Promise.resolve() },
    { head: () => Promise.resolve({ sequence: 0, hash: '0'.repeat(64) }) });
  const activities = controlActivities(new GoalOrder(broker, workerContext, gogo, new Commands(broker)));
  const validate = (type: string, nonRetryable: boolean) => (error: unknown) => {
    assert.ok(error instanceof ApplicationFailure);
    assert.equal(error.type, type);
    assert.equal(error.nonRetryable, nonRetryable);
    assert.equal(error.cause, undefined);
    assert.equal(error.details?.length ?? 0, 0);
    assert.ok(!error.message.includes(canary));
    return true;
  };
  await assert.rejects(activities.poll({ ...anchor, cursor: { sequence: -1, token: null } }),
    validate('GOAL_INVALID_INPUT', true));
  const badData = z.number().safeParse(canary);
  assert.equal(badData.success, false);
  for (const [cause, type, nonRetryable] of [
    [new Error(`unsupported_reasoning_history: ${canary}`), 'GOAL_UNSUPPORTED_REASONING_HISTORY', true],
    [new Error('grant_unavailable'), 'GOAL_AUTHORITY_REVOKED', true],
    [new Error('admission_worker_required'), 'GOAL_AUTHORITY_REVOKED', true],
    [Object.assign(new Error('admission_worker_required'), { code: '42501' }), 'GOAL_AUTHORITY_REVOKED', true],
    [Object.assign(new Error(canary), { code: '42P01' }), 'GOAL_SCHEMA_MISMATCH', true],
    [badData.error, 'GOAL_SCHEMA_MISMATCH', true],
    [Object.assign(new Error(canary), { code: '08006' }), 'GOAL_ACTIVITY_UNAVAILABLE', false],
  ] as const) {
    inputError = cause;
    await assert.rejects(activities.poll(anchor), validate(type, nonRetryable));
  }
});

void test('V2-R01 uncertain execution and its retained claim report reconciliation without retrying the Activity', async t => {
  const broker = new ConnectionBroker({ connect: () => assert.fail('unexpected DB operation'), end: () => Promise.resolve() },
    { head: () => Promise.resolve({ sequence: 0, hash: '0'.repeat(64) }) });
  const order = new GoalOrder(broker, workerContext, gogo, new Commands(broker));
  const path = pathFor('uncertain-execution');
  const input = { ref: { goal: 'a'.repeat(64), lineage: '50acd9c5-395e-46d0-b82d-f729ca9356eb' },
    cursor: { sequence: 1, token: 'b'.repeat(64) } };
  let claimed = false;
  t.mock.method(order, 'claim', (): ReturnType<GoalOrder['claim']> => {
    if (claimed) return Promise.resolve({ status: 'uncertain' });
    claimed = true;
    return Promise.resolve({ status: 'ready', path });
  });
  const run = t.mock.fn(() => Promise.reject(new Error('reasoning_effect_reconciliation_required')));
  const { reason } = reasoningActivities(order, run);
  const failure = { type: 'GOAL_REASONING_RECONCILIATION_REQUIRED', nonRetryable: true };
  await assert.rejects(new MockActivityEnvironment().run(reason, input), { ...failure, message: 'Goal activity unavailable' });
  await assert.rejects(new MockActivityEnvironment().run(reason, input), { ...failure, message: 'Goal reasoning requires reconciliation' });
  assert.equal(run.mock.callCount(), 1);
});

void test('R48-04 immutable reasoning prepare rejections are permanent', async t => {
  const broker = new ConnectionBroker({ connect: () => assert.fail('unexpected DB operation'), end: () => Promise.resolve() },
    { head: () => Promise.resolve({ sequence: 0, hash: '0'.repeat(64) }) });
  const order = new GoalOrder(broker, workerContext, gogo, new Commands(broker));
  t.mock.method(order, 'candidate', () => Promise.resolve({ status: 'ready', path: pathFor('invalid-prepare') }));
  const input = { ref: { goal: 'a'.repeat(64), lineage: '50acd9c5-395e-46d0-b82d-f729ca9356eb' },
    cursor: { sequence: 1, token: 'b'.repeat(64) } };
  for (const [message, type, nonRetryable] of [
    ['invalid_reasoning_retry', 'GOAL_INVALID_INPUT', true],
    ['reasoning_outside_approved_plan', 'GOAL_AUTHORITY_REVOKED', true],
    ['stale_reasoning_request', 'GOAL_AUTHORITY_REVOKED', true],
    ['reasoning_checkpoint_was_not_answered', 'GOAL_INVALID_INPUT', true],
    ['reasoning_answer_evidence_unavailable', 'GOAL_INVALID_INPUT', true],
    ['unclassified fixture error', 'GOAL_ACTIVITY_UNAVAILABLE', false],
  ] as const) {
    const run = Object.assign(() => assert.fail('prepare rejection reached the runner'), {
      prepare: () => Promise.reject(new Error(message)),
    });
    await assert.rejects(new MockActivityEnvironment().run(reasoningActivities(order, run).reason, input), {
      type, nonRetryable, cause: undefined, details: [],
    });
  }
});

void test('CancelRpcPermissionDeniedParksOnFirstFailure', async t => {
  const client = new Client({ connection: Connection.lazy() });
  const execution = { workflowId: 'cancel-rpc-permission', runId: '50acd9c5-395e-46d0-b82d-f729ca9356eb' };
  const rpc = t.mock.method(client.connection.workflowService, 'requestCancelWorkflowExecution', () =>
    Promise.reject(Object.assign(new Error('private RPC diagnostic'), { code: 7, details: 'ACL', metadata: new Metadata() })));
  try {
    const env = new MockActivityEnvironment({ workflowExecution: execution }, { client });
    await assert.rejects(env.run(restoreCancellation), {
      type: 'GOAL_AUTHORITY_REVOKED', nonRetryable: true, cause: undefined, details: [],
    });
    assert.equal(rpc.mock.callCount(), 1);
    assert.deepEqual(rpc.mock.calls[0]?.arguments[0]?.workflowExecution, execution);
  } finally {
    await client.connection.close();
  }
});

void test('a superseded prepared candidate reaches inspection while capacity remains queued', async t => {
  const broker = new ConnectionBroker({ connect: () => assert.fail('unexpected DB operation'), end: () => Promise.resolve() },
    { head: () => Promise.resolve({ sequence: 0, hash: '0'.repeat(64) }) });
  const order = new GoalOrder(broker, workerContext, gogo, new Commands(broker));
  const prepare = () => assert.fail('ineligible candidate reached launcher');
  const activities = reasoningActivities(order, Object.assign(prepare, { prepare }));
  const cursor = { sequence: 1, token: 'b'.repeat(64) };
  const anchor = { ref: { goal: 'a'.repeat(64), lineage: '50acd9c5-395e-46d0-b82d-f729ca9356eb' }, cursor };
  const turn = { trigger: cursor, generation: 1, incidentId: anchor.ref.lineage };
  for (const status of ['busy', 'superseded'] as const) {
    const candidate = t.mock.method(order, 'candidate', () => Promise.resolve({ status }));
    assert.equal(await new MockActivityEnvironment().run(activities.runRecoveryTurn, anchor, turn),
      status === 'busy' ? 'queued' : 'superseded');
    candidate.mock.restore();
  }
});

void test('a lost claim reply bypasses activity retries', async t => {
  const broker = new ConnectionBroker({ connect: () => assert.fail('unexpected DB operation'), end: () => Promise.resolve() },
    { head: () => Promise.resolve({ sequence: 0, hash: '0'.repeat(64) }) });
  const order = new GoalOrder(broker, workerContext, gogo, new Commands(broker));
  t.mock.method(order, 'claim', () => Promise.reject(Object.assign(new Error('lost reply'), { code: '08006' })));
  const activities = reasoningActivities(order, () => assert.fail('unknown claim reached provider'));
  const cursor = { sequence: 1, token: 'b'.repeat(64) };
  const anchor = { ref: { goal: 'a'.repeat(64), lineage: '50acd9c5-395e-46d0-b82d-f729ca9356eb' }, cursor };
  await assert.rejects(new MockActivityEnvironment().run(activities.runRecoveryTurn, anchor,
    { trigger: cursor, generation: 1, incidentId: anchor.ref.lineage }),
  { type: 'GOAL_REASONING_RECONCILIATION_REQUIRED', nonRetryable: true });
});

void test('Goal activities reject malformed wire arguments before DB or provider calls', async t => {
  const broker = new ConnectionBroker({ connect: () => assert.fail('invalid input reached DB'), end: () => Promise.resolve() },
    { head: () => assert.fail('invalid input reached denial authority') });
  const order = new GoalOrder(broker, workerContext, gogo, new Commands(broker));
  const control = controlActivities(order);
  const reasoning = reasoningActivities(order, () => assert.fail('invalid input reached provider'));
  const ref = { goal: 'a'.repeat(64), lineage: '50acd9c5-395e-46d0-b82d-f729ca9356eb' };
  const cursor = { sequence: 1, token: 'b'.repeat(64) };
  const anchor = { ref, cursor };
  const badRef = { ...ref, lineage: 'not-a-uuid' };
  const badAnchor = { ...anchor, ref: badRef };
  const badWait = { kind: 'timer', digest: cursor.token, epoch: -1, deadlineMs: 0 } as const;
  const badTurn = { trigger: cursor, generation: 0, incidentId: ref.lineage };
  const badIncident = { id: ref.lineage, generation: 0 } as Parameters<typeof control.holdRecovery>[1];
  const cases = {
    admit: () => control.admit(badAnchor),
    recoveryAdmit: () => control.recoveryAdmit(badAnchor),
    timer: () => control.timer(anchor, badWait),
    recoveryTimer: () => control.recoveryTimer(anchor, badWait),
    inspectTurn: () => control.inspectTurn(anchor, badTurn, false),
    holdRecovery: () => control.holdRecovery(ref, badIncident),
    recordRecovery: () => control.recordRecovery(ref, badIncident),
    lookupRecovery: () => control.lookupRecovery(ref, badIncident),
    commit: () => control.commit({ ref: badRef } as Parameters<typeof control.commit>[0]),
    stall: () => control.stall(badAnchor),
    pauseForReconciliation: () => control.pauseForReconciliation(badAnchor),
    readReasoningClaim: () => control.readReasoningClaim(badAnchor),
    block: () => control.block(ref, { id: 'not-a-uuid' } as Parameters<typeof control.block>[1]),
    resumeBlocked: () => control.resumeBlocked(ref, 'not-a-uuid'),
    cancelWaiter: () => reasoning.cancelWaiter(badAnchor),
    reason: () => reasoning.reason(badAnchor),
    runRecoveryTurn: () => reasoning.runRecoveryTurn(anchor, badTurn),
    cleanupRecovery: () => reasoning.cleanupRecovery(anchor, badTurn),
  };
  for (const [name, call] of Object.entries(cases)) {
    await t.test(name, async () => {
      await assert.rejects(call, { type: 'GOAL_INVALID_INPUT', nonRetryable: true });
    });
  }
});

const activityCursor = { sequence: 1, token: 'b'.repeat(64) };
const activityAnchor = { ref: { goal: 'a'.repeat(64), lineage: '50acd9c5-395e-46d0-b82d-f729ca9356eb' }, cursor: activityCursor };
const activityTurn = { trigger: activityCursor, generation: 1, incidentId: activityAnchor.ref.lineage };
const invalidActivityInput = { name: 'ApplicationFailure', type: 'GOAL_INVALID_INPUT', nonRetryable: true };

function isolatedOrder() {
  const broker = new ConnectionBroker({ connect: () => assert.fail('unexpected DB operation'), end: () => Promise.resolve() },
    { head: () => Promise.resolve({ sequence: 0, hash: '0'.repeat(64) }) });
  return new GoalOrder(broker, workerContext, gogo, new Commands(broker));
}

void test('inspectTurn rejects a string seal before calling the store', async t => {
  const order = isolatedOrder();
  const inspect = t.mock.method(order, 'inspectTurn', () => Promise.resolve({ kind: 'unclaimed' }));
  const { inspectTurn } = controlActivities(order);
  await assert.rejects(inspectTurn(activityAnchor, activityTurn, 'false' as never).finally(() => {
    assert.equal(inspect.mock.callCount(), 0, 'invalid seal reached inspectTurn');
  }), invalidActivityInput);
});

for (const [name, invoke] of [
  ['reason rejects a null anchor', (env, activities) => env.run(activities.reason, null as never)],
  ['runRecoveryTurn rejects a null anchor', (env, activities) => env.run(activities.runRecoveryTurn, null as never, activityTurn)],
  ['runRecoveryTurn rejects a null turn', (env, activities) => env.run(activities.runRecoveryTurn, activityAnchor, null as never)],
  ['runRecoveryTurn rejects an anchor trigger before it can be overwritten', (env, activities) => {
    const malformed = { ...activityAnchor, trigger: null };
    return env.run(activities.runRecoveryTurn, malformed, activityTurn);
  }],
] satisfies [string, (env: MockActivityEnvironment, activities: ReturnType<typeof reasoningActivities>) => Promise<unknown>][]) {
  void test(name, async t => {
    const order = isolatedOrder();
    const claim = t.mock.method(order, 'claim', () => Promise.resolve({ status: 'busy' }));
    const run = t.mock.fn(() => Promise.resolve('queued' as const));
    const env = new MockActivityEnvironment();
    const heartbeat = t.mock.fn();
    env.on('heartbeat', heartbeat);
    try {
      await assert.rejects(invoke(env, reasoningActivities(order, run)), invalidActivityInput);
    } finally {
      assert.equal(heartbeat.mock.callCount(), 0, 'invalid arguments reached heartbeat');
      assert.equal(claim.mock.callCount(), 0, 'invalid arguments reached claim');
      assert.equal(run.mock.callCount(), 0);
    }
  });
}

for (const recovery of [false, true]) {
  void test(`${recovery ? 'runRecoveryTurn' : 'reason'} rejects a runner outcome missing code before defer or finish`, async t => {
    const order = isolatedOrder();
    const claim = t.mock.method(order, 'claim', () => Promise.resolve({ status: 'ready', path: pathFor('invalid-runner-outcome') }));
    const defer = t.mock.method(order, 'defer', () => Promise.resolve('queued'));
    const finish = t.mock.method(order, 'finish', () => Promise.resolve('complete'));
    const run = t.mock.fn(() => Promise.resolve({ kind: 'invalid_input' }));
    const activities = reasoningActivities(order, run as unknown as RunReasoning);
    const env = new MockActivityEnvironment();
    const result = recovery ? env.run(activities.runRecoveryTurn, activityAnchor, activityTurn) : env.run(activities.reason, activityAnchor);
    try {
      await assert.rejects(result, {
        name: 'ApplicationFailure', nonRetryable: true,
        type: recovery ? 'GOAL_REASONING_RECONCILIATION_REQUIRED' : 'GOAL_SCHEMA_MISMATCH',
        details: recovery ? ['GOAL_SCHEMA_MISMATCH'] : [],
      });
    } finally {
      assert.equal(claim.mock.callCount(), 1);
      assert.equal(run.mock.callCount(), 1);
      assert.equal(defer.mock.callCount(), 0, 'malformed outcome released the claim');
      assert.equal(finish.mock.callCount(), 0);
    }
  });
}

void test('#246/B1b the delegation activity returns one awaiting_claim reservation and maps every issuer refusal to a wait', async () => {
  const ref = { goal: 'a'.repeat(64), lineage: '50acd9c5-395e-46d0-b82d-f729ca9356eb' };
  const path = { scope: gogo, goalId: 'goal-a' };
  const receipt = { version: 1, kind: 'delegation-reservation', environmentId: 'env', envelopeId: 'pilot-delegation',
    envelopeRevision: 1, envelopeDigest: 'e'.repeat(64), revokeEpoch: 0, killEpoch: 0, logicalRunId: 'goal-' + ref.goal,
    windowPurpose: 'run', generation: 0, goal: path, planId: 'plan-1', planDigest: 'd'.repeat(64), approvalId: 'approval-1',
    runVerdict: 'eligible', windowId: 'w-1', inputDigest: 'b'.repeat(64), requestDigest: 'c'.repeat(64), capUnit: 'usd_micros',
    capAmount: 1, calls: 1, windowStartsAt: '2026-12-25T00:00:00.000Z', windowEndsAt: '2026-12-25T01:00:00.000Z' } as const;
  const requests: unknown[] = [];
  let failure: Error | undefined;
  const issuer = { reserve: (request: unknown) => {
    requests.push(request);
    return failure ? Promise.reject(failure) : Promise.resolve(receipt);
  } };
  let bound = true;
  // Loaded per test: the delegation activity is the unit under test (#246 B1b).
  const { GoalDelegation } = await import('../../src/temporal/delegation.ts');
  const { delegationActivities } = await import('../../src/temporal/activities.ts');
  const delegation = new GoalDelegation(issuer, { environmentId: 'env', envelopeId: 'pilot-delegation' },
    goal => Promise.resolve(bound && goal.goal === ref.goal ? { path, logicalRunId: 'goal-' + goal.goal } : null));
  const { reserveDelegation } = delegationActivities(delegation);
  const environment = new MockActivityEnvironment();
  const reservation = { logicalRunId: receipt.logicalRunId, generation: 0, envelopeDigest: receipt.envelopeDigest, revokeEpoch: 0,
    approvalId: 'approval-1', runVerdict: 'eligible', requestDigest: receipt.requestDigest };
  // The activity sends references only: environment, envelope, logical Run, purpose, generation and the Goal path.
  assert.deepEqual(await environment.run(reserveDelegation, ref), { status: 'awaiting_claim', reservation });
  assert.deepEqual(requests, [{ environmentId: 'env', envelopeId: 'pilot-delegation', logicalRunId: 'goal-' + ref.goal,
    windowPurpose: 'run', generation: 0, goal: path }]);
  for (const [code, reason] of [['delegation_run_unconfirmed', 'run_unconfirmed'], ['delegation_approval_stale', 'approval_stale'],
    ['delegation_unavailable', 'unavailable'], ['delegation_reservation_conflict', 'conflict'], ['delegation_window_closed', 'window'],
    ['delegation_target_unbound', 'denied']] as const) {
    failure = Object.assign(new Error(code), { code: '42501' });
    assert.deepEqual(await environment.run(reserveDelegation, ref), { status: 'waiting', reason }, code);
  }
  // An inherited property name is not a refusal code.
  failure = new Error('toString');
  await assert.rejects(environment.run(reserveDelegation, ref), (error: unknown) =>
    error instanceof ApplicationFailure && error.type === 'GOAL_ACTIVITY_UNAVAILABLE');
  failure = undefined;
  bound = false;
  assert.deepEqual(await environment.run(reserveDelegation, ref), { status: 'waiting', reason: 'goal_unbound' });
  await assert.rejects(environment.run(reserveDelegation, { goal: 'not-a-digest', lineage: ref.lineage }),
    (error: unknown) => error instanceof ApplicationFailure && error.type === 'GOAL_INVALID_INPUT');
  // Without an issuer port the activity is registered but reserves nothing.
  assert.deepEqual(await environment.run(delegationActivities().reserveDelegation, ref), { status: 'waiting', reason: 'disabled' });
});

void test('#246/B1b F-01 the worker delegation profile resolves the Goal through GoalOrder and reserves generation 0', async () => {
  const { goalDelegationPort } = await import('../../src/temporal/delegation-profile.ts');
  const goal = 'd'.repeat(64);
  const path = { scope: gogo, goalId: 'goal-1' };
  const asked: unknown[] = [];
  const requests: unknown[] = [];
  const receipt = { logicalRunId: 'goal-' + goal, generation: 0, envelopeDigest: 'e'.repeat(64), revokeEpoch: 0,
    approvalId: 'approval-1', runVerdict: 'eligible', requestDigest: 'f'.repeat(64) } as const;
  const port = goalDelegationPort({ delegationGoal: ref => {
    asked.push(ref);
    return Promise.resolve(ref.goal === goal ? { path, logicalRunId: 'goal-' + goal } : null);
  } }, { environmentId: 'env-1', envelopeId: 'pilot-delegation', issuer: { reserve: request => {
    requests.push(request);
    return Promise.resolve(receipt as never);
  } } });
  const ref = { goal, lineage: '00000000-0000-4000-8000-000000000001' };
  assert.deepEqual(await port.reserve(ref), { status: 'awaiting_claim', reservation: receipt });
  assert.deepEqual(await port.reserve({ ...ref, goal: 'e'.repeat(64) }), { status: 'waiting', reason: 'goal_unbound' });
  assert.deepEqual(asked, [ref, { ...ref, goal: 'e'.repeat(64) }]);
  assert.deepEqual(requests, [{ environmentId: 'env-1', envelopeId: 'pilot-delegation', logicalRunId: 'goal-' + goal,
    windowPurpose: 'run', generation: 0, goal: path }]);
});
