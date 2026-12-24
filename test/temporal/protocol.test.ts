import { waitForPilotProjection } from '../../tools/g5-pilot-dispatch.ts';
import { recordedIncidentSnapshot } from './fixtures/recorded-incident.ts';
import { goalStartSchema } from '../../src/temporal/workflows/schema.ts';
import assert from 'node:assert/strict';
import { Metadata, status } from '@grpc/grpc-js';
import { WorkflowClient } from '@temporalio/client';
import type { Client } from '@temporalio/client';
import { defaultPayloadConverter } from '@temporalio/common';
import { listParkedGoalWorkflows, pilotPlanningFence, pilotReplanFence, workflowDispatchCheck } from '../../src/temporal/ingress.ts';
import { pilotCritiqueDispatch } from '../../src/entry/g5-pilot-critique.ts';
import { critiqueRequests } from '../../src/planning/critique.ts';
import { canonicalDigest, planDigest } from '../../src/contracts/digests.ts';
import type { Event } from '../../src/contracts/domain.ts';
import type { UsageInvocation } from '../../src/contracts/usage.ts';
import { workflowKey } from '../../src/persistence/commands.ts';
import { ArtifactEncryption } from '../../src/persistence/brain.ts';
import type { EffectsPolicy } from '../../src/persistence/effects.ts';
import type { Sql } from '../../src/persistence/postgres.ts';
import { runPilotCriticActivity, runPilotPlannerActivity } from '../../src/reasoning/activity.ts';
import { PilotCriticStore } from '../../src/reasoning/store.ts';
import { launcherTool, modelIdentity, ROUTES } from '../../src/reasoning/routes.ts';
import { test } from 'node:test';
import { assertInjectedFenceRetry, injectFirstStateQueryFault } from '../integration/pilot-fence-fault.ts';
import type { FenceQueryAttempt } from '../integration/pilot-fence-fault.ts';
import { readPilotFence } from '../../src/temporal/pilot-fence.ts';
import { project, ensureEnvelope, workflowQueues } from '../../src/temporal/wire.ts';
import { allowsWorkflowDispatch, POLL_MS, RECOVERY_POLL_MS, reduce, shouldRollover } from '../../src/temporal/workflows/protocol.ts';
import type { Recovery, Snapshot, WaitRef } from '../../src/temporal/workflows/protocol.ts';
import { transitionRetry } from '../../src/temporal/workflows/retry.ts';
import { activityDefaults } from '../../src/temporal/workflows/timing.ts';
import { authenticate, epoch, evidence, gogo, grant, grantRef, hash, planAuthority, planPath, productB, taskPath, worker } from '../contracts/fixtures.ts';

const initial: Snapshot = {
  goal: 'a'.repeat(64), reasoningQueue: 'reasoning', lineage: null, cursor: { sequence: 0, token: null },
  phase: 'intake', wait: null, admission: false, reasoning: false, pausedFrom: null, fence: false, pending: null, wake: 0,
};
const wait: WaitRef = { kind: 'question', digest: 'b'.repeat(64), epoch: 4, deadlineMs: 1_900_000_000_000 };

void test('inventory 109: workflow rejects malformed starts and invalid continuations before SDK commands', async t => {
  const { goalWorkflow } = await import('../../src/temporal/workflows/goal.ts');
  const commands: string[] = [];
  const activator = { info: { runId: '50acd9c5-395e-46d0-b82d-f729ca9356eb' }, patchInternal: (marker: string) => {
    commands.push(marker);
    return false;
  } };
  Object.defineProperty(globalThis, '__TEMPORAL_ACTIVATOR__', { configurable: true, value: activator });
  const start = { goal: initial.goal, reasoningQueue: initial.reasoningQueue };
  const lineage = activator.info.runId;
  const ref = { goal: start.goal, lineage };
  const anchor = { ref, cursor: initial.cursor };
  const otherGoal = { ...anchor, ref: { ...ref, goal: 'b'.repeat(64) } };
  const otherLineage = { ...anchor, ref: { ...ref, lineage: 'd87530fc-b452-4f5c-8638-1f66990ce659' } };
  const progress = { generation: 1, parkGeneration: 0 };
  const budget = { failures: 1, warned: false, eligibleAt: 0, probeUsed: false };
  const turn = { trigger: initial.cursor, generation: 1, incidentId: lineage };
  const poll = { kind: 'poll', anchor } as const;
  const reason = 'GOAL_INVALID_INPUT';
  const retry = { ...progress, kind: 'Retrying', operation: poll, budget } as const;
  const withRecovery = (recovery: Recovery, snapshotLineage: string | null = lineage) =>
    ({ ...start, continuation: { ...initial, lineage: snapshotLineage, recovery } });
  try {
    for (const [name, input] of [
      ['start', { ...start, reasoningQueue: false }],
      ['snapshot', { ...start, continuation: { ...initial, fence: 'false' } }],
      ['goal binding', { ...start, continuation: { ...initial, goal: 'b'.repeat(64) } }],
      ['queue binding', { ...start, continuation: { ...initial, reasoningQueue: 'other-queue' } }],
      ['operation anchor goal', withRecovery({ ...retry, operation: { ...poll, anchor: otherGoal } })],
      ['operation anchor lineage', withRecovery({ ...retry, operation: { ...poll, anchor: otherLineage } })],
      ['operation anchor with null snapshot lineage', withRecovery(retry, null)],
      ['commit step ref', withRecovery({ ...retry, operation: { kind: 'commit', step: {
        ref: otherGoal.ref, before: initial.cursor, phase: 'intake', wait: null, admission: false,
        pending: { kind: 'event', sequence: 1, fingerprint: ref.goal, control: { kind: 'create' } },
      } } })],
      ['direct operation ref', withRecovery({ ...retry, operation: { kind: 'restoreCancellation', ref: otherLineage.ref } })],
      ['cleanup anchor', withRecovery({ ...retry, cleanup: { anchor: otherGoal, turn } })],
      ['inspection source', withRecovery({ ...retry, inspection: {
        reason, abandoned: false, source: { ...poll, anchor: otherLineage },
      } })],
      ['inspection retry', withRecovery({ ...retry, inspection: {
        reason, abandoned: false, retry: { operation: { ...poll, anchor: otherGoal }, budget },
      } })],
      ['reason operation', withRecovery({ ...retry, reasonOperation: { kind: 'reason', anchor: otherLineage, turn } })],
      ['after recording operation', withRecovery({ ...retry, afterRecording: {
        operation: { ...poll, anchor: otherGoal }, failure: { kind: 'permanent', reason },
      } })],
    ] as const) {
      await t.test(name, async () => {
        commands.length = 0;
        const error = await goalWorkflow(input).then(
          () => assert.fail('invalid start accepted'), (failure: unknown) => failure);
        assert.deepEqual(commands, [], 'invalid start reached workflow SDK commands');
        assert.equal((error as { type: string }).type, 'GOAL_INVALID_INPUT');
        assert.equal((error as { nonRetryable: boolean }).nonRetryable, true);
      });
    }
  } finally { Reflect.deleteProperty(globalThis, '__TEMPORAL_ACTIVATOR__'); }
});

void test('recorded incident cleanup continuation passes workflow start validation', () => {
  const continuation = recordedIncidentSnapshot('cleanup', 'operator');
  const { goal, reasoningQueue, recovery } = continuation;
  goalStartSchema.parse({ goal, reasoningQueue, continuation });
  assert.deepEqual(recovery.cleanup?.anchor.ref, { goal, lineage: continuation.lineage });
  assert.notEqual(continuation.lineage, recovery.incident.id);
});

void test('inventory 114: dispatch query denies an incomplete snapshot and accepts a legacy snapshot', async () => {
  const ref = { goal: initial.goal, lineage: '50acd9c5-395e-46d0-b82d-f729ca9356eb' };
  const partial = { ...ref, phase: 'executing' };
  let reply: unknown = partial;
  const queries: unknown[] = [];
  const connection = {
    withDeadline: (_deadline: number, work: () => Promise<unknown>) => work(),
    workflowService: { queryWorkflow: (request: unknown) => {
      queries.push(request);
      return Promise.resolve({ queryResult: { payloads: [defaultPayloadConverter.toPayload(reply)] } });
    } },
  } as unknown as Client['connection'];
  const check = workflowDispatchCheck({ connection, workflow: new WorkflowClient({ connection }) } as Client);
  assert.equal(await check(ref), false, 'partial reply permitted dispatch');
  reply = { ...initial, ...partial };
  assert.equal(await check(ref), true);
  assert.equal(queries.length, 2);
});

void test('pilot planner cannot start the provider while Temporal replays past the create receipt', async t => {
  const clock = new Date();
  const created: Event = { version: 1, eventId: 'create', commandId: 'create', correlationId: 'create',
    path: { scope: gogo, goalId: planPath.goalId }, kind: 'goal_phase', sequence: 1, scopeEpoch: epoch,
    occurredAt: new Date(clock.getTime() - 181_000).toISOString(), reference: evidence };
  const goal = workflowKey('dev', created.path);
  const lineage = '50acd9c5-395e-46d0-b82d-f729ca9356eb';
  const pending = project(created, { kind: 'create' });
  const token = canonicalDigest({ ref: { goal, lineage }, before: initial.cursor, pending,
    phase: 'intake', wait: null, admission: false });
  const fresh = { ...initial, goal, lineage, cursor: { sequence: 1, token } };
  let reply: Snapshot = fresh;
  const connection = {
    withDeadline: (_deadline: number, work: () => Promise<unknown>) => work(),
    withAbortSignal: (_signal: AbortSignal, work: () => Promise<unknown>) => work(),
    workflowService: { queryWorkflow: () => Promise.resolve({
      queryResult: { payloads: [defaultPayloadConverter.toPayload(reply)] },
    }) },
  } as unknown as Client['connection'];
  const fence = pilotPlanningFence({ connection, workflow: new WorkflowClient({ connection }) } as Client, created, 'dev');
  assert.equal(await fence(goal, lineage, 1, token, { signal: t.signal }), 'match');
  reply = { ...fresh, cursor: { sequence: 1, token: hash } };
  assert.equal(await fence(goal, lineage, 1, hash, { signal: t.signal }), 'moved', 'matching snapshot with an unrelated token');

  const { provider, model, family } = ROUTES.synthesis;
  const tool = launcherTool(provider);
  const capability = { version: 1, capabilityId: tool.capabilityId, purpose: 'reason', action: 'read', exportAllowed: true,
    resource: { scope: gogo, kind: 'tool', resourceId: tool.manifestId } } as const;
  const plannerGrant = grant(worker, capability, 'pilot-planner');
  const registered = { version: 1, manifestId: tool.manifestId, manifestVersion: tool.manifestVersion,
    argumentSchemaVersion: tool.argumentSchemaVersion, destination: tool.destination,
    workspace: gogo, capability, enabled: true, approvalClass: 'read_only',
    rateScopeId: 'pilot', budgetScopeId: 'pilot', secretRef: '/fixture' };
  const invocation: UsageInvocation = { version: 1, invocationId: 'pilot-plan', scope: gogo, costCenterId: 'pilot', brainId: null,
    issueId: '331', work: { kind: 'planning', planningWorkId: planPath.planId, goalId: planPath.goalId },
    agentRole: 'synthesis', phase: 'plan', traceId: 'trace', correlationId: 'correlation', requested: { provider, model, family },
    route: 'api', billingAccountId: 'pilot', reservedAt: clock.toISOString() };
  let generation = 0;
  let allowDispatch = true;
  let locked = false;
  const rowsFor = (statement: string): Record<string, unknown>[] => {
    if (statement.includes('FROM v2.goal_heads')) return [{ revision: 1, sequence: 1, scope_epoch: epoch, plan_id: null, admission_open: false,
      workflow_key: goal, workflow_token: token, workflow_lineage: lineage, workflow_phase: 'intake', workflow_sequence: 1, recovery_generation: generation }];
    if (statement.includes('FROM v2.outbox')) return [{ deadline: new Date(Date.parse(created.occurredAt) + 180_000) }];
    if (statement.includes('clock_timestamp() AS now')) return [{ now: clock }];
    if (statement.includes('FROM v2.pilot_planning_envelopes')) return [{}];
    if (statement.includes('FROM v2.pilot_planner_turns')) return [];
    if (statement.includes('FROM v2.tool_manifests')) return [{ body: registered, digest: canonicalDigest(registered) }];
    if (statement.includes('FROM v2.usage_reservations')) return [{ body: invocation }];
    if (statement.includes('INSERT INTO v2.usage_')) return [{}];
    if (statement.includes('v2.reserve_g3(') || statement.includes('v2.control_grant(')) return [{ allowed: true }];
    if (statement.includes('v2.policy_caller_grants(')) return [{ body: plannerGrant }];
    if (statement.includes('INSERT INTO v2.pilot_planner_turns')) return [{ remaining: 1000 }];
    if (statement.includes('SELECT v2.lock_g2_window')) return [{ ends_at: new Date(clock.getTime() + 180_000) }];
    if (statement.includes('UPDATE v2.pilot_planner_turns')) return allowDispatch ? [{}] : [];
    return assert.fail('unexpected planner SQL ' + statement);
  };
  const sql: Sql = { query(statement) {
    if (statement.includes('FROM v2.goal_heads') && statement.includes('FOR UPDATE')) locked = true;
    const rows = rowsFor(statement);
    return Promise.resolve({ rows, rowCount: rows.length });
  } };
  const gate: EffectsPolicy['gate'] = {
    authorizeIn: () => Promise.resolve({ epoch: { scopeEpoch: epoch }, grant: grantRef(plannerGrant.grantId) } as Awaited<ReturnType<EffectsPolicy['gate']['authorizeIn']>>),
    checkIn: () => Promise.resolve(),
    withAuthorizedIn: (_sql, _operation, _decision, work) => work({} as never),
    requireAuthorizedOperation: () => {},
  };
  let starts = 0;
  const input: Parameters<typeof runPilotPlannerActivity>[0] = {
    broker: { async run(_context, _request, work) {
      try { return await work(sql); }
      finally { locked = false; }
    } },
    policy: { gate, grant: () => Promise.resolve(grantRef(plannerGrant.grantId)) },
    context: authenticate('worker'), path: planPath, taskId: taskPath.taskId,
    revision: 1, envelopeDigest: hash, manifestDigest: hash, invocation, window: 'pilot', signal: new AbortController().signal,
    check: (head, bound) => {
      assert.equal(locked, false, 'Temporal query must run outside the Goal lock');
      return fence(head.workflow_key!, head.workflow_lineage!, head.workflow_sequence, head.workflow_token!, bound);
    },
    recheck: () => Promise.resolve(),
  };
  const run = () => runPilotPlannerActivity(input, () => {
    starts++;
    return Promise.reject(new Error('fixture provider started'));
  }, 'test prompt');
  reply = { ...fresh, recoveryThrough: 2 };
  await assert.rejects(run(), /pilot_planning_fence/u);
  assert.equal(starts, 0);
  reply = fresh;
  allowDispatch = false;
  await assert.rejects(run(), /pilot_planning_deadline/u);
  assert.equal(starts, 0, 'An expired persisted lease or window cannot launch');
  allowDispatch = true;
  await assert.rejects(runPilotPlannerActivity({ ...input, async check(head, bound) {
    const allowed = await input.check(head, bound);
    generation++;
    return allowed;
  } }, () => assert.fail('A new recovery generation fenced this grant'), 'test prompt'), /pilot_planning_fence/u);
  await assert.rejects(run(), /fixture provider started/u);
  assert.equal(starts, 1);

  await t.test('#558 the injected final-fence fault passes on a later answer after a slow real query', async t => {
    const faults = injectFirstStateQueryFault(t.mock);
    let real = 0;
    // A real query that outlives its per-query cap ends as a gRPC deadline. The fence retries it (#534).
    const slow = { ...connection, workflowService: { queryWorkflow: () => ++real === 1
      ? Promise.reject(Object.assign(new Error('slow'), { code: status.DEADLINE_EXCEEDED, details: 'slow', metadata: new Metadata() }))
      : Promise.resolve({ queryResult: { payloads: [defaultPayloadConverter.toPayload(fresh)] } }) } } as unknown as Client['connection'];
    const check = pilotPlanningFence({ connection: slow, workflow: new WorkflowClient({ connection: slow }) } as Client, created, 'dev');
    const head = { workflow_key: goal, workflow_lineage: lineage, workflow_sequence: 1, workflow_token: token, recovery_generation: 0 };
    const attempt: FenceQueryAttempt = { queries: [] };
    const result = await faults.run(attempt, () => readPilotFence(
      () => Promise.resolve(head as unknown as Parameters<Parameters<typeof readPilotFence>[1]>[0]),
      (_head, bound) => check(goal, lineage, 1, token, bound), { signal: t.signal, deadline: performance.now() + 5_000 }));
    assert.equal(result.result, 'match');
    assert.deepEqual(attempt.queries, ['injected', 'sent', 'answered']);
    assertInjectedFenceRetry(attempt);
    assert.equal(real, 2);
  });

  await t.test('(a) projection waits for Temporal to clear pending after the database commit', async () => {
    let polls = 0;
    await waitForPilotProjection(deadline => {
      reply = ++polls === 1 ? { ...fresh, pending } : fresh;
      return fence(goal, lineage, 1, token, { signal: t.signal, deadline: performance.now() + deadline - Date.now() });
    }, 'planning_projection_pending', Date.now() + 1000);
    assert.equal(polls, 2);
  });

  for (const replan of [false, true]) {
    for (const missing of [false, true]) {
      await t.test(`(b) ${replan ? 'replan' : 'planning'} rejects ${missing ? 'not found' : 'NOT_OPEN'}`, async () => {
        const closed = { ...connection, workflowService: { queryWorkflow: () => missing
          ? Promise.reject(Object.assign(new Error('missing'), { code: status.NOT_FOUND, details: 'missing', metadata: new Metadata() }))
          : Promise.resolve({ queryRejected: { status: 2 } }) } } as unknown as Client['connection'];
        const client = { connection: closed, workflow: new WorkflowClient({ connection: closed }) } as Client;
        const query = replan ? pilotReplanFence(client, goal) : pilotPlanningFence(client, created, 'dev');
        assert.equal(await query(goal, lineage, 1, token, { signal: t.signal }), 'moved');
      });
    }
  }

  await t.test('(d) planner retries before lease and dispatches once', async () => {
    let queries = 0;
    let writes = 0;
    const planner = { ...input, projectionDeadline: performance.now() + 1000,
      check: async (head: Parameters<typeof input.check>[0], bound: Parameters<typeof input.check>[1]) =>
        ++queries === 1 ? 'indeterminate' as const : input.check(head, bound),
      broker: { run: <T>(_context: unknown, _request: unknown, work: (sql: Sql) => Promise<T>) => work({
        query(statement, parameters) {
          if (statement.includes("SET dispatch_state='dispatched'")) writes++;
          return sql.query(statement, parameters);
        },
      }).finally(() => { locked = false; }) },
    };
    reply = fresh;
    await assert.rejects(runPilotPlannerActivity(planner, () => Promise.reject(new Error('started once')), 'prompt'), /started once/u);
    assert.equal(queries, 3);
    assert.equal(writes, 1);
  });

  await t.test('M-2 critic bind retries silence and denies a moved fence before provider preparation', async () => {
    const plan = { ...planAuthority().plan, pinnedModels: [modelIdentity(ROUTES.synthesis), modelIdentity(ROUTES.challenger)] };
    const requests = critiqueRequests(plan, { effectiveConfigDigest: hash, skillDigest: hash, ownerEnabledCompact: false,
      infrastructure: false, securitySensitive: false }, { acceptance: [], contracts: [] }, [], hash);
    let queries = 0;
    const dispatch = pilotCritiqueDispatch({ ...input, planDigest: planDigest(plan), requests, evidence: [],
      projectionDeadline: performance.now() + 1000,
      check: () => Promise.resolve(++queries === 1 ? 'indeterminate' : 'moved'),
      options: { enabled: () => Promise.resolve(true), prepare: () => assert.fail('unexpected launch'), notify: () => Promise.resolve() },
      store: new PilotCriticStore(input.broker, input.context, planPath, 1, planDigest(plan),
        new ArtifactEncryption(() => assert.fail('unexpected readback')), 'fixture', () => Promise.resolve(input.broker)),
      environmentId: 'dev', objective: 'fixture', costCenterId: 'pilot', billingAccountId: 'pilot',
    });
    await assert.rejects(dispatch.run(input.context, requests[0]!, t.signal), /pilot_planning_fence/u);
    assert.equal(queries, 2);
  });

  await t.test('M-2 silent pre-lease fence exhausts the projection budget before reservation', async () => {
    const projectionDeadline = performance.now() + 350;
    const deadlines: (number | undefined)[] = [];
    const planner = { ...input, projectionDeadline, check: (_head: Parameters<typeof input.check>[0],
      bound: Parameters<typeof input.check>[1]) => {
      deadlines.push(bound.deadline);
      return Promise.resolve('indeterminate' as const);
    }, broker: { run: <T>(_context: unknown, _request: unknown, work: (sql: Sql) => Promise<T>) => work({
      query(statement, parameters) {
        assert(!statement.includes('INSERT'), 'pre-lease denial wrote durable state');
        return sql.query(statement, parameters);
      },
    }) } };
    await assert.rejects(runPilotPlannerActivity(planner, () => assert.fail('unexpected launch'), 'prompt'), /pilot_planning_fence/u);
    assert(deadlines.length >= 2);
    assert(deadlines.every(value => value === projectionDeadline));
  });

  for (const change of ['grant', 'switch', 'head'] as const) {
    await t.test(`(e) planner monitor observes ${change} while workflow query is indeterminate`, async () => {
      let running = false;
      let silent = false;
      const planner = { ...input, check: () => {
        silent = running;
        return Promise.resolve(running ? 'indeterminate' as const : 'match' as const);
      }, broker: { run: <T>(_context: unknown, _request: unknown, work: (sql: Sql) => Promise<T>) => work({
        async query(statement, parameters) {
          if (silent && change === 'grant' && statement.includes('v2.policy_caller_grants')) return { rows: [], rowCount: 0 };
          if (silent && change === 'head' && statement.includes('FROM v2.goal_heads')) generation++;
          if (statement.startsWith('SELECT 1 FROM v2.pilot_planner_turns')) return { rows: [{}], rowCount: 1 };
          if (statement.includes('INSERT INTO v2.pilot_planner_turns')) return { rows: [{ remaining: 3000 }], rowCount: 1 };
          return sql.query(statement, parameters);
        },
      }).finally(() => { locked = false; }) } };
      const started = performance.now();
      await assert.rejects(runPilotPlannerActivity(planner, (_role, _prompt, signal) => {
        running = true;
        return new Promise((_resolve, reject) => signal.addEventListener('abort', () => reject(signal.reason instanceof Error ? signal.reason : new Error('monitor aborted')), { once: true }));
      }, 'prompt', () => silent && change === 'switch' ? Promise.reject(new Error('switch disabled')) : Promise.resolve()), change === 'grant' ? /pilot_planner_grant/u : change === 'head' ? /pilot_planning_fence/u : /switch disabled/u);
      assert(performance.now() - started < 2000);
    });
  }

  async function checkFinalFence(
    scenario: 'deadline then match' | 'brief changed during retry' | 'moved' | 'deadline until expiry' | 'SQL lease expired', replan: boolean,
  ) {
    const route = ROUTES.challenger;
    const tool = launcherTool(route.provider);
    const capability = { ...registered.capability, capabilityId: tool.capabilityId,
      resource: { ...registered.capability.resource, resourceId: tool.manifestId } };
    const criticManifest = { ...registered, manifestId: tool.manifestId, destination: tool.destination, capability };
    const criticGrant = grant(worker, capability, plannerGrant.grantId);
    const criticInvocation: UsageInvocation = { ...invocation, agentRole: 'challenger', phase: 'critique', route: route.ledger,
      requested: { provider: route.provider, model: route.model, family: route.family } };
    const phase = replan ? 'replanning' : 'intake';
    const parent = { planId: 'parent', revision: 1, digest: hash };
    const briefMoved = new Error('sandbox_base_moved');
    let briefCurrent = true;
    let final = false;
    let finalQueries = 0;
    let queriesAfterAbort = 0;
    let dispatchWrites = 0;
    let retireWrites = 0;
    let settlement: unknown;
    let turn: Record<string, unknown> | undefined;
    let rpcSignal: AbortSignal | undefined;
    const connection = {
      withDeadline: (_deadline: number, work: () => Promise<unknown>) => work(),
      withAbortSignal: (signal: AbortSignal, work: () => Promise<unknown>) => { rpcSignal = signal; return work(); },
      workflowService: { queryWorkflow: () => {
        if (rpcSignal?.aborted) queriesAfterAbort++;
        assert.equal(locked, false, 'Temporal query must run outside the Goal lock');
        if (final) {
          finalQueries++;
          if (scenario === 'brief changed during retry' && finalQueries === 1) briefCurrent = false;
          if (scenario === 'deadline until expiry' || (
            (scenario === 'deadline then match' || scenario === 'brief changed during retry') && finalQueries === 1
          )) {
            return Promise.reject(Object.assign(new Error('deadline'), { code: status.DEADLINE_EXCEEDED, details: 'deadline' }));
          }
        }
        const cursor = final && scenario === 'moved' ? { sequence: 2, token: hash } : fresh.cursor;
        return Promise.resolve({ queryResult: { payloads: [defaultPayloadConverter.toPayload({ ...fresh, phase, cursor })] } });
      } },
    } as unknown as Client['connection'];
    const client = { connection, workflow: new WorkflowClient({ connection }) } as Client;
    const check = replan ? pilotReplanFence(client, goal) : pilotPlanningFence(client, created, 'dev');
    const criticSql: Sql = { async query(statement, parameters) {
      let rows: Record<string, unknown>[] | undefined;
      if (statement.includes('FROM v2.goal_heads')) {
        const reply = await sql.query(statement, parameters);
        rows = [{ ...reply.rows[0], plan_id: replan ? parent.planId : null, workflow_phase: phase }];
      } else if (statement.includes('FROM v2.plan_versions')) rows = [{}];
      else if (statement.includes('AS pending') && statement.includes('FROM v2.leases')) rows = [{ pending: false }];
      else if (statement.includes('FROM v2.tool_manifests')) rows = [{ body: criticManifest, digest: canonicalDigest(criticManifest) }];
      else if (statement.includes('v2.policy_caller_grants(')) rows = [{ body: criticGrant }];
      else if (statement.includes('INSERT INTO v2.pilot_critic_turns')) {
        turn = { invocation_id: criticInvocation.invocationId, plan_digest: hash, turn_id: hash,
          request_digest: hash, fence_digest: parameters?.[8], attempt: 1, invocation: criticInvocation,
          dispatch_state: 'pending', observation: null };
        rows = [{ remaining: scenario === 'deadline until expiry' ? 400 : 1000 }];
      } else if (statement.includes("SET dispatch_state='dispatched'")) {
        dispatchWrites++;
        turn!.dispatch_state = 'dispatched';
        rows = [{}];
      } else if (statement.includes('SET lease_closed=true')) {
        Object.assign(turn!, { lease_closed: true, observation: parameters?.[5], session_id: parameters?.[6] });
        rows = [{}];
      } else if (statement.includes('SELECT c.*,r.body AS invocation')) {
        rows = turn && (parameters?.length === 5 || turn.dispatch_state !== 'absent') ? [turn] : [];
      } else if (statement.includes('SELECT v2.retire_pilot_critic')) {
        retireWrites++;
        turn!.dispatch_state = 'absent';
        rows = [{ retired: true }];
      } else if (statement.includes('SELECT body FROM v2.usage_ledger')) rows = settlement ? [{ body: settlement }] : [];
      else if (statement.includes('INSERT INTO v2.usage_ledger')) { if (parameters?.[4] === 'settlement') settlement = parameters.at(-1);
        rows = [{}]; }
      else if (statement.includes('FROM v2.usage_reservations')) rows = [{ body: criticInvocation }];
      else if (scenario === 'SQL lease expired' && statement.startsWith('SELECT 1 FROM v2.pilot_critic_turns')) rows = [];
      else if (statement.includes('FROM v2.pilot_critique_runs') || statement.startsWith('SELECT 1 FROM v2.pilot_critic_turns')) rows = [{}];
      else if (statement.includes('FROM v2.pilot_critic_turns')) rows = [];
      return rows ? { rows, rowCount: rows.length } : await sql.query(statement, parameters);
    } };
    const broker = { async run<T>(_context: unknown, _request: unknown, work: (sql: Sql) => Promise<T>) {
      try { return await work(criticSql); } finally { locked = false; }
    } };
    const binding = { slot: 'ba', turnId: hash, planDigest: hash, requestDigest: hash };
    const started = performance.now();
    const result = await runPilotCriticActivity({ ...input, broker, invocation: criticInvocation,
      ...(replan && { parent }),
      check: (head, bound) => check(head.workflow_key!, head.workflow_lineage!, head.workflow_sequence, head.workflow_token!, bound),
      beforeStart: () => briefCurrent ? Promise.resolve() : Promise.reject(briefMoved),
    }, binding, {
      async start(launchFence, signal) {
        assert.equal(launchFence.attemptId, criticInvocation.invocationId);
        final = true;
        try { await launchFence.beforeDispatch!(signal); } finally { final = false; }
        return { output: '', code: 1, model: route.model, stderr: '' };
      },
      cleanup: () => Promise.resolve(true), didStart: () => false,
    }, () => Promise.resolve());
    assert.equal(queriesAfterAbort, 0, 'queried after abort');
    if (scenario === 'deadline then match') {
      assert.equal(dispatchWrites, 1, 'beforeDispatch must recover on the same attempt');
      assert.equal(finalQueries, 2);
      return;
    }
    assert.equal(dispatchWrites, 0);
    if (scenario === 'brief changed during retry') {
      assert.equal(finalQueries, 2);
      assert.equal(result.error, briefMoved);
      assert.equal(result.stopped, true);
      assert.partialDeepStrictEqual(result.observation, { neverStarted: true, startFenceDenied: true });
      return;
    }
    if (scenario === 'deadline until expiry') assert(finalQueries > 1, 'retry through the persisted lease');
    const readbackBinding = { ...binding, invocationId: criticInvocation.invocationId, fenceDigest: result.lease.fenceDigest };
    const encryption = new ArtifactEncryption(() => Promise.resolve(Buffer.alloc(32, 71)));
    const store = new PilotCriticStore(broker, input.context, planPath, 1, hash, encryption, 'test', () => Promise.resolve(broker));
    await store.close(result.lease.attemptId, result.lease.leaseId, result.observation);
    const saved = await store.readback(readbackBinding, result.lease.attemptId);
    if (scenario === 'moved') {
      assert.equal(finalQueries, 1);
      assert.partialDeepStrictEqual(result.observation, { neverStarted: true, startFenceDenied: true });
      assert.deepEqual(saved, { kind: 'invalid_input', code: 'pilot_critic_start_fence' });
      assert.deepEqual(await store.readback(readbackBinding), saved);
      assert.equal(retireWrites, 0);
    } else {
      assert(performance.now() - started < 1000, 'retry exceeded the persisted lease');
      assert.partialDeepStrictEqual(result.observation, { neverStarted: true });
      assert.equal(Object.hasOwn(result.observation!, 'startFenceDenied'), false);
      assert.deepEqual(saved, { kind: 'unavailable', reason: 'provider_unavailable' });
      assert.deepEqual(await store.readback(readbackBinding), { kind: 'missing' });
      assert.equal(retireWrites, 1);
      let queries = 0;
      const next = { ...input, broker, invocation: criticInvocation, projectionDeadline: performance.now() + 1000,
        check: () => Promise.resolve(++queries === 1 ? 'indeterminate' as const : 'moved' as const) };
      await assert.rejects(runPilotCriticActivity(next, binding, {
        start: () => assert.fail('retired attempt cannot admit a moved fence'), cleanup: () => Promise.resolve(true), didStart: () => false,
      }, async () => {}), /pilot_planning_fence/u);
      assert.equal(queries, 2);
      assert.equal(dispatchWrites, 0);
    }
  }

  for (const [scenario, replan] of [
    ['deadline then match', false], ['deadline then match', true],
    ['brief changed during retry', false], ['brief changed during retry', true], ['moved', false],
  ] as const) {
    await t.test(`#527 ${replan ? 'replan' : 'planning'} final fence: ${scenario}`, () => checkFinalFence(scenario, replan));
  }
  await t.test('(c) lease expires, retire, next prepare denies moved', () => checkFinalFence('deadline until expiry', false));
  await t.test('M-6 persisted lease expires before dispatch, retire without durable denial', () => checkFinalFence('SQL lease expired', false));

  await t.test('#381 final critic grant and evidence refusals precede dispatch, lost dispatch acknowledgement remains unknown', async () => {
    const route = ROUTES.challenger;
    const tool = launcherTool(route.provider);
    const capability = { ...registered.capability, capabilityId: tool.capabilityId,
      resource: { ...registered.capability.resource, resourceId: tool.manifestId } };
    const criticManifest = { ...registered, manifestId: tool.manifestId, destination: tool.destination, capability };
    const criticGrant = grant(worker, capability, plannerGrant.grantId);
    const criticInvocation: UsageInvocation = { ...invocation, agentRole: 'challenger', phase: 'critique', route: route.ledger,
      requested: { provider: route.provider, model: route.model, family: route.family } };
    for (const mode of ['grant', 'evidence', 'lost acknowledgement']) {
      const failure = new Error(mode === 'lost acknowledgement' ? 'dispatch_ack_lost' : 'evidence_denied');
      let atLaunch = false;
      let dispatchWrites = 0;
      const criticSql: Sql = { async query(statement, parameters) {
        if (statement.includes('UPDATE v2.pilot_critic_turns')) { dispatchWrites++; throw failure; }
        const rows = statement.includes('FROM v2.tool_manifests') ? [{ body: criticManifest, digest: canonicalDigest(criticManifest) }]
          : statement.includes('v2.policy_caller_grants(') ? (atLaunch && mode === 'grant' ? [] : [{ body: criticGrant }])
          : statement.includes('FROM v2.usage_reservations') ? [{ body: criticInvocation }]
          : statement.includes('FROM v2.pilot_critique_runs') || statement.startsWith('SELECT 1 FROM v2.pilot_critic_turns') ? [{}]
          : statement.includes('FROM v2.pilot_critic_turns') ? []
          : statement.includes('INSERT INTO v2.pilot_critic_turns') ? [{ remaining: 1000 }] : undefined;
        return rows ? { rows, rowCount: rows.length } : await sql.query(statement, parameters);
      } };
      const result = await runPilotCriticActivity({ ...input, invocation: criticInvocation,
        broker: { async run(_context, _request, work) { try { return await work(criticSql); } finally { locked = false; } } },
        beforeStart: () => atLaunch && mode === 'evidence' ? Promise.reject(failure) : Promise.resolve(),
      }, { slot: 'ba', turnId: hash, planDigest: hash, requestDigest: hash }, {
        async start(fence, signal) {
          atLaunch = true;
          await fence.beforeDispatch!(signal);
          return assert.fail('provider must not start');
        },
        cleanup: () => Promise.resolve(true), didStart: () => false,
      }, () => Promise.resolve());
      if (mode === 'grant') assert.equal((result.error as Error).message, 'pilot_planner_grant');
      else assert.equal(result.error, failure);
      assert.equal(dispatchWrites, Number(mode === 'lost acknowledgement'));
      if (mode === 'lost acknowledgement') assert.equal(result.observation, undefined);
      else assert.partialDeepStrictEqual(result.observation, { neverStarted: true, startFenceDenied: true, output: null });
    }
  });
});

void test('inventory 115: parked visibility skips malformed rows before querying', async () => {
  const workflowId = 'goal-' + initial.goal;
  const calls: unknown[][] = [];
  const client = {
    connection: { withDeadline: (_deadline: number, work: () => Promise<unknown>) => work() },
    workflow: {
      list: () => [{ workflowId }, { workflowId, runId: 4 }, { workflowId, runId: 'bad-id' },
        { workflowId: '', runId: '50acd9c5-395e-46d0-b82d-f729ca9356eb' }],
      getHandle: (...ids: unknown[]) => {
        calls.push(ids);
        return { query: () => Promise.resolve(null) };
      },
    },
  } as unknown as Client;
  const entries = [];
  for await (const entry of listParkedGoalWorkflows(client, 'dev', gogo)) entries.push(entry);
  assert.deepEqual(calls, []);
  assert.deepEqual(entries, []);
});

void test('inventory 115: parked query projects only a valid snapshot', async () => {
  const row = { workflowId: 'goal-' + initial.goal, runId: '50acd9c5-395e-46d0-b82d-f729ca9356eb' };
  const block = { id: row.runId, reason: 'GOAL_INVALID_INPUT' } as const;
  const legacy = { ...initial, lineage: row.runId, fence: true, blocked: block };
  let reply: unknown = { ...legacy, blocked: { id: row.runId } };
  const client = {
    connection: { withDeadline: (_deadline: number, work: () => Promise<unknown>) => work() },
    workflow: { list: () => [row], getHandle: () => ({ query: () => Promise.resolve(reply) }) },
  } as unknown as Client;
  const list = async () => {
    const entries = [];
    for await (const entry of listParkedGoalWorkflows(client, 'dev', gogo)) entries.push(entry);
    return entries;
  };
  assert.deepEqual(await list(), [{ workflowId: row.workflowId, kind: 'unavailable' }]);
  reply = legacy;
  assert.deepEqual(await list(), [{ workflowId: row.workflowId, kind: 'parked', block }]);
  const ref = { goal: initial.goal, lineage: row.runId };
  const recovery = { kind: 'Parked', generation: 1, parkGeneration: 1, action: 'redrive',
    operation: { kind: 'poll', anchor: { ref, cursor: initial.cursor } },
    failure: { kind: 'permanent', reason: block.reason },
  } as const;
  reply = { ...initial, ...ref, recovery };
  assert.deepEqual(await list(), [{ workflowId: row.workflowId, kind: 'unavailable' }]);
  const incident = { ...block, generation: 1, mode: 'hard', operation: 'poll', hold: true, notice: null };
  reply = { ...initial, ...ref, recovery: { ...recovery, incident } };
  assert.deepEqual(await list(), [{ workflowId: row.workflowId, kind: 'parked', block, incident, stage: 'Parked',
    operation: 'poll', parkGeneration: 1, pendingSequence: null, lastFailure: recovery.failure, permittedAction: 'redrive',
    cancellationPending: false, priorIncident: null }]);
});

void test('production workflow timing and retry budgets retain their original defaults', () => {
  assert.deepEqual(activityDefaults, {
    control: {
      startToCloseTimeout: '10 seconds', scheduleToCloseTimeout: '45 seconds',
      retry: { maximumAttempts: 3, initialInterval: '1 second', maximumInterval: '5 seconds' },
    },
    reasoning: {
      heartbeatTimeout: '5 seconds', startToCloseTimeout: '2 minutes', scheduleToCloseTimeout: '3 minutes',
      retry: { maximumAttempts: 3, initialInterval: '2 seconds', maximumInterval: '10 seconds' },
    },
    cleanup: {
      startToCloseTimeout: '10 seconds', scheduleToCloseTimeout: '20 seconds', retry: { maximumAttempts: 3 },
    },
  });
  assert.deepEqual(transitionRetry, { attempts: 4, warnAt: 2, initialDelayMs: 1_000, maxDelayMs: 4_000 });
  assert.equal(POLL_MS, 15_000);
  assert.equal(RECOVERY_POLL_MS, 30_000);
  assert.equal(shouldRollover(4_799, 3_749_999), false);
  assert.equal(shouldRollover(4_800, 0), true);
  assert.equal(shouldRollover(0, 3_750_000), true);
});

void test('phase order preserves stop, cancel, verification and approval invariants', () => {
  const started = reduce(initial, { kind: 'start_reasoning' });
  const pending = reduce(started, { kind: 'reasoned', wait });
  const stopped = reduce(pending, { kind: 'stop' });
  assert.equal(stopped.phase, 'paused');
  assert.deepEqual(stopped.wait, wait);
  const replanned = reduce(stopped, { kind: 'material_replan' });
  assert.equal(replanned.wait, null);
  assert.equal(reduce(replanned, { kind: 'resume' }).phase, 'replanning');
  assert.equal(reduce(stopped, { kind: 'admitted' }), stopped);
  const resumed = reduce(stopped, { kind: 'resume' });
  assert.equal(resumed.phase, 'waiting_input');
  assert.equal(reduce(resumed, { kind: 'answer', digest: wait.digest, epoch: wait.epoch - 1 }), resumed);
  assert.equal(reduce(resumed, { kind: 'answer', digest: wait.digest, epoch: wait.epoch }).phase, 'reasoning');
  assert.equal(reduce(resumed, { kind: 'expire', digest: wait.digest, epoch: wait.epoch }).phase, 'paused');
  const cancelling = reduce(resumed, { kind: 'cancel' });
  assert.equal(cancelling.wait, null);
  assert.equal(reduce(cancelling, { kind: 'resume' }), cancelling);
  const cancelled = reduce(cancelling, { kind: 'finish_cancel' });
  assert.equal(cancelled.phase, 'cancelled');
  assert.equal(reduce(cancelled, { kind: 'start_reasoning' }), cancelled);
  const plan = reduce(initial, { kind: 'plan' });
  const approved = reduce(plan, { kind: 'approve' });
  const running = reduce(approved, { kind: 'admitted' });
  assert.equal(running.phase, 'executing');
  assert.equal(reduce(running, { kind: 'material_replan' }).admission, false);
  assert.equal(reduce(running, { kind: 'complete' }), running);
  assert.equal(reduce(reduce(running, { kind: 'verify' }), { kind: 'complete' }).phase, 'completed');
});

void test('R48-07 final start requires the matching live phase and an open dispatch path', () => {
  const ref = { goal: initial.goal, lineage: 'run-1' };
  const active: Snapshot = { ...initial, ...ref, phase: 'reasoning', reasoning: true };
  assert.equal(allowsWorkflowDispatch(active, ref, 'reasoning'), true);
  assert.equal(allowsWorkflowDispatch(active, ref, 'executing'), false);
  assert.equal(allowsWorkflowDispatch({ ...active, phase: 'executing' }, ref), true);
  for (const state of [null, { ...active, lineage: 'old' }, { ...active, fence: true },
    { ...active, reasoning: false }, { ...active, reconciliationPending: true },
    { ...active, recoveryThrough: 3 }, { ...active, admission: true }]) {
    assert.equal(allowsWorkflowDispatch(state, ref, 'reasoning'), false);
  }
});

void test('scope-derived queue isolation and envelope and history caps', () => {
  const queues = workflowQueues('fixture', gogo);
  assert.notEqual(queues.control, queues.reasoning);
  assert.notEqual(queues.control, workflowQueues('fixture', productB).control);
  assert.notEqual(queues.control, workflowQueues('other-env', gogo).control);
  assert.throws(() => ensureEnvelope('é'.repeat(2500)), /workflow_envelope_too_large/);
  assert.equal(shouldRollover(4_800, 1), true);
  assert.equal(shouldRollover(10, 3_750_000), true);
  assert.equal(shouldRollover(4_799, 3_749_999), false);
});

void test('workflow projections discard even ID-shaped payload data', () => {
  const secret = 'Opaque-looking-Company-canary';
  const reference = { evidenceId: secret, digest: 'a'.repeat(64), revision: 1 };
  const event = {
    version: 1, kind: 'goal_phase', path: { scope: gogo, goalId: secret }, sequence: 1, scopeEpoch: 1, eventId: secret,
    commandId: secret, reference, correlationId: secret, occurredAt: '2026-01-01T00:00:00Z',
  } as const;
  const start = project(event, { kind: 'start_reasoning', question: secret });
  assert.deepEqual(start.control, { kind: 'start_reasoning' });
  assert.ok(!JSON.stringify(start).includes(secret));
  const projected = project(event, { kind: 'reasoned', checkpoint: reference, wait: {
    kind: 'question', reference, epoch: 1, deadline: '2026-01-02T00:00:00Z',
  } });
  assert.ok(!JSON.stringify(projected).includes(secret));
  assert.equal(projected.control.kind, 'reasoned');
});

void test('V2-011 an exact plan question pauses admission and rejection returns it to replanning', () => {
  const pending = reduce(initial, { kind: 'plan', wait });
  assert.equal(pending.phase, 'waiting_input');
  assert.deepEqual(pending.wait, wait);
  assert.equal(reduce(pending, { kind: 'approve' }).admission, false);
  const replanning = reduce(pending, { kind: 'reject' });
  assert.equal(replanning.phase, 'replanning');
  assert.equal(replanning.wait, null);
  assert.equal(reduce(replanning, { kind: 'material_replan', wait }).phase, 'waiting_input');
});

void test('G2-04 an approved wait resumed after stop orders reauthorization after accepting the answer', () => {
  const answer = { kind: 'answer', digest: wait.digest, epoch: wait.epoch } as const;
  for (const kind of ['question', 'handoff'] as const) {
    const waiting: Snapshot = { ...initial, phase: 'waiting_input', approvedReasoning: true, wait: { ...wait, kind } };
    const resumed = reduce(reduce(waiting, { kind: 'stop' }), { kind: 'resume' });
    assert.deepEqual(resumed.wait, waiting.wait);
    const answered = reduce(resumed, answer);
    assert.equal(answered.phase, 'executing');
    assert.equal(answered.wait, null);
    assert.equal(answered.reasoning, true);
    assert.equal(answered.admission, true);
    assert.equal(reduce(answered, { kind: 'admitted' }).admission, false);
  }
});

void test('G2-13 and V2-R01 markerless replay refuses to register handlers or resume the Goal', async () => {
  const { goalWorkflow } = await import('../../src/temporal/workflows/goal.ts');
  const handlers = new Map<string, unknown>();
  let missing = '';
  const activator = { info: { runId: 'legacy' }, queryHandlers: handlers, signalHandlers: handlers,
    patchInternal: (marker: string) => marker !== missing,
    dispatchBufferedSignals() { throw new Error('markerless workflow installed its wake handler'); } };
  Object.defineProperty(globalThis, '__TEMPORAL_ACTIVATOR__', { configurable: true, value: activator });
  try {
    for (const [marker, reason] of [
      ['v2-reasoning-trigger', /unsupported_reasoning_history/],
      ['v2-workflow-retry-budget', /unsupported_workflow_retry_history/],
    ] as const) {
      missing = marker;
      for (const continuation of [
        { ...initial, phase: 'waiting_input', approvedReasoning: true, wait },
        { ...initial, phase: 'executing', reasoning: true, cursor: { sequence: 5, token: 'e'.repeat(64) } },
      ] satisfies Snapshot[]) {
        await assert.rejects(goalWorkflow({ goal: initial.goal, reasoningQueue: initial.reasoningQueue, continuation }), reason);
      }
    }
    assert.equal(handlers.size, 0);
  } finally { Reflect.deleteProperty(globalThis, '__TEMPORAL_ACTIVATOR__'); }
});

void test('ApprovedReasoningStartRejectsStaleTriggerAndGeneration', async t => {
  const ref = { goal: 'a'.repeat(64), lineage: '50acd9c5-395e-46d0-b82d-f729ca9356eb' };
  const trigger = { sequence: 3, token: 'b'.repeat(64) };
  const turn = { trigger, generation: 4, incidentId: '7cedc769-ada3-4dbf-b669-405c456a2667' };
  const state = { ...ref, reasoningQueue: 'reasoning', cursor: trigger, phase: 'executing' as const, wait: null,
    admission: false, fence: false, pending: null, wake: 3, pausedFrom: null, reasoning: true, approvedReasoning: true,
    reasoningTrigger: trigger, recovery: { kind: 'Active' as const, generation: 4, parkGeneration: 0, turn } };
  const check: (snapshot: Snapshot, goal: typeof ref, phase: 'approved_reasoning', proof: typeof turn) => boolean = allowsWorkflowDispatch;
  assert.equal(check(state, ref, 'approved_reasoning', turn), true);
  await t.test('ordinary execution cannot consume a reasoning proof', () => {
    assert.equal(allowsWorkflowDispatch(state, ref, 'executing', turn), false);
  });
  await t.test('stale trigger', () => {
    assert.equal(check(state, ref, 'approved_reasoning', { ...turn, trigger: { ...trigger, sequence: 2 } }), false);
  });
  await t.test('projected trigger differs from retained turn', () => {
    assert.equal(check({ ...state, reasoningTrigger: { ...trigger, sequence: 5 } }, ref, 'approved_reasoning', turn), false);
  });
  await t.test('stale generation', () => {
    assert.equal(check(state, ref, 'approved_reasoning', { ...turn, generation: 3 }), false);
  });
});

void test('#377 stop after Owner approval retains the first pending ordered admission', () => {
  const event: Event = { version: 1, eventId: 'transition', commandId: 'transition', correlationId: 'transition',
    path: { scope: gogo, goalId: planPath.goalId }, kind: 'goal_phase', sequence: 1, scopeEpoch: epoch,
    occurredAt: '2026-12-06T00:00:00Z', reference: evidence };
  const apply = (state: Snapshot, record: Parameters<typeof project>[1]) => reduce(state, project(event, record).control);
  const planned = apply(initial, { kind: 'plan' });
  const approved = apply(planned, { kind: 'approve', approvalId: 'owner-approval' });
  const paused = apply(approved, { kind: 'stop' });
  assert.equal(paused.phase, 'paused');
  assert.equal(paused.admission, false);
  const resumed = apply(paused, { kind: 'resume', evidence });
  assert.equal(resumed.phase, 'awaiting_approval');
  assert.equal(resumed.admission, true, 'pending ordered admission lost after valid Owner resume');
  const admitted = apply(resumed, { kind: 'admitted', approvalId: 'owner-approval' });
  assert.equal(admitted.phase, 'executing');
  assert.equal(admitted.admission, false);
});
