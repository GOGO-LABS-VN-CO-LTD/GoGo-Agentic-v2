import assert from 'node:assert/strict';
import type { TestContext } from 'node:test';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import type { Product, Subject } from '../../src/contracts/scope.ts';
import { normalizeCliUsage } from '../../src/contracts/usage.ts';
import type { RawUsage, UsageInvocation, UsageLedgerRecord, UsageSettlement, UsageUnits } from '../../src/contracts/usage.ts';
import { scopeKey, scopeParts } from '../../src/persistence/postgres.ts';
import type { ConnectionBroker, ConnectionPool, DenialAuthority } from '../../src/persistence/postgres.ts';
import { appendUsage } from '../../src/persistence/usage.ts';
import { readUsageReport } from '../../src/persistence/usage-report.ts';
import { critic, gogo, hash, model, organization, run, session, start, taskPath, workspace } from '../contracts/fixtures.ts';
import { provision, resolveFixtureIdentity, seedFixtureIdentity } from './pg-fixture.ts';

const access = { purpose: 'metering', action: 'read' } as const;
const local = { ...gogo, productId: 'usage-report-a' };
const foreign = { ...gogo, productId: 'usage-report-b' };
const unknown = { status: 'unknown', reason: 'not_reported' } as const;

function reservation(scope: Product, phase: UsageInvocation['phase'],
  work: UsageInvocation['work'], agentRole: string, route: UsageInvocation['route'] = 'codex_cli') {
  const invocationId = `usage-${phase}`;
  const invocation: UsageInvocation = {
    version: 1, invocationId, scope, costCenterId: scope.productId, brainId: null, work,
    issueId: '30', agentRole, phase, traceId: `trace-${phase}`, correlationId: `correlation-${phase}`,
    requested: route === 'claude_cli' ? critic : model, route, billingAccountId: scope.productId, reservedAt: start,
  };
  return { version: 1, kind: 'reservation', invocation, recordId: `reserve-${phase}`, recordedAt: start } as const;
}

function settled(record: ReturnType<typeof reservation>, raw: RawUsage, units?: UsageUnits): UsageSettlement {
  const { invocation } = record;
  return {
    ...record, kind: 'settlement', recordId: `settle-${invocation.phase}`, outcome: 'succeeded', providerRequestId: null,
    served: invocation.requested, raw: [raw], units: units ?? normalizeCliUsage([raw]), cost: { kind: 'cli_without_bill' },
  };
}

function codexUsage(eventId: string, usage: Extract<RawUsage, { source: 'codex_turn_completed' }>['usage']): RawUsage {
  return { source: 'codex_turn_completed', eventId, usage };
}

function coverage(knownSubtotal: number | null, reportedCount: number, missingCount: number) {
  return { knownSubtotal, reportedCount, missingCount };
}

export async function usageReportCases(t: TestContext, admin: ConnectionPool, broker: ConnectionBroker, journal: DenialAuthority) {
  await provision(admin, async sql => {
    for (const scope of [organization, workspace, local, foreign]) {
      await sql.query(`INSERT INTO v2.scopes (root_kind,root_id,workspace,product)
        VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`, scopeParts(scope));
    }
  });

  async function identity(scope: Product, label: string, privileges: string[]) {
    const subject = { actorId: label, principalId: label } satisfies Subject;
    const input = session(subject, scope, 'service');
    const fixture = createTrustedAdapter(() => input)(null);
    await provision(admin, async sql => {
      await sql.query(`INSERT INTO v2.memberships (scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
        VALUES ($1,$2,$2,$3,$4,$5,$6)`, [scopeKey(scope), label, input.selectedPrincipal.role,
        input.scopeEpoch, [access.purpose], privileges]);
      await seedFixtureIdentity(sql, fixture);
    });
    return resolveFixtureIdentity(admin, fixture, journal);
  }

  const reader = await identity(local, 'usage-report-finance-a', ['command', 'finance']);
  const other = await identity(foreign, 'usage-report-finance-b', ['command', 'finance']);
  const dispatcher = await identity(local, 'usage-report-dispatch', ['dispatch']);

  for (const context of [reader, other]) {
    const { scope, subject } = context.principal;
    const goal = { scope, goalId: run.goalId };
    const plan = { ...goal, planId: run.planId };
    const keys = [scopeKey(scope), run.goalId, run.planId, run.taskId];
    await broker.run(context, access, async sql => {
      assert.equal((await sql.query('SELECT current_user AS role')).rows[0]?.role, 'v2_app');
      await sql.query('INSERT INTO v2.goals VALUES ($1,$2,$3,$4,$5)', [
        ...keys.slice(0, 2), subject.principalId, subject.actorId, { path: goal, owner: subject },
      ]);
      await sql.query(`INSERT INTO v2.plan_versions (scope_id,goal_id,plan_id,revision,digest,body)
        VALUES ($1,$2,$3,1,$4,$5)`, [...keys.slice(0, 3), hash, { path: plan, revision: 1 }]);
      await sql.query('INSERT INTO v2.plan_tasks VALUES ($1,$2,$3,$4)', keys);
      for (const executionRunId of [run.executionRunId, 'run-retry']) {
        await sql.query('INSERT INTO v2.executions VALUES ($1,$2,$3,$4,$5,$6)',
          [...keys, executionRunId, { path: { ...run, scope, executionRunId } }]);
      }
    });
  }

  const execution = { kind: 'execution', run: { ...run, scope: local }, deliveryAttemptId: 'attempt-first', fixRoundId: null } as const;
  const first = reservation(local, 'execute', execution, 'builder');
  const firstSettlement = settled(first, codexUsage('first-turn',
    { input_tokens: 100, cached_input_tokens: 40, output_tokens: 20, reasoning_output_tokens: 5 }));
  const retry = reservation(local, 'retry', { ...execution, run: { ...execution.run, executionRunId: 'run-retry' },
    deliveryAttemptId: 'attempt-retry' }, 'builder');
  const retrySettlement = settled(retry, codexUsage('retry-turn', { input_tokens: 7, output_tokens: 3 }));
  async function append(context: typeof reader, records: UsageLedgerRecord[]) {
    await broker.run(context, access, async sql => {
      for (const record of records) await appendUsage(sql, record);
    });
  }
  await append(reader, [first, firstSettlement]);
  await append(reader, [firstSettlement, retry, retrySettlement]);

  await t.test('#30 Codex replay and retry reconcile to two invocation rows', async () => {
    const report = await readUsageReport(broker, reader);
    assert.deepEqual(report.rows.map(({ invocationId, correlationId, work }) => ({ invocationId, correlationId, work })),
      [first, retry].map(({ invocation: { invocationId, correlationId, work } }) => ({ invocationId, correlationId, work })));
    assert.deepEqual(report.totals.counters.totalInputTokens, coverage(107, 2, 0));
    assert.deepEqual(report.totals.counters.totalOutputTokens, coverage(23, 2, 0));
    assert.deepEqual(report.rows[0]?.counters.cacheReadTokens, { value: 40, reason: null });
    assert.deepEqual(report.rows[0]?.counters.reasoningTokens, { value: 5, reason: null });
  });

  const planning = { kind: 'planning', planningWorkId: 'planning-work-1', goalId: null } as const;
  const task = { ...taskPath, scope: local };
  const intent = reservation(local, 'intent', { ...planning, planningWorkId: 'intent-work-1' }, 'planner');
  const alternateModel = { ...model, model: 'sol-fixture' };
  const secondIssue = { ...intent, invocation: { ...intent.invocation, issueId: '31', requested: alternateModel } };
  const secondIssueSettlement = settled(secondIssue, codexUsage('intent-turn', { input_tokens: 13, output_tokens: 11 }));
  const plan = reservation(local, 'plan', planning, 'planner', 'claude_cli');
  const planSettlement = settled(plan, { source: 'claude_result', eventId: 'plan-result',
    usage: { input_tokens: 10, cache_read_input_tokens: 3, cache_creation_input_tokens: 2, output_tokens: 4, reasoning_tokens: 2 } });
  const critique = reservation(local, 'critique', { ...planning, planningWorkId: 'critique-work-1' }, 'critic', 'claude_cli');
  const lost = { status: 'unknown', reason: 'lost_response' } as const;
  const critiqueSettlement: UsageSettlement = {
    ...settled(critique, { source: 'unavailable', reason: 'lost_response' }, {
      inputTokens: lost, outputTokens: lost, cacheReadTokens: lost, cacheWriteTokens: lost, reasoningTokens: lost,
      cliMilliseconds: lost, inputAccounting: 'unknown', outputAccounting: 'unknown',
    }),
    served: null, outcome: 'lost_response',
  };
  const replan = reservation(local, 'replan', { ...planning, goalId: task.goalId, planningWorkId: 'replan-work-1' }, 'planner');
  const fix = reservation(local, 'fix', execution, 'builder');
  const fixSettlement = settled(fix, codexUsage('fix-turn', { input_tokens: 0 }));
  const review = reservation(local, 'review', execution, 'reviewer', 'api');
  const reviewSettlement: UsageSettlement = {
    ...settled(review, { source: 'provider', eventId: 'review-receipt', sourceVersion: 'v1',
      usage: { input_tokens: 12, output_tokens: 6, reasoning_tokens: 2 } }, {
      inputTokens: { status: 'reported', value: 12 }, outputTokens: { status: 'reported', value: 6 },
      reasoningTokens: { status: 'reported', value: 2 }, cacheReadTokens: unknown, cacheWriteTokens: unknown,
      cliMilliseconds: unknown, inputAccounting: 'unknown', outputAccounting: 'excludes_reasoning',
    }),
    served: critic, servedSource: 'provider_reported', cost: { kind: 'unknown', reason: 'not_reported' },
  };
  await append(reader, [secondIssue, secondIssueSettlement,
    plan, planSettlement, { ...plan, kind: 'task_link', recordId: 'plan-task-link', task },
    critique, critiqueSettlement, replan, fix, fixSettlement, review, reviewSettlement]);

  const foreignFirst = reservation(foreign, 'execute', { ...execution, run: { ...run, scope: foreign } }, 'builder');
  await append(other, [foreignFirst, settled(foreignFirst, codexUsage('foreign-turn', { output_tokens: 200 }))]);
  const report = await readUsageReport(broker, reader);

  await t.test('#30 planning links, missing counters, zero and accounting preserve coverage', () => {
    const row = (phase: UsageInvocation['phase']) => report.rows.find(row => row.phase === phase) ?? assert.fail(phase);
    assert.deepEqual(row('plan').work, planning);
    assert.deepEqual(row('plan').task, task);
    assert.equal(row('plan').goalId, task.goalId);
    assert.deepEqual(row('replan').counters.inputTokens, { value: null, reason: 'pending_reconciliation' });
    assert.deepEqual(row('critique').counters.inputTokens, { value: null, reason: 'lost_response' });
    assert.deepEqual(row('fix').counters.outputTokens, { value: null, reason: 'not_reported' });
    assert.deepEqual(row('fix').counters.inputTokens, { value: 0, reason: null });
    assert.deepEqual(report.totals.counters.inputTokens, coverage(142, 6, 2));
    assert.deepEqual(report.totals.counters.outputTokens, coverage(44, 5, 3));
    assert.deepEqual(report.totals.counters.cliMilliseconds, coverage(null, 0, 8));
    assert.deepEqual(row('plan').counters.totalInputTokens, { value: 15, reason: null });
    assert.equal(row('review').counters.totalOutputTokens.value, 8);
    assert.equal(row('plan').outputAccounting, 'unknown');
    assert.equal(row('review').inputAccounting, 'unknown');
    assert.equal(row('plan').counters.totalOutputTokens.value, null, 'unknown output accounting');
    assert.equal(row('review').counters.totalInputTokens.value, null, 'unknown input accounting');
    assert.deepEqual(report.totals.counters.totalInputTokens, coverage(135, 5, 3));
    assert.deepEqual(report.totals.counters.totalOutputTokens, coverage(42, 4, 4));
  });

  await t.test('#30 grouped subtotals reconcile to scoped invocation IDs and served models', () => {
    const issue30 = ['critique', 'execute', 'fix', 'plan', 'replan', 'retry', 'review'];
    const all = ['critique', 'execute', 'fix', 'intent', 'plan', 'replan', 'retry', 'review'];
    const ids = (phases: string[]) => phases.map(phase => `usage-${phase}`);
    const group = <Key>(key: Key, phases: string[], known: number | null, reported: number) =>
      ({ key, invocationIds: ids(phases), input: coverage(known, reported, phases.length - reported) });
    const inputs = <Key>(entries: { key: Key; invocationIds: string[]; counters: typeof report.totals.counters }[]) =>
      entries.map(({ key, invocationIds, counters }) => ({ key, invocationIds, input: counters.inputTokens }));
    assert.deepEqual(report.totals.invocationIds, ids(all));
    assert.deepEqual(report.rows.map(row => row.invocationId), ids(all));
    assert.deepEqual(inputs(report.byTask), [
      group(null, ['critique', 'intent', 'replan'], 13, 1), group(task, ['execute', 'fix', 'plan', 'retry', 'review'], 129, 5),
    ]);
    assert.deepEqual(inputs(report.byIssue), [group('30', issue30, 129, 5), group('31', ['intent'], 13, 1)]);
    assert.deepEqual(inputs(report.byGoal), [group(null, ['critique', 'intent'], 13, 1), group(task.goalId, issue30.slice(1), 129, 5)]);
    assert.deepEqual(inputs(report.byAgentRole), [
      group('critic', ['critique'], null, 0), group('builder', ['execute', 'fix', 'retry'], 107, 3),
      group('planner', ['intent', 'plan', 'replan'], 23, 2), group('reviewer', ['review'], 12, 1),
    ]);
    assert.deepEqual(inputs(report.byPhase), [
      group('critique', ['critique'], null, 0), group('execute', ['execute'], 100, 1), group('fix', ['fix'], 0, 1),
      group('intent', ['intent'], 13, 1), group('plan', ['plan'], 10, 1), group('replan', ['replan'], null, 0), group('retry', ['retry'], 7, 1),
      group('review', ['review'], 12, 1),
    ]);
    assert.equal(report.rows.find(row => row.phase === 'critique')?.served, null, 'missing served identity');
    assert.deepEqual(inputs(report.byProvider), [
      group(null, ['critique', 'replan'], null, 0), group('codex', ['execute', 'fix', 'intent', 'retry'], 120, 4),
      group('claude', ['plan', 'review'], 22, 2),
    ]);
    assert.deepEqual(inputs(report.byModel), [
      group(null, ['critique', 'replan'], null, 0),
      group({ provider: model.provider, model: model.model }, ['execute', 'fix', 'retry'], 107, 3),
      group({ provider: alternateModel.provider, model: alternateModel.model }, ['intent'], 13, 1),
      group({ provider: critic.provider, model: critic.model }, ['plan', 'review'], 22, 2),
    ]);
  });

  await t.test('#30 colliding business IDs stay isolated and dispatch alone cannot read finance report', async () => {
    const otherReport = await readUsageReport(broker, other);
    assert.deepEqual(otherReport.totals.invocationIds, [first.invocation.invocationId]);
    assert.deepEqual(otherReport.rows[0]?.task, { ...task, scope: foreign });
    assert.deepEqual(otherReport.totals.counters.inputTokens, coverage(null, 0, 1));
    assert.deepEqual(otherReport.totals.counters.outputTokens, coverage(200, 1, 0));
    assert.deepEqual(report.totals.counters.inputTokens, coverage(142, 6, 2));
    assert.deepEqual(report.totals.counters.outputTokens, coverage(44, 5, 3));
    const visibleToDispatcher = await broker.run(dispatcher, access, async sql =>
      (await sql.query('SELECT count(*)::int AS count FROM v2.usage_reservations')).rows[0]?.count);
    assert.equal(visibleToDispatcher, 8);
    await assert.rejects(readUsageReport(broker, dispatcher), /usage_report_finance_required/);
  });
}
