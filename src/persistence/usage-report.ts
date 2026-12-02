import { z } from 'zod';
import type { TenantContext } from '../contracts/identity.ts';
import { deny } from '../contracts/scope.ts';
import type { Scope, TaskPath } from '../contracts/scope.ts';
import { UsageCostSchema, UsageInvocationSchema, UsageLedgerRecordSchema, UsageUnitsSchema, usageSubtotal } from '../contracts/usage.ts';
import type { UsageInvocation, UsageSettlement, UsageUnit, UsageUnits } from '../contracts/usage.ts';
import { scopeKey } from './postgres.ts';
import type { ConnectionBroker, Sql } from './postgres.ts';

const request = { purpose: 'metering', action: 'read' } as const;
const pending = { status: 'unknown', reason: 'pending_reconciliation' } as const;
const pendingCost = { kind: 'unknown', reason: 'pending_reconciliation' } as const;
const financeMeasurements = z.array(z.strictObject({
  units: UsageUnitsSchema.nullable(),
  cost: UsageCostSchema.nullable(),
}));

function mapCounters<T>(counters: ReturnType<typeof reportCounters>, map: (counter: UsageUnit) => T) {
  return {
    inputTokens: map(counters.inputTokens), outputTokens: map(counters.outputTokens),
    cacheReadTokens: map(counters.cacheReadTokens), cacheWriteTokens: map(counters.cacheWriteTokens),
    reasoningTokens: map(counters.reasoningTokens), cliMilliseconds: map(counters.cliMilliseconds),
    totalInputTokens: map(counters.totalInputTokens), totalOutputTokens: map(counters.totalOutputTokens),
  };
}

function combined(parent: UsageUnit, accounting: 'included' | 'excluded' | 'unknown', ...breakdown: UsageUnit[]): UsageUnit {
  if (parent.status === 'unknown') return parent;
  if (accounting === 'unknown') return { status: 'unknown', reason: 'unavailable' };
  if (accounting === 'included') return parent;
  let value = parent.value;
  for (const component of breakdown) {
    if (component.status === 'unknown') return component;
    value += component.value;
  }
  return { status: 'reported', value };
}

function reportCounters(units: UsageUnits | undefined) {
  const { inputTokens, outputTokens, cacheReadTokens, cacheWriteTokens, reasoningTokens, cliMilliseconds,
    inputAccounting, outputAccounting } = units ?? {
    inputTokens: pending, outputTokens: pending, cacheReadTokens: pending, cacheWriteTokens: pending,
    reasoningTokens: pending, cliMilliseconds: pending, inputAccounting: 'unknown', outputAccounting: 'unknown',
  };
  return {
    inputTokens, outputTokens, cacheReadTokens, cacheWriteTokens, reasoningTokens, cliMilliseconds,
    totalInputTokens: combined(inputTokens, inputAccounting === 'includes_cache' ? 'included'
      : inputAccounting === 'excludes_cache' ? 'excluded' : 'unknown', cacheReadTokens, cacheWriteTokens),
    totalOutputTokens: combined(outputTokens, outputAccounting === 'includes_reasoning' ? 'included'
      : outputAccounting === 'excludes_reasoning' ? 'excluded' : 'unknown', reasoningTokens),
  };
}

function detail(invocation: UsageInvocation, settlement: UsageSettlement | null, taskLink: TaskPath | null) {
  const { invocationId, correlationId, work, issueId, agentRole, phase } = invocation;
  const task = work.kind === 'execution'
    ? { scope: work.run.scope, goalId: work.run.goalId, planId: work.run.planId, taskId: work.run.taskId }
    : taskLink;
  const goalId = task?.goalId ?? (work.kind === 'planning' ? work.goalId : null);
  return {
    invocationId, correlationId, work, issueId, agentRole, phase, task, goalId,
    served: settlement?.served ?? null,
    inputAccounting: settlement?.units.inputAccounting ?? 'unknown',
    outputAccounting: settlement?.units.outputAccounting ?? 'unknown',
    counters: reportCounters(settlement?.units),
  } as const;
}

type UsageDetail = ReturnType<typeof detail>;

function summarizeCounters(rows: readonly Pick<UsageDetail, 'counters'>[]) {
  const subtotal = (key: keyof UsageDetail['counters']) => usageSubtotal(rows.map(row => row.counters[key]));
  return {
    inputTokens: subtotal('inputTokens'), outputTokens: subtotal('outputTokens'),
    cacheReadTokens: subtotal('cacheReadTokens'), cacheWriteTokens: subtotal('cacheWriteTokens'),
    reasoningTokens: subtotal('reasoningTokens'), cliMilliseconds: subtotal('cliMilliseconds'),
    totalInputTokens: subtotal('totalInputTokens'), totalOutputTokens: subtotal('totalOutputTokens'),
  };
}

export function summarizeUsage(rows: readonly UsageDetail[]) {
  return {
    invocationIds: rows.map(row => row.invocationId),
    counters: summarizeCounters(rows),
  };
}

function group<Row extends UsageDetail, Key, Subtotal>(rows: Row[], groupKey: (row: Row) => Key,
  summarize: (rows: Row[]) => Subtotal) {
  const groups = new Map<string, { key: Key; rows: Row[] }>();
  for (const row of rows) {
    const key = groupKey(row);
    const identity = JSON.stringify(key);
    const existing = groups.get(identity);
    if (existing) existing.rows.push(row);
    else groups.set(identity, { key, rows: [row] });
  }
  return Array.from(groups.values(), ({ key, rows }) => ({ key, ...summarize(rows) }));
}

async function loadUsageReportDetails<Row>(sql: Sql, scope: Scope, action: 'read' | 'export' | null,
  project: (row: UsageDetail, settlement: UsageSettlement | null) => Row) {
  const { rows } = await sql.query(`SELECT access.allowed, r.body AS invocation, s.body AS settlement, t.body AS task_link
      FROM (SELECT v2.owned($1, 'finance') AND ($2::text IS NULL OR v2.owned($1, $2)) AS allowed) access
      LEFT JOIN v2.usage_reservations r ON access.allowed AND r.scope_id = $1
      LEFT JOIN v2.usage_ledger s ON s.scope_id = r.scope_id AND s.invocation_id = r.invocation_id
        AND s.account_id = r.account_id AND s.kind = 'settlement'
      LEFT JOIN v2.usage_ledger t ON t.scope_id = r.scope_id AND t.invocation_id = r.invocation_id
        AND t.account_id = r.account_id AND t.kind = 'task_link'
      ORDER BY r.invocation_id`, [scopeKey(scope), action]);
  if (rows[0]?.allowed !== true) return deny('usage_report_finance_required');
  return rows.flatMap(row => {
    if (row.invocation === null) return [];
    const invocation = UsageInvocationSchema.parse(row.invocation);
    const record = row.settlement === null ? null : UsageLedgerRecordSchema.parse(row.settlement);
    const settlement = record?.kind === 'settlement' ? record : null;
    const link = row.task_link === null ? null : UsageLedgerRecordSchema.parse(row.task_link);
    return [project(detail(invocation, settlement, link?.kind === 'task_link' ? link.task : null), settlement)];
  });
}

export async function loadFinanceReportDetails(sql: Sql, scope: Scope, action: 'read' | 'export') {
  const { rows } = await sql.query(
    "SELECT v2.owned($1, 'finance') AND v2.owned($1, $2) AS allowed", [scopeKey(scope), action]);
  if (rows[0]?.allowed !== true) return deny('usage_report_finance_required');
  // Recheck the same privileges in the ledger query's snapshot.
  return loadUsageReportDetails(sql, scope, action, (row, settlement) => ({
    ...row, cost: settlement?.cost ?? pendingCost,
  }));
}

export async function loadCompanyFinanceTotals(sql: Sql) {
  const { rows } = await sql.query('SELECT allowed, measurements FROM v2.company_finance_totals()');
  if (rows[0]?.allowed !== true) return deny('usage_report_finance_required');
  const measurements = financeMeasurements.parse(rows[0].measurements);
  return {
    invocationCount: measurements.length,
    invocationIds: [],
    counters: summarizeCounters(measurements.map(({ units }) => ({
      counters: reportCounters(units ?? undefined),
    }))),
    costs: measurements.map(({ cost }) => cost ?? pendingCost),
  };
}

export function formatUsageReport<Row extends UsageDetail, Subtotal>(scope: Scope, details: Row[],
  summarize: (rows: Row[]) => Subtotal) {
  return {
    scope,
    rows: details.map(row => ({
      ...row,
      counters: mapCounters(row.counters, counter => counter.status === 'reported'
        ? { value: counter.value, reason: null }
        : { value: null, reason: counter.reason }),
    })),
    totals: summarize(details),
    byTask: group(details, row => row.task, summarize),
    byIssue: group(details, row => row.issueId, summarize),
    byGoal: group(details, row => row.goalId, summarize),
    byAgentRole: group(details, row => row.agentRole, summarize),
    byProvider: group(details, row => row.served?.provider ?? null, summarize),
    byModel: group(details, row => row.served && { provider: row.served.provider, model: row.served.model }, summarize),
    byPhase: group(details, row => row.phase, summarize),
  };
}

export async function readUsageReport(broker: ConnectionBroker, context: TenantContext) {
  const details = await broker.run(context, request, sql =>
    loadUsageReportDetails(sql, context.principal.scope, null, row => row));
  const { scope } = context.principal;
  return formatUsageReport(scope, details, summarizeUsage);
}
