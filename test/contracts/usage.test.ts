import assert from 'node:assert/strict';
import test from 'node:test';
import {
  normalizeCliUsage, requireUsageRun, settlementDisposition, UsageInvocationSchema, UsageLedgerRecordSchema,
  usageSubtotal, UsageUnitSchema,
} from '../../src/contracts/usage.ts';
import type { UsageInvocation, UsageLedgerRecord, UsageSettlement } from '../../src/contracts/usage.ts';
import { gogo, model, now, productB, run, seeded, start, taskPath } from './fixtures.ts';

const invocation: UsageInvocation = {
  version: 1, invocationId: 'invocation-1', scope: gogo, costCenterId: 'cost-gogo', brainId: null,
  work: { kind: 'execution', run, deliveryAttemptId: 'delivery-attempt-1', fixRoundId: 'fix-round-1' },
  issueId: '170', agentRole: 'builder', phase: 'execute', traceId: 'trace-1', correlationId: 'correlation-1',
  requested: model, route: 'codex_cli', billingAccountId: 'separate-account-1', reservedAt: start,
};
const reservation: UsageLedgerRecord = { version: 1, invocation, recordId: 'reservation-1', recordedAt: start, kind: 'reservation' };

await test('U1 seeded invocation and ledger round trips preserve reported CLI zero and unknown', () => {
  const next = seeded(196);
  for (let i = 0; i < 64; i++) {
    const input = i % 2 ? next() % 10000 : 0;
    const raw = [{ source: 'codex_turn_completed', eventId: 'codex-turn-1', usage: { input_tokens: input, cached_input_tokens: 0 } }];
    const units = normalizeCliUsage(raw);
    assert.deepEqual(units.inputTokens, { status: 'reported', value: input });
    assert.deepEqual(units.cacheReadTokens, { status: 'reported', value: 0 });
    assert.deepEqual(units.outputTokens, { status: 'unknown', reason: 'not_reported' });
    const row = { version: 1, invocation, recordId: 'record-' + i, recordedAt: now, kind: 'settlement',
      outcome: 'succeeded', served: model, providerRequestId: null, raw, units, cost: { kind: 'cli_without_bill' } };
    assert.deepEqual(UsageLedgerRecordSchema.parse(JSON.parse(JSON.stringify(row))), row);
    assert.equal(UsageLedgerRecordSchema.safeParse({ ...row, version: 7 }).success, false);
    assert.equal(UsageLedgerRecordSchema.safeParse({ ...row, units: { ...units, outputTokens: { status: 'reported', value: 0 } } }).success, false);
    assert.equal(UsageLedgerRecordSchema.safeParse({ ...row, raw: [...raw, ...raw] }).success, false);
    assert.equal(UsageLedgerRecordSchema.safeParse({ ...row, raw: [{ ...raw[0], prompt: 'private' }] }).success, false);
  }
  assert.deepEqual(UsageInvocationSchema.parse(JSON.parse(JSON.stringify(invocation))), invocation);
  assert.equal(UsageInvocationSchema.safeParse({ ...invocation, scope: productB }).success, false);
  assert.throws(() => requireUsageRun(invocation, { ...run, executionRunId: 'different-run' }), /wrong_usage_run/);
  requireUsageRun(invocation, run);
  assert.throws(() => UsageUnitSchema.parse({ status: 'unknown', reason: 'unavailable', value: 0 }));
  assert.deepEqual(usageSubtotal([{ status: 'unknown', reason: 'unavailable' }]), { knownSubtotal: null, reportedCount: 0, missingCount: 1 });
  assert.deepEqual(usageSubtotal([{ status: 'unknown', reason: 'unavailable' }, { status: 'reported', value: 0 }]),
    { knownSubtotal: 0, reportedCount: 1, missingCount: 1 });
  const multiple = normalizeCliUsage([
    { source: 'codex_turn_completed', eventId: 'turn-1', usage: { input_tokens: 5, output_tokens: 4, reasoning_tokens: 1 } },
    { source: 'codex_turn_completed', eventId: 'turn-2', usage: { input_tokens: 8, output_tokens: 3 } },
  ]);
  assert.deepEqual(multiple.inputTokens, { status: 'reported', value: 13 });
  assert.deepEqual(multiple.outputTokens, { status: 'reported', value: 7 });
  assert.equal(multiple.reasoningTokens.status, 'unknown');
  assert.equal(multiple.outputAccounting, 'includes_reasoning');
});

await test('F-09 provider units require receipt evidence and preserve explicit zero', () => {
  const unknown = { status: 'unknown', reason: 'not_reported' } as const;
  const zero = { status: 'reported', value: 0 } as const;
  const row: UsageSettlement = {
    version: 1, invocation: { ...invocation, route: 'api' }, recordId: 'api-settlement', recordedAt: now,
    kind: 'settlement', outcome: 'succeeded', served: model, providerRequestId: 'api-request',
    raw: [{ source: 'provider', eventId: 'receipt', sourceVersion: 'v1', usage: { input_tokens: 7, output_tokens: 0 } }],
    units: { inputTokens: { status: 'reported', value: 7 }, outputTokens: zero, cacheReadTokens: unknown,
      cacheWriteTokens: unknown, reasoningTokens: unknown, cliMilliseconds: unknown,
      inputAccounting: 'unknown', outputAccounting: 'unknown' },
    cost: { kind: 'unknown', reason: 'not_reported' },
  };
  assert.deepEqual(UsageLedgerRecordSchema.parse(row), row);
  for (const field of ['cacheReadTokens', 'cacheWriteTokens', 'reasoningTokens', 'cliMilliseconds'] as const) {
    assert.throws(() => UsageLedgerRecordSchema.parse({ ...row, units: { ...row.units, [field]: zero } }), /incorrect_provider_usage/);
  }
  assert.throws(() => UsageLedgerRecordSchema.parse({ ...row, units: { ...row.units, inputTokens: zero } }), /incorrect_provider_usage/);
  assert.throws(() => UsageLedgerRecordSchema.parse({ ...row, units: { ...row.units, outputTokens: unknown } }), /incorrect_provider_usage/);
  const duplicateMeasurement = { ...row, raw: [...row.raw,
    { source: 'provider', eventId: 'other-receipt', sourceVersion: 'v1', usage: { input_tokens: 7 } }] };
  assert.deepEqual(UsageLedgerRecordSchema.parse(duplicateMeasurement), duplicateMeasurement);
  const conflicting = { ...row, raw: [...row.raw,
    { source: 'provider', eventId: 'other-receipt', sourceVersion: 'v1', usage: { input_tokens: 8 } }] };
  assert.throws(() => UsageLedgerRecordSchema.parse(conflicting), /incorrect_provider_usage/);
});

await test('U2 reservation gates settlement; duplicate and conflicting finals never add another charge', () => {
  const raw = [{ source: 'codex_turn_completed', eventId: 'codex-turn-1', usage: { input_tokens: 0 } }] as const;
  const settled: UsageSettlement = { version: 1, invocation, recordId: 'settled-1', recordedAt: now, kind: 'settlement',
    outcome: 'failed', served: model, providerRequestId: 'provider-request-1', raw: [...raw],
    units: normalizeCliUsage(raw), cost: { kind: 'cli_without_bill' } };
  assert.equal(settlementDisposition(settled, reservation, []), 'new');
  assert.equal(settlementDisposition(settled, reservation, [settled]), 'duplicate');
  assert.equal(settlementDisposition({ ...settled, recordId: 'settled-2' }, reservation, [settled]), 'conflict');
  const retry = { ...invocation, invocationId: 'invocation-2' };
  const retryRow = { ...settled, invocation: retry, recordId: 'settled-2' };
  assert.equal(settlementDisposition(retryRow, { ...reservation, invocation: retry }, [settled]), 'conflict');
  assert.equal(settlementDisposition({ ...retryRow, providerRequestId: 'provider-request-2' },
    { ...reservation, invocation: retry }, [settled]), 'new');
  assert.throws(() => settlementDisposition(retryRow, reservation, []), /settlement_without_reservation/);
  const missing = { status: 'unknown', reason: 'lost_response' };
  const lost = { ...settled, providerRequestId: null, served: null, outcome: 'lost_response',
    raw: [{ source: 'unavailable', reason: 'lost_response' }], cost: { kind: 'unknown', reason: 'lost_response' },
    units: { inputTokens: missing, outputTokens: missing, cacheReadTokens: missing, cacheWriteTokens: missing,
      reasoningTokens: missing, cliMilliseconds: missing, inputAccounting: 'unknown', outputAccounting: 'unknown' } };
  assert.equal(settlementDisposition(lost, reservation, []), 'new');
  assert.equal(settlementDisposition(lost, reservation, [lost]), 'duplicate');
});

await test('U3 Claude final estimate and pre-task links preserve source records', () => {
  const raw = [{ source: 'claude_result', eventId: 'result-1',
    usage: { input_tokens: 0, cache_read_input_tokens: 7, cache_creation_input_tokens: 2, output_tokens: 3 },
    total_cost_usd: '0.000123', duration_ms: 0 }];
  const units = normalizeCliUsage(raw);
  const claude = { ...invocation, route: 'claude_cli', phase: 'plan',
    work: { kind: 'planning', planningWorkId: 'planning-1', goalId: run.goalId } };
  const row = { version: 1, kind: 'settlement', recordId: 'claude-settlement', invocation: claude,
    recordedAt: now, outcome: 'succeeded', served: model, providerRequestId: null, raw, units,
    cost: { kind: 'estimated', amount: '0.000123', currency: 'USD', sourceId: 'result-1',
      sourceVersion: 'claude-cli-v1', billingPeriod: '2026-01', tariffVersion: 'tariff-1' } };
  assert.deepEqual(UsageLedgerRecordSchema.parse(row), row);
  assert.equal(units.inputAccounting, 'excludes_cache');
  assert.deepEqual(units.cliMilliseconds, { status: 'reported', value: 0 });
  assert.equal(UsageLedgerRecordSchema.safeParse({ ...row, cost: { ...row.cost, kind: 'provider_billed' } }).success, false);
  assert.equal(UsageLedgerRecordSchema.safeParse({ ...row, cost: { ...row.cost, amount: '0' } }).success, false);
  const link = { version: 1, kind: 'task_link', recordId: 'planning-link', recordedAt: now, invocation: claude, task: taskPath };
  assert.deepEqual(UsageLedgerRecordSchema.parse(link), link);
  assert.equal(UsageLedgerRecordSchema.safeParse({ ...link, task: { ...taskPath, goalId: 'other-goal' } }).success, false);
});
