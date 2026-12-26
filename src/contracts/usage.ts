import { z } from 'zod';
import { ServedSource, LaunchFailure } from './cli-diagnostics.ts';
import { canonicalDigest } from './digests.ts';
import {
  deny, digest, id, ModelIdentitySchema, revision, RunPathSchema, sameRun, sameScope, ScopeSchema, TaskPathSchema,
  timestamp, version,
} from './scope.ts';

const phase = z.enum(['intent', 'plan', 'critique', 'execute', 'replan', 'retry', 'fix', 'review',
  'ingest', 'embed', 'rerank', 'evaluate']);
const unit = z.int().nonnegative();
const decimal = z.string().regex(/^(0|[1-9][0-9]*)(\.[0-9]+)?$/).max(48);
const UnknownReasonSchema = z.enum(['unavailable', 'not_reported', 'lost_response', 'pending_reconciliation']);
export const UsageUnitSchema = z.discriminatedUnion('status', [
  z.strictObject({ status: z.literal('unknown'), reason: UnknownReasonSchema }),
  z.strictObject({ status: z.literal('reported'), value: unit }),
]);
export type UsageUnit = z.infer<typeof UsageUnitSchema>;
const reported = (value: number | undefined): UsageUnit => value === undefined
  ? { status: 'unknown', reason: 'not_reported' }
  : { status: 'reported', value };

export const UsageUnitsSchema = z.strictObject({
  inputTokens: UsageUnitSchema, outputTokens: UsageUnitSchema, cacheReadTokens: UsageUnitSchema,
  cacheWriteTokens: UsageUnitSchema, reasoningTokens: UsageUnitSchema, cliMilliseconds: UsageUnitSchema,
  inputAccounting: z.enum(['includes_cache', 'excludes_cache', 'unknown']),
  outputAccounting: z.enum(['includes_reasoning', 'excludes_reasoning', 'unknown']),
});
export type UsageUnits = z.infer<typeof UsageUnitsSchema>;

const counters = {
  input_tokens: unit.optional(), output_tokens: unit.optional(), reasoning_tokens: unit.optional(),
};
export const CodexTurnUsageSchema = z.strictObject({ source: z.literal('codex_turn_completed'), eventId: id, usage: z.strictObject({
  ...counters, cached_input_tokens: unit.optional(), cache_write_input_tokens: unit.optional(), reasoning_output_tokens: unit.optional(),
}) });
export const UnavailableUsageSchema = z.strictObject({ source: z.literal('unavailable'), reason: UnknownReasonSchema });
export const RawUsageSchema = z.discriminatedUnion('source', [
  z.strictObject({ source: z.literal('claude_result'), eventId: id, usage: z.strictObject({
    ...counters, cache_read_input_tokens: unit.optional(), cache_creation_input_tokens: unit.optional(),
  }), total_cost_usd: decimal.optional(), duration_ms: unit.optional() }),
  CodexTurnUsageSchema,
  z.strictObject({ source: z.literal('provider'), eventId: id, sourceVersion: id, usage: z.strictObject({
    ...counters, cache_read_input_tokens: unit.optional(), cache_creation_input_tokens: unit.optional(),
  }) }),
  UnavailableUsageSchema,
]);
export type RawUsage = z.infer<typeof RawUsageSchema>;

const money = { amount: decimal, currency: z.literal('USD'), sourceId: id, sourceVersion: id, billingPeriod: id };
export const UsageCostSchema = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('provider_billed'), ...money }),
  z.strictObject({ kind: z.literal('estimated'), ...money, tariffVersion: id }),
  z.strictObject({ kind: z.literal('subscription_allocated'), ...money, allocationId: id }),
  z.strictObject({ kind: z.literal('cli_without_bill') }),
  z.strictObject({ kind: z.literal('unknown'), reason: UnknownReasonSchema }),
]);
export type UsageCost = z.infer<typeof UsageCostSchema>;

export const UsageInvocationSchema = z.strictObject({
  version, invocationId: id, scope: ScopeSchema, costCenterId: id, brainId: id.nullable(),
  work: z.discriminatedUnion('kind', [
    z.strictObject({ kind: z.literal('planning'), planningWorkId: id, goalId: id.nullable() }),
    z.strictObject({ kind: z.literal('execution'), run: RunPathSchema, deliveryAttemptId: id.nullable(), fixRoundId: id.nullable() }),
    z.strictObject({ kind: z.literal('brain'), brainWorkId: id }),
  ]),
  issueId: id.nullable(), agentRole: id, phase, traceId: id, correlationId: id,
  requested: ModelIdentitySchema, route: z.enum(['api', 'claude_cli', 'codex_cli', 'local']),
  billingAccountId: id, reservedAt: timestamp,
}).refine(invocation => invocation.work.kind === 'execution' ? sameScope(invocation.work.run.scope, invocation.scope)
  : invocation.work.kind !== 'brain' || invocation.brainId !== null, 'wrong_usage_parent');
export type UsageInvocation = z.infer<typeof UsageInvocationSchema>;

const ledgerBase = { version, invocation: UsageInvocationSchema, recordId: id, recordedAt: timestamp };
export const UsageLedgerRecordSchema = z.discriminatedUnion('kind', [
  z.strictObject({ ...ledgerBase, kind: z.literal('reservation') }),
  z.strictObject({ ...ledgerBase, kind: z.literal('settlement'),
    outcome: z.enum(['succeeded', 'failed', 'lost_response']), served: ModelIdentitySchema.nullable(),
    servedSource: ServedSource.nullable().optional(), failure: LaunchFailure.optional(),
    providerRequestId: id.nullable(), raw: z.array(RawUsageSchema).min(1).max(128),
    units: UsageUnitsSchema, cost: UsageCostSchema,
  }),
  z.strictObject({ ...ledgerBase, kind: z.literal('task_link'), task: TaskPathSchema }),
  z.strictObject({ ...ledgerBase, kind: z.literal('adjustment'), adjustsRecordId: id, reconciliationId: id,
    sourceId: id, sourceVersion: id, billingPeriod: id, direction: z.enum(['debit', 'credit']),
    amount: decimal, currency: z.literal('USD'), revision, billedAmount: decimal.optional(), evidenceDigest: digest.optional() }),
]).superRefine((row, ctx) => {
  function invalid(message: string): void { ctx.addIssue({ code: 'custom', message }); }
  if (Date.parse(row.recordedAt) < Date.parse(row.invocation.reservedAt)) invalid('record_before_reservation');
  if (row.kind === 'task_link' && (row.invocation.work.kind !== 'planning'
      || !sameScope(row.task.scope, row.invocation.scope)
      || (row.invocation.work.goalId !== null && row.task.goalId !== row.invocation.work.goalId))) invalid('wrong_task_link');
  if (row.kind !== 'settlement') return;
  if (row.servedSource !== undefined && Boolean(row.servedSource) !== Boolean(row.served)) invalid('missing_served_identity');
  if (row.servedSource === 'attested_requested' && (row.invocation.route !== 'codex_cli'
      || canonicalDigest(row.served) !== canonicalDigest(row.invocation.requested))) invalid('invalid_attested_route');
  if (row.servedSource === 'provider_reported' && row.invocation.route === 'codex_cli') invalid('codex_model_not_reported');
  const eventIds = row.raw.flatMap(raw => 'eventId' in raw ? [raw.eventId] : []);
  if (new Set(eventIds).size !== eventIds.length) invalid('duplicate_usage_event');
  const route = row.invocation.route;
  if (row.raw.some(raw => raw.source !== 'unavailable'
    && raw.source !== (route === 'claude_cli' ? 'claude_result' : route === 'codex_cli' ? 'codex_turn_completed' : 'provider'))) {
    invalid('wrong_usage_route');
  }
  if (row.raw.some(raw => raw.source === 'unavailable')
    && (row.raw.length !== 1 || Object.values(row.units).some(value => typeof value === 'object' && value.status !== 'unknown'))) {
    invalid('unknown_usage_has_reported_units');
  }
  if ((route === 'claude_cli' || route === 'codex_cli') && row.cost.kind === 'provider_billed') invalid('cli_billing_requires_reconciliation');
  if (route === 'claude_cli' || route === 'codex_cli') {
    if (row.raw.every(raw => raw.source !== 'unavailable')) {
      const units = normalizedCliUnits(row.raw);
      if (!units || canonicalDigest(units) !== canonicalDigest(row.units)) invalid('incorrect_cli_usage');
    }
  }
  const providerReceipts = row.raw.filter(raw => raw.source === 'provider');
  if (providerReceipts.length && !matchesProviderUnits(providerReceipts, row.units)) invalid('incorrect_provider_usage');
  const claude = row.raw[0];
  if (claude?.source === 'claude_result' && claude.total_cost_usd !== undefined
      && (row.cost.kind !== 'estimated' || row.cost.amount !== claude.total_cost_usd || row.cost.sourceId !== claude.eventId)) {
    invalid('claude_cost_is_sourced_estimate');
  }
});
export type UsageLedgerRecord = z.infer<typeof UsageLedgerRecordSchema>;
export type UsageSettlement = Extract<UsageLedgerRecord, { kind: 'settlement' }>;

function matchesProviderUnits(receipts: Extract<RawUsage, { source: 'provider' }>[], units: UsageUnits): boolean {
  const counters = [
    ['input_tokens', units.inputTokens], ['output_tokens', units.outputTokens],
    ['cache_read_input_tokens', units.cacheReadTokens], ['cache_creation_input_tokens', units.cacheWriteTokens],
    ['reasoning_tokens', units.reasoningTokens],
  ] as const;
  return units.cliMilliseconds.status === 'unknown' && counters.every(([field, normalized]) => {
    const values = receipts.map(receipt => receipt.usage[field]).filter(value => value !== undefined);
    return values.length === 0 ? normalized.status === 'unknown'
      : normalized.status === 'reported' && values.every(value => value === normalized.value);
  });
}

// Receipts keep exact source fields and accounting semantics. Subsets stay separate.
export function normalizeCliUsage(input: unknown): UsageUnits {
  const events = z.array(RawUsageSchema).min(1).max(128).parse(input);
  return normalizedCliUnits(events) ?? deny('invalid_cli_usage');
}

function normalizedCliUnits(events: RawUsage[]): UsageUnits | null {
  const first = events[0];
  if (first?.source === 'claude_result' && events.length === 1) {
    return {
      inputTokens: reported(first.usage.input_tokens), outputTokens: reported(first.usage.output_tokens),
      cacheReadTokens: reported(first.usage.cache_read_input_tokens), cacheWriteTokens: reported(first.usage.cache_creation_input_tokens),
      reasoningTokens: reported(first.usage.reasoning_tokens), cliMilliseconds: reported(first.duration_ms),
      inputAccounting: 'excludes_cache', outputAccounting: 'unknown',
    };
  }
  if (!events.every(event => event.source === 'codex_turn_completed')
      || new Set(events.map(event => event.eventId)).size !== events.length) return null;
  const counters = events.map(({ usage }) => ({
    ...usage, reasoning_tokens: usage.reasoning_output_tokens ?? usage.reasoning_tokens,
  }));
  function sum(category: keyof (typeof counters)[number]): UsageUnit {
    const values = counters.map(value => value[category]);
    const total = values.reduce<number | undefined>((total, value) =>
      total === undefined || value === undefined ? undefined : total + value, 0);
    return reported(total);
  }
  const normalized = UsageUnitsSchema.safeParse({
    inputTokens: sum('input_tokens'), outputTokens: sum('output_tokens'), cacheReadTokens: sum('cached_input_tokens'),
    cacheWriteTokens: sum('cache_write_input_tokens'),
    reasoningTokens: sum('reasoning_tokens'), cliMilliseconds: reported(undefined),
    inputAccounting: 'includes_cache', outputAccounting: 'includes_reasoning',
  });
  return normalized.success ? normalized.data : null;
}

export function settlementDisposition(
  input: unknown, reservationInput: unknown, previousInput: unknown,
): 'new' | 'duplicate' | 'conflict' {
  const row = UsageLedgerRecordSchema.parse(input);
  const reservation = UsageLedgerRecordSchema.parse(reservationInput);
  const previous = z.array(UsageLedgerRecordSchema).parse(previousInput);
  if (row.kind !== 'settlement' || reservation.kind !== 'reservation'
      || canonicalDigest(row.invocation) !== canonicalDigest(reservation.invocation)) return deny('settlement_without_reservation');
  for (const settled of previous) {
    if (settled.kind !== 'settlement') continue;
    const sameInvocation = settled.invocation.invocationId === row.invocation.invocationId;
    const sameRequest = row.providerRequestId !== null && row.providerRequestId === settled.providerRequestId
      && row.invocation.billingAccountId === settled.invocation.billingAccountId;
    if (sameInvocation || sameRequest || settled.recordId === row.recordId) {
      return sameInvocation && canonicalDigest(settled) === canonicalDigest(row) ? 'duplicate' : 'conflict';
    }
  }
  return 'new';
}

export function requireUsageRun(usage: UsageInvocation, run: z.infer<typeof RunPathSchema>): void {
  if (usage.work.kind !== 'execution' || !sameRun(usage.work.run, run)) deny('wrong_usage_run');
}

export function usageSubtotal(input: unknown): { knownSubtotal: number | null; reportedCount: number; missingCount: number } {
  const units = z.array(UsageUnitSchema).parse(input);
  let total = 0;
  let reportedCount = 0;
  for (const measurement of units) {
    if (measurement.status === 'reported') {
      total = unit.parse(total + measurement.value);
      reportedCount++;
    }
  }
  return { knownSubtotal: reportedCount ? total : null, reportedCount, missingCount: units.length - reportedCount };
}
