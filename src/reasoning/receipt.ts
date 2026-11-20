import { CliReceipt } from '../contracts/cli.ts';
export { CliReceipt } from '../contracts/cli.ts';
import { z } from 'zod';
import { canonicalDigest } from '../contracts/digests.ts';
import { id } from '../contracts/scope.ts';
import { UsageLedgerRecordSchema, normalizeCliUsage } from '../contracts/usage.ts';
import type { RawUsage, UsageInvocation, UsageSettlement } from '../contracts/usage.ts';
import { ROUTES } from './routes.ts';
import type { Role } from './routes.ts';

const json = (line: string): unknown => JSON.parse(line);
const counter = z.int().nonnegative().optional();
const codexTurn = z.object({ type: z.literal('turn.completed'), model: id.optional(), request_id: id.optional(),
  usage: z.object({ input_tokens: counter, cached_input_tokens: counter, output_tokens: counter, reasoning_tokens: counter }) });
const codexMessage = z.object({ type: z.literal('item.completed'),
  item: z.object({ type: z.literal('agent_message'), text: z.string() }) });
const claudeResult = z.object({ type: z.literal('result'), result: z.string().optional(), is_error: z.boolean(),
  session_id: id, request_id: id.optional(), modelUsage: z.record(id, z.unknown()).optional(),
  duration_ms: counter, total_cost_usd: z.number().nonnegative().optional(),
  usage: z.object({ input_tokens: counter, output_tokens: counter, cache_read_input_tokens: counter,
    cache_creation_input_tokens: counter, reasoning_tokens: counter }),
});
const lost: CliReceipt = { raw: { source: 'unavailable', reason: 'lost_response' }, served: null, providerRequestId: null };

function codex(role: Role, output: string, invocation: string) {
  const events = output.trim().split('\n').flatMap(line => {
    try { return [json(line)]; }
    catch { return []; }
  });
  const turns = events.flatMap(event => {
    const result = codexTurn.safeParse(event);
    return result.success ? [result.data] : [];
  });
  const messages = events.flatMap(event => {
    const result = codexMessage.safeParse(event);
    return result.success ? [result.data.item.text] : [];
  });
  const turn = turns.length === 1 ? turns[0] : undefined;
  const route = ROUTES[role];
  if (!turn) return { receipt: lost, reply: undefined };
  return {
    receipt: CliReceipt.parse({
      raw: { source: 'codex_turn_completed', eventId: invocation, usage: turn.usage },
      servedSource: turn.model === route.model ? 'attested_requested' : null,
      served: turn.model ? { provider: route.provider, family: route.family, model: turn.model } : null,
      providerRequestId: turn.request_id ?? null,
    }),
    reply: messages.length === 1 ? messages[0] : undefined,
  };
}

function claude(output: string) {
  const result = claudeResult.parse(json(output));
  const models = Object.keys(result.modelUsage ?? {});
  return {
    receipt: CliReceipt.parse({
      raw: { source: 'claude_result', eventId: result.session_id, usage: result.usage,
        ...(result.total_cost_usd === undefined ? {} : { total_cost_usd: result.total_cost_usd.toFixed(12).replace(/\.?0+$/, '') || '0' }),
        ...(result.duration_ms === undefined ? {} : { duration_ms: result.duration_ms }) },
      servedSource: models.length === 1 ? 'provider_reported' : null,
      served: models.length === 1 ? { provider: 'claude', family: 'claude', model: models[0] } : null,
      providerRequestId: result.request_id ?? null,
    }),
    reply: result.is_error ? undefined : result.result,
  };
}

export function readCli(role: Role, output: string, invocation: string): { receipt: CliReceipt; proposal: unknown } {
  try {
    const response = ROUTES[role].provider === 'codex' ? codex(role, output, invocation) : claude(output);
    if (response.reply !== undefined) {
      try { return { receipt: response.receipt, proposal: json(response.reply) }; }
      catch { /* Keep trusted usage even when the model output is malformed. */ }
    }
    return { receipt: response.receipt, proposal: undefined };
  } catch { return { receipt: lost, proposal: undefined }; }
}

export function settlement(invocation: UsageInvocation, receipt: CliReceipt = lost, ok = false): UsageSettlement {
  const raw: RawUsage = receipt.raw;
  const unknown = { status: 'unknown', reason: raw.source === 'unavailable' ? raw.reason : 'not_reported' } as const;
  const units = raw.source === 'unavailable' ? {
    inputTokens: unknown, outputTokens: unknown, cacheReadTokens: unknown, cacheWriteTokens: unknown,
    reasoningTokens: unknown, cliMilliseconds: unknown, inputAccounting: 'unknown', outputAccounting: 'unknown',
  } : normalizeCliUsage([raw]);
  const recordedAt = new Date().toISOString();
  const cost = raw.source === 'unavailable' ? { kind: 'unknown', reason: raw.reason }
    : raw.source === 'claude_result' && raw.total_cost_usd !== undefined
      ? { kind: 'estimated', amount: raw.total_cost_usd, currency: 'USD', sourceId: raw.eventId,
        sourceVersion: 'claude-cli-result', tariffVersion: 'reported-list-price', billingPeriod: recordedAt.slice(0, 7) }
      : { kind: 'cli_without_bill' };
  const record = UsageLedgerRecordSchema.parse({
    version: 1, kind: 'settlement', invocation, recordId: canonicalDigest({ invocation, kind: 'settlement' }),
    recordedAt, outcome: raw.source === 'unavailable' ? 'lost_response' : ok ? 'succeeded' : 'failed',
    served: receipt.served, ...(receipt.servedSource !== undefined && { servedSource: receipt.servedSource }), providerRequestId: receipt.providerRequestId, units, raw: [raw], cost,
  });
  if (record.kind !== 'settlement') throw new Error('invalid_settlement');
  return record;
}
