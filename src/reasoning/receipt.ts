import { z } from 'zod';
import { LaunchFailure, ServedSource, launchFailure, projectCliDiagnostic } from '../contracts/cli.ts';
import { canonicalDigest } from '../contracts/digests.ts';
import { id, ModelIdentitySchema } from '../contracts/scope.ts';
import { RawUsageSchema, UsageLedgerRecordSchema, normalizeCliUsage } from '../contracts/usage.ts';
import type { RawUsage, UsageInvocation, UsageSettlement } from '../contracts/usage.ts';
import { ROUTES } from './routes.ts';
import type { Role } from './routes.ts';

const json = (line: string): unknown => JSON.parse(line);
const counter = z.int().nonnegative().optional();
const codexUsage = z.strictObject({ input_tokens: z.int().nonnegative(), cached_input_tokens: z.int().nonnegative(),
  cache_write_input_tokens: z.int().nonnegative(), output_tokens: z.int().nonnegative(), reasoning_output_tokens: z.int().nonnegative() });
const codexTurn = z.object({ type: z.literal('turn.completed'), usage: codexUsage.partial().strip() });
const codexFailure = z.object({ type: z.literal('turn.failed'), error: z.object({ message: z.string() }) });
const codexMessage = z.strictObject({ type: z.literal('item.completed'),
  item: z.strictObject({ id, type: z.literal('agent_message'), text: z.string() }) });
const completedStream = z.tuple([
  z.strictObject({ type: z.literal('thread.started'), thread_id: z.uuid() }),
  z.strictObject({ type: z.literal('turn.started') }), codexMessage, codexTurn.extend({ usage: codexUsage }).strict(),
]);
type VerifiedLaunch = { code: number; model: string; stderr: string };
const claudeResult = z.object({ type: z.literal('result'), result: z.string().optional(), is_error: z.boolean(),
  session_id: id, modelUsage: z.record(id, z.object({})).optional(),
  duration_ms: counter, total_cost_usd: z.number().nonnegative().optional(),
  usage: z.object({ input_tokens: counter, output_tokens: counter, cache_read_input_tokens: counter,
    cache_creation_input_tokens: counter, reasoning_tokens: counter }),
});
export const CliReceipt = z.strictObject({
  servedSource: ServedSource.nullable().optional(), failure: LaunchFailure.optional(),
  raw: RawUsageSchema, served: ModelIdentitySchema.nullable(), providerRequestId: id.nullable(),
});
export type CliReceipt = z.infer<typeof CliReceipt>;
export const lost: CliReceipt = { servedSource: null, raw: { source: 'unavailable', reason: 'lost_response' }, served: null, providerRequestId: null };

function codex(role: Role, output: string, invocation: string, launch?: VerifiedLaunch) {
  const events = output.trim().split('\n').map(line => {
    try { return json(line); }
    catch { return null; }
  });
  const turns = events.flatMap(event => {
    const result = codexTurn.safeParse(event);
    return result.success ? [result.data] : [];
  });
  const turn = turns.length === 1 ? turns[0] : undefined;
  const route = ROUTES[role];
  if (!turn) {
    const failed = codexFailure.safeParse(events.at(-1));
    return { receipt: lost, reply: undefined, error: failed.data?.error.message };
  }
  const stream = completedStream.safeParse(events);
  const diagnostic = projectCliDiagnostic(launch?.stderr ?? '');
  const attested = launch?.code === 0 && launch.model === route.model && stream.success
    && diagnostic !== 'model rerouted' && diagnostic !== 'model unavailable';
  return {
    receipt: CliReceipt.parse({
      raw: { source: 'codex_turn_completed', eventId: invocation, usage: turn.usage },
      served: attested ? { provider: route.provider, family: route.family, model: launch.model } : null,
      servedSource: attested ? 'attested_requested' : null, providerRequestId: null,
    }),
    reply: stream.success ? stream.data[2].item.text : undefined,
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
      served: models.length === 1 ? { provider: 'claude', family: 'claude', model: models[0] } : null,
      servedSource: models.length === 1 ? 'provider_reported' : null, providerRequestId: null,
    }),
    reply: result.is_error ? undefined : result.result, error: result.is_error ? result.result ?? '' : undefined,
  };
}

export function readCli(role: Role, output: string, invocation: string, launch?: VerifiedLaunch): { receipt: CliReceipt; proposal: unknown } {
  const route = ROUTES[role];
  let response;
  try { response = route.provider === 'codex' ? codex(role, output, invocation, launch) : claude(output); }
  catch { response = { receipt: lost, reply: undefined }; }
  const receipt = { ...response.receipt };
  const code = launch?.code ?? null;
  const stderr = launch?.stderr ?? '';
  if ((code !== null && code !== 0) || response.error !== undefined) {
    const errorText = response.error || stderr;
    const reason = launchFailure(code, errorText);
    receipt.failure = launchFailure(code, stderr, reason.class);
    const refused = reason.class === 'auth' || projectCliDiagnostic(errorText) === 'model unavailable';
    // A terminal rejection or pre-turn refusal permits another approved invocation.
    // Partial output with a lost terminal event still requires effect readback.
    if (code !== null && code !== 0 && receipt.raw.source === 'unavailable' && refused && (response.error !== undefined || !output.trim())) {
      receipt.raw = { source: 'unavailable', reason: 'not_reported' };
    }
  } else if ((launch && launch.model !== route.model) || receipt.served?.model !== route.model) {
    receipt.failure = launchFailure(code, stderr, 'identity_unverified');
  }
  if (!receipt.failure && response.reply !== undefined) {
    try { return { receipt, proposal: json(response.reply) }; }
    catch { /* Keep usage when the proposal fails graph validation. */ }
  }
  return { receipt, proposal: undefined };
}

export function hasTerminalReceipt(receipt: CliReceipt): boolean {
  return receipt.raw.source !== 'unavailable' || receipt.raw.reason === 'not_reported' && Boolean(receipt.failure?.exitCode);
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
    recordedAt, outcome: !hasTerminalReceipt(receipt) ? 'lost_response' : ok && !receipt.failure ? 'succeeded' : 'failed',
    served: receipt.served, ...(receipt.servedSource !== undefined ? { servedSource: receipt.servedSource } : {}),
    ...(receipt.failure ? { failure: receipt.failure } : {}), providerRequestId: receipt.providerRequestId, units, raw: [raw], cost,
  });
  if (record.kind !== 'settlement') throw new Error('invalid_settlement');
  return record;
}
