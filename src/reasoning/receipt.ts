export { CliReceipt } from '../contracts/cli.ts';
import { z } from 'zod';
import { CliReceipt, launchFailure, projectCliDiagnostic } from '../contracts/cli.ts';
import { canonicalDigest } from '../contracts/digests.ts';
import { id } from '../contracts/scope.ts';
import { UsageLedgerRecordSchema, normalizeCliUsage } from '../contracts/usage.ts';
import type { RawUsage, UsageInvocation, UsageSettlement, UsageUnit } from '../contracts/usage.ts';
import { PRE_TURN_AUTH_EXIT } from '../launcher/pins.ts';
import { CLI_ROUTES, modelIdentity } from './routes.ts';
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
type VerifiedLaunch = { code: number; model: string; stderr: string; preTurnRefusal?: 'auth' };
const claudeResult = z.object({ type: z.literal('result'), result: z.string().optional(), is_error: z.boolean(),
  session_id: id, modelUsage: z.record(id, z.object({})).optional(),
  duration_ms: counter, total_cost_usd: z.number().nonnegative().optional(),
  usage: z.object({ input_tokens: counter, output_tokens: counter, cache_read_input_tokens: counter,
    cache_creation_input_tokens: counter, reasoning_tokens: counter }),
});
export const lost: CliReceipt = { servedSource: null, raw: { source: 'unavailable', reason: 'lost_response' }, served: null, providerRequestId: null };

type CliModel = { provider: 'claude' | 'codex'; model: string; family: string };

function codex(route: CliModel, output: string, invocation: string, launch?: VerifiedLaunch) {
  const events = output.trim().split('\n').map(line => {
    try { return json(line); }
    catch { return null; }
  });
  const turns = events.flatMap(event => {
    const result = codexTurn.safeParse(event);
    return result.success ? [result.data] : [];
  });
  const turn = turns.length === 1 ? turns[0] : undefined;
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

export function readCli(role: Role, output: string, invocation: string, launch?: VerifiedLaunch,
  route: CliModel = CLI_ROUTES[role]): { receipt: CliReceipt; proposal: unknown; advisoryProposal?: unknown } {
  let response;
  try { response = route.provider === 'codex' ? codex(route, output, invocation, launch) : claude(output); }
  catch { response = { receipt: lost, reply: undefined }; }
  const receipt = { ...response.receipt };
  const code = launch?.code ?? null;
  const stderr = launch?.stderr ?? '';
  if ((code !== null && code !== 0) || response.error !== undefined) {
    const errorText = response.error || stderr;
    const reason = launchFailure(code, errorText);
    receipt.failure = launchFailure(code, stderr, reason.class);
    if (launch?.preTurnRefusal === 'auth' && code === PRE_TURN_AUTH_EXIT && output === '') {
      receipt.preTurnRefusal = 'auth';
      receipt.failure = launchFailure(code, stderr, 'auth');
      receipt.raw = { source: 'unavailable', reason: 'not_reported' };
    }
  } else if ((receipt.servedSource === 'attested_requested' && role === 'synthesis')
      || ['model rerouted', 'model unavailable'].includes(projectCliDiagnostic(stderr) ?? '')
      || (launch && launch.model !== route.model) || (!receipt.served || canonicalDigest(receipt.served) !== canonicalDigest(modelIdentity(route)))) {
    receipt.failure = launchFailure(code, stderr, 'identity_unverified');
  }
  if (code === 0 && response.error === undefined && response.reply !== undefined) receipt.completedTurn = true;
  if (!receipt.failure && response.reply !== undefined) {
    try {
      const proposal = json(response.reply);
      return receipt.servedSource === 'attested_requested' ? { receipt, proposal: undefined, advisoryProposal: proposal }
        : { receipt, proposal };
    } catch { /* Keep usage when the proposal fails graph validation. */ }
  }
  return { receipt, proposal: undefined };
}

export function hasTerminalReceipt(receipt: CliReceipt): boolean {
  if (receipt.raw.source !== 'unavailable') return !receipt.failure || (receipt.completedTurn === true && receipt.failure.exitCode === 0);
  return receipt.raw.reason === 'not_reported' && receipt.preTurnRefusal === 'auth'
    && receipt.failure?.class === 'auth' && receipt.failure.exitCode === PRE_TURN_AUTH_EXIT;
}

// `billingPeriod`: the period of the authenticated billing evidence when the caller has it (I6d slice 2 F-05: a replay
// across a month boundary settles identically); otherwise the month of `recordedAt`.
export function settlement(invocation: UsageInvocation, receipt: CliReceipt = lost, ok = false, billedUsd?: number,
  recordedAt = new Date().toISOString(), billingPeriod = recordedAt.slice(0, 7)): UsageSettlement {
  const raw: RawUsage = receipt.raw;
  const unknown = { status: 'unknown', reason: raw.source === 'unavailable' ? raw.reason : 'not_reported' } as const;
  const unit = (value?: number): UsageUnit => value === undefined ? unknown : { status: 'reported', value };
  const openRouterChat = raw.source === 'provider' && raw.sourceVersion === 'openrouter-chat-v1';
  const units = raw.source === 'provider' ? {
    inputTokens: unit(raw.usage.input_tokens), outputTokens: unit(raw.usage.output_tokens),
    cacheReadTokens: unit(raw.usage.cache_read_input_tokens), cacheWriteTokens: unit(raw.usage.cache_creation_input_tokens),
    reasoningTokens: unit(raw.usage.reasoning_tokens), cliMilliseconds: unknown,
    inputAccounting: openRouterChat ? 'includes_cache' : 'unknown',
    outputAccounting: openRouterChat ? 'includes_reasoning' : 'unknown',
  } : raw.source === 'unavailable' ? {
    inputTokens: unknown, outputTokens: unknown, cacheReadTokens: unknown, cacheWriteTokens: unknown,
    reasoningTokens: unknown, cliMilliseconds: unknown, inputAccounting: 'unknown', outputAccounting: 'unknown',
  } : normalizeCliUsage([raw]);
  const cost = raw.source === 'unavailable' ? { kind: 'unknown', reason: raw.reason }
    : raw.source === 'provider' ? billedUsd === undefined ? { kind: 'unknown', reason: 'not_reported' } : {
      kind: 'provider_billed', amount: billedUsd.toFixed(12).replace(/\.?0+$/, '') || '0', currency: 'USD',
      sourceId: raw.eventId, sourceVersion: raw.sourceVersion, billingPeriod,
    }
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
