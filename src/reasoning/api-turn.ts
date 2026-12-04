import { z } from 'zod';
import { CliReceipt, launchFailure, type LaunchFailure } from '../contracts/cli.ts';
import { id } from '../contracts/scope.ts';
import { openRouterFamily } from '../planning/benchmark-corpus.ts';
import { openRouterRequestBody } from './openrouter-request.ts';
import { lost } from './receipt.ts';
import { MAX_OUTPUT_BYTES, MAX_PROMPT_BYTES, OPENROUTER_MAX_COMPLETION_TOKENS, reasoningApiReserveMicros, ROUTES } from './routes.ts';

export const openRouterEndpoint = 'https://openrouter.ai/api/v1/chat/completions';
const counter = z.int().nonnegative().optional();
const providerCost = z.object({ cost: z.number().nonnegative().optional() });
export const openRouterReply = z.object({
  id: id.optional(), model: id.optional(), choices: z.array(z.unknown()).nullish(),
  usage: providerCost.extend({ prompt_tokens: counter, completion_tokens: counter,
    prompt_tokens_details: z.object({ cached_tokens: counter, cache_write_tokens: counter }).nullish(),
    completion_tokens_details: z.object({ reasoning_tokens: counter }).nullish(),
  }).nullish(),
});
export const openRouterChoice = z.object({ message: z.object({ content: z.string().max(16_384) }) });
type Reply = z.infer<typeof openRouterReply>;

export function providerReceipt(result: Reply, served: CliReceipt['served']): CliReceipt {
  if (!result.id) return lost;
  const usage = result.usage;
  return CliReceipt.parse({
    raw: { source: 'provider', eventId: result.id, sourceVersion: 'openrouter-chat-v1', usage: {
      ...(usage?.prompt_tokens === undefined ? {} : { input_tokens: usage?.prompt_tokens }), ...(usage?.completion_tokens === undefined ? {} : { output_tokens: usage?.completion_tokens }),
      ...(usage?.prompt_tokens_details?.cached_tokens === undefined ? {} : { cache_read_input_tokens: usage?.prompt_tokens_details?.cached_tokens }),
      ...(usage?.prompt_tokens_details?.cache_write_tokens === undefined ? {} : { cache_creation_input_tokens: usage?.prompt_tokens_details?.cache_write_tokens }),
      ...(usage?.completion_tokens_details?.reasoning_tokens === undefined ? {} : { reasoning_tokens: usage?.completion_tokens_details?.reasoning_tokens }),
    } },
    served, servedSource: served ? 'provider_reported' : null, providerRequestId: result.id,
  });
}

type ApiRole = 'investigator' | 'synthesis';
export type ApiTurn = (role: ApiRole, prompt: string, signal: AbortSignal) => Promise<{
  receipt: CliReceipt; proposal: unknown; billedUsd?: number | undefined; overReserve?: boolean;
}>;

type FailureStage = NonNullable<LaunchFailure['openRouter']>['stage'];

function apiFailure(stage: FailureStage, httpStatus: number | null, exitCode: 0 | null = null): LaunchFailure {
  const kind = stage === 'identity' || stage === 'model_mismatch' ? 'identity_unverified' : 'cli_error';
  return { ...launchFailure(exitCode, '', kind), openRouter: { httpStatus, stage } };
}

export function openRouterTurn(key: string, fetcher: typeof fetch = fetch, loopback?: URL): ApiTurn {
  const endpoint = loopback?.href ?? openRouterEndpoint;
  if (loopback && (loopback.protocol !== 'http:' || loopback.hostname !== '127.0.0.1'
      || !loopback.port || loopback.pathname !== '/api/v1/chat/completions' || loopback.search || loopback.hash
      || loopback.username || loopback.password)) throw new Error('invalid_openrouter_test_route');
  if (!key.trim()) throw new Error('openrouter_key_required');
  return async (role, prompt, signal) => {
    if (Buffer.byteLength(prompt) > MAX_PROMPT_BYTES) throw new Error('context_prompt_too_large');
    signal.throwIfAborted();
    const route = ROUTES[role];
    let httpStatus: number | null = null;
    const failed = (stage: FailureStage) => ({
      receipt: { ...lost, failure: apiFailure(stage, httpStatus) }, proposal: undefined,
    });
    let response: Response;
    try {
      response = await fetcher(endpoint, {
        method: 'POST', redirect: 'error', signal,
        headers: { Authorization: 'Bearer ' + key, 'Content-Type': 'application/json' },
        body: JSON.stringify(openRouterRequestBody(route, {
          maxTokens: OPENROUTER_MAX_COMPLETION_TOKENS, maxPrice: route.maxPrice, provider: 'openai', includeUsage: true,
          messages: [{ role: 'user', content: prompt }],
        })),
      });
    } catch { return failed('read'); }
    httpStatus = response.status || null;
    if (!response.ok) {
      await response.body?.cancel().catch(() => {});
      return failed('http_status');
    }
    const chunks: Uint8Array[] = [];
    let bytes = 0;
    let reader: ReadableStreamDefaultReader<Uint8Array> | undefined;
    try {
      reader = response.body?.getReader();
      while (reader) {
        const chunk = await reader.read();
        if (chunk.done) break;
        bytes += chunk.value.byteLength;
        if (bytes > MAX_OUTPUT_BYTES) {
          await reader.cancel();
          return failed('read');
        }
        chunks.push(chunk.value);
      }
    } catch { return failed('read'); }
    finally { reader?.releaseLock(); }
    let body: unknown;
    try { body = JSON.parse(Buffer.concat(chunks).toString('utf8')); }
    catch { return failed('parse'); }
    // Invalid identity must not discard otherwise usable usage metadata.
    const envelope = z.object({
      id: z.unknown().optional(), model: z.unknown().optional(),
      usage: z.unknown().optional(), choices: z.unknown().optional(),
    }).safeParse(body);
    if (!envelope.success) return failed('parse');
    const result = {
      id: id.safeParse(envelope.data.id).data,
      model: id.safeParse(envelope.data.model).data,
      usage: openRouterReply.shape.usage.safeParse(envelope.data.usage).data,
      choices: openRouterReply.shape.choices.safeParse(envelope.data.choices).data,
    };
    if (!result.id) return failed('identity');
    const billedUsd = providerCost.safeParse(envelope.data.usage).data?.cost;
    const overReserve = billedUsd !== undefined && billedUsd * 1_000_000 > reasoningApiReserveMicros(route);
    const served = result.id && result.model === route.model && openRouterFamily(result.model) === route.family
      ? { provider: route.provider, model: route.model, family: route.family } : null;
    const receipt: CliReceipt = { ...providerReceipt(result, served), completedTurn: true };
    if (!served || overReserve) {
      receipt.failure = apiFailure(served ? 'over_reserve' : 'model_mismatch', httpStatus, 0);
      return { receipt, proposal: undefined, billedUsd, overReserve };
    }
    const choice = openRouterChoice.safeParse(result.choices?.length === 1 ? result.choices[0] : undefined);
    if (choice.success) {
      try {
        const proposal: unknown = JSON.parse(choice.data.message.content);
        return { receipt, proposal, billedUsd };
      } catch { /* Keep the provider receipt and bill when output is invalid. */ }
    }
    receipt.failure = apiFailure('parse', httpStatus, 0);
    return { receipt, proposal: undefined, billedUsd };
  };
}

export function openRouterLoopbackTurn(key: string, endpoint: URL): ApiTurn {
  return openRouterTurn(key, undefined, endpoint);
}
