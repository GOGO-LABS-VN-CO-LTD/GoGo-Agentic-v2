import { z } from 'zod';
import { CliReceipt, launchFailure } from '../contracts/cli.ts';
import { id } from '../contracts/scope.ts';
import { openRouterFamily } from '../planning/benchmark-corpus.ts';
import { reasoningApiReserveMicros } from '../persistence/benchmark.ts';
import { lost } from './receipt.ts';
import { MAX_OUTPUT_BYTES, MAX_PROMPT_BYTES, ROUTES } from './routes.ts';

export const openRouterEndpoint = 'https://openrouter.ai/api/v1/chat/completions';
const maxTokens = 4_096;
const maxPrice = { prompt: 5, completion: 30, request: 0, image: 0 };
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

export function openRouterTurn(key: string, fetcher: typeof fetch = fetch): ApiTurn {
  if (!key.trim()) throw new Error('openrouter_key_required');
  return async (role, prompt, signal) => {
    if (Buffer.byteLength(prompt) > MAX_PROMPT_BYTES) throw new Error('context_prompt_too_large');
    signal.throwIfAborted();
    const route = ROUTES[role];
    const response = await fetcher(openRouterEndpoint, {
      method: 'POST', redirect: 'error', signal,
      headers: { Authorization: 'Bearer ' + key, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        model: route.model, max_tokens: maxTokens, temperature: 0, stream: false,
        provider: { only: ['openai'], allow_fallbacks: false, require_parameters: true, max_price: maxPrice },
        response_format: { type: 'json_object' },
        messages: [{ role: 'user', content: prompt }],
      }),
    });
    if (!response.ok) {
      await response.body?.cancel();
      return { receipt: { ...lost, failure: launchFailure(null) }, proposal: undefined };
    }
    const reader = response.body?.getReader();
    const chunks: Uint8Array[] = [];
    let bytes = 0;
    if (reader) {
      try {
        for (;;) {
          const chunk = await reader.read();
          if (chunk.done) break;
          bytes += chunk.value.byteLength;
          if (bytes > MAX_OUTPUT_BYTES) {
            await reader.cancel();
            return { receipt: lost, proposal: undefined };
          }
          chunks.push(chunk.value);
        }
      } finally { reader.releaseLock(); }
    }
    let body: unknown;
    try { body = JSON.parse(Buffer.concat(chunks).toString('utf8')); }
    catch { return { receipt: lost, proposal: undefined }; }
    // Invalid identity must not discard otherwise usable usage metadata.
    const envelope = z.object({ id: z.unknown(), model: z.unknown(), usage: z.unknown(), choices: z.unknown() }).safeParse(body);
    if (!envelope.success) return { receipt: lost, proposal: undefined };
    const result = {
      id: id.safeParse(envelope.data.id).data,
      model: id.safeParse(envelope.data.model).data,
      usage: openRouterReply.shape.usage.safeParse(envelope.data.usage).data,
      choices: openRouterReply.shape.choices.safeParse(envelope.data.choices).data,
    };
    if (!result.id) return { receipt: { ...lost, failure: launchFailure(null, '', 'identity_unverified') }, proposal: undefined };
    const billedUsd = providerCost.safeParse(envelope.data.usage).data?.cost;
    const overReserve = billedUsd !== undefined && billedUsd * 1_000_000 > reasoningApiReserveMicros;
    const served = result.id && result.model === route.model && openRouterFamily(result.model) === route.family
      ? { provider: route.provider, model: route.model, family: route.family } : null;
    const receipt: CliReceipt = { ...providerReceipt(result, served), completedTurn: true };
    if (!served || overReserve) {
      receipt.failure = launchFailure(0, '', served ? 'cli_error' : 'identity_unverified');
      return { receipt, proposal: undefined, billedUsd, overReserve };
    }
    const choice = openRouterChoice.safeParse(result.choices?.length === 1 ? result.choices[0] : undefined);
    let proposal: unknown;
    try { if (choice.success) proposal = JSON.parse(choice.data.message.content); }
    catch { /* The caller retains the provider receipt when output is invalid. */ }
    return { receipt, proposal, billedUsd };
  };
}
