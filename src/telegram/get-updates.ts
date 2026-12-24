import { z } from 'zod';

const update = z.looseObject({ update_id: z.int().nonnegative().max(Number.MAX_SAFE_INTEGER - 1) });
const reply = z.discriminatedUnion('ok', [
  z.object({ ok: z.literal(true), result: z.array(update) }),
  z.object({ ok: z.literal(false), error_code: z.int(), description: z.string() }),
]);

export type TelegramBotTransport = (request: {
  method: 'getUpdates'; body: { offset: number; timeout: number; allowed_updates: ['message', 'callback_query'] };
} | {
  method: 'sendMessage'; body: { chat_id: string; message_thread_id: number; text: string };
}) => Promise<{ status: number; body: unknown }>;

// An out-of-range or missing retry_after leaves a plain rejection; it never fails the poll.
const rateLimit = z.object({ parameters: z.object({ retry_after: z.int().positive() }) });

// Telegram answered 429 with the number of seconds to wait before the next request.
export class TelegramRateLimited extends Error {
  constructor(readonly retryAfter: number) { super('telegram_poll_rate_limited'); }
}

export async function getUpdates(transport: TelegramBotTransport, offset: number) {
  const response = await transport({ method: 'getUpdates', body: { offset, timeout: 30, allowed_updates: ['message', 'callback_query'] } });
  if (response.status === 409) return { state: 'conflict' } as const;
  if (response.status >= 500) throw new Error('telegram_poll_response_unresolved');
  const body = reply.parse(response.body);
  if (!body.ok) {
    if (body.error_code === 409 || /webhook/i.test(body.description)) return { state: 'conflict' } as const;
    const retryAfter = body.error_code === 429 ? rateLimit.safeParse(response.body).data?.parameters.retry_after : undefined;
    return { state: 'rejected', ...(retryAfter !== undefined && { retryAfter }) } as const;
  }
  if (response.status !== 200) throw new Error('telegram_poll_response_unresolved');
  return { state: 'success', updates: body.result } as const;
}

export async function sendTopicReply(transport: TelegramBotTransport, chatId: string, topicId: string, text: string) {
  const response = await transport({ method: 'sendMessage', body: { chat_id: chatId, message_thread_id: Number(topicId), text } });
  if (response.status !== 200 || !z.object({ ok: z.literal(true), result: z.object({ message_id: z.int() }) }).safeParse(response.body).success) {
    throw new Error('telegram_reply_unconfirmed');
  }
}
