import { z } from 'zod';

const update = z.looseObject({ update_id: z.int().nonnegative().max(Number.MAX_SAFE_INTEGER - 1) });
const rejectedReply = z.object({ ok: z.literal(false), error_code: z.int(), description: z.string() });
const reply = z.discriminatedUnion('ok', [
  z.object({ ok: z.literal(true), result: z.array(update) }),
  rejectedReply,
]);

export type TelegramInlineKeyboard = { inline_keyboard: Array<Array<{ text: string; callback_data: string }>> };
export type TelegramReplyMarkup = TelegramInlineKeyboard | { force_reply: true };

export type TelegramBotTransport = (request: {
  method: 'getUpdates'; body: { offset: number; timeout: number; allowed_updates: ['message', 'callback_query'] };
} | {
  method: 'closeForumTopic'; body: { chat_id: string; message_thread_id: number };
} | {
  method: 'sendMessage'; body: { chat_id: string; message_thread_id: number; text: string; reply_markup?: TelegramReplyMarkup };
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

const sentMessage = z.object({ ok: z.literal(true), result: z.object({ message_id: z.int().positive() }) });

// Telegram answered with an explicit client error, so it did not accept the message.
export class TelegramSendRejected extends Error {
  constructor(readonly status: number) { super('telegram_reply_rejected'); }
}

export async function sendTopicMessage(transport: TelegramBotTransport, chatId: string, topicId: string, text: string,
  replyMarkup?: TelegramReplyMarkup) {
  const response = await transport({ method: 'sendMessage', body: {
    chat_id: chatId, message_thread_id: Number(topicId), text, ...(replyMarkup && { reply_markup: replyMarkup }) } });
  if (response.status >= 400 && response.status < 500
      && rejectedReply.safeParse(response.body).data?.error_code === response.status) throw new TelegramSendRejected(response.status);
  const parsed = sentMessage.safeParse(response.body);
  if (response.status !== 200 || !parsed.success) throw new Error('telegram_reply_unconfirmed');
  return parsed.data.result.message_id;
}

export function sendTopicReply(transport: TelegramBotTransport, chatId: string, topicId: string, text: string) {
  return sendTopicMessage(transport, chatId, topicId, text);
}

export async function closeForumTopic(transport: TelegramBotTransport, chatId: string, topicId: string) {
  const response = await transport({ method: 'closeForumTopic', body: { chat_id: chatId, message_thread_id: Number(topicId) } });
  if (response.status === 200 && z.object({ ok: z.literal(true), result: z.literal(true) }).safeParse(response.body).success) {
    return 'closed';
  }
  const error = rejectedReply.safeParse(response.body).data;
  if (error?.error_code === response.status) {
    if (response.status === 403) return 'forbidden';
    if (response.status === 400) {
      if (/^(?:Bad Request: )?(?:TOPIC_NOT_MODIFIED|TOPIC_CLOSED|topic is (?:already )?closed)$/iu.test(error.description)) return 'already_closed';
      if (/CHAT_ADMIN_REQUIRED|not enough rights|administrator rights/iu.test(error.description)) return 'insufficient_rights';
      return 'bad_request';
    }
  }
  return 'unconfirmed';
}
