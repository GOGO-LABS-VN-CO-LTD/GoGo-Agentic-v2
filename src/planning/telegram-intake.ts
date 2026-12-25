import { z } from 'zod';
import { canonicalDigest } from '../contracts/digests.ts';
import { TelegramAddressSchema } from '../contracts/identity.ts';
import type { TelegramAddress } from '../contracts/identity.ts';
import type { TelegramIntakeRoute } from '../persistence/telegram-intake.ts';

const sender = z.object({ id: z.int().positive(), is_bot: z.boolean() });
const origin = z.object({ callback_query: z.object({ from: sender }).optional(), message: z.object({ from: sender }).optional() });
// Only a direct text message from a person, typed in a forum Topic, can start a request.
const direct = z.object({
  update_id: z.int().nonnegative(),
  callback_query: z.never().optional(), edited_message: z.never().optional(),
  message: z.object({
    message_id: z.int().positive(), date: z.int().positive(), from: sender, chat: z.object({ id: z.int() }),
    message_thread_id: z.int().positive(), is_topic_message: z.literal(true), text: z.string().min(1).max(4096),
    forward_origin: z.never().optional(), forward_from: z.never().optional(), forward_from_chat: z.never().optional(),
    forward_sender_name: z.never().optional(), forward_date: z.never().optional(), sender_chat: z.never().optional(),
    is_automatic_forward: z.never().optional(), via_bot: z.never().optional(), reply_to_story: z.never().optional(),
  }),
});

export type TelegramIntakeCandidate = {
  address: TelegramAddress; messageId: number; objective: string; repository: string; baseRef: string;
  // Telegram's send time: the Goal's createdAt, identical on every redelivery.
  sentAt: string;
  // Stable identity of the original message; A2 keys the request receipt on it.
  messageDigest: string;
};
export type TelegramIntakeClassification = { ignored: 'bot_origin' | 'rejected' } | { candidate: TelegramIntakeCandidate }
  | { unclear: TelegramAddress };

const rejected = { ignored: 'rejected' } as const;

// `/goal-new@Bot [repo:<owner/name>] <objective>` or plain text. A named repository must be the route's.
// A `repo:` prefix without a clear selector is ambiguous: ask again instead of falling back to the route.
function objectiveOf(text: string, botUsername: string, route: TelegramIntakeRoute): { objective: string } | 'unclear' | undefined {
  const trimmed = text.trim();
  let body = trimmed;
  if (trimmed.startsWith('/')) {
    const command = /^\/goal-new@([A-Za-z0-9_]{1,32})(?:\s+([\s\S]*))?$/u.exec(trimmed);
    if (!command || command[1]!.toLowerCase() !== botUsername.toLowerCase()) return undefined;
    body = (command[2] ?? '').trim();
  }
  if (/^repo\s*:/iu.test(body)) {
    const named = /^repo:([A-Za-z0-9_.-]{1,100}\/[A-Za-z0-9_.-]{1,100})(?:\s+([\s\S]*))?$/u.exec(body);
    if (!named) return 'unclear';
    if (named[1] !== route.repository) return undefined;
    body = (named[2] ?? '').trim();
  }
  return body.length > 0 && body.length <= 4000 ? { objective: body } : undefined;
}

export function classifyTelegramIntake(envelope: unknown, route: TelegramIntakeRoute, botUsername: string): TelegramIntakeClassification {
  const from = origin.safeParse(envelope).data;
  if ((from?.callback_query ?? from?.message)?.from.is_bot) return { ignored: 'bot_origin' };
  const parsed = direct.safeParse(envelope);
  if (!parsed.success) return rejected;
  const { message } = parsed.data;
  const address = TelegramAddressSchema.safeParse({ botId: route.botId, chatId: String(message.chat.id),
    topicId: String(message.message_thread_id), userId: String(message.from.id) });
  if (!address.success || address.data.chatId !== route.chatId || address.data.userId !== route.ownerUserId) return rejected;
  const selected = objectiveOf(message.text, botUsername, route);
  if (selected === 'unclear') return { unclear: address.data };
  if (!selected) return rejected;
  const { objective } = selected;
  return { candidate: {
    address: address.data, messageId: message.message_id, objective, repository: route.repository, baseRef: route.baseRef,
    sentAt: new Date(message.date * 1000).toISOString(),
    messageDigest: canonicalDigest({ address: address.data, messageId: message.message_id, text: message.text }),
  } };
}
