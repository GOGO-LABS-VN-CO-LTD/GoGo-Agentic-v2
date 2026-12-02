import { z } from 'zod';
import { canonicalDigest } from '../contracts/digests.ts';
import { TelegramAddressSchema } from '../contracts/identity.ts';
import type { TelegramAddress, TenantContext } from '../contracts/identity.ts';
import { deny } from '../contracts/scope.ts';
import type { GoalPath } from '../contracts/scope.ts';
import type { TelegramPollUpdate } from '../persistence/telegram-poll.ts';
import { telegramReviewCallbackData, telegramReviewReplay } from './review-ingress.ts';
import type { OwnerReview } from './review-ingress.ts';

const sender = z.object({ id: z.int().positive(), is_bot: z.boolean() });
const topic = z.object({
  chat: z.object({ id: z.int() }), message_thread_id: z.int().positive(), is_topic_message: z.literal(true),
});
const updateId = z.int().nonnegative();
const updateEnvelope = z.object({ update_id: updateId });
const senderEnvelope = z.object({ from: sender });
const botOrigin = updateEnvelope.extend({
  callback_query: senderEnvelope.optional(),
  message: senderEnvelope.optional(),
});
const update = z.union([
  z.object({ update_id: updateId, callback_query: z.object({
    from: sender, message: topic, data: z.string().min(1).max(64),
  }) }).transform(({ update_id, callback_query }) => ({
    updateId: update_id, from: callback_query.from, message: callback_query.message,
    callbackData: callback_query.data, text: null,
  })),
  z.object({ update_id: updateId, callback_query: z.never().optional(),
    message: topic.extend({ from: sender, text: z.string().max(4096) }) }).transform(({ update_id, message }) => ({
    updateId: update_id, from: message.from, message, callbackData: null, text: message.text,
  })),
]);

// The replay host binds one recorded source to its receiving bot and Goal resolver.
export interface TelegramReplaySource {
  botId: string;
  botUsername: string;
  reviewRef: string;
  resolve(address: TelegramAddress): Promise<{ context: TenantContext; path: GoalPath } | null>;
}

export class TelegramReplay {
  constructor(private readonly reviews: OwnerReview, private readonly source: TelegramReplaySource) {}

  async dispatch(envelope: unknown, poll?: TelegramPollUpdate) {
    const origin = botOrigin.safeParse(envelope).data;
    if ((origin?.callback_query ?? origin?.message)?.from.is_bot) return { ignored: 'bot_origin' } as const;
    const parsed = update.safeParse(envelope);
    if (!parsed.success) {
      if (poll) return { ignored: 'rejected' } as const;
      throw parsed.error;
    }
    const { from, message, callbackData, text, updateId } = parsed.data;
    if (from.is_bot) return { ignored: 'bot_origin' } as const;

    if (text !== null && text !== `/goal-review@${this.source.botUsername} ${this.source.reviewRef}`) {
      if (poll) return { ignored: 'rejected' } as const;
      return deny('unsupported_telegram_replay_command');
    }
    const address = TelegramAddressSchema.safeParse({ botId: this.source.botId, userId: String(from.id),
      chatId: String(message.chat.id), topicId: String(message.message_thread_id) });
    if (!address.success) {
      if (poll) return { ignored: 'rejected' } as const;
      throw address.error;
    }
    const binding = await this.source.resolve(address.data);
    if (!binding?.context.telegram || canonicalDigest(binding.context.telegram) !== canonicalDigest(address.data)) {
      if (poll) return { ignored: 'rejected' } as const;
      return deny('review_topic_mismatch');
    }
    if (poll && callbackData !== null && !telegramReviewCallbackData.safeParse(callbackData).success) {
      return { ignored: 'rejected' } as const;
    }
    const input = callbackData === null ? { command: '/goal-review' } : { callbackData };
    const gateway = { verify: () => Promise.resolve({ ...binding, input, updateId }) };
    return telegramReviewReplay(this.reviews, gateway, envelope, poll);
  }
}
