import { z } from 'zod';
import { canonicalDigest } from '../contracts/digests.ts';
import { requireContext, TelegramAddressSchema } from '../contracts/identity.ts';
import type { TelegramAddress, TenantContext } from '../contracts/identity.ts';
import { deny, sameScope } from '../contracts/scope.ts';
import type { GoalPath, Product } from '../contracts/scope.ts';
import { telegramReviewReplay } from './review-ingress.ts';
import type { OwnerReview } from './review-ingress.ts';
import { renderTelegramHelp, telegramCommandCatalog } from './telegram-help.ts';
import type { TelegramHelpProfile } from './telegram-help.ts';

const sender = z.object({ id: z.int().positive(), is_bot: z.boolean() });
const topic = z.object({
  chat: z.object({ id: z.int() }), message_thread_id: z.int().positive(), is_topic_message: z.literal(true),
});
const updateId = z.int().nonnegative();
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
  // Trusted GoGo product for catalog replies.
  catalogProduct?: Product;
  help?: {
    profile: TelegramHelpProfile;
    // Present when Goals are enabled. Only this bot displays Goal/Dashboard commands.
    goalCoordinatorBotId?: string;
  };
  resolve(address: TelegramAddress): Promise<{ context: TenantContext; path: GoalPath }>;
}

function addressedCommand(text: string, botUsername: string) {
  const tagged = /^(?:\/([a-z-]+)@([a-z0-9_]+)|@([a-z0-9_]+)\s+\/([a-z-]+))(?:\s+([\s\S]+))?$/i.exec(text.trim());
  const username = tagged?.[2] ?? tagged?.[3];
  if (username?.toLowerCase() === botUsername.toLowerCase()) {
    return { name: (tagged?.[1] ?? tagged?.[4])?.toLowerCase(), args: tagged?.[5] };
  }
}

export class TelegramReplay {
  constructor(private readonly reviews: OwnerReview, private readonly source: TelegramReplaySource) {}

  async dispatch(envelope: unknown) {
    const { from, message, callbackData, text, updateId } = update.parse(envelope);
    if (from.is_bot) return { ignored: 'bot_origin' } as const;

    const resolveBinding = async () => {
      const address = TelegramAddressSchema.parse({ botId: this.source.botId, userId: String(from.id),
        chatId: String(message.chat.id), topicId: String(message.message_thread_id) });
      const { context, path } = await this.source.resolve(address);
      if (!context.telegram || canonicalDigest(context.telegram) !== canonicalDigest(address)) return deny('review_topic_mismatch');
      return { context, path };
    };

    const addressed = text === null ? undefined : addressedCommand(text, this.source.botUsername);
    const command = addressed?.name;
    if (!addressed?.args && (command === 'help' || command === 'commands')) {
      const help = this.source.help;
      if (!help) return deny('telegram_help_profile_unavailable');
      const { context, path } = await resolveBinding();
      if (context.channel !== 'gogo_telegram') return deny('review_topic_mismatch');
      requireContext(context, path.scope, context.scopeEpoch);
      return renderTelegramHelp(command, this.source.botUsername, help.profile, help.goalCoordinatorBotId === this.source.botId);
    }

    if (text !== null && text !== `/goal-review@${this.source.botUsername} ${this.source.reviewRef}`) {
      const entry = telegramCommandCatalog.find(([name]) => name === command);
      const disposition = entry?.[5];
      if (!disposition || disposition === 'MERGE' || command === 'help' || command === 'commands' || command === 'goal-review') {
        return deny('unsupported_telegram_replay_command');
      }
      const { context, path } = await resolveBinding();
      const product = this.source.catalogProduct;
      if (context.channel !== 'gogo_telegram' || !product || !sameScope(path.scope, product)) return deny('review_topic_mismatch');
      requireContext(context, product, context.scopeEpoch);
      if (disposition === 'PENDING') return { code: 'telegram_command_pending', text: 'chưa hỗ trợ trong V2' } as const;
      return { code: 'telegram_command_unimplemented', text: 'chưa có trong V2' } as const;
    }
    return telegramReviewReplay(this.reviews, {
      verify: async () => {
        const { context, path } = await resolveBinding();
        return { context, path, input: callbackData === null ? { command: '/goal-review' } : { callbackData }, updateId };
      },
    }, envelope);
  }
}
