import { z } from 'zod';
import { canonicalDigest, sha256 } from '../contracts/digests.ts';
import { requireContext, TelegramAddressSchema } from '../contracts/identity.ts';
import type { TelegramAddress, TenantContext } from '../contracts/identity.ts';
import { deny, sameScope } from '../contracts/scope.ts';
import type { GoalPath, Product } from '../contracts/scope.ts';
import { PolicyDenied } from '../persistence/policy.ts';
import type { TelegramBinding, TelegramReadBinding } from '../persistence/telegram-binding.ts';
import type { TelegramPollUpdate, TelegramReceivedUpdate } from '../persistence/telegram-poll.ts';
import { telegramReviewCallbackData, telegramReviewReplay } from './review-ingress.ts';
import type { OwnerReview, ReadLedgerPublication, ReviewFeedback } from './review-ingress.ts';
import { canRoleHandle, renderTelegramHelp, renderTelegramTeam, telegramCommandCatalog, TelegramRoleCatalogSchema } from './telegram-help.ts';
import type { TelegramHelpProfile, TelegramRoleCatalog } from './telegram-help.ts';

const sender = z.object({ id: z.int().positive(), is_bot: z.boolean() });
const topic = z.object({
  chat: z.object({ id: z.int() }), message_thread_id: z.int().positive(), is_topic_message: z.literal(true),
});
const updateId = z.int().nonnegative();
const updateEnvelope = z.object({ update_id: updateId });
const senderEnvelope = z.object({ from: sender });
const directFeedbackMessage = z.object({
  forward_origin: z.never().optional(), forward_from: z.never().optional(), forward_from_chat: z.never().optional(),
  forward_sender_name: z.never().optional(), forward_date: z.never().optional(),
  sender_chat: z.never().optional(), is_automatic_forward: z.never().optional(), via_bot: z.never().optional(),
});
const botOrigin = updateEnvelope.extend({
  callback_query: senderEnvelope.optional(),
  message: senderEnvelope.optional(),
});
// #356: a direct, non-command Topic reply to a message this bot sent. Only a prompt the bot recorded for this sender
// gives it meaning; any other reply (including to the Topic's own service message) names no prompt.
const promptReply = z.object({ message: directFeedbackMessage.extend({
  text: z.string().trim().min(1).max(4096).refine(value => !value.startsWith('/')),
  reply_to_message: z.object({ message_id: z.int().positive().max(Number.MAX_SAFE_INTEGER), from: sender }),
}) });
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
  reviewRef?: string;
  commands?: readonly string[];
  // #246 B1b: with a command allowlist, also accept Topic callbacks (the host's decision buttons).
  callbacks?: boolean;
  authorizeCatalog?(context: TenantContext, path: GoalPath): Promise<void>;
  // Trusted GoGo product for catalog replies.
  catalogProduct?: Product;
  catalog?: {
    environmentId: string;
    roster: TelegramRoleCatalog;
    readPublication?: ReadLedgerPublication;
  };
  // #353: the deployment's publish ledger, also present on the host pilot, which has no roster.
  readPublication?: ReadLedgerPublication;
  help?: {
    profile: TelegramHelpProfile;
    // Present when Goals are enabled. Only this bot displays Goal/Dashboard commands.
    goalCoordinatorBotId?: string;
  };
  resolve(address: TelegramAddress): Promise<{ context: TenantContext; path: GoalPath; reviewRef?: string; binding?: TelegramBinding; readBinding?: TelegramReadBinding } | null>;
}

function addressedCommand(text: string, botUsername: string) {
  const tagged = /^(?:\/([a-z-]+)@([a-z0-9_]+)|@([a-z0-9_]+)\s+\/([a-z-]+))(?:\s+([\s\S]+))?$/i.exec(text.trim());
  const username = tagged?.[2] ?? tagged?.[3];
  if (username?.toLowerCase() === botUsername.toLowerCase()) {
    return { name: (tagged?.[1] ?? tagged?.[4])?.toLowerCase(), args: tagged?.[5] };
  }
}

export class TelegramReplay {
  readonly #catalog: TelegramReplaySource['catalog'];

  constructor(private readonly reviews: OwnerReview, private readonly source: TelegramReplaySource) {
    const roster = TelegramRoleCatalogSchema.safeParse(source.catalog?.roster).data;
    this.#catalog = source.catalog && roster ? { ...source.catalog, roster } : undefined;
  }

  // #356: the decision input a fetched update can carry, read with the same schemas dispatch uses: a Topic callback,
  // or a direct reply to a message from this bot. Anything else carries no Telegram decision.
  received(envelope: unknown): TelegramReceivedUpdate | null {
    const parsed = update.safeParse(envelope).data;
    if (!parsed || parsed.from.is_bot) return null;
    const route = { senderId: String(parsed.from.id), chatId: String(parsed.message.chat.id),
      topicId: String(parsed.message.message_thread_id) };
    if (parsed.callbackData !== null) return { ...route, kind: 'callback', dataDigest: sha256(parsed.callbackData) };
    const reply = promptReply.safeParse(envelope).data?.message;
    if (!reply || String(reply.reply_to_message.from.id) !== this.source.botId || !reply.reply_to_message.from.is_bot
        || addressedCommand(parsed.text ?? '', this.source.botUsername)) return null;
    return { ...route, kind: 'reply', replyTo: reply.reply_to_message.message_id, textDigest: sha256(reply.text) };
  }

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

    const addressed = text === null ? undefined : addressedCommand(text, this.source.botUsername);
    const command = addressed?.name;
    if (this.source.commands && !(this.source.callbacks && callbackData !== null)
        && (!command || !this.source.commands.includes(command))) return { ignored: 'rejected' } as const;
    const reply = poll && !addressed && this.reviews.telegramDecisions.includes('request_changes')
      ? promptReply.safeParse(envelope).data?.message : undefined;
    if (reply && String(reply.reply_to_message.from.id) === this.source.botId && reply.reply_to_message.from.is_bot) {
      return this.#promptReply(envelope, { from, message, updateId },
        { replyTo: reply.reply_to_message.message_id, text: reply.text }, poll);
    }
    const readCommand = command === 'status' || command === 'team' ? command : undefined;
    const goalStatus = command === 'goal-status';
    const subtype = command === 'goal-question' ? 'question' : command === 'goal-suggest-change' ? 'change_suggestion' : undefined;
    let feedback: ReviewFeedback | undefined;
    if (subtype && poll) {
      const args = /^(\S+)\s+([\s\S]+)$/.exec(addressed?.args ?? '');
      const reviewRef = z.uuid().safeParse(args?.[1]).data;
      const note = args?.[2]?.trim();
      if (!reviewRef || !note || !z.object({ message: directFeedbackMessage }).safeParse(envelope).success) {
        return { ignored: 'rejected' } as const;
      }
      feedback = { subtype, reviewRef, text: note, messageDigest: canonicalDigest(text) };
    }
    const helpCommand = !addressed?.args && (command === 'help' || command === 'commands') ? command : undefined;
    const reviewPrefix = '/goal-review@' + this.source.botUsername + ' ';
    const review = text === null || (this.source.reviewRef === undefined
      ? text.startsWith(reviewPrefix) : text === reviewPrefix + this.source.reviewRef);
    const disposition = telegramCommandCatalog.find(([name]) => name === command)?.[5];
    if (!feedback && !review && !helpCommand && (!disposition || disposition === 'MERGE' || command === 'help'
        || command === 'commands' || command === 'goal-review' || ((readCommand || goalStatus) && addressed?.args))) {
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
    const { context, path } = binding;
    const reviewRef = binding.reviewRef ?? this.source.reviewRef;
    if (feedback && poll) {
      if (!binding.binding || feedback.reviewRef !== reviewRef) return { ignored: 'rejected' } as const;
      const receipt = await this.reviews.recordTelegramFeedback(context, path, feedback, { ...poll, binding: binding.binding });
      return receipt ? { feedback: receipt, replyTo: address.data } : { ignored: 'rejected' } as const;
    }
    if (review && text !== null && (!reviewRef || text !== reviewPrefix + reviewRef)) {
      if (poll) return { ignored: 'rejected' } as const;
      return deny('unsupported_telegram_replay_command');
    }
    if (helpCommand) {
      const help = this.source.help;
      if (!help) {
        if (poll) return { ignored: 'rejected' } as const;
        return deny('telegram_help_profile_unavailable');
      }
      if (context.channel !== 'gogo_telegram') return deny('review_topic_mismatch');
      requireContext(context, path.scope, context.scopeEpoch);
      const reply = renderTelegramHelp(helpCommand, this.source.botUsername, help.profile, help.goalCoordinatorBotId === this.source.botId);
      return { ...reply, ...(poll && { replyTo: address.data }) };
    }
    if (!review) {
      const product = this.source.catalogProduct;
      if (context.channel !== 'gogo_telegram' || !product || !sameScope(path.scope, product)) {
        if (poll && (readCommand || goalStatus)) return { ignored: 'rejected' } as const;
        return deny('review_topic_mismatch');
      }
      requireContext(context, product, context.scopeEpoch);
      if (goalStatus) return this.#goalStatus(context, path, address.data, binding.readBinding ?? binding.binding, poll);
      await this.source.authorizeCatalog?.(context, path);
      if (readCommand) {
        const catalog = this.#catalog;
        const role = catalog?.roster.roles.find(entry => entry.bot?.botId === address.data.botId);
        if (!catalog || !sameScope(product, catalog.roster.product) || !role?.bot
            || role.bot.username.toLowerCase() !== this.source.botUsername.toLowerCase() || !canRoleHandle(role, readCommand)) {
          if (poll) return { ignored: 'rejected' } as const;
          return deny('telegram_role_binding_unavailable');
        }
        const team = readCommand === 'team' ? renderTelegramTeam(catalog.roster) : undefined;
        try {
          const reply = await this.reviews.telegramCatalog(context, path, { ...catalog, binding: binding.binding }, team);
          return { code: `telegram_command_${readCommand}`, text: reply, ...(poll && { replyTo: address.data }) };
        } catch (error) {
          if (poll && error instanceof PolicyDenied && error.code === 'policy_sql_recheck_denied') return { ignored: 'rejected' } as const;
          throw error;
        }
      }
      const reply = disposition === 'PENDING' ? { code: 'telegram_command_pending', text: 'chưa hỗ trợ trong V2' }
        : { code: 'telegram_command_unimplemented', text: 'chưa có trong V2' };
      return { ...reply, ...(poll && { replyTo: address.data }) };
    }
    if (poll && callbackData !== null && !telegramReviewCallbackData.safeParse(callbackData).success) {
      return { ignored: 'rejected' } as const;
    }
    const input = callbackData === null ? { command: '/goal-review' } : { callbackData };
    const gateway = { verify: () => Promise.resolve({ ...binding, input, updateId }) };
    return telegramReviewReplay(this.reviews, gateway, envelope, binding.binding && poll ? { ...poll, binding: binding.binding } : poll);
  }

  async #promptReply(envelope: unknown, update: { from: z.infer<typeof sender>; message: z.infer<typeof topic>; updateId: number },
    input: { replyTo: number; text: string }, poll: TelegramPollUpdate | undefined) {
    if (!poll) return deny('unsupported_telegram_replay_command');
    const address = TelegramAddressSchema.safeParse({ botId: this.source.botId, userId: String(update.from.id),
      chatId: String(update.message.chat.id), topicId: String(update.message.message_thread_id) });
    if (!address.success) return { ignored: 'rejected' } as const;
    const binding = await this.source.resolve(address.data);
    if (!binding?.binding || !binding.context.telegram
        || canonicalDigest(binding.context.telegram) !== canonicalDigest(address.data)) return { ignored: 'rejected' } as const;
    const gateway = { verify: () => Promise.resolve({ ...binding, input, updateId: update.updateId }) };
    return telegramReviewReplay(this.reviews, gateway, envelope, { ...poll, binding: binding.binding, replyTo: input.replyTo });
  }

  // #353: Goal commands belong to the Goal coordinator: the roster's AgentManager, or the host pilot's bot, whose
  // deployment pins it to the AgentManager token and allows only /goal-status.
  async #goalStatus(context: TenantContext, path: GoalPath, address: TelegramAddress, binding: TelegramReadBinding | undefined,
    poll: TelegramPollUpdate | undefined) {
    const coordinator = this.#catalog?.roster.agentManager;
    const served = coordinator
      ? coordinator.botId === address.botId && coordinator.username.toLowerCase() === this.source.botUsername.toLowerCase()
      : !this.#catalog && this.source.commands?.includes('goal-status') === true && this.source.authorizeCatalog !== undefined;
    if (!served || !binding) {
      if (poll) return { ignored: 'rejected' } as const;
      return deny(served ? 'telegram_poll_binding_mismatch' : 'telegram_role_binding_unavailable');
    }
    // The host gate authorizes its only command. Elsewhere the command's own operation is checked first.
    await (this.source.authorizeCatalog?.(context, path)
      ?? this.reviews.authorizeTelegram(context, path, 'telegram.command.goal-status'));
    const readPublication = this.source.readPublication ?? this.#catalog?.readPublication;
    try {
      const text = await this.reviews.telegramGoalStatus(context, path, { binding, ...(readPublication && { readPublication }) });
      // The caller sends the reply through this fence: the same binding must still be the active route at send time.
      const fence = (send: () => Promise<void>) => this.reviews.telegramReplyFence(context, path, binding, send);
      return { code: 'telegram_command_goal_status', text, fence, ...(poll && { replyTo: address }) };
    } catch (error) {
      if (poll && error instanceof PolicyDenied && error.code === 'policy_sql_recheck_denied') return { ignored: 'rejected' } as const;
      throw error;
    }
  }
}
