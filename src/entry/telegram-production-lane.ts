import { z } from 'zod';
import { canonicalDigest } from '../contracts/digests.ts';
import { TelegramAddressSchema } from '../contracts/identity.ts';
import type { TelegramAddress, TenantContext } from '../contracts/identity.ts';
import type { GoalPath } from '../contracts/scope.ts';
import { ProductSchema, sameScope } from '../contracts/scope.ts';
import { PolicyDenied, PolicyGate, PrincipalBroker } from '../persistence/policy.ts';
import { PrincipalBindingMissing } from '../persistence/principal-broker.ts';
import { resolveTelegramIntakeRoute, telegramIntakeBotBound, telegramIntakeClaimUpdate, telegramIntakeGoalBinding,
  telegramIntakeGoalPath, telegramIntakeGoalTopics, TelegramIntakeRouteSchema } from '../persistence/telegram-intake.ts';
import type { TelegramIntakeRoute } from '../persistence/telegram-intake.ts';
import { TelegramPoll } from '../persistence/telegram-poll.ts';
import type { TelegramPollUpdate } from '../persistence/telegram-poll.ts';
import type { Sql } from '../persistence/postgres.ts';
import { OwnerReview } from '../planning/review-ingress.ts';
import { TelegramReplay } from '../planning/telegram-replay.ts';
import { sendTopicReply, TelegramSendRejected } from '../telegram/get-updates.ts';
import { ManagedTelegramBotSchema } from './telegram-config.ts';
import type { TelegramBoundDisposition, TelegramBoundLane, TelegramIntakeFence, TelegramOnceConfig } from './telegram-config.ts';

// The bound Topic commands served in P1. Review, decision and Run callbacks open in P2 (#574 design §4).
export const telegramProductionBoundCommands = Object.freeze(['goal-status'] as const);
export const telegramProductionDisabled = Object.freeze({
  callbacks: 'telegram_production_callbacks_disabled_until_p2',
  decisions: 'telegram_production_decisions_disabled_until_p2',
} as const);

const sender = z.object({ id: z.int().positive(), is_bot: z.boolean() });
const topicMessage = z.object({ chat: z.object({ id: z.int() }), message_thread_id: z.int().positive() });
const topicUpdate = z.union([
  z.object({ callback_query: z.object({ from: sender, message: topicMessage }) }).transform(({ callback_query: query }) =>
    ({ from: query.from, message: query.message, callback: true })),
  z.object({ message: topicMessage.extend({ from: sender }) }).transform(({ message }) =>
    ({ from: message.from, message, callback: false })),
]);

// Transient policy outcomes keep the cursor at the update; every other denial is the Owner's answer.
const transientDenials = new Set(['grant_authority_unavailable', 'denial_authority_unavailable', 'invalid_policy_authority']);

const relayBatch = 32;

export type TelegramProductionLane = TelegramBoundLane & {
  // One bounded relay pass over intake Goals behind their workflow. Runs on its own timer, never inside a poll.
  relay(): Promise<{ checked: number; woken: number }>;
};

// TGP-P1 (#574): the production poll lane on one bot. Intake (#564) creates the Goal, its logical Run and the Topic
// binding in one commit; this lane serves later updates in those bound Topics and relays every committed Goal to
// its workflow. The relay is replayable: GoalIngress.wake starts the workflow with one ID (signalWithStart,
// REJECT_DUPLICATE) and records the wake cursor only after Temporal accepted it.
export function createTelegramProductionLane(config: TelegramOnceConfig, route: TelegramIntakeRoute): TelegramProductionLane {
  const { pool, journal, deployment } = config;
  const bot = Object.freeze(ManagedTelegramBotSchema.parse(config.bot));
  const product = ProductSchema.parse(deployment.telegramProduct);
  const expected = TelegramIntakeRouteSchema.parse(route);
  if (expected.botId !== bot.botId || !sameScope(expected.scope, product)) throw new Error('telegram_host_route_lost');
  if (!config.wake) throw new Error('telegram_production_wake_required');
  const wake = (context: TenantContext, path: GoalPath) => config.wake?.(context, path) ?? Promise.reject(new Error('telegram_production_wake_required'));
  const principals = new PrincipalBroker(pool, journal, deployment, (address: TelegramAddress) =>
    Promise.resolve({ channel: 'gogo_telegram', externalId: address.userId, sessionId: config.senderSessionId, telegram: address }), product);
  const owner = async (address: TelegramAddress) => {
    const context = await principals.resolve(address, product).catch((error: unknown) => {
      if (error instanceof PrincipalBindingMissing) return null;
      throw error;
    });
    return context && context.principal.role === 'owner' && context.channel === 'gogo_telegram'
      && canonicalDigest(context.telegram ?? null) === canonicalDigest(address) && sameScope(context.principal.scope, product)
      ? context : null;
  };
  const policy = { gate: new PolicyGate(principals, code => { throw new Error(code); }), grant: config.grant };
  let resolved: { address: TelegramAddress; context: TenantContext; path: GoalPath } | undefined;
  // The Topic check behind every bound command: the exact sender and Goal that dispatch() resolved under the bot fence.
  const authority = { ...config.authority, reviewTelegramProduct: product,
    verifyReviewTopic: (context: TenantContext, target: GoalPath, address: TelegramAddress) => Promise.resolve(Boolean(resolved
      && resolved.context === context && canonicalDigest(resolved.address) === canonicalDigest(address)
      && canonicalDigest(context.telegram ?? null) === canonicalDigest(address)
      && canonicalDigest(resolved.path) === canonicalDigest(target))) };
  const reviews = new OwnerReview(principals.transactions, {
    // No bound command in P1 commits a review event.
    submit: () => Promise.reject(new Error(telegramProductionDisabled.decisions)),
  }, policy, authority);
  const replay = new TelegramReplay(reviews, {
    botId: bot.botId, botUsername: bot.username, commands: telegramProductionBoundCommands, catalogProduct: product,
    authorizeCatalog: (context, path) => reviews.authorizeTelegram(context, path, 'telegram.command.goal-status'),
    // dispatch() resolved the bound Topic under the bot fence just before; only that exact sender and Goal resolve.
    resolve: address => Promise.resolve(resolved && canonicalDigest(resolved.address) === canonicalDigest(address)
      ? { context: resolved.context, path: resolved.path } : null),
  });

  function topicAddress(envelope: unknown) {
    const parsed = topicUpdate.safeParse(envelope).data;
    if (!parsed) return undefined;
    const address = TelegramAddressSchema.safeParse({ botId: bot.botId, chatId: String(parsed.message.chat.id),
      topicId: String(parsed.message.message_thread_id), userId: String(parsed.from.id) }).data;
    return address && { address, isBot: parsed.from.is_bot, callback: parsed.callback };
  }

  // A Topic belongs to its Goal only after the binding committed, and never for the update that claimed it.
  async function boundGoal(fence: TelegramIntakeFence, update: TelegramPollUpdate, address: TelegramAddress) {
    if (address.chatId !== expected.chatId) return undefined;
    const path = telegramIntakeGoalPath(deployment.environmentId, expected, address.topicId);
    return fence(async sql => {
      const claim = await telegramIntakeClaimUpdate(sql, deployment.environmentId, expected, address.topicId);
      if (!claim || (claim.generation === update.generation && claim.updateId === String(update.updateId))) return undefined;
      return await telegramIntakeGoalBinding(sql, deployment.environmentId, expected, address.topicId, path) ? path : undefined;
    });
  }

  async function discard(fence: TelegramIntakeFence, lane: Parameters<TelegramBoundLane['dispatch']>[0]['lane'],
    update: TelegramPollUpdate, disposition: 'bot_origin' | 'rejected'): Promise<TelegramBoundDisposition> {
    await fence(sql => lane.discardIn(sql, update, disposition));
    return { updateId: update.updateId, disposition, eventId: null };
  }

  // A committed pending receipt consumes the update even if the process dies before finalization.
  async function replyIn(fence: TelegramIntakeFence, lane: TelegramPoll, update: TelegramPollUpdate,
    address: TelegramAddress, path: GoalPath, replyTo: { chatId: string; topicId: string }, text: string) {
    const binding = (sql: Sql) => telegramIntakeGoalBinding(sql, deployment.environmentId, expected, address.topicId, path);
    const reserved = await fence(async sql => {
      if (!await binding(sql)) {
        await lane.discardIn(sql, update, 'rejected');
        return false;
      }
      await config.host?.gate();
      await lane.discardIn(sql, update, 'reply_pending');
      return true;
    });
    if (!reserved) return 'rejected';
    let sendStarted = false;
    const outcome = await fence(async sql => {
      if (!await binding(sql)) {
        await lane.finishReplyIn(sql, update, 'blocked_before_send');
        return 'blocked_before_send' as const;
      }
      try { await config.host?.gate(); } catch (error) {
        if (!(error instanceof Error && error.message === 'telegram_gate_closed')) throw error;
        await lane.finishReplyIn(sql, update, 'blocked_before_send');
        return 'gate_closed' as const;
      }
      try {
        const transport = config.transportForBot(bot);
        sendStarted = true;
        await sendTopicReply(transport, replyTo.chatId, replyTo.topicId, text);
      } catch (error) {
        if (!(error instanceof TelegramSendRejected)) return 'reply_pending' as const;
        await lane.finishReplyIn(sql, update, 'send_rejected');
        return 'send_rejected' as const;
      }
      await lane.finishReplyIn(sql, update, 'reply');
      return 'reply' as const;
    }).catch(async (error: unknown) => {
      // Route loss can refuse entry to the send transaction itself. The session still owns the poll lock.
      if (!sendStarted && error instanceof Error && ['telegram_host_route_lost', 'telegram_intake_bot_bound'].includes(error.message)) {
        await lane.withBot(sql => lane.finishReplyIn(sql, update, 'blocked_before_send'));
      }
      throw error;
    });
    if (outcome === 'gate_closed') throw new Error('telegram_gate_closed');
    return outcome;
  }

  // The relay's own fence: the same per-bot lock and route check as the poll, without the poll lease.
  let relayLane: TelegramPoll | undefined;
  const operator = new PrincipalBroker(pool, journal, deployment, () => Promise.resolve({ ...config.pollOperator, channel: 'worker' }));
  async function relayFence<T>(work: (sql: Sql) => Promise<T>) {
    relayLane ??= new TelegramPoll(pool, operator.transactions, await operator.resolve(undefined, product), bot.botId);
    return relayLane.withBot(async sql => {
      await sql.query("SELECT pg_advisory_xact_lock(hashtextextended('telegram-intake-binding:' || $1, 0))", [bot.botId]);
      const current = await resolveTelegramIntakeRoute(sql, deployment.environmentId, product, expected);
      if (!current || canonicalDigest(current) !== canonicalDigest(expected)) throw new Error('telegram_host_route_lost');
      if (await telegramIntakeBotBound(sql, deployment.environmentId, bot.botId)) throw new Error('telegram_intake_bot_bound');
      return work(sql);
    });
  }

  let after = '';
  // Crash after the create commit, a lost Temporal call or a wake that returned 'pending' leaves the Goal behind
  // the workflow. Each pass relays the next bounded page of bound intake Goals from the durable claim rows; a Goal
  // already notified costs one read, and GoalIngress records the wake cursor only after Temporal accepted the start.
  async function relay() {
    await config.host?.gate();
    const topics = await relayFence(sql => telegramIntakeGoalTopics(sql, deployment.environmentId, expected, after, relayBatch));
    after = topics.length < relayBatch ? '' : topics.at(-1) ?? '';
    let woken = 0;
    for (const topicId of topics) {
      const path = telegramIntakeGoalPath(deployment.environmentId, expected, topicId);
      if (!await relayFence(sql => telegramIntakeGoalBinding(sql, deployment.environmentId, expected, topicId, path))) continue;
      const context = await owner({ botId: bot.botId, chatId: expected.chatId, topicId, userId: expected.ownerUserId });
      if (!context) continue;
      await config.host?.gate();
      if (await wake(context, path).catch(() => 'pending' as const) === 'sent') woken++;
    }
    return { checked: topics.length, woken };
  }

  return {
    async dispatch({ lane, envelope, update, fence }) {
      const topic = topicAddress(envelope);
      if (!topic) return undefined;
      const path = await boundGoal(fence, update, topic.address);
      if (!path) return undefined;
      if (topic.isBot) return discard(fence, lane, update, 'bot_origin');
      // Callback decisions stay off until P2 wires the decision authority; a tap is recorded and changes nothing.
      if (topic.callback || topic.address.userId !== expected.ownerUserId) return discard(fence, lane, update, 'rejected');
      const context = await owner(topic.address);
      if (!context) return discard(fence, lane, update, 'rejected');
      resolved = { address: topic.address, context, path };
      let result: Awaited<ReturnType<TelegramReplay['dispatch']>> | { ignored: 'rejected' };
      try {
        result = await replay.dispatch(envelope, update);
      } catch (error) {
        if (!(error instanceof PolicyDenied) || transientDenials.has(error.code ?? '')) throw error;
        result = { ignored: 'rejected' };
      } finally {
        resolved = undefined;
      }
      if ('ignored' in result) return discard(fence, lane, update, result.ignored);
      if (!('text' in result) || !result.replyTo) throw new Error(telegramProductionDisabled.decisions);
      const { replyTo, text } = result;
      const code = 'code' in result && typeof result.code === 'string' ? result.code : 'telegram_command_reply';
      const disposition = await replyIn(fence, lane, update, topic.address, path, replyTo, text);
      if (disposition !== 'reply') {
        return { updateId: update.updateId, disposition, eventId: null };
      }
      return { updateId: update.updateId, disposition: 'reply', eventId: null, reply: { code, text } };
    },
    relay,
  };
}
