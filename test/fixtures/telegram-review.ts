import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import type { TelegramAddress, TenantContext } from '../../src/contracts/identity.ts';
import type { GoalPath } from '../../src/contracts/scope.ts';
import type { ReviewMessage, TelegramReviewGateway } from '../../src/planning/review-ingress.ts';

export const address = { botId: '1001', chatId: '-2001', topicId: '301', userId: '401' } as const;

export function replaySession(owner: TenantContext, path: GoalPath) {
  return createTrustedAdapter((telegram: TelegramAddress) => ({
    version: 1, channel: 'gogo_telegram', authenticatedActorId: owner.principal.subject.actorId,
    selectedPrincipal: owner.principal, boundScope: path.scope, scopeEpoch: owner.scopeEpoch, sessionId: 'verified-telegram-owner',
    telegram,
  }), path.scope);
}

export type RecordedUpdate = { address: TelegramAddress; path: GoalPath; input: unknown; verified: boolean };

export class RecordingTelegram implements TelegramReviewGateway<RecordedUpdate> {
  readonly messages = new Map<string, ReviewMessage>();
  failAfterSend = false;

  constructor(private readonly session: (address: TelegramAddress) => TenantContext | Promise<TenantContext>) {}

  async verify(update: RecordedUpdate) {
    if (!update.verified) throw new Error('unverified_telegram_delivery');
    return { context: await this.session(update.address), path: update.path, input: update.input };
  }

  send(_address: TelegramAddress, eventId: string, message: ReviewMessage) {
    if (!this.messages.has(eventId)) this.messages.set(eventId, message);
    if (this.failAfterSend) {
      this.failAfterSend = false;
      return Promise.reject(new Error('fixture_lost_send_reply'));
    }
    return Promise.resolve();
  }
}

// V1 GoGo-Agentic 48f16057646a048b629d4e393b92b85abc64f6de, test/goal-review.test.js:121-128.
// Redacted from.id/chat.id and delivery, message, callback, and topic IDs. Bound the command to the replay Goal topic.
// Redacted reply_markup and opaque V1 callback_data. Use a fresh V2 button for an authorized callback.
export const v1ReviewRef = 'GoGo-BE#907';
export const v1ReviewCommand = {
  update_id: 101,
  message: { message_id: 101, text: `/goal-review@ProjectBot ${v1ReviewRef}`, from: { id: Number(address.userId), is_bot: false },
    chat: { id: Number(address.chatId) }, message_thread_id: Number(address.topicId), is_topic_message: true },
};

export const v1ReviewCallback = {
  update_id: 102,
  callback_query: { id: 'cb102', from: { ...v1ReviewCommand.message.from }, data: 'goal:000000000000000000000000',
    message: { message_id: 102, from: { id: Number(address.botId), is_bot: true }, chat: v1ReviewCommand.message.chat,
      message_thread_id: v1ReviewCommand.message.message_thread_id, is_topic_message: true } },
};
