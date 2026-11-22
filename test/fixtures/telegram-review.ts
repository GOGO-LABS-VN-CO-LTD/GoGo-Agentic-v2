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
