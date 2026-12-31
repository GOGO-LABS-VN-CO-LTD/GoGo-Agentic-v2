import type { TenantContext } from '../contracts/identity.ts';
import type { Product } from '../contracts/scope.ts';
import type { ConnectionBroker } from '../persistence/postgres.ts';
import { enqueueTelegramWorkflowNotice, pendingTelegramIntakeNotices, PostgresTelegramIntakeNotices }
  from '../persistence/telegram-intake-notices.ts';
import type { TelegramPoll } from '../persistence/telegram-poll.ts';
import type { TelegramBotTransport } from '../telegram/get-updates.ts';
import { TelegramSendRejected } from '../telegram/get-updates.ts';
import { drainTelegramOutbox } from '../telegram/outbox.ts';
import type { OwnerNoticeReceiver } from '../temporal/worker.ts';

// I6d 5c-2a (#574, tgp1b-i6d5c-shape.md "5c-2" notice row): the production Telegram profile's workflow notice path.
// `notifyWorkflow` receives a block notice; it resolves (the relay ACKs upstream) only after the durable `status` row
// committed for this Goal's active intake binding. Approval cards and completion reports are not this path: each needs
// its own ticket or completion receipt.

// The control worker's receiver, bound to the worker context and Product the control worker runs under.
export function telegramControlNoticeReceiver(broker: ConnectionBroker, worker: TenantContext, product: Product): OwnerNoticeReceiver {
  return async notice => { await enqueueTelegramWorkflowNotice(broker, worker, product, notice); };
}

// `held`: Goals whose head row waits (its pin not current at dispatch, or Telegram refused that Topic), still pending.
export type TelegramControlNoticeDrain = Readonly<{ sent: number; halted: number; held: number }>;

// Only a known Topic refusal lets the same bot continue sending to other Goals in this chat.
const topicRefusal = (error: unknown) => error instanceof TelegramSendRejected && error.status === 400
  && /^(?:Bad Request: )?(?:message thread not found|TOPIC_(?:CLOSED|DELETED)|topic (?:is )?(?:closed|deleted))$/iu.test(error.description);

// One bounded pass under the bot's poll lease: each intake Goal with a `status` row drains in Goal sequence, the Owner's
// gate read before each claim and again inside the dispatch check. A row whose send may have reached Telegram becomes
// delivery_unknown and halts its Goal (never resent). A Topic Telegram refuses keeps its row pending and the pass moves
// to the next Goal; a refusal of the bot or chat, a closed gate or a lost lease stops the pass.
export async function drainTelegramControlNotices(poll: TelegramPoll, product: Product, transport: TelegramBotTransport,
  gate: () => Promise<void>): Promise<TelegramControlNoticeDrain> {
  return poll.exclusive(async () => {
    let sent = 0;
    let halted = 0;
    let held = 0;
    let after = '';
    for (;;) {
      const routes = await pendingTelegramIntakeNotices(poll, product, after);
      for (const route of routes) {
        await gate();
        after = route.path.goalId;
        const result = await drainTelegramOutbox(new PostgresTelegramIntakeNotices(poll, route), transport,
          { chatId: route.chatId, topicId: route.topicId }, gate).catch((error: unknown) => {
          if (topicRefusal(error)) return undefined;
          throw error;
        });
        if (!result) { held++; continue; }
        sent += result.sent.length;
        if (result.halted) halted++;
        if (result.deferred !== undefined) held++;
      }
      if (routes.length < 32) return { sent, halted, held };
    }
  });
}
