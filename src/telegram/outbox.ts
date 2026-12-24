import { z } from 'zod';
import { sendTopicMessage, TelegramSendRejected } from './get-updates.ts';
import type { TelegramBotTransport } from './get-updates.ts';

// Issue #355: one durable row per (run, binding, event, kind), delivered strictly in run sequence.
export const telegramOutboxKinds = ['plan_ready', 'status', 'pr_verified', 'completion', 'change_prompt'] as const;
export type TelegramOutboxKind = typeof telegramOutboxKinds[number];
const textLimit = 4096;
// Only these ticket buttons are projected onto the Topic card. A button absent from the ticket is never synthesized.
const cardButtonKinds = ['approve', 'reject', 'request_changes'] as const;
// #356: under the Telegram callback profile a ticket issued after approval (it carries runApprovalId) also shows `run`,
// which confirms that Run. Earlier profiles keep the #355 card.
export const callbackCardButtonKinds = [...cardButtonKinds, 'run'] as const;

const InlineButton = z.strictObject({ text: z.string().min(1).max(64), callback_data: z.string().min(1).max(64) });
export const TelegramOutboxPayload = z.strictObject({
  text: z.string().min(1).max(textLimit),
  reply_markup: z.union([
    z.strictObject({ inline_keyboard: z.array(z.array(InlineButton).min(1)).min(1).max(8) }),
    // #356: the Request changes prompt. SQL builds this payload; the reply must quote this message.
    z.strictObject({ force_reply: z.literal(true) }),
  ]).optional(),
});
export type TelegramOutboxPayload = z.infer<typeof TelegramOutboxPayload>;

type CardButton = { kind: string; label: string; callbackData: string };
export type PlanReadyCard = {
  reviewId: string;
  expiresAt: string;
  buttons: readonly CardButton[];
  status: { plan: null | { facts: { title: string; approvalCode: string; goal: readonly { id: string; title: string }[] } } };
};

// The card carries the plan facts the Owner already reviews on the CLI card. It never adds a button.
// A ticket issued to another session (the CLI ticket the binding pins) is sent as text only: its
// tokens cannot decide over Telegram, so the card shows no keyboard it could not honour.
export function planReadyPayload(card: PlanReadyCard, keyboard = true,
  kinds: readonly string[] = cardButtonKinds): TelegramOutboxPayload {
  const facts = card.status.plan?.facts;
  if (!facts) throw new Error('telegram_card_plan_missing');
  const lines = ['Plan ready for review', `Goal: ${facts.title}`, `Approval code: ${facts.approvalCode}`,
    `Tasks (${facts.goal.length}):`, ...facts.goal.map(task => `- ${task.id}: ${task.title}`),
    `Review: ${card.reviewId}`, `Expires: ${card.expiresAt}`];
  const full = lines.join('\n');
  const text = full.length <= textLimit ? full : full.slice(0, textLimit - 1) + '…';
  const buttons = !keyboard ? [] : kinds.flatMap(kind => card.buttons.filter(button => button.kind === kind)
    .map(button => ({ text: button.label, callback_data: button.callbackData })));
  return TelegramOutboxPayload.parse({ text, ...(buttons.length && { reply_markup: { inline_keyboard: [buttons] } }) });
}

export type TelegramOutboxHead =
  | { state: 'pending'; sequence: number; eventId: string; payload: TelegramOutboxPayload }
  | { state: 'delivery_unknown' | 'stale'; sequence: number };

// Durable state transitions. Implementations fence every call to the binding the row was pinned to.
export interface TelegramOutboxStore {
  // The earliest undelivered row of the run. A 'sending' row found here belongs to a dead sender
  // (the caller holds the per-bot poll lease), so the store records it as delivery_unknown.
  head(): Promise<TelegramOutboxHead | null>;
  // pending -> sending, committed before the request leaves the process. Returns the attempt id
  // that alone may finish this claim, or null when the row cannot be claimed.
  start(sequence: number): Promise<string | null>;
  // Validate the live ticket and gate under the binding lock. Commit before contacting Telegram.
  canDispatch(eventId: string, gate: () => Promise<void>): Promise<boolean>;
  finish(sequence: number, attempt: string, result: { kind: 'sent'; messageId: number } | { kind: 'released' } | { kind: 'unknown' } | { kind: 'obsolete' }): Promise<void>;
}

export type TelegramDrainResult = { sent: number[]; halted: null | { state: 'delivery_unknown' | 'stale'; sequence: number } };

export async function drainTelegramOutbox(store: TelegramOutboxStore, transport: TelegramBotTransport,
  route: { chatId: string; topicId: string }, gate: () => Promise<void>, limit = 16): Promise<TelegramDrainResult> {
  const sent: number[] = [];
  for (let index = 0; index < limit; index++) {
    const head = await store.head();
    if (!head) return { sent, halted: null };
    // Never pass a row the sender cannot account for: later rows wait for reconciliation.
    if (head.state !== 'pending') return { sent, halted: head };
    await gate();
    const attempt = await store.start(head.sequence);
    if (!attempt) throw new Error('telegram_outbox_claim_lost');
    let allowed: boolean;
    try {
      allowed = await store.canDispatch(head.eventId, gate);
    } catch (error) {
      await store.finish(head.sequence, attempt, { kind: 'released' });
      throw error;
    }
    if (!allowed) {
      await store.finish(head.sequence, attempt, { kind: 'obsolete' });
      continue;
    }
    let messageId: number;
    try {
      messageId = await sendTopicMessage(transport, route.chatId, route.topicId, head.payload.text, head.payload.reply_markup);
    } catch (error) {
      if (error instanceof TelegramSendRejected) {
        // Telegram explicitly rejected the request.
        await store.finish(head.sequence, attempt, { kind: 'released' });
        throw error;
      }
      // The request may have reached Telegram. Do not retry blindly.
      await store.finish(head.sequence, attempt, { kind: 'unknown' }).catch(() => undefined);
      throw new Error('telegram_delivery_unknown');
    }
    await store.finish(head.sequence, attempt, { kind: 'sent', messageId });
    sent.push(head.sequence);
  }
  return { sent, halted: null };
}
