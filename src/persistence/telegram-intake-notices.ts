import { z } from 'zod';
import type { TenantContext } from '../contracts/identity.ts';
import { GoalPathSchema, id, sameScope } from '../contracts/scope.ts';
import type { GoalPath, Product } from '../contracts/scope.ts';
import { TelegramOutboxPayload } from '../telegram/outbox.ts';
import type { TelegramOutboxHead, TelegramOutboxStore } from '../telegram/outbox.ts';
import { BlockReasonSchema } from '../temporal/workflows/schema.ts';
import type { WorkflowNotice } from '../temporal/store.ts';
import { scopeKey, transactionIO } from './postgres.ts';
import type { ConnectionBroker } from './postgres.ts';
import type { TelegramPoll } from './telegram-poll.ts';

// I6d 5c-2a (#574, tgp1b-i6d5c-shape.md "5c-2" notice row; migration 0136): the durable Telegram receiver of a workflow
// block notice on an intake Goal, and its sender. The producer runs as the control worker on its notice relay purpose:
// it enqueues one `status` row for the committed notice event (text built in SQL from the stored code), to the Goal's
// active intake binding and route Owner, and resolves only after that row committed. The sender runs as the poll
// operator under the bot's poll lease and drains those rows in Goal sequence (telegram/outbox.ts drainTelegramOutbox).
const relayAccess = { purpose: 'jobs', action: 'read' } as const;
const sequence = z.coerce.number().pipe(z.int().positive());
const binding = z.string().regex(/^g5-telegram-intake-goal-[0-9a-f]{64}$/u);
const telegramId = z.string().regex(/^-?[1-9][0-9]{0,19}$/u);

// Resolves after the row (new or the retry's own) committed. No active intake binding to the route Owner: nothing is
// written and the relay keeps the event unacknowledged. A source mismatch raises from the definer.
export async function enqueueTelegramWorkflowNotice(broker: ConnectionBroker, worker: TenantContext, product: Product,
  notice: WorkflowNotice): Promise<number> {
  const path = GoalPathSchema.parse(notice.path);
  if (worker.channel !== 'worker' || worker.principal.role !== 'service' || !sameScope(path.scope, product)) {
    throw new Error('telegram_notice_scope');
  }
  const values = [scopeKey(path.scope), path.goalId, id.parse(notice.eventId), BlockReasonSchema.parse(notice.code)];
  const { rows } = await broker.run(worker, relayAccess, sql => sql.query(
    'SELECT v2.enqueue_telegram_workflow_notice($1,$2,$3,$4)::text AS sequence', values));
  if (rows[0]?.sequence == null) throw new Error('telegram_notice_unbound');
  return sequence.parse(rows[0].sequence);
}

export type TelegramIntakeNoticeRoute = Readonly<{ path: GoalPath; bindingId: string; chatId: string; topicId: string }>;
const goalRow = z.object({ goal_id: id, binding_id: binding, chat_id: telegramId, topic_id: telegramId });

// The next page of this bot's intake Goals with a `status` row to send or to account for, after `after` (a Goal ID).
export async function pendingTelegramIntakeNotices(poll: TelegramPoll, product: Product, after: string): Promise<TelegramIntakeNoticeRoute[]> {
  const { rows } = await poll.withBot(sql => sql.query('SELECT goal_id,binding_id,chat_id,topic_id FROM v2.telegram_intake_notice_goals($1)',
    [after]));
  return rows.map(row => {
    const parsed = goalRow.parse(row);
    return Object.freeze({ path: GoalPathSchema.parse({ scope: product, goalId: parsed.goal_id }), bindingId: parsed.binding_id,
      chatId: parsed.chat_id, topicId: parsed.topic_id });
  });
}

const headRow = z.object({ sequence, state: z.enum(['pending', 'sending', 'sent', 'delivery_unknown', 'stale']),
  event_id: z.string().nullable(), payload: z.unknown() });

// One Goal's `status` rows, every call fenced in SQL by the poll operator of the bot and the binding the row was
// pinned to (0136). The caller holds the bot's poll lease (TelegramPoll.exclusive), so a row still 'sending' at the head
// belongs to a dead sender and becomes delivery_unknown.
export class PostgresTelegramIntakeNotices implements TelegramOutboxStore {
  readonly #route: readonly string[];
  readonly #claims = new Map<number, string>();
  constructor(private readonly poll: TelegramPoll, private readonly route: TelegramIntakeNoticeRoute) {
    this.#route = [scopeKey(route.path.scope), route.path.goalId, binding.parse(route.bindingId), telegramId.parse(route.chatId),
      telegramId.parse(route.topicId)];
  }

  async head(): Promise<TelegramOutboxHead | null> {
    const { rows } = await this.poll.withBot(sql => sql.query(
      'SELECT sequence::text,state,event_id,payload FROM v2.telegram_intake_notice_head($1,$2,$3,$4,$5)', [...this.#route]));
    if (!rows[0]) return null;
    const head = headRow.parse(rows[0]);
    if (head.state === 'pending') {
      return { state: 'pending', sequence: head.sequence, eventId: id.parse(head.event_id), payload: TelegramOutboxPayload.parse(head.payload) };
    }
    if (head.state === 'delivery_unknown' || head.state === 'stale') return { state: head.state, sequence: head.sequence };
    throw new Error('telegram_outbox_state');
  }

  async start(position: number): Promise<string | null> {
    const { rows } = await this.poll.withBot(sql => sql.query(
      'SELECT v2.start_telegram_intake_notice($1,$2,$3,$4,$5,$6)::text AS attempt', [...this.#route, position]));
    const attempt = z.uuid().nullable().parse(rows[0]?.attempt ?? null);
    if (attempt) this.#claims.set(position, attempt);
    return attempt;
  }

  // The claimed row is still this sender's and the binding current; the gate is read inside the same transaction,
  // which holds the route and the binding until commit, before any request leaves the process. A pin that is no longer
  // current (NULL from 0136) is 'retry': the row waits for its pin, never obsolete after the relay ACKed it upstream.
  async canDispatch(eventId: string, gate: () => Promise<void>): Promise<boolean | 'retry'> {
    const [position, attempt] = [...this.#claims].at(-1) ?? [];
    if (position === undefined || attempt === undefined) return false;
    return this.poll.withBot(async sql => {
      const { rows } = await sql.query('SELECT v2.telegram_intake_notice_dispatch($1,$2,$3,$4,$5,$6,$7,$8) AS allowed',
        [...this.#route, position, id.parse(eventId), attempt]);
      const allowed = rows[0]?.allowed;
      if (allowed === null) return 'retry';
      if (allowed !== true) return false;
      await transactionIO(gate);
      return true;
    });
  }

  async finish(position: number, attempt: string,
    result: { kind: 'sent'; messageId: number } | { kind: 'released' } | { kind: 'unknown' } | { kind: 'obsolete' }) {
    const [scope, goal, bindingId] = this.#route;
    const { rows } = await this.poll.withBot(sql => sql.query('SELECT v2.finish_telegram_intake_notice($1,$2,$3,$4,$5,$6,$7) AS finished',
      [scope, goal, bindingId, position, result.kind, result.kind === 'sent' ? result.messageId : null, z.uuid().parse(attempt)]));
    this.#claims.delete(position);
    if (rows[0]?.finished !== true) throw new Error('telegram_outbox_claim_lost');
  }
}
