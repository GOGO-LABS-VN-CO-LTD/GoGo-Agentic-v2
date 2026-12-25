import { z } from 'zod';
import type { TelegramAddress, TenantContext } from '../contracts/identity.ts';
import type { GoalPath } from '../contracts/scope.ts';
import { TelegramOutboxPayload } from '../telegram/outbox.ts';
import type { TelegramOutboxHead, TelegramOutboxKind, TelegramOutboxStore } from '../telegram/outbox.ts';
import { PolicyDenied } from './policy.ts';
import { scopeKey, transactionIO } from './postgres.ts';
import type { ConnectionBroker, Sql } from './postgres.ts';
import { lockTelegramBinding } from './telegram-binding.ts';
import type { TelegramBinding } from './telegram-binding.ts';

const access = { purpose: 'owner-review', action: 'read' } as const;
const sequence = z.coerce.number().pipe(z.int().positive());
const headRow = z.object({ sequence, state: z.enum(['pending', 'sending', 'sent', 'delivery_unknown', 'stale']), event_id: z.string().nullable(), payload: z.unknown() });

// Every call runs as the bound Owner and is fenced in SQL by the exact active route the row was pinned to.
export class PostgresTelegramOutbox implements TelegramOutboxStore {
  readonly #route: readonly string[];
  constructor(private readonly broker: ConnectionBroker, private readonly context: TenantContext,
    private readonly binding: TelegramBinding, private readonly address: TelegramAddress, private readonly path: GoalPath,
    private readonly currentCard: (sql: Sql, eventId: string) => Promise<boolean>) {
    if (context.channel !== 'gogo_telegram' || context.principal.role !== 'owner' || context.telegram?.botId !== address.botId) {
      throw new Error('telegram_poll_binding_mismatch');
    }
    this.#route = [binding.bindingId, scopeKey(path.scope), path.goalId, address.chatId, address.topicId, address.userId, binding.reviewRef];
  }

  #run<T>(work: (sql: Sql) => Promise<T>) {
    return this.broker.run(this.context, access, work);
  }

  async queuedEvents(): Promise<Set<string>> {
    const { rows } = await this.#run(sql => sql.query('SELECT event_id,kind FROM v2.telegram_outbox_events($1,$2,$3,$4,$5,$6,$7)',
      [...this.#route]));
    return new Set(rows.map(row => `${z.string().parse(row.kind)}:${z.string().parse(row.event_id)}`));
  }

  async enqueue(eventId: string, kind: TelegramOutboxKind, payload: TelegramOutboxPayload): Promise<number | null> {
    const body = TelegramOutboxPayload.parse(payload);
    const { rows } = await this.#run(sql => sql.query(
      'SELECT v2.enqueue_telegram_outbox($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)::text AS sequence',
      [...this.#route, eventId, kind, body]));
    return rows[0]?.sequence == null ? null : sequence.parse(rows[0].sequence);
  }

  async head(): Promise<TelegramOutboxHead | null> {
    const { rows } = await this.#run(sql => sql.query('SELECT sequence::text,state,event_id,payload FROM v2.telegram_outbox_head($1,$2,$3,$4,$5,$6,$7)',
      [...this.#route]));
    if (!rows[0]) return null;
    const head = headRow.parse(rows[0]);
    if (head.state === 'pending') return { state: 'pending', sequence: head.sequence, eventId: z.string().parse(head.event_id), payload: TelegramOutboxPayload.parse(head.payload) };
    if (head.state === 'delivery_unknown' || head.state === 'stale') return { state: head.state, sequence: head.sequence };
    throw new Error('telegram_outbox_state');
  }

  async start(position: number): Promise<string | null> {
    const { rows } = await this.#run(sql => sql.query('SELECT v2.start_telegram_outbox_send($1,$2,$3,$4,$5,$6,$7,$8)::text AS attempt',
      [...this.#route, position]));
    return z.uuid().nullable().parse(rows[0]?.attempt ?? null);
  }

  async canDispatch(eventId: string, gate: () => Promise<void>) {
    try {
      return await this.#run(async sql => {
        await lockTelegramBinding(sql, this.binding, this.address, this.path);
        if (!await this.currentCard(sql, eventId)) return false;
        await transactionIO(gate);
        return true;
      });
    } catch (error) {
      // Policy denials roll back their transaction and record the audit before the attempt is finished.
      if (error instanceof PolicyDenied && error.code === 'grant_invalid_or_expired') return false;
      throw error;
    }
  }

  async finish(position: number, attempt: string,
    result: { kind: 'sent'; messageId: number } | { kind: 'released' } | { kind: 'unknown' } | { kind: 'obsolete' }) {
    const { rows } = await this.#run(sql => sql.query('SELECT v2.finish_telegram_outbox_send($1,$2,$3,$4,$5,$6,$7) AS finished',
      [this.binding.bindingId, scopeKey(this.path.scope), this.path.goalId, position, result.kind,
        result.kind === 'sent' ? result.messageId : null, z.uuid().parse(attempt)]));
    if (rows[0]?.finished !== true) throw new Error('telegram_outbox_claim_lost');
  }
}
