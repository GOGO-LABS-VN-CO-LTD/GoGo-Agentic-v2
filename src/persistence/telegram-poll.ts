import { z } from 'zod';
import { canonicalDigest } from '../contracts/digests.ts';
import type { Event } from '../contracts/domain.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { requireTransaction, scopeKey } from './postgres.ts';
import type { ConnectionBroker, ConnectionPool, Sql } from './postgres.ts';

const access = { purpose: 'owner-review', action: 'read' } as const;
const offset = z.coerce.number().pipe(z.int().nonnegative());
const receipt = z.object({ disposition: z.enum(['bot_origin', 'command']), event_id: z.string().nullable() });

export type TelegramPollUpdate = { botId: string; epoch: string; updateId: number };

export function telegramReviewCommandId(botId: string, updateId: number) {
  return canonicalDigest({ source: 'telegram-review-replay', botId, updateId });
}

export async function recordTelegramUpdate(sql: Sql, context: TenantContext, update: TelegramPollUpdate, event?: Event) {
  requireTransaction(sql);
  const { botId, epoch, updateId } = update;
  if (context.telegram?.botId !== botId || (event && event.commandId !== telegramReviewCommandId(botId, updateId))) {
    throw new Error('telegram_poll_binding_mismatch');
  }
  const advanced = await sql.query(`UPDATE v2.telegram_polls SET next_offset=$3
    WHERE bot_id=$1 AND epoch=$2 AND state='ready' AND next_offset <= $4`, [botId, epoch, updateId + 1, updateId]);
  if (advanced.rowCount !== 1) {
    const prior = await readUpdate(sql, botId, updateId);
    if (prior && prior.disposition === (event ? 'command' : 'bot_origin') && prior.event_id === (event?.eventId ?? null)) return;
    throw new Error('telegram_poll_cursor_conflict');
  }
  await sql.query(`INSERT INTO v2.telegram_updates (bot_id,update_id,scope_id,disposition,goal_id,command_id,event_id)
    VALUES ($1,$2,$3,$4,$5,$6,$7)`, [botId, updateId, scopeKey(context.principal.scope), event ? 'command' : 'bot_origin',
    event?.path.goalId ?? null, event?.commandId ?? null, event?.eventId ?? null]);
}

async function readUpdate(sql: Sql, botId: string, updateId: number) {
  const { rows } = await sql.query('SELECT disposition,event_id FROM v2.telegram_updates WHERE (bot_id,update_id)=($1,$2)',
    [botId, updateId]);
  return rows[0] && receipt.parse(rows[0]);
}

export class TelegramPoll {
  readonly #botId: string;

  constructor(private readonly pool: ConnectionPool, private readonly broker: ConnectionBroker, private readonly context: TenantContext) {
    if (context.channel !== 'gogo_telegram' || context.principal.role !== 'owner' || !context.telegram) {
      throw new Error('telegram_poll_binding_mismatch');
    }
    this.#botId = context.telegram.botId;
  }

  async run<T>(work: (poll: { offset: number; epoch: string }) => Promise<T>): Promise<T> {
    const lock = await this.pool.connect();
    try {
      const { rows } = await lock.query("SELECT pg_try_advisory_lock(hashtextextended('telegram-poll:' || $1,0)) AS acquired",
        [this.#botId]);
      if (rows[0]?.acquired !== true) throw new Error('telegram_poll_busy');
      const lease = await this.broker.run(this.context, access, async sql => {
        await sql.query('INSERT INTO v2.telegram_polls (bot_id,scope_id) VALUES ($1,$2) ON CONFLICT (bot_id) DO NOTHING',
          [this.#botId, scopeKey(this.context.principal.scope)]);
        const { rows } = await sql.query(`UPDATE v2.telegram_polls SET state='open',epoch=epoch+1
          WHERE bot_id=$1 AND state='ready' RETURNING next_offset,epoch::text`, [this.#botId]);
        if (!rows[0]) throw new Error('telegram_poll_unresolved');
        return { offset: offset.parse(rows[0].next_offset), epoch: z.string().parse(rows[0].epoch) };
      });
      return await work(lease);
    } finally {
      // Closing the dedicated connection releases the session lock on every exit path.
      lock.release(true);
    }
  }

  async finishRequest(poll: { offset: number; epoch: string }, state: 'success' | 'rejected' | 'conflict') {
    await this.broker.run(this.context, access, async sql => {
      const result = await sql.query(`UPDATE v2.telegram_polls SET state=$3,
        confirmed_offset=CASE WHEN $4 THEN $5 ELSE confirmed_offset END
        WHERE bot_id=$1 AND epoch=$2 AND state='open' AND next_offset=$5`,
      [this.#botId, poll.epoch, state === 'conflict' ? 'conflict' : 'ready', state === 'success', poll.offset]);
      if (result.rowCount !== 1) throw new Error('telegram_poll_cursor_conflict');
    });
  }

  readUpdate(updateId: number) {
    return this.broker.run(this.context, access, sql => readUpdate(sql, this.#botId, updateId));
  }

  ignore(update: TelegramPollUpdate) {
    return this.broker.run(this.context, access, sql => recordTelegramUpdate(sql, this.context, update));
  }
}
