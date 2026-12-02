import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import { canonicalDigest, sha256 } from '../contracts/digests.ts';
import type { Event } from '../contracts/domain.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { requireTransaction, scopeKey } from './postgres.ts';
import type { ConnectionBroker, ConnectionPool, Sql } from './postgres.ts';

const access = { purpose: 'owner-review', action: 'read' } as const;
const offset = z.coerce.number().pipe(z.int().nonnegative());
const receipt = z.object({ disposition: z.enum(['bot_origin', 'rejected', 'reply', 'command']), event_id: z.string().nullable() });
type DiscardDisposition = Exclude<z.infer<typeof receipt>['disposition'], 'command'>;

type Lease = { offset: number; epoch: string; generation: string };
export type TelegramPollUpdate = Omit<Lease, 'offset'> & { botId: string; updateId: number; redelivery?: boolean };
export type TelegramPollReset = { expectedOffset: number; targetOffset: number; reason: string };

export function telegramReviewCommandId(botId: string, updateId: number, generation = '0') {
  return canonicalDigest({ source: 'telegram-review-replay', botId, updateId, ...(generation !== '0' && { generation }) });
}

export async function recordTelegramUpdate(sql: Sql, context: TenantContext, update: TelegramPollUpdate, result: Event | DiscardDisposition) {
  requireTransaction(sql);
  const { botId, epoch, generation, updateId } = update;
  const event = typeof result === 'string' ? null : result;
  const disposition = typeof result === 'string' ? result : 'command';
  if (context.telegram?.botId !== botId || (event && event.commandId !== telegramReviewCommandId(botId, updateId, generation))) {
    throw new Error('telegram_poll_binding_mismatch');
  }
  const advanced = await sql.query(`UPDATE v2.telegram_polls SET next_offset=$3
    WHERE bot_id=$1 AND epoch=$2 AND state='ready' AND next_offset <= $4 AND generation=$5`,
    [botId, epoch, updateId + 1, updateId, generation]);
  if (advanced.rowCount !== 1) {
    const prior = await readUpdate(sql, botId, generation, updateId);
    if (prior && prior.disposition === disposition && prior.event_id === (event?.eventId ?? null)) return;
    throw new Error('telegram_poll_cursor_conflict');
  }
  await sql.query(`INSERT INTO v2.telegram_updates (bot_id,update_id,scope_id,disposition,goal_id,command_id,event_id,generation)
    VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, [botId, updateId, scopeKey(context.principal.scope), disposition,
    event?.path.goalId ?? null, event?.commandId ?? null, event?.eventId ?? null, generation]);
}

async function readUpdate(sql: Sql, botId: string, generation: string, updateId: number) {
  const { rows } = await sql.query('SELECT disposition,event_id FROM v2.telegram_updates WHERE (bot_id,generation,update_id)=($1,$2,$3)',
    [botId, generation, updateId]);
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

  async #withLock<T>(work: () => Promise<T>): Promise<T> {
    const lock = await this.pool.connect();
    try {
      const { rows } = await lock.query("SELECT pg_try_advisory_lock(hashtextextended('telegram-poll:' || $1,0)) AS acquired",
        [this.#botId]);
      if (rows[0]?.acquired !== true) throw new Error('telegram_poll_busy');
      return await work();
    } finally {
      // Closing the dedicated connection releases the session lock on every exit path.
      lock.release(true);
    }
  }

  run<T>(work: (poll: Lease & { nonce: string }) => Promise<T>): Promise<T> {
    return this.#withLock(async () => {
      const nonce = randomUUID();
      const lease = await this.broker.run(this.context, access, async sql => {
        await sql.query('INSERT INTO v2.telegram_polls (bot_id,scope_id) VALUES ($1,$2) ON CONFLICT (bot_id) DO NOTHING',
          [this.#botId, scopeKey(this.context.principal.scope)]);
        const { rows } = await sql.query(`UPDATE v2.telegram_polls SET state='open',epoch=epoch+1,request_digest=decode($2,'hex')
          WHERE bot_id=$1 AND state='ready' RETURNING next_offset,epoch::text,generation::text`, [this.#botId, sha256(nonce)]);
        if (!rows[0]) throw new Error('telegram_poll_unresolved');
        return { offset: offset.parse(rows[0].next_offset), epoch: z.string().parse(rows[0].epoch),
          generation: z.string().parse(rows[0].generation) };
      });
      return work({ ...lease, nonce });
    });
  }

  async finishRequest(poll: { offset: number; epoch: string; nonce: string }, state: 'success' | 'rejected' | 'conflict') {
    await this.broker.run(this.context, access, async sql => {
      const { rows } = await sql.query('SELECT v2.finish_telegram_poll($1,$2,$3,$4,$5) AS finished',
        [this.#botId, poll.epoch, poll.offset, poll.nonce, state]);
      if (rows[0]?.finished !== true) throw new Error('telegram_poll_cursor_conflict');
    });
  }

  async markCursorConflict(poll: Lease): Promise<never> {
    await this.broker.run(this.context, access, async sql => {
      const result = await sql.query(`UPDATE v2.telegram_polls SET state='conflict'
        WHERE bot_id=$1 AND epoch=$2 AND state='ready'`, [this.#botId, poll.epoch]);
      if (result.rowCount !== 1) throw new Error('telegram_poll_cursor_conflict');
    });
    throw new Error('telegram_poll_cursor_conflict');
  }

  reset({ expectedOffset, targetOffset, reason }: TelegramPollReset) {
    return this.broker.run(this.context, access, async sql => {
      const { rows } = await sql.query('SELECT v2.reset_telegram_poll($1,$2,$3,$4)::text AS epoch',
        [this.#botId, expectedOffset, targetOffset, reason]);
      if (rows[0]?.epoch === '-1') throw new Error('telegram_poll_busy');
      if (rows[0]?.epoch == null) throw new Error('telegram_poll_reset_refused');
      return { status: 'reset', offset: targetOffset, epoch: z.string().parse(rows[0].epoch) };
    });
  }

  readUpdate(update: TelegramPollUpdate) {
    return this.broker.run(this.context, access, sql => readUpdate(sql, this.#botId, update.generation, update.updateId));
  }

  discard(update: TelegramPollUpdate, disposition: DiscardDisposition) {
    return this.broker.run(this.context, access, sql => recordTelegramUpdate(sql, this.context, update, disposition));
  }
}
