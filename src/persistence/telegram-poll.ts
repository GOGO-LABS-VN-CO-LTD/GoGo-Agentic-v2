import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import { canonicalDigest, sha256 } from '../contracts/digests.ts';
import type { Event } from '../contracts/domain.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { DomainDenial } from '../contracts/scope.ts';
import { requireTransaction, scopeKey } from './postgres.ts';
import type { ConnectionBroker, ConnectionPool, Sql } from './postgres.ts';
import { lockTelegramBinding } from './telegram-binding.ts';
import type { TelegramBinding } from './telegram-binding.ts';

const ownerAccess = { purpose: 'owner-review', action: 'read' } as const;
const pollAccess = { purpose: 'telegram-poll', action: 'read' } as const;
const offset = z.coerce.number().pipe(z.int().nonnegative());
const receipt = z.object({ disposition: z.enum(['bot_origin', 'rejected', 'reply', 'reply_pending', 'blocked_before_send', 'send_rejected', 'command']), event_id: z.string().nullable() });
export type TelegramUpdateDisposition = z.infer<typeof receipt>['disposition'];
type DiscardDisposition = 'bot_origin' | 'rejected' | 'reply' | 'reply_pending';

type Lease = { offset: number; epoch: string; generation: string };
// `replyTo` is the message id a Topic reply answers, read from the delivered update by the trusted poll entry.
export type TelegramPollUpdate = Omit<Lease, 'offset'> & {
  botId: string; updateId: number; redelivery?: boolean; binding?: TelegramBinding; replyTo?: number;
};
export type TelegramPollReset = { expectedOffset: number; targetOffset: number; reason: string };
// #356: what the poll entry read from a fetched callback or Topic reply, kept as digests. Recorded by the operator
// before dispatch; a Telegram decision is authorized only for an update recorded here.
export type TelegramReceivedUpdate = { senderId: string; chatId: string; topicId: string } & (
  { kind: 'callback'; dataDigest: string } | { kind: 'reply'; replyTo: number; textDigest: string });
const receivedRow = z.object({ command_id: z.string(), sender_id: z.string(), chat_id: z.string(), topic_id: z.string(),
  kind: z.enum(['callback', 'reply']), data_digest: z.string().nullable(), reply_to: z.coerce.number().nullable(),
  text_digest: z.string().nullable() });
export class TelegramTicketDenied extends DomainDenial {}

export function telegramReviewCommandId(botId: string, updateId: number, generation = '0') {
  return canonicalDigest({ source: 'telegram-review-replay', botId, updateId, ...(generation !== '0' && { generation }) });
}

type TelegramCommandReceipt = Pick<Event, 'path' | 'commandId' | 'eventId'>;

export async function recordTelegramUpdate(sql: Sql, context: TenantContext, update: TelegramPollUpdate, event: TelegramCommandReceipt) {
  requireTransaction(sql);
  const { botId, generation, updateId } = update;
  if (context.telegram?.botId !== botId || event.commandId !== telegramReviewCommandId(botId, updateId, generation) || !update.binding) {
    throw new Error('telegram_poll_binding_mismatch');
  }
  await lockTelegramBinding(sql, update.binding, context.telegram, event.path);
  return writeUpdate(sql, scopeKey(context.principal.scope), update, 'command', event);
}

async function writeUpdate(sql: Sql, scope: string, update: TelegramPollUpdate, disposition: 'command' | DiscardDisposition,
  event?: TelegramCommandReceipt) {
  const { botId, epoch, generation, updateId } = update;
  const advanced = await sql.query(`UPDATE v2.telegram_polls SET next_offset=$3
    WHERE bot_id=$1 AND epoch=$2 AND state='ready' AND next_offset <= $4 AND generation=$5`,
    [botId, epoch, updateId + 1, updateId, generation]);
  if (advanced.rowCount !== 1) {
    const prior = await readUpdate(sql, botId, generation, updateId);
    if (prior && prior.disposition === disposition && prior.event_id === (event?.eventId ?? null)) return;
    throw new Error('telegram_poll_cursor_conflict');
  }
  await sql.query(`INSERT INTO v2.telegram_updates (bot_id,update_id,scope_id,disposition,goal_id,command_id,event_id,generation)
    VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, [botId, updateId, scope, disposition,
    event?.path.goalId ?? null, event?.commandId ?? null, event?.eventId ?? null, generation]);
}

async function readUpdate(sql: Sql, botId: string, generation: string, updateId: number) {
  const { rows } = await sql.query('SELECT disposition,event_id FROM v2.telegram_updates WHERE (bot_id,generation,update_id)=($1,$2,$3)',
    [botId, generation, updateId]);
  return rows[0] && receipt.parse(rows[0]);
}

export class TelegramPoll {
  constructor(private readonly pool: ConnectionPool, private readonly broker: ConnectionBroker,
    private readonly context: TenantContext, private readonly botId: string) {
    if (context.channel !== 'worker' || context.principal.role !== 'service') {
      throw new Error('telegram_poll_binding_mismatch');
    }
  }

  withBot<T>(work: (sql: Sql) => Promise<T>) {
    return this.broker.run(this.context, pollAccess, async sql => {
      await sql.query("SELECT set_config('v2.telegram_bot', $1, true)", [this.botId]);
      const { rows } = await sql.query('SELECT v2.telegram_poll_operator($1,$2) AS allowed',
        [scopeKey(this.context.principal.scope), this.botId]);
      if (rows[0]?.allowed !== true) throw new Error('telegram_poll_operator_denied');
      return work(sql);
    });
  }

  async #withLock<T>(work: () => Promise<T>): Promise<T> {
    const lock = await this.pool.connect();
    try {
      const { rows } = await lock.query("SELECT pg_try_advisory_lock(hashtextextended('telegram-poll:' || $1,0)) AS acquired",
        [this.botId]);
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
      const lease = await this.withBot(async sql => {
        await sql.query('INSERT INTO v2.telegram_polls (bot_id,scope_id) VALUES ($1,$2) ON CONFLICT (bot_id) DO NOTHING',
          [this.botId, scopeKey(this.context.principal.scope)]);
        const { rows } = await sql.query(`UPDATE v2.telegram_polls SET state='open',epoch=epoch+1,request_digest=decode($2,'hex')
          WHERE bot_id=$1 AND state='ready' RETURNING next_offset,epoch::text,generation::text`, [this.botId, sha256(nonce)]);
        if (!rows[0]) throw new Error('telegram_poll_unresolved');
        return { offset: offset.parse(rows[0].next_offset), epoch: z.string().parse(rows[0].epoch),
          generation: z.string().parse(rows[0].generation) };
      });
      return work({ ...lease, nonce });
    });
  }

  async finishRequest(poll: { offset: number; epoch: string; nonce: string }, state: 'success' | 'rejected' | 'conflict') {
    await this.withBot(async sql => {
      const { rows } = await sql.query('SELECT v2.finish_telegram_poll($1,$2,$3,$4,$5) AS finished',
        [this.botId, poll.epoch, poll.offset, poll.nonce, state]);
      if (rows[0]?.finished !== true) throw new Error('telegram_poll_cursor_conflict');
    });
  }

  async markCursorConflict(poll: Lease): Promise<never> {
    await this.withBot(async sql => {
      const result = await sql.query(`UPDATE v2.telegram_polls SET state='conflict'
        WHERE bot_id=$1 AND epoch=$2 AND state='ready'`, [this.botId, poll.epoch]);
      if (result.rowCount !== 1) throw new Error('telegram_poll_cursor_conflict');
    });
    throw new Error('telegram_poll_cursor_conflict');
  }

  readUpdate(update: TelegramPollUpdate) {
    return this.withBot(sql => readUpdate(sql, this.botId, update.generation, update.updateId));
  }

  // Record a fetched update before it is dispatched. A redelivered update keeps its first record, which must match.
  receive(update: TelegramPollUpdate, received: TelegramReceivedUpdate) {
    if (update.botId !== this.botId) throw new Error('telegram_poll_binding_mismatch');
    const commandId = telegramReviewCommandId(update.botId, update.updateId, update.generation);
    const row = { command_id: commandId, sender_id: received.senderId, chat_id: received.chatId, topic_id: received.topicId,
      kind: received.kind, data_digest: received.kind === 'callback' ? received.dataDigest : null,
      reply_to: received.kind === 'reply' ? received.replyTo : null, text_digest: received.kind === 'reply' ? received.textDigest : null };
    return this.withBot(async sql => {
      await sql.query(`INSERT INTO v2.telegram_received_updates (bot_id,generation,update_id,scope_id,epoch,command_id,sender_id,
          chat_id,topic_id,kind,data_digest,reply_to,text_digest) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
        ON CONFLICT (bot_id,generation,update_id) DO NOTHING`, [this.botId, update.generation, update.updateId,
        scopeKey(this.context.principal.scope), update.epoch, row.command_id, row.sender_id, row.chat_id, row.topic_id, row.kind,
        row.data_digest, row.reply_to, row.text_digest]);
      const { rows } = await sql.query(`SELECT command_id,sender_id,chat_id,topic_id,kind,data_digest,reply_to,text_digest
        FROM v2.telegram_received_updates WHERE (bot_id,generation,update_id)=($1,$2,$3)`, [this.botId, update.generation, update.updateId]);
      const saved = receivedRow.safeParse(rows[0]).data;
      if (!saved || canonicalDigest(saved) !== canonicalDigest(row)) throw new Error('telegram_poll_cursor_conflict');
    });
  }

  discardIn(sql: Sql, update: TelegramPollUpdate, disposition: DiscardDisposition) {
    requireTransaction(sql);
    if (update.botId !== this.botId) throw new Error('telegram_poll_binding_mismatch');
    return writeUpdate(sql, scopeKey(this.context.principal.scope), update, disposition);
  }

  async finishReplyIn(sql: Sql, update: TelegramPollUpdate, outcome: 'reply' | 'blocked_before_send' | 'send_rejected') {
    requireTransaction(sql);
    if (update.botId !== this.botId) throw new Error('telegram_poll_binding_mismatch');
    const result = await sql.query(`UPDATE v2.telegram_updates SET disposition=$4
      WHERE (bot_id,generation,update_id)=($1,$2,$3) AND disposition='reply_pending'`,
    [this.botId, update.generation, update.updateId, outcome]);
    if (result.rowCount !== 1) throw new Error('telegram_poll_cursor_conflict');
  }

  discard(update: TelegramPollUpdate, disposition: DiscardDisposition) {
    return this.withBot(sql => this.discardIn(sql, update, disposition));
  }
}

export function resetTelegramPoll(broker: ConnectionBroker, context: TenantContext, { expectedOffset, targetOffset, reason }: TelegramPollReset) {
  if (context.channel !== 'gogo_telegram' || context.principal.role !== 'owner' || !context.telegram) {
    throw new Error('telegram_poll_binding_mismatch');
  }
  const { botId } = context.telegram;
  return broker.run(context, ownerAccess, async sql => {
    const { rows } = await sql.query('SELECT v2.reset_telegram_poll($1,$2,$3,$4)::text AS epoch',
      [botId, expectedOffset, targetOffset, reason]);
    if (rows[0]?.epoch === '-1') throw new Error('telegram_poll_busy');
    if (rows[0]?.epoch == null) throw new Error('telegram_poll_reset_refused');
    return { status: 'reset', offset: targetOffset, epoch: z.string().parse(rows[0].epoch) };
  });
}
