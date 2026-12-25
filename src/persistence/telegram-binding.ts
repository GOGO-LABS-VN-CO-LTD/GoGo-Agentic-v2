import { z } from 'zod';
import type { TelegramAddress } from '../contracts/identity.ts';
import { DomainDenial, GoalPathSchema, id } from '../contracts/scope.ts';
import type { GoalPath, Product } from '../contracts/scope.ts';
import { requireTransaction, scopeKey } from './postgres.ts';
import type { Sql } from './postgres.ts';

export type TelegramBinding = { bindingId: string; path: GoalPath; reviewRef: string };
export type TelegramReadBinding = Omit<TelegramBinding, 'reviewRef'> & { reviewRef: string | null };
export class TelegramSenderDenied extends DomainDenial {
  constructor() { super('review_topic_mismatch'); }
}
const row = z.object({ binding_id: id, goal_id: id, review_ref: z.string().min(1) });

export async function resolveTelegramBinding(sql: Sql, environmentId: string, scope: Product,
  address: TelegramAddress): Promise<TelegramBinding | null> {
  requireTransaction(sql);
  const { rows } = await sql.query(`SELECT binding_id,goal_id,review_ref FROM v2.telegram_bindings
    WHERE (environment_id,bot_id,chat_id,topic_id,scope_id)=($1,$2,$3,$4,$5)
      AND active AND $6 = ANY(allowed_user_ids) LIMIT 2`,
  [environmentId, address.botId, address.chatId, address.topicId, scopeKey(scope), address.userId]);
  if (!rows.length) return null;
  if (rows.length !== 1) throw new Error('telegram_binding_ambiguous');
  const binding = row.parse(rows[0]);
  return { bindingId: binding.binding_id, reviewRef: binding.review_ref,
    path: GoalPathSchema.parse({ scope, goalId: binding.goal_id }) };
}

export function lockTelegramBinding(sql: Sql, binding: TelegramBinding, address: TelegramAddress, path: GoalPath,
  access?: 'command'): Promise<void>;
export function lockTelegramBinding(sql: Sql, binding: TelegramReadBinding, address: TelegramAddress, path: GoalPath,
  access: 'read'): Promise<void>;
export async function lockTelegramBinding(sql: Sql, binding: TelegramReadBinding, address: TelegramAddress, path: GoalPath,
  access: 'command' | 'read' = 'command') {
  requireTransaction(sql);
  const { rows } = await sql.query(access === 'read'
    ? 'SELECT v2.lock_telegram_binding_for_read($1,$2,$3,$4,$5,$6,$7,$8) AS active'
    : 'SELECT v2.lock_telegram_binding($1,$2,$3,$4,$5,$6,$7,$8) AS active',
    [binding.bindingId, scopeKey(path.scope), path.goalId, address.botId, address.chatId, address.topicId, address.userId, binding.reviewRef]);
  const active = z.boolean().parse(rows[0]?.active);
  if (!active) throw new TelegramSenderDenied();
}
