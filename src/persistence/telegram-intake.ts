import { z } from 'zod';
import { canonicalDigest } from '../contracts/digests.ts';
import { TelegramAddressSchema } from '../contracts/identity.ts';
import type { Product } from '../contracts/scope.ts';
import { id, ProductSchema } from '../contracts/scope.ts';
import { requireTransaction, scopeKey } from './postgres.ts';
import type { Sql } from './postgres.ts';

// A commissioned route lets the host poll accept a new request before any Goal or Topic binding exists.
// One active route per (environment, bot, chat). It names the Owner, the Product and the repository scope.
export const TelegramIntakeRouteSchema = z.strictObject({
  routeId: id,
  scope: ProductSchema,
  botId: TelegramAddressSchema.shape.botId,
  chatId: TelegramAddressSchema.shape.chatId,
  ownerUserId: TelegramAddressSchema.shape.userId,
  repository: z.string().regex(/^[A-Za-z0-9_.-]{1,100}\/[A-Za-z0-9_.-]{1,100}$/u),
  baseRef: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9_./-]{0,254}$/u),
  allowedPaths: z.array(z.string().regex(/^(?:\.|[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)*)$/u)).min(1).max(32),
});
export type TelegramIntakeRoute = z.infer<typeof TelegramIntakeRouteSchema>;

export function telegramIntakeRouteId(environmentId: string, scope: Product, botId: string, chatId: string) {
  return 'g5-telegram-intake-' + canonicalDigest({ environmentId, scope: scopeKey(scope), botId, chatId });
}

const routeRow = z.object({
  route_id: id, owner_user_id: z.string(), repository: z.string(), base_ref: z.string(), allowed_paths: z.array(z.string()),
});

// Runs under the telegram-poll operator. RLS shows only active routes of this environment, bot and scope.
export async function resolveTelegramIntakeRoute(sql: Sql, environmentId: string, scope: Product,
  { botId, chatId }: { botId: string; chatId: string }): Promise<TelegramIntakeRoute | null> {
  requireTransaction(sql);
  const { rows } = await sql.query(`SELECT route_id,owner_user_id,repository,base_ref,allowed_paths FROM v2.telegram_intake_routes
    WHERE (environment_id,bot_id,chat_id,scope_id)=($1,$2,$3,$4) AND active LIMIT 2`,
  [environmentId, botId, chatId, scopeKey(scope)]);
  if (!rows.length) return null;
  if (rows.length !== 1) throw new Error('telegram_intake_route_ambiguous');
  const row = routeRow.parse(rows[0]);
  return TelegramIntakeRouteSchema.parse({ routeId: row.route_id, scope, botId, chatId, ownerUserId: row.owner_user_id,
    repository: row.repository, baseRef: row.base_ref, allowedPaths: row.allowed_paths });
}

// Any active Goal binding owns its Topic: text there is that Goal's conversation, never a new request.
export async function telegramTopicBound(sql: Sql, environmentId: string, scope: Product,
  { botId, chatId, topicId }: { botId: string; chatId: string; topicId: string }) {
  requireTransaction(sql);
  const { rows } = await sql.query(`SELECT 1 FROM v2.telegram_bindings
    WHERE (environment_id,bot_id,chat_id,topic_id,scope_id)=($1,$2,$3,$4,$5) AND active LIMIT 1`,
  [environmentId, botId, chatId, topicId, scopeKey(scope)]);
  return rows.length > 0;
}
