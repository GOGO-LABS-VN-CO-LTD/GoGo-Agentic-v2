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

// The intake lane runs only while no Goal-bound lane exists on this bot in any Product: both share one cursor,
// and an update the intake lane rejects is gone for the bound lane.
export async function telegramIntakeBotBound(sql: Sql, environmentId: string, botId: string) {
  requireTransaction(sql);
  const { rows } = await sql.query('SELECT v2.telegram_intake_bot_bound($1,$2) AS bound', [environmentId, botId]);
  const bound = z.boolean().nullable().optional().parse(rows[0]?.bound);
  if (bound == null) throw new Error('telegram_poll_operator_denied');
  return bound;
}

export async function telegramIntakeTopicTaken(sql: Sql, environmentId: string, route: TelegramIntakeRoute, topicId: string) {
  requireTransaction(sql);
  const { rows } = await sql.query('SELECT v2.telegram_intake_topic_taken($1,$2,$3,$4) AS taken',
    [environmentId, route.botId, route.chatId, topicId]);
  return z.boolean().parse(rows[0]?.taken);
}
const replyState = z.enum(['pending', 'sending', 'sent']);
type TelegramIntakeClaim = z.infer<typeof replyState> | 'taken';

// A replay can resume only the same route, update and message.
export async function claimTelegramIntakeTopic(sql: Sql, environmentId: string, route: TelegramIntakeRoute,
  { topicId, generation, updateId, messageDigest }: { topicId: string; generation: string; updateId: number; messageDigest: string },
): Promise<TelegramIntakeClaim> {
  requireTransaction(sql);
  const key = [environmentId, route.botId, route.chatId, topicId];
  const inserted = await sql.query(`INSERT INTO v2.telegram_intake_topics
    (environment_id,bot_id,chat_id,topic_id,scope_id,route_id,generation,update_id,message_digest)
    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT DO NOTHING RETURNING 1 AS claimed`,
  [...key, scopeKey(route.scope), route.routeId, generation, updateId, messageDigest]);
  if (inserted.rowCount === 1) return 'pending';
  const { rows } = await sql.query(`SELECT generation::text,update_id::text,message_digest,route_id,reply_state FROM v2.telegram_intake_topics
    WHERE (environment_id,bot_id,chat_id,topic_id)=($1,$2,$3,$4)`, key);
  const prior = rows[0];
  // Invisible (another Product) or another message: the Topic is taken.
  return prior && prior.generation === generation && prior.update_id === String(updateId)
    && prior.route_id === route.routeId && prior.message_digest === messageDigest ? replyState.parse(prior.reply_state) : 'taken';
}

export async function advanceTelegramIntakeReply(sql: Sql, environmentId: string, route: TelegramIntakeRoute,
  topicId: string, generation: string, updateId: number, state: 'sending' | 'sent') {
  requireTransaction(sql);
  const result = await sql.query(`UPDATE v2.telegram_intake_topics SET reply_state=$7
    WHERE (environment_id,route_id,topic_id,generation,update_id,reply_state)=($1,$2,$3,$4,$5,$6)`,
  [environmentId, route.routeId, topicId, generation, updateId, state === 'sending' ? 'pending' : 'sending', state]);
  if (result.rowCount !== 1) throw new Error('telegram_reply_unconfirmed');
}
