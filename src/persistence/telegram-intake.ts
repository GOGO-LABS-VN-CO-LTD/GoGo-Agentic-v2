import { z } from 'zod';
import { canonicalDigest } from '../contracts/digests.ts';
import { GrantRefSchema } from '../contracts/expansion.ts';
import { TelegramAddressSchema } from '../contracts/identity.ts';
import type { TelegramAddress } from '../contracts/identity.ts';
import type { GoalPath, Product } from '../contracts/scope.ts';
import { GoalPathSchema, id, ProductSchema } from '../contracts/scope.ts';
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

// #376 A2: one request per Topic, so the Topic names its Goal and request identity before either exists.
export const telegramIntakeRequestNamespace = 'telegram-intake';
// A Topic carries one request, sent once: its revision is fixed, and the intake evidence pins it as its source revision.
export const telegramIntakeRequestRevision = 1;
export function telegramIntakeGoalPath(environmentId: string, route: TelegramIntakeRoute, topicId: string): GoalPath {
  return GoalPathSchema.parse({ scope: route.scope,
    goalId: 'tg-' + canonicalDigest({ environmentId, routeId: route.routeId, chatId: route.chatId, topicId }) });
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

// The intake lane runs only while no other Goal-bound lane exists on this bot in any Product: both share one
// cursor, and an update the intake lane rejects is gone for the bound lane. Its own intake Goals do not count.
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
  existingOnly = false,
): Promise<TelegramIntakeClaim> {
  requireTransaction(sql);
  const key = [environmentId, route.botId, route.chatId, topicId];
  const goalId = telegramIntakeGoalPath(environmentId, route, topicId).goalId;
  if (!existingOnly) {
    const inserted = await sql.query(`INSERT INTO v2.telegram_intake_topics
      (environment_id,bot_id,chat_id,topic_id,scope_id,route_id,generation,update_id,message_digest,goal_id)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT DO NOTHING RETURNING 1 AS claimed`,
    [...key, scopeKey(route.scope), route.routeId, generation, updateId, messageDigest, goalId]);
    if (inserted.rowCount === 1) return 'pending';
  }
  const { rows } = await sql.query(`SELECT generation::text,update_id::text,message_digest,route_id,goal_id,reply_state
    FROM v2.telegram_intake_topics WHERE (environment_id,bot_id,chat_id,topic_id)=($1,$2,$3,$4)`, key);
  const prior = rows[0];
  // Invisible (another Product) or another message: the Topic is taken.
  return prior && prior.generation === generation && prior.update_id === String(updateId) && prior.goal_id === goalId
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

// The poll lane's view of an intake Goal's Topic binding, read under the bot fence that activations and
// revocations also take. True only while the review-less binding of this exact Goal and Owner is active.
export async function telegramIntakeGoalBound(sql: Sql, environmentId: string, route: TelegramIntakeRoute, topicId: string,
  path: GoalPath) {
  requireTransaction(sql);
  const { rows } = await sql.query(`SELECT 1 AS bound FROM v2.telegram_bindings
    WHERE (environment_id,bot_id,chat_id,topic_id,scope_id,goal_id)=($1,$2,$3,$4,$5,$6) AND active AND review_ref IS NULL
      AND binding_id ~ '^g5-telegram-intake-goal-[0-9a-f]{64}$' AND allowed_user_ids = ARRAY[$7]::text[]`,
  [environmentId, route.botId, route.chatId, topicId, scopeKey(path.scope), path.goalId, route.ownerUserId]);
  return rows.length === 1;
}

// TGP-P1 (#574): the current binding of an intake Goal's Topic, read under the bot fence. Intake binds it without a
// review; P2 attaches the review to the same binding row, so the Goal keeps its Topic across that rotation. Only the
// intake binding family qualifies: any other binding on the bot keeps the whole lane off (telegram_intake_bot_bound).
export async function telegramIntakeGoalBinding(sql: Sql, environmentId: string, route: TelegramIntakeRoute, topicId: string,
  path: GoalPath) {
  requireTransaction(sql);
  const { rows } = await sql.query(`SELECT review_ref FROM v2.telegram_bindings
    WHERE (environment_id,bot_id,chat_id,topic_id,scope_id,goal_id)=($1,$2,$3,$4,$5,$6) AND active
      AND binding_id ~ '^g5-telegram-intake-goal-[0-9a-f]{64}$' AND allowed_user_ids = ARRAY[$7]::text[]`,
  [environmentId, route.botId, route.chatId, topicId, scopeKey(path.scope), path.goalId, route.ownerUserId]);
  const row = z.object({ review_ref: z.string().nullable() }).optional().parse(rows.length === 1 ? rows[0] : undefined);
  return row && { reviewRef: row.review_ref };
}

// TGP-P1 (#574): the update that claimed a Topic. A production lane leaves that exact update to intake, which
// resumes its create, wake and ACK; every later update in a bound Topic belongs to the Goal.
export async function telegramIntakeClaimUpdate(sql: Sql, environmentId: string, route: TelegramIntakeRoute, topicId: string) {
  requireTransaction(sql);
  const { rows } = await sql.query(`SELECT generation::text,update_id::text FROM v2.telegram_intake_topics
    WHERE (environment_id,bot_id,chat_id,topic_id,route_id)=($1,$2,$3,$4,$5)`,
  [environmentId, route.botId, route.chatId, topicId, route.routeId]);
  const row = z.object({ generation: z.string(), update_id: z.string() }).optional().parse(rows[0]);
  return row && { generation: row.generation, updateId: row.update_id };
}

// TGP-P1 (#574): Topics of this route whose claim names a Goal, in a stable order for the wake relay.
// Refused claims never name a created Goal; the relay checks the binding before it wakes anything.
export async function telegramIntakeGoalTopics(sql: Sql, environmentId: string, route: TelegramIntakeRoute, after: string, limit: number) {
  requireTransaction(sql);
  const { rows } = await sql.query(`SELECT topic_id FROM v2.telegram_intake_topics
    WHERE environment_id=$1 AND route_id=$2 AND reply_state IN ('pending','sending','sent') AND topic_id > $3
    ORDER BY topic_id LIMIT $4`, [environmentId, route.routeId, after, limit]);
  return z.array(z.object({ topic_id: TelegramAddressSchema.shape.topicId })).parse(rows).map(row => row.topic_id);
}

// Runs in the Owner's create transaction. SQL resolves the claim, route and Owner identity; it returns no
// grant unless all three name this session, Topic and Goal.
export async function telegramIntakeCreateGrant(sql: Sql, path: GoalPath, address: TelegramAddress, policyId: string) {
  requireTransaction(sql);
  const { rows } = await sql.query('SELECT v2.telegram_intake_create_grant($1::jsonb,$2,$3,$4,$5) AS ref',
    [JSON.stringify(path.scope), path.goalId, address.chatId, address.topicId, policyId]);
  return GrantRefSchema.safeParse(rows[0]?.ref).data;
}

export async function bindTelegramIntakeGoal(sql: Sql, path: GoalPath, address: TelegramAddress) {
  requireTransaction(sql);
  const { rows } = await sql.query('SELECT v2.bind_telegram_intake_goal($1,$2,$3,$4) AS binding_id',
    [scopeKey(path.scope), path.goalId, address.chatId, address.topicId]);
  return id.parse(rows[0]?.binding_id);
}

const refusalPending = z.enum(['close_pending', 'closing', 'refusal_reply_pending', 'refusal_reply_sending']);
export async function pendingTelegramRefusals(sql: Sql, environmentId: string, route: TelegramIntakeRoute) {
  requireTransaction(sql);
  const { rows } = await sql.query(`SELECT topic_id, generation::text, update_id::text, reply_state FROM v2.telegram_intake_topics
    WHERE environment_id=$1 AND route_id=$2 AND reply_state IN ('close_pending','closing','refusal_reply_pending','refusal_reply_sending')
    ORDER BY generation,update_id`, [environmentId, route.routeId]);
  return z.array(z.object({ topic_id: z.string(), generation: z.string(), update_id: z.string(), reply_state: refusalPending })).parse(rows);
}

export async function telegramIntakeCanClose(sql: Sql, route: TelegramIntakeRoute, topicId: string) {
  requireTransaction(sql);
  const { rows } = await sql.query('SELECT v2.telegram_intake_can_close($1,$2) AS allowed', [route.routeId, topicId]);
  return rows[0]?.allowed === true;
}

export async function advanceTelegramRefusal(sql: Sql, environmentId: string, route: TelegramIntakeRoute,
  topicId: string, generation: string, updateId: string, from: string, to: string, closeResult?: string) {
  requireTransaction(sql);
  const result = await sql.query(`UPDATE v2.telegram_intake_topics SET reply_state=$7, close_result=COALESCE($8,close_result)
    WHERE (environment_id,route_id,topic_id,generation,update_id,reply_state)=($1,$2,$3,$4,$5,$6)`,
  [environmentId, route.routeId, topicId, generation, updateId, from, to, closeResult ?? null]);
  if (result.rowCount !== 1) throw new Error('telegram_reply_unconfirmed');
}
