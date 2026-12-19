import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { z } from 'zod';
import { canonicalDigest } from '../contracts/digests.ts';
import { TelegramAddressSchema } from '../contracts/identity.ts';
import type { TelegramAddress, TenantContext } from '../contracts/identity.ts';
import { DomainDenial, ProductSchema, sameScope, sameSubject } from '../contracts/scope.ts';
import type { GoalPath } from '../contracts/scope.ts';
import { Commands, deliverNext, goalKey, readGoalOwner } from '../persistence/commands.ts';
import { PolicyDenied, PolicyGate, PrincipalBroker } from '../persistence/policy.ts';
import { PrincipalBindingMissing } from '../persistence/principal-broker.ts';
import { lockTelegramBinding, resolveTelegramBinding, TelegramSenderDenied } from '../persistence/telegram-binding.ts';
import type { TelegramBinding } from '../persistence/telegram-binding.ts';
import { transactionIO } from '../persistence/postgres.ts';
import type { Sql } from '../persistence/postgres.ts';
import { resetTelegramPoll, TelegramPoll } from '../persistence/telegram-poll.ts';
import type { TelegramPollReset } from '../persistence/telegram-poll.ts';
import { OwnerReview } from '../planning/review-ingress.ts';
import { TelegramReplay } from '../planning/telegram-replay.ts';
import { getUpdates, sendTopicReply, TelegramSendRejected } from '../telegram/get-updates.ts';
import { ManagedTelegramBotSchema, takeTelegramOnceConfig } from './telegram-config.ts';
import type { TelegramOnceConfig } from './telegram-config.ts';

function telegramPrincipals({ pool, journal, deployment, senderSessionId }: TelegramOnceConfig) {
  const product = ProductSchema.parse(deployment.telegramProduct);
  const principals = new PrincipalBroker(pool, journal, deployment, (sender: TelegramAddress) =>
    Promise.resolve({ channel: 'gogo_telegram', externalId: sender.userId, sessionId: senderSessionId, telegram: sender }), product);
  return { principals, product };
}

export async function telegramReset(config: TelegramOnceConfig, request: TelegramPollReset) {
  if (!config.resetOwner) throw new Error('telegram_poll_reset_refused');
  const address = TelegramAddressSchema.parse(config.resetOwner);
  if (address.botId !== ManagedTelegramBotSchema.parse(config.bot).botId) throw new Error('telegram_poll_reset_refused');
  const { principals, product } = telegramPrincipals(config);
  return resetTelegramPoll(principals.transactions, await principals.resolve(address, product), request);
}

export async function telegramReport(config: TelegramOnceConfig) {
  const { pool, journal, deployment } = config;
  const bot = Object.freeze(ManagedTelegramBotSchema.parse(config.bot));
  const reportOwner = TelegramAddressSchema.safeParse(config.reportOwner);
  if (!reportOwner.success || reportOwner.data.botId !== bot.botId) throw new Error('telegram_report_binding_mismatch');
  const sender = reportOwner.data;
  const { principals, product } = telegramPrincipals(config);
  const operator = new PrincipalBroker(pool, journal, deployment, () => Promise.resolve({ ...config.pollOperator, channel: 'worker' }));
  const lane = new TelegramPoll(pool, operator.transactions, await operator.resolve(undefined, product), bot.botId);
  const binding = await lane.withBot(sql => resolveTelegramBinding(sql, deployment.environmentId, product, sender));
  if (!binding) throw new Error('telegram_report_binding_mismatch');
  const { path } = binding;
  const context = await principals.resolve(sender, product);
  const authorize = async (sql: Sql) => {
    const goal = await readGoalOwner(sql, path);
    if (context.principal.role !== 'owner' || !sameSubject(goal.owner, context.principal.subject)
        || goal.environmentId !== deployment.environmentId
        || (config.authority.reviewTelegramProduct && !sameScope(config.authority.reviewTelegramProduct, product))
        || !await transactionIO(() => config.authority.verifyReviewTopic?.(context, path, sender) ?? Promise.resolve(false))) {
      throw new Error('telegram_report_binding_mismatch');
    }
    await lockTelegramBinding(sql, binding, sender, path);
  };
  const broker = principals.transactions;
  const access = { purpose: 'owner-review', action: 'read' } as const;
  await broker.run(context, access, authorize);
  const transport = config.transportForBot(bot);
  return deliverNext(broker, context, path, async (event, claim) => {
    const claimKey = [...goalKey(path), claim.eventId, claim.workerId, claim.fencingToken];
    const phase = await broker.run(context, access, async sql => {
      await authorize(sql);
      const { rows: [projection] } = await sql.query(`SELECT s.phase
        FROM v2.workflow_steps s JOIN v2.goal_heads h USING (scope_id,goal_id)
        WHERE (s.scope_id,s.goal_id,s.sequence)=($1,$2,$3) AND s.lineage=h.workflow_lineage
          AND s.sequence<=h.workflow_sequence AND s.phase=h.workflow_phase AND NOT h.workflow_fenced`,
      [...goalKey(path), event.sequence]);
      const phase = z.enum(['completed', 'cancelled', 'abandoned']).safeParse(projection?.phase);
      if (!phase.success) throw new Error('telegram_report_not_projected');
      // Commit before sending so a lost reply or process crash cannot cause a second send.
      const started = await sql.query(`UPDATE v2.outbox SET telegram_send_started_at=clock_timestamp()
        WHERE (scope_id,goal_id,event_id,claimant_id,claim_token)=($1,$2,$3,$4,$5)
          AND delivery_channel='telegram-terminal' AND delivered_at IS NULL
          AND telegram_send_started_at IS NULL AND claim_expires_at > clock_timestamp()`,
      claimKey);
      if (started.rowCount !== 1) throw new Error('telegram_report_claim_lost');
      return phase.data;
    });
    const sendAttempt = new AbortController();
    let transportStarted = false;
    try {
      const messageId = await broker.run(context, access, async sql => {
        await authorize(sql);
        return transactionIO(() => {
          sendAttempt.signal.throwIfAborted();
          transportStarted = true;
          return sendTopicReply(transport, sender.chatId, sender.topicId, `Goal ${phase}`);
        });
      });
      return { chatId: sender.chatId, topicId: sender.topicId, messageId };
    } catch (error) {
      // A disconnected broker may return while its authorization callback is still settling.
      sendAttempt.abort();
      if (transportStarted && !(error instanceof TelegramSendRejected)) throw new Error('telegram_report_send_unconfirmed');
      await broker.run(context, access, sql => sql.query(`UPDATE v2.outbox SET telegram_send_started_at=NULL
        WHERE (scope_id,goal_id,event_id,claimant_id,claim_token)=($1,$2,$3,$4,$5)
          AND delivered_at IS NULL`, claimKey));
      throw error;
    }
  }, 'telegram-terminal');
}

export async function telegramOnce(config: TelegramOnceConfig) {
  const { pool, journal, deployment } = config;
  const bot = Object.freeze(ManagedTelegramBotSchema.parse(config.bot));
  const { principals, product } = telegramPrincipals(config);
  const broker = principals.transactions;
  const operator = new PrincipalBroker(pool, journal, deployment, () => Promise.resolve({ ...config.pollOperator, channel: 'worker' }));
  const lane = new TelegramPoll(pool, operator.transactions, await operator.resolve(undefined, product), bot.botId);
  const transport = config.transportForBot(bot);
  const policy = { gate: new PolicyGate(principals, code => { throw new Error(code); }), grant: config.grant };
  const bindings = new WeakMap<TenantContext, TelegramBinding>();
  const hostProduct = config.authority.reviewTelegramProduct;
  const verifyHostTopic = config.authority.verifyReviewTopic?.bind(config.authority);
  let topicDenied = false;
  const authority = { ...config.authority, reviewTelegramProduct: product,
    verifyReviewTopic: async (context: TenantContext, target: GoalPath, sender: TelegramAddress) => {
      topicDenied = false;
      const bound = bindings.get(context);
      if (!bound || !context.telegram || canonicalDigest(bound.path) !== canonicalDigest(target)
          || canonicalDigest(context.telegram) !== canonicalDigest(sender)
          || (hostProduct && !sameScope(hostProduct, product))) return false;
      const allowed = await verifyHostTopic?.(context, target, sender);
      topicDenied = allowed === false;
      return allowed === true;
    } };
  const commands = new Commands(broker, policy, config.intake, authority);
  const reviews = new OwnerReview(broker, {
    submit: async (owner, command, poll) => {
      if (!poll) throw new Error('telegram_poll_binding_mismatch');
      const event = await commands.executeTelegramReview(owner, command, poll, deployment.environmentId);
      return { event, delivery: 'pending' };
    },
  }, policy, authority);
  const replay = new TelegramReplay(reviews, {
    botId: bot.botId, botUsername: bot.username, ...(hostProduct && { catalogProduct: hostProduct }),
    async resolve(sender) {
      const binding = await lane.withBot(sql => resolveTelegramBinding(sql, deployment.environmentId, product, sender));
      if (!binding) return null;
      const context = await principals.resolve(sender, product).catch((error: unknown) => {
        if (error instanceof PrincipalBindingMissing) return null;
        throw error;
      });
      if (!context || context.principal.role !== 'owner') return null;
      bindings.set(context, binding);
      return { context, path: binding.path, reviewRef: binding.reviewRef, binding };
    },
  });
  return lane.run(async poll => {
    const { offset, epoch, generation } = poll;
    const response = await getUpdates(transport, offset);
    await lane.finishRequest(poll, response.state);
    if (response.state !== 'success') throw new Error('telegram_poll_' + response.state);
    const dispositions = [];
    let previous = -1;
    for (const envelope of response.updates) {
      const updateId = envelope.update_id;
      if (updateId <= previous) throw new Error('telegram_poll_batch_order');
      previous = updateId;
      const update = { botId: bot.botId, epoch, generation, updateId };
      const prior = await lane.readUpdate(update);
      if (prior && prior.disposition !== 'command') {
        dispositions.push({ updateId, disposition: prior.disposition, eventId: prior.event_id });
        continue;
      }
      if (!prior && updateId < offset) return lane.markCursorConflict(poll);
      topicDenied = false;
      const result = await replay.dispatch(envelope, { ...update, redelivery: Boolean(prior) }).catch((error: unknown) => {
        if (prior && (error instanceof TelegramSenderDenied
            || (error instanceof DomainDenial && error.message === 'telegram_replay_binding_mismatch'))) {
          return lane.markCursorConflict(poll);
        }
        // Keep the policy audit for an explicit host refusal. Missing policy, grant
        // and infrastructure failures propagate and leave the cursor at this update.
        if (!prior && (error instanceof TelegramSenderDenied || (topicDenied && (
          error instanceof PolicyDenied && error.code === 'policy_sql_recheck_denied'
          || error instanceof DomainDenial && error.message === 'review_topic_mismatch'
        )))) return { ignored: 'rejected' } as const;
        throw error;
      });
      if ('ignored' in result) {
        if (prior) return lane.markCursorConflict(poll);
        await lane.discard(update, result.ignored);
        dispositions.push({ updateId, disposition: result.ignored, eventId: null });
      } else if ('text' in result) {
        if (prior) return lane.markCursorConflict(poll);
        const { replyTo, ...reply } = result;
        if (!replyTo) throw new Error('telegram_poll_binding_mismatch');
        await sendTopicReply(transport, replyTo.chatId, replyTo.topicId, reply.text);
        await lane.discard(update, 'reply');
        dispositions.push({ updateId, disposition: 'reply', eventId: null,
          reply: 'code' in reply && reply.code === 'telegram_request_changes_text' ? { code: reply.code } : reply });
      } else {
        dispositions.push({ updateId, disposition: 'command', eventId: result.event.eventId });
      }
    }
    return { status: 'completed', offset, dispositions };
  });
}

const resetOffset = z.string().regex(/^\d+$/).transform(Number).pipe(z.int().nonnegative());
const resetArgs = z.tuple([resetOffset, resetOffset, z.string().trim().min(1).max(512)]);

async function main() {
  const [command, ...args] = process.argv.slice(2);
  const reset = command === 'reset' ? resetArgs.safeParse(args) : undefined;
  if (reset && !reset.success) throw new Error('telegram_poll_reset_arguments');
  if (!reset && ((command !== 'once' && command !== 'report') || args.length)) throw new Error('telegram_once_required');
  const config = takeTelegramOnceConfig();
  try {
    if (command === 'report') return { delivered: await telegramReport(config) };
    if (!reset) return await telegramOnce(config);
    const [expectedOffset, targetOffset, reason] = reset.data;
    return await telegramReset(config, { expectedOffset, targetOffset, reason });
  } finally {
    await config.pool.end();
  }
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  try {
    process.stdout.write(JSON.stringify(await main()) + '\n');
  } catch (error) {
    // Avoid emitting DB connection details, Bot API descriptions or raw updates.
    const code = error instanceof Error && /^telegram_[a-z_]+$/.test(error.message) ? error.message : 'telegram_once_failed';
    process.stdout.write(JSON.stringify({ status: 'blocked', code }) + '\n');
    process.exitCode = 1;
  }
}
