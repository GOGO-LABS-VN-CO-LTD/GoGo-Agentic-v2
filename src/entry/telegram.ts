import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { pathToFileURL } from 'node:url';
import { z } from 'zod';
import { canonicalDigest } from '../contracts/digests.ts';
import { hasLocalPublishConflict, publishDeliveryKey } from '../contracts/execution.ts';
import { TelegramAddressSchema } from '../contracts/identity.ts';
import type { TelegramAddress, TenantContext } from '../contracts/identity.ts';
import { DomainDenial, ProductSchema, sameScope } from '../contracts/scope.ts';
import type { GoalPath } from '../contracts/scope.ts';
import { Commands } from '../persistence/commands.ts';
import { PolicyDenied, PolicyGate, PrincipalBroker } from '../persistence/policy.ts';
import { PrincipalBindingMissing } from '../persistence/principal-broker.ts';
import { resolveTelegramBinding, TelegramSenderDenied } from '../persistence/telegram-binding.ts';
import type { TelegramBinding } from '../persistence/telegram-binding.ts';
import { resetTelegramPoll, TelegramPoll } from '../persistence/telegram-poll.ts';
import type { TelegramPollReset } from '../persistence/telegram-poll.ts';
import { OwnerReview } from '../planning/review-ingress.ts';
import type { LedgerPublication } from '../planning/review-ingress.ts';
import { TelegramReplay } from '../planning/telegram-replay.ts';
import { getUpdates, sendTopicReply } from '../telegram/get-updates.ts';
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

// Reads the host publish ledger in the Owner CLI's order: the conflict marker first, then the stored receipt.
export function readLedgerPublication(ledgerPath: string, actionId: string, attemptId: string, intent: string): LedgerPublication | undefined {
  if (!existsSync(ledgerPath)) return undefined;
  let ledger: DatabaseSync | undefined;
  try {
    ledger = new DatabaseSync(ledgerPath, { readOnly: true });
    if (!ledger.prepare("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='g5_publish'").get()) return undefined;
    if (hasLocalPublishConflict(ledger, actionId)) return { conflict: true };
    const deliveryKey = publishDeliveryKey(actionId, attemptId);
    const row = ledger.prepare(`SELECT receipt FROM g5_publish WHERE key IN (?,?) AND json_valid(receipt)
      AND CASE WHEN json_valid(prepared) THEN json_extract(prepared,'$.intent') END=?
      ORDER BY key=? DESC LIMIT 1`).get(deliveryKey, actionId, intent, deliveryKey);
    if (typeof row?.receipt === 'string') return { conflict: false, receipt: JSON.parse(row.receipt) as unknown };
    // A lost acknowledgement leaves this delivery prepared and dispatched without its receipt.
    const pending = ledger.prepare(`SELECT json_extract(prepared,'$.sha') AS sha FROM g5_publish
      WHERE key IN (?,?) AND receipt IS NULL AND (push_dispatched=1 OR pull_dispatched=1)
      AND CASE WHEN json_valid(prepared) THEN json_extract(prepared,'$.intent') END=?
      ORDER BY key=? DESC LIMIT 1`).get(deliveryKey, actionId, intent, deliveryKey);
    return { conflict: false, ...(typeof pending?.sha === 'string' && { dispatchedSha: pending.sha }) };
  } catch (error) {
    if (error instanceof Error && 'code' in error && error.code === 'ERR_SQLITE_ERROR') return undefined;
    throw error;
  } finally { ledger?.close(); }
}

export async function telegramOnce(config: TelegramOnceConfig) {
  const { pool, journal, deployment } = config;
  const bot = Object.freeze(ManagedTelegramBotSchema.parse(config.bot));
  const roster = config.roleCatalog;
  const ledgerPath = config.publicationLedgerPath;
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
    ...(roster && { catalog: { environmentId: deployment.environmentId, roster,
      ...(ledgerPath && { readPublication: (actionId, attemptId, intent) => readLedgerPublication(ledgerPath, actionId, attemptId, intent) }),
    } }),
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
        dispositions.push({ updateId, disposition: 'reply', eventId: null, reply });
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
  if (!reset && (command !== 'once' || args.length)) throw new Error('telegram_once_required');
  const config = takeTelegramOnceConfig();
  try {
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
