import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { z } from 'zod';
import { canonicalDigest } from '../contracts/digests.ts';
import { TelegramAddressSchema } from '../contracts/identity.ts';
import type { TelegramAddress, TenantContext } from '../contracts/identity.ts';
import { DomainDenial, GoalPathSchema } from '../contracts/scope.ts';
import type { GoalPath } from '../contracts/scope.ts';
import { Commands } from '../persistence/commands.ts';
import { PolicyDenied, PolicyGate, PrincipalBroker } from '../persistence/policy.ts';
import { TelegramPoll } from '../persistence/telegram-poll.ts';
import type { TelegramPollReset } from '../persistence/telegram-poll.ts';
import { OwnerReview } from '../planning/review-ingress.ts';
import { TelegramReplay } from '../planning/telegram-replay.ts';
import { getUpdates } from '../telegram/get-updates.ts';
import { takeTelegramOnceConfig } from './telegram-config.ts';
import type { TelegramOnceConfig } from './telegram-config.ts';

// Only typed, terminal update refusals become a no-Goal receipt and advance the cursor
// atomically. Lookup, transport, database and unclassified failures leave the update pending.
const updateRefusals = new Set([
  'owner_review_binding_mismatch', 'owner_review_unavailable_or_consumed', 'stale_owner_review',
  'review_manifest_mismatch', 'callback_binding_mismatch', 'decision_callback_replayed',
]);

async function telegramLane(config: TelegramOnceConfig) {
  const { pool, journal, deployment, binding } = config;
  const address = TelegramAddressSchema.parse(binding.address);
  const path = GoalPathSchema.parse(binding.path);
  const addressDigest = canonicalDigest(address);
  const pathDigest = canonicalDigest(path);
  const matches = (sender: TelegramAddress) => canonicalDigest(sender) === addressDigest;
  const principals = new PrincipalBroker(pool, journal, deployment, (sender: TelegramAddress) => {
    if (!matches(sender)) throw new Error('review_topic_mismatch');
    return Promise.resolve({ channel: 'gogo_telegram', externalId: sender.userId, sessionId: binding.sessionId, telegram: sender });
  }, path.scope);
  const context = await principals.resolve(address, path.scope);
  const broker = principals.transactions;
  return { address, path, pathDigest, matches, principals, broker, context, lane: new TelegramPoll(pool, broker, context) };
}

export async function telegramReset(config: TelegramOnceConfig, request: TelegramPollReset) {
  const { lane } = await telegramLane(config);
  return lane.reset(request);
}

export async function telegramOnce(config: TelegramOnceConfig) {
  const { deployment, binding, transport } = config;
  const { address, path, pathDigest, matches, principals, broker, context, lane } = await telegramLane(config);
  const policy = { gate: new PolicyGate(principals, code => { throw new Error(code); }), grant: config.grant };
  const authority = { ...config.authority,
    verifyReviewTopic: async (context: TenantContext, target: GoalPath, sender: TelegramAddress) =>
      matches(sender) && canonicalDigest(target) === pathDigest
        && (await config.authority.verifyReviewTopic?.(context, target, sender)) === true };
  const commands = new Commands(broker, policy, config.intake, authority);
  const reviews = new OwnerReview(broker, {
    submit: async (owner, command, poll) => {
      if (!poll) throw new Error('telegram_poll_binding_mismatch');
      const event = await commands.executeTelegramReview(owner, command, poll, deployment.environmentId);
      return { event, delivery: 'pending' };
    },
  }, policy, authority);
  const replay = new TelegramReplay(reviews, {
    botId: address.botId, botUsername: binding.botUsername, reviewRef: binding.reviewRef,
    resolve(sender) {
      return Promise.resolve(matches(sender) ? { context, path } : null);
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
      const update = { botId: address.botId, epoch, generation, updateId };
      const prior = await lane.readUpdate(update);
      if (prior && prior.disposition !== 'command') {
        dispositions.push({ updateId, disposition: prior.disposition, eventId: prior.event_id });
        continue;
      }
      if (!prior && updateId < offset) return lane.markCursorConflict(poll);
      const result = await replay.dispatch(envelope, update).catch((error: unknown) => {
        if (prior && error instanceof DomainDenial && error.message === 'telegram_replay_binding_mismatch') {
          return lane.markCursorConflict(poll);
        }
        const denial = error instanceof PolicyDenied ? error.recheckDenial : error;
        if (!prior && denial instanceof DomainDenial && updateRefusals.has(denial.message)) {
          return { ignored: 'rejected' } as const;
        }
        throw error;
      });
      if ('ignored' in result) {
        if (prior) return lane.markCursorConflict(poll);
        await lane.discard(update, result.ignored);
        dispositions.push({ updateId, disposition: result.ignored, eventId: null });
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
