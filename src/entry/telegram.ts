import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { canonicalDigest } from '../contracts/digests.ts';
import { TelegramAddressSchema } from '../contracts/identity.ts';
import type { TelegramAddress, TenantContext } from '../contracts/identity.ts';
import { GoalPathSchema } from '../contracts/scope.ts';
import type { GoalPath } from '../contracts/scope.ts';
import { Commands } from '../persistence/commands.ts';
import { PolicyGate, PrincipalBroker } from '../persistence/policy.ts';
import { TelegramPoll } from '../persistence/telegram-poll.ts';
import { OwnerReview } from '../planning/review-ingress.ts';
import { TelegramReplay } from '../planning/telegram-replay.ts';
import { getUpdates } from '../telegram/get-updates.ts';
import { takeTelegramOnceConfig } from './telegram-config.ts';
import type { TelegramOnceConfig } from './telegram-config.ts';

export async function telegramOnce(config: TelegramOnceConfig) {
  const { pool, journal, deployment, binding, transport } = config;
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
  const policy = { gate: new PolicyGate(principals), grant: config.grant };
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
      if (!matches(sender)) throw new Error('review_topic_mismatch');
      return Promise.resolve({ context, path });
    },
  });
  const lane = new TelegramPoll(pool, broker, context);
  return lane.run(async poll => {
    const { offset, epoch } = poll;
    const response = await getUpdates(transport, offset);
    await lane.finishRequest(poll, response.state);
    if (response.state !== 'success') throw new Error('telegram_poll_' + response.state);
    const dispositions = [];
    let previous = -1;
    for (const envelope of response.updates) {
      const updateId = envelope.update_id;
      if (updateId <= previous) throw new Error('telegram_poll_batch_order');
      previous = updateId;
      const prior = await lane.readUpdate(updateId);
      if (prior?.disposition === 'bot_origin') {
        dispositions.push({ updateId, disposition: prior.disposition, eventId: prior.event_id });
        continue;
      }
      if (!prior && updateId < offset) throw new Error('telegram_poll_cursor_conflict');
      const update = { botId: address.botId, epoch, updateId };
      const result = await replay.dispatch(envelope, update);
      if ('ignored' in result) {
        if (prior) throw new Error('telegram_poll_cursor_conflict');
        await lane.ignore(update);
        dispositions.push({ updateId, disposition: result.ignored, eventId: null });
      } else {
        dispositions.push({ updateId, disposition: 'command', eventId: result.event.eventId });
      }
    }
    return { status: 'completed', offset, dispositions };
  });
}

async function main() {
  if (process.argv.length !== 3 || process.argv[2] !== 'once') throw new Error('telegram_once_required');
  const config = takeTelegramOnceConfig();
  try {
    return await telegramOnce(config);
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
