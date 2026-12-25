import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { pathToFileURL } from 'node:url';
import { z } from 'zod';
import { canonicalDigest } from '../contracts/digests.ts';
import { hasLocalPublishConflict, publishDeliveryKey } from '../contracts/execution.ts';
import { TELEGRAM_RESPOND_OPERATION } from '../contracts/policy.ts';
import { TelegramAddressSchema } from '../contracts/identity.ts';
import type { TelegramAddress, TenantContext } from '../contracts/identity.ts';
import { DomainDenial, ProductSchema, sameScope } from '../contracts/scope.ts';
import type { GoalPath } from '../contracts/scope.ts';
import { Commands } from '../persistence/commands.ts';
import type { Command } from '../persistence/commands.ts';
import { PolicyDenied, PolicyGate, PrincipalBroker } from '../persistence/policy.ts';
import { PrincipalBindingMissing } from '../persistence/principal-broker.ts';
import { resolveTelegramBinding, TelegramSenderDenied } from '../persistence/telegram-binding.ts';
import type { TelegramBinding } from '../persistence/telegram-binding.ts';
import type { Sql } from '../persistence/postgres.ts';
import { advanceTelegramRefusal, pendingTelegramRefusals, telegramIntakeCanClose, advanceTelegramIntakeReply, bindTelegramIntakeGoal, claimTelegramIntakeTopic, resolveTelegramIntakeRoute, telegramIntakeBotBound,
  telegramIntakeCreateGrant, telegramIntakeGoalBinding, telegramIntakeGoalPath, telegramIntakeRequestNamespace, TelegramIntakeRouteSchema,
  telegramIntakeTopicTaken } from '../persistence/telegram-intake.ts';
import type { TelegramIntakeRoute } from '../persistence/telegram-intake.ts';
import { TELEGRAM_DECISION_KINDS } from '../persistence/telegram-callback.ts';
import { PostgresTelegramOutbox } from '../persistence/telegram-outbox.ts';
import { resetTelegramPoll, TelegramPoll } from '../persistence/telegram-poll.ts';
import { DatabaseError } from 'pg';
import type { TelegramPollReset, TelegramUpdateDisposition } from '../persistence/telegram-poll.ts';
import { OwnerReview } from '../planning/review-ingress.ts';
import type { LedgerPublication } from '../planning/review-ingress.ts';
import { classifyTelegramIntake } from '../planning/telegram-intake.ts';
import type { TelegramIntakeCandidate } from '../planning/telegram-intake.ts';
import { TelegramReplay } from '../planning/telegram-replay.ts';
import { closeForumTopic, getUpdates, sendTopicReply, TelegramRateLimited, TelegramSendRejected } from '../telegram/get-updates.ts';
import { callbackCardButtonKinds, drainTelegramOutbox, planReadyPayload } from '../telegram/outbox.ts';
import { sendFencedReply } from './telegram-reply.ts';
import { ManagedTelegramBotSchema, takeTelegramOnceConfig } from './telegram-config.ts';
import type { TelegramHostGate, TelegramOnceConfig } from './telegram-config.ts';

const pilotEnvelope = z.object({
  callback_query: z.unknown().optional(),
  message: z.object({
    sender_chat: z.unknown().optional(), forward_origin: z.unknown().optional(),
    forward_date: z.unknown().optional(), is_automatic_forward: z.unknown().optional(),
  }).optional(),
});

// #246 B1b: with the host callback opt-in a callback-only update passes to dispatch, which still checks the poll
// record, sender, Topic binding, one-time token and plan revision. Forwards and channel posts stay rejected.
function pilotRejects(envelope: unknown, callbacks: boolean) {
  const update = pilotEnvelope.safeParse(envelope).data;
  if (callbacks && update?.callback_query !== undefined && update.message === undefined) return false;
  const message = update?.message;
  return !message || update.callback_query !== undefined || message.sender_chat !== undefined
    || message.forward_origin !== undefined || message.forward_date !== undefined || message.is_automatic_forward === true;
}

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
  if (config.host?.intakeRoute) return telegramIntakeOnce(config, config.host, config.host.intakeRoute);
  const host = config.host;
  await host?.gate();
  const bot = Object.freeze(ManagedTelegramBotSchema.parse(config.bot));
  const roster = config.roleCatalog;
  const ledgerPath = config.publicationLedgerPath;
  const { principals, product } = telegramPrincipals(config);
  const broker = principals.transactions;
  const operator = new PrincipalBroker(pool, journal, deployment, () => Promise.resolve({ ...config.pollOperator, channel: 'worker' }));
  const lane = new TelegramPoll(pool, operator.transactions, await operator.resolve(undefined, product), bot.botId);
  const transport = config.transportForBot(bot);
  const lookup = (sender: TelegramAddress) => lane.withBot(sql => resolveTelegramBinding(sql, deployment.environmentId, product, sender));
  function matchesHost(binding: TelegramBinding) {
    return !host || (binding.bindingId === host.binding.bindingId && binding.reviewRef === host.binding.reviewRef
      && canonicalDigest(binding.path) === canonicalDigest(host.binding.path));
  }
  async function recheckHost() {
    if (!host) return;
    const binding = await lookup(host.binding.address);
    if (!binding || !matchesHost(binding)) throw new Error('telegram_host_binding_lost');
    await host.gate();
  }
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
  // #356: only a deployment pinned to the Telegram callback registry decides more than Approve from a button. The host
  // pilot drops every callback before dispatch (pilotRejects) unless its profile opts in (#246 B1b, default off).
  // Review F-02: one condition, opt-in AND callback registry, gates provenance, the allowlist, dispatch and wake.
  const callbackRegistry = principals.registry.some(row => row.operationId === TELEGRAM_RESPOND_OPERATION);
  const callbackDecisions = (!host || host.callbacks !== undefined) && callbackRegistry;
  const hostCallbacks = host && callbackDecisions ? host.callbacks : undefined;
  const reviews = new OwnerReview(broker, {
    submit: async (owner, command, poll) => {
      if (!poll) throw new Error('telegram_poll_binding_mismatch');
      const event = await commands.executeTelegramReview(owner, command, poll, deployment.environmentId);
      return { event, delivery: 'pending' };
    },
  }, policy, authority, {
    // Request changes needs a report route: without one the ForceReply prompt could never be sent.
    // The host accepts no prompt replies (pilotRejects keeps its command allowlist), so it never offers Request changes.
    decisions: !callbackDecisions ? ['approve']
      : TELEGRAM_DECISION_KINDS.filter(kind => kind !== 'request_changes' || (!host && config.reportOwner !== undefined)),
    // The Run ticket after an Approve is the one command this entry submits without a poll update (relay() below).
    ...(callbackDecisions && { runIssuer: (owner: TenantContext, command: unknown) =>
      commands.execute(owner, command, deployment.environmentId) }),
  });
  const readPublication = ledgerPath && ((actionId: string, attemptId: string, intent: string) =>
    readLedgerPublication(ledgerPath, actionId, attemptId, intent));
  const replay = new TelegramReplay(reviews, {
    botId: bot.botId, botUsername: bot.username, ...(hostProduct && { catalogProduct: hostProduct }),
    ...(readPublication && { readPublication }),
    ...(roster && { catalog: { environmentId: deployment.environmentId, roster, ...(readPublication && { readPublication }) } }),
    ...(host && { commands: ['goal-status'], ...(hostCallbacks && { callbacks: true }), authorizeCatalog: (context: TenantContext, path: GoalPath) =>
      reviews.authorizeTelegram(context, path, 'telegram.command.goal-status') }),
    async resolve(sender) {
      if (host && canonicalDigest(sender) !== canonicalDigest(host.binding.address)) return null;
      const binding = await lookup(sender);
      if (!binding || !matchesHost(binding)) {
        if (host) throw new Error('telegram_host_binding_lost');
        return null;
      }
      const context = await principals.resolve(sender, product).catch((error: unknown) => {
        if (error instanceof PrincipalBindingMissing) return null;
        throw error;
      });
      if (!context || context.principal.role !== 'owner') return null;
      bindings.set(context, binding);
      return { context, path: binding.path, reviewRef: binding.reviewRef, binding };
    },
  });
  // Issue #355: project committed review receipts for the bound Owner into the outbox, then send in
  // run order. Only the poll lease holder runs this, so a 'sending' row it finds was left by a dead sender.
  const reportAddress = host?.binding.address ?? (config.reportOwner && TelegramAddressSchema.parse(config.reportOwner));
  async function relay() {
    if (!reportAddress || reportAddress.botId !== bot.botId) return;
    await recheckHost();
    const binding = await lookup(reportAddress);
    // A stale or missing route sends nothing. Rows pinned to an old route stay queued for reconciliation.
    if (!binding || !matchesHost(binding)) return;
    const context = await principals.resolve(reportAddress, product).catch((error: unknown) => {
      if (error instanceof PrincipalBindingMissing) return null;
      throw error;
    });
    if (!context || context.principal.role !== 'owner') return;
    bindings.set(context, binding);
    const outbox = new PostgresTelegramOutbox(broker, context, binding, reportAddress, binding.path,
      (sql, eventId) => reviews.telegramCardCurrent(sql, context, binding.path, binding.reviewRef, eventId));
    if (reviews.telegramDecisions.includes('run')) {
      await reviews.telegramRunTicket(context, binding.path).catch((error: unknown) => {
        // Like an unreadable ticket below, an expired open grant must not block reconciliation of queued sends.
        if (error instanceof PolicyDenied && error.code === 'grant_invalid_or_expired') return false;
        throw error;
      });
    }
    const queued = await outbox.queuedEvents();
    const cards = await reviews.telegramCards(context, binding.path, binding.reviewRef, queued).catch((error: unknown) => {
      // A new unreadable ticket must not prevent reconciliation of already queued attempts.
      if (queued.size && error instanceof PolicyDenied && error.code === 'grant_invalid_or_expired') return [];
      throw error;
    });
    for (const { eventId, card, keyboard } of cards) {
      await outbox.enqueue(eventId, 'plan_ready', planReadyPayload(card, keyboard,
        reviews.telegramDecisions.includes('run') ? callbackCardButtonKinds : undefined));
    }
    return drainTelegramOutbox(outbox, transport, reportAddress, async () => { await host?.gate(); });
  }
  await recheckHost();
  await host?.verifyBot();
  await recheckHost();
  return lane.run(async poll => {
    const { offset, epoch, generation } = poll;
    if (host) {
      try { await host.gate(); }
      catch (error) {
        await lane.finishRequest(poll, 'rejected');
        throw error;
      }
    }
    const response = await getUpdates(transport, offset);
    await lane.finishRequest(poll, response.state);
    if (response.state === 'rejected' && response.retryAfter !== undefined) throw new TelegramRateLimited(response.retryAfter);
    if (response.state !== 'success') throw new Error('telegram_poll_' + response.state);
    const dispositions = [];
    let decided = false;
    let previous = -1;
    for (const envelope of response.updates) {
      const updateId = envelope.update_id;
      if (updateId <= previous) throw new Error('telegram_poll_batch_order');
      previous = updateId;
      const update = { botId: bot.botId, epoch, generation, updateId };
      const prior = await lane.readUpdate(update);
      await recheckHost();
      if (prior && prior.disposition !== 'command') {
        dispositions.push({ updateId, disposition: prior.disposition, eventId: prior.event_id });
        continue;
      }
      if (!prior && updateId < offset) return lane.markCursorConflict(poll);
      topicDenied = false;
      // #356 F-01: the operator records what this fetch carried before anything acts on it. A Telegram decision is
      // authorized only for an update recorded here, never for an update object a caller merely holds.
      const received = callbackDecisions && !prior ? replay.received(envelope) : null;
      if (received) await lane.receive(update, received);
      const result = host && pilotRejects(envelope, hostCallbacks !== undefined) ? { ignored: 'rejected' } as const
        : await replay.dispatch(envelope, { ...update, redelivery: Boolean(prior) }).catch((error: unknown) => {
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
      } else if ('feedback' in result) {
        const { feedback, replyTo } = result;
        if (!replyTo) throw new Error('telegram_poll_binding_mismatch');
        await sendTopicReply(transport, replyTo.chatId, replyTo.topicId, feedback.code);
        dispositions.push({ updateId, disposition: 'command', eventId: feedback.receiptId, reply: { code: feedback.code } });
      } else if ('text' in result) {
        if (prior) return lane.markCursorConflict(poll);
        const { replyTo, ...answer } = result;
        if (!replyTo) throw new Error('telegram_poll_binding_mismatch');
        // #353: a Goal reply is sent only while its read binding is still the Topic's active route.
        const { fence, ...reply } = 'fence' in answer ? answer : { ...answer, fence: undefined };
        await recheckHost();
        // #357: an unconfirmed send keeps its reply_pending receipt and still stops this run, as before the fence.
        let unconfirmed: Error | undefined;
        const send = () => sendTopicReply(transport, replyTo.chatId, replyTo.topicId, reply.text).catch((error: unknown) => {
          if (!(error instanceof TelegramSendRejected)) unconfirmed = error instanceof Error ? error : new Error('telegram_https_unresolved');
          throw error;
        });
        if (fence) {
          await lane.discard(update, 'reply_pending');
          const outcome = await sendFencedReply(fence, () => host?.gate() ?? Promise.resolve(), send);
          const disposition = outcome === 'gate_closed' ? 'blocked_before_send' : outcome;
          if (disposition !== 'reply_pending') await lane.withBot(sql => lane.finishReplyIn(sql, update, disposition));
          if (outcome === 'gate_closed') throw new Error('telegram_gate_closed');
          if (disposition === 'reply_pending' && unconfirmed) throw unconfirmed;
          if (disposition !== 'reply') {
            dispositions.push({ updateId, disposition, eventId: null });
            continue;
          }
        } else {
          await lane.discard(update, 'reply');
          await recheckHost();
          await send();
        }
        dispositions.push({ updateId, disposition: 'reply', eventId: null, reply });
      } else if ('prompt' in result) {
        // The ForceReply prompt was queued with the receipt; relay() below sends it.
        dispositions.push({ updateId, disposition: 'command', eventId: result.prompt.receiptId });
      } else {
        decided = true;
        dispositions.push({ updateId, disposition: 'command', eventId: result.event.eventId });
      }
    }
    // A row the sender cannot account for blocks the run's later rows; the operator sees which one.
    const delivery = await relay();
    // #246 B1b: only a hint. The Goal driver's activity re-reads the approval, Run and envelope state itself, and
    // its next poll finds the same facts if this wake is lost.
    if (decided && hostCallbacks && host) await hostCallbacks.wake(host.binding.path).catch(() => undefined);
    return { status: 'completed', offset, dispositions, ...(delivery?.halted && { outbox: { blocked: delivery.halted } }) };
  });
}

type IntakeDisposition = { updateId: number; disposition: TelegramUpdateDisposition;
  eventId: string | null; reply?: { code: string; text: string } };

export const telegramIntakeGoalCreatedReply = Object.freeze({
  code: 'telegram_intake_goal_created', text: 'Đã tạo Goal cho yêu cầu này. Topic này là Topic của Goal.',
});
export const telegramIntakeRefusedReply = Object.freeze({
  code: 'telegram_intake_refused', text: 'Yêu cầu bị từ chối. Vui lòng mở Topic mới để gửi yêu cầu.',
});
export const telegramIntakeRepoUnclearReply = Object.freeze({
  code: 'telegram_intake_repo_unclear', text: 'Repo chưa rõ. Gửi lại theo dạng repo:<owner/name> <yêu cầu>.',
});

// A deterministic create refusal. Infrastructure failures, including a recovery gate that is closed for now,
// are not refusals and keep the cursor at the update.
const transientDenials = new Set(['denial_authority_unavailable']);
function createRefused(error: unknown) {
  if (error instanceof PolicyDenied) return !transientDenials.has(error.code ?? '');
  return (error instanceof DomainDenial && !transientDenials.has(error.message)) || (error instanceof DatabaseError
    && ['telegram_binding_conflict', 'telegram_intake_binding_denied'].includes(error.message));
}

// #269 A1 + #376 A2: the host polls through a commissioned intake route before any Goal binding exists. An authorized
// request in an empty Topic creates exactly one Goal, its logical Run and the Topic binding, then answers there.
async function telegramIntakeOnce(config: TelegramOnceConfig, host: TelegramHostGate, configured: TelegramIntakeRoute) {
  const { pool, journal, deployment } = config;
  await host.gate();
  const bot = Object.freeze(ManagedTelegramBotSchema.parse(config.bot));
  const { principals, product } = telegramPrincipals(config);
  const expected = TelegramIntakeRouteSchema.parse(configured);
  if (expected.botId !== bot.botId || !sameScope(expected.scope, product)) throw new Error('telegram_host_route_lost');
  const operator = new PrincipalBroker(pool, journal, deployment, () => Promise.resolve({ ...config.pollOperator, channel: 'worker' }));
  const lane = new TelegramPoll(pool, operator.transactions, await operator.resolve(undefined, product), bot.botId);
  const transport = config.transportForBot(bot);
  async function checkRoute(sql: Sql) {
    const route = await resolveTelegramIntakeRoute(sql, deployment.environmentId, product, expected);
    if (!route || canonicalDigest(route) !== canonicalDigest(expected)) throw new Error('telegram_host_route_lost');
    if (await telegramIntakeBotBound(sql, deployment.environmentId, bot.botId)) throw new Error('telegram_intake_bot_bound');
  }
  function withIntakeFence<T>(work: (sql: Sql) => Promise<T>) {
    return lane.withBot(async sql => {
      // The binding activation trigger takes the same lock. Read committed sees its commit after waiting.
      await sql.query("SELECT pg_advisory_xact_lock(hashtextextended('telegram-intake-binding:' || $1, 0))", [bot.botId]);
      await checkRoute(sql);
      return work(sql);
    });
  }
  // The session poll lock serializes drainers. A sending state inherited from a
  // previous process has an unknown outcome and must never cause another call.
  async function deliverRefusals() {
    const pending = await withIntakeFence(sql => pendingTelegramRefusals(sql, deployment.environmentId, expected));
    for (const row of pending) {
      const topic = row.topic_id;
      const advance = (sql: Sql, from: string, to: string, result?: string) => advanceTelegramRefusal(sql,
        deployment.environmentId, expected, topic, row.generation, row.update_id, from, to, result);
      const guarded = (from: string, work: (sql: Sql) => Promise<void>) => withIntakeFence(async sql => {
        if (!await telegramIntakeCanClose(sql, expected, topic)) {
          await advance(sql, from, 'refusal_suppressed');
          return false;
        }
        await host.gate();
        await work(sql);
        return true;
      });
      if (row.reply_state === 'refusal_reply_sending') {
        await withIntakeFence(sql => advance(sql, 'refusal_reply_sending', 'refusal_reply_unconfirmed'));
        continue;
      }
      if (row.reply_state === 'closing') {
        await withIntakeFence(sql => advance(sql, 'closing', 'refusal_reply_pending', 'unconfirmed'));
      }
      if (row.reply_state === 'close_pending') {
        if (!await guarded('close_pending', sql => advance(sql, 'close_pending', 'closing'))) continue;
        if (!await guarded('closing', async sql => {
          const result = await closeForumTopic(transport, expected.chatId, topic).catch(() => 'unconfirmed');
          await advance(sql, 'closing', 'refusal_reply_pending', result);
        })) continue;
      }
      if (!await guarded('refusal_reply_pending', sql => advance(sql, 'refusal_reply_pending', 'refusal_reply_sending'))) continue;
      await guarded('refusal_reply_sending', async sql => {
        const result = await sendTopicReply(transport, expected.chatId, topic, telegramIntakeRefusedReply.text)
          .then(() => 'refusal_reply_sent', (error: unknown) =>
            // Only a Telegram 400/403 proves the refusal reply will never be delivered; other rejections stay unconfirmed.
            error instanceof TelegramSendRejected && [400, 403].includes(error.status)
              ? 'refusal_reply_failed' : 'refusal_reply_unconfirmed');
        await advance(sql, 'refusal_reply_sending', result);
      });
    }
  }
  async function recheckRoute() {
    await lane.withBot(checkRoute);
    await host.gate();
  }
  // #376 A2: the Owner's session creates the Goal through the shared request path. The claim fixes the Goal;
  // SQL mints the caller grant and binds the Topic in the same transaction, or nothing commits.
  const policy = { gate: new PolicyGate(principals, code => { throw new Error(code); }), grant: config.grant };
  let creating: { path: GoalPath; address: TelegramAddress } | undefined;
  const commands = new Commands(principals.transactions, policy, config.intake, { ...config.authority,
    resolveCreateGrant: async (context, command, { sql }) => {
      const pending = creating;
      if (!pending || !context.telegram || canonicalDigest(context.telegram) !== canonicalDigest(pending.address)
          || canonicalDigest(command.path) !== canonicalDigest(pending.path)) return undefined;
      return telegramIntakeCreateGrant(sql, pending.path, pending.address, deployment.rolePolicy.policyId);
    } });
  async function createGoal(context: TenantContext, candidate: TelegramIntakeCandidate) {
    const { address, objective, sentAt } = candidate;
    const path = telegramIntakeGoalPath(deployment.environmentId, expected, address.topicId);
    // Every field derives from the claim and the message, so a retry is the same command.
    const commandId = canonicalDigest({ source: 'telegram-intake-create', goalId: path.goalId });
    const command: Extract<Command, { kind: 'create_goal' }> = {
      kind: 'create_goal', path, commandId, eventId: commandId, correlationId: commandId, expectedRevision: 0,
      request: { requestNamespace: telegramIntakeRequestNamespace, requestId: path.goalId, requestRevision: 1 },
      goal: { version: 1, path, owner: context.principal.subject, environmentId: deployment.environmentId, phase: 'intake',
        workflowSequence: 0, projectionLag: 0, objective, createdAt: sentAt },
    };
    creating = { path, address };
    try {
      const { event } = await commands.executeCreateRequest(context, command, deployment.environmentId, async (sql, target) => {
        if (canonicalDigest(target) !== canonicalDigest(path)) throw new DomainDenial('telegram_intake_state');
        await bindTelegramIntakeGoal(sql, path, address);
      });
      return event;
    } finally {
      creating = undefined;
    }
  }
  async function authorize(envelope: unknown) {
    const result = classifyTelegramIntake(envelope, expected, bot.username);
    if ('ignored' in result) return result;
    const address = 'unclear' in result ? result.unclear : result.candidate.address;
    const context = await principals.resolve(address, product).catch((error: unknown) => {
      if (error instanceof PrincipalBindingMissing) return null;
      throw error;
    });
    if (!context || context.principal.role !== 'owner' || context.channel !== 'gogo_telegram'
        || canonicalDigest(context.telegram ?? null) !== canonicalDigest(address)
        || !sameScope(context.principal.scope, product)) {
      // Only the exact update that already owns a claim can finish a refusal after identity revocation.
      return 'candidate' in result ? { authorized: result.candidate, context: null } : { ignored: 'rejected' } as const;
    }
    return 'unclear' in result ? { unclear: address } : { authorized: result.candidate, context };
  }
  await recheckRoute();
  await host.verifyBot();
  await recheckRoute();
  return lane.run(async poll => {
    const { offset, epoch, generation } = poll;
    try { await host.gate(); }
    catch (error) {
      await lane.finishRequest(poll, 'rejected');
      throw error;
    }
    const response = await getUpdates(transport, offset);
    await lane.finishRequest(poll, response.state);
    if (response.state !== 'success') throw new Error('telegram_poll_' + response.state);
    await deliverRefusals();
    const dispositions: IntakeDisposition[] = [];
    let previous = -1;
    for (const envelope of response.updates) {
      const updateId = envelope.update_id;
      if (updateId <= previous) throw new Error('telegram_poll_batch_order');
      previous = updateId;
      const update = { botId: bot.botId, epoch, generation, updateId };
      const prior = await lane.readUpdate(update);
      await recheckRoute();
      if (prior) {
        // This lane never records a command receipt. One here belongs to another mode of the same bot.
        if (prior.disposition === 'command') return lane.markCursorConflict(poll);
        dispositions.push({ updateId, disposition: prior.disposition, eventId: prior.event_id });
        continue;
      }
      if (updateId < offset) return lane.markCursorConflict(poll);
      // TGP-P1 (#574): one lane per bot. A Topic already bound to an intake Goal is served before intake classifies it.
      const served = await config.host?.bound?.dispatch({ lane, envelope, update, fence: withIntakeFence });
      if (served) {
        dispositions.push(served);
        continue;
      }
      const result = await authorize(envelope);
      if (result.ignored) {
        const disposition = result.ignored;
        await withIntakeFence(sql => lane.discardIn(sql, update, disposition));
        dispositions.push({ updateId, disposition: result.ignored, eventId: null });
        continue;
      }
      if (result.unclear) {
        const address = result.unclear;
        await host.gate();
        const disposition = await withIntakeFence(async sql => {
          const taken = await telegramIntakeTopicTaken(sql, deployment.environmentId, expected, address.topicId);
          const decision = taken ? 'rejected' : 'reply';
          await lane.discardIn(sql, update, decision);
          return decision;
        });
        if (disposition === 'reply') await sendTopicReply(transport, address.chatId, address.topicId, telegramIntakeRepoUnclearReply.text);
        dispositions.push({ updateId, disposition, eventId: null,
          ...(disposition === 'reply' && { reply: telegramIntakeRepoUnclearReply }) });
        continue;
      }
      if (!result.authorized) throw new Error('telegram_intake_state');
      const { address, messageDigest } = result.authorized;
      const { context } = result;
      const claim = await withIntakeFence(async sql => {
        const state = await claimTelegramIntakeTopic(sql, deployment.environmentId, expected,
          { topicId: address.topicId, generation, updateId, messageDigest }, context === null);
        if (state === 'taken') await lane.discardIn(sql, update, 'rejected');
        return state;
      });
      if (claim === 'taken') {
        dispositions.push({ updateId, disposition: 'rejected', eventId: null });
        continue;
      }
      if (claim === 'sending') throw new Error('telegram_reply_unconfirmed');
      if (claim === 'pending') {
        await host.gate();
        const path = telegramIntakeGoalPath(deployment.environmentId, expected, address.topicId);
        const bound = (sql: Sql) => telegramIntakeGoalBinding(sql, deployment.environmentId, expected, address.topicId, path);
        // The cursor stays at this update until the ACK and its ledger row commit. A restart after the create
        // committed finds its binding and resumes at the ACK without authorizing the create again.
        const committed = await withIntakeFence(bound);
        const created = committed || (context !== null && await createGoal(context, result.authorized).then(() => true, (error: unknown) => {
          if (createRefused(error)) return false;
          throw error;
        }));
        if (!created || !context) {
          await withIntakeFence(async sql => {
            if (await telegramIntakeCanClose(sql, expected, address.topicId)) {
              await advanceTelegramRefusal(sql, deployment.environmentId, expected, address.topicId, generation,
                String(updateId), 'pending', 'close_pending');
            }
            await lane.discardIn(sql, update, 'rejected');
          });
          await deliverRefusals();
          dispositions.push({ updateId, disposition: 'rejected', eventId: null });
          continue;
        }
        await host.gate();
        // Wake is replayable. Keep the claim pending until the host is ready to send the ACK.
        if (config.wake && await withIntakeFence(bound)) {
          await config.wake(context, path).catch(() => 'pending' as const);
        }
        const advance = (sql: Sql, state: 'sending' | 'sent') => advanceTelegramIntakeReply(sql, deployment.environmentId,
          expected, address.topicId, generation, updateId, state);
        const sending = await withIntakeFence(async sql => {
          if (!await bound(sql)) return false;
          await host.gate();
          await advance(sql, 'sending');
          return true;
        });
        // Commit 'sending' before the external effect. Revocation can win the gap between transactions,
        // so reacquire its fence and check the exact binding again, holding the fence through sendMessage.
        const sent = await withIntakeFence(async sql => {
          if (!sending || !await bound(sql)) {
            await lane.discardIn(sql, update, 'rejected');
            return false;
          }
          try { await host.gate(); } catch (error) {
            if (!(error instanceof Error && error.message === 'telegram_gate_closed')) throw error;
            await lane.discardIn(sql, update, 'rejected');
            return 'gate_closed';
          }
          await sendTopicReply(transport, address.chatId, address.topicId, telegramIntakeGoalCreatedReply.text);
          await advance(sql, 'sent');
          return true;
        });
        if (sent === 'gate_closed') throw new Error('telegram_gate_closed');
        if (!sent) {
          dispositions.push({ updateId, disposition: 'rejected', eventId: null });
          continue;
        }
      }
      // The ledger links no command to a poll disposition; the claim row carries the Goal, the same on every replay.
      await withIntakeFence(sql => lane.discardIn(sql, update, 'reply'));
      dispositions.push({ updateId, disposition: 'reply', eventId: null, reply: { ...telegramIntakeGoalCreatedReply } });
    }
    return { status: 'completed', offset, dispositions };
  });
}

const resetOffset = z.string().regex(/^\d+$/).transform(Number).pipe(z.int().nonnegative());
const resetArgs = z.tuple([resetOffset, resetOffset, z.string().trim().min(1).max(512)]);

async function main(argv: readonly string[]) {
  const [command, ...args] = argv;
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

const publicCodes = new Set([
  'telegram_once_config_required', 'telegram_once_required', 'telegram_poll_reset_arguments',
  'telegram_poll_reset_refused', 'telegram_poll_busy', 'telegram_poll_binding_mismatch',
  'telegram_poll_operator_denied', 'telegram_poll_unresolved', 'telegram_poll_conflict',
  'telegram_poll_rejected', 'telegram_poll_response_unresolved', 'telegram_poll_batch_order',
  'telegram_poll_cursor_conflict', 'telegram_reply_unconfirmed', 'telegram_https_unresolved',
  'telegram_gate_closed', 'telegram_host_binding_lost', 'telegram_bot_identity', 'telegram_host_route_lost', 'telegram_intake_bot_bound',
  'telegram_reply_rejected', 'telegram_delivery_unknown', 'telegram_poll_rate_limited',
]);

export async function runTelegramCli(argv: readonly string[]): Promise<number> {
  try {
    const result = await main(argv);
    const output = 'dispositions' in result ? {
      status: result.status, offset: result.offset, ...('outbox' in result && result.outbox && { outbox: result.outbox }),
      dispositions: result.dispositions.map(({ updateId, disposition, eventId }) => ({ updateId, disposition, eventId })),
    } : result;
    process.stdout.write(JSON.stringify(output) + '\n');
    return 0;
  } catch (error) {
    // Avoid emitting DB connection details, Bot API descriptions or raw updates.
    const code = error instanceof Error && publicCodes.has(error.message) ? error.message : 'telegram_once_failed';
    // The supervisor keeps Telegram's retry_after across relaunches before it polls again.
    const retryAfter = error instanceof TelegramRateLimited ? { retryAfter: error.retryAfter } : {};
    process.stdout.write(JSON.stringify({ status: 'blocked', code, ...retryAfter }) + '\n');
    return code === 'telegram_poll_busy' && argv[0] === 'once' ? 75 : 1;
  }
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  process.exitCode = (await runTelegramCli(process.argv.slice(2))) === 0 ? 0 : 1;
}
