import { isAbsolute, resolve } from 'node:path';
import { z } from 'zod';
import { canonicalDigest } from '../contracts/digests.ts';
import { GrantRefSchema } from '../contracts/expansion.ts';
import { TelegramAddressSchema } from '../contracts/identity.ts';
import { RolePolicySchema } from '../contracts/policy.ts';
import { id, ProductSchema, sameScope } from '../contracts/scope.ts';
import { FileDenialJournal } from '../persistence/journal.ts';
import { postgresPool, scopeKey } from '../persistence/postgres.ts';
import { TelegramIntakeRouteSchema, telegramIntakeRouteId } from '../persistence/telegram-intake.ts';
import { telegramHostTransport } from '../telegram/host-transport.ts';
import type { TelegramHttps } from '../telegram/host-transport.ts';
import { requireG5AppLogin } from './g5-app-login.ts';
import { hostOwnerGateOpen, readHostCredential } from './g5-host-files.ts';
import { configureTelegramOnce, ManagedTelegramBotSchema } from './telegram-config.ts';

const absolute = z.string().refine(path => isAbsolute(path) && resolve(path) === path && path !== '/');
const config = z.strictObject({
  preloadSha256: z.string().regex(/^[0-9a-f]{64}$/u),
  environmentId: id, rolePolicy: RolePolicySchema, scope: ProductSchema, runId: id,
  bot: ManagedTelegramBotSchema.extend({ tokenRef: z.literal('/gogo-agentic/telegram/bots/agent-manager/token') }),
  route: TelegramAddressSchema.omit({ botId: true }),
  reviewRef: z.uuid(), senderSessionId: id,
  grants: z.strictObject({ read: GrantRefSchema, question: GrantRefSchema }),
  gateFile: absolute, credentialRoot: absolute, forbiddenRoots: z.array(absolute).min(1),
  appDsnFile: absolute, publicationLedgerPath: absolute.optional(),
  journal: z.strictObject({ directory: absolute, witness: absolute, keyFile: absolute }),
});

// #269: an intake host has no Goal yet. It names the commissioned route instead of a run, review and grants.
const intakeConfig = config.omit({ runId: true, route: true, reviewRef: true, grants: true }).extend({
  intake: TelegramIntakeRouteSchema.pick({ chatId: true, ownerUserId: true, repository: true, baseRef: true, allowedPaths: true }),
});

function parseHost(input: unknown) {
  const bound = config.safeParse(input).data;
  const intake = bound ? undefined : intakeConfig.safeParse(input).data;
  const host = bound ?? intake;
  const required = bound ? ['goal.read', 'telegram.command.goal-status', 'telegram.command.goal-question'].map(id => [id, 'owner-review'])
    : [['goal.create', 'planning']];
  if (!host || !required.every(([operation, purpose]) =>
    host.rolePolicy.operations.some(row => row.operationId === operation && row.channels.includes('gogo_telegram')
      && row.roles.includes('owner') && row.resourceKinds.includes('goal') && row.purposes.includes(purpose!)))) {
    throw new Error('telegram_host_config');
  }
  return { host, bound, intake };
}

async function requireOpenGate(host: { gateFile: string }, forbidden: readonly string[]) {
  if (!await hostOwnerGateOpen(host.gateFile, forbidden, 'telegram_gate_closed').catch(() => false)) {
    throw new Error('telegram_gate_closed');
  }
}

export async function checkG5TelegramGate(input: unknown, release: string) {
  const { host } = parseHost(input);
  await requireOpenGate(host, [release, ...host.forbiddenRoots]);
}

export async function preloadG5TelegramOnce(input: unknown, release: string, https: TelegramHttps) {
  const { host, bound, intake } = parseHost(input);
  const forbidden = [release, ...host.forbiddenRoots];
  const gate = () => requireOpenGate(host, forbidden);
  await gate();

  const { bot, scope, environmentId, rolePolicy } = host;
  const credentials = await telegramHostTransport(bot, host.credentialRoot, forbidden, https);
  const scopeId = scopeKey(scope);
  const externalId = 'telegram-poll-' + canonicalDigest({ environmentId, scope: scopeId, botId: bot.botId });
  const read = (file: string) => readHostCredential(file, forbidden, 'telegram_host_custody')
    .catch(() => { throw new Error('telegram_host_custody'); });
  const dsn = await read(host.appDsnFile);
  let url: URL;
  try { url = new URL(dsn.toString('utf8').trim()); } finally { dsn.fill(0); }
  if (!['postgres:', 'postgresql:'].includes(url.protocol) || url.username !== 'g5_exec_app' || !url.password
      || !['127.0.0.1', '[::1]', 'localhost'].includes(url.hostname) || url.search || url.hash || url.pathname.length < 2) {
    throw new Error('telegram_app_login_required');
  }
  if (url.hostname === 'localhost') url.hostname = '127.0.0.1';
  const key = await read(host.journal.keyFile);
  if (key.byteLength < 32) {
    key.fill(0);
    throw new Error('telegram_host_custody');
  }
  const journal = new FileDenialJournal(host.journal.directory, host.journal.witness, key);
  key.fill(0);
  const pool = postgresPool(url.href, 2, { connectionTimeoutMillis: 4_000 });
  try {
    await requireG5AppLogin(pool).catch(() => { throw new Error('telegram_app_login_required'); });
    const unavailable = (): Promise<never> => Promise.reject(new Error('telegram_pilot_operation_denied'));
    const shared = { pool, journal, bot, deployment: { environmentId, rolePolicy, telegramProduct: scope },
      ...(host.publicationLedgerPath && { publicationLedgerPath: host.publicationLedgerPath }),
      senderSessionId: host.senderSessionId, pollOperator: { externalId, sessionId: externalId },
      intake: { pool, encryption: { seal: unavailable }, resolve: unavailable }, transportForBot: () => credentials.transport };
    if (intake) {
      const { chatId } = intake.intake;
      const intakeRoute = TelegramIntakeRouteSchema.parse({ ...intake.intake, scope, botId: bot.botId,
        routeId: telegramIntakeRouteId(environmentId, scope, bot.botId, chatId) });
      // A Telegram request carries no attached artifacts. No Temporal client here: the Goal stays flush-eligible.
      configureTelegramOnce({ ...shared, intake: { ...shared.intake, resolve: () => Promise.resolve([]) },
        host: { gate, verifyBot: credentials.verifyBot, intakeRoute },
        authority: { reviewTelegramProduct: scope, resolvePlanDigests: unavailable, resolveDecision: unavailable,
          resolveReplan: unavailable, verifyReviewTopic: () => Promise.resolve(false) },
        grant: () => Promise.resolve(undefined) });
      return;
    }
    if (!bound) throw new Error('telegram_host_config');
    const goalId = 'g5-' + canonicalDigest({ scope, runId: bound.runId });
    const bindingId = 'g5-telegram-' + canonicalDigest({ environmentId, scope: scopeId, goalId });
    const address = { botId: bot.botId, ...bound.route };
    const path = { scope, goalId };
    const { grants, reviewRef } = bound;
    configureTelegramOnce({
      ...shared,
      host: { gate, verifyBot: credentials.verifyBot, binding: { address, path, bindingId, reviewRef } },
      authority: {
        reviewTelegramProduct: scope, resolvePlanDigests: unavailable, resolveDecision: unavailable, resolveReplan: unavailable,
        verifyReviewTopic: (_context, target, sender) => Promise.resolve(
          target.goalId === goalId && sameScope(target.scope, scope) && canonicalDigest(sender) === canonicalDigest(address)),
      },
      grant: (_context, { operation, resource }) => {
        if (resource.kind !== 'goal' || resource.resourceId !== goalId || !sameScope(resource.scope, scope)) return Promise.resolve(undefined);
        if (operation === 'goal.read' || operation === 'telegram.command.goal-status') return Promise.resolve(grants.read);
        if (operation === 'telegram.command.goal-question') return Promise.resolve(grants.question);
        return Promise.resolve(undefined);
      },
    });
  } catch (error) {
    await pool.end();
    throw error;
  }
}
