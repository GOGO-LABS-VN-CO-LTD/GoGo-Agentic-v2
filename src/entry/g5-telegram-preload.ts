import { isAbsolute, resolve } from 'node:path';
import { z } from 'zod';
import { canonicalDigest } from '../contracts/digests.ts';
import { GrantRefSchema } from '../contracts/expansion.ts';
import { TelegramAddressSchema } from '../contracts/identity.ts';
import { RolePolicySchema } from '../contracts/policy.ts';
import { id, ProductSchema, sameScope } from '../contracts/scope.ts';
import { FileDenialJournal } from '../persistence/journal.ts';
import { postgresPool, scopeKey } from '../persistence/postgres.ts';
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
  appDsnFile: absolute,
  journal: z.strictObject({ directory: absolute, witness: absolute, keyFile: absolute }),
});

function parseHost(input: unknown) {
  const host = config.safeParse(input).data;
  if (!host || !['goal.read', 'telegram.command.goal-status', 'telegram.command.goal-question'].every(operation =>
    host.rolePolicy.operations.some(row => row.operationId === operation && row.channels.includes('gogo_telegram')
      && row.roles.includes('owner') && row.resourceKinds.includes('goal') && row.purposes.includes('owner-review')))) {
    throw new Error('telegram_host_config');
  }
  return host;
}

async function requireOpenGate(host: z.infer<typeof config>, forbidden: readonly string[]) {
  if (!await hostOwnerGateOpen(host.gateFile, forbidden, 'telegram_gate_closed').catch(() => false)) {
    throw new Error('telegram_gate_closed');
  }
}

export async function checkG5TelegramGate(input: unknown, release: string) {
  const host = parseHost(input);
  await requireOpenGate(host, [release, ...host.forbiddenRoots]);
}

export async function preloadG5TelegramOnce(input: unknown, release: string, https: TelegramHttps) {
  const host = parseHost(input);
  const forbidden = [release, ...host.forbiddenRoots];
  const gate = () => requireOpenGate(host, forbidden);
  await gate();

  const { bot, scope, runId, environmentId, rolePolicy } = host;
  const credentials = await telegramHostTransport(bot, host.credentialRoot, forbidden, https);
  const goalId = 'g5-' + canonicalDigest({ scope, runId });
  const scopeId = scopeKey(scope);
  const bindingId = 'g5-telegram-' + canonicalDigest({ environmentId, scope: scopeId, goalId });
  const externalId = 'telegram-poll-' + canonicalDigest({ environmentId, scope: scopeId, botId: bot.botId });
  const address = { botId: bot.botId, ...host.route };
  const path = { scope, goalId };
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
    configureTelegramOnce({
      pool, journal, bot, deployment: { environmentId, rolePolicy, telegramProduct: scope },
      senderSessionId: host.senderSessionId, pollOperator: { externalId, sessionId: externalId },
      host: { gate, verifyBot: credentials.verifyBot, binding: { address, path, bindingId, reviewRef: host.reviewRef } },
      authority: {
        reviewTelegramProduct: scope, resolvePlanDigests: unavailable, resolveDecision: unavailable, resolveReplan: unavailable,
        verifyReviewTopic: (_context, target, sender) => Promise.resolve(
          target.goalId === goalId && sameScope(target.scope, scope) && canonicalDigest(sender) === canonicalDigest(address)),
      },
      intake: { pool, encryption: { seal: unavailable }, resolve: unavailable },
      grant: (_context, { operation, resource }) => {
        if (resource.kind !== 'goal' || resource.resourceId !== goalId || !sameScope(resource.scope, scope)) return Promise.resolve(undefined);
        if (operation === 'goal.read' || operation === 'telegram.command.goal-status') return Promise.resolve(host.grants.read);
        if (operation === 'telegram.command.goal-question') return Promise.resolve(host.grants.question);
        return Promise.resolve(undefined);
      },
      transportForBot: () => credentials.transport,
    });
  } catch (error) {
    await pool.end();
    throw error;
  }
}
