import { Client, Connection } from '@temporalio/client';
import { z } from 'zod';
import { canonicalDigest } from '../contracts/digests.ts';
import { OPERATION_REGISTRY, rolePolicyDigest } from '../contracts/policy.ts';
import type { RolePolicy } from '../contracts/policy.ts';
import { FileDenialJournal } from '../persistence/journal.ts';
import { PrincipalBroker } from '../persistence/policy.ts';
import { postgresPool, scopeKey, withConnection } from '../persistence/postgres.ts';
import { resolveTelegramIntakeRoute, telegramIntakeBotBound } from '../persistence/telegram-intake.ts';
import { TelegramPoll } from '../persistence/telegram-poll.ts';
import { telegramHostTransport } from '../telegram/host-transport.ts';
import type { TelegramHttps } from '../telegram/host-transport.ts';
import { workflowQueues } from '../temporal/wire.ts';
import { requireG5AppLogin } from './g5-app-login.ts';
import { hostOwnerGateOpen, readHostCredential } from './g5-host-files.ts';
import { requireReasoningWindow } from './reasoning-worker.ts';
import { ManagedTelegramBotSchema } from './telegram-config.ts';
import { TelegramProductionConfigSchema, telegramPollOperator, telegramProductionRoute } from './telegram-production-config.ts';
import type { TelegramProductionConfig, TelegramProductionHost } from './telegram-production-config.ts';

// Each refusal names the check that failed and nothing else: no DSN, token, path or Bot API text.
export const telegramProductionDoctorCodes = Object.freeze([
  'telegram_production_config', 'telegram_production_isolation', 'telegram_production_policy_digest',
  'telegram_production_registry_digest', 'telegram_production_policy_profile', 'telegram_production_app_login',
  'telegram_production_journal', 'telegram_production_deployment_binding', 'telegram_host_route_lost',
  'telegram_intake_bot_bound', 'telegram_bot_identity', 'telegram_token_custody', 'telegram_host_custody',
  'telegram_production_temporal', 'closed_ports_window_expired',
] as const);

const isolation = new Set(['telegram_production_isolation']);

export function parseTelegramProductionConfig(input: unknown): TelegramProductionConfig {
  const parsed = TelegramProductionConfigSchema.safeParse(input);
  if (parsed.success) return parsed.data;
  throw new Error(parsed.error.issues.some(issue => isolation.has(issue.message)) ? 'telegram_production_isolation'
    : 'telegram_production_config');
}

// The production profile's own Telegram operations: an Owner creates a Goal from the intake route and reads it in
// its Topic. A rolePolicy without them is another profile, whatever its digest.
const requiredOperations = [['goal.create', 'planning'], ['telegram.command.goal-status', 'owner-review']] as const;
function servesProduction(policy: RolePolicy) {
  return requiredOperations.every(([operation, purpose]) => policy.operations.some(row => row.operationId === operation
    && row.channels.includes('gogo_telegram') && row.roles.includes('owner') && row.resourceKinds.includes('goal')
    && row.purposes.includes(purpose)));
}

// Opens the host from its files. The gate is not read here: the doctor runs while the Owner keeps it closed.
export async function openTelegramProductionHost(input: unknown, release: string, https: TelegramHttps,
  connect: (address: string) => Connection = address => Connection.lazy({ address, connectTimeout: '2 seconds' })): Promise<TelegramProductionHost> {
  const config = parseTelegramProductionConfig(input);
  const forbidden = [release, ...config.forbiddenRoots];
  const bot = Object.freeze(ManagedTelegramBotSchema.parse(config.bot));
  const credentials = await telegramHostTransport(bot, config.credentialRoot, forbidden, https);
  const read = (file: string) => readHostCredential(file, forbidden, 'telegram_host_custody')
    .catch(() => { throw new Error('telegram_host_custody'); });
  const dsn = await read(config.database.appDsnFile);
  let url: URL;
  try { url = new URL(dsn.toString('utf8').trim()); } catch { throw new Error('telegram_production_app_login'); } finally { dsn.fill(0); }
  if (!['postgres:', 'postgresql:'].includes(url.protocol) || url.username !== config.database.login || !url.password
      || !['127.0.0.1', '[::1]', 'localhost'].includes(url.hostname) || url.search || url.hash
      || url.pathname !== '/' + config.database.name) {
    throw new Error('telegram_production_app_login');
  }
  if (url.hostname === 'localhost') url.hostname = '127.0.0.1';
  const key = await read(config.journal.keyFile);
  if (key.byteLength < 32) {
    key.fill(0);
    throw new Error('telegram_host_custody');
  }
  const journal = new FileDenialJournal(config.journal.directory, config.journal.witness, key);
  key.fill(0);
  const pool = postgresPool(url.href, 6, { connectionTimeoutMillis: 4_000 });
  const connection = connect(config.temporal.address);
  const client = new Client({ connection, namespace: config.temporal.namespace });
  const gate = async () => {
    if (!await hostOwnerGateOpen(config.gateFile, forbidden, 'telegram_gate_closed').catch(() => false)) {
      throw new Error('telegram_gate_closed');
    }
  };
  return { config, route: telegramProductionRoute(config), bot, pool, journal, transport: credentials.transport,
    verifyBot: credentials.verifyBot, gate, client, pollOperator: telegramPollOperator(config, scopeKey(config.scope)),
    close: async () => { await Promise.allSettled([pool.end(), connection.close()]); } };
}

const loginRow = z.object({ login: z.string(), database: z.string() });

function refuse(code: (typeof telegramProductionDoctorCodes)[number]): never {
  throw new Error(code);
}

async function check<T>(work: () => Promise<T>, code: (typeof telegramProductionDoctorCodes)[number]) {
  return work().catch((error: unknown) => {
    // A known refusal raised by the shared guards keeps its own code.
    if (error instanceof Error && (telegramProductionDoctorCodes as readonly string[]).includes(error.message)) throw error;
    return refuse(code);
  });
}

// TGP-P1 (#574) design §6 step 3: every mismatch keeps the service down. Read-only: nothing here writes.
export async function doctorTelegramProduction(host: TelegramProductionHost, now: () => number = Date.now) {
  const { config, route, bot, pool, journal } = host;
  requireReasoningWindow(config.reasoningNotAfter, now);
  const policyDigest = rolePolicyDigest(config.rolePolicy);
  const registryDigest = canonicalDigest(OPERATION_REGISTRY);
  if (policyDigest !== config.pins.policyDigest) refuse('telegram_production_policy_digest');
  if (registryDigest !== config.pins.registryDigest) refuse('telegram_production_registry_digest');
  if (!servesProduction(config.rolePolicy)) refuse('telegram_production_policy_profile');
  await check(async () => {
    await requireG5AppLogin(pool);
    const row = loginRow.parse((await withConnection(pool, sql =>
      sql.query('SELECT current_user AS login, current_database() AS database'))).rows[0]);
    if (row.login !== config.database.login || row.database !== config.database.name) throw new Error('login');
  }, 'telegram_production_app_login');
  await check(() => journal.head(), 'telegram_production_journal');
  const deployment = { environmentId: config.environmentId, rolePolicy: config.rolePolicy };
  // The broker compares the database deployment's environment and policy digest with this profile's.
  const operator = new PrincipalBroker(pool, journal, deployment, () => Promise.resolve({ ...host.pollOperator, channel: 'worker' }));
  const context = await check(() => operator.resolve(undefined, config.scope), 'telegram_production_deployment_binding');
  const lane = new TelegramPoll(pool, operator.transactions, context, bot.botId);
  await check(() => lane.withBot(async sql => {
    const found = await resolveTelegramIntakeRoute(sql, config.environmentId, config.scope, route);
    if (!found || canonicalDigest(found) !== canonicalDigest(route)) throw new Error('telegram_host_route_lost');
    if (await telegramIntakeBotBound(sql, config.environmentId, bot.botId)) throw new Error('telegram_intake_bot_bound');
  }), 'telegram_host_route_lost');
  await check(() => host.verifyBot(), 'telegram_bot_identity');
  await check(() => host.client.connection.withDeadline(Date.now() + 3_000, () =>
    host.client.workflowService.describeNamespace({ namespace: config.temporal.namespace })), 'telegram_production_temporal');
  return { status: 'ready' as const, environmentId: config.environmentId, routeId: route.routeId, botId: bot.botId,
    namespace: config.temporal.namespace, queues: workflowQueues(config.environmentId, config.scope), policyDigest, registryDigest };
}
