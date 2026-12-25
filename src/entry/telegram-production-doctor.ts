import { realpath } from 'node:fs/promises';
import type { TelegramAddress } from '../contracts/identity.ts';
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
import { ManagedTelegramBotSchema } from './telegram-config.ts';
import { TelegramProductionConfigSchema, telegramPollOperator, telegramProductionRoute } from './telegram-production-config.ts';
import { provisionedGrant, telegramProductionProviderKeys, within } from './telegram-production-config.ts';
import { modelIdentity, reasoningApiReserveMicros } from '../reasoning/routes.ts';
import { readTelegramPlanningManifest, requirePlanningLaunchers } from '../persistence/telegram-planning-manifest.ts';
import { planningWorkerPrivileges, planningWorkerPurposes } from '../planning/telegram-planning-manifest.ts';
import { productionCriticRoute, productionPlannerRoute, productionPlanningProviderCodes, requireProductionPlanningProviders } from './production-planning.ts';
import type { TelegramProductionConfig, TelegramProductionDeployment, TelegramProductionHost } from './telegram-production-config.ts';

// Each refusal names the check that failed and nothing else: no DSN, token, path or Bot API text.
export const telegramProductionDoctorCodes = Object.freeze([
  'telegram_production_config', 'telegram_production_isolation', 'telegram_production_policy_digest',
  'telegram_production_registry_digest', 'telegram_production_policy_profile', 'telegram_production_app_login',
  'telegram_production_journal', 'telegram_production_deployment_binding', 'telegram_host_route_lost',
  'telegram_intake_bot_bound', 'telegram_bot_identity', 'telegram_token_custody', 'telegram_host_custody',
  'telegram_production_temporal', 'telegram_production_owner', 'telegram_production_worker_identity',
  'telegram_production_planning_authority', 'telegram_production_brain_unbound', ...productionPlanningProviderCodes,
  'telegram_production_worker_membership', 'telegram_production_planning_manifest',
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
  // Re-read on every lookup under the same custody checks as the other files.
  const grant = provisionedGrant(config, () => readHostCredential(config.grantsFile, forbidden, 'telegram_host_custody'));
  return { config, route: telegramProductionRoute(config), bot, pool, journal, transport: credentials.transport,
    verifyBot: credentials.verifyBot, gate, grant, client, pollOperator: telegramPollOperator(config, scopeKey(config.scope)),
    close: async () => { await Promise.allSettled([pool.end(), connection.close()]); } };
}

const loginRow = z.object({ login: z.string(), database: z.string() });
const membershipFacts = z.array(z.object({ privileges: z.array(z.string()), purposes: z.array(z.string()) }));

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
// Real paths: a symlink cannot move a custody file out of the profile's root or into a G5 pilot custody root.
async function custodyIsolated(config: TelegramProductionConfig) {
  const real = (path: string) => realpath(path).catch(() => path);
  const root = await realpath(config.custodyRoot);
  const g5 = await Promise.all(config.g5CustodyRoots.map(real));
  const paths = await Promise.all([config.database.appDsnFile, config.journal.directory, config.journal.witness,
    config.journal.keyFile, config.gateFile, config.credentialRoot, config.grantsFile, ...telegramProductionProviderKeys(config)].map(real));
  return paths.every(path => within(root, path)) && g5.every(path => !within(path, root) && !within(root, path));
}

const identity = new Set(['worker:service']);
const namespaceRow = z.object({ namespaceInfo: z.object({ name: z.string() }) });

// TGP-P1 (#574) design §6 step 3: every mismatch keeps the service down. Read-only: nothing here writes.
// The commissioned config is the deployment manifest: its database, login, namespace, custody root and pins are
// checked against what the host actually reaches. `deployment` adds the worker identity, planning and Brain ports.
export async function doctorTelegramProduction(host: TelegramProductionHost,
  deployment?: Pick<TelegramProductionDeployment, 'control' | 'brain'>) {
  const { config, route, bot, pool, journal } = host;
  if (!await custodyIsolated(config).catch(() => false)) refuse('telegram_production_isolation');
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
  const policyDeployment = { environmentId: config.environmentId, rolePolicy: config.rolePolicy };
  // The broker compares the database deployment's environment and policy digest with this profile's.
  const operator = new PrincipalBroker(pool, journal, policyDeployment, () => Promise.resolve({ ...host.pollOperator, channel: 'worker' }));
  const context = await check(() => operator.resolve(undefined, config.scope), 'telegram_production_deployment_binding');
  const lane = new TelegramPoll(pool, operator.transactions, context, bot.botId);
  await check(() => lane.withBot(async sql => {
    const found = await resolveTelegramIntakeRoute(sql, config.environmentId, config.scope, route);
    if (!found || canonicalDigest(found) !== canonicalDigest(route)) throw new Error('telegram_host_route_lost');
    if (await telegramIntakeBotBound(sql, config.environmentId, bot.botId)) throw new Error('telegram_intake_bot_bound');
  }), 'telegram_host_route_lost');
  // The route Owner holds an active owner membership reachable from Telegram in this Product.
  const owners = new PrincipalBroker(pool, journal, policyDeployment, (address: TelegramAddress) => Promise.resolve({
    channel: 'gogo_telegram', externalId: address.userId, sessionId: config.senderSessionId, telegram: address }), config.scope);
  const routeOwner = await check(async () => {
    const owner = await owners.resolve({ botId: bot.botId, chatId: route.chatId, topicId: '1', userId: route.ownerUserId }, config.scope);
    if (owner.channel !== 'gogo_telegram' || owner.principal.role !== 'owner') throw new Error('owner');
    return owner.principal.subject;
  }, 'telegram_production_owner');
  // The intake definers that commit a Goal and bind its Topic are reachable from this login.
  await check(async () => {
    const { rows } = await withConnection(pool, sql => sql.query(`SELECT
      has_function_privilege('v2.telegram_intake_create_grant(jsonb,text,text,text,text)', 'EXECUTE')
      AND has_function_privilege('v2.bind_telegram_intake_goal(text,text,text,text)', 'EXECUTE') AS allowed`));
    if (rows[0]?.allowed !== true) throw new Error('planning');
  }, 'telegram_production_planning_authority');
  if (deployment) {
    const { control, brain } = deployment;
    const workers = new PrincipalBroker(pool, journal, policyDeployment, control.verifyWorker);
    const worker = await check(async () => {
      const resolved = await workers.resolve(control.workerCredential, config.scope);
      if (!identity.has(resolved.channel + ':' + resolved.principal.role)) throw new Error('worker');
      return resolved;
    }, 'telegram_production_worker_identity');
    const commands = control.commands as unknown as Record<string, unknown>;
    if (!['resolvePlanDigests', 'resolveDecision', 'resolveReplan'].every(name => typeof commands[name] === 'function')) {
      refuse('telegram_production_planning_authority');
    }
    const ports = brain as Record<string, unknown> | undefined;
    if (typeof ports?.routes !== 'function' || typeof ports.credentials !== 'function') refuse('telegram_production_brain_unbound');
    // TGP-P1b: planner and critic commissioned with independent families, and the privacy/DPA review recorded.
    const providers = await check(() => new Promise<ReturnType<typeof requireProductionPlanningProviders>>(done =>
      done(requireProductionPlanningProviders(config.planning))), 'telegram_production_planning_providers');
    // TGP-P1b step 2 §3: one membership reads the direct intake origin and writes the Brain `none` audit (`command`),
    // publishes (`planning`) and starts the claimed synthesis through effect.preplan_read (`dispatch` under `reason`).
    // Read from its own membership facts.
    await check(() => workers.transactions.run(worker, { purpose: 'command', action: 'read' }, async sql => {
      const facts = membershipFacts.parse((await sql.query('SELECT privileges, purposes::text[] AS purposes FROM v2.policy_facts()')).rows);
      const held = facts[0];
      if (facts.length !== 1 || !held || planningWorkerPrivileges.some(privilege => !held.privileges.includes(privilege))
          || planningWorkerPurposes.some(purpose => !held.purposes.includes(purpose))) {
        throw new Error('membership');
      }
    }), 'telegram_production_worker_membership');
    // TGP-P1b step 2 §2: the Owner-signed planning manifest is pinned for this route, still in its window, names this
    // worker, the release's planner and critic, the privacy review the provider config carries, and a publish-grant
    // policy whose grantor is the route's bound Owner under this profile's role policy. tgp1b-cap.md §1: the signed cap
    // is the route window's total and holds at least one full planner reservation; the provider config's cap is the
    // per-turn acceptance bound, a different quantity (no equality).
    await check(() => workers.transactions.run(worker, { purpose: 'command', action: 'read' }, async sql => {
      const { claims } = await readTelegramPlanningManifest(sql, { environmentId: config.environmentId, scope: config.scope,
        route, planner: modelIdentity(productionPlannerRoute), critic: modelIdentity(productionCriticRoute), now: new Date() });
      if (claims.worker.actorId !== worker.principal.subject.actorId || claims.worker.principalId !== worker.principal.subject.principalId
          || claims.budget.capMicros < reasoningApiReserveMicros(productionPlannerRoute) || providers.planner.capMicros <= 0
          || claims.privacyReviewId !== providers.privacyReviewId
          || claims.publishGrantPolicy.grantor.actorId !== routeOwner.actorId
          || claims.publishGrantPolicy.grantor.principalId !== routeOwner.principalId
          || claims.publishGrantPolicy.policyVersion !== config.rolePolicy.policyId) {
        throw new Error('manifest');
      }
      // tgp1b-producer.md §2a: both pinned launchers registered, enabled and bound to the signed window.
      await requirePlanningLaunchers(sql, claims);
    }), 'telegram_production_planning_manifest');
  }
  await check(() => host.verifyBot(), 'telegram_bot_identity');
  await check(async () => {
    const described = namespaceRow.parse(await host.client.connection.withDeadline(Date.now() + 3_000, () =>
      host.client.workflowService.describeNamespace({ namespace: config.temporal.namespace })));
    if (described.namespaceInfo.name !== config.temporal.namespace) throw new Error('namespace');
  }, 'telegram_production_temporal');
  return { status: 'ready' as const, environmentId: config.environmentId, routeId: route.routeId, botId: bot.botId,
    namespace: config.temporal.namespace, queues: workflowQueues(config.environmentId, config.scope), policyDigest, registryDigest };
}
