import { constants } from 'node:fs';
import { access, lstat, realpath } from 'node:fs/promises';
import type { TelegramAddress, TenantContext } from '../contracts/identity.ts';
import { Client, Connection } from '@temporalio/client';
import { z } from 'zod';
import { canonicalDigest } from '../contracts/digests.ts';
import { sameSubject } from '../contracts/scope.ts';
import { OPERATION_REGISTRY, rolePolicyDigest } from '../contracts/policy.ts';
import type { RolePolicy } from '../contracts/policy.ts';
import { FileDenialJournal } from '../persistence/journal.ts';
import { PrincipalBroker } from '../persistence/policy.ts';
import { postgresPool, scopeKey, withConnection } from '../persistence/postgres.ts';
import type { ConnectionPool, DenialAuthority } from '../persistence/postgres.ts';
import { resolveTelegramIntakeRoute, telegramIntakeBotBound } from '../persistence/telegram-intake.ts';
import { TelegramPoll } from '../persistence/telegram-poll.ts';
import { telegramHostTransport } from '../telegram/host-transport.ts';
import type { TelegramHttps } from '../telegram/host-transport.ts';
import { workflowQueues } from '../temporal/wire.ts';
import { requireG5AppLogin } from './g5-app-login.ts';
import { hostOwnerGateOpen, readHostCredential } from './g5-host-files.ts';
import { ManagedTelegramBotSchema } from './telegram-config.ts';
import { TelegramProductionConfigSchema, telegramPollOperator, telegramProductionRoute } from './telegram-production-config.ts';
import { provisionedGrant, TelegramProductionGrantsSchema, telegramProductionProviderKeys, within } from './telegram-production-config.ts';
import { modelIdentity, reasoningApiReserveMicros } from '../reasoning/routes.ts';
import { readTelegramPlanningManifest, requirePlanningLaunchers } from '../persistence/telegram-planning-manifest.ts';
import { planningWorkerPrivileges, planningWorkerPurposes } from '../planning/telegram-planning-manifest.ts';
import { productionCriticRoute, productionPlannerRoute, productionPlanningProviderCodes, requireProductionPlanningProviders } from './production-planning.ts';
import type { KeyCustodyProbe, TelegramProductionConfig, TelegramProductionDeployment, TelegramProductionHost } from './telegram-production-config.ts';
import type { ReasoningWorkerDeployment } from './reasoning-worker-config.ts';

// Each refusal names the check that failed and nothing else: no DSN, token, path or Bot API text.
export const telegramProductionDoctorCodes = Object.freeze([
  'telegram_production_config', 'telegram_production_isolation', 'telegram_production_policy_digest',
  'telegram_production_registry_digest', 'telegram_production_policy_profile', 'telegram_production_app_login',
  'telegram_production_journal', 'telegram_production_deployment_binding', 'telegram_host_route_lost',
  'telegram_intake_bot_bound', 'telegram_bot_identity', 'telegram_token_custody', 'telegram_host_custody',
  'telegram_production_temporal', 'telegram_production_owner', 'telegram_production_worker_identity',
  'telegram_production_planning_authority', 'telegram_production_brain_unbound', ...productionPlanningProviderCodes,
  'telegram_production_worker_membership', 'telegram_production_planning_manifest',
  'telegram_production_claimed_bundle', 'telegram_production_key_custody', 'telegram_production_grants', 'telegram_production_claimed_ipc',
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

// The real probe: lstat metadata and the kernel's own access decision for this process (ACLs included). No bytes read.
export const hostKeyCustody: KeyCustodyProbe = Object.freeze({
  uid: () => process.getuid?.(),
  stat: async (file: string) => {
    let info: Awaited<ReturnType<typeof lstat>>;
    try { info = await lstat(file); } catch (error) {
      return (error as NodeJS.ErrnoException).code === 'EACCES' ? 'denied' as const : undefined;
    }
    return { uid: info.uid, mode: info.mode, isFile: info.isFile(), isSymbolicLink: info.isSymbolicLink() };
  },
  readable: (file: string) => access(file, constants.R_OK).then(() => true, () => false),
});

export type TelegramProductionDoctorHost = TelegramProductionHost & { readGrants(): Promise<Buffer> };

// Opens the host from its files. The gate is not read here: the doctor runs while the Owner keeps it closed.
export async function openTelegramProductionHost(input: unknown, release: string, https: TelegramHttps,
  connect: (address: string) => Connection = address => Connection.lazy({ address, connectTimeout: '2 seconds' })): Promise<TelegramProductionDoctorHost> {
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
  const readGrants = () => readHostCredential(config.grantsFile, forbidden, 'telegram_production_grants');
  const grant = provisionedGrant(config, readGrants);
  return { config, route: telegramProductionRoute(config), bot, pool, journal, transport: credentials.transport,
    verifyBot: credentials.verifyBot, gate, readGrants, grant, client, pollOperator: telegramPollOperator(config, scopeKey(config.scope)),
    keyCustody: hostKeyCustody, close: async () => { await Promise.allSettled([pool.end(), connection.close()]); } };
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

// I6d slice 1: the worker (this process, never root) cannot read the GitHub App key or the issuer key. Each key is a
// regular file (no symlink) owned by its own commissioned UID, distinct from the worker's and from each other, with no
// group or other permission bits, and the kernel refuses this process read access (which also covers an ACL).
async function keyCustodyHeld(config: TelegramProductionConfig, probe: KeyCustodyProbe) {
  const keys = config.keyCustody;
  const worker = probe.uid();
  if (!keys || worker === undefined || worker === 0 || keys.githubApp.uid === keys.issuer.uid) return false;
  for (const holder of [keys.githubApp, keys.issuer]) {
    if (holder.uid === worker) return false;
    // F-02: a lookup the worker may not make (EACCES on an ancestor) hides an absent key and a key held by the wrong
    // UID just as well as a held one, so it proves nothing: custody needs the key's own metadata. The holder directory
    // is searchable by the worker; the key file itself is not readable.
    const info = await probe.stat(holder.file);
    if (!info || info === 'denied' || !info.isFile || info.isSymbolicLink || info.uid !== holder.uid || (info.mode & 0o077) !== 0) return false;
    if (await probe.readable(holder.file)) return false;
  }
  return true;
}

// F-03: the authoritative grant row the gate reads per use (`v2.policy_caller_grants`, which already requires a live,
// unexpired, unrevoked grant to this caller), read back at startup for every provisioned reference.
const grantRow = z.object({ body: z.object({ grantId: z.string(), revision: z.number(), revokeEpoch: z.number(),
  expiresAt: z.iso.datetime({ offset: true }) }) });

const identity = new Set(['worker:service']);

// I6d 5c-2 (tgp1b-i6d5c2-ruling.md R3, R4): the control worker's one resolution path, for the doctor and the runtime
// alike. The proof is read from the control custody just before the broker resolves it (a renewed proof takes effect at
// the next resolution); the verifier checks it against the control commission; the resolved context is used only as a
// `worker:service` of the commissioned control subject (the signed manifest's `claims.worker`, checked by the doctor).
export async function resolveTelegramControlWorker(workers: PrincipalBroker<string>,
  control: Pick<TelegramProductionDeployment['control'], 'readWorkerCredential'>, config: TelegramProductionConfig) {
  const commissioned = config.control?.worker;
  try {
    if (!commissioned) throw new Error('telegram_production_config');
    const resolved = await workers.resolve(await control.readWorkerCredential(), config.scope);
    if (!identity.has(resolved.channel + ':' + resolved.principal.role) || !sameSubject(resolved.principal.subject, commissioned)) {
      throw new Error('worker');
    }
    return resolved;
  } catch { throw new Error('telegram_production_worker_identity'); }
}

const namespaceRow = z.object({ namespaceInfo: z.object({ name: z.string() }) });

// The route Owner holds an active owner membership reachable from Telegram in this Product.
async function routeOwnerContext(pool: ConnectionPool, journal: DenialAuthority, config: TelegramProductionConfig,
  route: TelegramProductionHost['route'], botId: string) {
  const policyDeployment = { environmentId: config.environmentId, rolePolicy: config.rolePolicy };
  const owners = new PrincipalBroker(pool, journal, policyDeployment, (address: TelegramAddress) => Promise.resolve({
    channel: 'gogo_telegram', externalId: address.userId, sessionId: config.senderSessionId, telegram: address }), config.scope);
  const ownerContext = await check(async () => {
    const owner = await owners.resolve({ botId, chatId: route.chatId, topicId: '1', userId: route.ownerUserId }, config.scope);
    if (owner.channel !== 'gogo_telegram' || owner.principal.role !== 'owner') throw new Error('owner');
    return owner;
  }, 'telegram_production_owner');
  return { owners, ownerContext };
}

// The planning worker's assurances, run by the control doctor for its worker and by the reasoning process for its own
// identity (I6d 5b-1, shape §3 step 3). Read-only.
async function planningWorkerChecks<Credential>(config: TelegramProductionConfig, route: TelegramProductionHost['route'],
  workers: PrincipalBroker<Credential>, worker: TenantContext, routeOwner: TenantContext['principal']['subject']) {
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
  // worker (I6d 5b-1: and the commissioned reasoning worker), the release's planner and critic, the privacy review the
  // provider config carries, and a publish-grant policy whose grantor is the route's bound Owner under this profile's
  // role policy. tgp1b-cap.md §1: the signed cap is the route window's total and holds at least one full planner
  // reservation; the provider config's cap is the per-turn acceptance bound, a different quantity (no equality).
  const commissioned = config.reasoning?.worker;
  await check(() => workers.transactions.run(worker, { purpose: 'command', action: 'read' }, async sql => {
    const { claims, digest } = await readTelegramPlanningManifest(sql, { environmentId: config.environmentId, scope: config.scope,
      route, planner: modelIdentity(productionPlannerRoute), critic: modelIdentity(productionCriticRoute), now: new Date() });
    const subject = worker.principal.subject;
    if (config.pins.planningManifestDigest === undefined || digest !== config.pins.planningManifestDigest
        || claims.worker.actorId !== subject.actorId || claims.worker.principalId !== subject.principalId
        || (commissioned && (claims.worker.actorId !== commissioned.actorId || claims.worker.principalId !== commissioned.principalId))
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

// I6d 5b-1 (tgp1b-i6d5b-shape.md §3 step 3): the reasoning process's readiness, run by the entry on its validated pool
// after the F-02 inventory pin check and before Temporal. It is the worker-only part of the control doctor, for the
// identity this process actually resolves: the private keys it must not read, `worker:service` as the commissioned
// reasoning worker, its membership and the signed manifest naming it. The Brain binding and claimed IPC pins were
// verified before the pool opened.
export function telegramReasoningReadiness(config: TelegramProductionConfig,
  reasoning: Pick<ReasoningWorkerDeployment, 'journal' | 'verifyWorker' | 'workerCredential'>, probe: KeyCustodyProbe = hostKeyCustody) {
  return async (pool: ConnectionPool) => {
    const commissioned = config.reasoning;
    if (!commissioned) refuse('telegram_production_config');
    if (!await keyCustodyHeld(config, probe).catch(() => false)) refuse('telegram_production_key_custody');
    const policyDeployment = { environmentId: config.environmentId, rolePolicy: config.rolePolicy };
    const workers = new PrincipalBroker(pool, reasoning.journal, policyDeployment, reasoning.verifyWorker);
    const worker = await check(async () => {
      const resolved = await workers.resolve(reasoning.workerCredential, config.scope);
      const subject = resolved.principal.subject;
      if (!identity.has(resolved.channel + ':' + resolved.principal.role) || subject.actorId !== commissioned.worker.actorId
          || subject.principalId !== commissioned.worker.principalId) throw new Error('worker');
      return resolved;
    }, 'telegram_production_worker_identity');
    const route = telegramProductionRoute(config);
    const { ownerContext } = await routeOwnerContext(pool, reasoning.journal, config, route, ManagedTelegramBotSchema.parse(config.bot).botId);
    await planningWorkerChecks(config, route, workers, worker, ownerContext.principal.subject);
  };
}

// TGP-P1 (#574) design §6 step 3: every mismatch keeps the service down. Read-only: nothing here writes.
// The commissioned config is the deployment manifest: its database, login, namespace, custody root and pins are
// checked against what the host actually reaches. `deployment` adds the worker identity, planning and Brain ports.
export async function doctorTelegramProduction(host: TelegramProductionDoctorHost,
  deployment?: Pick<TelegramProductionDeployment, 'control'>) {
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
  const { owners, ownerContext } = await routeOwnerContext(pool, journal, config, route, bot.botId);
  const routeOwner = ownerContext.principal.subject;
  // I6d slice 1 F-03: every provisioned grant reference (the Owner's Topic commands) is live in the database now, read
  // as the Owner would use it, so an expired, revoked or reissued reference keeps the service down before polling.
  // The per-use gate check stays: a grant can still expire or be revoked after startup. A missing file provisions none.
  await check(async () => {
    // Only an absent entry provisions nothing. An existing link or a failed custody read must refuse.
    const entry = await lstat(config.grantsFile).catch((error: unknown) => {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') return undefined;
      throw error;
    });
    if (!entry) return;
    const bytes = await host.readGrants();
    let provisioned: z.infer<typeof TelegramProductionGrantsSchema>['grants'];
    try { provisioned = TelegramProductionGrantsSchema.parse(JSON.parse(bytes.toString('utf8'))).grants; }
    finally { bytes.fill(0); }
    if (!provisioned.length) return;
    await owners.transactions.run(ownerContext, { purpose: 'owner-review', action: 'read' }, async sql => {
      const seen = new Set<string>();
      for (const { goalId, operation, grant } of provisioned) {
        const key = JSON.stringify([goalId, operation]);
        if (seen.has(key)) throw new Error('grant');
        seen.add(key);
        const { rows } = await sql.query('SELECT body FROM v2.policy_caller_grants($1,$2,$3,$4,$5,$6,$7)',
          [scopeKey(config.scope), grant.grantId, grant.revision, grant.revokeEpoch, 'goal', goalId, operation]);
        const leaf = rows.length ? grantRow.safeParse(rows[0]) : undefined;
        if (!leaf?.success || leaf.data.body.grantId !== grant.grantId || leaf.data.body.revision !== grant.revision
            || leaf.data.body.revokeEpoch !== grant.revokeEpoch || Date.parse(leaf.data.body.expiresAt) <= Date.now()) {
          throw new Error('grant');
        }
      }
    });
  }, 'telegram_production_grants');
  // The intake definers that commit a Goal and bind its Topic are reachable from this login.
  await check(async () => {
    const { rows } = await withConnection(pool, sql => sql.query(`SELECT
      has_function_privilege('v2.telegram_intake_create_grant(jsonb,text,text,text,text)', 'EXECUTE')
      AND has_function_privilege('v2.bind_telegram_intake_goal(text,text,text,text)', 'EXECUTE') AS allowed`));
    if (rows[0]?.allowed !== true) throw new Error('planning');
  }, 'telegram_production_planning_authority');
  if (deployment) {
    const { control } = deployment;
    // I6d 5b-1 (tgp1b-i6d5b-shape.md §1, §3): the claimed bundle, the four claimed IPC client pins and the Brain binding
    // are the reasoning process's: it reads them from its own custody and verifies them at its own startup. This process
    // never materializes them; it requires their public commission.
    if (!config.claimedIpc) refuse('telegram_production_claimed_ipc');
    if (!config.reasoning) refuse('telegram_production_brain_unbound');
    // I6d slice 1: the private keys this worker must not read.
    if (!await keyCustodyHeld(config, host.keyCustody).catch(() => false)) refuse('telegram_production_key_custody');
    if (!config.control) refuse('telegram_production_config');
    const workers = new PrincipalBroker(pool, journal, policyDeployment, control.verifyWorker);
    const worker = await check(() => resolveTelegramControlWorker(workers, control, config), 'telegram_production_worker_identity');
    await planningWorkerChecks(config, route, workers, worker, routeOwner);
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
