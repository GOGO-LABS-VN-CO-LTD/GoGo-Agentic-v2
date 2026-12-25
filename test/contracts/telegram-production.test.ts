import assert from 'node:assert/strict';
import { mkdtempSync, realpathSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, realpath, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import type { Client, Connection } from '@temporalio/client';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import { pilotRolePolicy, telegramProductionRolePolicy } from '../../src/contracts/g5-pilot-policy.ts';
import { OPERATION_REGISTRY, policyRegistry, rolePolicyDigest, TELEGRAM_CALLBACK_REGISTRY } from '../../src/contracts/policy.ts';
import { genesis } from '../../src/persistence/journal.ts';
import { scopeKey } from '../../src/persistence/postgres.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { telegramIntakeRouteId } from '../../src/persistence/telegram-intake.ts';
import { createTelegramProductionWorkers, runTelegramProductionCli, telegramProductionLanes, telegramProductionOnceConfig } from '../../src/entry/telegram-production.ts';
import { provisionedGrant, telegramProductionGrantsMaxBytes, TelegramProductionConfigSchema, telegramProductionRoute } from '../../src/entry/telegram-production-config.ts';
import type { TelegramProductionConfig, TelegramProductionDeployment, TelegramProductionHost } from '../../src/entry/telegram-production-config.ts';
import { doctorTelegramProduction, openTelegramProductionHost, parseTelegramProductionConfig } from '../../src/entry/telegram-production-doctor.ts';
import { telegramProductionDisabled } from '../../src/entry/telegram-production-lane.ts';
import { workflowQueues } from '../../src/temporal/wire.ts';
import { emptyGoalIntake } from '../fixtures/goal-artifacts.ts';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import { gogo, owner, session } from './fixtures.ts';

const cli = createTrustedAdapter(() => session(owner, gogo, 'owner'))(null);

const environmentId = 'tg-production';
// The default custody root exists, so the doctor's real-path checks run on it; the G5 root is elsewhere.
const custody = realpathSync(mkdtempSync(join(tmpdir(), 'tg-production-custody-')));
const g5Root = realpathSync(mkdtempSync(join(tmpdir(), 'tg-production-g5-')));
// The real production policy (tgprofile-design §1): its own policyId, decided against the callback registry.
const rolePolicy = telegramProductionRolePolicy();
const bot = { botId: '1001', username: 'AgentManagerBot', tokenRef: '/gogo-agentic/telegram/bots/production/token' };
const intake = { chatId: '-2001', ownerUserId: '4001', repository: 'GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2-sandbox',
  baseRef: 'main', allowedPaths: ['src', 'test'] };

function configInput(root = custody, overrides: Record<string, unknown> = {}) {
  return {
    profile: 'telegram-production', environmentId, scope: gogo, rolePolicy,
    pins: { policyDigest: rolePolicyDigest(rolePolicy), registryDigest: canonicalDigest(policyRegistry(rolePolicy)) },
    bot, intake, senderSessionId: 'telegram-owner',
    database: { appDsnFile: join(root, 'secrets', 'app.dsn'), login: 'gogo_telegram_app', name: 'gogo_telegram' },
    temporal: { address: '127.0.0.1:7233', namespace: 'gogo-telegram-production', controlBuildId: 'control-1', reasoningBuildId: 'reasoning-1' },
    journal: { directory: join(root, 'journal'), witness: join(root, 'witness.json'), keyFile: join(root, 'secrets', 'journal.key') },
    gateFile: join(root, 'gate'), credentialRoot: join(root, 'credentials'), grantsFile: join(root, 'grants.json'),
    custodyRoot: root, g5CustodyRoots: [g5Root], forbiddenRoots: [join(root, 'share')],
    pollIntervalMs: 2000, relayIntervalMs: 2000, ...overrides,
  };
}

type Facts = { appOnly?: boolean; login?: string; database?: string; dbDigest?: string; route?: boolean; botBound?: boolean;
  owner?: boolean; planning?: boolean };

function fakePool(config: TelegramProductionConfig, facts: Facts = {}): ConnectionPool {
  return {
    end: () => Promise.resolve(),
    connect: () => Promise.resolve({
      release() {},
      query(statement: string, args: unknown[] = []) {
        const rows: Record<string, unknown>[] = [];
        if (statement.includes('pg_has_role')) rows.push({ app_only: facts.appOnly ?? true });
        else if (statement.includes('current_user AS login')) rows.push({ login: facts.login ?? config.database.login,
          database: facts.database ?? config.database.name });
        else if (statement.includes('v2.lock_open_gate')) rows.push({ ready: true });
        else if (statement.includes('v2.resolve_principal')) {
          if (args[0] !== 'gogo_telegram') rows.push({ scope_id: scopeKey(config.scope), actor_id: 'poll', principal_id: 'poll', role: 'service', epoch: 1 });
          else if (facts.owner !== false) rows.push({ scope_id: scopeKey(config.scope), actor_id: 'owner', principal_id: 'owner', role: 'owner', epoch: 1 });
        } else if (statement.includes('has_function_privilege')) rows.push({ allowed: facts.planning ?? true });
        else if (statement.includes('v2.policy_facts')) rows.push({ role: 'service', active: true, epoch: 1, purposes: ['telegram-poll'],
          privileges: ['telegram_poll'], environment_id: config.environmentId, policy_digest: facts.dbDigest ?? rolePolicyDigest(config.rolePolicy),
          now: new Date('2026-12-25T00:00:00Z') });
        else if (statement.includes('v2.telegram_poll_operator')) rows.push({ allowed: true });
        else if (statement.includes('FROM v2.telegram_intake_routes') && facts.route !== false) rows.push({
          route_id: telegramIntakeRouteId(config.environmentId, config.scope, config.bot.botId, config.intake.chatId),
          owner_user_id: config.intake.ownerUserId, repository: config.intake.repository, base_ref: config.intake.baseRef,
          allowed_paths: config.intake.allowedPaths });
        else if (statement.includes('v2.telegram_intake_bot_bound')) rows.push({ bound: facts.botBound ?? false });
        return Promise.resolve({ rows, rowCount: rows.length });
      },
    }),
  };
}

function fakeHost(input: unknown, facts: Facts & { journal?: boolean; bot?: boolean; temporal?: boolean | string } = {}): TelegramProductionHost {
  const config = TelegramProductionConfigSchema.parse(input);
  const client = { connection: { withDeadline: (_deadline: number, work: () => Promise<unknown>) => work() },
    workflowService: { describeNamespace: () => facts.temporal === false ? Promise.reject(new Error('unavailable'))
      : Promise.resolve({ namespaceInfo: { name: typeof facts.temporal === 'string' ? facts.temporal : config.temporal.namespace } }) },
  } as unknown as Client;
  return { config, route: telegramProductionRoute(config), bot: config.bot, pool: fakePool(config, facts),
    journal: { head: () => facts.journal === false ? Promise.reject(new Error('witness')) : Promise.resolve({ ...genesis }) },
    transport: () => assert.fail('the doctor sends nothing'),
    verifyBot: () => facts.bot === false ? Promise.reject(new Error('telegram_bot_identity')) : Promise.resolve(),
    gate: () => Promise.reject(new Error('telegram_gate_closed')), grant: () => Promise.resolve(undefined), client,
    pollOperator: { externalId: 'telegram-poll-production', sessionId: 'telegram-poll-production' }, close: () => Promise.resolve() };
}

void test('#574 TGP-P1 production config shares no G5 pilot login, namespace or build and names one route', () => {
  const ok = parseTelegramProductionConfig(configInput());
  assert.deepEqual(telegramProductionRoute(ok), { ...intake, scope: gogo, botId: bot.botId,
    routeId: telegramIntakeRouteId(environmentId, gogo, bot.botId, intake.chatId) });
  const base = configInput();
  for (const overrides of [
    { database: { ...base.database, login: 'g5_exec_app' } },
    { temporal: { ...base.temporal, namespace: 'default' } },
    { temporal: { ...base.temporal, reasoningBuildId: 'control-1' } },
    // Custody outside the profile's root, or a root that overlaps a G5 pilot custody root.
    { gateFile: join(g5Root, 'gate') },
    { journal: { ...base.journal, keyFile: '/srv/elsewhere/journal.key' } },
    { g5CustodyRoots: [custody] }, { g5CustodyRoots: [join(custody, 'secrets')] },
  ]) assert.throws(() => parseTelegramProductionConfig({ ...base, ...overrides }), { message: 'telegram_production_isolation' });
  for (const overrides of [{ extra: true }, { profile: 'g5-pilot' }, { pollIntervalMs: 10 }, { relayIntervalMs: 10 },
    { bot: { ...bot, tokenRef: 'relative' } }, { reasoningNotAfter: '2026-12-31' }, { grants: [] }, { g5CustodyRoots: [] }]) {
    assert.throws(() => parseTelegramProductionConfig({ ...base, ...overrides }), { message: 'telegram_production_config' });
  }
});

// The installed deployment the doctor checks beside the host: worker identity, planning ports and real Brain ports.
const port = () => Promise.reject(new Error('fixture'));
const installed = (brain: unknown = { routes: port, credentials: port }) => ({
  control: { workerCredential: 'control', verifyWorker: () => Promise.resolve({ channel: 'worker', externalId: 'control', sessionId: 'control' }),
    grant: port, notifyWorkflow: port, commands: { resolvePlanDigests: port, resolveDecision: port, resolveReplan: port },
    goalArtifacts: emptyGoalIntake },
  reasoning: { workerCredential: 'reasoning', verifyWorker: (credential: string) => {
    assert.equal(credential, 'reasoning');
    return Promise.resolve({ channel: 'worker', externalId: credential, sessionId: credential });
  }, scope: gogo, policy: { environmentId, rolePolicy }, journal: { head: () => Promise.resolve(genesis) } },
  brain,
}) as unknown as Pick<TelegramProductionDeployment, 'control' | 'reasoning' | 'brain'>;

void test('#574 doctor refuses an unresolved reasoning credential with a healthy control worker', async () => {
  const deployment = installed();
  deployment.reasoning.verifyWorker = () => Promise.reject(new Error('private credential failure'));
  await assert.rejects(doctorTelegramProduction(fakeHost(configInput()), deployment), { message: 'telegram_production_worker_identity' });
});

void test('#574 TGP-P1 doctor reports ready with the profile queues when every check matches', async () => {
  const report = await doctorTelegramProduction(fakeHost(configInput()), installed());
  assert.equal(report.status, 'ready');
  assert.equal(report.namespace, 'gogo-telegram-production');
  assert.equal(report.policyDigest, rolePolicyDigest(rolePolicy));
  assert.equal(report.registryDigest, canonicalDigest(TELEGRAM_CALLBACK_REGISTRY));
  assert.notEqual(report.registryDigest, canonicalDigest(OPERATION_REGISTRY), 'the doctor hashes the registry the policy names');
  // The profile's own queues derive from its environment: none is shared with another environment's workers.
  assert.deepEqual(report.queues, workflowQueues(environmentId, gogo));
  assert.notDeepEqual(report.queues, workflowQueues('g5-pilot', gogo));
});

void test('#574 TGP-P1 doctor refuses on a policy or registry digest mismatch', async () => {
  const base = configInput();
  await assert.rejects(doctorTelegramProduction(fakeHost({ ...base, pins: { ...base.pins, policyDigest: 'a'.repeat(64) } })),
    { message: 'telegram_production_policy_digest' });
  await assert.rejects(doctorTelegramProduction(fakeHost({ ...base, pins: { ...base.pins, registryDigest: 'b'.repeat(64) } })),
    { message: 'telegram_production_registry_digest' });
  // A pin taken from the base registry does not match a policy decided against the callback registry.
  await assert.rejects(doctorTelegramProduction(fakeHost({ ...base, pins: { ...base.pins, registryDigest: canonicalDigest(OPERATION_REGISTRY) } })),
    { message: 'telegram_production_registry_digest' });
  // The database deployment carries another policy digest than the profile pins.
  await assert.rejects(doctorTelegramProduction(fakeHost(base, { dbDigest: 'c'.repeat(64) })), { message: 'telegram_production_deployment_binding' });
  // A profile without the Owner's Telegram Goal operations is refused even with matching pins.
  const pilot = pilotRolePolicy();
  await assert.rejects(doctorTelegramProduction(fakeHost({ ...base, rolePolicy: pilot,
    pins: { policyDigest: rolePolicyDigest(pilot), registryDigest: canonicalDigest(policyRegistry(pilot)) } })),
    { message: 'telegram_production_policy_profile' });
});

void test('#574 TGP-P1 doctor refuses on app login, journal, route, bot identity or Temporal mismatch', async () => {
  const cases: [Parameters<typeof fakeHost>[1], string][] = [
    [{ appOnly: false }, 'telegram_production_app_login'],
    [{ login: 'g5_exec_app' }, 'telegram_production_app_login'],
    [{ database: 'g5_pilot' }, 'telegram_production_app_login'],
    [{ journal: false }, 'telegram_production_journal'],
    [{ route: false }, 'telegram_host_route_lost'],
    [{ botBound: true }, 'telegram_intake_bot_bound'],
    [{ bot: false }, 'telegram_bot_identity'],
    [{ temporal: false }, 'telegram_production_temporal'],
    // A namespace that exists but is not the commissioned one.
    [{ temporal: 'default' }, 'telegram_production_temporal'],
  ];
  for (const [facts, code] of cases) {
    await assert.rejects(doctorTelegramProduction(fakeHost(configInput(), facts), installed()), { message: code }, code);
  }
});

void test('#574 TGP-P1 doctor refuses without Owner membership, planning authority, worker identity or real Brain ports', async () => {
  await assert.rejects(doctorTelegramProduction(fakeHost(configInput(), { owner: false }), installed()), { message: 'telegram_production_owner' });
  await assert.rejects(doctorTelegramProduction(fakeHost(configInput(), { planning: false }), installed()),
    { message: 'telegram_production_planning_authority' });
  const worker = installed();
  const human = { ...worker, control: { ...worker.control,
    verifyWorker: () => Promise.resolve({ channel: 'cli', externalId: 'control', sessionId: 'control' }) } } as typeof worker;
  await assert.rejects(doctorTelegramProduction(fakeHost(configInput()), human), { message: 'telegram_production_worker_identity' });
  // No closed-port fallback (OD-5/C1, 2026-11-23): without real Brain ports the service does not start.
  for (const brain of [null, {}, { routes: port }]) {
    await assert.rejects(doctorTelegramProduction(fakeHost(configInput()), installed(brain)), { message: 'telegram_production_brain_unbound' });
  }
});

void test('#574 TGP-P1 doctor refuses a custody file that resolves into a G5 pilot custody root', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'tg-production-link-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  await mkdir(join(root, 'secrets'));
  await writeFile(join(g5Root, 'journal.key'), Buffer.alloc(32, 1));
  await symlink(join(g5Root, 'journal.key'), join(root, 'secrets', 'journal.key'));
  await assert.rejects(doctorTelegramProduction(fakeHost(configInput(root)), installed()), { message: 'telegram_production_isolation' });
});

void test('#574 TGP-P1 the host reads its DSN, token and journal key from files and refuses another login', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'tg-production-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  await mkdir(join(root, 'secrets'), { mode: 0o700 });
  await writeFile(join(root, 'secrets', 'journal.key'), Buffer.alloc(32, 7), { mode: 0o600 });
  const tokenFile = join(root, 'credentials') + bot.tokenRef;
  await mkdir(dirname(tokenFile), { recursive: true, mode: 0o700 });
  await writeFile(tokenFile, '1001:PrivateOfflineToken', { mode: 0o600 });
  const dsn = join(root, 'secrets', 'app.dsn');
  const open = (value: string) => writeFile(dsn, value, { mode: 0o600 }).then(() => openTelegramProductionHost(configInput(root),
    join(root, 'release'), () => assert.fail('opening the host contacts no Bot API'),
    () => ({ close: () => Promise.resolve() }) as unknown as Connection));
  for (const value of ['postgres://g5_exec_app:x@127.0.0.1/gogo_telegram', 'postgres://gogo_telegram_app:x@127.0.0.1/g5_pilot',
    'postgres://gogo_telegram_app:x@db.example.com/gogo_telegram', 'postgres://gogo_telegram_app@127.0.0.1/gogo_telegram']) {
    await assert.rejects(open(value), { message: 'telegram_production_app_login' }, value);
  }
  const host = await open('postgres://gogo_telegram_app:x@localhost/gogo_telegram');
  t.after(() => host.close());
  assert.equal(host.route.routeId, telegramIntakeRouteId(environmentId, gogo, bot.botId, intake.chatId));
  assert.deepEqual(host.pollOperator, { externalId: 'telegram-poll-' + canonicalDigest({ environmentId, scope: scopeKey(gogo), botId: bot.botId }),
    sessionId: 'telegram-poll-' + canonicalDigest({ environmentId, scope: scopeKey(gogo), botId: bot.botId }) });
  const grants = Array.from({ length: 4096 }, (_, i) => ({ goalId: 'goal-' + i, operation: 'telegram.command.goal-status',
    grant: { grantId: 'status-' + i, revision: 1, revokeEpoch: 0 } }));
  await writeFile(host.config.grantsFile, JSON.stringify({ version: 1, grants }), { mode: 0o600 });
  const request = { operation: 'telegram.command.goal-status', resource: { kind: 'goal', scope: gogo, resourceId: 'goal-4095' } } as const;
  assert.deepEqual(await host.grant(cli, request as never), grants[4095]?.grant);
  await writeFile(host.config.grantsFile, JSON.stringify({ version: 1, grants }).padEnd(telegramProductionGrantsMaxBytes + 1));
  assert.equal(await host.grant(cli, request as never), undefined);
  // The token's bot prefix must be the configured bot.
  await writeFile(tokenFile, '2002:OtherBotToken', { mode: 0o600 });
  await assert.rejects(open('postgres://gogo_telegram_app:x@localhost/gogo_telegram'), { message: 'telegram_bot_identity' });
});

void test('#574 TGP-P1 the poll lane composes intake, bound Topics and wake; P2 paths stay disabled with a reason', async () => {
  const host = fakeHost(configInput());
  const once = telegramProductionOnceConfig(host, { control: { goalArtifacts: emptyGoalIntake } });
  assert.deepEqual(once.host?.intakeRoute, host.route);
  assert.equal(typeof once.host?.bound?.dispatch, 'function');
  assert.equal(typeof once.wake, 'function');
  assert.deepEqual(await once.intake.resolve(cli, undefined as never), []);
  const authority = once.authority as unknown as Record<string, (...args: unknown[]) => Promise<unknown>>;
  for (const port of ['resolvePlanDigests', 'resolveDecision', 'resolveReplan']) {
    await assert.rejects(authority[port]!(), { message: telegramProductionDisabled.decisions }, port);
  }
  assert.equal(typeof telegramProductionLanes(host, { control: { goalArtifacts: emptyGoalIntake } }).lane.relay, 'function');
});

void test('#574 TGP-P1 provisioned grants are read live: a Goal provisioned later resolves, a removed grant does not', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'tg-production-grants-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  const file = join(root, 'grants.json');
  const ref = (grantId: string) => ({ grantId, revision: 1, revokeEpoch: 0 });
  const provision = (grants: unknown[]) => writeFile(file, JSON.stringify({ version: 1, grants }), { mode: 0o600 });
  const grant = provisionedGrant({ scope: gogo }, () => readFile(file));
  const request = (operation: string, resourceId: string, scope = gogo) => ({ operation, resource: { kind: 'goal', scope, resourceId } }) as never;
  const status = (goalId: string) => grant(cli, request('telegram.command.goal-status', goalId));
  // No file yet: nothing resolves.
  assert.equal(await status('goal-1'), undefined);
  await provision([{ goalId: 'goal-1', operation: 'telegram.command.goal-status', grant: ref('status-1') }]);
  assert.deepEqual(await status('goal-1'), ref('status-1'));
  assert.equal(await grant(cli, request('goal.read', 'goal-1')), undefined);
  assert.equal(await status('goal-2'), undefined);
  assert.equal(await grant(cli, request('telegram.command.goal-approve', 'goal-1')), undefined);
  assert.equal(await grant(cli, request('telegram.command.goal-status', 'goal-1', { ...gogo, productId: 'other' })), undefined);
  // Provisioning adds a Goal after startup; the same resolver sees it.
  await provision([{ goalId: 'goal-1', operation: 'telegram.command.goal-status', grant: ref('status-1') },
    { goalId: 'goal-2', operation: 'telegram.command.goal-status', grant: ref('status-2') },
    { goalId: 'goal-1', operation: 'goal.read', grant: ref('read-1') }]);
  assert.deepEqual(await grant(cli, request('goal.read', 'goal-1')), ref('read-1'));
  assert.deepEqual(await status('goal-2'), ref('status-2'));
  // Provisioning removes goal-1's grant: it no longer resolves. A malformed or ambiguous file resolves nothing.
  await provision([{ goalId: 'goal-2', operation: 'telegram.command.goal-status', grant: ref('status-2') }]);
  assert.equal(await status('goal-1'), undefined);
  assert.equal(await grant(cli, request('goal.read', 'goal-1')), undefined);
  await provision([0, 1].map(() => ({ goalId: 'goal-2', operation: 'telegram.command.goal-status', grant: ref('status-2') })));
  assert.equal(await status('goal-2'), undefined);
  await writeFile(file, '{', { mode: 0o600 });
  assert.equal(await status('goal-2'), undefined);
});

void test('#574 TGP-P1 workers refuse another environment, a missing planning port and missing Brain ports', async () => {
  const host = fakeHost(configInput());
  const notify = () => Promise.resolve();
  const port = () => Promise.reject(new Error('fixture'));
  const deployment = (environment: string, notifyWorkflow: unknown = notify, brain: unknown = { routes: port, credentials: port }) => ({
    config: {}, https: () => assert.fail('no Bot API'), brain,
    control: { workerCredential: 'control', verifyWorker: port, grant: port, notifyWorkflow,
      commands: { resolvePlanDigests: port, resolveDecision: port, resolveReplan: port }, goalArtifacts: emptyGoalIntake },
    reasoning: { policy: { environmentId: environment, rolePolicy }, scope: gogo },
  }) as unknown as TelegramProductionDeployment;
  const connection = {} as never;
  await assert.rejects(createTelegramProductionWorkers(host, deployment('g5-pilot'), connection), { message: 'telegram_production_isolation' });
  await assert.rejects(createTelegramProductionWorkers(host, deployment(environmentId, null), connection),
    { message: 'telegram_production_port_required:notifyWorkflow' });
  // Never composed with C1 closed ports: no real Brain ports, no workers.
  await assert.rejects(createTelegramProductionWorkers(host, deployment(environmentId, notify, null), connection),
    { message: 'telegram_production_brain_unbound' });
});

void test('#574 TGP-P1 the entry needs an installed deployment and one of doctor or serve', async () => {
  const lines: string[] = [];
  assert.equal(await runTelegramProductionCli(['serve'], line => lines.push(line)), 1);
  assert.equal(await runTelegramProductionCli(['once'], line => lines.push(line)), 1);
  assert.deepEqual(lines.map(line => JSON.parse(line) as unknown), [
    { status: 'blocked', code: 'telegram_production_config_required' }, { status: 'blocked', code: 'telegram_production_required' }]);
});
