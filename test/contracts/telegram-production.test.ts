import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { chmodSync, closeSync, constants, mkdtempSync, openSync, realpathSync } from 'node:fs';
import { appendFile, chmod, mkdir, mkdtemp, open, readFile, realpath, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import type { Client, Connection } from '@temporalio/client';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import type { ToolManifest } from '../../src/contracts/expansion.ts';
import { telegramIntakeEvidenceBytes } from '../../src/planning/telegram-intake-evidence.ts';
import { pilotRolePolicy } from '../../src/contracts/g5-pilot-policy.ts';
import { OPERATION_REGISTRY, rolePolicyDigest } from '../../src/contracts/policy.ts';
import type { RolePolicy } from '../../src/contracts/policy.ts';
import { genesis } from '../../src/persistence/journal.ts';
import { scopeKey } from '../../src/persistence/postgres.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { telegramIntakeRouteId } from '../../src/persistence/telegram-intake.ts';
import { createTelegramProductionWorkers, runTelegramProductionCli, telegramProductionLanes, telegramProductionOnceConfig } from '../../src/entry/telegram-production.ts';
import { provisionedGrant, TelegramProductionConfigSchema, telegramProductionRoute } from '../../src/entry/telegram-production-config.ts';
import type { KeyCustodyProbe, TelegramProductionConfig, TelegramProductionDeployment } from '../../src/entry/telegram-production-config.ts';
import { readHostCredential } from '../../src/entry/g5-host-files.ts';
import { heldKeyCustody, keyCustodyTestConfig } from '../fixtures/key-custody.ts';
import { attesterOtherCa, attesterTestPin, caFingerprintOf, writeClaimedIpcPins } from '../fixtures/attester-pin.ts';
import { loadManagedTelegramControl, loadManagedTelegramReasoning, readManagedTelegramConfig, telegramControlManagedPorts,
  telegramReasoningManagedPorts } from '../../src/entry/telegram-production-managed.ts';
import type { TelegramControlAdapters, TelegramReasoningAdapters } from '../../src/entry/telegram-production-managed.ts';
import { telegramControlAdapters, telegramReasoningAdapters } from '../../src/entry/telegram-production-deployment.mts';
import { reasoningCommission, writeReasoningCustody } from '../fixtures/telegram-reasoning-custody.ts';
import { custodyOwner } from '../../src/entry/custody-owner.ts';
import { installTelegramProduction } from '../../src/entry/telegram-production-installation.ts';
import { installTelegramReasoning } from '../../src/entry/telegram-reasoning-installation.ts';
import { reasoningWorkerDeployment } from '../../src/entry/reasoning-worker-config.ts';
import { fixtureDeployment } from '../integration/pg-fixture.ts';
import { inventoryPinPath, writeBrainMaterial } from '../brain/reasoning-worker-brain-fixture.ts';
import type { TelegramProductionDoctorHost } from '../../src/entry/telegram-production-doctor.ts';
import { doctorTelegramProduction, hostKeyCustody, openTelegramProductionHost, parseTelegramProductionConfig, telegramReasoningReadiness }
  from '../../src/entry/telegram-production-doctor.ts';
import { telegramProductionDisabled } from '../../src/entry/telegram-production-lane.ts';
import { workflowQueues } from '../../src/temporal/wire.ts';
import { emptyGoalIntake } from '../fixtures/goal-artifacts.ts';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import { gogo, owner, session } from './fixtures.ts';
import { telegramPlanningManifestBytes } from '../../src/planning/telegram-planning-manifest.ts';
import type { SignedTelegramPlanningManifest, TelegramPlanningClaims } from '../../src/planning/telegram-planning-manifest.ts';
import { planningLauncherRows, planningTestClaims, planningTestKey, signPlanningManifest } from '../fixtures/telegram-planning-manifest.ts';

const cli = createTrustedAdapter(() => session(owner, gogo, 'owner'))(null);

const environmentId = 'tg-production';
// The default custody root exists, so the doctor's real-path checks run on it; the G5 root is elsewhere.
const custody = realpathSync(mkdtempSync(join(tmpdir(), 'tg-production-custody-')));
const g5Root = realpathSync(mkdtempSync(join(tmpdir(), 'tg-production-g5-')));
// I6d 5b-1: the reasoning UID's own custody root (its claimed IPC pins, Brain client pins and secrets) and runtime root.
const reasoningCustody = realpathSync(mkdtempSync(join(tmpdir(), 'tg-reasoning-custody-')));
const reasoningRuntime = join(realpathSync(tmpdir()), 'tg-reasoning-runtime');
const rolePolicy = { version: 1 as const, policyId: 'telegram-production-1', operations: OPERATION_REGISTRY } as RolePolicy;
const bot = { botId: '1001', username: 'AgentManagerBot', tokenRef: '/gogo-agentic/telegram/bots/production/token' };
const intake = { chatId: '-2001', ownerUserId: '4001', repository: 'GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2-sandbox',
  baseRef: 'main', allowedPaths: ['src', 'test'] };

function configInput(root = custody, overrides: Record<string, unknown> = {}) {
  return {
    profile: 'telegram-production', environmentId, scope: gogo, rolePolicy,
    pins: { policyDigest: rolePolicyDigest(rolePolicy), registryDigest: canonicalDigest(OPERATION_REGISTRY) },
    bot, intake, senderSessionId: 'telegram-owner',
    database: { appDsnFile: join(root, 'secrets', 'app.dsn'), login: 'gogo_telegram_app', name: 'gogo_telegram' },
    temporal: { address: '127.0.0.1:7233', namespace: 'gogo-telegram-production', controlBuildId: 'control-1', reasoningBuildId: 'reasoning-1' },
    journal: { directory: join(root, 'journal'), witness: join(root, 'witness.json'), keyFile: join(root, 'secrets', 'journal.key') },
    gateFile: join(root, 'gate'), credentialRoot: join(root, 'credentials'), grantsFile: join(root, 'grants.json'),
    custodyRoot: root, g5CustodyRoots: [g5Root], forbiddenRoots: [join(root, 'share')],
    pollIntervalMs: 2000, relayIntervalMs: 2000,
    planning: { planner: { keyFile: join(root, 'planner', 'key'), capMicros: 300_000 }, privacyReviewId: 'privacy-review-1' },
    keyCustody: keyCustodyTestConfig,
    ...reasoningCommission(reasoningCustody, reasoningRuntime),
    ...overrides,
  };
}

// I6d 5b-1: a config without the reasoning commission keeps the claimed IPC pins in the control root, as before 5b-1.
function withoutReasoning(input: Record<string, unknown>, root = custody) {
  const bare: Record<string, unknown> = { ...input, claimedIpc: writeClaimedIpcPins(root) };
  delete bare.reasoning;
  return bare;
}

type Facts = { appOnly?: boolean; login?: string; database?: string; dbDigest?: string; route?: boolean; botBound?: boolean;
  owner?: boolean; planning?: boolean; workerPrivileges?: string[]; workerPurposes?: string[];
  manifest?: (config: TelegramProductionConfig) => SignedTelegramPlanningManifest | null;
  // F-03: the authoritative caller-grant rows for one provisioned reference (default: live for a day).
  callerGrants?: (args: unknown[]) => Record<string, unknown>[];
  launcher?: Parameters<typeof planningLauncherRows>[2] };

// The deployment's pinned Owner key (test key) and the planning manifest it signed for the profile's route.
const ownerKey = planningTestKey();
const manifestFor = (config: TelegramProductionConfig, change: (claims: TelegramPlanningClaims) => void = () => {}) => {
  const claims = planningTestClaims({ environmentId: config.environmentId, scope: config.scope, route: telegramProductionRoute(config),
    signerKeyId: ownerKey.signerKeyId, policyVersion: config.rolePolicy.policyId });
  change(claims);
  return signPlanningManifest(claims, ownerKey.privateKey);
};

// Every caller-grant lookup the fakes answered (F-03): proves the preflight read each provisioned reference.
const callerGrants: unknown[][] = [];
function fakePool(config: TelegramProductionConfig, facts: Facts = {}): ConnectionPool {
  return {
    end: () => Promise.resolve(),
    connect: () => {
      let actor = '';
      return Promise.resolve({
      release() {},
      query(statement: string, args: unknown[] = []) {
        const rows: Record<string, unknown>[] = [];
        if (statement.includes("set_config('v2.actor'")) actor = String(args[0]);
        if (statement.includes('v2.telegram_planning_manifest(')) {
          const signed = (facts.manifest ?? manifestFor)(config);
          if (signed) rows.push({ revision: signed.claims.revision, manifest_digest: sha256(telegramPlanningManifestBytes(signed.claims)),
            signer_digest: signed.claims.signerKeyId, body: signed });
        } else if (statement.includes('v2.policy_caller_grants(')) {
          callerGrants.push(args);
          rows.push(...(facts.callerGrants ?? (([, grantId, revision, revokeEpoch]) => [{ body: { grantId, revision: Number(revision),
            revokeEpoch: Number(revokeEpoch), expiresAt: new Date(Date.now() + 86_400_000).toISOString() } }]))(args));
        } else if (statement.includes('FROM v2.tool_manifests t JOIN v2.tool_enablement e')) {
          rows.push(...planningLauncherRows(config.scope, args, facts.launcher));
        } else if (statement.includes('privileges, purposes::text[] AS purposes FROM v2.policy_facts') && actor === 'worker') {
          rows.push({ privileges: facts.workerPrivileges ?? ['command', 'dispatch', 'read', 'export'], purposes: facts.workerPurposes ?? ['command', 'planning', 'reason', 'verify'] });
        } else if (statement.includes('pg_has_role')) rows.push({ app_only: facts.appOnly ?? true });
        else if (statement.includes('current_user AS login')) rows.push({ login: facts.login ?? config.database.login,
          database: facts.database ?? config.database.name });
        else if (statement.includes('v2.lock_open_gate')) rows.push({ ready: true });
        else if (statement.includes('v2.resolve_principal')) {
          if (args[0] === 'worker' && args[1] === sha256('control')) {
            rows.push({ scope_id: scopeKey(config.scope), actor_id: 'worker', principal_id: 'worker', role: 'service', epoch: 1 });
          } else if (args[0] !== 'gogo_telegram') rows.push({ scope_id: scopeKey(config.scope), actor_id: 'poll', principal_id: 'poll', role: 'service', epoch: 1 });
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
      });
    },
  };
}

// `pinServed` (default on): a config without a manifest pin pins the digest of the manifest the fake serves, so each
// manifest case tests its own check. Off, the config keeps whatever pin (or none) it was given.
function fakeHost(input: unknown, facts: Facts & { journal?: boolean; bot?: boolean; temporal?: boolean | string; keyCustody?: KeyCustodyProbe;
  pinServed?: boolean } = {}): TelegramProductionDoctorHost {
  const parsed = TelegramProductionConfigSchema.parse(input);
  const served = facts.pinServed === false || parsed.pins.planningManifestDigest ? null : (facts.manifest ?? manifestFor)(parsed);
  const config = served ? { ...parsed, pins: { ...parsed.pins, planningManifestDigest: sha256(telegramPlanningManifestBytes(served.claims)) } } : parsed;
  const client = { connection: { withDeadline: (_deadline: number, work: () => Promise<unknown>) => work() },
    workflowService: { describeNamespace: () => facts.temporal === false ? Promise.reject(new Error('unavailable'))
      : Promise.resolve({ namespaceInfo: { name: typeof facts.temporal === 'string' ? facts.temporal : config.temporal.namespace } }) },
  } as unknown as Client;
  return { config, route: telegramProductionRoute(config), bot: config.bot, pool: fakePool(config, facts),
    journal: { head: () => facts.journal === false ? Promise.reject(new Error('witness')) : Promise.resolve({ ...genesis }) },
    transport: () => assert.fail('the doctor sends nothing'),
    verifyBot: () => facts.bot === false ? Promise.reject(new Error('telegram_bot_identity')) : Promise.resolve(),
    gate: () => Promise.reject(new Error('telegram_gate_closed')), grant: () => Promise.resolve(undefined), client,
    readGrants: () => readHostCredential(config.grantsFile, config.forbiddenRoots, 'telegram_production_grants'),
    pollOperator: { externalId: 'telegram-poll-production', sessionId: 'telegram-poll-production' },
    keyCustody: facts.keyCustody ?? heldKeyCustody(), close: () => Promise.resolve() };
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

// The installed control deployment the doctor checks beside the host: worker identity and planning ports.
const port = () => Promise.reject(new Error('fixture'));
const workerSession = () => Promise.resolve({ channel: 'worker', externalId: 'control', sessionId: 'control' });
const installed = () => ({
  control: { workerCredential: 'control', verifyWorker: workerSession,
    grant: port, notifyWorkflow: port, commands: { resolvePlanDigests: port, resolveDecision: port, resolveReplan: port },
    goalArtifacts: emptyGoalIntake },
}) as unknown as Pick<TelegramProductionDeployment, 'control'>;
// I6d 5b-1: the reasoning process's own deployment: its G8 binding and the complete claimed bundle (test doubles; the
// port values are later slices). Only the reasoning loader and installation see it.
const reasoningPorts = (brain: unknown = { broker: {}, ingress: {}, routes: {} }) => ({ brain, verifyWorker: workerSession,
  journal: { head: () => Promise.resolve({ ...genesis }) },
  claimedPlanning: { binding: port, open: port }, claimedSteps: { observation: { keyId: 'claimed-observation-v1',
    encryption: { seal: port, open: port } }, receipts: { verify: port }, plannerDispatch: port, criticDispatch: port,
  attester: attesterTestPin } });

// I6d slice 1 F-03 (Astra ruling 3): before polling, every provisioned grant reference is read back from the
// authoritative caller-grant function as the Owner uses it. The manifest stays valid; only the grant changes.
void test('#574 I6d doctor refuses an expired, revoked or reissued provisioned grant before polling', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'tg-production-grants-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  const grant = { grantId: 'status-grant-1', revision: 1, revokeEpoch: 1 };
  await writeFile(join(root, 'grants.json'), JSON.stringify({ version: 1, grants: [{ goalId: 'goal-1',
    operation: 'telegram.command.goal-status', grant }] }), { mode: 0o600 });
  callerGrants.length = 0;
  assert.equal((await doctorTelegramProduction(fakeHost(configInput(root)), installed())).status, 'ready');
  assert.deepEqual(callerGrants, [[scopeKey(gogo), 'status-grant-1', 1, 1, 'goal', 'goal-1', 'telegram.command.goal-status']]);
  const body = (change: Record<string, unknown>) => () => [{ body: { ...grant, expiresAt: new Date(Date.now() + 86_400_000).toISOString(), ...change } }];
  for (const [label, callerGrants] of [
    // The database no longer returns it as live (expired, revoked or not this caller's).
    ['not live', () => []],
    ['expired', body({ expiresAt: new Date(Date.now() - 1).toISOString() })],
    ['another revision', body({ revision: 2 })],
    ['another revoke epoch', body({ revokeEpoch: 2 })],
  ] as const) {
    await assert.rejects(doctorTelegramProduction(fakeHost(configInput(root), { callerGrants }), installed()),
      { message: 'telegram_production_grants' }, label);
  }
  // A provisioning file that is not the strict schema refuses; a missing one provisions nothing.
  await writeFile(join(root, 'grants.json'), JSON.stringify({ version: 1, grants: [{ goalId: 'goal-1', grant }] }));
  await assert.rejects(doctorTelegramProduction(fakeHost(configInput(root)), installed()), { message: 'telegram_production_grants' });
});

const liveEntry = { goalId: 'goal-1', operation: 'telegram.command.goal-status',
  grant: { grantId: 'status-grant-1', revision: 1, revokeEpoch: 1 } };

void test('#574 F-05 doctor refuses a live grant in a 0644 file', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'tg-grants-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  const file = join(root, 'grants.json');
  await writeFile(file, JSON.stringify({ version: 1, grants: [liveEntry] }), { mode: 0o600 });
  const host = fakeHost(configInput(root));
  assert.equal((await doctorTelegramProduction(host, installed())).status, 'ready');
  await chmod(file, 0o644);
  await assert.rejects(doctorTelegramProduction(host, installed()), { message: 'telegram_production_grants' });
});

void test('#574 F-06 doctor refuses duplicate live grants for the same Goal and operation', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'tg-grants-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  await writeFile(join(root, 'grants.json'), JSON.stringify({ version: 1, grants: [liveEntry, liveEntry] }), { mode: 0o600 });
  await assert.rejects(doctorTelegramProduction(fakeHost(configInput(root)), installed()), { message: 'telegram_production_grants' });
});

void test('#574 F-04 managed config refuses a FIFO before a writer arrives', async t => {
  const root = await mkdtemp(join(tmpdir(), 'tg-config-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const fifo = join(root, 'config');
  execFileSync('mkfifo', [fifo]);
  let writerOpened = false;
  const rescue = setTimeout(() => {
    closeSync(openSync(fifo, constants.O_RDWR | constants.O_NONBLOCK));
    writerOpened = true;
  }, 1000);
  try {
    await assert.rejects(readManagedTelegramConfig(fifo), { message: 'telegram_production_installation_untrusted' });
    assert.equal(writerOpened, false);
  } finally { clearTimeout(rescue); }
});

void test('#574 F-04 managed config refuses growth beyond 1 MiB after stat', async t => {
  const root = await mkdtemp(join(tmpdir(), 'tg-config-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const file = join(root, 'config');
  const config = JSON.stringify(configInput());
  await writeFile(file, config + ' '.repeat((1 << 20) - Buffer.byteLength(config)), { mode: 0o600 });
  // This process stands in for root, the config's owner (review F-04).
  t.mock.method(custodyOwner, 'publicConfig', () => process.getuid?.() ?? 0);
  assert.deepEqual(await readManagedTelegramConfig(file), parseTelegramProductionConfig(configInput()));
  const handle = await open(file);
  t.after(() => handle.close());
  const snapshot = await handle.stat();
  t.mock.method(Object.getPrototypeOf(handle) as typeof handle, 'stat', async () => {
    await appendFile(file, ' ');
    return snapshot;
  });
  await assert.rejects(readManagedTelegramConfig(file), { message: 'telegram_production_installation_untrusted' });
});

// I6d slice 1 F-04: the managed loaders read the commissioned config beside the release module, refuse a file they
// cannot trust, compose the deployment from the commissioned adapters, refuse the first missing port and validate the
// claimed bundle. I6d 5b-1: one loader per process, each needing only its own ports. The release registers neither the
// control factories nor the reasoning `claimedPlanning`/`observation`/`reasoning` factories (5b-2), so each process's
// default stops at its first missing port: activation stays closed.
void test('#574 I6d managed loaders load, validate and refuse missing ports before the entry runs', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'tg-production-managed-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  const file = join(root, 'telegram-production.config.json');
  const uid = process.getuid?.() ?? 0;
  assert.equal(custodyOwner.publicConfig(), 0);
  // Both loaders must refuse an owner mismatch even when the test process runs as root.
  await writeFile(file, JSON.stringify(configInput()), { mode: 0o644 });
  const owner = t.mock.method(custodyOwner, 'publicConfig', () => uid + 1);
  await assert.rejects(loadManagedTelegramReasoning({ configFile: file, adapters: telegramReasoningAdapters }),
    { message: 'telegram_production_installation_untrusted' });
  await assert.rejects(loadManagedTelegramControl({ configFile: file, adapters: telegramControlAdapters }),
    { message: 'telegram_production_installation_untrusted' });
  owner.mock.mockImplementation(() => uid);
  const ready = installed();
  const reasoning = reasoningPorts();
  const steps = reasoning.claimedSteps as unknown as Record<string, unknown>;
  // Every adapter call is recorded: a missing port refuses before any adapter (and so any custody read) runs.
  const called: string[] = [];
  const spy = <T>(name: string, value: () => T) => () => { called.push(name); return value(); };
  const control = { https: spy('https', () => () => Promise.reject(new Error('no Bot API'))), control: spy('control', () => ready.control) };
  const adapters = { reasoning: spy('reasoning', () => reasoning), claimedPlanning: spy('claimedPlanning', () => reasoning.claimedPlanning),
    observation: spy('observation', () => steps.observation), receipts: spy('receipts', () => steps.receipts),
    plannerDispatch: spy('plannerDispatch', () => steps.plannerDispatch), criticDispatch: spy('criticDispatch', () => steps.criticDispatch),
    attester: spy('attester', () => steps.attester) } as unknown as TelegramReasoningAdapters;
  const load = (change: Partial<Record<keyof TelegramReasoningAdapters, unknown>> = {}) =>
    loadManagedTelegramReasoning({ configFile: file, adapters: { ...adapters, ...change } as TelegramReasoningAdapters });
  const loadControl = (change: Partial<Record<keyof TelegramControlAdapters, unknown>> = {}) =>
    loadManagedTelegramControl({ configFile: file, adapters: { ...control, ...change } as TelegramControlAdapters });
  for (const loader of [load, loadControl]) {
    await rm(file, { force: true });
    await assert.rejects(loader(), { message: 'telegram_production_config_required' });
    await writeFile(file, '{', { mode: 0o600 });
    await assert.rejects(loader(), { message: 'telegram_production_config' });
    await writeFile(file, JSON.stringify({ ...configInput(), extra: true }));
    await assert.rejects(loader(), { message: 'telegram_production_config' });
    await writeFile(file, JSON.stringify(configInput(custody, { gateFile: join(g5Root, 'gate') })));
    await assert.rejects(loader(), { message: 'telegram_production_isolation' });
    await writeFile(file, JSON.stringify(configInput()));
    // Someone else can write it, it is a link, or it belongs to another UID: untrusted.
    await chmod(file, 0o620);
    await assert.rejects(loader(), { message: 'telegram_production_installation_untrusted' });
    await chmod(file, 0o600);
  }
  await symlink(file, join(root, 'link.json'));
  await assert.rejects(loadManagedTelegramReasoning({ configFile: join(root, 'link.json'), adapters }),
    { message: 'telegram_production_installation_untrusted' });
  // Owned by another UID than the commissioned owner.
  owner.mock.mockImplementation(() => uid + 1);
  await assert.rejects(loadManagedTelegramReasoning({ configFile: file, adapters }), { message: 'telegram_production_installation_untrusted' });
  owner.mock.mockImplementation(() => uid);
  // Each process's ports, and nothing of the other's.
  assert.deepEqual(telegramControlManagedPorts, ['https', 'control']);
  assert.deepEqual(telegramReasoningManagedPorts, ['plannerDispatch', 'receipts', 'criticDispatch', 'attester', 'claimedPlanning',
    'observation', 'reasoning']);
  called.length = 0;
  for (const name of telegramReasoningManagedPorts) {
    await assert.rejects(load({ [name]: undefined }), { message: 'telegram_production_port_required:' + name });
  }
  for (const name of telegramControlManagedPorts) {
    await assert.rejects(loadControl({ [name]: undefined }), { message: 'telegram_production_port_required:' + name });
  }
  assert.deepEqual(called, []);
  // The reasoning process runs only from its commission.
  await writeFile(file, JSON.stringify(withoutReasoning(configInput())));
  await assert.rejects(load(), { message: 'telegram_production_config' });
  await writeFile(file, JSON.stringify(configInput()));
  // The shipped release: the control process stops at its Bot API transport, the reasoning process at the claimed
  // planning factory.
  await assert.rejects(loadManagedTelegramControl({ configFile: file, adapters: telegramControlAdapters }),
    { message: 'telegram_production_port_required:https' });
  await assert.rejects(loadManagedTelegramReasoning({ configFile: file, adapters: telegramReasoningAdapters }),
    { message: 'telegram_production_port_required:claimedPlanning' });
  // The installations surface the loader's code (no path or text) instead of a bare "unavailable".
  await assert.rejects(installTelegramProduction(() => loadManagedTelegramControl({ configFile: file, adapters: telegramControlAdapters })),
    { message: 'telegram_production_port_required:https' });
  await assert.rejects(installTelegramReasoning(() => loadManagedTelegramReasoning({ configFile: file, adapters: telegramReasoningAdapters })),
    { message: 'telegram_production_port_required:claimedPlanning' });
  // A partial claimed bundle from the reasoning adapters refuses at validation.
  await assert.rejects(load({ attester: () => ({ ...attesterTestPin, ca: undefined }) }), { message: 'telegram_production_claimed_bundle' });
  await assert.rejects(load({ observation: () => ({ keyId: '', encryption: { seal: port } }) }), { message: 'telegram_production_claimed_bundle' });
  // Transferred from the control doctor: the worker's four claimed IPC client pins are proven from the reasoning custody
  // by the release's own adapters: a fingerprint of another CA, the CA in place of the leaf or a group-readable key refuses.
  const ipc = writeClaimedIpcPins(reasoningCustody);
  const real = { plannerDispatch: telegramReasoningAdapters.plannerDispatch, receipts: telegramReasoningAdapters.receipts,
    criticDispatch: telegramReasoningAdapters.criticDispatch, attester: telegramReasoningAdapters.attester };
  for (const [label, claimedIpc] of [
    ['planner other CA', { ...ipc, planner: { ...ipc.planner, caFingerprint: caFingerprintOf(attesterOtherCa) } }],
    ['verifier CA as leaf', { ...ipc, verifier: { ...ipc.verifier, certFile: ipc.verifier.caFile } }],
    ['supervisor other CA', { ...ipc, supervisor: { ...ipc.supervisor, caFingerprint: caFingerprintOf(attesterOtherCa) } }],
    ['attester other CA', { ...ipc, attester: { ...ipc.attester, caFingerprint: caFingerprintOf(attesterOtherCa) } }]] as const) {
    await writeFile(file, JSON.stringify({ ...configInput(), claimedIpc }));
    await assert.rejects(load(real), { message: 'telegram_production_claimed_ipc' }, label);
  }
  await writeFile(file, JSON.stringify(configInput()));
  chmodSync(ipc.verifier.keyFile, 0o640);
  try {
    await assert.rejects(load(real), { message: 'telegram_production_claimed_ipc' });
  } finally { writeClaimedIpcPins(reasoningCustody); }
  const deployment = await load();
  assert.deepEqual(deployment.config, parseTelegramProductionConfig(configInput()));
  assert.deepEqual(Object.keys(deployment).sort(), ['config', 'reasoning']);
  // The reasoning deployment is composed: each claimed member is exactly what its own adapter returned.
  assert.equal(deployment.reasoning.claimedPlanning, reasoning.claimedPlanning);
  assert.deepEqual(Object.keys(deployment.reasoning.claimedSteps ?? {}).sort(), Object.keys(steps).sort());
  for (const [name, value] of Object.entries(steps)) {
    assert.equal((deployment.reasoning.claimedSteps as unknown as Record<string, unknown>)[name], value, name);
  }
  // The installation, not the loader, owns the Brain binding (review F-08): the loader passes what the factory returned.
  assert.equal((deployment.reasoning as unknown as { brain: unknown }).brain, reasoning.brain);
  // The control deployment carries no reasoning member and no Brain port.
  const controlDeployment = await loadControl();
  assert.deepEqual(Object.keys(controlDeployment).sort(), ['config', 'control', 'https']);
  assert.equal(controlDeployment.control, ready.control);
});

// I6d slice 1: the real probe on real files: metadata of a present key, nothing for a missing one, 'denied' for a key
// under a directory this process may not search, and the kernel's read decision. Ownership by distinct service UIDs
// needs real accounts (a mini check); a file this test owns is readable, so the doctor would refuse it.
void test('#574 I6d host key custody probe reads metadata and access only', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'tg-key-custody-')));
  t.after(async () => { await chmod(join(root, 'locked'), 0o700).catch(() => undefined); await rm(root, { recursive: true, force: true }); });
  await writeFile(join(root, 'key.pem'), 'not a key', { mode: 0o600 });
  const fact = await hostKeyCustody.stat(join(root, 'key.pem'));
  assert.ok(fact && fact !== 'denied');
  assert.deepEqual(fact, { uid: process.getuid?.(), mode: fact.mode, isFile: true, isSymbolicLink: false });
  assert.equal(fact.mode & 0o777, 0o600);
  assert.equal(await hostKeyCustody.readable(join(root, 'key.pem')), true);
  assert.equal(await hostKeyCustody.stat(join(root, 'absent.pem')), undefined);
  await symlink(join(root, 'key.pem'), join(root, 'link.pem'));
  assert.equal((await hostKeyCustody.stat(join(root, 'link.pem')) as { isSymbolicLink: boolean }).isSymbolicLink, true);
  await mkdir(join(root, 'locked'));
  await writeFile(join(root, 'locked', 'key.pem'), 'not a key', { mode: 0o600 });
  await writeFile(join(root, 'locked', 'key2.pem'), 'not a key', { mode: 0o600 });
  await chmod(join(root, 'locked'), 0o000);
  if (process.getuid?.() !== 0) {
    assert.equal(await hostKeyCustody.stat(join(root, 'locked', 'key.pem')), 'denied');
    assert.equal(await hostKeyCustody.readable(join(root, 'locked', 'key.pem')), false);
    // F-02 on real files: under a directory the worker cannot search, an absent key and a key held by the wrong UID
    // (this process) both look like a held one to the access probe; the doctor refuses both.
    const worker = process.getuid?.() ?? 0;
    const locked = (name: string) => join(root, 'locked', name);
    for (const keyCustody of [
      // Both keys absent.
      { githubApp: { file: locked('absent.pem'), uid: worker + 1 }, issuer: { file: locked('absent2.pem'), uid: worker + 2 } },
      // Both keys present but held by this process, not by their commissioned UIDs.
      { githubApp: { file: locked('key.pem'), uid: worker + 1 }, issuer: { file: locked('key2.pem'), uid: worker + 2 } },
    ]) {
      await assert.rejects(doctorTelegramProduction(fakeHost(configInput(custody, { keyCustody }), { keyCustody: hostKeyCustody }), installed()),
        { message: 'telegram_production_key_custody' });
    }
    for (const file of [join(root, 'locked', 'absent.pem'), join(root, 'locked', 'key.pem')]) {
      assert.equal(await hostKeyCustody.stat(file), 'denied');
      assert.equal(await hostKeyCustody.readable(file), false);
    }
  }
});

// I6d slice 1 (tgp1b-i6d-design.md): before polling or spend, the doctor refuses a partial claimed bundle and any sign
// that the worker could read the GitHub App key or the issuer key. Metadata and access facts only.
// I6d slice 2 review F-02: the adapter and verifier pins name distinct peers and distinct sockets; each collision alone is
// refused by the config (and so by the doctor before polling).
void test('#574 I6d config refuses a shared planner/verifier/supervisor/attester peer URI, and separately a shared socket', () => {
  const ipc = writeClaimedIpcPins(reasoningCustody);
  const issues = (claimedIpc: unknown) => {
    const parsed = TelegramProductionConfigSchema.safeParse({ ...configInput(), claimedIpc });
    return parsed.success ? [] : parsed.error.issues.map(issue => issue.message);
  };
  assert.deepEqual(issues(ipc), []);
  assert.deepEqual(issues({ ...ipc, verifier: { ...ipc.verifier, peerUri: ipc.planner.peerUri } }), ['telegram_production_claimed_ipc_peer']);
  assert.deepEqual(issues({ ...ipc, verifier: { ...ipc.verifier, socket: ipc.planner.socket } }), ['telegram_production_claimed_ipc_socket']);
  // I6d slice 3: the launcher supervisor's pin shares neither peer nor socket with the adapter or the verifier.
  for (const other of [ipc.planner, ipc.verifier]) {
    assert.deepEqual(issues({ ...ipc, supervisor: { ...ipc.supervisor, peerUri: other.peerUri } }), ['telegram_production_claimed_ipc_peer']);
    assert.deepEqual(issues({ ...ipc, supervisor: { ...ipc.supervisor, socket: other.socket } }), ['telegram_production_claimed_ipc_socket']);
  }
  assert.ok(issues({ ...ipc, supervisor: undefined }).length > 0);
  // I6d slice 4: the critique attester's pin shares neither peer nor socket with the adapter, the verifier or the supervisor.
  for (const other of [ipc.planner, ipc.verifier, ipc.supervisor]) {
    assert.deepEqual(issues({ ...ipc, attester: { ...ipc.attester, peerUri: other.peerUri } }), ['telegram_production_claimed_ipc_peer']);
    assert.deepEqual(issues({ ...ipc, attester: { ...ipc.attester, socket: other.socket } }), ['telegram_production_claimed_ipc_socket']);
  }
  assert.ok(issues({ ...ipc, attester: undefined }).length > 0);
  assert.throws(() => parseTelegramProductionConfig({ ...configInput(), claimedIpc: { ...ipc, verifier: { ...ipc.verifier,
    peerUri: ipc.planner.peerUri } } }), { message: 'telegram_production_config' });
});

// I6d 5b-1: the claimed bundle, the claimed IPC pins and the Brain binding are the reasoning process's (verified there,
// see the managed loader and reasoning readiness tests); this doctor requires their public commission and never reads
// them. The private keys stay out of this worker's reach as before.
void test('#574 I6d doctor requires the public reasoning commission and refuses a private key the worker could read', async () => {
  const ready = await doctorTelegramProduction(fakeHost(configInput()), installed());
  assert.equal(ready.status, 'ready');
  const noIpc = configInput() as Record<string, unknown>;
  delete noIpc.claimedIpc;
  await assert.rejects(doctorTelegramProduction(fakeHost(noIpc), installed()), { message: 'telegram_production_claimed_ipc' });
  await assert.rejects(doctorTelegramProduction(fakeHost(withoutReasoning(configInput())), installed()),
    { message: 'telegram_production_brain_unbound' });
  // The reasoning custody is not this process's: with every reasoning file unreadable the doctor is still ready.
  const host = fakeHost(configInput());
  await chmod(reasoningCustody, 0o000);
  try {
    assert.equal((await doctorTelegramProduction(host, installed())).status, 'ready');
  } finally { await chmod(reasoningCustody, 0o700); }
  const { githubApp, issuer } = keyCustodyTestConfig;
  const probes: [string, KeyCustodyProbe][] = [
    ['root worker', heldKeyCustody({ uid: 0 })],
    ['unknown worker uid', heldKeyCustody({ uid: undefined })],
    ['worker owns the GitHub App key', heldKeyCustody({ uid: githubApp.uid })],
    ['worker owns the issuer key', heldKeyCustody({ uid: issuer.uid })],
    ['GitHub App key readable', heldKeyCustody({ readable: file => file === githubApp.file })],
    ['issuer key readable', heldKeyCustody({ readable: file => file === issuer.file })],
    ['group-readable key', heldKeyCustody({ stat: (file, fact) => file === issuer.file ? { ...fact, mode: 0o100640 } : fact })],
    ['other-readable key', heldKeyCustody({ stat: (file, fact) => file === githubApp.file ? { ...fact, mode: 0o100604 } : fact })],
    ['key held by another UID', heldKeyCustody({ stat: (file, fact) => file === githubApp.file ? { ...fact, uid: 777 } : fact })],
    ['symlinked key', heldKeyCustody({ stat: (file, fact) => file === issuer.file ? { ...fact, isSymbolicLink: true, isFile: false } : fact })],
    ['missing key', heldKeyCustody({ stat: (file, fact) => file === issuer.file ? undefined : fact })],
    // F-02: a holder directory the worker cannot search hides the key's metadata: refused, readable or not.
    ['unsearchable but readable', heldKeyCustody({ stat: (file, fact) => file === issuer.file ? 'denied' : fact,
      readable: file => file === issuer.file })],
    ['unsearchable', heldKeyCustody({ stat: (file, fact) => file === githubApp.file ? 'denied' : fact })],
  ];
  for (const [label, keyCustody] of probes) {
    await assert.rejects(doctorTelegramProduction(fakeHost(configInput(), { keyCustody }), installed()),
      { message: 'telegram_production_key_custody' }, label);
  }
  // The installed manifest pin is not the Owner-reviewed artifact (altered or reinstalled after review), or the config
  // carries no reviewed pin: refused before the workers start.
  const reviewed = manifestFor(parseTelegramProductionConfig(configInput()));
  const reviewedPin = sha256(telegramPlanningManifestBytes(reviewed.claims));
  const pinned = (manifest?: Facts['manifest']) => fakeHost(configInput(custody, { pins: { ...configInput().pins, planningManifestDigest: reviewedPin } }),
    manifest ? { manifest } : {});
  assert.equal((await doctorTelegramProduction(pinned(), installed())).status, 'ready');
  for (const altered of [
    (config: TelegramProductionConfig) => manifestFor(config, claims => {
      claims.repositories = claims.repositories.map(repo => ({ ...repo, snapshotPaths: [...repo.snapshotPaths, 'src/extra.ts'] })); }),
    (config: TelegramProductionConfig) => manifestFor(config, claims => { claims.budget.capMicros += 1; }),
    (config: TelegramProductionConfig) => manifestFor(config, claims => { claims.revision += 1; }),
  ]) {
    await assert.rejects(doctorTelegramProduction(pinned(altered), installed()), { message: 'telegram_production_planning_manifest' });
  }
  await assert.rejects(doctorTelegramProduction(fakeHost(configInput(), { pinServed: false }), installed()),
    { message: 'telegram_production_planning_manifest' });
  // Without the commissioned key holders the doctor does not start the workers.
  await assert.rejects(doctorTelegramProduction(fakeHost(configInput(custody, { keyCustody: undefined })), installed()),
    { message: 'telegram_production_key_custody' });
  // Both keys held by one UID, one file for both, or a key inside the worker's custody root: refused at parse.
  for (const keyCustody of [{ githubApp, issuer: { ...issuer, uid: githubApp.uid } }, { githubApp, issuer: { ...issuer, file: githubApp.file } },
    { githubApp: { ...githubApp, file: join(custody, 'github-app.pem') }, issuer }]) {
    assert.throws(() => parseTelegramProductionConfig(configInput(custody, { keyCustody })), { message: 'telegram_production_isolation' });
  }
});

void test('#574 TGP-P1 doctor reports ready with the profile queues when every check matches', async () => {
  const report = await doctorTelegramProduction(fakeHost(configInput()), installed());
  assert.equal(report.status, 'ready');
  assert.equal(report.namespace, 'gogo-telegram-production');
  assert.equal(report.policyDigest, rolePolicyDigest(rolePolicy));
  assert.equal(report.registryDigest, canonicalDigest(OPERATION_REGISTRY));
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
  // The database deployment carries another policy digest than the profile pins.
  await assert.rejects(doctorTelegramProduction(fakeHost(base, { dbDigest: 'c'.repeat(64) })), { message: 'telegram_production_deployment_binding' });
  // A profile without the Owner's Telegram Goal operations is refused even with matching pins.
  const pilot = pilotRolePolicy();
  await assert.rejects(doctorTelegramProduction(fakeHost({ ...base, rolePolicy: pilot,
    pins: { ...base.pins, policyDigest: rolePolicyDigest(pilot) } })), { message: 'telegram_production_policy_profile' });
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
  // No closed-port fallback (OD-5/C1, 2026-11-23): without the reasoning process's commissioned G8 binding the service
  // does not start.
  await assert.rejects(doctorTelegramProduction(fakeHost(withoutReasoning(configInput())), installed()),
    { message: 'telegram_production_brain_unbound' });
});

void test('#574 TGP-P1b doctor refuses without planning providers, without a privacy/DPA review or with a key outside custody', async () => {
  const base = configInput();
  await assert.rejects(doctorTelegramProduction(fakeHost({ ...base, planning: undefined }), installed()),
    { message: 'telegram_production_planning_providers' });
  await assert.rejects(doctorTelegramProduction(fakeHost({ ...base, planning: { ...base.planning, privacyReviewId: undefined } }), installed()),
    { message: 'telegram_production_provider_review_required' });
  // A provider key outside the profile's custody root is refused when the config is parsed.
  assert.throws(() => parseTelegramProductionConfig({ ...base, planning: { ...base.planning,
    planner: { ...base.planning.planner, keyFile: join(g5Root, 'planner.key') } } }), { message: 'telegram_production_isolation' });
});

void test('#574 TGP-P1b doctor refuses without the worker command membership or a matching pinned planning manifest', async () => {
  // Origin read alone (goal_read) or another purpose cannot write the Brain `none` audit.
  // Every planning privilege and purpose is required: dropping any one (dispatch/reason start the claimed synthesis).
  for (const facts of [{ workerPrivileges: ['goal_read'] }, { workerPrivileges: ['command'] }, { workerPrivileges: ['command', 'dispatch'] },
    { workerPrivileges: ['command', 'dispatch', 'read'] }, { workerPurposes: ['reason'] }, { workerPurposes: ['command'] },
    { workerPurposes: ['command', 'planning'] }, { workerPurposes: ['command', 'planning', 'reason'] }]) {
    await assert.rejects(doctorTelegramProduction(fakeHost(configInput(), facts), installed()), { message: 'telegram_production_worker_membership' });
  }
  for (const manifest of [
    () => null,
    (config: TelegramProductionConfig) => manifestFor(config, claims => { claims.worker = { actorId: 'other', principalId: 'other' }; }),
    // tgp1b-cap.md §1: a signed window total below one full planner reservation (425984) refuses.
    (config: TelegramProductionConfig) => manifestFor(config, claims => { claims.budget.capMicros = 425_983; }),
    (config: TelegramProductionConfig) => manifestFor(config, claims => { claims.privacyReviewId = 'privacy-review-2'; }),
    // I6d slice 1 "expired grant": the Owner's signed planning grant window (the only startup-checkable expiry; the
    // grants file carries none) has ended.
    (config: TelegramProductionConfig) => manifestFor(config, claims => { claims.notAfter = '2026-01-01T00:00:00.000Z'; }),
    // I6d slice 1 "wrong environment": signed for another environment.
    (config: TelegramProductionConfig) => manifestFor(config, claims => { claims.environmentId = 'g5-pilot'; }),
    (config: TelegramProductionConfig) => manifestFor(config, claims => { claims.routeDigest = 'd'.repeat(64); }),
    // The publish grant's grantor is not the route Owner, or its policy is another role policy.
    (config: TelegramProductionConfig) => manifestFor(config, claims => { claims.publishGrantPolicy.grantor = { actorId: 'poll', principalId: 'poll' }; }),
    (config: TelegramProductionConfig) => manifestFor(config, claims => { claims.publishGrantPolicy.policyVersion = 'role-policy-1'; }),
  ]) {
    await assert.rejects(doctorTelegramProduction(fakeHost(configInput(), { manifest }), installed()),
      { message: 'telegram_production_planning_manifest' });
  }
  // tgp1b-producer.md §2a: a launcher disabled, unregistered, bound to another window or with another digest refuses.
  for (const launcher of [(row: { digest: string; body: ToolManifest; enabled: boolean }) => ({ ...row, enabled: false }),
    () => undefined,
    (row: { digest: string; body: ToolManifest; enabled: boolean }) => {
      const body = { ...row.body, budgetScopeId: 'window-2' };
      return { ...row, body, digest: canonicalDigest(body) };
    },
    (row: { digest: string; body: ToolManifest; enabled: boolean }) => ({ ...row, digest: 'e'.repeat(64) })]) {
    await assert.rejects(doctorTelegramProduction(fakeHost(configInput(), { launcher }), installed()),
      { message: 'telegram_production_planning_manifest' });
  }
  // A signed pin whose registered body is bound to another window: the digest matches, the window does not.
  const otherWindow = (row: { digest: string; body: ToolManifest; enabled: boolean }) => {
    const body = { ...row.body, rateScopeId: 'window-2', budgetScopeId: 'window-2' };
    return { ...row, body, digest: canonicalDigest(body) };
  };
  await assert.rejects(doctorTelegramProduction(fakeHost(configInput(), { launcher: otherWindow,
    manifest: config => manifestFor(config, claims => {
      for (const slot of ['synthesis', 'challenger'] as const) {
        const pin = claims.providerGrantPolicy.launchers[slot];
        pin.manifestHash = planningLauncherRows(config.scope, [null, pin.manifestId], otherWindow)[0]!.digest;
      }
    }) }), installed()), { message: 'telegram_production_planning_manifest' });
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
  // The token's bot prefix must be the configured bot.
  await writeFile(tokenFile, '2002:OtherBotToken', { mode: 0o600 });
  await assert.rejects(open('postgres://gogo_telegram_app:x@localhost/gogo_telegram'), { message: 'telegram_bot_identity' });
});

const intakeControl = { goalArtifacts: emptyGoalIntake, intakeKeyId: 'telegram-intake-key',
  intakeReaders: [{ scope: gogo, principalId: 'planner-worker', actorId: 'planner-worker', purpose: 'planning', export: true }] };

void test('#574 TGP-P1 the poll lane composes intake, bound Topics and wake; P2 paths stay disabled with a reason', async () => {
  const host = fakeHost(configInput());
  const once = telegramProductionOnceConfig(host, { control: intakeControl });
  assert.deepEqual(once.host?.intakeRoute, host.route);
  assert.equal(typeof once.host?.bound?.dispatch, 'function');
  assert.equal(typeof once.wake, 'function');
  // TGP-P1b: the create stages the Owner's request as the Goal's one direct artifact, in the intake Brain, and a
  // trusted provisioner (not the generic one) writes its lineage, ACLs and direct origin after the create commits.
  const goal = { version: 1, path: { scope: gogo, goalId: 'tg-' + 'a'.repeat(64) }, environmentId, owner, phase: 'intake',
    workflowSequence: 0, projectionLag: 0, objective: 'Sửa câu chào', createdAt: '2026-12-25T08:00:00.000Z' } as const;
  const staged = await once.intake.resolve(cli, goal);
  assert.equal(staged.length, 1);
  const [artifact] = staged;
  assert.ok(artifact && 'bytes' in artifact);
  assert.deepEqual(artifact.evidence.brain, 'telegram-intake');
  assert.equal(artifact.evidence.ref.digest, sha256(telegramIntakeEvidenceBytes(goal, host.route)));
  assert.equal(artifact.keyId, 'telegram-intake-key');
  assert.deepEqual(artifact.origin, { kind: 'input', locator: goal.path.goalId, sourceRevision: `${goal.path.goalId}:1` });
  assert.equal(typeof once.intake.provision, 'function');
  const authority = once.authority as unknown as Record<string, (...args: unknown[]) => Promise<unknown>>;
  for (const port of ['resolvePlanDigests', 'resolveDecision', 'resolveReplan']) {
    await assert.rejects(authority[port]!(), { message: telegramProductionDisabled.decisions }, port);
  }
  assert.equal(typeof telegramProductionLanes(host, { control: intakeControl }).lane.relay, 'function');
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
  assert.equal(await status('goal-2'), undefined);
  assert.equal(await grant(cli, request('telegram.command.goal-approve', 'goal-1')), undefined);
  assert.equal(await grant(cli, request('telegram.command.goal-status', 'goal-1', { ...gogo, productId: 'other' })), undefined);
  // Provisioning adds a Goal after startup; the same resolver sees it.
  await provision([{ goalId: 'goal-1', operation: 'telegram.command.goal-status', grant: ref('status-1') },
    { goalId: 'goal-2', operation: 'telegram.command.goal-status', grant: ref('status-2') }]);
  assert.deepEqual(await status('goal-2'), ref('status-2'));
  // Provisioning removes goal-1's grant: it no longer resolves. A malformed or ambiguous file resolves nothing.
  await provision([{ goalId: 'goal-2', operation: 'telegram.command.goal-status', grant: ref('status-2') }]);
  assert.equal(await status('goal-1'), undefined);
  await provision([0, 1].map(() => ({ goalId: 'goal-2', operation: 'telegram.command.goal-status', grant: ref('status-2') })));
  assert.equal(await status('goal-2'), undefined);
  await writeFile(file, '{', { mode: 0o600 });
  assert.equal(await status('goal-2'), undefined);
});

void test('#574 TGP-P1 workers refuse without a reasoning commission and with a missing planning port', async () => {
  const host = fakeHost(configInput());
  const notify = () => Promise.resolve();
  const port = () => Promise.reject(new Error('fixture'));
  const deployment = (notifyWorkflow: unknown = notify) => ({
    config: {}, https: () => assert.fail('no Bot API'),
    control: { workerCredential: 'control', verifyWorker: port, grant: port, notifyWorkflow,
      commands: { resolvePlanDigests: port, resolveDecision: port, resolveReplan: port }, goalArtifacts: emptyGoalIntake },
  }) as unknown as TelegramProductionDeployment;
  const connection = {} as never;
  // I6d 5b-1: without the reasoning commission there is no isolated reasoning process to pair with.
  await assert.rejects(createTelegramProductionWorkers(fakeHost(withoutReasoning(configInput())), deployment(), connection),
    { message: 'telegram_production_isolation' });
  await assert.rejects(createTelegramProductionWorkers(host, deployment(null), connection),
    { message: 'telegram_production_port_required:notifyWorkflow' });
});

// I6d slice 5 (tgp1b-i6d-design.md row 5), 5b-1: the profile's reasoning process installs `{ config, reasoning }` from its
// own loader and configures the standalone reasoning worker with that `reasoning` member, bound to the commissioned
// environment, Product, role policy, Temporal address, namespace and reasoning build ID, and to its own custody: the
// worker credential, Brain client pins and DSN come from the reasoning custody files. Anything else configures nothing.
void test('#574 I6d the reasoning preload configures the worker from its own deployment and custody only', async () => {
  const commission = writeReasoningCustody(reasoningCommission(reasoningCustody, reasoningRuntime), environmentId, configInput().database);
  const config = { ...configInput(), ...commission };
  const { address, namespace, reasoningBuildId } = config.temporal;
  const env = { V2_TEMPORAL_ADDRESS: address, V2_TEMPORAL_NAMESPACE: namespace, V2_REASONING_BUILD_ID: reasoningBuildId };
  const base = reasoningPorts() as unknown as Record<string, unknown>;
  const reasoning = (overrides: Record<string, unknown> = {}) => ({ ...base, workerCredential: 'adapter-credential',
    policy: { environmentId, rolePolicy }, scope: gogo, ...overrides });
  // No Bot API transport and no control worker: the reasoning process never needs them.
  const deployment = (value: unknown = reasoning()) => ({ config, reasoning: value });
  const bare = withoutReasoning(config);
  const cases: [unknown, Record<string, string>, string][] = [
    [deployment(reasoning({ policy: { environmentId: 'g5-pilot', rolePolicy } })), env, 'telegram_production_isolation'],
    [deployment(reasoning({ scope: { ...gogo, productId: 'other-product' } })), env, 'telegram_production_isolation'],
    [deployment(reasoning({ policy: { environmentId, rolePolicy: { ...rolePolicy, policyId: 'other-policy' } } })), env, 'telegram_production_isolation'],
    [deployment(reasoning({ claimedSteps: undefined })), env, 'telegram_production_claimed_bundle'],
    // Review F-05: the synthesis observation seals under another purpose's commissioned key (the snapshot key).
    [deployment(reasoning({ claimedSteps: { ...(base.claimedSteps as Record<string, unknown>),
      observation: { keyId: commission.reasoning.artifactKeys.snapshot.keyId, encryption: { seal: port, open: port } } } })), env,
    'telegram_production_claimed_bundle'],
    [deployment(null), env, 'telegram_production_installation_unavailable'],
    [{ ...deployment(), config: { ...config, temporal: undefined } }, env, 'telegram_production_config'],
    [{ ...deployment(), config: bare }, env, 'telegram_production_config'],
    [deployment(), { ...env, V2_TEMPORAL_NAMESPACE: 'gogo-g5-pilot' }, 'telegram_reasoning_temporal_binding'],
    [deployment(), { ...env, V2_REASONING_BUILD_ID: 'reasoning-0' }, 'telegram_reasoning_temporal_binding'],
    [deployment(), { ...env, V2_TEMPORAL_ADDRESS: '127.0.0.1:7234' }, 'telegram_reasoning_temporal_binding'],
    [deployment(), { V2_TEMPORAL_ADDRESS: address, V2_TEMPORAL_NAMESPACE: namespace }, 'telegram_reasoning_temporal_binding'],
    // Review F-03, moved by 5b-1: no DSN in the service environment, even the commissioned one; the pool's DSN is the
    // custody file's (its login and database rules: telegram-reasoning-deployment.test.ts).
    [deployment(), { ...env, V2_REASONING_APP_DB: `postgresql://${config.database.login}:secret@127.0.0.1:5432/${config.database.name}` },
      'telegram_reasoning_database_binding'],
  ];
  for (const [value, environment, code] of cases) {
    await assert.rejects(installTelegramReasoning(() => value as never, environment), { message: code }, code);
  }
  await assert.rejects(installTelegramReasoning(() => { throw new Error('secret detail'); }, env),
    { message: 'telegram_production_installation_unavailable' });
  assert.throws(() => reasoningWorkerDeployment(), { message: 'reasoning_worker_config_required:deployment' });
  const commissioned = deployment() as { config: unknown; reasoning: Record<string, unknown> };
  const configured = await installTelegramReasoning(() => commissioned as never, env);
  assert.equal(reasoningWorkerDeployment(), configured);
  // The adapter's ports pass through unchanged; the secrets are the custody's, never the adapter's.
  assert.equal(configured.claimedSteps, commissioned.reasoning.claimedSteps);
  assert.equal(configured.claimedPlanning, commissioned.reasoning.claimedPlanning);
  assert.equal(configured.workerCredential, 'reasoning-worker-credential');
  assert.equal(configured.database?.dsn, `postgresql://${config.database.login}:secret@127.0.0.1:1/${config.database.name}`);
  assert.equal(configured.brain.broker?.brokerUri, commission.reasoning.brain.broker.peerUri);
  assert.equal(configured.brain.ingress?.ingressUri, commission.reasoning.brain.ingress.peerUri);
  assert.equal(typeof configured.readiness, 'function');
  assert.notEqual(configured.journal, commissioned.reasoning.journal);
});

// I6d 5b-1 (tgp1b-i6d5b-shape.md §3 step 3): the worker-only doctor checks, transferred to the reasoning process for the
// identity it actually resolves: the private keys out of its reach, `worker:service` as the commissioned reasoning
// worker, its membership and the Owner-signed manifest naming it. The control doctor keeps requiring the manifest to
// name the commissioned reasoning worker.
void test('#574 I6d reasoning readiness proves the commissioned worker, its membership and the manifest naming it', async () => {
  type Change = { facts?: Parameters<typeof fakeHost>[1]; config?: Record<string, unknown>; verifyWorker?: unknown };
  const ready = (change: Change = {}) => {
    const host = fakeHost(configInput(custody, change.config), change.facts);
    return telegramReasoningReadiness(host.config, { journal: host.journal, verifyWorker: (change.verifyWorker ?? workerSession) as never,
      workerCredential: 'control' }, change.facts?.keyCustody ?? heldKeyCustody())(host.pool);
  };
  await ready();
  const section = configInput().reasoning;
  const otherWorker = { config: { reasoning: { ...section, worker: { ...section.worker, actorId: 'other-worker', principalId: 'other-worker' } } } };
  const cases: [string, Change, string][] = [
    ['another commissioned worker', otherWorker, 'telegram_production_worker_identity'],
    ['not a worker session', { verifyWorker: () => Promise.resolve({ channel: 'cli', externalId: 'control', sessionId: 'control' }) },
      'telegram_production_worker_identity'],
    ['no dispatch privilege', { facts: { workerPrivileges: ['command', 'read', 'export'] } }, 'telegram_production_worker_membership'],
    ['no reason purpose', { facts: { workerPurposes: ['command', 'planning', 'verify'] } }, 'telegram_production_worker_membership'],
    ['manifest names another worker', { facts: { manifest: config => manifestFor(config, claims => {
      claims.worker = { actorId: 'other-worker', principalId: 'other-worker' }; }) } }, 'telegram_production_planning_manifest'],
    ['no route Owner', { facts: { owner: false } }, 'telegram_production_owner'],
    ['issuer key readable', { facts: { keyCustody: heldKeyCustody({ readable: file => file === keyCustodyTestConfig.issuer.file }) } },
      'telegram_production_key_custody'],
  ];
  for (const [label, change, code] of cases) await assert.rejects(ready(change), { message: code }, label);
  // The control doctor: a manifest naming its own worker but not the commissioned reasoning worker is refused.
  await assert.rejects(doctorTelegramProduction(fakeHost(configInput(custody, otherWorker.config)), installed()),
    { message: 'telegram_production_planning_manifest' });
});

// I6d slice 5: the Telegram reasoning process is the standalone reasoning entry under the reasoning preload's
// installation, so its startup reads the inventory pin and binds the commissioned environment before any pool or poll.
// Each child installs a Telegram deployment whose `reasoning` member is the integration reasoning deployment (with the
// claimed bundle) and runs src/entry/reasoning-worker.ts; the entry's pin module reads the file the case names.
void test('#574 I6d the Telegram reasoning process refuses a missing or drifted inventory pin and another environment at startup',
  { timeout: 120_000 }, async t => {
    const directory = await realpath(await mkdtemp(join(tmpdir(), 'tg-reasoning-startup-')));
    t.after(() => rm(directory, { recursive: true, force: true }));
    const brain = join(directory, 'brain');
    const otherBrain = join(directory, 'other-brain');
    await mkdir(brain, { mode: 0o700 });
    await mkdir(otherBrain, { mode: 0o700 });
    writeBrainMaterial(brain, fixtureDeployment.environmentId);
    writeBrainMaterial(otherBrain, 'other-environment');
    const pin = JSON.parse(await readFile(inventoryPinPath(brain), 'utf8')) as Record<string, unknown>;
    const drifted = join(directory, 'drifted-pin.json');
    await writeFile(drifted, JSON.stringify({ ...pin, key_id: 'f'.repeat(64) }), { mode: 0o600 });
    const fixture = join(directory, 'fixture.json');
    await writeFile(fixture, JSON.stringify({ directory, brainDirectory: brain, key: 'ab'.repeat(32), grants: {}, cases: {} }), { mode: 0o600 });
    // I6d 5b-1: the reasoning custody (worker credential, Brain client pins, DSN on a closed loopback port) is written
    // for real; the child reads it under this UID like the installed service.
    const config = { ...configInput(), ...writeReasoningCustody(reasoningCommission(reasoningCustody, reasoningRuntime),
      fixtureDeployment.environmentId, configInput().database) };
    const configFile = join(directory, 'config.json');
    await writeFile(configFile, JSON.stringify(config), { mode: 0o600 });
    const url = (path: string) => new URL(path, import.meta.url).href;
    const hooks = join(directory, 'hooks.mjs');
    await writeFile(hooks, `const target = ${JSON.stringify(url('../../src/persistence/brain-inventory-pin.ts'))};
const parent = ${JSON.stringify(url('../../src/entry/reasoning-worker-brain.ts'))};
const replacement = ${JSON.stringify(url('../integration/telegram-reasoning-inventory-pin.ts'))};
export async function resolve(specifier, context, next) {
  const result = await next(specifier, context);
  return result.url === target && context.parentURL === parent ? { ...result, url: replacement, shortCircuit: true } : result;
}
`);
    const preload = join(directory, 'preload.mjs');
    await writeFile(preload, `import ${JSON.stringify(import.meta.resolve('tsx'))};
import { register } from 'node:module';
import { readFileSync } from 'node:fs';
register(${JSON.stringify(pathToFileURL(hooks).href)});
const { integrationDeployment } = await import(${JSON.stringify(url('../integration/worker-entry.ts'))});
const { installTelegramReasoning } = await import(${JSON.stringify(url('../../src/entry/telegram-reasoning-installation.ts'))});
const { rolePolicyDigest } = await import(${JSON.stringify(url('../../src/contracts/policy.ts'))});
const { attesterTestPin } = await import(${JSON.stringify(url('../fixtures/attester-pin.ts'))});
const fn = () => Promise.resolve(undefined);
const reasoning = { ...integrationDeployment(), collector: { open: fn }, claimedPlanning: { binding: () => undefined, open: fn },
  claimedSteps: { observation: { keyId: 'claimed-observation-v1', encryption: { seal: fn, open: fn } }, receipts: { verify: fn },
    plannerDispatch: fn, criticDispatch: fn, attester: attesterTestPin } };
const base = JSON.parse(readFileSync(process.env.TG_REASONING_CONFIG, 'utf8'));
const config = { ...base, environmentId: reasoning.policy.environmentId, scope: reasoning.scope, rolePolicy: reasoning.policy.rolePolicy,
  pins: { ...base.pins, policyDigest: rolePolicyDigest(reasoning.policy.rolePolicy) } };
await installTelegramReasoning(() => ({ config, reasoning }));
`);
    const entry = fileURLToPath(new URL('../../src/entry/reasoning-worker.ts', import.meta.url));
    const { address, namespace, reasoningBuildId } = config.temporal;
    const start = (pinFile: string, overrides: Record<string, string> = {}) => new Promise<{ code: number | null; stderr: string }>(done => {
      const env: NodeJS.ProcessEnv = { PATH: process.env.PATH, HOME: process.env.HOME, FIXTURE_PROVISION_DB: 'postgresql://localhost:1/startup',
        WORKER_ENTRY_CONFIG: fixture, V2_REASONING_IDENTITY: 'tg-reasoning-startup', TG_REASONING_CONFIG: configFile, TG_REASONING_PIN: pinFile,
        V2_TEMPORAL_ADDRESS: address, V2_TEMPORAL_NAMESPACE: namespace, V2_REASONING_BUILD_ID: reasoningBuildId, ...overrides };
      execFile(process.execPath, ['--import', preload, entry], { env, timeout: 60_000 }, (error, _stdout, stderr) => {
        done({ code: error ? (typeof error.code === 'number' ? error.code : null) : 0, stderr });
      });
    });
    const refused = async (pinFile: string, code: string, overrides: Record<string, string> = {}) => {
      const result = await start(pinFile, overrides);
      assert.equal(result.code, 1, result.stderr);
      assert.ok(result.stderr.includes('Error: ' + code), result.stderr);
    };
    // Every Brain check passes, the inventory pin included; with no Bot API transport, control worker or DSN in its
    // environment, the entry reaches the database its custody DSN names (nothing listens on port 1) and stops there,
    // before any Temporal connection.
    const valid = await start(inventoryPinPath(brain));
    assert.equal(valid.code, 1, valid.stderr);
    assert.ok(valid.stderr.includes('ECONNREFUSED') && !/brain_|telegram_reasoning_|reasoning_worker_config_required/u.test(valid.stderr), valid.stderr);
    // Review F-03, moved by 5b-1: a DSN in the service environment refuses in the preload, before any pool.
    const otherLogin = await start(inventoryPinPath(brain), { V2_REASONING_APP_DB: `postgresql://g5_exec_app:secret@127.0.0.1:1/${config.database.name}` });
    assert.equal(otherLogin.code, 1, otherLogin.stderr);
    assert.ok(otherLogin.stderr.includes('telegram_reasoning_database_binding') && !otherLogin.stderr.includes('ECONNREFUSED'), otherLogin.stderr);
    await refused(join(directory, 'absent-pin.json'), 'brain_inventory_pin_unavailable');
    await refused(drifted, 'brain_inventory_pin_unavailable');
    await refused(inventoryPinPath(otherBrain), 'brain_inventory_environment_mismatch');
    // Another namespace than the commissioned one: the preload refuses before the entry evaluates.
    const other = await start(inventoryPinPath(brain), { V2_TEMPORAL_NAMESPACE: 'gogo-g5-pilot' });
    assert.equal(other.code, 1, other.stderr);
    assert.ok(other.stderr.includes('telegram_reasoning_temporal_binding') && !other.stderr.includes('brain_inventory'), other.stderr);
  });

void test('#574 TGP-P1 the entry needs an installed deployment and one of doctor or serve', async () => {
  const lines: string[] = [];
  assert.equal(await runTelegramProductionCli(['serve'], line => lines.push(line)), 1);
  assert.equal(await runTelegramProductionCli(['once'], line => lines.push(line)), 1);
  assert.deepEqual(lines.map(line => JSON.parse(line) as unknown), [
    { status: 'blocked', code: 'telegram_production_config_required' }, { status: 'blocked', code: 'telegram_production_required' }]);
});
