import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { EventEmitter } from 'node:events';
import { chmodSync, closeSync, constants, mkdtempSync, openSync, realpathSync, writeFileSync } from 'node:fs';
import { appendFile, chmod, copyFile, mkdir, mkdtemp, open, readFile, realpath, rename, rm, symlink, writeFile } from 'node:fs/promises';
import type { IncomingMessage } from 'node:http';
import https from 'node:https';
import type { RequestOptions } from 'node:https';
import { syncBuiltinESMExports } from 'node:module';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { PassThrough } from 'node:stream';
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
import { telegramBotApiContract, telegramBotApiHttps } from '../../src/telegram/bot-api-https.ts';
import { telegramHostTransport } from '../../src/telegram/host-transport.ts';
import type { TelegramHttps } from '../../src/telegram/host-transport.ts';
import { telegramHttps } from '../../deploy/g5/host/g5-telegram-https.ts';
import { brainBoundaryViolations } from '../../tools/check-brain-boundary.ts';
import { heldKeyCustody, keyCustodyTestConfig } from '../fixtures/key-custody.ts';
import { attesterOtherCa, attesterTestPin, caFingerprintOf, writeClaimedIpcPins } from '../fixtures/attester-pin.ts';
import { loadManagedTelegramControl, loadManagedTelegramReasoning, readManagedTelegramConfig, telegramControlManagedPorts,
  telegramReasoningManagedPorts } from '../../src/entry/telegram-production-managed.ts';
import type { TelegramControlAdapters, TelegramReasoningAdapters } from '../../src/entry/telegram-production-managed.ts';
import { telegramControlAdapters, telegramReasoningAdapters } from '../../src/entry/telegram-production-deployment.mts';
import { artifactKeyBytes, artifactKeyText, reasoningCommission, reasoningWorker, reasoningWorkerExternalId, signWorkerProof, workerProofPublicPem,
  writeReasoningCustody }
  from '../fixtures/telegram-reasoning-custody.ts';
import { buildReasoningRelease, closedLoopbackPort, countingPeer } from '../fixtures/telegram-reasoning-release.ts';
import type { SignedIdentityClaims } from '../../src/contracts/worker-proof.ts';
import { ArtifactEncryption } from '../../src/persistence/artifact-encryption.ts';
import { modelIdentity } from '../../src/reasoning/routes.ts';
import { productionCriticRoute, productionPlannerRoute } from '../../src/entry/production-planning.ts';
import { telegramReasoningWorkerCredentialCode } from '../../src/entry/telegram-reasoning-worker-proof.ts';
import { custodyOwner } from '../../src/entry/custody-owner.ts';
import { installTelegramProduction } from '../../src/entry/telegram-production-installation.ts';
import { installTelegramReasoning } from '../../src/entry/telegram-reasoning-installation.ts';
import { reasoningWorkerDeployment } from '../../src/entry/reasoning-worker-config.ts';
import { fixtureDeployment } from '../integration/pg-fixture.ts';
import { inventoryPinPath, writeBrainMaterial } from '../brain/reasoning-worker-brain-fixture.ts';
import type { TelegramProductionDoctorHost } from '../../src/entry/telegram-production-doctor.ts';
import { doctorTelegramProduction, hostKeyCustody, openTelegramProductionHost, parseTelegramProductionConfig, resolveTelegramControlWorker,
  telegramReasoningReadiness }
  from '../../src/entry/telegram-production-doctor.ts';
import { telegramProductionDisabled } from '../../src/entry/telegram-production-lane.ts';
import { drainTelegramControlNotices, telegramControlNoticeReceiver } from '../../src/entry/telegram-control-notices.ts';
import { TelegramSendRejected } from '../../src/telegram/get-updates.ts';
import type { TelegramBotTransport } from '../../src/telegram/get-updates.ts';
import { blockReasons } from '../../src/temporal/workflows/protocol.ts';
import type { ConnectionBroker } from '../../src/persistence/postgres.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import { workflowQueues } from '../../src/temporal/wire.ts';
import { emptyGoalIntake } from '../fixtures/goal-artifacts.ts';
import { telegramControlFactory, telegramControlGoalArtifacts } from '../../src/entry/telegram-control-factories.ts';
import { telegramControlWorkerCredentialCode } from '../../src/entry/telegram-reasoning-worker-proof.ts';
import { PrincipalBroker } from '../../src/persistence/policy.ts';
import { Worker } from '@temporalio/worker';
import { generateKeyPairSync, randomUUID } from 'node:crypto';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import { gogo, owner, productB, session } from './fixtures.ts';
import { requireTelegramPlanningClaims, telegramPlanningManifestBytes } from '../../src/planning/telegram-planning-manifest.ts';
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

// I6d 5c-1: the control process's commission, every file under the control root: the control worker (the planning
// worker's subject through its own external binding), the intake provisioning login and DSN, the intake key and readers.
function controlCommission(root = custody) {
  const secrets = join(root, 'secrets');
  return {
    worker: { ...reasoningWorker, credentialFile: join(secrets, 'control.credential'), externalId: 'telegram-control-worker',
      proofPublicKeySpkiPem: workerProofPublicPem },
    intakeProvision: { login: 'gogo_telegram_intake', dsnFile: join(secrets, 'intake.dsn') },
    intakeKey: { keyId: 'telegram-intake-v1', file: join(secrets, 'intake.key'), encoding: 'base64' as const },
    intakeReaders: [{ scope: gogo, principalId: 'planner', actorId: 'planner', purpose: 'planning', export: true },
      { scope: gogo, principalId: 'owner', actorId: 'owner', purpose: 'owner-review', export: false }],
  };
}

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
    control: controlCommission(root),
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
const controlWorkerExternalId = 'telegram-control-worker';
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
          if (args[0] === 'worker' && (args[1] === sha256('control') || args[1] === sha256(controlWorkerExternalId))) {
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
// I6d 5c-2: the worker proof is read per resolution; the control deployment carries no plan authority (ruling R1).
const installed = () => ({
  control: { readWorkerCredential: () => Promise.resolve('control'), verifyWorker: workerSession,
    grant: port, goalArtifacts: { ...emptyGoalIntake, provision: port }, close: () => Promise.resolve() },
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
// claimed bundle. I6d 5b-1: one loader per process, each needing only its own ports. The release registers the control
// `https` port (5c-1) but not the control factory yet, so the control process's default stops at `control`; 5b-2B registers the
// reasoning `claimedPlanning`/`observation`/`reasoning` factories, so the reasoning process composes completely.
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
  // The shipped release: I6d 5c-1 registers the control process's Bot API transport, so it stops at its control factory
  // (5c-2) without calling the transport factory. I6d 5b-2B (review F-01): the reasoning
  // process composes from its own registered factories, and its installation goes on to its own checks (here the
  // Temporal binding of an empty environment).
  await assert.rejects(loadManagedTelegramControl({ configFile: file, adapters: telegramControlAdapters }),
    { message: 'telegram_production_port_required:control' });
  const shipped = await loadManagedTelegramReasoning({ configFile: file, adapters: telegramReasoningAdapters });
  assert.equal(typeof shipped.reasoning.claimedPlanning.binding, 'function');
  assert.equal(shipped.reasoning.claimedSteps.observation.keyId, configInput().reasoning.artifactKeys.observation.keyId);
  // The installations surface the loader's code (no path or text) instead of a bare "unavailable".
  await assert.rejects(installTelegramProduction(() => loadManagedTelegramControl({ configFile: file, adapters: telegramControlAdapters })),
    { message: 'telegram_production_port_required:control' });
  await assert.rejects(installTelegramReasoning(() => loadManagedTelegramReasoning({ configFile: file, adapters: telegramReasoningAdapters }), {}),
    { message: 'telegram_reasoning_temporal_binding' });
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

// I6d 5c-1 (tgp1b-i6d5c-shape.md "5c-1" and rows 1-2 of its test table): the control release registers its Bot API HTTPS
// port and requires its control commission. One contract table drives both HTTPS implementations (the release's
// src/telegram/bot-api-https.ts and the G5 host kit's deploy/g5/host/g5-telegram-https.ts) through a `node:https`
// request fixture, so no row reaches the Internet: host, port, TLS verification, no agent, method timeouts, the 8 MiB
// cap, 409, redirects and the redacted failure. Then the commission refuses at the config stage, before any adapter runs.
void test('#574 I6d 5c-1 the control release registers its Bot API HTTPS port and requires its control commission', async t => {
  type Answer = { status?: number; chunks?: Buffer[]; requestError?: Error };
  type Seen = { options: RequestOptions; payload: string; response?: PassThrough };
  const seen: Seen[] = [];
  let answer: Answer = {};
  t.mock.method(https, 'request', (options: RequestOptions, callback: (response: IncomingMessage) => void) => {
    const request = Object.assign(new EventEmitter(), { end(payload: string) {
      const entry: Seen = { options, payload };
      seen.push(entry);
      const { status = 200, chunks = [], requestError } = answer;
      setImmediate(() => {
        if (requestError) { request.emit('error', requestError); return; }
        const response = Object.assign(new PassThrough(), { statusCode: status });
        entry.response = response;
        callback(response as unknown as IncomingMessage);
        for (const chunk of chunks) if (!response.destroyed) response.write(chunk);
        if (!response.destroyed) response.end();
      });
    } });
    return request;
  });
  // Each timeout signal is kept, so a row proves the request carries that very signal (review F-24); nothing waits.
  const timeouts: number[] = [];
  const signals: AbortSignal[] = [];
  t.mock.method(AbortSignal, 'timeout', (ms: number) => {
    const signal = new AbortController().signal;
    timeouts.push(ms);
    signals.push(signal);
    return signal;
  });
  syncBuiltinESMExports();
  t.after(() => { t.mock.restoreAll(); syncBuiltinESMExports(); });

  const token = '1001:PrivateOfflineToken';
  const config = parseTelegramProductionConfig(configInput());
  // The registered port is a pure factory: building it reads no key and opens no socket.
  const registered = telegramControlAdapters.https;
  assert.equal(typeof registered, 'function');
  const shipped = await registered!(config);
  assert.equal(typeof telegramBotApiHttps(), 'function');
  // The module boundary names this one Telegram module for `node:https`; any other Telegram module is refused.
  assert.deepEqual(brainBoundaryViolations(new Map([
    ['src/telegram/bot-api-https.ts', "import { request } from 'node:https'; export { request };"],
    ['src/telegram/host-transport.ts', "import { request } from 'node:https'; export { request };"],
  ])), ['src/telegram/host-transport.ts:1: provider SDK, MCP or unapproved module boundary']);
  assert.equal(seen.length, 0, 'the factory opened no request');
  const megabytes8 = telegramBotApiContract.maxBodyBytes;
  assert.deepEqual({ ...telegramBotApiContract }, { hostname: 'api.telegram.org', port: 443, pollTimeoutMs: 40_000, timeoutMs: 8_000,
    maxBodyBytes: 8 * 1024 * 1024 });
  const json = (value: unknown) => [Buffer.from(JSON.stringify(value))];
  // A JSON string of exactly `size` bytes.
  const sized = (size: number) => [Buffer.from('"' + 'a'.repeat(size - 2) + '"')];
  const unresolved = { message: 'telegram_https_unresolved' };
  for (const [name, port] of [['release', shipped], ['host kit', telegramHttps]] as const) {
    const call = async (method: Parameters<TelegramHttps>[1], change: Answer) => {
      answer = change;
      seen.length = 0;
      timeouts.length = 0;
      signals.length = 0;
      return port(token, method, { offset: 7 });
    };
    // The request: POST to api.telegram.org:443 with verification, no shared agent, the token only in the path.
    assert.deepEqual(await call('getUpdates', { chunks: json({ ok: true, result: [] }) }), { status: 200, body: { ok: true, result: [] } }, name);
    const [sent] = seen;
    assert.ok(sent, name);
    const { protocol, hostname, port: tcp, method, path, rejectUnauthorized, agent, headers } = sent.options;
    assert.deepEqual({ protocol, hostname, port: tcp, method, path, rejectUnauthorized, agent },
      { protocol: 'https:', hostname: 'api.telegram.org', port: 443, method: 'POST', path: `/bot${token}/getUpdates`,
        rejectUnauthorized: true, agent: false }, name);
    assert.deepEqual([sent.payload, (headers as Record<string, unknown>)['Content-Length']], ['{"offset":7}', 12], name);
    assert.deepEqual(timeouts, [40_000], `${name}: the long poll`);
    assert.ok(signals.length === 1 && sent.options.signal === signals[0], `${name}: the long poll carries its timeout signal`);
    for (const method of ['getMe', 'sendMessage', 'closeForumTopic'] as const) {
      await call(method, { chunks: json({ ok: true }) });
      assert.deepEqual(timeouts, [8_000], `${name}: ${method}`);
      assert.ok(signals.length === 1 && seen[0]?.options.signal === signals[0], `${name}: ${method} carries its timeout signal`);
    }
    // Error answers keep their body (the Bot API's own JSON); 409 (another poller) keeps conflict semantics, body unread.
    assert.deepEqual(await call('sendMessage', { status: 400, chunks: json({ ok: false, error_code: 400 }) }),
      { status: 400, body: { ok: false, error_code: 400 } }, name);
    assert.deepEqual(await call('getUpdates', { status: 409, chunks: json({ ok: false, error_code: 409 }) }), { status: 409, body: null }, name);
    assert.equal(seen[0]?.response?.destroyed, true, `${name}: 409 body not read`);
    // No redirect is followed; nothing but the one redacted code leaves (never the token).
    for (const status of [301, 302, 307, 308, 101]) {
      const refused = await call('getUpdates', { status, chunks: json({ ok: true, result: [] }) }).then(() => null, (error: unknown) => error);
      assert.ok(refused instanceof Error && refused.message === 'telegram_https_unresolved' && !refused.message.includes(token), `${name}: ${status}`);
      assert.equal(seen.length, 1, `${name}: ${status} followed nothing`);
    }
    // The byte cap: exactly 8 MiB parses; one byte more refuses.
    assert.equal(((await call('getUpdates', { chunks: sized(megabytes8) })).body as string).length, megabytes8 - 2, name);
    await assert.rejects(call('getUpdates', { chunks: sized(megabytes8 + 1) }), unresolved, `${name}: oversized`);
    await assert.rejects(call('getUpdates', { chunks: [Buffer.from('{"ok":')] }), unresolved, `${name}: malformed`);
    await assert.rejects(call('getUpdates', { requestError: new Error(`connect ECONNREFUSED for /bot${token}/getUpdates`) }), unresolved,
      `${name}: transport`);
    // The host reads and checks the token: a wrong prefix refuses before any request; a wrong `getMe` identity refuses.
    const root = await realpath(await mkdtemp(join(tmpdir(), 'tg-production-https-')));
    t.after(() => rm(root, { recursive: true, force: true }));
    const file = root + bot.tokenRef;
    await mkdir(dirname(file), { recursive: true, mode: 0o700 });
    await writeFile(file, '1002:PrivateOfflineToken\n', { mode: 0o600 });
    seen.length = 0;
    await assert.rejects(telegramHostTransport(bot, root, [], port), { message: 'telegram_bot_identity' }, name);
    assert.equal(seen.length, 0, `${name}: wrong prefix sent nothing`);
    await writeFile(file, token + '\n', { mode: 0o600 });
    const host = await telegramHostTransport(bot, root, [], port);
    answer = { chunks: json({ ok: true, result: { id: 1001, is_bot: true, username: 'OtherBot' } }) };
    await assert.rejects(host.verifyBot(), { message: 'telegram_bot_identity' }, name);
    answer = { chunks: json({ ok: true, result: { id: 1001, is_bot: true, username: bot.username } }) };
    await host.verifyBot();
    answer = { status: 302 };
    await assert.rejects(host.verifyBot(), unresolved, `${name}: redirected getMe`);
  }

  // The commission. Config-stage refusals, each with its code; the lexical checks need no file.
  const base = configInput();
  const control = base.control;
  const reasoning = base.reasoning;
  const reader = control.intakeReaders[0]!;
  const otherProduct = { ...gogo, productId: 'other-product' };
  for (const [label, change, code] of [
    ['provision login is the app login', { intakeProvision: { ...control.intakeProvision, login: base.database.login } }, 'telegram_production_isolation'],
    ['provision login is the G5 pilot login', { intakeProvision: { ...control.intakeProvision, login: 'g5_exec_app' } }, 'telegram_production_isolation'],
    ['provision DSN is the app DSN', { intakeProvision: { ...control.intakeProvision, dsnFile: base.database.appDsnFile } }, 'telegram_production_isolation'],
    ['credential in the reasoning root', { worker: { ...control.worker, credentialFile: join(reasoningCustody, 'control.credential') } },
      'telegram_production_isolation'],
    ['intake key under a G5 root', { intakeKey: { ...control.intakeKey, file: join(g5Root, 'intake.key') } }, 'telegram_production_isolation'],
    ['intake key relative', { intakeKey: { ...control.intakeKey, file: 'secrets/intake.key' } }, 'telegram_production_isolation'],
    // Review F-23: under a forbidden root (the config's forbiddenRoots holds custodyRoot/share).
    ['intake key under a forbidden root', { intakeKey: { ...control.intakeKey, file: join(custody, 'share', 'intake.key') } },
      'telegram_production_isolation'],
    ['credential under a forbidden root', { worker: { ...control.worker, credentialFile: join(custody, 'share', 'control.credential') } },
      'telegram_production_isolation'],
    ['provision DSN under a forbidden root', { intakeProvision: { ...control.intakeProvision, dsnFile: join(custody, 'share', 'intake.dsn') } },
      'telegram_production_isolation'],
    // Review F-22: a secret commissioned for another purpose.
    ['intake key is the journal key', { intakeKey: { ...control.intakeKey, file: base.journal.keyFile } }, 'telegram_production_config'],
    ['credential is the journal witness', { worker: { ...control.worker, credentialFile: base.journal.witness } }, 'telegram_production_config'],
    ['intake key is the planner key', { intakeKey: { ...control.intakeKey, file: base.planning.planner.keyFile } }, 'telegram_production_config'],
    ['provision DSN is the grants file', { intakeProvision: { ...control.intakeProvision, dsnFile: base.grantsFile } }, 'telegram_production_config'],
    ['intake key under the Bot credential root', { intakeKey: { ...control.intakeKey, file: join(base.credentialRoot, 'intake.key') } },
      'telegram_production_config'],
    ['credential under the journal directory', { worker: { ...control.worker, credentialFile: join(base.journal.directory, 'control.credential') } },
      'telegram_production_config'],
    ['reader of another Product', { intakeReaders: [{ ...reader, scope: otherProduct }] }, 'telegram_production_config'],
    ['duplicate reader', { intakeReaders: [reader, { ...reader, purpose: 'reason' }] }, 'telegram_production_config'],
    ['no reader', { intakeReaders: [] }, 'telegram_production_config'],
    ['unknown member', { readiness: true }, 'telegram_production_config'],
    ['hex intake key', { intakeKey: { ...control.intakeKey, encoding: 'hex' } }, 'telegram_production_config'],
    ['intake key with a reasoning key ID', { intakeKey: { ...control.intakeKey, keyId: reasoning.artifactKeys.goalArtifacts.keyId } },
      'telegram_production_config'],
    ['one file for two references', { intakeKey: { ...control.intakeKey, file: control.worker.credentialFile } }, 'telegram_production_config'],
    ['the reasoning external binding', { worker: { ...control.worker, externalId: reasoningWorkerExternalId } }, 'telegram_production_config'],
    ['no issuer pin', { worker: { ...control.worker, proofPublicKeySpkiPem: 'not a key' } }, 'telegram_production_config'],
  ] as const) {
    assert.throws(() => parseTelegramProductionConfig({ ...base, control: { ...control, ...change } }), { message: code }, label);
  }
  // The shared parse still reads a config written before the control commission (the reasoning contract).
  const { control: _omitted, ...reasoningOnly } = base;
  void _omitted;
  assert.equal(parseTelegramProductionConfig(reasoningOnly).control, undefined);

  // The control loader: every adapter call recorded. Without the commission it refuses before any port; with it, the shipped
  // release stops at `control` without building its transport; a complete control set loads without any reasoning file.
  const root = await realpath(await mkdtemp(join(tmpdir(), 'tg-production-control-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  const file = join(root, 'telegram-production.config.json');
  t.mock.method(custodyOwner, 'publicConfig', () => process.getuid?.() ?? 0);
  const called: string[] = [];
  const ready = installed();
  const spies = { https: () => { called.push('https'); return () => Promise.reject(new Error('no Bot API')); },
    control: () => { called.push('control'); return ready.control; } } as unknown as TelegramControlAdapters;
  const loadControl = (adapters: TelegramControlAdapters = spies) => loadManagedTelegramControl({ configFile: file, adapters });
  await writeFile(file, JSON.stringify(reasoningOnly), { mode: 0o644 });
  await assert.rejects(loadControl(), { message: 'telegram_production_config' });
  await assert.rejects(loadControl(telegramControlAdapters), { message: 'telegram_production_config' });
  // Review F-22/F-23 through the loader: refused at the config stage, before any factory.
  await writeFile(file, JSON.stringify({ ...base, control: { ...control, intakeKey: { ...control.intakeKey, file: join(custody, 'share', 'intake.key') } } }));
  await assert.rejects(loadControl(), { message: 'telegram_production_isolation' });
  await writeFile(file, JSON.stringify({ ...base, control: { ...control, intakeKey: { ...control.intakeKey, file: base.journal.keyFile } } }));
  await assert.rejects(loadControl(), { message: 'telegram_production_config' });
  assert.deepEqual(called, []);
  await writeFile(file, JSON.stringify(base));
  seen.length = 0;
  await assert.rejects(loadControl(telegramControlAdapters), { message: 'telegram_production_port_required:control' });
  await assert.rejects(installTelegramProduction(() => loadControl(telegramControlAdapters)), { message: 'telegram_production_port_required:control' });
  assert.equal(seen.length, 0, 'no Bot API request before the control port');
  // The reasoning commission's files need not exist for the control process.
  const absent = await realpath(await mkdtemp(join(tmpdir(), 'tg-reasoning-absent-')));
  const elsewhere = reasoningCommission(absent, join(realpathSync(tmpdir()), 'tg-reasoning-absent-runtime'));
  await rm(absent, { recursive: true, force: true });
  for (const input of [{ ...base, ...elsewhere }, withoutReasoning(base)]) {
    await writeFile(file, JSON.stringify(input));
    called.length = 0;
    const loaded = await loadControl();
    assert.deepEqual([called, Object.keys(loaded).sort()], [['https', 'control'], ['config', 'control', 'https']]);
  }
  // The installation: a parsed config is a control release only with its commission, and the deployment carries exactly
  // the commissioned intake key ID and readers. Each refusal configures nothing (the entry stays unconfigured).
  const deployment = (change: Record<string, unknown>, input: unknown = base) => () => ({ config: input,
    https: () => Promise.reject(new Error('no Bot API')), control: { ...ready.control, intakeKeyId: control.intakeKey.keyId,
      intakeReaders: control.intakeReaders, ...change } }) as unknown as TelegramProductionDeployment;
  await assert.rejects(installTelegramProduction(deployment({}, reasoningOnly)), { message: 'telegram_production_config' });
  await assert.rejects(installTelegramProduction(deployment({ intakeKeyId: 'telegram-intake-v2' })),
    { message: 'telegram_production_installation_unavailable' });
  await assert.rejects(installTelegramProduction(deployment({ intakeReaders: control.intakeReaders.slice(0, 1) })),
    { message: 'telegram_production_installation_unavailable' });
  const lines: string[] = [];
  assert.equal(await runTelegramProductionCli(['doctor'], line => lines.push(line)), 1);
  assert.deepEqual(lines.map(line => JSON.parse(line) as unknown), [{ status: 'blocked', code: 'telegram_production_config_required' }]);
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

const intakeReadersFixture = [{ scope: gogo, principalId: 'planner-worker', actorId: 'planner-worker', purpose: 'planning', export: true }];
// I6d 5c-2: the control factory's intake builder, on a pool and sealer that must never be reached here.
const intakeControl = (host: TelegramProductionDoctorHost) => ({ goalArtifacts: telegramControlGoalArtifacts({ environmentId, route: host.route,
  keyId: 'telegram-intake-key', readers: intakeReadersFixture, pool: emptyGoalIntake.pool, encryption: emptyGoalIntake.encryption }) });
// A Telegram Owner of the profile's Product (the create's caller).
const telegramOwner = { ...cli, channel: 'gogo_telegram', telegram: { botId: bot.botId, chatId: intake.chatId, topicId: '7',
  userId: intake.ownerUserId } } as unknown as TenantContext;

void test('#574 TGP-P1 the poll lane composes intake, bound Topics and wake; P2 paths stay disabled with a reason', async () => {
  const host = fakeHost(configInput());
  const once = telegramProductionOnceConfig(host, { control: intakeControl(host) });
  assert.deepEqual(once.host?.intakeRoute, host.route);
  assert.equal(typeof once.host?.bound?.dispatch, 'function');
  assert.equal(typeof once.wake, 'function');
  // TGP-P1b: the create stages the Owner's request as the Goal's one direct artifact, in the intake Brain, and a
  // trusted provisioner (not the generic one) writes its lineage, ACLs and direct origin after the create commits.
  const goal = { version: 1, path: { scope: gogo, goalId: 'tg-' + 'a'.repeat(64) }, environmentId, owner, phase: 'intake',
    workflowSequence: 0, projectionLag: 0, objective: 'Sửa câu chào', createdAt: '2026-12-25T08:00:00.000Z' } as const;
  const staged = await once.intake.resolve(telegramOwner, goal);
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
  const lanes = telegramProductionLanes(host, { control: intakeControl(host) });
  assert.equal(typeof lanes.lane.relay, 'function');
  // I6d 5c-2: the poll path's workflow notice sender.
  assert.equal(typeof lanes.notices, 'function');
  // The resolver serves a Telegram Owner creating its own Goal of this Product and environment, nothing else.
  for (const [label, context, target] of [['a CLI session', cli, goal], ['another environment', telegramOwner, { ...goal, environmentId: 'g5-pilot' }],
    ['another owner', telegramOwner, { ...goal, owner: { actorId: 'other', principalId: 'other' } }],
    ['another Product', telegramOwner, { ...goal, path: { ...goal.path, scope: productB } }]] as const) {
    await assert.rejects(once.intake.resolve(context, target), { message: 'evidence_denied' }, label);
  }
});

void test('#574 TGP-P1 provisioned grants are read live: a Goal provisioned later resolves, a removed grant does not', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'tg-production-grants-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  const file = join(root, 'grants.json');
  const ref = (grantId: string) => ({ grantId, revision: 1, revokeEpoch: 0 });
  const provision = (grants: unknown[]) => writeFile(file, JSON.stringify({ version: 1, grants }), { mode: 0o600 });
  const grant = provisionedGrant({ scope: gogo }, () => readFile(file));
  const request = (operation: string, resourceId: string, scope = gogo) => ({ operation, resource: { kind: 'goal', scope, resourceId } }) as never;
  const status = (goalId: string) => grant(telegramOwner, request('telegram.command.goal-status', goalId));
  // No file yet: nothing resolves.
  assert.equal(await status('goal-1'), undefined);
  await provision([{ goalId: 'goal-1', operation: 'telegram.command.goal-status', grant: ref('status-1') }]);
  assert.deepEqual(await status('goal-1'), ref('status-1'));
  assert.equal(await status('goal-2'), undefined);
  assert.equal(await grant(telegramOwner, request('telegram.command.goal-approve', 'goal-1')), undefined);
  assert.equal(await grant(telegramOwner, request('telegram.command.goal-status', 'goal-1', { ...gogo, productId: 'other' })), undefined);
  // I6d 5c-2 (ruling R2): bound to the caller before the file is read. A worker, a CLI Owner or a Telegram caller that is
  // not an Owner gets nothing for the exact operation and Goal of the one matching entry.
  const worker = { ...cli, channel: 'worker', principal: { ...cli.principal, role: 'service' } } as unknown as TenantContext;
  const member = { ...telegramOwner, principal: { ...telegramOwner.principal, role: 'member' } } as unknown as TenantContext;
  for (const [label, caller] of [['worker', worker], ['CLI Owner', cli], ['Telegram member', member]] as const) {
    assert.equal(await grant(caller, request('telegram.command.goal-status', 'goal-1')), undefined, label);
  }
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
  const deployment = (provision: unknown = notify) => ({
    config: {}, https: () => assert.fail('no Bot API'),
    control: { readWorkerCredential: port, verifyWorker: port, grant: port, goalArtifacts: { ...emptyGoalIntake, provision },
      close: notify },
  }) as unknown as TelegramProductionDeployment;
  const connection = {} as never;
  // I6d 5b-1: without the reasoning commission there is no isolated reasoning process to pair with.
  await assert.rejects(createTelegramProductionWorkers(fakeHost(withoutReasoning(configInput())), deployment(), connection),
    { message: 'telegram_production_isolation' });
  await assert.rejects(createTelegramProductionWorkers(host, deployment(null), connection),
    { message: 'telegram_production_port_required:provision' });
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
// I6d 5c-1: the control commission's intake readers move with the Product.
const config = { ...base, environmentId: reasoning.policy.environmentId, scope: reasoning.scope, rolePolicy: reasoning.policy.rolePolicy,
  pins: { ...base.pins, policyDigest: rolePolicyDigest(reasoning.policy.rolePolicy) },
  control: { ...base.control, intakeReaders: base.control.intakeReaders.map(reader => ({ ...reader, scope: reasoning.scope })) } };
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

// I6d 5b-2B (tgp1b-i6d5b2-ruling.md line 25 live-port table; review F-01): the release's own reasoning factories, built from
// the commissioned config alone. Every port is live: the planning binding is rebuilt on each call (a fresh manifest clock)
// and admits only a manifest for this environment, Product, route and release models; the snapshot, observation and store
// keys open or seal under their own purpose only and are re-read under the full custody rules on every use; the worker
// verifier admits only a live proof minted for the commissioned worker. Each refusal is asserted with its code and the
// stage that raises it (loader, port use, installation).
void test('#574 I6d 5b-2B the release reasoning factories are live from the commission and refuse per purpose', async t => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'tgf-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  const uid = process.getuid?.() ?? 0;
  const custodyRoot = join(root, 'c');
  await mkdir(custodyRoot, { mode: 0o700 });
  const input = { ...configInput(), ...writeReasoningCustody(reasoningCommission(custodyRoot, join(root, 'runtime')), environmentId,
    configInput().database) };
  const config = parseTelegramProductionConfig(input);
  const keys = input.reasoning.artifactKeys;
  const file = join(root, 'telegram-production.config.json');
  await writeFile(file, JSON.stringify(input), { mode: 0o600 });
  t.mock.method(custodyOwner, 'publicConfig', () => uid);
  const load = (adapters: TelegramReasoningAdapters = telegramReasoningAdapters) => loadManagedTelegramReasoning({ configFile: file, adapters });
  const { reasoning } = await load();
  // Stage loader: dropping any one release factory or adapter refuses by its name.
  for (const name of telegramReasoningManagedPorts) {
    await assert.rejects(load({ ...telegramReasoningAdapters, [name]: undefined }), { message: 'telegram_production_port_required:' + name }, name);
  }
  // Stage loader: one key commissioned for two purposes (the snapshot key as the observation key) refuses.
  await writeFile(file, JSON.stringify({ ...input, reasoning: { ...input.reasoning, artifactKeys: { ...keys, observation: keys.snapshot } } }));
  await assert.rejects(load(), { message: 'telegram_production_config' }, 'wrong key purpose');
  await writeFile(file, JSON.stringify(input));
  assert.deepEqual(reasoning.policy, { environmentId, rolePolicy: config.rolePolicy });
  assert.deepEqual(reasoning.scope, config.scope);
  assert.equal(reasoning.claimedSteps.observation.keyId, keys.observation.keyId);
  // The planning binding: this deployment, Product, commissioned route and release models, with a clock read per call.
  const first = reasoning.claimedPlanning.binding();
  await new Promise(resolve => setTimeout(resolve, 5));
  assert.ok(reasoning.claimedPlanning.binding().now.getTime() > first.now.getTime());
  assert.deepEqual({ ...first, now: undefined }, { now: undefined, environmentId, scope: config.scope, route: telegramProductionRoute(config),
    planner: modelIdentity(productionPlannerRoute), critic: modelIdentity(productionCriticRoute) });
  const claims = planningTestClaims({ environmentId, scope: config.scope, route: telegramProductionRoute(config),
    signerKeyId: ownerKey.signerKeyId, policyVersion: config.rolePolicy.policyId });
  requireTelegramPlanningClaims(claims, reasoning.claimedPlanning.binding());
  assert.throws(() => requireTelegramPlanningClaims({ ...claims, notAfter: new Date(Date.now() - 1000).toISOString() },
    reasoning.claimedPlanning.binding()), { message: 'planning_manifest_expired' });
  assert.throws(() => requireTelegramPlanningClaims({ ...claims, environmentId: 'g5-pilot' }, reasoning.claimedPlanning.binding()),
    { message: 'planning_manifest_binding' });
  // Each key capability against envelopes sealed under the commissioned key bytes.
  const plaintext = Buffer.from('claimed planning snapshot');
  const binding = { scope: gogo, brainId: 'brain-1', reference: { kind: 'artifact', id: 'artifact-1', digest: sha256(plaintext) } } as never;
  const issuer = new ArtifactEncryption(keyId => Promise.resolve(Object.values(keys).some(key => key.keyId === keyId)
    ? artifactKeyBytes(keyId) : undefined));
  const under = (keyId: string) => issuer.seal(keyId, plaintext, binding);
  const { observation } = reasoning.claimedSteps;
  assert.deepEqual(await reasoning.claimedPlanning.open(keys.snapshot.keyId, await under(keys.snapshot.keyId), binding), plaintext);
  await assert.rejects(reasoning.claimedPlanning.open(keys.store.keyId, await under(keys.store.keyId), binding),
    { message: 'artifact_key_unavailable' });
  const observed = await observation.encryption.seal(observation.keyId, plaintext, binding);
  assert.deepEqual(await issuer.open(keys.observation.keyId, observed, binding), plaintext);
  assert.deepEqual(await observation.encryption.open(observation.keyId, observed, binding), plaintext);
  await assert.rejects(observation.encryption.open(keys.snapshot.keyId, await under(keys.snapshot.keyId), binding),
    { message: 'artifact_key_unavailable' });
  assert.deepEqual(await reasoning.collector.open(keys.store.keyId, await under(keys.store.keyId), binding), plaintext);
  await assert.rejects(reasoning.collector.open(keys.observation.keyId, observed, binding), { message: 'artifact_key_unavailable' });
  // Stage port use: every use re-reads its key, so a key file with group bits, behind a link or owned by another UID
  // refuses at that use; restored, the same port works again.
  const uses = {
    snapshot: async () => reasoning.claimedPlanning.open(keys.snapshot.keyId, await under(keys.snapshot.keyId), binding),
    observation: () => observation.encryption.seal(observation.keyId, plaintext, binding),
    store: async () => reasoning.collector.open(keys.store.keyId, await under(keys.store.keyId), binding),
  };
  for (const [purpose, use] of Object.entries(uses) as [keyof typeof uses, () => Promise<unknown>][]) {
    const keyFile = keys[purpose].file;
    await chmod(keyFile, 0o640);
    await assert.rejects(use(), { message: 'telegram_reasoning_custody' }, purpose + ' mode');
    await chmod(keyFile, 0o600);
    await rename(keyFile, keyFile + '.real');
    await symlink(keyFile + '.real', keyFile);
    await assert.rejects(use(), { message: 'telegram_reasoning_custody' }, purpose + ' link');
    await rm(keyFile);
    await rename(keyFile + '.real', keyFile);
    const service = t.mock.method(custodyOwner, 'service', () => uid + 1);
    await assert.rejects(use(), { message: 'telegram_reasoning_custody' }, purpose + ' foreign UID');
    service.mock.restore();
    await use();
  }
  // Stage port use: the worker verifier (Q1b) admits a live proof for the commissioned worker only.
  const minutes = (n: number) => new Date(Date.now() + n * 60_000).toISOString();
  const proof: SignedIdentityClaims = { channel: 'worker', externalId: reasoningWorkerExternalId, sessionId: 'reasoning-session-1',
    subject: { ...reasoningWorker }, scope: config.scope, environmentId, policyDigest: rolePolicyDigest(config.rolePolicy),
    expiresAt: minutes(20) };
  assert.deepEqual(await reasoning.verifyWorker(signWorkerProof(proof)),
    { channel: 'worker', externalId: reasoningWorkerExternalId, sessionId: 'reasoning-session-1' });
  for (const [label, credential] of [['expired', signWorkerProof({ ...proof, expiresAt: minutes(-1) })],
    ['another environment', signWorkerProof({ ...proof, environmentId: 'g5-pilot' })],
    ['another worker', signWorkerProof({ ...proof, externalId: 'telegram-control-worker' })]] as const) {
    await assert.rejects(async () => reasoning.verifyWorker(credential), { message: telegramReasoningWorkerCredentialCode }, label);
  }
  // Stage installation: a custody DSN for another login or database refuses before the worker is configured (the
  // worker configures once per process; the built-release test below installs the composed deployment for real).
  const { address, namespace, reasoningBuildId } = config.temporal;
  const env = { V2_TEMPORAL_ADDRESS: address, V2_TEMPORAL_NAMESPACE: namespace, V2_REASONING_BUILD_ID: reasoningBuildId };
  const dsnFile = input.reasoning.appDsnFile;
  const dsn = (login: string, name: string) => `postgresql://${login}:secret@127.0.0.1:1/${name}\n`;
  for (const [label, value] of [['another login', dsn('g5_exec_app', config.database.name)],
    ['another database', dsn(config.database.login, 'gogo_g5')]] as const) {
    writeFileSync(dsnFile, value);
    await assert.rejects(installTelegramReasoning(() => load(), env), { message: 'telegram_reasoning_database_binding' }, label);
  }
});

// I6d 5b-2B (tgp1b-i6d5b2-ruling.md line 27, tgp1b-i6d5b-shape.md lines 44–47, review F-01): the release as installed. The
// release build's emit is staged with its commissioned config beside the deployment module, and a reasoning custody with
// real certificates, keys, a signed worker proof and a DSN on a closed loopback port. The child runs exactly the shipped
// command line, `node --import <release>/telegram-reasoning-preload.js <release>/reasoning-worker.js`, with only the
// Temporal binding and PATH in its environment (no Bot API token, no DSN). Two test-side seams only, both in a test
// `--import` ahead of the shipped preload: the public config's owner is this UID instead of root (no root in a unit
// test), and the entry's inventory-pin module reads this test's pin file instead of the host path. The process must
// reach the database its custody DSN names and stop there: connection refused at that port, no loader refusal, and no
// connection to Temporal, the Brain broker or ingress, or any claimed IPC peer (each listens and counts). Then each
// table row breaks one input and must stop in the preload with its code, before any pool or peer.
void test('#574 I6d 5b-2B the built release preload starts the reasoning worker up to its database and nothing else',
  { timeout: 180_000 }, async t => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), 'tgr-')));
    t.after(() => rm(root, { recursive: true, force: true }));
    const { entry, persistence } = await buildReasoningRelease(join(root, 'release'));
    const custodyRoot = join(root, 'c');
    await mkdir(custodyRoot, { mode: 0o700 });
    const temporal = await countingPeer(server => server.listen(0, '127.0.0.1'));
    t.after(() => temporal.server.close());
    const temporalPort = (temporal.server.address() as AddressInfo).port;
    const dbPort = await closedLoopbackPort();
    assert.notEqual(dbPort, temporalPort);
    const database = configInput().database;
    const commission = writeReasoningCustody(reasoningCommission(custodyRoot, join(root, 'runtime')), environmentId, database);
    const custodyFiles = commission.reasoning;
    const dsn = (login: string = database.login, name: string = database.name) => `postgresql://${login}:secret@127.0.0.1:${dbPort}/${name}\n`;
    writeFileSync(custodyFiles.appDsnFile, dsn());
    writeFileSync(custodyFiles.worker.credentialFile, signWorkerProof({ channel: 'worker', externalId: reasoningWorkerExternalId,
      sessionId: 'reasoning-session-1', subject: { ...reasoningWorker }, scope: gogo, environmentId,
      policyDigest: rolePolicyDigest(rolePolicy), expiresAt: new Date(Date.now() + 20 * 60_000).toISOString() }) + '\n');
    const input = { ...configInput(), ...commission, temporal: { ...configInput().temporal, address: `127.0.0.1:${temporalPort}` } };
    const configFile = join(entry, 'telegram-production.config.json');
    await writeFile(configFile, JSON.stringify(input), { mode: 0o644 });
    const sockets = [custodyFiles.brain.broker.socket, custodyFiles.brain.ingress.socket,
      ...Object.values(commission.claimedIpc).map(pin => pin.socket)];
    const peers = [temporal, ...await Promise.all(sockets.map(path => countingPeer(server => server.listen(path))))];
    t.after(() => { for (const peer of peers.slice(1)) peer.server.close(); });
    // The test-side seams (never shipped): the config owner and the inventory pin path.
    const harness = join(root, 'harness');
    await mkdir(harness);
    const pinModule = pathToFileURL(join(persistence, 'brain-inventory-pin.js')).href;
    await writeFile(join(harness, 'pin.mjs'), `import { readBrainInventoryPin as read } from ${JSON.stringify(pinModule + '?harness')};
export * from ${JSON.stringify(pinModule + '?harness')};
export function readBrainInventoryPin() { return read(${JSON.stringify(inventoryPinPath(join(custodyRoot, 'brain')))}); }
`);
    await writeFile(join(harness, 'hooks.mjs'), `const target = ${JSON.stringify(pinModule)};
const parent = ${JSON.stringify(pathToFileURL(join(entry, 'reasoning-worker-brain.js')).href)};
const replacement = ${JSON.stringify(pathToFileURL(join(harness, 'pin.mjs')).href)};
export async function resolve(specifier, context, next) {
  const result = await next(specifier, context);
  return result.url === target && context.parentURL === parent ? { ...result, url: replacement, shortCircuit: true } : result;
}
`);
    const seam = async (name: string, extra = '') => {
      const path = join(harness, name);
      await writeFile(path, `import { register } from 'node:module';
import { custodyOwner } from ${JSON.stringify(pathToFileURL(join(entry, 'custody-owner.js')).href)};
custodyOwner.publicConfig = () => process.getuid();
${extra}
register(${JSON.stringify(pathToFileURL(join(harness, 'hooks.mjs')).href)});
`);
      return path;
    };
    const seams = await seam('seam.mjs');
    const foreignSeams = await seam('seam-foreign.mjs', 'custodyOwner.service = () => process.getuid() + 1;');
    const { namespace, reasoningBuildId } = input.temporal;
    const start = (imports = seams) => new Promise<{ code: number | null; stdout: string; stderr: string }>(done => {
      const env: NodeJS.ProcessEnv = { PATH: process.env.PATH, V2_TEMPORAL_ADDRESS: input.temporal.address, V2_TEMPORAL_NAMESPACE: namespace,
        V2_REASONING_BUILD_ID: reasoningBuildId };
      execFile(process.execPath, ['--import', imports, '--import', join(entry, 'telegram-reasoning-preload.js'), join(entry, 'reasoning-worker.js')],
        { env, cwd: root, timeout: 60_000 }, (error, stdout, stderr) => {
          done({ code: error ? (typeof error.code === 'number' ? error.code : null) : 0, stdout, stderr });
        });
    });
    const untouched = (label: string) => assert.deepEqual(peers.map(peer => peer.contacts), peers.map(() => 0), label);
    // Stage database: the whole release composes and installs, every Brain check passes, and the entry's pool meets the
    // closed port its custody DSN names.
    const valid = await start();
    assert.equal(valid.code, 1, valid.stderr);
    assert.equal(valid.stdout, '', valid.stdout);
    assert.ok(valid.stderr.includes(`ECONNREFUSED 127.0.0.1:${dbPort}`), valid.stderr);
    assert.doesNotMatch(valid.stderr, /telegram_production_|telegram_reasoning_|brain_|reasoning_worker_|claimed_step_port_required/u);
    untouched('valid');
    // Stage preload: each row changes one input and is restored after.
    const shipped = join(entry, 'telegram-production-deployment.mjs');
    await copyFile(shipped, join(entry, 'shipped-deployment.mjs'));
    const original = await readFile(shipped);
    const dropping = (name: string) => () => writeFile(shipped, `import { loadManagedTelegramReasoning } from './telegram-production-managed.js';
import { telegramReasoningAdapters } from './shipped-deployment.mjs';
const adapters = { ...telegramReasoningAdapters, ${name}: undefined };
export function reasoning() {
  return loadManagedTelegramReasoning({ configFile: new URL('./telegram-production.config.json', import.meta.url), adapters });
}
`);
    const keyFile = custodyFiles.artifactKeys.observation.file;
    const credential = custodyFiles.worker.credentialFile;
    const rows: [string, () => Promise<unknown> | void, () => Promise<unknown> | void, string, string?][] = [
      ...telegramReasoningManagedPorts.map(name => [`drop ${name}`, dropping(name), () => writeFile(shipped, original),
        'telegram_production_port_required:' + name] as [string, () => Promise<void>, () => Promise<void>, string]),
      ['wrong key purpose', () => writeFile(configFile, JSON.stringify({ ...input, reasoning: { ...input.reasoning,
        artifactKeys: { ...input.reasoning.artifactKeys, observation: input.reasoning.artifactKeys.snapshot } } })),
      () => writeFile(configFile, JSON.stringify(input)), 'telegram_production_config'],
      // The first custody file the loader reads under another UID is a claimed IPC pin.
      ['foreign UID custody', () => undefined, () => undefined, 'telegram_production_claimed_ipc', foreignSeams],
      ['key file mode 0640', () => chmod(keyFile, 0o640), () => chmod(keyFile, 0o600), 'telegram_reasoning_custody'],
      ['credential behind a link', async () => { await rename(credential, credential + '.real'); await symlink(credential + '.real', credential); },
        async () => { await rm(credential); await rename(credential + '.real', credential); }, 'telegram_reasoning_custody'],
      ['DSN for another login', () => writeFileSync(custodyFiles.appDsnFile, dsn('g5_exec_app')), () => writeFileSync(custodyFiles.appDsnFile, dsn()),
        'telegram_reasoning_database_binding'],
      ['DSN for another database', () => writeFileSync(custodyFiles.appDsnFile, dsn(database.login, 'gogo_g5')),
        () => writeFileSync(custodyFiles.appDsnFile, dsn()), 'telegram_reasoning_database_binding'],
    ];
    for (const [label, change, restore, code, imports] of rows) {
      await change();
      try {
        const result = await start(imports);
        assert.equal(result.code, 1, label + ': ' + result.stderr);
        assert.deepEqual(JSON.parse(result.stdout) as unknown, { status: 'blocked', code }, label);
        assert.ok(!result.stderr.includes('ECONNREFUSED'), label + ': ' + result.stderr);
        untouched(label);
      } finally { await restore(); }
    }
    // Restored, the release reaches its database again.
    const again = await start();
    assert.ok(again.stdout === '' && again.stderr.includes(`ECONNREFUSED 127.0.0.1:${dbPort}`), again.stdout + again.stderr);
    untouched('restored');
  });

void test('#574 TGP-P1 the entry needs an installed deployment and one of doctor or serve', async () => {
  const lines: string[] = [];
  assert.equal(await runTelegramProductionCli(['serve'], line => lines.push(line)), 1);
  assert.equal(await runTelegramProductionCli(['once'], line => lines.push(line)), 1);
  assert.deepEqual(lines.map(line => JSON.parse(line) as unknown), [
    { status: 'blocked', code: 'telegram_production_config_required' }, { status: 'blocked', code: 'telegram_production_required' }]);
});

// I6d 5c-2a (tgp1b-i6d5c-shape.md test row "notice"): the producer side the database cannot see. The receiver acts only as
// a service worker of its own Product, and resolves (the relay ACKs) only when the definer returned a durable row; the
// definer's notice code list is the workflow's block reasons. The SQL fences and the send path run on PostgreSQL
// (integration-postgres-a, test/integration/telegram-intake-notices.ts).
void test('#574 I6d 5c-2a the workflow notice receiver acknowledges only a durable row of its own Product', async () => {
  const sql = (await readFile(new URL('../../migrations/0136_telegram_intake_workflow_notice.sql', import.meta.url), 'utf8'))
    .match(/CREATE FUNCTION v2\.telegram_notice_code[\s\S]*?ARRAY\[([\s\S]*?)\]\)/u)?.[1];
  assert.deepEqual([...sql?.matchAll(/'([A-Z_]+)'/gu) ?? []].map(match => match[1]), [...blockReasons]);
  const calls: unknown[][] = [];
  let answer: unknown = '3';
  const broker = { run: (context: unknown, request: unknown, work: (sql: unknown) => Promise<unknown>) => {
    calls.push([context, request]);
    return work({ query: (text: string, values: unknown[]) => {
      calls.push([text, values]);
      return Promise.resolve({ rows: [{ sequence: answer }] });
    } });
  } } as unknown as ConnectionBroker;
  const worker = { channel: 'worker', principal: { scope: gogo, subject: { actorId: 'control', principalId: 'control' }, role: 'service' },
    scopeEpoch: 1, sessionId: 'control' } as unknown as TenantContext;
  const notice = { path: { scope: gogo, goalId: 'tg-' + 'a'.repeat(64) }, eventId: 'event-1', code: 'GOAL_PERMANENT_FAILURE' } as const;
  const receive = telegramControlNoticeReceiver(broker, worker, gogo);
  await receive(notice);
  assert.deepEqual(calls, [[worker, { purpose: 'jobs', action: 'read' }],
    ['SELECT v2.enqueue_telegram_workflow_notice($1,$2,$3,$4)::text AS sequence', [scopeKey(gogo), notice.path.goalId, 'event-1',
      'GOAL_PERMANENT_FAILURE']]]);
  // No row (no active intake binding to the route Owner): the receiver rejects, so the relay keeps the event.
  answer = null;
  await assert.rejects(receive(notice), /telegram_notice_unbound/);
  // Another Product's Goal, an Owner session, or a code that is no block reason: refused before any transaction.
  calls.length = 0;
  answer = '4';
  await assert.rejects(receive({ ...notice, path: { scope: productB, goalId: notice.path.goalId } }), /telegram_notice_scope/);
  await assert.rejects(telegramControlNoticeReceiver(broker, { ...worker, channel: 'gogo_telegram' } as unknown as TenantContext, gogo)(notice),
    /telegram_notice_scope/);
  await assert.rejects(receive({ ...notice, code: 'GOAL_UNKNOWN' as never }));
  assert.deepEqual(calls, []);
});

// I6d 5c-2 (tgp1b-i6d5c-shape.md test rows 3-5; tgp1b-i6d5c2-ruling.md R3, R4, row 4 wording): the control factory on real
// custody files. Built before any file exists (it reads nothing); then every use reads its file again under the control
// UID's custody rules. Proof: rotated between two resolutions of one factory, the next resolution carries the new signed
// session; a reasoning, expired, foreign-pin or foreign-scope proof refuses before any worker starts. Intake key: sealing
// re-reads it, so a mode, owner, link or content change after the factory was built, or another key ID, refuses at that
// use with zero artifact write (no connection to the provisioning endpoint). Provisioning DSN: an app-login or
// wrong-database DSN refuses before any connection; the commissioned one is the endpoint actually contacted.
void test('#574 I6d 5c-2 the control factory reads proof, intake key and provisioning DSN from custody at each use', async t => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'tgc-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  const uid = process.getuid?.() ?? 0;
  const custodyRoot = join(root, 'c');
  await mkdir(custodyRoot, { mode: 0o700 });
  const peer = await countingPeer(server => server.listen(0, '127.0.0.1'));
  t.after(() => peer.server.close());
  const peerPort = (peer.server.address() as AddressInfo).port;
  const config = parseTelegramProductionConfig(configInput(custodyRoot));
  const commission = config.control!;
  const control = telegramControlFactory(config);
  t.after(() => control.close());
  assert.deepEqual(Object.keys(control).sort(), ['close', 'goalArtifacts', 'grant', 'intakeKeyId', 'intakeReaders', 'readWorkerCredential',
    'verifyWorker']);
  assert.deepEqual([Object.keys(control.goalArtifacts.encryption), 'open' in control.goalArtifacts.encryption], [['seal'], false]);
  const secrets = join(custodyRoot, 'secrets');
  await mkdir(secrets, { mode: 0o700 });
  const put = (file: string, value: string) => { writeFileSync(file, value, { mode: 0o600 }); chmodSync(file, 0o600); };
  const minutes = (n: number) => new Date(Date.now() + n * 60_000).toISOString();
  const claims: SignedIdentityClaims = { channel: 'worker', externalId: controlWorkerExternalId, sessionId: 'control-session-1',
    subject: { ...reasoningWorker }, scope: gogo, environmentId, policyDigest: rolePolicyDigest(rolePolicy), expiresAt: minutes(20) };
  const proof = (change: Partial<SignedIdentityClaims> = {}, key?: Parameters<typeof signWorkerProof>[1]) =>
    put(commission.worker.credentialFile, signWorkerProof({ ...claims, ...change }, key) + '\n');
  const dsn = (login: string, name: string) => put(commission.intakeProvision.dsnFile, `postgresql://${login}:secret@127.0.0.1:${peerPort}/${name}\n`);
  put(commission.intakeKey.file, artifactKeyText(commission.intakeKey.keyId));
  dsn(commission.intakeProvision.login, config.database.name);
  proof();

  // Proof (row 3): the doctor's and the runtime's one resolution path, on one factory.
  const host = fakeHost(configInput(custodyRoot));
  const workers = new PrincipalBroker(host.pool, host.journal, { environmentId, rolePolicy }, control.verifyWorker);
  const first = await resolveTelegramControlWorker(workers, control, host.config);
  assert.deepEqual([first.sessionId, first.channel, first.principal.role, first.principal.subject], ['control-session-1', 'worker', 'service',
    { ...reasoningWorker }]);
  proof({ sessionId: 'control-session-2' });
  assert.equal((await resolveTelegramControlWorker(workers, control, host.config)).sessionId, 'control-session-2');
  const other = generateKeyPairSync('ed25519');
  const identity = { message: 'telegram_production_worker_identity' };
  for (const [label, change, key] of [['reasoning proof', { externalId: reasoningWorkerExternalId }, undefined],
    ['expired', { expiresAt: minutes(-1) }, undefined], ['beyond 30 minutes', { expiresAt: minutes(45) }, undefined],
    ['another Product', { scope: productB }, undefined], ['another policy pin', { policyDigest: 'a'.repeat(64) }, undefined],
    ['another environment', { environmentId: 'g5-pilot' }, undefined], ['another subject', { subject: { actorId: 'other', principalId: 'other' } }, undefined],
    ['another issuer', {}, other.privateKey]] as const) {
    proof(change, key);
    await assert.rejects(resolveTelegramControlWorker(workers, control, host.config), identity, label);
  }
  await assert.rejects(Promise.resolve().then(() => control.verifyWorker(signWorkerProof({ ...claims, expiresAt: minutes(-1) }))),
    { message: telegramControlWorkerCredentialCode });
  // A3: the database binding resolves another subject than the commissioned control worker.
  proof();
  const drifted = { ...configInput(custodyRoot), control: { ...commission, worker: { ...commission.worker, actorId: 'other', principalId: 'other' } } };
  await assert.rejects(resolveTelegramControlWorker(workers, control, parseTelegramProductionConfig(drifted)), identity);
  // A2: the proof file changed to another mode, owner or a link refuses at the next resolution.
  chmodSync(commission.worker.credentialFile, 0o640);
  await assert.rejects(resolveTelegramControlWorker(workers, control, host.config), identity, 'mode');
  chmodSync(commission.worker.credentialFile, 0o600);
  const service = t.mock.method(custodyOwner, 'service', () => uid + 1);
  await assert.rejects(resolveTelegramControlWorker(workers, control, host.config), identity, 'foreign UID');
  service.mock.restore();
  // The runtime resolves before any Temporal worker: an expired proof starts none; a valid one starts exactly one, with
  // the notice receiver bound to the resolved context.
  const created: unknown[] = [];
  t.mock.method(Worker, 'create', (options: unknown) => { created.push(options); return Promise.resolve({}); });
  const deployment = { config: configInput(custodyRoot), https: () => assert.fail('no Bot API'), control } as unknown as TelegramProductionDeployment;
  proof({ expiresAt: minutes(-1) });
  await assert.rejects(createTelegramProductionWorkers(host, deployment, {} as never), identity);
  proof({ externalId: reasoningWorkerExternalId });
  await assert.rejects(createTelegramProductionWorkers(host, deployment, {} as never), identity);
  assert.equal(created.length, 0);
  proof();
  await createTelegramProductionWorkers(host, deployment, {} as never);
  assert.equal(created.length, 1);
  assert.equal(typeof (created[0] as { activities?: unknown }).activities, 'object');
  // The doctor reads the proof just before it resolves, the same way.
  assert.equal((await doctorTelegramProduction(host, { control })).status, 'ready');
  proof({ expiresAt: minutes(-1) });
  await assert.rejects(doctorTelegramProduction(host, { control }), identity);
  proof();

  // Intake key (row 4): seal re-reads the commissioned key; only an opener holding the key bytes reads it back.
  const plaintext = Buffer.from('telegram intake request');
  const binding = { scope: gogo, brainId: 'telegram-intake', reference: { evidenceId: 'goal-1', revision: 1, digest: sha256(plaintext) } } as never;
  const keyId = commission.intakeKey.keyId;
  const opener = new ArtifactEncryption(requested => Promise.resolve(requested === keyId ? artifactKeyBytes(keyId) : undefined));
  const seal = () => control.goalArtifacts.encryption.seal(keyId, plaintext, binding);
  assert.deepEqual(await opener.open(keyId, await seal(), binding), plaintext);
  await assert.rejects(opener.open(keyId, await seal(), { ...binding as object, brainId: 'other' } as never));
  await assert.rejects(control.goalArtifacts.encryption.seal('telegram-intake-v2', plaintext, binding), { message: 'artifact_key_unavailable' });
  const keyFile = commission.intakeKey.file;
  const goal = { version: 1, path: { scope: gogo, goalId: 'tg-' + 'b'.repeat(64) }, environmentId, owner: telegramOwner.principal.subject,
    phase: 'intake', workflowSequence: 0, projectionLag: 0, objective: 'Sửa câu chào', createdAt: '2026-12-25T08:00:00.000Z' } as const;
  const [artifact] = await control.goalArtifacts.resolve(telegramOwner, goal);
  assert.ok(artifact && 'bytes' in artifact && artifact.keyId === keyId);
  const provision = () => control.goalArtifacts.provision({ ...artifact, path: goal.path });
  const custodyCode = { message: 'telegram_control_custody' };
  for (const [label, change, restore, code] of [
    ['mode 0640', () => chmod(keyFile, 0o640), () => chmod(keyFile, 0o600), custodyCode],
    ['behind a link', async () => { await rename(keyFile, keyFile + '.real'); await symlink(keyFile + '.real', keyFile); },
      async () => { await rm(keyFile); await rename(keyFile + '.real', keyFile); }, custodyCode],
    ['malformed (hex)', () => put(keyFile, artifactKeyBytes(keyId).toString('hex') + '\n'), () => put(keyFile, artifactKeyText(keyId)),
      { message: 'telegram_control_intake_key' }],
    ['foreign UID', () => { t.mock.method(custodyOwner, 'service', () => uid + 1); }, () => { t.mock.restoreAll(); }, custodyCode],
  ] as const) {
    await change();
    try {
      await assert.rejects(seal(), code, label);
      await assert.rejects(provision(), code, label + ' provision');
    } finally { await restore(); }
  }
  assert.equal(peer.contacts, 0, 'no artifact write reached the provisioning endpoint');

  // Provisioning DSN (row 5): another login (the app login) or database refuses before any connection; the commissioned
  // DSN is the endpoint contacted (it answers no PostgreSQL here, so the pool refuses with the same redacted code).
  const database = { message: 'telegram_control_database_binding' };
  for (const [login, name] of [[config.database.login, config.database.name], ['g5_exec_app', config.database.name],
    [commission.intakeProvision.login, 'gogo_g5']] as const) {
    dsn(login, name);
    await assert.rejects(provision(), database, `${login}/${name}`);
  }
  assert.equal(peer.contacts, 0);
  dsn(commission.intakeProvision.login, config.database.name);
  await assert.rejects(provision(), database);
  assert.ok(peer.contacts >= 1, 'the commissioned endpoint was contacted');
});

// tgp1b-i6d5c2a-review.md F-26, F-28: one notice pass over two intake Goals. A Topic Telegram refuses (400), or a pin
// not current at dispatch, keeps that Goal's row pending and the pass goes on to the next Goal; a refusal of the bot or
// chat (403) stops the pass before the next Goal.
void test('#574 I6d 5c-2a a refused Topic or a moved pin holds its Goal and the notice pass continues', async () => {
  const goals = ['a'.repeat(64), 'b'.repeat(64)].map(hex => 'tg-' + hex);
  const pass = async (refusal: number | 'retry', description: string) => {
    const state = new Map(goals.map(goal => [goal, 'pending']));
    const finished: string[] = [];
    const query = (statement: string, parameters: unknown[] = []) => {
      const goal = String(parameters[1]);
      const rows = statement.includes('telegram_intake_notice_goals')
        ? (parameters[0] === '' ? goals.map((goalId, index) => ({ goal_id: goalId,
          binding_id: 'g5-telegram-intake-goal-' + sha256(goalId), chat_id: '-1001', topic_id: String(701 + index) })) : [])
        : statement.includes('telegram_intake_notice_head')
          ? (state.get(goal) === 'pending' ? [{ sequence: '1', state: 'pending', event_id: 'event-1', payload: { text: 'Goal đang bị chặn' } }] : [])
          : statement.includes('start_telegram_intake_notice') ? [{ attempt: randomUUID() }]
            : statement.includes('telegram_intake_notice_dispatch') ? [{ allowed: refusal === 'retry' && goal === goals[0] ? null : true }]
              : statement.includes('finish_telegram_intake_notice') ? [{ finished: true }] : assert.fail(statement);
      if (statement.includes('finish_telegram_intake_notice')) {
        finished.push(`${goal.slice(3, 4)}:${String(parameters[4])}`);
        if (parameters[4] === 'sent') state.set(goal, 'sent');
      }
      return Promise.resolve({ rows, rowCount: rows.length });
    };
    const poll = { exclusive: <T>(work: () => Promise<T>) => work(), withBot: <T>(work: (sql: { query: typeof query }) => Promise<T>) => work({ query }) };
    const threads: number[] = [];
    const transport: TelegramBotTransport = request => {
      const thread = (request.body as { message_thread_id: number }).message_thread_id;
      threads.push(thread);
      if (thread === 701 && typeof refusal === 'number') {
        return Promise.resolve({ status: refusal, body: { ok: false, error_code: refusal, description } });
      }
      return Promise.resolve({ status: 200, body: { ok: true, result: { message_id: 900 + threads.length } } });
    };
    const result = await drainTelegramControlNotices(poll as never, gogo, transport, () => Promise.resolve()).catch((error: unknown) => error);
    return { result, threads, finished };
  };
  for (const description of ['Bad Request: message thread not found', 'Bad Request: TOPIC_CLOSED', 'Bad Request: topic deleted']) {
    assert.deepEqual(await pass(400, description), { result: { sent: 1, halted: 0, held: 1 }, threads: [701, 702], finished: ['a:released', 'b:sent'] });
  }
  assert.deepEqual(await pass('retry', ''), { result: { sent: 1, halted: 0, held: 1 }, threads: [702], finished: ['a:released', 'b:sent'] });
  for (const [status, description, expected] of [
    [400, 'Bad Request: chat not found', 'Bad Request: chat not found'],
    [400, 'Bad Request: refused /bot1234:Token_marker/sendMessage', 'Bad Request: refused /bot[redacted]/sendMessage'],
    [403, 'Forbidden', 'Forbidden'],
  ] as const) {
    const stopped = await pass(status, description);
    assert.ok(stopped.result instanceof TelegramSendRejected);
    assert.deepEqual([stopped.result.status, stopped.result.description], [status, expected]);
    assert.deepEqual([stopped.threads, stopped.finished], [[701], ['a:released']]);
  }
});
