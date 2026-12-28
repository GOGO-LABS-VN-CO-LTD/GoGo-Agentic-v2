import { isAbsolute, resolve } from 'node:path';
import type { Client } from '@temporalio/client';
import { z } from 'zod';
import { canonicalDigest } from '../contracts/digests.ts';
import { GrantRefSchema } from '../contracts/expansion.ts';
import type { GrantRef } from '../contracts/expansion.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { RolePolicySchema } from '../contracts/policy.ts';
import type { PolicyRequest } from '../contracts/policy.ts';
import { digest, id, ProductSchema, sameScope } from '../contracts/scope.ts';
import type { CommandAuthority, GoalArtifactIntake } from '../persistence/commands.ts';
import type { TelegramIntakeReader } from '../planning/telegram-intake-evidence.ts';
import type { IngressPolicy } from '../persistence/ingress-policy.ts';
import type { CredentialVerifier } from '../persistence/policy.ts';
import type { ConnectionPool, DenialAuthority } from '../persistence/postgres.ts';
import { TelegramIntakeRouteSchema, telegramIntakeRouteId } from '../persistence/telegram-intake.ts';
import type { TelegramIntakeRoute } from '../persistence/telegram-intake.ts';
import type { TelegramBotTransport } from '../telegram/get-updates.ts';
import type { TelegramHttps } from '../telegram/host-transport.ts';
import type { OwnerNoticeReceiver } from '../temporal/worker.ts';
import type { ReasoningWorkerDeployment } from './reasoning-worker-config.ts';
import { ManagedTelegramBotSchema } from './telegram-config.ts';
import type { ManagedTelegramBot } from './telegram-config.ts';
import { ProductionPlanningProvidersSchema } from './production-planning.ts';

const absolute = z.string().refine(path => isAbsolute(path) && resolve(path) === path && path !== '/');
// A PostgreSQL role or database name that a DSN can carry without quoting.
const sqlName = z.string().regex(/^[a-z_][a-z0-9_]{0,62}$/u);
// I6d slice 1: a private key the commissioned worker must never read, held by its own service UID.
const keyHolder = z.strictObject({ file: absolute, uid: z.int().min(1).max(2_147_483_647) });
// I6d slice 2: one worker-side IPC client pin (provider adapter or receipt verifier): the pinned CA by fingerprint, this
// worker's client certificate and key, the peer's single URI identity and its Unix socket. The files are custody files.
const ipcPeerUri = z.string().max(512).regex(/^[a-zA-Z][a-zA-Z0-9+.-]*:[a-zA-Z0-9:/@._%+~-]+$/u);
const ipcClientPin = z.strictObject({ caFile: absolute, caFingerprint: digest, certFile: absolute, keyFile: absolute,
  peerUri: ipcPeerUri, socket: absolute });
const hostPort = z.string().regex(/^(?:127\.0\.0\.1|\[::1\]|localhost|[a-z0-9.-]{1,253}):[1-9][0-9]{0,4}$/u);

// Names owned by the G5 pilot host. The production profile runs beside it and shares none of them.
export const g5PilotReserved = Object.freeze({ appLogin: 'g5_exec_app', namespaces: ['default'] as readonly string[] });

// The bound Topic operations a provisioned grant may cover in P1.
export const telegramProductionGrantOperations = ['telegram.command.goal-status'] as const;

// TGP-P1 (#574): one Product, one repository, one base ref and its path list (decision 2026-12-25, choice 2).
export const TelegramProductionConfigSchema = z.strictObject({
  profile: z.literal('telegram-production'),
  environmentId: id,
  scope: ProductSchema,
  rolePolicy: RolePolicySchema,
  // Pinned at commissioning. The doctor refuses to start when the release computes anything else.
  // I6d slice 1: `planningManifestDigest` is the digest of the exact Owner-signed planning manifest bytes the Owner
  // reviewed off-host (`g5-owner-sign planning-manifest`). The doctor refuses unless the route's installed pin is that
  // artifact, so a manifest altered or reinstalled after review does not start the workers.
  pins: z.strictObject({ policyDigest: digest, registryDigest: digest, planningManifestDigest: digest.optional() }),
  bot: ManagedTelegramBotSchema,
  intake: TelegramIntakeRouteSchema.pick({ chatId: true, ownerUserId: true, repository: true, baseRef: true, allowedPaths: true }),
  senderSessionId: id,
  database: z.strictObject({ appDsnFile: absolute, login: sqlName, name: sqlName }),
  temporal: z.strictObject({ address: hostPort, namespace: id, controlBuildId: id, reasoningBuildId: id, identity: id.optional() }),
  journal: z.strictObject({ directory: absolute, witness: absolute, keyFile: absolute }),
  gateFile: absolute,
  credentialRoot: absolute,
  // Grants issued by trusted provisioning for bound Goal Topics, re-read on every lookup. The poller never mints.
  grantsFile: absolute,
  // Every custody path of this profile lives under custodyRoot; none may sit under a G5 pilot custody root.
  custodyRoot: absolute,
  g5CustodyRoots: z.array(absolute).min(1),
  forbiddenRoots: z.array(absolute).min(1),
  pollIntervalMs: z.int().min(250).max(60_000),
  relayIntervalMs: z.int().min(250).max(60_000),
  // TGP-P1b: the planner and critic providers. Required by the doctor before the workers start.
  planning: ProductionPlanningProvidersSchema.optional(),
  // I6d slice 1 (tgp1b-i6d-design.md): the GitHub App key (snapshot-reader UID) and the grant issuer key (a distinct issuer
  // UID). Neither lives under this profile's custody root; the doctor requires both before the workers start and proves
  // the worker cannot read them (metadata and access checks only, never the bytes).
  keyCustody: z.strictObject({ githubApp: keyHolder, issuer: keyHolder }).optional(),
  // I6d slice 2: the worker's pins to the provider adapter (`plannerDispatch`) and the receipt verifier (`receipts`);
  // slice 3: to the launcher supervisor (`criticDispatch`), on its own socket under its own identity; slice 4: to the
  // independent critique attester (`attester`), likewise.
  claimedIpc: z.strictObject({ planner: ipcClientPin, verifier: ipcClientPin, supervisor: ipcClientPin, attester: ipcClientPin }).optional(),
}).superRefine((config, issue) => {
  // I6d slice 2 F-02 (slice 3: with the supervisor; slice 4: the attester): the adapter, the verifier, the supervisor and
  // the attester are distinct peers on
  // distinct sockets. A shared URI would let one service's identity pass another's peer check; a shared socket cannot
  // carry two listeners.
  if (config.claimedIpc) {
    const pins = claimedIpcPins(config.claimedIpc);
    if (new Set(pins.map(pin => pin.peerUri)).size !== pins.length) {
      issue.addIssue({ code: 'custom', message: 'telegram_production_claimed_ipc_peer' });
    }
    if (new Set(pins.map(pin => pin.socket)).size !== pins.length) {
      issue.addIssue({ code: 'custom', message: 'telegram_production_claimed_ipc_socket' });
    }
  }
  if (config.database.login === g5PilotReserved.appLogin) issue.addIssue({ code: 'custom', message: 'telegram_production_isolation' });
  if (g5PilotReserved.namespaces.includes(config.temporal.namespace)) {
    issue.addIssue({ code: 'custom', message: 'telegram_production_isolation' });
  }
  if (config.temporal.controlBuildId === config.temporal.reasoningBuildId) {
    issue.addIssue({ code: 'custom', message: 'telegram_production_isolation' });
  }
  // Lexical containment here; the doctor repeats it on real paths.
  const custody = [config.database.appDsnFile, config.journal.directory, config.journal.witness, config.journal.keyFile,
    config.gateFile, config.credentialRoot, config.grantsFile, ...telegramProductionProviderKeys(config)];
  if (!custody.every(path => within(config.custodyRoot, path))
      || config.g5CustodyRoots.some(root => within(root, config.custodyRoot) || within(config.custodyRoot, root))) {
    issue.addIssue({ code: 'custom', message: 'telegram_production_isolation' });
  }
  const keys = config.keyCustody;
  if (keys && (keys.githubApp.uid === keys.issuer.uid || keys.githubApp.file === keys.issuer.file
      || [keys.githubApp.file, keys.issuer.file].some(file => within(config.custodyRoot, file)))) {
    issue.addIssue({ code: 'custom', message: 'telegram_production_isolation' });
  }
});

// Each provider purpose's key file, and (I6d slice 2) each IPC client pin's files: under the custody root like every
// other custody path.
type PinFiles = { caFile: string; certFile: string; keyFile: string };
type ClaimedIpcFiles<T> = { planner: T; verifier: T; supervisor: T; attester: T };
function claimedIpcPins<T>(ipc: ClaimedIpcFiles<T>) { return [ipc.planner, ipc.verifier, ipc.supervisor, ipc.attester]; }
export function telegramProductionProviderKeys(config: { planning?: { planner: { keyFile: string } } | undefined;
  claimedIpc?: ClaimedIpcFiles<PinFiles> | undefined }) {
  const pins = config.claimedIpc ? claimedIpcPins(config.claimedIpc) : [];
  return [...config.planning ? [config.planning.planner.keyFile] : [], ...pins.flatMap(pin => [pin.caFile, pin.certFile, pin.keyFile])];
}

export function within(root: string, path: string) {
  return path === root || path.startsWith(root.endsWith('/') ? root : root + '/');
}
export type TelegramProductionConfig = z.infer<typeof TelegramProductionConfigSchema>;

export function telegramProductionRoute(config: TelegramProductionConfig): TelegramIntakeRoute {
  const { environmentId, scope, bot, intake } = config;
  return TelegramIntakeRouteSchema.parse({ ...intake, scope, botId: bot.botId,
    routeId: telegramIntakeRouteId(environmentId, scope, bot.botId, intake.chatId) });
}

// The provisioning file: grants trusted provisioning issued in the database, listed by Goal and operation.
export const TelegramProductionGrantsSchema = z.strictObject({
  version: z.literal(1),
  grants: z.array(z.strictObject({ goalId: id, operation: z.enum(telegramProductionGrantOperations), grant: GrantRefSchema })).max(4096),
});

// Provisioned grants only, read live: a Goal provisioned after startup resolves without a restart, and a grant
// provisioning removed resolves to nothing. A grant still listed but revoked in the database fails at the gate.
// An unreadable or malformed file resolves no grant.
export function provisionedGrant(config: Pick<TelegramProductionConfig, 'scope'>,
  read: () => Promise<Buffer>): IngressPolicy['grant'] {
  return async (_context: TenantContext, { operation, resource }: Readonly<PolicyRequest>): Promise<GrantRef | undefined> => {
    if (resource.kind !== 'goal' || !sameScope(resource.scope, config.scope)) return undefined;
    const bytes = await read().catch(() => undefined);
    if (!bytes) return undefined;
    let parsed: unknown;
    try { parsed = JSON.parse(bytes.toString('utf8')); } catch { return undefined; } finally { bytes.fill(0); }
    const file = TelegramProductionGrantsSchema.safeParse(parsed).data;
    const matches = file?.grants.filter(entry => entry.goalId === resource.resourceId && entry.operation === operation) ?? [];
    return matches.length === 1 ? matches[0]?.grant : undefined;
  };
}

// Everything the trusted installation module supplies besides the config file: worker identities and the planning,
// authority and provider ports of the control and reasoning workers. Keys stay behind these ports.
export type TelegramProductionDeployment = {
  // The commissioned config file content, parsed by the entry; and the Bot API HTTPS adapter.
  config: unknown;
  https: TelegramHttps;
  control: {
    workerCredential: string;
    verifyWorker: CredentialVerifier<string>;
    grant: IngressPolicy['grant'];
    commands: CommandAuthority;
    goalArtifacts: GoalArtifactIntake;
    // TGP-P1b: the artifact key the Telegram request is sealed with, in the Product's commissioned `telegram-intake`
    // Brain, and the commissioned memberships that read it (planner, critic, critique verifier, Owner).
    intakeKeyId: string;
    intakeReaders: readonly TelegramIntakeReader[];
    notifyWorkflow: OwnerNoticeReceiver;
  };
  // I6d slice 5: the reasoning process's deployment, installed by its own preload (telegram-reasoning-preload.ts). Its
  // `brain` member is the G8 binding the reasoning entry verifies (routes, credentials, inventory pin); this process
  // holds no Brain port.
  reasoning: ReasoningWorkerDeployment;
};

// I6d slice 1: what the doctor may learn about another service's key file. Metadata and an access probe only: the doctor
// never opens a key. `uid` is this process's UID (the worker's). `stat` answers 'denied' when the worker cannot even
// look up the path (a holder directory it may not search); the doctor refuses that, since it cannot tell a held key
// from an absent one or one held by the wrong UID.
export type KeyCustodyProbe = Readonly<{
  uid: () => number | undefined;
  stat: (file: string) => Promise<{ uid: number; mode: number; isFile: boolean; isSymbolicLink: boolean } | 'denied' | undefined>;
  readable: (file: string) => Promise<boolean>;
}>;

// The opened host: secrets were read from files and are not kept beyond the clients built from them.
export type TelegramProductionHost = {
  config: TelegramProductionConfig;
  route: TelegramIntakeRoute;
  bot: ManagedTelegramBot;
  pool: ConnectionPool;
  journal: DenialAuthority;
  transport: TelegramBotTransport;
  verifyBot(): Promise<void>;
  gate(): Promise<void>;
  grant: IngressPolicy['grant'];
  client: Client;
  pollOperator: { externalId: string; sessionId: string };
  keyCustody: KeyCustodyProbe;
  close(): Promise<void>;
};

export function telegramPollOperator(config: Pick<TelegramProductionConfig, 'environmentId' | 'scope' | 'bot'>, scopeId: string) {
  const externalId = 'telegram-poll-' + canonicalDigest({ environmentId: config.environmentId, scope: scopeId, botId: config.bot.botId });
  return { externalId, sessionId: externalId };
}

let deployment: TelegramProductionDeployment | undefined;

// Called once by the installation's Node preload before the production entry evaluates.
export function configureTelegramProduction(value: TelegramProductionDeployment) {
  if (deployment) throw new Error('telegram_production_already_configured');
  deployment = value;
}

export function telegramProductionDeployment(): TelegramProductionDeployment {
  if (!deployment) throw new Error('telegram_production_config_required');
  return deployment;
}
