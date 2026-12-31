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
import type { GoalArtifactIntake } from '../persistence/commands.ts';
import type { TelegramIntakeReader } from '../planning/telegram-intake-evidence.ts';
import type { IngressPolicy } from '../persistence/ingress-policy.ts';
import type { CredentialVerifier } from '../persistence/policy.ts';
import type { ConnectionPool, DenialAuthority } from '../persistence/postgres.ts';
import { TelegramIntakeRouteSchema, telegramIntakeRouteId } from '../persistence/telegram-intake.ts';
import { TelegramIntakeReadersSchema } from '../planning/telegram-intake-evidence.ts';
import type { TelegramIntakeRoute } from '../persistence/telegram-intake.ts';
import type { TelegramBotTransport } from '../telegram/get-updates.ts';
import type { TelegramHttps } from '../telegram/host-transport.ts';
import type { ClaimedReasoningWorkerDeployment } from './reasoning-worker-config.ts';
import { ManagedTelegramBotSchema } from './telegram-config.ts';
import type { ManagedTelegramBot } from './telegram-config.ts';
import { ProductionPlanningProvidersSchema } from './production-planning.ts';
import { parseG5WorkerPublicKey } from '../persistence/g5-owner-key.ts';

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
// I6d 5b-1 (tgp1b-i6d5b-shape.md §2): the reasoning process's commission. Public facts and custody references only: each
// file is a secret the reasoning UID alone holds (0600, its own 0700 directory, under `reasoning.custodyRoot`), read by
// that process's custody reader and never by the control process. One Brain client pin per peer (broker, ingress).
const brainClientRef = z.strictObject({ caFile: absolute, caFingerprint: digest, certFile: absolute, keyFile: absolute,
  clientUri: ipcPeerUri, peerUri: ipcPeerUri, socket: absolute });
// Purpose-scoped artifact keys (I6d 5b-1 review F-05/F-06): one key per capability the reasoning process needs, each
// usable only for what its purpose allows. The reasoning store seals and opens; the Goal artifact intake seals only; the
// synthesis observation store seals and opens (5b-2A Q-A: settle() opens its own sealed envelope); the claimed planning
// snapshot opens only (snapshot-only `open`). Every key file holds the
// base64 of exactly 32 bytes (AES-256-GCM, `ArtifactEncryption`).
export const telegramReasoningKeyCapabilities = Object.freeze({
  store: ['seal', 'open'], goalArtifacts: ['seal'], observation: ['seal', 'open'], snapshot: ['open'],
} as const);
export type TelegramReasoningKeyPurpose = keyof typeof telegramReasoningKeyCapabilities;
const artifactKeyRef = z.strictObject({ keyId: id, file: absolute, encoding: z.literal('base64') });
// The issuer's Ed25519 public key of a signed worker proof, pinned in the root-owned config (5b-2A Q1b).
const workerProofPin = z.string().max(512).refine(pem => {
  try { parseG5WorkerPublicKey(Buffer.from(pem, 'utf8')); return true; } catch { return false; }
});
const TelegramReasoningCommissionSchema = z.strictObject({
  custodyRoot: absolute,
  // The worker identity the reasoning process must resolve to, and its credential. I6d 5b-2A (tgp1b-i6d5b2-ruling.md Q1b):
  // the credential file holds a signed Ed25519 worker proof `{claims, signature}`; `externalId` is its identity binding
  // and `proofPublicKeySpkiPem` the issuer's public key, pinned here in the root-owned config and parsed as Ed25519 SPKI.
  worker: z.strictObject({ actorId: id, principalId: id, credentialFile: absolute, externalId: id,
    proofPublicKeySpkiPem: workerProofPin }),
  // F-03: the one DSN source of the reasoning process, validated and used for its pool.
  appDsnFile: absolute,
  // Its own denial journal (directory, witness and HMAC key), apart from the control process's.
  journal: z.strictObject({ directory: absolute, witness: absolute, keyFile: absolute }),
  brain: z.strictObject({ broker: brainClientRef, ingress: brainClientRef,
    routes: z.strictObject({ pins: z.array(z.record(z.string(), z.unknown())).min(1).max(32), imageDigest: digest,
      audience: z.string().min(1).max(256) }) }),
  artifactKeys: z.strictObject({ store: artifactKeyRef, goalArtifacts: artifactKeyRef, observation: artifactKeyRef,
    snapshot: artifactKeyRef }),
  runtime: z.strictObject({ root: absolute, window: id }),
  launcher: z.strictObject({ slots: z.int().min(1).max(16) }),
});
export type TelegramReasoningCommission = z.infer<typeof TelegramReasoningCommissionSchema>;
// I6d 5c-1 (tgp1b-i6d5c-shape.md "5c-1"): the control process's commission. Public facts and references to the control
// UID's own custody files (under `custodyRoot`): its worker identity (the planning subject of the signed manifest,
// its own external binding, issuer pin and signed proof file), the direct-intake provisioning login and its DSN file
// (never the app login), the one intake artifact key (seal only) and the exact intake reader roster, all in the
// commissioned Product. A control release requires it; the reasoning process never reads it.
const TelegramControlCommissionSchema = z.strictObject({
  worker: z.strictObject({ actorId: id, principalId: id, credentialFile: absolute, externalId: id, proofPublicKeySpkiPem: workerProofPin }),
  intakeProvision: z.strictObject({ login: sqlName, dsnFile: absolute }),
  intakeKey: artifactKeyRef,
  intakeReaders: TelegramIntakeReadersSchema,
});
export type TelegramControlCommission = z.infer<typeof TelegramControlCommissionSchema>;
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
  // I6d 5b-1: the reasoning process's commission. Optional here like the other later-slice sections; the reasoning loader
  // requires it, and the control doctor requires its presence (public facts only).
  reasoning: TelegramReasoningCommissionSchema.optional(),
  // I6d 5c-1: the control process's commission. Optional in the shared schema, so the reasoning process still parses a
  // config written for its own contract; the control loader and installation require it.
  control: TelegramControlCommissionSchema.optional(),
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
    config.gateFile, config.credentialRoot, config.grantsFile, ...telegramProductionProviderKeys(config), ...telegramControlCustodyFiles(config)];
  const control = config.control;
  if (control) {
    // The intake provisioning login is its own: never the app login (which may not hold v2_provision) nor the G5 pilot's,
    // and its DSN is its own file.
    const provision = control.intakeProvision;
    if (provision.login === config.database.login || provision.login === g5PilotReserved.appLogin
        || provision.dsnFile === config.database.appDsnFile) {
      issue.addIssue({ code: 'custom', message: 'telegram_production_isolation' });
    }
    // Every intake reader belongs to the commissioned Product.
    if (control.intakeReaders.some(reader => !sameScope(reader.scope, config.scope))) {
      issue.addIssue({ code: 'custom', message: 'telegram_control_intake_reader' });
    }
    const files = telegramControlCustodyFiles(config);
    // Review F-23: no control reference under a forbidden root (the custody reader repeats it on real paths).
    if (files.some(file => config.forbiddenRoots.some(root => within(root, file)))) {
      issue.addIssue({ code: 'custom', message: 'telegram_production_isolation' });
    }
    // Review F-22: each control reference is its own secret: none is another control reference, a secret commissioned for
    // another purpose (DSN, journal key, witness, gate, grants, provider and IPC keys, the two held keys, any reasoning
    // reference), nor a file under the journal directory or the Bot credential root.
    const others = [config.database.appDsnFile, config.journal.witness, config.journal.keyFile, config.gateFile, config.grantsFile,
      ...telegramProductionProviderKeys(config), ...config.keyCustody ? [config.keyCustody.githubApp.file, config.keyCustody.issuer.file] : [],
      ...telegramReasoningCustodyFiles(config)];
    const directories = [config.journal.directory, config.credentialRoot];
    if (new Set(files).size !== files.length || files.some(file => others.includes(file)
        || directories.some(directory => within(directory, file)))) {
      issue.addIssue({ code: 'custom', message: 'telegram_control_custody_file' });
    }
  }
  if (control && config.reasoning) {
    // Two service bindings: the control worker resolves through its own external ID, never the reasoning worker's (each
    // subject is matched to the signed manifest's worker when it resolves), and the intake key serves no reasoning purpose
    // (distinct key ID and file).
    if (control.worker.externalId === config.reasoning.worker.externalId) {
      issue.addIssue({ code: 'custom', message: 'telegram_control_worker_binding' });
    }
    const reasoningKeys = Object.values(config.reasoning.artifactKeys);
    if (reasoningKeys.some(key => key.keyId === control.intakeKey.keyId || key.file === control.intakeKey.file)) {
      issue.addIssue({ code: 'custom', message: 'telegram_control_key_purpose' });
    }
  }
  const commission = config.reasoning;
  if (commission) {
    // I6d 5b-1: the reasoning UID's custody is its own root, apart from the control root and every G5 root, and holds
    // every reasoning reference, the worker's claimed IPC client pins included. The runtime root is neither.
    const files = telegramReasoningCustodyFiles(config);
    const roots = [config.custodyRoot, ...config.g5CustodyRoots];
    if (!files.every(path => within(commission.custodyRoot, path))
        || roots.some(root => within(root, commission.custodyRoot) || within(commission.custodyRoot, root))
        || [commission.custodyRoot, ...roots].some(root => within(root, commission.runtime.root) || within(commission.runtime.root, root))) {
      issue.addIssue({ code: 'custom', message: 'telegram_production_isolation' });
    }
    // No key serves two purposes: distinct key IDs and files.
    const keys = Object.values(commission.artifactKeys);
    if (new Set(keys.map(key => key.keyId)).size !== keys.length || new Set(keys.map(key => key.file)).size !== keys.length) {
      issue.addIssue({ code: 'custom', message: 'telegram_reasoning_key_purpose' });
    }
    // The Brain broker and ingress are distinct peers on distinct sockets, and neither is a claimed IPC peer or socket
    // (claimed pins among themselves are checked above).
    const { broker, ingress } = commission.brain;
    const claimed = config.claimedIpc ? claimedIpcPins(config.claimedIpc) : [];
    const clash = (field: 'peerUri' | 'socket') => broker[field] === ingress[field]
      || claimed.some(pin => pin[field] === broker[field] || pin[field] === ingress[field]);
    if (clash('peerUri')) issue.addIssue({ code: 'custom', message: 'telegram_reasoning_brain_peer' });
    if (clash('socket')) issue.addIssue({ code: 'custom', message: 'telegram_reasoning_brain_socket' });
  }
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
// I6d 5b-1: with a reasoning commission the claimed IPC pins are the reasoning UID's files and leave the control root.
export function telegramProductionProviderKeys(config: { planning?: { planner: { keyFile: string } } | undefined;
  claimedIpc?: ClaimedIpcFiles<PinFiles> | undefined; reasoning?: unknown }) {
  const pins = config.claimedIpc && !config.reasoning ? claimedIpcPins(config.claimedIpc) : [];
  return [...config.planning ? [config.planning.planner.keyFile] : [], ...pins.flatMap(pin => [pin.caFile, pin.certFile, pin.keyFile])];
}

// I6d 5c-1: every file of the control commission, read only by the control custody reader under the control root.
export function telegramControlCustodyFiles(config: { control?: TelegramControlCommission | undefined }) {
  const control = config.control;
  return control ? [control.worker.credentialFile, control.intakeProvision.dsnFile, control.intakeKey.file] : [];
}

// Every file the reasoning custody reader may open: its own references and the claimed IPC client pins.
export function telegramReasoningCustodyFiles(config: { claimedIpc?: ClaimedIpcFiles<PinFiles> | undefined;
  reasoning?: TelegramReasoningCommission | undefined }) {
  const commission = config.reasoning;
  if (!commission) return [];
  const { broker, ingress } = commission.brain;
  return [commission.worker.credentialFile, commission.appDsnFile, commission.journal.directory, commission.journal.witness,
    commission.journal.keyFile, ...[broker, ingress].flatMap(pin => [pin.caFile, pin.certFile, pin.keyFile]),
    ...Object.values(commission.artifactKeys).map(key => key.file),
    ...config.claimedIpc ? claimedIpcPins(config.claimedIpc).flatMap(pin => [pin.caFile, pin.certFile, pin.keyFile]) : []];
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
// I6d 5c-2 (ruling R2): every provisioned grant is a Telegram Owner's Topic command grant, so the lookup is bound to the
// caller before any file read: only a Telegram Owner of this Product resolves one. A worker (or any other caller) gets
// none, even for the exact operation and Goal of a single matching entry; the transaction gate still checks the grant
// is live and this caller's.
export function provisionedGrant(config: Pick<TelegramProductionConfig, 'scope'>,
  read: () => Promise<Buffer>): IngressPolicy['grant'] {
  return async (context: TenantContext, { operation, resource }: Readonly<PolicyRequest>): Promise<GrantRef | undefined> => {
    if (context.channel !== 'gogo_telegram' || context.principal.role !== 'owner' || !sameScope(context.principal.scope, config.scope)) {
      return undefined;
    }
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

// I6d 5c-2: the control process's one Goal artifact intake: a live resolver and the trusted direct-intake provisioner.
export type TelegramControlGoalArtifacts = GoalArtifactIntake & { provision: NonNullable<GoalArtifactIntake['provision']> };

// What the trusted installation module supplies the control process besides the config file: its worker identity and
// the ports of the control worker. Keys stay behind these ports.
// I6d 5c-2 (tgp1b-i6d5c2-ruling.md R1, R3): built from the config alone (telegram-control-factories.ts). The worker proof
// is read from custody on every resolution (`readWorkerCredential`), never held. The control worker's Commands carry the
// intake and no plan authority: P1 serves no admission, decision or replan through it, and Commands refuses those by name.
// What needs the opened host (the resolved worker context and the notice receiver bound to it) is bound by the entry.
export type TelegramProductionDeployment = {
  // The commissioned config file content, parsed by the entry; and the Bot API HTTPS adapter.
  config: unknown;
  https: TelegramHttps;
  control: {
    readWorkerCredential(): Promise<string>;
    verifyWorker: CredentialVerifier<string>;
    grant: IngressPolicy['grant'];
    goalArtifacts: TelegramControlGoalArtifacts;
    // TGP-P1b: the artifact key the Telegram request is sealed with, in the Product's commissioned `telegram-intake`
    // Brain, and the commissioned memberships that read it (planner, critic, critique verifier, Owner).
    intakeKeyId: string;
    intakeReaders: readonly TelegramIntakeReader[];
    // Ends what the ports opened lazily (the intake provisioning pool); safe before any use.
    close(): Promise<void>;
  };
};

// I6d 5b-1 (tgp1b-i6d5b-shape.md §1): the reasoning process's deployment, from the same commissioned config through its
// own loader and installed by its own preload (telegram-reasoning-preload.ts). The control process never materializes
// it: it would have to read the worker's secrets. Its `brain` member is the G8 binding the reasoning entry verifies.
// I6d 5b-1 review F-08 (Q3 ruling): what the reasoning factory supplies. The installation owns `brain`,
// `workerCredential`, `journal`, `database` and `readiness` (from the reasoning custody), and the loader adds the two
// claimed bundles from their own adapters; a factory supplies neither.
// I6d 5b-2A (Q2b): the installation also sets the claimed-only profile discriminant (`mode: 'telegram-claimed'`).
export type TelegramReasoningInstalled = 'brain' | 'workerCredential' | 'journal' | 'database' | 'readiness' | 'mode';
export type TelegramReasoningFactoryOutput = Omit<ClaimedReasoningWorkerDeployment, TelegramReasoningInstalled | 'claimedPlanning' | 'claimedSteps'>;
export type TelegramReasoningDeployment = {
  config: unknown;
  reasoning: TelegramReasoningFactoryOutput & Pick<ClaimedReasoningWorkerDeployment, 'claimedPlanning' | 'claimedSteps'>;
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
