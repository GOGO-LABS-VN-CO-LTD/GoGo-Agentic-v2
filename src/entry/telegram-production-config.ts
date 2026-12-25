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

const absolute = z.string().refine(path => isAbsolute(path) && resolve(path) === path && path !== '/');
// A PostgreSQL role or database name that a DSN can carry without quoting.
const sqlName = z.string().regex(/^[a-z_][a-z0-9_]{0,62}$/u);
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
  pins: z.strictObject({ policyDigest: digest, registryDigest: digest }),
  bot: ManagedTelegramBotSchema,
  intake: TelegramIntakeRouteSchema.pick({ chatId: true, ownerUserId: true, repository: true, baseRef: true, allowedPaths: true }),
  senderSessionId: id,
  database: z.strictObject({ appDsnFile: absolute, login: sqlName, name: sqlName }),
  temporal: z.strictObject({ address: hostPort, namespace: id, controlBuildId: id, reasoningBuildId: id, identity: id.optional() }),
  // The reasoning worker's C1 closed-port window (brain/closed-ports.ts); the worker refuses to start once it ends.
  reasoningNotAfter: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
  journal: z.strictObject({ directory: absolute, witness: absolute, keyFile: absolute }),
  gateFile: absolute,
  credentialRoot: absolute,
  forbiddenRoots: z.array(absolute).min(1),
  // Grants issued by trusted provisioning for bound Goal Topics. The poller only looks them up.
  grants: z.array(z.strictObject({
    goalId: id, operation: z.enum(telegramProductionGrantOperations), grant: GrantRefSchema,
  })).max(256),
  pollIntervalMs: z.int().min(250).max(60_000),
}).superRefine((config, issue) => {
  if (config.database.login === g5PilotReserved.appLogin) issue.addIssue({ code: 'custom', message: 'telegram_production_isolation' });
  if (g5PilotReserved.namespaces.includes(config.temporal.namespace)) {
    issue.addIssue({ code: 'custom', message: 'telegram_production_isolation' });
  }
  if (config.temporal.controlBuildId === config.temporal.reasoningBuildId) {
    issue.addIssue({ code: 'custom', message: 'telegram_production_isolation' });
  }
  const keys = config.grants.map(({ goalId, operation }) => canonicalDigest({ goalId, operation }));
  if (new Set(keys).size !== keys.length) issue.addIssue({ code: 'custom', message: 'telegram_production_grants' });
});
export type TelegramProductionConfig = z.infer<typeof TelegramProductionConfigSchema>;

export function telegramProductionRoute(config: TelegramProductionConfig): TelegramIntakeRoute {
  const { environmentId, scope, bot, intake } = config;
  return TelegramIntakeRouteSchema.parse({ ...intake, scope, botId: bot.botId,
    routeId: telegramIntakeRouteId(environmentId, scope, bot.botId, intake.chatId) });
}

// Provisioned grants only: an operation or Goal the config does not name resolves to no grant.
export function provisionedGrant(config: Pick<TelegramProductionConfig, 'scope' | 'grants'>): IngressPolicy['grant'] {
  const grants = new Map(config.grants.map(entry => [canonicalDigest({ goalId: entry.goalId, operation: entry.operation }), entry.grant]));
  return (_context: TenantContext, { operation, resource }: Readonly<PolicyRequest>): Promise<GrantRef | undefined> =>
    Promise.resolve(resource.kind === 'goal' && sameScope(resource.scope, config.scope)
      ? grants.get(canonicalDigest({ goalId: resource.resourceId, operation })) : undefined);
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
    notifyWorkflow: OwnerNoticeReceiver;
  };
  reasoning: ReasoningWorkerDeployment;
};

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
  client: Client;
  pollOperator: { externalId: string; sessionId: string };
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
