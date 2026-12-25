import { z } from 'zod';
import type { TelegramAddress, TenantContext } from '../contracts/identity.ts';
import type { GoalPath, Product } from '../contracts/scope.ts';
import type { AuthenticatedIdentity } from '../persistence/principal-broker.ts';
import type { CommandAuthority, GoalArtifactIntake } from '../persistence/commands.ts';
import type { IngressPolicy } from '../persistence/ingress-policy.ts';
import type { ConnectionPool, DenialAuthority, DeploymentPolicy, Sql } from '../persistence/postgres.ts';
import type { TelegramIntakeRoute } from '../persistence/telegram-intake.ts';
import type { TelegramPoll, TelegramPollUpdate, TelegramUpdateDisposition } from '../persistence/telegram-poll.ts';
import { telegramPublicBot } from '../planning/telegram-help.ts';
import type { TelegramRoleCatalog } from '../planning/telegram-help.ts';
import type { TelegramBotTransport } from '../telegram/get-updates.ts';

export const ManagedTelegramBotSchema = telegramPublicBot.extend({
  tokenRef: z.string().regex(/^\/[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)*$/).max(1011),
});
export type ManagedTelegramBot = Readonly<z.infer<typeof ManagedTelegramBotSchema>>;

export type TelegramHostGate = { gate(): Promise<void>; verifyBot(): Promise<void> };

// TGP-P1 (#574): the production lane serves Topics already bound to an intake Goal in the same poll as
// intake. The intake loop asks it first for every update it has not recorded yet.
export type TelegramBoundDisposition = { updateId: number; disposition: Exclude<TelegramUpdateDisposition, 'command'>;
  eventId: null; reply?: { code: string; text: string } };
export type TelegramIntakeFence = <T>(work: (sql: Sql) => Promise<T>) => Promise<T>;
export type TelegramBoundLane = {
  dispatch(input: { lane: TelegramPoll; envelope: unknown; update: TelegramPollUpdate; fence: TelegramIntakeFence }): Promise<TelegramBoundDisposition | undefined>;
};

// Trusted deployment configuration binds one receiving bot to its Bot API transport.
export type TelegramOnceConfig = {
  // One connection holds the advisory lock while another runs tenant transactions.
  pool: ConnectionPool;
  journal: DenialAuthority;
  deployment: DeploymentPolicy & { telegramProduct: Product };
  bot: ManagedTelegramBot;
  roleCatalog?: TelegramRoleCatalog;
  // Path to the existing publication ledger for this deployment. Opened read-only.
  publicationLedgerPath?: string;
  senderSessionId: string;
  pollOperator: Pick<AuthenticatedIdentity, 'externalId' | 'sessionId'>;
  resetOwner?: TelegramAddress;
  // The bound Owner whose committed notifications are sent. Host mode uses host.binding.address.
  reportOwner?: TelegramAddress;
  host?: TelegramHostGate & (
    | {
      binding: { address: TelegramAddress; path: GoalPath; bindingId: string; reviewRef: string };
      // #246 B1b: opt-in, default off. Present, the bound Owner's decision buttons are recorded and decided like
      // any commissioned deployment's, and wake() tells the Goal driver to re-read authority. Absent, every callback
      // is still rejected before dispatch.
      callbacks?: { wake(path: GoalPath): Promise<unknown> };
      intakeRoute?: never; bound?: never;
    }
    // A commissioned intake route polls before any Goal binding exists (#269). It never decides a callback.
    | { intakeRoute: TelegramIntakeRoute; binding?: never; callbacks?: never; bound?: TelegramBoundLane }
  );
  authority: CommandAuthority;
  grant: IngressPolicy['grant'];
  intake: GoalArtifactIntake;
  transportForBot(bot: ManagedTelegramBot): TelegramBotTransport;
  // #376 A2: starts or resumes the Goal workflow after an intake create commits (GoalIngress.wake). Without
  // it the Goal stays flush-eligible for a host that holds a Temporal client.
  wake?(context: TenantContext, path: GoalPath): Promise<'sent' | 'pending' | 'closed' | 'current'>;
};

let config: TelegramOnceConfig | undefined;
let consumed = false;

export function configureTelegramOnce(configuration: TelegramOnceConfig) {
  if (config || consumed) throw new Error('telegram_once_already_configured');
  config = configuration;
}

export function takeTelegramOnceConfig() {
  if (!config) throw new Error('telegram_once_config_required');
  const binding = config;
  config = undefined;
  consumed = true;
  return binding;
}
