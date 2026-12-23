import { z } from 'zod';
import { TelegramAddressSchema } from '../contracts/identity.ts';
import type { TelegramAddress } from '../contracts/identity.ts';
import type { GoalPath, Product } from '../contracts/scope.ts';
import type { AuthenticatedIdentity } from '../persistence/principal-broker.ts';
import type { CommandAuthority, GoalArtifactIntake } from '../persistence/commands.ts';
import type { IngressPolicy } from '../persistence/ingress-policy.ts';
import type { ConnectionPool, DenialAuthority, DeploymentPolicy } from '../persistence/postgres.ts';
import type { TelegramIntakeRoute } from '../persistence/telegram-intake.ts';
import type { TelegramBotTransport } from '../telegram/get-updates.ts';

export const ManagedTelegramBotSchema = z.strictObject({
  botId: TelegramAddressSchema.shape.botId,
  username: z.string().regex(/^[A-Za-z0-9_]{1,32}$/),
  tokenRef: z.string().regex(/^\/[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)*$/).max(1011),
});
export type ManagedTelegramBot = Readonly<z.infer<typeof ManagedTelegramBotSchema>>;

export type TelegramHostGate = { gate(): Promise<void>; verifyBot(): Promise<void> };

// Trusted deployment configuration binds one receiving bot to its Bot API transport.
export type TelegramOnceConfig = {
  // One connection holds the advisory lock while another runs tenant transactions.
  pool: ConnectionPool;
  journal: DenialAuthority;
  deployment: DeploymentPolicy & { telegramProduct: Product };
  bot: ManagedTelegramBot;
  senderSessionId: string;
  pollOperator: Pick<AuthenticatedIdentity, 'externalId' | 'sessionId'>;
  resetOwner?: TelegramAddress;
  host?: TelegramHostGate & (
    | { binding: { address: TelegramAddress; path: GoalPath; bindingId: string; reviewRef: string }; intakeRoute?: never }
    // A commissioned intake route polls before any Goal binding exists (#269).
    | { intakeRoute: TelegramIntakeRoute; binding?: never }
  );
  authority: CommandAuthority;
  grant: IngressPolicy['grant'];
  intake: GoalArtifactIntake;
  transportForBot(bot: ManagedTelegramBot): TelegramBotTransport;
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
