import type { TelegramAddress } from '../contracts/identity.ts';
import type { GoalPath } from '../contracts/scope.ts';
import type { CommandAuthority, GoalArtifactIntake } from '../persistence/commands.ts';
import type { IngressPolicy } from '../persistence/ingress-policy.ts';
import type { ConnectionPool, DenialAuthority, DeploymentPolicy } from '../persistence/postgres.ts';
import type { TelegramBotTransport } from '../telegram/get-updates.ts';

// A trusted host module supplies one preprovisioned synthetic binding and its Bot API transport.
export type TelegramOnceConfig = {
  // One connection holds the advisory lock while another runs tenant transactions.
  pool: ConnectionPool;
  journal: DenialAuthority;
  deployment: DeploymentPolicy;
  binding: { address: TelegramAddress; botUsername: string; reviewRef: string; path: GoalPath; sessionId: string };
  authority: CommandAuthority;
  grant: IngressPolicy['grant'];
  intake: GoalArtifactIntake;
  transport: TelegramBotTransport;
};

let config: TelegramOnceConfig | undefined;
let consumed = false;

export function configureTelegramOnce(binding: TelegramOnceConfig) {
  if (config || consumed) throw new Error('telegram_once_already_configured');
  config = binding;
}

export function takeTelegramOnceConfig() {
  if (!config) throw new Error('telegram_once_config_required');
  const binding = config;
  config = undefined;
  consumed = true;
  return binding;
}
