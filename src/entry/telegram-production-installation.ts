import { lstat } from 'node:fs/promises';
import { id } from '../contracts/scope.ts';
import { TelegramIntakeReadersSchema } from '../planning/telegram-intake-evidence.ts';
import { configureTelegramProduction } from './telegram-production-config.ts';
import type { TelegramProductionDeployment } from './telegram-production-config.ts';

// TGP-P1b (#574): the installation step of the production Telegram profile. The release preload loads the
// operator-installed module beside this file (as goal-deployment does for the Goal CLI) and configures the entry
// once. A module someone else can write, or one that returns no deployment, keeps the entry unconfigured.
export const telegramProductionInstallationCodes = ['telegram_production_installation_untrusted',
  'telegram_production_installation_unavailable'] as const;

export type TelegramProductionLoad = () => TelegramProductionDeployment | Promise<TelegramProductionDeployment>;

function deploymentShape(value: unknown): value is TelegramProductionDeployment {
  if (typeof value !== 'object' || value === null || !('config' in value)) return false;
  const { https, control, reasoning } = value as Partial<Record<keyof TelegramProductionDeployment, unknown>>;
  if (typeof https !== 'function' || typeof control !== 'object' || control === null
    || typeof reasoning !== 'object' || reasoning === null) return false;
  // TGP-P1b: the intake key and the commissioned intake readers come with the deployment; none is a default.
  const { intakeKeyId, intakeReaders } = control as Partial<Record<keyof TelegramProductionDeployment['control'], unknown>>;
  return id.safeParse(intakeKeyId).success && TelegramIntakeReadersSchema.safeParse(intakeReaders).success;
}

export async function installTelegramProduction(load: TelegramProductionLoad) {
  let deployment: unknown;
  try { deployment = await load(); } catch { throw new Error('telegram_production_installation_unavailable'); }
  if (!deploymentShape(deployment)) throw new Error('telegram_production_installation_unavailable');
  configureTelegramProduction(deployment);
}

// The installed module belongs to root or this service's UID and nobody else can write it.
export async function installedTelegramProductionLoad(): Promise<TelegramProductionLoad> {
  const moduleUrl = new URL(import.meta.filename.endsWith('.ts') ? './telegram-production-deployment.mts'
    : './telegram-production-deployment.mjs', import.meta.url);
  const file = await lstat(moduleUrl).catch(() => undefined);
  if (!file?.isFile() || (file.mode & 0o022) !== 0 || (file.uid !== 0 && file.uid !== process.getuid?.())) {
    throw new Error('telegram_production_installation_untrusted');
  }
  const { default: load } = await import('./telegram-production-deployment.mjs') as { default: unknown };
  if (typeof load !== 'function') throw new Error('telegram_production_installation_unavailable');
  return load as TelegramProductionLoad;
}
