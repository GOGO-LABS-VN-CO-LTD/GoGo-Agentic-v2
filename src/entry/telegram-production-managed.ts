import { constants } from 'node:fs';
import { open } from 'node:fs/promises';
import type { TelegramProductionConfig, TelegramProductionDeployment } from './telegram-production-config.ts';
import { parseTelegramProductionConfig } from './telegram-production-doctor.ts';
import { requireTelegramClaimedBundle } from './telegram-production-installation.ts';

// I6d slice 1 F-04 (tgp1b-i6d-design.md): the managed loader of the production Telegram profile. It reads the
// commissioned config file installed beside the release module, composes the deployment from the commissioned port
// adapters and validates it before the entry runs. Each adapter is one slice's concrete port (2-5); none ships as a
// stub, so a release without one refuses with the port it lacks, before any poll, worker or provider call.
export const telegramProductionManagedPorts = ['https', 'control', 'reasoning', 'brain'] as const;
export type TelegramProductionManagedPort = (typeof telegramProductionManagedPorts)[number];

type Adapter<T> = (config: TelegramProductionConfig) => T | Promise<T>;
export type TelegramProductionAdapters = Readonly<{
  https?: Adapter<TelegramProductionDeployment['https']>;
  control?: Adapter<TelegramProductionDeployment['control']>;
  reasoning?: Adapter<TelegramProductionDeployment['reasoning']>;
  brain?: Adapter<NonNullable<TelegramProductionDeployment['brain']>>;
}>;

export const telegramProductionManagedCodes = ['telegram_production_config_required', 'telegram_production_installation_untrusted',
  'telegram_production_config', 'telegram_production_isolation'] as const;
const configLimit = 1 << 20;

// The config file: a regular file (never followed through a link) owned by root or this service's UID, which nobody
// else can write, at most 1 MiB. `uid` is injectable for tests only.
export async function readManagedTelegramConfig(file: URL | string, uid: number | undefined = process.getuid?.()) {
  const handle = await open(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK).catch((error: unknown) => {
    throw new Error((error as NodeJS.ErrnoException).code === 'ENOENT' ? 'telegram_production_config_required'
      : 'telegram_production_installation_untrusted');
  });
  try {
    const info = await handle.stat();
    if (!info.isFile() || (info.mode & 0o022) !== 0 || (info.uid !== 0 && info.uid !== uid) || info.size > configLimit) {
      throw new Error('telegram_production_installation_untrusted');
    }
    // Reserve one extra byte to detect growth past the limit, including after a short read.
    const bytes = Buffer.allocUnsafe(configLimit + 1);
    let length = 0;
    while (length <= configLimit) {
      const { bytesRead } = await handle.read(bytes, length, bytes.length - length, length);
      if (bytesRead === 0) break;
      length += bytesRead;
    }
    if (length > configLimit) throw new Error('telegram_production_installation_untrusted');
    const text = bytes.toString('utf8', 0, length);
    let input: unknown;
    try { input = JSON.parse(text); } catch { throw new Error('telegram_production_config'); }
    return parseTelegramProductionConfig(input);
  } finally { await handle.close(); }
}

export async function loadManagedTelegramProduction(input: Readonly<{ configFile: URL | string; adapters: TelegramProductionAdapters;
  uid?: number | undefined }>): Promise<TelegramProductionDeployment> {
  const config = await readManagedTelegramConfig(input.configFile, 'uid' in input ? input.uid : process.getuid?.());
  const missing = telegramProductionManagedPorts.find(name => typeof input.adapters[name] !== 'function');
  if (missing) throw new Error(`telegram_production_port_required:${missing}`);
  const { https, control, reasoning, brain } = input.adapters as Required<TelegramProductionAdapters>;
  const deployment: TelegramProductionDeployment = { config, https: await https(config), control: await control(config),
    reasoning: await reasoning(config), brain: await brain(config) };
  // The validation path: the complete claimed bundle (F-01 attester CA included). The installation and the doctor
  // repeat their own checks on what this returns.
  requireTelegramClaimedBundle(deployment.reasoning);
  return deployment;
}
