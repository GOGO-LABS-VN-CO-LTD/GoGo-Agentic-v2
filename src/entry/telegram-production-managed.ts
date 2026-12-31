import { constants } from 'node:fs';
import { open } from 'node:fs/promises';
import type { ClaimedPlanPorts } from '../persistence/telegram-planning-authority.ts';
import type { ClaimedDispatch, ClaimedReceiptVerification } from '../persistence/telegram-planning-trusted.ts';
import type { ClaimedStepDeployment } from '../reasoning/claimed-step.ts';
import type { TelegramProductionConfig, TelegramProductionDeployment, TelegramReasoningDeployment, TelegramReasoningFactoryOutput }
  from './telegram-production-config.ts';
import { custodyOwner } from './custody-owner.ts';
import { parseTelegramProductionConfig } from './telegram-production-doctor.ts';
import { requireTelegramClaimedBundle } from './telegram-production-installation.ts';

// I6d slice 1 F-04 (tgp1b-i6d-design.md): the managed loaders of the production Telegram profile. Each reads the
// commissioned config file installed beside the release module, composes its process's deployment from the commissioned
// port adapters and validates it before the entry runs. No adapter ships as a stub, so a release without one refuses with
// the port it lacks, before any custody read, poll, worker or provider call.
// I6d 5b-1 (tgp1b-i6d5b-shape.md §1): one config, two typed loaders. The control process needs only its Bot API transport
// and control worker; the reasoning process needs the claimed planning bundle and the reasoning deployment. Neither
// loader requires, builds or reads the other process's adapters. Each list is checked whole before any adapter runs.
export const telegramControlManagedPorts = ['https', 'control'] as const;
export const telegramReasoningManagedPorts = ['plannerDispatch', 'receipts', 'criticDispatch', 'attester', 'claimedPlanning',
  'observation', 'reasoning'] as const;
export type TelegramProductionManagedPort = (typeof telegramControlManagedPorts)[number] | (typeof telegramReasoningManagedPorts)[number];

type Adapter<T> = (config: TelegramProductionConfig) => T | Promise<T>;
export type TelegramControlAdapters = Readonly<{
  https?: Adapter<TelegramProductionDeployment['https']>;
  control?: Adapter<TelegramProductionDeployment['control']>;
}>;
export type TelegramReasoningAdapters = Readonly<{
  reasoning?: Adapter<TelegramReasoningFactoryOutput>;
  claimedPlanning?: Adapter<ClaimedPlanPorts>;
  observation?: Adapter<ClaimedStepDeployment['observation']>;
  receipts?: Adapter<ClaimedReceiptVerification>;
  plannerDispatch?: Adapter<ClaimedDispatch>;
  criticDispatch?: Adapter<ClaimedDispatch>;
  attester?: Adapter<ClaimedStepDeployment['attester']>;
}>;

export const telegramProductionManagedCodes = ['telegram_production_config_required', 'telegram_production_installation_untrusted',
  'telegram_production_config', 'telegram_production_isolation'] as const;
const configLimit = 1 << 20;

// The config file: a regular file (never followed through a link), at most 1 MiB, which nobody but its owner can write.
// I6d 5b-1 review F-04 (shape §2): the one public config both service UIDs read belongs to root. A file owned by either
// service could be rewritten by that service, the commission and pins it must verify included.
export async function readManagedTelegramConfig(file: URL | string) {
  const owner = custodyOwner.publicConfig();
  const handle = await open(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK).catch((error: unknown) => {
    throw new Error((error as NodeJS.ErrnoException).code === 'ENOENT' ? 'telegram_production_config_required'
      : 'telegram_production_installation_untrusted');
  });
  try {
    const info = await handle.stat();
    if (!info.isFile() || (info.mode & 0o022) !== 0 || info.uid !== owner || info.size > configLimit) {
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

function requirePorts<T extends object>(adapters: T, names: readonly (keyof T & string)[]) {
  const missing = names.find(name => typeof adapters[name] !== 'function');
  if (missing) throw new Error(`telegram_production_port_required:${missing}`);
  return adapters as Required<T>;
}

type LoadInput<T> = Readonly<{ configFile: URL | string; adapters: T }>;

export async function loadManagedTelegramControl(input: LoadInput<TelegramControlAdapters>): Promise<TelegramProductionDeployment> {
  const config = await readManagedTelegramConfig(input.configFile);
  // I6d 5c-1: the control process runs only from its commission (checked whole by the config schema), before any port.
  if (!config.control) throw new Error('telegram_production_config');
  const ports = requirePorts(input.adapters, telegramControlManagedPorts);
  return { config, https: await ports.https(config), control: await ports.control(config) };
}

export async function loadManagedTelegramReasoning(input: LoadInput<TelegramReasoningAdapters>): Promise<TelegramReasoningDeployment> {
  const config = await readManagedTelegramConfig(input.configFile);
  // The reasoning process runs only from its commission.
  if (!config.reasoning) throw new Error('telegram_production_config');
  const ports = requirePorts(input.adapters, telegramReasoningManagedPorts);
  const claimedSteps: ClaimedStepDeployment = { observation: await ports.observation(config), receipts: await ports.receipts(config),
    plannerDispatch: await ports.plannerDispatch(config), criticDispatch: await ports.criticDispatch(config),
    attester: await ports.attester(config) };
  const deployment: TelegramReasoningDeployment = { config,
    reasoning: { ...await ports.reasoning(config), claimedPlanning: await ports.claimedPlanning(config), claimedSteps } };
  // The validation path: the complete claimed bundle (F-01 attester CA included). The installation repeats it.
  requireTelegramClaimedBundle(deployment.reasoning);
  return deployment;
}
