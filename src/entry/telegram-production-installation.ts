import { X509Certificate } from 'node:crypto';
import { lstat } from 'node:fs/promises';
import { pinnedCa } from '../brain/broker-ipc-wire.ts';
import { canonicalDigest } from '../contracts/digests.ts';
import { id } from '../contracts/scope.ts';
import { checkClaimedStepDeployment } from '../reasoning/claimed-step.ts';
import { TelegramIntakeReadersSchema } from '../planning/telegram-intake-evidence.ts';
import { configureTelegramProduction, TelegramProductionConfigSchema } from './telegram-production-config.ts';
import type { TelegramProductionDeployment, TelegramReasoningDeployment } from './telegram-production-config.ts';

// TGP-P1b (#574): the installation step of the production Telegram profile. The release preload loads the
// operator-installed module beside this file (as goal-deployment does for the Goal CLI) and configures the entry
// once (I6d 5b-1: the control entry; the reasoning process installs through telegram-reasoning-installation.ts). A module someone else can write, or one that returns no deployment, keeps the entry unconfigured.
export const telegramProductionInstallationCodes = ['telegram_production_installation_untrusted',
  'telegram_production_installation_unavailable', 'telegram_production_claimed_bundle', 'telegram_production_config_required',
  'telegram_production_config', 'telegram_production_isolation'] as const;

export type TelegramProductionLoad = () => TelegramProductionDeployment | Promise<TelegramProductionDeployment>;

function deploymentShape(value: unknown): value is TelegramProductionDeployment {
  if (typeof value !== 'object' || value === null || !('config' in value)) return false;
  const { https, control } = value as Partial<Record<keyof TelegramProductionDeployment, unknown>>;
  if (typeof https !== 'function' || typeof control !== 'object' || control === null) return false;
  // TGP-P1b: the intake key and the commissioned intake readers come with the deployment; none is a default.
  // I6d 5c-2: and the control ports' release, which the entry calls on every exit.
  const { intakeKeyId, intakeReaders, close } = control as Partial<Record<keyof TelegramProductionDeployment['control'], unknown>>;
  return id.safeParse(intakeKeyId).success && TelegramIntakeReadersSchema.safeParse(intakeReaders).success && typeof close === 'function';
}

// I6d slice 1 (tgp1b-i6d-design.md): ingress of this profile always starts Goals on the claimed path, so the reasoning
// deployment carries the complete claimed planning bundle (`claimedPlanning`) and its sibling step bundle
// (`claimedSteps`), every member present. An absent bundle is a refusal here, not "off": a create admitted without it
// parks for good at `claimed_planning_disabled`. Checked before the entry runs, so before any poll or provider call.
export function requireTelegramClaimedBundle(reasoning: unknown) {
  const { claimedPlanning, claimedSteps } = (reasoning ?? {}) as Partial<Record<'claimedPlanning' | 'claimedSteps', unknown>>;
  const planning = claimedPlanning as Partial<Record<'binding' | 'open', unknown>> | undefined;
  if (typeof planning?.binding !== 'function' || typeof planning.open !== 'function' || claimedSteps === undefined) {
    throw new Error('telegram_production_claimed_bundle');
  }
  try {
    checkClaimedStepDeployment(claimedSteps as Parameters<typeof checkClaimedStepDeployment>[0], claimedPlanning);
    // I6d slice 1 F-01: the attester client pins exactly one CA by fingerprint when it connects; prove it here, before
    // any poll: a CA certificate (CA:TRUE) whose SHA-256 fingerprint is the commissioned one, inside its validity window.
    const pin = (claimedSteps as { attester?: Partial<Record<'ca' | 'caFingerprint', unknown>> }).attester;
    if (!Buffer.isBuffer(pin?.ca) || typeof pin.caFingerprint !== 'string') throw new Error('attester_ca');
    const authority = new X509Certificate(pinnedCa({ ca: pin.ca, caFingerprint: pin.caFingerprint }));
    const now = Date.now();
    if (!(Date.parse(authority.validFrom) <= now && now < Date.parse(authority.validTo))) throw new Error('attester_ca');
  } catch { throw new Error('telegram_production_claimed_bundle'); }
}

// I6d 5c-1: a deployment whose config parses is a control release only with its commission, and it carries exactly the
// commissioned intake key ID and reader roster (no default, no substitute). A config that does not parse is refused by the
// entry's own parse before any custody read, as before.
function requireControlCommission(deployment: TelegramProductionDeployment) {
  const config = TelegramProductionConfigSchema.safeParse(deployment.config);
  if (!config.success) return;
  const commission = config.data.control;
  if (!commission) throw new Error('telegram_production_config');
  const { intakeKeyId, intakeReaders } = deployment.control;
  if (intakeKeyId !== commission.intakeKey.keyId || canonicalDigest(intakeReaders) !== canonicalDigest(commission.intakeReaders)) {
    throw new Error('telegram_production_installation_unavailable');
  }
}

// F-04: the managed loader's own refusals are public codes (no path or text); anything else stays unavailable.
const loaderCodes = new Set<string>(['telegram_production_config_required', 'telegram_production_installation_untrusted',
  'telegram_production_config', 'telegram_production_isolation', 'telegram_production_claimed_bundle', 'telegram_production_claimed_ipc']);
export const telegramProductionLoaderRefusal = (error: unknown) => error instanceof Error
  && (loaderCodes.has(error.message) || /^telegram_production_port_required:[a-zA-Z]+$/u.test(error.message)) ? error.message : undefined;

export async function installTelegramProduction(load: TelegramProductionLoad) {
  let deployment: unknown;
  try { deployment = await load(); } catch (error) {
    throw new Error(telegramProductionLoaderRefusal(error) ?? 'telegram_production_installation_unavailable');
  }
  if (!deploymentShape(deployment)) throw new Error('telegram_production_installation_unavailable');
  requireControlCommission(deployment);
  // I6d 5b-1: the claimed bundle belongs to the reasoning process, which requires it at its own installation.
  configureTelegramProduction(deployment);
}

// The installed module belongs to root or this service's UID and nobody else can write it.
async function installedModule(): Promise<Record<string, unknown>> {
  const moduleUrl = new URL(import.meta.filename.endsWith('.ts') ? './telegram-production-deployment.mts'
    : './telegram-production-deployment.mjs', import.meta.url);
  const file = await lstat(moduleUrl).catch(() => undefined);
  if (!file?.isFile() || (file.mode & 0o022) !== 0 || (file.uid !== 0 && file.uid !== process.getuid?.())) {
    throw new Error('telegram_production_installation_untrusted');
  }
  return await import('./telegram-production-deployment.mjs');
}

// The control process's loader: the module's default export.
export async function installedTelegramProductionLoad(): Promise<TelegramProductionLoad> {
  const { default: load } = await installedModule();
  if (typeof load !== 'function') throw new Error('telegram_production_installation_unavailable');
  return load as TelegramProductionLoad;
}

// I6d 5b-1: the reasoning process's loader, the module's `reasoning` export. It yields `{ config, reasoning }` only.
export type TelegramReasoningLoad = () => TelegramReasoningDeployment | Promise<TelegramReasoningDeployment>;
export async function installedTelegramReasoningLoad(): Promise<TelegramReasoningLoad> {
  const { reasoning: load } = await installedModule();
  if (typeof load !== 'function') throw new Error('telegram_production_installation_unavailable');
  return load as TelegramReasoningLoad;
}
