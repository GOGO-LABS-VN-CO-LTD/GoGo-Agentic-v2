import { rolePolicyDigest } from '../contracts/policy.ts';
import { sameScope } from '../contracts/scope.ts';
import { configureReasoningWorker } from './reasoning-worker-config.ts';
import type { ClaimedReasoningWorkerDeployment } from './reasoning-worker-config.ts';
import type { KeyCustodyProbe, TelegramReasoningDeployment } from './telegram-production-config.ts';
import { parseTelegramProductionConfig, telegramReasoningReadiness } from './telegram-production-doctor.ts';
import { requireTelegramClaimedBundle, telegramProductionInstallationCodes, telegramProductionLoaderRefusal }
  from './telegram-production-installation.ts';
import type { TelegramReasoningLoad } from './telegram-production-installation.ts';
import { readTelegramReasoningCustody, telegramReasoningCustodyCodes, telegramReasoningDatabaseCode } from './telegram-reasoning-custody.ts';

// I6d slice 5 (tgp1b-i6d-design.md row 5): the Telegram profile's reasoning process is the standalone reasoning worker
// entry (`reasoning-worker.ts`, which binds the real G8 routes, derives credentials and the inventory digest through
// `verifiedBrainConfig` and exports nothing). Its preload installs the same commissioned deployment as the Telegram
// entry's and configures the worker with exactly its `reasoning` member: the complete claimed bundle, the reasoning
// policy for the profile's environment, Product and role policy, and the Temporal namespace and reasoning build ID the
// entry reads from its environment equal to the commissioned ones. Anything else refuses before the entry evaluates, so
// before any pool, Brain check or Temporal poll.
// I6d 5b-1 (tgp1b-i6d5b-shape.md §1–§3): the reasoning preload loads `{ config, reasoning }` through the release's
// reasoning loader only (no Bot API transport, no control worker), then, before any pool: the claimed bundle, the
// commissioned config with its reasoning section, isolation and Temporal binding, and this UID's own custody (worker
// credential, journal key, DSN, Brain client pins, artifact keys). F-03 moved here: the DSN the entry's pool opens is the one read and
// validated from the reasoning custody, and a DSN in the service environment refuses. The worker is configured once,
// with the entry's readiness (worker identity, membership, signed manifest) to run on the opened pool.
export const telegramReasoningInstallationCodes = [...telegramProductionInstallationCodes, 'telegram_reasoning_temporal_binding',
  ...telegramReasoningCustodyCodes] as const;

export async function installTelegramReasoning(load: TelegramReasoningLoad,
  env: Readonly<Record<string, string | undefined>> = process.env,
  options: Readonly<{ keyCustody?: KeyCustodyProbe }> = {}): Promise<ClaimedReasoningWorkerDeployment> {
  let deployment: Awaited<ReturnType<TelegramReasoningLoad>>;
  try { deployment = await load(); } catch (error) {
    throw new Error(telegramProductionLoaderRefusal(error) ?? 'telegram_production_installation_unavailable');
  }
  const reasoning = (deployment as { reasoning?: unknown } | undefined)?.reasoning as TelegramReasoningDeployment['reasoning'] | undefined;
  if (typeof reasoning !== 'object' || reasoning === null) throw new Error('telegram_production_installation_unavailable');
  requireTelegramClaimedBundle(reasoning);
  const config = parseTelegramProductionConfig(deployment.config);
  if (!config.reasoning) throw new Error('telegram_production_config');
  let isolated: boolean;
  try {
    isolated = reasoning.policy.environmentId === config.environmentId && sameScope(reasoning.scope, config.scope)
      && rolePolicyDigest(reasoning.policy.rolePolicy) === rolePolicyDigest(config.rolePolicy);
  } catch { isolated = false; }
  if (!isolated) throw new Error('telegram_production_isolation');
  const { address, namespace, reasoningBuildId } = config.temporal;
  if (env.V2_TEMPORAL_ADDRESS !== address || env.V2_TEMPORAL_NAMESPACE !== namespace || env.V2_REASONING_BUILD_ID !== reasoningBuildId) {
    throw new Error('telegram_reasoning_temporal_binding');
  }
  // I6d slice 5 review F-03, moved by 5b-1: no secret literal in the service environment. The DSN comes from custody.
  if (env.V2_REASONING_APP_DB !== undefined) throw new Error(telegramReasoningDatabaseCode);
  const custody = await readTelegramReasoningCustody(config);
  // Review F-05: the synthesis observation seals under the commissioned observation key, not another purpose's.
  if (reasoning.claimedSteps.observation.keyId !== custody.artifactKeyIds.observation) throw new Error('telegram_production_claimed_bundle');
  // Review F-08 (Q3): the installation owns these fields; whatever else the deployment carries cannot replace them.
  const configured = { ...reasoning, mode: 'telegram-claimed' as const, workerCredential: custody.workerCredential, brain: custody.brain,
    journal: custody.journal, database: Object.freeze({ dsn: custody.dsn }),
    readiness: telegramReasoningReadiness(config, { journal: custody.journal, verifyWorker: reasoning.verifyWorker,
      workerCredential: custody.workerCredential }, options.keyCustody) } satisfies ClaimedReasoningWorkerDeployment;
  configureReasoningWorker(configured);
  return configured;
}
