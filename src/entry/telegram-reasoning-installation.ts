import { rolePolicyDigest } from '../contracts/policy.ts';
import { sameScope } from '../contracts/scope.ts';
import { configureReasoningWorker } from './reasoning-worker-config.ts';
import type { ReasoningWorkerDeployment } from './reasoning-worker-config.ts';
import { parseTelegramProductionConfig } from './telegram-production-doctor.ts';
import { requireTelegramClaimedBundle, telegramProductionInstallationCodes, telegramProductionLoaderRefusal }
  from './telegram-production-installation.ts';
import type { TelegramProductionLoad } from './telegram-production-installation.ts';

// I6d slice 5 (tgp1b-i6d-design.md row 5): the Telegram profile's reasoning process is the standalone reasoning worker
// entry (`reasoning-worker.ts`, which binds the real G8 routes, derives credentials and the inventory digest through
// `verifiedBrainConfig` and exports nothing). Its preload installs the same commissioned deployment as the Telegram
// entry's and configures the worker with exactly its `reasoning` member: the complete claimed bundle, the reasoning
// policy for the profile's environment, Product and role policy, and the Temporal namespace and reasoning build ID the
// entry reads from its environment equal to the commissioned ones. Anything else refuses before the entry evaluates, so
// before any pool, Brain check or Temporal poll.
export const telegramReasoningInstallationCodes = [...telegramProductionInstallationCodes, 'telegram_reasoning_temporal_binding',
  'telegram_reasoning_database_binding'] as const;

// The same rule as the Telegram host's own DSN check (openTelegramProductionHost).
function commissionedDatabase(dsn: string | undefined, database: Readonly<{ login: string; name: string }>) {
  if (dsn === undefined) return false;
  let url: URL;
  try { url = new URL(dsn.trim()); } catch { return false; }
  return ['postgres:', 'postgresql:'].includes(url.protocol) && url.username === database.login && url.password !== ''
    && ['127.0.0.1', '[::1]', 'localhost'].includes(url.hostname) && url.search === '' && url.hash === ''
    && url.pathname === '/' + database.name;
}

export async function installTelegramReasoning(load: TelegramProductionLoad,
  env: Readonly<Record<string, string | undefined>> = process.env): Promise<ReasoningWorkerDeployment> {
  let deployment: Awaited<ReturnType<TelegramProductionLoad>>;
  try { deployment = await load(); } catch (error) {
    throw new Error(telegramProductionLoaderRefusal(error) ?? 'telegram_production_installation_unavailable');
  }
  const reasoning = (deployment as { reasoning?: unknown } | undefined)?.reasoning as ReasoningWorkerDeployment | undefined;
  if (typeof reasoning !== 'object' || reasoning === null) throw new Error('telegram_production_installation_unavailable');
  requireTelegramClaimedBundle(reasoning);
  const config = parseTelegramProductionConfig(deployment.config);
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
  // I6d slice 5 review F-03: the entry opens its pool from V2_REASONING_APP_DB. Before the split the reasoning poller used
  // the Telegram host's validated pool, so the same commissioned binding holds here: the commissioned login and database
  // on loopback, with a password, nothing else. A stale service environment naming another login refuses before any pool.
  if (!commissionedDatabase(env.V2_REASONING_APP_DB, config.database)) throw new Error('telegram_reasoning_database_binding');
  configureReasoningWorker(reasoning);
  return reasoning;
}
