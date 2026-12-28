import { telegramAttesterAdapter, telegramCriticDispatchAdapter, telegramPlannerDispatchAdapter, telegramReceiptsAdapter }
  from './telegram-production-claimed-ports.ts';
import { loadManagedTelegramProduction } from './telegram-production-managed.ts';
import type { TelegramProductionAdapters } from './telegram-production-managed.ts';
import type { TelegramProductionDeployment } from './telegram-production-config.ts';

// I6d slice 1 F-04: the managed release module. It loads the commissioned config installed beside it
// (`telegram-production.config.json`, root- or service-owned, not group/other-writable) and composes the deployment
// from the commissioned adapters, then validates it. The adapters are the concrete ports of slices 2-5 and none is
// registered yet, so this release refuses with `telegram_production_port_required:<port>` before any poll or spend.
// Whatever it returns, the installation and the doctor still apply their own checks.
// I6d slice 2: the provider adapter and receipt verifier clients; slice 3: the launcher supervisor client (criticDispatch),
// each from its own `claimedIpc` pin; slice 4: the critique attester's pin (attester).
export const telegramProductionAdapters: TelegramProductionAdapters = Object.freeze({
  plannerDispatch: telegramPlannerDispatchAdapter, receipts: telegramReceiptsAdapter, criticDispatch: telegramCriticDispatchAdapter,
  attester: telegramAttesterAdapter });

export default function load(): Promise<TelegramProductionDeployment> {
  return loadManagedTelegramProduction({ configFile: new URL('./telegram-production.config.json', import.meta.url),
    adapters: telegramProductionAdapters });
}
