import { telegramAttesterAdapter, telegramCriticDispatchAdapter, telegramPlannerDispatchAdapter, telegramReceiptsAdapter }
  from './telegram-production-claimed-ports.ts';
import { telegramBotApiHttps } from '../telegram/bot-api-https.ts';
import { loadManagedTelegramControl, loadManagedTelegramReasoning } from './telegram-production-managed.ts';
import { telegramClaimedPlanningFactory, telegramObservationFactory, telegramReasoningFactory } from './telegram-reasoning-factories.ts';
import type { TelegramControlAdapters, TelegramReasoningAdapters } from './telegram-production-managed.ts';
import type { TelegramProductionDeployment, TelegramReasoningDeployment } from './telegram-production-config.ts';

// I6d slice 1 F-04: the managed release module. It loads the commissioned config installed beside it
// (`telegram-production.config.json`, root-owned, not group/other-writable; review F-04) and composes each process's
// deployment from the commissioned adapters, then validates it. A port no slice has registered refuses with
// `telegram_production_port_required:<port>` before any custody read, poll or spend. Whatever it returns, the
// installation and the doctor still apply their own checks.
// I6d slice 2: the provider adapter and receipt verifier clients; slice 3: the launcher supervisor client (criticDispatch),
// each from its own `claimedIpc` pin; slice 4: the critique attester's pin (attester).
// I6d 5b-1 (tgp1b-i6d5b-shape.md §1): one loader per process. The default export is the control process's (`https`,
// `control`); `reasoning` is the reasoning process's. I6d 5b-2B (review F-01): the reasoning `claimedPlanning`,
// `observation` and `reasoning` factories are registered, so the reasoning process composes completely. The control
// factories are not registered yet (the control deliverable), so the control process refuses by the first port it lacks.
// I6d 5c-1: the Bot API HTTPS port (`https`, a pure factory) is registered; the control factory is 5c-2, so a commissioned
// control release refuses with `telegram_production_port_required:control`.
export const telegramControlAdapters: TelegramControlAdapters = Object.freeze({ https: () => telegramBotApiHttps() });
export const telegramReasoningAdapters: TelegramReasoningAdapters = Object.freeze({
  plannerDispatch: telegramPlannerDispatchAdapter, receipts: telegramReceiptsAdapter, criticDispatch: telegramCriticDispatchAdapter,
  attester: telegramAttesterAdapter, claimedPlanning: telegramClaimedPlanningFactory, observation: telegramObservationFactory,
  reasoning: telegramReasoningFactory });

const configFile = () => new URL('./telegram-production.config.json', import.meta.url);

export default function load(): Promise<TelegramProductionDeployment> {
  return loadManagedTelegramControl({ configFile: configFile(), adapters: telegramControlAdapters });
}

export function reasoning(): Promise<TelegramReasoningDeployment> {
  return loadManagedTelegramReasoning({ configFile: configFile(), adapters: telegramReasoningAdapters });
}
