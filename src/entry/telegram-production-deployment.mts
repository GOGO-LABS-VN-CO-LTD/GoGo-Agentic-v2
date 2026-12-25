import { deny } from '../contracts/scope.ts';
import type { TelegramProductionDeployment } from './telegram-production-config.ts';

// The managed release supplies its own installation module: worker identities, planning and provider ports.
export default function load(): TelegramProductionDeployment | Promise<TelegramProductionDeployment> {
  return deny('telegram_production_installation_unavailable');
}
