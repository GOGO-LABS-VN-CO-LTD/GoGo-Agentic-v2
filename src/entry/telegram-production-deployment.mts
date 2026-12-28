import { deny } from '../contracts/scope.ts';
import type { TelegramProductionDeployment } from './telegram-production-config.ts';

// The managed release supplies its own installation module: worker identities, planning and provider ports.
// I6d slice 1: whatever module is installed here, the installation refuses it without the complete claimed planning
// and step bundles, and the doctor (run before any poll or worker) refuses unless the installed planning manifest is
// the Owner-reviewed artifact pinned in the config and the worker cannot read the GitHub App or issuer key. The ports
// themselves arrive with slices 2-5; until then this default stays closed.
export default function load(): TelegramProductionDeployment | Promise<TelegramProductionDeployment> {
  return deny('telegram_production_installation_unavailable');
}
