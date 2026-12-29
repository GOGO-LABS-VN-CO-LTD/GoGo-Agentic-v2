import { installedTelegramReasoningLoad, telegramProductionLoaderRefusal } from './telegram-production-installation.ts';
import { installTelegramReasoning, telegramReasoningInstallationCodes } from './telegram-reasoning-installation.ts';

// I6d slice 5: the release preload of the Telegram profile's reasoning process. Node loads it with `--import` before
// the standalone reasoning worker entry evaluates: `node --import <release>/dist/production/src/entry/telegram-reasoning-preload.js
// <release>/dist/production/src/entry/reasoning-worker.js`. I6d 5b-1: it loads the release's reasoning loader only and
// reads this UID's own custody (telegram-reasoning-custody.ts); its only environment reads are the Temporal address,
// namespace and reasoning build ID the entry itself will use, compared with the commissioned config, and the absence of a
// database DSN (the entry's pool opens from the custody DSN).
const codes = new Set<string>(telegramReasoningInstallationCodes);

try {
  await installTelegramReasoning(await installedTelegramReasoningLoad());
} catch (error) {
  // One public code, then stop before the entry runs: no path, module text or stack.
  const code = error instanceof Error && codes.has(error.message) ? error.message
    : telegramProductionLoaderRefusal(error) ?? 'telegram_production_installation_unavailable';
  process.stdout.write(JSON.stringify({ status: 'blocked', code }) + '\n');
  process.exit(1);
}
