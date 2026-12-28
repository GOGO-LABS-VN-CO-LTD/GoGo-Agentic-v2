import { installedTelegramProductionLoad, installTelegramProduction, telegramProductionInstallationCodes,
  telegramProductionLoaderRefusal } from './telegram-production-installation.ts';

// TGP-P1b (#574): the release preload of the production Telegram profile. Node loads it with `--import` before
// `telegram-production` evaluates: `node --import <release>/dist/production/src/entry/telegram-production-preload.js
// <release>/dist/production/src/entry/telegram-production.js serve`. It reads no environment value and no secret.
const codes = new Set<string>(telegramProductionInstallationCodes);

try {
  await installTelegramProduction(await installedTelegramProductionLoad());
} catch (error) {
  // One public code, then stop before the entry runs: no path, module text or stack.
  const code = error instanceof Error && codes.has(error.message) ? error.message
    : telegramProductionLoaderRefusal(error) ?? 'telegram_production_installation_unavailable';
  process.stdout.write(JSON.stringify({ status: 'blocked', code }) + '\n');
  process.exit(1);
}
