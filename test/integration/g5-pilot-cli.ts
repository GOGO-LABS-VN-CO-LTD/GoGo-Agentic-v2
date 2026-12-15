import { pilotMain } from '../../tools/g5-pilot.ts';

// Production still resolves the root-owned pin at its fixed path.
const [pin, ...args] = process.argv.slice(2);
if (!pin) throw new Error('fixture_inventory_pin_required');
const crash = args[0] === '--crash-after-telegram-commit';
await pilotMain(crash ? args.slice(1) : args, pin, crash ? () => {
  process.kill(process.pid, 'SIGKILL');
  return Promise.resolve();
} : undefined);
