import { pilotMain } from '../../tools/g5-pilot.ts';

const [pin, ...args] = process.argv.slice(2);
if (!pin) throw new Error('fixture_inventory_pin_required');
await pilotMain(args, pin);
