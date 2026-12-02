import { pilotMain } from '../../tools/g5-pilot.ts';

// Production still resolves the root-owned pin at its fixed path.
const [pin, ...args] = process.argv.slice(2);
if (!pin) throw new Error('fixture_inventory_pin_required');
if (pin === '--owner-approval-pin') {
  const [approvalPin, ...dispatch] = args;
  if (!approvalPin) throw new Error('fixture_owner_approval_pin_required');
  await pilotMain(dispatch, undefined, approvalPin);
} else {
  await pilotMain(args, pin);
}
