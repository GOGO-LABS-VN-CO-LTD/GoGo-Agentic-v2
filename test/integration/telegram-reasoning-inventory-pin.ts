import { readBrainInventoryPin as readPin } from '../../src/persistence/brain-inventory-pin.ts';

export * from '../../src/persistence/brain-inventory-pin.ts';

// I6d slice 5: the Telegram reasoning process's startup test resolves the reasoning entry's inventory-pin module to this
// file, in that child only (#576 F-02: nothing in src or in the deployment can redirect it). The child reads the pin file
// the test names, with the same parsing and Ed25519 key checks; an unnamed or absent file is a missing pin.
export function readBrainInventoryPin() {
  const path = process.env.TG_REASONING_PIN;
  if (!path) throw new Error('telegram_reasoning_pin_required');
  return readPin(path);
}
