import { readFileSync } from 'node:fs';
import { readBrainInventoryPin as readPin } from '../../src/persistence/brain-inventory-pin.ts';
import { inventoryPinPath } from '../brain/reasoning-worker-brain-fixture.ts';

export * from '../../src/persistence/brain-inventory-pin.ts';

// #576 F-02: the production entry reads only the root-owned inventory pin, and the deployment cannot redirect it.
// A worker-entry child preload resolves the entry's pin module to this file instead, so the child reads the pin the
// test generated, with the same parsing and Ed25519 key checks. Nothing in src can reach this override.
export function readBrainInventoryPin() {
  const file = process.env.WORKER_ENTRY_CONFIG;
  if (!file) throw new Error('worker_entry_config_required');
  const { brainDirectory } = JSON.parse(readFileSync(file, 'utf8')) as { brainDirectory: string };
  return readPin(inventoryPinPath(brainDirectory));
}
