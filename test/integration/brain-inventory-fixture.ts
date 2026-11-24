import { generateKeyPairSync, sign } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { sha256 } from '../../src/contracts/digests.ts';
import { encodeBrainInventory, loadBrainFirstInventory } from '../../src/persistence/brain-inventory-verifier.ts';
import type { BrainInventoryRow } from '../../src/persistence/brain-inventory-verifier.ts';
import type { InventoryChallenge } from '../../src/persistence/brain-inventory-pin.ts';
import { Recovery } from '../../src/persistence/journal.ts';
import type { DenialJournal } from '../../src/persistence/journal.ts';
import type { ConnectionPool, JournalHead } from '../../src/persistence/postgres.ts';
import { fixtureDeployment } from './pg-fixture.ts';

export async function signedInventory(rows: readonly BrainInventoryRow[] = [],
  environment = fixtureDeployment.environmentId, bytes = encodeBrainInventory(environment, rows)) {
  const directory = await mkdtemp(join(tmpdir(), 'v2-inventory-'));
  const files = { artifact: join(directory, 'inventory.bin'), signature: join(directory, 'inventory.sig'),
    testPinPath: join(directory, 'inventory-pin.json') };
  const key = generateKeyPairSync('ed25519');
  const publicKey = key.publicKey.export({ type: 'spki', format: 'der' });
  const pin = { environment_id: environment, inventory_digest: sha256(bytes),
    key_id: sha256(publicKey), public_key_spki: publicKey.toString('base64') };
  const signature = sign(null, bytes, key.privateKey);
  const close = () => rm(directory, { recursive: true, force: true });
  try {
    await Promise.all([writeFile(files.artifact, bytes), writeFile(files.signature, signature),
      writeFile(files.testPinPath, JSON.stringify(pin))]);
    return { files, pin, bytes, signature, close,
      load: (verifier: ConnectionPool, request: InventoryChallenge) => loadBrainFirstInventory(verifier, request, files) };
  } catch (error) {
    await close();
    throw error;
  }
}

export async function restoreEmptyFixture(pool: ConnectionPool, verifier: ConnectionPool, journal: DenialJournal,
  reconcile?: (head: JournalHead) => Promise<void>, afterEntry?: (sequence: number) => Promise<void>) {
  const inventory = await signedInventory();
  try {
    const recovery = new Recovery(pool, journal, { testInventoryPinPath: inventory.files.testPinPath });
    const proof = await recovery.restore(async request => {
      await reconcile?.(request.head);
      return inventory.load(verifier, request);
    }, afterEntry);
    await recovery.confirmRestore(proof);
  } finally {
    await inventory.close();
  }
}
