import { createPublicKey } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, open } from 'node:fs/promises';
import { dirname } from 'node:path';
import { z } from 'zod';
import { sha256 } from '../contracts/digests.ts';
import { digest, id } from '../contracts/scope.ts';
import { JournalHeadSchema } from './postgres.ts';

const productionPin = '/etc/gogo/brain/inventory-pin.json';
const pinSchema = z.strictObject({
  environment_id: id, inventory_digest: digest, key_id: digest, public_key_spki: z.base64(),
});
export const InventoryChallengeSchema = z.strictObject({
  head: JournalHeadSchema, incarnation: z.int().positive(), challenge: z.uuid(),
});
export type InventoryChallenge = z.infer<typeof InventoryChallengeSchema>;
export const InventoryProofSchema = InventoryChallengeSchema.extend({
  proofId: z.uuid(), environmentId: id, inventoryDigest: digest, keyId: digest,
  rowCount: z.int().min(0).max(0xffffffff),
});
export type InventoryProof = z.infer<typeof InventoryProofSchema>;

export async function readBrainInventoryPin(testPath?: string) {
  const path = testPath ?? productionPin;
  if (testPath === undefined) {
    const parent = await lstat(dirname(path));
    if (!parent.isDirectory() || parent.uid !== 0 || parent.gid !== 0 || (parent.mode & 0o7777) !== 0o755) {
      throw new Error('brain_inventory_pin_parent_invalid');
    }
  }
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const info = await file.stat();
    if (!info.isFile() || info.size > 4096
      || (testPath === undefined && (info.uid !== 0 || info.gid !== 0 || (info.mode & 0o7777) !== 0o444))) {
      throw new Error('brain_inventory_pin_invalid');
    }
    const bytes = Buffer.alloc(4097);
    const { bytesRead } = await file.read(bytes, 0, bytes.length, 0);
    if (bytesRead !== info.size) throw new Error('brain_inventory_pin_invalid');
    const pin = pinSchema.parse(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, bytesRead))));
    const spki = Buffer.from(pin.public_key_spki, 'base64');
    const key = createPublicKey({ key: spki, format: 'der', type: 'spki' });
    if (key.asymmetricKeyType !== 'ed25519' || !key.export({ format: 'der', type: 'spki' }).equals(spki)
      || sha256(spki) !== pin.key_id) throw new Error('brain_inventory_key_invalid');
    return { environmentId: pin.environment_id, inventoryDigest: pin.inventory_digest, keyId: pin.key_id, key };
  } finally {
    await file.close();
  }
}
