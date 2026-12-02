import { createPublicKey } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, open } from 'node:fs/promises';
import { dirname } from 'node:path';
import { sha256 } from '../src/contracts/digests.ts';

const productionPin = '/etc/gogo/g5/owner-approval.spki';
const ed25519SpkiSize = 44;

export async function readOwnerApprovalKey(keyId: string | undefined, testPinPath?: string) {
  if (!keyId) throw new Error('owner_approval_pin');
  const path = testPinPath ?? productionPin;
  if (testPinPath === undefined) {
    for (const directory of [dirname(path), dirname(dirname(path))]) {
      const info = await lstat(directory);
      if (!info.isDirectory() || info.uid !== 0 || (info.mode & 0o022) !== 0) throw new Error('owner_approval_pin');
    }
  }
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const info = await file.stat();
    if (!info.isFile() || info.size !== ed25519SpkiSize
        || (testPinPath === undefined && (info.uid !== 0 || (info.mode & 0o7777) !== 0o444))) {
      throw new Error('owner_approval_pin');
    }
    const spki = Buffer.alloc(ed25519SpkiSize + 1);
    const { bytesRead } = await file.read(spki, 0, spki.length, 0);
    const bytes = spki.subarray(0, bytesRead);
    if (bytesRead !== ed25519SpkiSize || sha256(bytes) !== keyId) throw new Error('owner_approval_pin');
    const key = createPublicKey({ key: bytes, format: 'der', type: 'spki' });
    if (key.asymmetricKeyType !== 'ed25519' || !key.export({ format: 'der', type: 'spki' }).equals(bytes)) {
      throw new Error('owner_approval_pin');
    }
    return key;
  } finally { await file.close(); }
}
