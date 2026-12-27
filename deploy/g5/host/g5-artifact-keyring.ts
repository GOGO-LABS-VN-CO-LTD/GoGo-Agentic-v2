import { randomBytes } from 'node:crypto';
import { constants } from 'node:fs';
import { link, lstat, mkdir, open, readdir, rename, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { id } from '../../../src/contracts/scope.ts';

// TGP-P1b I6 (#574, tgp1b-snapshot-key-design.md §1): a versioned artifact keyring in one directory owned by its service
// UID (snapshot keys under the snapshot-reader UID, intake keys under the intake-producer UID). Layout: `<keyId>.key`
// holds 32 random bytes, written once and never changed or deleted here; `active` names the version new writes use.
// A new version is persisted (written, synced, linked into place without overwriting) and registered for its Brain
// (v2.brain_keys) before `active` is atomically switched to it, so a crash leaves the old active ID and a complete
// staged key that the next run resumes. Open resolves a stored ID exactly,
// so every historical version keeps opening across rotation, restart and restore. Custody is checked on the opened
// descriptor: the directory 0700 and each file 0600 (or 0400), regular, not a symlink, owned by the service UID.
export type KeyringCustody = Readonly<{ directory: string; prefix: string; uid?: number | undefined }>;
export type Keyring = Readonly<{ activeId: () => Promise<string>; unwrap: (keyId: string) => Promise<Uint8Array | undefined> }>;

const versioned = (prefix: string) => new RegExp(`^${prefix.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&')}-v([1-9][0-9]{0,8})$`, 'u');
const custody = () => new Error('artifact_keyring_custody');

async function checkDirectory(directory: string, uid: number | undefined) {
  const info = await lstat(directory).catch(() => { throw custody(); });
  if (!info.isDirectory() || (info.mode & 0o7777) !== 0o700 || (uid !== undefined && info.uid !== uid)) throw custody();
}

// One file read from the descriptor that was checked: no final symlink, no FIFO wait, regular, owner-only.
async function readOwned(path: string, uid: number | undefined) {
  let handle;
  try {
    handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return undefined;
    throw custody();
  }
  try {
    const info = await handle.stat();
    const mode = info.mode & 0o7777;
    if (!info.isFile() || (uid !== undefined && info.uid !== uid) || (mode !== 0o600 && mode !== 0o400)) throw custody();
    return await handle.readFile();
  } finally {
    await handle.close();
  }
}

export function openKeyring({ directory, prefix, uid = process.getuid?.() }: KeyringCustody): Keyring {
  const pattern = versioned(prefix);
  const activeId = async () => {
    await checkDirectory(directory, uid);
    const value = (await readOwned(join(directory, 'active'), uid))?.toString('utf8').trim();
    if (!value || !pattern.test(value) || !id.safeParse(value).success) throw new Error('artifact_keyring_inactive');
    if ((await readOwned(join(directory, `${value}.key`), uid))?.byteLength !== 32) throw new Error('artifact_keyring_inactive');
    return value;
  };
  // Unknown, foreign (another keyring's prefix) or malformed IDs resolve to nothing: the caller denies.
  const unwrap = async (keyId: string) => {
    if (!pattern.test(keyId)) return undefined;
    await checkDirectory(directory, uid);
    const bytes = await readOwned(join(directory, `${keyId}.key`), uid);
    return bytes?.byteLength === 32 ? new Uint8Array(bytes) : undefined;
  };
  return { activeId, unwrap };
}

async function versions(directory: string, prefix: string) {
  const pattern = versioned(prefix);
  return (await readdir(directory)).map(name => pattern.exec(name.replace(/\.key$/u, ''))?.[1])
    .filter((value): value is string => value !== undefined).map(Number).sort((a, b) => a - b);
}

// Write once: a temporary file synced, then linked to its final name (fails if the name exists), then the temporary
// name removed. Never overwrites a version.
async function writeOnce(directory: string, name: string, bytes: Uint8Array) {
  const temporary = join(directory, `.${name}.${randomBytes(8).toString('hex')}.tmp`);
  const handle = await open(temporary, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
  try {
    await handle.writeFile(bytes);
    await handle.sync();
  } finally {
    await handle.close();
  }
  try { await link(temporary, join(directory, name)); } finally { await rm(temporary, { force: true }); }
}

async function activate(directory: string, keyId: string) {
  const temporary = join(directory, `.active.${randomBytes(8).toString('hex')}.tmp`);
  const handle = await open(temporary, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
  try {
    await handle.writeFile(keyId + '\n');
    await handle.sync();
  } finally {
    await handle.close();
  }
  await rename(temporary, join(directory, 'active'));
  const dir = await open(directory, constants.O_RDONLY);
  try { await dir.sync(); } finally { await dir.close(); }
}

// Registration of a staged key ID in the database (v2.brain_keys, 0130) through the commissioning login, before the
// active pointer moves to it (tgp1b-brainkey-decision.md): stage + sync the key, commit the registry tuple, then switch
// `active`. It must be idempotent for the same (scope, Brain, key ID) and refuse a key ID owned by another Brain.
export type RegisterKey = (keyId: string) => Promise<void>;

// A staged version (persisted, not yet active) is resumed with its own bytes, never replaced: a crash before the
// registry commit or between the commit and the switch leaves the old active ID usable and the same staged key.
async function staged(keyring: Keyring, keyId: string) {
  if ((await keyring.unwrap(keyId))?.byteLength !== 32) throw new Error('artifact_keyring_recovery_required');
  return keyId;
}

// First install: the directory (0700) and, only if no version is active, version 1 (staged, registered, activated). A
// rerun returns the same active ID and changes no bytes; a staged v1 without `active` resumes. An active pointer naming a
// missing or wrong-sized key stops (recovery, never a silent new key), and so does any other unactivated layout.
export async function provisionKeyring(custodyInput: KeyringCustody, register: RegisterKey) {
  const { directory, prefix } = custodyInput;
  await mkdir(directory, { mode: 0o700, recursive: true });
  const keyring = openKeyring(custodyInput);
  const pointer = await readOwned(join(directory, 'active'), custodyInput.uid ?? process.getuid?.());
  if (pointer) return keyring.activeId();
  await checkDirectory(directory, custodyInput.uid ?? process.getuid?.());
  const stored = await versions(directory, prefix);
  const keyId = id.parse(`${prefix}-v1`);
  if (stored.length === 0) await writeOnce(directory, `${keyId}.key`, randomBytes(32));
  else if (stored.length !== 1 || stored[0] !== 1) throw new Error('artifact_keyring_recovery_required');
  await register(await staged(keyring, keyId));
  await activate(directory, keyId);
  return keyring.activeId();
}

// Rotation: the next version after the active one, persisted, registered, then activated; old versions stay. A version
// staged by an interrupted rotation (exactly active + 1) is resumed; any other gap stops for recovery.
export async function rotateKeyring(custodyInput: KeyringCustody, register: RegisterKey) {
  const { directory, prefix } = custodyInput;
  const keyring = openKeyring(custodyInput);
  const active = Number(versioned(prefix).exec(await keyring.activeId())?.[1]);
  const highest = Math.max(...await versions(directory, prefix));
  if (highest > active + 1) throw new Error('artifact_keyring_recovery_required');
  const keyId = id.parse(`${prefix}-v${active + 1}`);
  if (highest === active) await writeOnce(directory, `${keyId}.key`, randomBytes(32));
  await register(await staged(keyring, keyId));
  await activate(directory, keyId);
  return keyring.activeId();
}
