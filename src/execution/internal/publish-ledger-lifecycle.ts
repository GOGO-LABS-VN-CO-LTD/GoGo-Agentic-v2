import { randomUUID } from 'node:crypto';
import { closeSync, constants, fstatSync, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync,
  realpathSync, renameSync, rmSync, rmdirSync, writeFileSync } from 'node:fs';
import type { BigIntStats } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { z } from 'zod';
import { canonicalDigest } from '../../contracts/digests.ts';

const fileIdentity = z.tuple([z.string(), z.string(), z.string()]);
const provenance = z.strictObject({
  version: z.literal(1), ledgerPath: z.string(), directory: fileIdentity, uid: z.number(),
  // null is the durable transition before open. An identity pins the original ledger.
  ledger: z.union([z.literal('absent'), z.null(), fileIdentity]),
});
type Provenance = z.infer<typeof provenance>;

const identity = (stat: BigIntStats): z.infer<typeof fileIdentity> =>
  [String(stat.dev), String(stat.ino), String(stat.birthtimeNs)];
const sameIdentity = (left: z.infer<typeof fileIdentity>, right: z.infer<typeof fileIdentity>) =>
  left.every((value, index) => value === right[index]);

function requireCustody(valid: unknown): asserts valid {
  if (!valid) throw new Error('publish_ledger_custody');
}

function statIfPresent(path: string) {
  try { return lstatSync(path, { bigint: true }); }
  catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
    return undefined;
  }
}

function directoryIdentity(path: string) {
  const stat = lstatSync(path, { bigint: true });
  requireCustody(stat.isDirectory() && Number(stat.uid) === process.getuid?.()
    && (stat.mode & 0o7777n) === 0o700n && realpathSync(path) === path && stat.birthtimeNs > 0n);
  return identity(stat);
}

function publishStateDigest(ledgerPath: string, directory: Provenance['directory']) {
  return canonicalDigest({ ledgerPath, directory });
}

export function capturePublishStateDigest(ledgerPath: string) {
  try { return publishStateDigest(ledgerPath, directoryIdentity(dirname(ledgerPath))); }
  catch { return undefined; }
}

function privateFile(stat: BigIntStats) {
  return stat.isFile() && Number(stat.uid) === process.getuid?.() && (stat.mode & 0o7777n) === 0o600n
    && stat.nlink === 1n && stat.birthtimeNs > 0n;
}

function syncDirectory(path: string) {
  const fd = openSync(path, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
  try { fsyncSync(fd); } finally { closeSync(fd); }
}

function recordPath(directory: string) {
  return join(directory, '.publish-ledger.json');
}

function writeRecord(directory: string, record: Provenance) {
  const temporary = join(directory, '.publish-ledger-' + randomUUID());
  const fd = openSync(temporary, 'wx', 0o600);
  try {
    try {
      writeFileSync(fd, JSON.stringify(record));
      fsyncSync(fd);
    } finally { closeSync(fd); }
    requireCustody(sameIdentity(directoryIdentity(directory), record.directory));
    renameSync(temporary, recordPath(directory));
    syncDirectory(directory);
  } finally { rmSync(temporary, { force: true }); }
}

function readRecord(directory: string, ledgerPath: string) {
  const path = recordPath(directory);
  const stat = statIfPresent(path);
  requireCustody(stat && privateFile(stat));
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const opened = fstatSync(fd, { bigint: true });
    requireCustody(sameIdentity(identity(stat), identity(opened)) && opened.size <= 4096n);
    const record = provenance.parse(JSON.parse(readFileSync(fd, 'utf8')));
    requireCustody(record.uid === process.getuid?.() && record.ledgerPath === ledgerPath
      && sameIdentity(directoryIdentity(directory), record.directory));
    return record;
  } finally { closeSync(fd); }
}

export function provisionPublishState(directory: string) {
  const parent = dirname(directory);
  requireCustody(resolve(directory) === directory && realpathSync(parent) === parent);
  mkdirSync(directory, { mode: 0o700 });
  const uid = process.getuid?.();
  requireCustody(uid !== undefined);
  writeRecord(directory, { version: 1, ledgerPath: join(directory, 'publish.sqlite'),
    directory: directoryIdentity(directory), uid, ledger: 'absent' });
  syncDirectory(parent);
}

// Child processes share this lock. A process dying under the lock leaves custody
// ambiguous. Recovery requires the operator to quiesce writers and inspect state.
const lockWait = new Int32Array(new SharedArrayBuffer(4));

function withLifecycleLock<T>(directory: string, waitMs: number, work: () => T): T {
  const original = directoryIdentity(directory);
  const lock = join(directory, '.publish-ledger.lock');
  const deadline = performance.now() + waitMs;
  for (;;) {
    try {
      mkdirSync(lock, { mode: 0o700 });
      break;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST' || performance.now() >= deadline) throw error;
      Atomics.wait(lockWait, 0, 0, 10);
    }
  }
  try {
    requireCustody(sameIdentity(directoryIdentity(directory), original));
    const result = work();
    requireCustody(sameIdentity(directoryIdentity(directory), original));
    return result;
  } finally {
    if (sameIdentity(directoryIdentity(directory), original)) rmdirSync(lock);
  }
}

function ledgerSidecars(path: string) {
  return ['-journal', '-wal', '-shm'].map(suffix => statIfPresent(path + suffix));
}

function requireOriginalLedger(path: string, expected?: z.infer<typeof fileIdentity>) {
  const stat = statIfPresent(path);
  requireCustody(stat && privateFile(stat) && (!expected || sameIdentity(identity(stat), expected)));
  return identity(stat);
}

export function withPublishLedgerWrite<T>(ledgerPath: string, work: () => T): T {
  const directory = dirname(ledgerPath);
  // Existing deployments retain their publisher behavior. Only exclusive provisioning
  // can qualify a state directory for release proof.
  if (ledgerPath !== join(directory, 'publish.sqlite') || !statIfPresent(recordPath(directory))) return work();
  return withLifecycleLock(directory, 3000, () => {
    const record = readRecord(directory, ledgerPath);
    requireCustody(record.ledger !== null);
    if (record.ledger !== 'absent') {
      requireOriginalLedger(ledgerPath, record.ledger);
      const result = work();
      requireOriginalLedger(ledgerPath, record.ledger);
      return result;
    }
    requireCustody(!statIfPresent(ledgerPath) && ledgerSidecars(ledgerPath).every(stat => !stat));
    writeRecord(directory, { ...record, ledger: null });
    // Reserve the original file with private permissions before SQLite opens it.
    closeSync(openSync(ledgerPath, 'wx', 0o600));
    const original = requireOriginalLedger(ledgerPath);
    const result = work();
    requireOriginalLedger(ledgerPath, original);
    writeRecord(directory, { ...record, ledger: original });
    return result;
  });
}

export function verifyPublishLedger(ledgerPath: string, stateDigest: string | undefined, verifyExisting: () => boolean): boolean {
  if (!stateDigest) return false;
  const directory = dirname(ledgerPath);
  try {
    return withLifecycleLock(directory, 0, () => {
      const record = readRecord(directory, ledgerPath);
      if (record.ledger === null || stateDigest !== publishStateDigest(ledgerPath, record.directory)) return false;
      const sidecars = ledgerSidecars(ledgerPath);
      const ledger = record.ledger;
      if (ledger === 'absent') {
        return !statIfPresent(ledgerPath) && sidecars.every(stat => !stat);
      }
      requireCustody(sidecars.every(stat => !stat || privateFile(stat)));
      requireOriginalLedger(ledgerPath, ledger);
      const verified = verifyExisting();
      requireOriginalLedger(ledgerPath, ledger);
      return verified;
    });
  } catch { return false; }
}
