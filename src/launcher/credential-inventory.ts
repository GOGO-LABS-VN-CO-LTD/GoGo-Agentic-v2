import { execFileSync } from 'node:child_process';
import type { DatabaseSync } from 'node:sqlite';
import { randomUUID } from 'node:crypto';
import { closeSync, constants, fsyncSync, linkSync, lstatSync, mkdirSync, openSync, readFileSync,
  readdirSync, renameSync, rmSync, writeSync } from 'node:fs';
import { join } from 'node:path';
import { z } from 'zod';

const id = z.string().min(1).max(200);
const processUid = process.getuid?.();
const phase = z.enum(['intent', 'volume_create_dispatched', 'volume_created', 'holder_create_dispatched', 'holder_started',
  'helper_create_dispatched', 'helper_created', 'helper_start_dispatched', 'credential_written', 'helper_removed',
  'agent_create_dispatched', 'agent_created', 'agent_start_dispatched', 'agent_started',
  'agent_removed', 'holder_removed', 'volume_removed', 'released', 'quarantined']);

export const CredentialInventoryRecordSchema = z.strictObject({
  version: z.literal(1),
  revision: z.int().nonnegative(),
  slotNonce: z.uuid(),
  attemptId: id,
  leaseId: id,
  leaseEpoch: z.int().nonnegative(),
  tenant: id,
  request: id,
  daemonId: id,
  provider: z.enum(['codex', 'claude']),
  source: z.enum(['provider_login', 'claude_token']),
  sourceBytes: z.int().positive(),
  imageId: z.string().regex(/^sha256:[a-f0-9]{64}$/),
  volumeName: z.string().regex(/^v2-login-[0-9a-f-]{36}$/),
  holderName: z.string().regex(/^v2-login-holder-[0-9a-f-]{36}$/),
  helperName: z.string().regex(/^v2-login-helper-[0-9a-f-]{36}$/),
  holderId: z.string().regex(/^[a-f0-9]{64}$/).nullable(),
  helperId: z.string().regex(/^[a-f0-9]{64}$/).nullable(),
  agentId: z.string().regex(/^[a-f0-9]{64}$/).nullable(),
  agentCommand: z.array(z.string().max(200)).min(1).max(32),
  pilotCriticMode: z.literal('canary').optional(), // Recovery of records from the initial canary implementation.
  colimaWorktree: z.literal(true).optional(),
  dispatched: z.strictObject({ volume: z.boolean(), holder: z.boolean(), helper: z.boolean(), agent: z.boolean() }),
  volumeRemovalWitness: z.literal(true).optional(),
  agentIdentityVerified: z.literal(true).optional(),
  phase,
  verifiedRemoval: z.strictObject({ agent: z.boolean(), helper: z.boolean(), holder: z.boolean(), volume: z.boolean() }),
  updatedAt: z.iso.datetime(),
}).refine(record => record.phase !== 'released' || Object.values(record.verifiedRemoval).every(Boolean),
  'release_requires_verified_removal');

export type CredentialInventoryRecord = z.infer<typeof CredentialInventoryRecordSchema>;

// The kernel lock is authoritative. These values identify its owner in incident evidence.
function processIdentity() {
  if (process.platform === 'linux') {
    const stat = readFileSync('/proc/self/stat', 'utf8');
    return { pid: process.pid, bootId: z.uuid().parse(readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim()),
      startTicks: z.string().regex(/^\d+$/).parse(stat.slice(stat.lastIndexOf(')') + 2).split(' ')[19]) };
  }
  let bootId: string | null = null;
  if (process.platform === 'darwin') {
    try { bootId = z.uuid().parse(execFileSync('/usr/sbin/sysctl', ['-n', 'kern.bootsessionuuid'],
      { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim().toLowerCase()); }
    catch { /* Restricted Desktop hosts may withhold the boot session ID. */ }
  }
  return { pid: process.pid, bootId, processStartMs: performance.timeOrigin };
}
let ownerIdentity: ReturnType<typeof processIdentity> | undefined;
const tenantBinding = z.strictObject({ version: z.literal(1), provider: z.enum(['codex', 'claude']), tenant: id });

const ownerLockRetryBudgetMs = 250;
const maxOwnerLockBackoffMs = 20;
const ownerLockSleep = new Int32Array(new SharedArrayBuffer(Int32Array.BYTES_PER_ELEMENT));

function acquireOwner(path: string): DatabaseSync {
  const { DatabaseSync } = process.getBuiltinModule('node:sqlite');
  const deadline = performance.now() + ownerLockRetryBudgetMs;
  let backoffMs = 1;

  do {
    const owner = new DatabaseSync(path, { timeout: 0 });
    try {
      owner.exec('BEGIN EXCLUSIVE');
      // Keep this connection and transaction for the entire inventory lifetime.
      return owner;
    } catch (error) {
      // A failed lock upgrade can still hold a SHARED lock.
      owner.close();
      if ((error as { errcode?: number } | null)?.errcode !== 5) throw error;
    }

    const remainingMs = deadline - performance.now();
    if (remainingMs <= 0) break;
    const delayMs = 1 + Math.floor(Math.random() * backoffMs);
    Atomics.wait(ownerLockSleep, 0, 0, Math.min(delayMs, remainingMs));
    backoffMs = Math.min(backoffMs * 2, maxOwnerLockBackoffMs);
  } while (performance.now() < deadline);

  throw new Error('credential_state_locked');
}

// Contains identities and lifecycle proof only. Credential bytes and their digest never enter this inventory.
export class CredentialInventory {
  readonly #owner: DatabaseSync;

  constructor(readonly directory: string) {
    mkdirSync(directory, { recursive: true, mode: 0o700 });
    const directoryStat = lstatSync(directory);
    if (!directoryStat.isDirectory() || directoryStat.isSymbolicLink()
        || (processUid !== undefined && directoryStat.uid !== processUid)
        || (directoryStat.mode & 0o7777) !== 0o700) throw new Error('unsafe_credential_state_directory');
    this.#owner = acquireOwner(join(directory, '.owner.sqlite'));
    try {
      this.#checkLegacyOwner();
      const metadata = join(directory, '.owner.tmp');
      const fd = openSync(metadata, constants.O_WRONLY | constants.O_CREAT | constants.O_TRUNC | constants.O_NOFOLLOW, 0o600);
      try { writeSync(fd, JSON.stringify(ownerIdentity ??= processIdentity())); fsyncSync(fd); } finally { closeSync(fd); }
      renameSync(metadata, join(directory, '.owner.json'));
      this.#syncDirectory();
      for (const entry of readdirSync(directory, { withFileTypes: true })) {
        if (entry.isFile() && /^\.[0-9a-f-]{36}\.[0-9a-f-]{36}\.tmp$/.test(entry.name)) {
          rmSync(join(directory, entry.name));
        }
      }
    } catch (error) {
      this.#owner.close();
      throw error;
    }
  }

  #checkLegacyOwner() {
    const lock = join(this.directory, '.owner.lock');
    let value: string;
    try { value = readFileSync(lock, 'utf8'); } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') return;
      throw error;
    }
    if (/^[1-9]\d*\n$/.test(value)) {
      try { process.kill(Number(value.trim()), 0); } catch (error) {
        if ((error as NodeJS.ErrnoException).code === 'ESRCH') {
          // Migration runs with older binaries drained, under the new exclusive lock.
          renameSync(lock, join(this.directory, '.owner.legacy'));
          return;
        }
      }
    }
    throw new Error('credential_state_locked');
  }

  #file(nonce: string) {
    return join(this.directory, `${z.uuid().parse(nonce)}.json`);
  }

  #syncDirectory() {
    const descriptor = openSync(this.directory, 'r');
    try { fsyncSync(descriptor); } finally { closeSync(descriptor); }
  }

  write(input: CredentialInventoryRecord, first = false) {
    const record = CredentialInventoryRecordSchema.parse(input);
    // Keep new records and completed recoveries readable by the original strict v1 reader.
    if (first || record.phase === 'released') delete record.pilotCriticMode;
    const temporary = join(this.directory, `.${record.slotNonce}.${randomUUID()}.tmp`);
    const descriptor = openSync(temporary, 'wx', 0o600);
    try {
      writeSync(descriptor, JSON.stringify(record));
      fsyncSync(descriptor);
    } finally {
      closeSync(descriptor);
    }
    try {
      if (first) {
        linkSync(temporary, this.#file(record.slotNonce));
        rmSync(temporary);
      } else {
        const current = this.read(record.slotNonce);
        if (!current || current.attemptId !== record.attemptId || current.leaseId !== record.leaseId
            || current.leaseEpoch !== record.leaseEpoch || (current.phase === 'released' && record.phase !== 'quarantined')
            || current.revision + 1 !== record.revision) {
          throw new Error('credential_inventory_fence_lost');
        }
        renameSync(temporary, this.#file(record.slotNonce));
      }
    } catch (error) {
      rmSync(temporary, { force: true });
      throw error;
    }
    this.#syncDirectory();
    return record;
  }

  read(nonce: string): CredentialInventoryRecord | null {
    try { return CredentialInventoryRecordSchema.parse(JSON.parse(readFileSync(this.#file(nonce), 'utf8'))); }
    catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') return null;
      throw error;
    }
  }

  records(): CredentialInventoryRecord[] {
    const records: CredentialInventoryRecord[] = [];
    for (const entry of readdirSync(this.directory, { withFileTypes: true })) {
      if (!entry.isFile() || !/^[0-9a-f-]{36}\.json$/.test(entry.name)) continue;
      const file = join(this.directory, entry.name);
      try { records.push(CredentialInventoryRecordSchema.parse(JSON.parse(readFileSync(file, 'utf8')))); }
      catch {
        const quarantine = `${file}.quarantined`;
        try { renameSync(file, quarantine); } catch { /* Preserve the original if quarantine cannot be published. */ }
      }
    }
    return records.sort((left, right) => left.updatedAt.localeCompare(right.updatedAt));
  }

  matchesLegacyBinding(provider: 'codex' | 'claude', tenant: string) {
    try {
      const binding = tenantBinding.parse(JSON.parse(readFileSync(join(this.directory, provider + '.tenant.json'), 'utf8')));
      return binding.provider === provider && binding.tenant === tenant;
    } catch { return false; }
  }

  retireReleased(record: CredentialInventoryRecord) {
    const current = this.read(record.slotNonce);
    if (current?.phase !== 'released' || current.revision !== record.revision) throw new Error('credential_inventory_fence_lost');
    rmSync(this.#file(record.slotNonce));
    this.#syncDirectory();
  }
}
