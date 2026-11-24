import { randomUUID } from 'node:crypto';
import { closeSync, constants, fsyncSync, linkSync, lstatSync, mkdirSync, openSync, readFileSync,
  readdirSync, renameSync, rmSync, unlinkSync, writeSync } from 'node:fs';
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
  dispatched: z.strictObject({ volume: z.boolean(), holder: z.boolean(), helper: z.boolean(), agent: z.boolean() }),
  phase,
  verifiedRemoval: z.strictObject({ agent: z.boolean(), helper: z.boolean(), holder: z.boolean(), volume: z.boolean() }),
  updatedAt: z.iso.datetime(),
}).refine(record => record.phase !== 'released' || Object.values(record.verifiedRemoval).every(Boolean),
  'release_requires_verified_removal');

export type CredentialInventoryRecord = z.infer<typeof CredentialInventoryRecordSchema>;

const processLocks = new Set<string>();
const tenantBinding = z.strictObject({ version: z.literal(1), provider: z.enum(['codex', 'claude']), tenant: id });

// Contains identities and lifecycle proof only. Credential bytes and their digest never enter this inventory.
export class CredentialInventory {
  constructor(readonly directory: string) {
    mkdirSync(directory, { recursive: true, mode: 0o700 });
    const directoryStat = lstatSync(directory);
    if (!directoryStat.isDirectory() || directoryStat.isSymbolicLink()
        || (processUid !== undefined && directoryStat.uid !== processUid)
        || (directoryStat.mode & 0o7777) !== 0o700) throw new Error('unsafe_credential_state_directory');
    this.#lockProcess();
    for (const entry of readdirSync(directory, { withFileTypes: true })) {
      if (entry.isFile() && /^\.[0-9a-f-]{36}\.[0-9a-f-]{36}\.tmp$/.test(entry.name)) {
        rmSync(join(directory, entry.name), { force: true });
      }
    }
  }

  #lockProcess() {
    if (processLocks.has(this.directory)) return;
    const lock = join(this.directory, '.owner.lock');
    for (let attempt = 0; attempt < 2; ++attempt) {
      try {
        const descriptor = openSync(lock, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
        try { writeSync(descriptor, `${process.pid}\n`); fsyncSync(descriptor); } finally { closeSync(descriptor); }
        processLocks.add(this.directory);
        return;
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
        let owner: number | undefined;
        try {
          const value = readFileSync(lock, 'utf8');
          if (/^[1-9]\d*\n$/.test(value)) owner = Number(value.trim());
        } catch { /* Unknown owner stays locked. */ }
        if (owner === process.pid) {
          processLocks.add(this.directory);
          return;
        }
        let alive = owner !== undefined;
        if (owner !== undefined) {
          try { process.kill(owner, 0); } catch (failure) {
            alive = (failure as NodeJS.ErrnoException).code === 'EPERM';
          }
        }
        if (alive || attempt > 0) throw new Error('credential_state_locked');
        try { unlinkSync(lock); } catch { throw new Error('credential_state_locked'); }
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
            || current.leaseEpoch !== record.leaseEpoch || current.phase === 'released'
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

  bindTenant(provider: 'codex' | 'claude', tenant: string) {
    const binding = tenantBinding.parse({ version: 1, provider, tenant });
    const file = join(this.directory, `${provider}.tenant.json`);
    try {
      const existing = tenantBinding.parse(JSON.parse(readFileSync(file, 'utf8')));
      if (existing.tenant !== tenant) throw new Error('credential_tenant_binding_required');
      return;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
    }
    const descriptor = openSync(file, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
    try { writeSync(descriptor, JSON.stringify(binding)); fsyncSync(descriptor); } finally { closeSync(descriptor); }
    this.#syncDirectory();
  }
}
