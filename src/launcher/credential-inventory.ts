import { randomUUID } from 'node:crypto';
import { closeSync, fsyncSync, linkSync, mkdirSync, openSync, readFileSync, readdirSync, renameSync, rmSync, writeSync } from 'node:fs';
import { join } from 'node:path';
import { z } from 'zod';

const id = z.string().min(1).max(200);
const phase = z.enum(['intent', 'volume_create_dispatched', 'volume_created', 'holder_create_dispatched', 'holder_started',
  'helper_create_dispatched', 'credential_written', 'helper_removed', 'agent_start_dispatched', 'agent_started',
  'agent_removed', 'holder_removed', 'volume_removed', 'released', 'quarantined']);

export const CredentialInventoryRecordSchema = z.strictObject({
  version: z.literal(1),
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
  dispatched: z.strictObject({ volume: z.boolean(), holder: z.boolean(), helper: z.boolean(), agent: z.boolean() }),
  phase,
  verifiedRemoval: z.strictObject({ agent: z.boolean(), helper: z.boolean(), holder: z.boolean(), volume: z.boolean() }),
  updatedAt: z.iso.datetime(),
}).refine(record => record.phase !== 'released' || Object.values(record.verifiedRemoval).every(Boolean),
  'release_requires_verified_removal');

export type CredentialInventoryRecord = z.infer<typeof CredentialInventoryRecordSchema>;

// Contains identities and lifecycle proof only. Credential bytes and their digest never enter this inventory.
export class CredentialInventory {
  constructor(readonly directory: string) {
    mkdirSync(directory, { recursive: true, mode: 0o700 });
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
      } else renameSync(temporary, this.#file(record.slotNonce));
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
    return readdirSync(this.directory, { withFileTypes: true })
      .filter(entry => entry.isFile() && /^[0-9a-f-]{36}\.json$/.test(entry.name))
      .map(entry => CredentialInventoryRecordSchema.parse(JSON.parse(readFileSync(join(this.directory, entry.name), 'utf8'))))
      .sort((left, right) => left.updatedAt.localeCompare(right.updatedAt));
  }
}
