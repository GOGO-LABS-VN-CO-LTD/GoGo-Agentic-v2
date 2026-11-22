import { randomUUID } from 'node:crypto';
import { closeSync, fsyncSync, mkdirSync, openSync, readdirSync, readFileSync, renameSync, rmSync, writeSync } from 'node:fs';
import { join } from 'node:path';
import { z } from 'zod';
import { containerIdSchema, daemonIdSchema, ExecutionProviderSchema, ProcessIdentitySchema, StopResultSchema } from '../../contracts/execution.ts';
import { digest, id, RunPathSchema, timestamp, version } from '../../contracts/scope.ts';

export const InventoryPhaseSchema = z.enum(['intent', 'created', 'running', 'stopped', 'quarantined', 'released']);
export const InventoryRecordSchema = z.strictObject({
  version, slotNonce: z.uuid(), phase: InventoryPhaseSchema, path: RunPathSchema, provider: ExecutionProviderSchema,
  tenant: digest, request: id, attemptId: id, invocationId: id, sessionId: id, hostId: id, bootId: z.uuid(),
  daemonId: daemonIdSchema, containerName: z.string().regex(/^g5-[0-9a-f-]{36}$/), containerId: containerIdSchema.nullable(),
  identity: ProcessIdentitySchema.nullable(), stop: StopResultSchema.nullable(), updatedAt: timestamp,
}).refine(record => record.phase !== 'released' || record.stop?.outcome === 'verified_stopped'
  || record.stop?.outcome === 'never_started', 'release_requires_stop_proof');
export type InventoryRecord = z.infer<typeof InventoryRecordSchema>;

// Operator inventory outside every container. One JSON file per slot nonce, written to a temporary
// file, fsynced, renamed and followed by a directory fsync, so a crash leaves the old or the new
// record and an operator can read it with the control plane stopped.
export class ExecutionInventory {
  constructor(readonly directory: string) {
    mkdirSync(directory, { recursive: true, mode: 0o700 });
  }

  #file(nonce: string) {
    return join(this.directory, `${z.uuid().parse(nonce)}.json`);
  }

  write(input: InventoryRecord): InventoryRecord {
    const record = InventoryRecordSchema.parse(input);
    const temporary = join(this.directory, `.${record.slotNonce}.${randomUUID()}.tmp`);
    const descriptor = openSync(temporary, 'wx', 0o600);
    try {
      writeSync(descriptor, JSON.stringify(record));
      fsyncSync(descriptor);
    } finally {
      closeSync(descriptor);
    }
    try {
      renameSync(temporary, this.#file(record.slotNonce));
    } catch (error) {
      rmSync(temporary, { force: true });
      throw error;
    }
    const directory = openSync(this.directory, 'r');
    try { fsyncSync(directory); } finally { closeSync(directory); }
    return record;
  }

  read(nonce: string): InventoryRecord | null {
    let text: string;
    try { text = readFileSync(this.#file(nonce), 'utf8'); } catch { return null; }
    return InventoryRecordSchema.parse(JSON.parse(text));
  }

  // A malformed record throws: an unreadable inventory must keep the slot locked, never skip it.
  list(): InventoryRecord[] {
    return readdirSync(this.directory).filter(name => /^[0-9a-f-]{36}\.json$/.test(name)).sort()
      .map(name => InventoryRecordSchema.parse(JSON.parse(readFileSync(join(this.directory, name), 'utf8'))));
  }
}
