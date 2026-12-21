import { createHash, randomUUID } from 'node:crypto';
import { closeSync, fsyncSync, mkdirSync, openSync, readdirSync, readFileSync, renameSync, rmSync, writeSync } from 'node:fs';
import { join } from 'node:path';
import { z } from 'zod';
import { containerIdSchema, daemonIdSchema, ExecutionProviderSchema, ProcessIdentitySchema, RequestedSignalSchema, SignalDeliverySchema, StopResultSchema } from '../../contracts/execution.ts';
import { CodexTurnUsageSchema, UnavailableUsageSchema } from '../../contracts/usage.ts';
import { digest, id, sameScope, RunPathSchema, timestamp, version } from '../../contracts/scope.ts';
import { capturePublishStateDigest } from './publish-ledger-lifecycle.ts';

const diagnosticText = z.string().min(1).refine(text => Buffer.byteLength(text) <= 1024 && !/[\p{Cc}\p{Cf}]/u.test(text));
export const BuilderDiagnosticSchema = z.strictObject({
  finalAssistantMessage: diagnosticText.optional(), lastFailedToolError: diagnosticText.optional(),
}).refine(value => value.finalAssistantMessage !== undefined || value.lastFailedToolError !== undefined);
export type BuilderDiagnostic = z.infer<typeof BuilderDiagnosticSchema>;

// start_dispatched is durable before `docker start`; exited is durable before `docker rm`.
export const InventoryPhaseSchema = z.enum(['claimed', 'intent', 'created', 'removing_unstarted', 'start_dispatched', 'running', 'exited', 'stopped', 'quarantined', 'released']);
export const InventoryRecordSchema = z.strictObject({
  version, slotNonce: z.uuid(), phase: InventoryPhaseSchema, path: RunPathSchema, provider: ExecutionProviderSchema,
  tenant: digest, request: id, attemptId: id, invocationId: id, sessionId: id, hostId: id, bootId: z.uuid(),
  daemonId: daemonIdSchema, containerName: z.string().regex(/^g5-[0-9a-f-]{36}$/), containerId: containerIdSchema.nullable(),
  identity: ProcessIdentitySchema.nullable(), stop: StopResultSchema.nullable(), updatedAt: timestamp,
  exitObserved: z.strictObject({ containerId: containerIdSchema, exitCode: z.int().min(0).max(255),
    diagnostic: BuilderDiagnosticSchema.optional(),
    usage: z.discriminatedUnion('source', [CodexTurnUsageSchema, UnavailableUsageSchema]).optional(),
    publishReady: z.literal(true).optional(), signals: z.strictObject({ requestedSignal: RequestedSignalSchema, signalDelivery: SignalDeliverySchema, killed: z.boolean() }).optional(),
  }).nullable(),
  startDispatched: z.boolean(), procView: digest.optional(), worktreeGitLink: digest.optional(), publishReady: z.boolean().optional(),
  gateProjectionLag: z.literal(true).optional(),
  // Issue order of the attempt on this host, minted once inside the slot claim. Later writes copy it unchanged.
  issue: z.int().min(1).optional(),
  // Bind stopped evidence to the ledger state observed before launch.
  publishStateDigest: digest.optional(),
}).refine(record => record.phase !== 'released' || record.stop?.outcome === 'verified_stopped'
  || record.stop?.outcome === 'never_started', 'release_requires_stop_proof')
  .refine(record => !record.publishReady || (record.worktreeGitLink && record.stop?.outcome === 'verified_stopped'
    && record.stop.observation.exitCode === 0 && record.stop.requestedSignal === 'none'), 'publish_requires_normal_stop');
export type InventoryRecord = z.infer<typeof InventoryRecordSchema>;

// Operator inventory outside every container. One JSON file per slot nonce, written to a temporary
// file, fsynced, renamed and followed by a directory fsync, so a crash leaves the old or the new
// record and an operator can read it with the control plane stopped.
export class ExecutionInventory {
  constructor(readonly directory: string, private readonly publishLedgerPath?: string) {
    mkdirSync(directory, { recursive: true, mode: 0o700 });
  }

  #file(nonce: string) {
    return join(this.directory, `${z.uuid().parse(nonce)}.json`);
  }

  #syncDirectory(directory: string) {
    const handle = openSync(directory, 'r');
    try { fsyncSync(handle); } finally { closeSync(handle); }
  }

  // Earlier workers used an attempt-only filename. Recover its scope from the immutable nonce.
  // An incomplete legacy marker has no provable scope and stays consumed.
  assertLegacyAttemptAvailable(path: InventoryRecord['path'], attemptId: string) {
    const key = createHash('sha256').update(id.parse(attemptId)).digest('hex');
    let marker: string;
    try { marker = readFileSync(join(this.directory, 'attempts', key + '.json'), 'utf8'); }
    catch (error) { if ((error as NodeJS.ErrnoException).code === 'ENOENT') return; throw error; }
    const { slotNonce } = z.object({ slotNonce: z.uuid(), attemptId: z.literal(attemptId) }).parse(JSON.parse(marker));
    const previous = this.read(slotNonce);
    if (!previous || previous.attemptId !== attemptId || sameScope(previous.path.scope, path.scope)) throw new Error('execution_attempt_consumed');
  }

  write(input: InventoryRecord): InventoryRecord {
    const prior = this.read(input.slotNonce);
    if (prior && prior.issue !== input.issue) throw new Error('attempt_issue_immutable');
    const publishStateDigest = !prior && input.phase === 'claimed' && this.publishLedgerPath
      ? capturePublishStateDigest(this.publishLedgerPath) : prior?.publishStateDigest;
    const record = InventoryRecordSchema.parse({ ...input, publishStateDigest });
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
    this.#syncDirectory(this.directory);
    return record;
  }

  async withStopLock<T>(nonce: string, work: () => Promise<T>): Promise<T | undefined> {
    const directory = join(this.directory, 'stop-locks');
    mkdirSync(directory, { recursive: true, mode: 0o700 });
    const { DatabaseSync } = process.getBuiltinModule('node:sqlite');
    const lock = new DatabaseSync(join(directory, z.uuid().parse(nonce) + '.sqlite'), { timeout: 0 });
    try {
      try { lock.exec('BEGIN EXCLUSIVE'); }
      catch (error) {
        if ((error as { errcode?: number } | null)?.errcode === 5) return undefined;
        throw error;
      }
      return await work();
    } finally { lock.close(); }
  }

  read(nonce: string): InventoryRecord | null {
    let text: string;
    try { text = readFileSync(this.#file(nonce), 'utf8'); } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') return null;
      throw error;
    }
    return InventoryRecordSchema.parse(JSON.parse(text));
  }

  // A malformed record throws: an unreadable inventory must keep the slot locked, never skip it.
  list(): InventoryRecord[] {
    return readdirSync(this.directory).filter(name => /^[0-9a-f-]{36}\.json$/.test(name)).sort()
      .map(name => InventoryRecordSchema.parse(JSON.parse(readFileSync(join(this.directory, name), 'utf8'))));
  }
}
