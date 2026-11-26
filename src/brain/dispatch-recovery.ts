import { randomUUID } from 'node:crypto';
import { link, open, readFile, unlink } from 'node:fs/promises';
import { isAbsolute, join } from 'node:path';
import { z } from 'zod';
import { withConnection } from '../persistence/postgres.ts';
import type { ConnectionPool } from '../persistence/postgres.ts';

const PreparedCommand = z.enum(['PREPARE TRANSACTION', 'COMMIT PREPARED', 'ROLLBACK PREPARED']);
const namespace = 'gogo.d2b2.v1';
const idPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const internalId = z.string().regex(idPattern);
const gidPattern = /^gogo\.d2b2\.v1\.([0-9a-f-]{36})\.([0-9a-f-]{36})\.([0-9a-f-]{36})$/;
const gidSchema = z.string().refine(value => {
  const parts = gidPattern.exec(value);
  return parts !== null && parts.slice(1).every(part => idPattern.test(part));
});
const dbName = z.string().regex(/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}$/);
export const DispatchScope = z.strictObject({
  deployId: internalId, runId: internalId, instanceId: internalId, database: dbName, owner: dbName,
});
export type DispatchScope = z.infer<typeof DispatchScope>;
export const DispatchSender = z.strictObject({
  senderId: internalId, cgroup: z.string().regex(/^\/(?:[A-Za-z0-9_-][A-Za-z0-9_.-]*\/)*[A-Za-z0-9_-][A-Za-z0-9_.-]*$/).max(512),
});
export type DispatchSender = z.infer<typeof DispatchSender>;
const Metadata = DispatchScope.extend(DispatchSender.shape).extend({
  gid: gidSchema, xid: z.string().regex(/^[1-9][0-9]{0,19}$/).refine(value => BigInt(value) < 2n ** 64n),
}).refine(row => row.gid === dispatchGid(row, row.senderId));
export type DispatchMetadata = Readonly<z.infer<typeof Metadata>>;

export function dispatchGid(scope: Pick<DispatchScope, 'deployId' | 'runId'>, senderId: string): string {
  return gidSchema.parse([namespace, scope.deployId, scope.runId, senderId].join('.'));
}

export function preparedStatement(command: z.infer<typeof PreparedCommand>, gid: string) {
  return `${PreparedCommand.parse(command)} '${gidSchema.parse(gid)}'`;
}

export interface DispatchJournal {
  // Atomically reserve a fresh GID and durably record metadata before PREPARE.
  record(metadata: DispatchMetadata): Promise<void>;
  read(gid: string): Promise<DispatchMetadata | undefined>;
}

// The supervisor provisions a private durable directory. Publish whole records and never overwrite a GID.
export function fileDispatchJournal(directory: string): DispatchJournal {
  if (!isAbsolute(directory)) throw new Error('dispatch_journal_path');
  return {
    async record(metadata) {
      const row = Metadata.parse(metadata);
      const temp = join(directory, '.' + randomUUID());
      const file = await open(temp, 'wx', 0o600);
      try {
        try {
          await file.writeFile(JSON.stringify(row));
          await file.sync();
        } finally {
          await file.close();
        }
        await link(temp, join(directory, row.gid));
        const dir = await open(directory, 'r');
        try { await dir.sync(); } finally { await dir.close(); }
      } finally {
        await unlink(temp);
      }
    },
    async read(gid) {
      try {
        const path = join(directory, gidSchema.parse(gid));
        return Metadata.parse(JSON.parse(await readFile(path, 'utf8')));
      } catch (error) {
        if (typeof error === 'object' && error !== null && 'code' in error && error.code === 'ENOENT') return undefined;
        throw error;
      }
    },
  };
}

export interface SupervisorFence {
  // True only after allocation is fenced for this GID and the exact sender incarnation has
  // irreversibly lost every write capability. A timeout, PID, or IPC disconnect is insufficient.
  confirmSenderDead(metadata: DispatchMetadata): Promise<boolean>;
}

export function createDispatchRecovery(config: {
  pool: ConnectionPool; scope: DispatchScope; journal: DispatchJournal; fence?: SupervisorFence;
}) {
  const scope = DispatchScope.parse(config.scope);
  return async (gid: string, signal: AbortSignal): Promise<'resolved' | 'absent' | 'held'> => {
    if (signal.aborted || !gidSchema.safeParse(gid).success || !config.fence) return 'held';
    try {
      const row = Metadata.safeParse(await config.journal.read(gid)).data;
      if (!row || row.gid !== gid || row.deployId !== scope.deployId || row.runId !== scope.runId
        || row.instanceId !== scope.instanceId || row.database !== scope.database || row.owner !== scope.owner) return 'held';
      signal.throwIfAborted();
      if (await config.fence.confirmSenderDead(Object.freeze(row)) !== true) return 'held';
      return await withConnection(config.pool, async sql => {
        const { rows } = await sql.query(`SELECT current_database()::text AS db, session_user::text AS login,
          current_user::text AS role, p.database::text AS prepared_db, p.owner::text AS prepared_owner,
          p."transaction"::text AS prepared_xid, pg_xact_status($2::xid8) AS xid_status
          FROM (SELECT 1) AS session LEFT JOIN pg_prepared_xacts p ON p.gid = $1`, [gid, row.xid]);
        const actual = rows[0];
        if (actual?.db !== row.database || actual.login !== row.owner || actual.role !== row.owner) return 'held';
        if (actual.prepared_xid === null) {
          // The original backend might still be processing PREPARE. Reconcile again after it settles.
          return actual.xid_status === 'aborted' || actual.xid_status === 'committed' ? 'absent' : 'held';
        }
        if (actual.prepared_db !== row.database || actual.prepared_owner !== row.owner
          || actual.prepared_xid !== BigInt.asUintN(32, BigInt(row.xid)).toString()) return 'held';
        signal.throwIfAborted();
        await sql.query(preparedStatement('ROLLBACK PREPARED', gid));
        return 'resolved';
      }, signal);
    } catch {
      // Includes ambiguous resolution ACK. A later sweep observes PostgreSQL again.
      return 'held';
    }
  };
}
