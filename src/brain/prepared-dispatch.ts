import { untilAborted, withConnection } from '../persistence/postgres.ts';
import type { ConnectionPool, Sql } from '../persistence/postgres.ts';
import { DispatchScope, DispatchSender, dispatchGid, preparedStatement } from './dispatch-recovery.ts';
import type { DispatchJournal } from './dispatch-recovery.ts';
import { BrainIssuanceFailure } from './issuance-outcome.ts';

// The RPC boundary filters this internal outcome to unavailable.
export class UnknownDispatchOutcome extends BrainIssuanceFailure {
  constructor() { super('unavailable'); }
}

type Handoff<T> = {
  // A successful handoff has already revoked further writes while leaving reads available.
  arm(signal: AbortSignal): Promise<T>;
  // Synchronously revoke write capability and discard pending bytes before releasing the fence.
  close(): void;
};

export function createPreparedDispatch(config: {
  pool: ConnectionPool; scope: DispatchScope; journal: DispatchJournal; maxInFlight: number;
  allocateSender(signal: AbortSignal): Promise<DispatchSender>;
}) {
  const scope = DispatchScope.parse(config.scope);
  const { maxInFlight } = config;
  if (!Number.isSafeInteger(maxInFlight) || maxInFlight < 1) throw new Error('dispatch_invalid_capacity');
  let reserved = 0;

  async function run<T>(stage: (sql: Sql, xid: string, sender: DispatchSender,
    signal: AbortSignal) => Promise<Handoff<T>>, signal: AbortSignal): Promise<T> {
    signal.throwIfAborted();
    if (reserved >= maxInFlight) throw new BrainIssuanceFailure('unavailable');
    reserved++;
    let needsRecovery = false;
    try {
      const sender = Object.freeze(DispatchSender.parse(await untilAborted(config.allocateSender(signal), signal)));
      const gid = dispatchGid(scope, sender.senderId);
      return await withConnection(config.pool, async sql => {
        const lost = new AbortController();
        void sql.failure?.catch(() => lost.abort());
        const call = AbortSignal.any([signal, lost.signal]);
        await sql.query('BEGIN ISOLATION LEVEL READ COMMITTED');
        let ordinaryTransaction = true;
        try {
          const { rows: [session] } = await sql.query(`SELECT pg_current_xact_id()::text AS xid,
            current_database()::text AS db, session_user::text AS login, current_user::text AS role`);
          if (session?.db !== scope.database || session.login !== scope.owner || session.role !== scope.owner
            || typeof session.xid !== 'string') throw new BrainIssuanceFailure('unavailable');

          await sql.query('SET LOCAL ROLE v2_brain_ingress');
          call.throwIfAborted();
          const handoff = await stage(sql, session.xid, sender, call);
          await sql.query('RESET ROLE');
          call.throwIfAborted();
          await config.journal.record({ ...scope, ...sender, gid, xid: session.xid });
          call.throwIfAborted();
          // Even an error can mean PG persisted the transaction before the ACK was lost.
          ordinaryTransaction = false;
          needsRecovery = true;
          const ack = await sql.query(preparedStatement('PREPARE TRANSACTION', gid));
          // pg exposes the first word of the command tag. PG can instead return ROLLBACK.
          if (ack.command !== 'PREPARE') throw new BrainIssuanceFailure('unavailable');
          let result: T;
          try {
            call.throwIfAborted();
            result = await untilAborted(handoff.arm(call), call);
          } catch (error) {
            handoff.close();
            await sql.query(preparedStatement('ROLLBACK PREPARED', gid));
            needsRecovery = false;
            throw error;
          }
          try {
            await sql.query(preparedStatement('COMMIT PREPARED', gid));
          } catch {
            throw new UnknownDispatchOutcome();
          }
          needsRecovery = false;
          return result;
        } catch (error) {
          if (ordinaryTransaction && !call.aborted) await sql.query('ROLLBACK').catch(() => undefined);
          throw error;
        }
      }, signal);
    } finally {
      // Ambiguous entries keep their share of this supervisor's quota until the instance is fenced.
      if (!needsRecovery) reserved--;
    }
  }
  return { run, pool: config.pool };
}

export type PreparedDispatch = ReturnType<typeof createPreparedDispatch>;
