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

// Two-int advisory keys have a separate key space from the bigint dispatch fence keys.
const dispatchSlotNamespace = 0x44326232; // D2b2
const preparedCommandTimeoutMs = 5_000;

async function reserveSlot(sql: Sql, capacity: number, signal: AbortSignal): Promise<void> {
  // All ingress replicas on this database share the same slots. PREPARE transfers
  // the transaction lock to the GID. PostgreSQL releases it once when the XID ends,
  // including resolution on another backend or rollback when PREPARE never took effect.
  for (let slot = 1; slot <= capacity; slot++) {
    signal.throwIfAborted();
    const { rows } = await sql.query('SELECT pg_try_advisory_xact_lock($1::int, $2::int) AS reserved',
      [dispatchSlotNamespace, slot]);
    if (rows[0]?.reserved === true) return;
  }
  throw new BrainIssuanceFailure('unavailable');
}

export function createPreparedDispatch(config: {
  pool: ConnectionPool; scope: DispatchScope; journal: DispatchJournal; maxInFlight: number;
  allocateSender(signal: AbortSignal): Promise<DispatchSender>;
}) {
  const scope = DispatchScope.parse(config.scope);
  const { maxInFlight } = config;
  if (!Number.isInteger(maxInFlight) || maxInFlight < 1 || maxInFlight > 2_147_483_647) {
    throw new Error('dispatch_invalid_capacity');
  }

  async function run<T>(stage: (sql: Sql, xid: string, sender: DispatchSender,
    signal: AbortSignal) => Promise<Handoff<T>>, signal: AbortSignal): Promise<T> {
    signal.throwIfAborted();
    const checkout = new AbortController();
    const cancelCheckout = () => checkout.abort(signal.reason);
    signal.addEventListener('abort', cancelCheckout, { once: true });
    try {
      return await withConnection(config.pool, async sql => {
        const lost = new AbortController();
        void sql.failure?.catch(() => lost.abort());
        const call = AbortSignal.any([signal, lost.signal]);
        await sql.query('BEGIN ISOLATION LEVEL READ COMMITTED');
        let ordinaryTransaction = true;
        try {
          const { rows: [session] } = await sql.query(`SELECT pg_current_xact_id()::text AS xid,
            current_database()::text AS db, session_user::text AS login, current_user::text AS role,
            current_setting('max_prepared_transactions')::int AS capacity`);
          if (session?.db !== scope.database || session.login !== scope.owner || session.role !== scope.owner
            || typeof session.xid !== 'string' || typeof session.capacity !== 'number'
            || maxInFlight >= session.capacity) throw new BrainIssuanceFailure('unavailable');

          await reserveSlot(sql, maxInFlight, call);
          const sender = Object.freeze(DispatchSender.parse(await untilAborted(config.allocateSender(call), call)));
          const gid = dispatchGid(scope, sender.senderId);
          await sql.query('SET LOCAL ROLE v2_brain_ingress');
          call.throwIfAborted();
          const handoff = await stage(sql, session.xid, sender, call);
          await sql.query('RESET ROLE');
          call.throwIfAborted();
          await config.journal.record({ ...scope, ...sender, gid, xid: session.xid });
          call.throwIfAborted();
          // From submission onward, cancellation stops the sender but cannot retire
          // the checkout. PREPARE may already be durable before we receive its ACK.
          signal.removeEventListener('abort', cancelCheckout);
          // Even an error can mean PG persisted the transaction before the ACK was lost.
          ordinaryTransaction = false;
          const ack = await untilAborted(sql.query(preparedStatement('PREPARE TRANSACTION', gid)),
            AbortSignal.timeout(preparedCommandTimeoutMs));
          // pg exposes the first word of the command tag. PG can instead return ROLLBACK.
          if (ack.command !== 'PREPARE') throw new BrainIssuanceFailure('unavailable');
          let result: T;
          try {
            call.throwIfAborted();
            result = await untilAborted(handoff.arm(call), call);
          } catch (error) {
            // If close or rollback fails, the durable entry goes through fenced recovery.
            handoff.close();
            await untilAborted(sql.query(preparedStatement('ROLLBACK PREPARED', gid)),
              AbortSignal.timeout(preparedCommandTimeoutMs));
            throw error;
          }
          try {
            await untilAborted(sql.query(preparedStatement('COMMIT PREPARED', gid)),
              AbortSignal.timeout(preparedCommandTimeoutMs));
          } catch {
            throw new UnknownDispatchOutcome();
          }
          return result;
        } catch (error) {
          if (ordinaryTransaction && !call.aborted) await sql.query('ROLLBACK').catch(() => undefined);
          throw error;
        }
      }, checkout.signal);
    } finally {
      signal.removeEventListener('abort', cancelCheckout);
    }
  }
  return { run, pool: config.pool };
}

export type PreparedDispatch = ReturnType<typeof createPreparedDispatch>;
