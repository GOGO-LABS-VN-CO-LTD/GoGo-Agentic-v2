// #576 B1 F-05 decision 3 barriers: arrived -> release, controlled from outside the candidate image with PostgreSQL
// table locks held by oracle sessions. A lock is chosen so the steps before the boundary run unhindered and the
// target statement blocks; `arrived` is proven from pg_stat_activity + pg_blocking_pids (the exact candidate backend
// waits on the exact oracle holder) before anything is released. Nothing here changes a clock, token, SQL result,
// receipt, authentication or retrieval: the oracle only delays (holds a lock), releases (commits) or kills
// (pg_terminate_backend / closing a receiver). Every wait has a watchdog shorter than the gate's asyncpg
// command_timeout (30 s) and the pools' statement_timeout (30 s); a missed barrier fails the cell and releases.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { postgresPool } from '../../src/persistence/postgres.ts';
import type { Connection, ConnectionPool } from '../../src/persistence/postgres.ts';
import type { F05Stack } from './brain-f05-stack.ts';

/** Watchdog for one arrival: well under command_timeout = 30 s, leaving room for release, ACK and reconciliation. */
export const barrierArrivalMs = 12_000;
/** The longest any oracle lock may be held; the late cells size their deadline D to stay below it. */
export const barrierHoldCapMs = 22_000;

export type LedgerTable = 'brain_receiver_reservations' | 'brain_admission_spends' | 'brain_execution_receipts';
export type LockMode = 'SHARE' | 'SHARE ROW EXCLUSIVE' | 'EXCLUSIVE' | 'ACCESS EXCLUSIVE';

/** One candidate backend observed waiting on a heavyweight lock, with the pids that block it. */
export type Arrival = Readonly<{
  pid: number; user: string; application: string; blockers: number[]; waitingOn: string | null;
  statement: string; observedAt: number;
}>;

/** Which candidate backend: its login (receiver) or application_name (gate), and a fragment of its top-level query. */
export type BackendMatch = Readonly<{ user?: string; application?: string; statement: string; pid?: number }>;

const pause = (ms: number) => new Promise<void>(resolve => setTimeout(resolve, ms));

async function observe(session: Connection, match: BackendMatch, blocker: number): Promise<Arrival | undefined> {
  // pg_stat_activity is snapshotted per transaction; the holder polls inside its open transaction.
  await session.query('SELECT pg_stat_clear_snapshot()');
  const { rows } = await session.query(`SELECT a.pid, a.usename::text AS usename, a.application_name, a.query,
      pg_blocking_pids(a.pid) AS blockers,
      (SELECT string_agg(DISTINCT CASE WHEN l.locktype = 'relation' THEN l.relation::regclass::text ELSE l.locktype END, ',')
        FROM pg_locks l WHERE l.pid = a.pid AND NOT l.granted) AS waiting_on
    FROM pg_stat_activity a
    WHERE a.datname = current_database() AND a.wait_event_type = 'Lock' AND a.pid <> pg_backend_pid()
      AND a.query LIKE '%' || $1 || '%' AND ($2::text IS NULL OR a.usename = $2) AND ($3::text IS NULL OR a.application_name = $3)
      AND $4::int = ANY(pg_blocking_pids(a.pid)) AND ($5::int IS NULL OR a.pid = $5)`,
  [match.statement, match.user ?? null, match.application ?? null, blocker, match.pid ?? null]);
  const row = rows[0];
  if (!row) return undefined;
  return {
    pid: Number(row.pid), user: typeof row.usename === 'string' ? row.usename : '',
    application: typeof row.application_name === 'string' ? row.application_name : '',
    blockers: (row.blockers as number[]).map(Number), waitingOn: typeof row.waiting_on === 'string' ? row.waiting_on : null,
    statement: match.statement, observedAt: Date.now(),
  };
}

/**
 * One oracle session holding a table lock inside an open READ COMMITTED transaction. `take` grants at once;
 * `queue` may block (the request then sits in the lock wait queue behind the candidate statement already waiting,
 * which is how a lock is granted exactly when that statement's transaction commits).
 */
export class LockHold {
  private open = true;
  private pending = false;
  private granted: Promise<void> = Promise.resolve();
  private constructor(readonly label: string, readonly pid: number, private readonly session: Connection,
    private readonly takenAt: number) {}

  static async begin(pool: ConnectionPool, label: string): Promise<LockHold> {
    const session = await pool.connect();
    try {
      await session.query('BEGIN ISOLATION LEVEL READ COMMITTED');
      const { rows } = await session.query('SELECT pg_backend_pid() AS pid');
      return new LockHold(label, Number(rows[0]?.pid), session, Date.now());
    } catch (error) {
      session.release(true);
      throw error;
    }
  }

  /** Requests the lock; resolves when granted. Callers that expect a wait keep the promise and observe it. */
  lock(table: LedgerTable, mode: LockMode): Promise<void> {
    this.pending = true;
    // lock_timeout is the backstop: a queued request never outlives the hold cap, even if the cell is abandoned.
    this.granted = this.session.query(`SET LOCAL lock_timeout = ${barrierHoldCapMs}`)
      .then(() => this.session.query(`LOCK TABLE v2.${table} IN ${mode} MODE`))
      .then(() => { this.pending = false; });
    // Observed later through `whenGranted`; an early rejection must not become unhandled.
    this.granted.catch(() => undefined);
    return this.granted;
  }

  async whenGranted(ms = barrierArrivalMs): Promise<void> {
    let timer: NodeJS.Timeout | undefined;
    const watchdog = new Promise<never>((_resolve, reject) => {
      timer = setTimeout(() => reject(new Error(`barrier ${this.label}: lock not granted in ${ms} ms`)), ms);
    });
    try {
      await Promise.race([this.granted, watchdog]);
    } finally {
      clearTimeout(timer);
    }
  }

  /** Polls for `match` blocked by `blocker` (this hold's pid by default), from this session. Watchdog: fail closed. */
  async arrived(match: BackendMatch, blocker = this.pid, ms = barrierArrivalMs): Promise<Arrival> {
    const deadline = Date.now() + ms;
    for (;;) {
      const seen = await observe(this.session, match, blocker);
      if (seen) return seen;
      if (Date.now() >= deadline) throw new Error(`barrier ${this.label}: ${match.statement} never waited on pid ${blocker}`);
      await pause(25);
    }
  }

  /** Keeps the transaction busy (no idle-in-transaction timeout) until `until` (epoch ms), within the hold cap. */
  async holdUntil(until: number): Promise<void> {
    assert.ok(until - this.takenAt < barrierHoldCapMs, `barrier ${this.label}: hold past the ${barrierHoldCapMs} ms cap`);
    while (Date.now() < until) {
      await this.session.query('SELECT 1');
      await pause(Math.min(200, Math.max(1, until - Date.now())));
    }
  }

  /** Runs one statement on the holder session (e.g. pg_terminate_backend), inside its transaction. */
  query(statement: string, parameters: unknown[] = []) {
    return this.session.query(statement, parameters);
  }

  /**
   * Release = COMMIT (the lock was the only effect). Idempotent; a broken session is destroyed. A request still
   * queued is committed once granted (or once lock_timeout cancels it), without blocking the other releases.
   */
  async release(): Promise<number> {
    if (!this.open) return 0;
    this.open = false;
    if (this.pending) {
      void this.granted.then(() => this.session.query('COMMIT'), () => this.session.query('ROLLBACK'))
        .then(() => this.session.release(), () => this.session.release(true));
      return Date.now();
    }
    try {
      await this.session.query('COMMIT');
      this.session.release();
    } catch {
      this.session.release(true);
    }
    return Date.now();
  }
}

/**
 * The oracle's barrier pool: one superuser connection (the holder), counted in the 16-connection process budget.
 * The second, queued hold uses the admin pool's connection, so no cell needs more than these two sessions.
 */
export function f05BarrierPool(stack: F05Stack): ConnectionPool {
  const password = readFileSync(join(stack.runDir, 'secrets', 'pg-admin-password'), 'utf8').trim();
  return postgresPool(`postgres://postgres:${password}@127.0.0.1:${stack.pgPort}/test`, 1, { connectionTimeoutMillis: 5_000 });
}

/**
 * Runs `work` with holds (pushed into `holds` as the cell takes them) that are always released in the order taken,
 * whatever the cell does: a failed cell never leaves a lock behind.
 */
export async function withHolds<T>(holds: LockHold[], work: () => Promise<T>): Promise<T> {
  try {
    return await work();
  } finally {
    for (const hold of holds) await hold.release();
  }
}

export const receiverLogin = 'v2_brain_receiver_fixture';
export const gateApplication = 'gogo-f05-gate';

/** Polls `check` until it returns a value, within `ms`; fails closed with `label`. */
export async function waitFor<T>(label: string, check: () => Promise<T | undefined>, ms = barrierArrivalMs): Promise<T> {
  const deadline = Date.now() + ms;
  for (;;) {
    const value = await check();
    if (value !== undefined) return value;
    if (Date.now() >= deadline) throw new Error(`f05 barrier: ${label} not reached in ${ms} ms`);
    await pause(100);
  }
}

/** True once no backend matching `match` (any state) is left: the candidate statement ended after release. */
export async function statementGone(pool: ConnectionPool, match: BackendMatch, ms = barrierArrivalMs): Promise<void> {
  await waitFor(`${match.statement} to end`, async () => {
    const session = await pool.connect();
    try {
      const { rows } = await session.query(`SELECT count(*)::int AS n FROM pg_stat_activity
        WHERE datname = current_database() AND pid <> pg_backend_pid() AND state = 'active' AND query LIKE '%' || $1 || '%'
          AND ($2::text IS NULL OR usename = $2) AND ($3::text IS NULL OR application_name = $3)`,
      [match.statement, match.user ?? null, match.application ?? null]);
      return rows[0]?.n === 0 ? true : undefined;
    } finally {
      session.release();
    }
  }, ms);
}
