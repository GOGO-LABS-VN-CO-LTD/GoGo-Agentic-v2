import { setTimeout as delay } from 'node:timers/promises';
import type { ConnectionPool, Sql } from '../../../src/persistence/postgres.ts';
import { withConnection } from '../../../src/persistence/postgres.ts';

// Transaction barriers for the revoke-vs-dispatch cases (tgp1b-revoke-cas-design.md): a holder parks inside its open
// transaction until released; the observer reads which backends wait on the holder (`pg_blocking_pids`).
export type Held = { pid: Promise<number>; release: () => void; hook: (sql: Sql) => Promise<void> };
export function holdInTransaction(): Held {
  let release!: () => void;
  const released = new Promise<void>(resolve => { release = resolve; });
  let reached!: (pid: number) => void;
  const pid = new Promise<number>(resolve => { reached = resolve; });
  return { pid, release, hook: async sql => {
    reached(Number((await sql.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid));
    await released;
  } };
}

// The backends blocked by `holder`, once at least `count` are; fails after the timeout.
export async function blockedBy(admin: ConnectionPool, holder: number, count = 1, timeoutMs = 15_000) {
  for (let waited = 0; waited < timeoutMs; waited += 25) {
    const pids = await withConnection(admin, async sql => (await sql.query(
      'SELECT pid FROM pg_stat_activity WHERE $1::int = ANY(pg_blocking_pids(pid)) ORDER BY pid', [holder])).rows.map(row => Number(row.pid)));
    if (pids.length >= count) return pids;
    await delay(25);
  }
  throw new Error(`no backend blocked by ${holder}`);
}
