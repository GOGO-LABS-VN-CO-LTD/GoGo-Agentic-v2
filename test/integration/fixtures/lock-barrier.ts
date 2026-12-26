import assert from 'node:assert/strict';
import { setTimeout as delay } from 'node:timers/promises';
import type { ConnectionPool, Sql } from '../../../src/persistence/postgres.ts';
import { withConnection } from '../../../src/persistence/postgres.ts';

// Transaction barriers for the revoke-vs-dispatch cases (tgp1b-revoke-cas-design.md). A holder parks inside its open
// transaction until released. The observer (the one-connection admin pool, which no racer uses) reads which backends wait
// on the holder through `pg_blocking_pids`. The holder, its waiters and the observer are separate connections: a racer
// on the observer's pool would wait for that pool, never for the holder.
export type Held = { label: string; pid: Promise<number>; release: () => void; hook: (sql: Sql) => Promise<void> };
export function holdInTransaction(label: string): Held {
  let release!: () => void;
  const released = new Promise<void>(resolve => { release = resolve; });
  let reached!: (pid: number) => void;
  const pid = new Promise<number>(resolve => { reached = resolve; });
  return { label, pid, release, hook: async sql => {
    reached(Number((await sql.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid));
    await released;
  } };
}

// A racing call whose outcome is awaited later: a rejection is observed at once, so a failed step never surfaces as an
// unhandled rejection.
export function pending<T>(work: Promise<T>): Promise<T> {
  void work.catch(() => undefined);
  return work;
}

// Waits a bounded number of polls (well inside the 15 s idle-in-transaction budget) for the holder's pid. Not reached:
// the holder is released, the racers are drained, and the step fails with its label.
export async function holderPid(held: Held, racers: readonly Promise<unknown>[] = [], polls = 120) {
  const pid = await Promise.race([held.pid, delay(polls * 25).then(() => undefined)]);
  if (pid === undefined) {
    held.release();
    await Promise.allSettled(racers);
    assert.fail(`${held.label}: the holder never reached its barrier`);
  }
  return pid;
}

// The backends blocked by the holder, once at least `count` are. Not observed within `polls`: release, drain, fail.
export async function blockedBy(admin: ConnectionPool, held: Held, holder: number, racers: readonly Promise<unknown>[],
  step: string, count = 1, polls = 120) {
  let pids: number[] = [];
  for (let poll = 0; poll < polls; poll += 1) {
    pids = await withConnection(admin, async sql => (await sql.query(
      'SELECT pid FROM pg_stat_activity WHERE $1::int = ANY(pg_blocking_pids(pid)) ORDER BY pid', [holder])).rows.map(row => Number(row.pid)));
    if (pids.length >= count) return pids;
    await delay(25);
  }
  held.release();
  await Promise.allSettled(racers);
  return assert.fail(`${held.label} / ${step}: expected ${count} backend(s) blocked by ${holder}, saw [${pids.join(',')}] after ${polls} polls`);
}
