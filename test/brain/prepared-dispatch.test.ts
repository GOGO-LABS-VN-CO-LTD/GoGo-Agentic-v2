import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { createDispatchRecovery, dispatchGid, fileDispatchJournal } from '../../src/brain/dispatch-recovery.ts';
import type { DispatchMetadata } from '../../src/brain/dispatch-recovery.ts';
import { createPreparedDispatch } from '../../src/brain/prepared-dispatch.ts';
import type { ConnectionPool, Sql } from '../../src/persistence/postgres.ts';

const scope = { database: 'test', owner: 'ingress', deployId: randomUUID(), runId: randomUUID(), instanceId: randomUUID() };
const sender = { senderId: randomUUID(), cgroup: '/fixture/sender' };
const gid = dispatchGid(scope, sender.senderId);
const metadata = { ...scope, ...sender, gid, xid: '4294967316' };
const result = (rows: Record<string, unknown>[] = [], command?: string) => ({
  rows, rowCount: rows.length, ...(command && { command }),
});

function pool(query: Sql['query'], release: (destroy?: boolean) => void = () => undefined): ConnectionPool {
  return { connect: () => Promise.resolve({ query, release }), end: () => Promise.resolve() };
}

void test('PREPARE ACK gates arm and an ambiguous ACK takes the connection out of the pool', async t => {
  for (const ack of ['PREPARE', 'ROLLBACK', 'lost'] as const) await t.test(ack, async sub => {
    const events: string[] = [];
    const dispatch = createPreparedDispatch({
      pool: pool(statement => {
        if (statement.includes('pg_try_advisory_xact_lock')) return Promise.resolve(result([{ reserved: true }]));
        if (statement.startsWith('SELECT')) return Promise.resolve(result([{
          xid: metadata.xid, db: scope.database, login: scope.owner, role: scope.owner, capacity: 8,
        }]));
        events.push(statement.split("'")[0]!.trim());
        if (statement.startsWith('PREPARE TRANSACTION') && ack === 'lost') return Promise.reject(new Error('ack_lost'));
        return Promise.resolve(result([], statement.startsWith('PREPARE TRANSACTION') ? ack : 'OK'));
      }, destroy => { events.push(destroy ? 'destroy' : 'reuse'); }),
      scope, maxInFlight: 1, allocateSender: () => Promise.resolve(sender),
      journal: {
        record(row) { assert.deepEqual(row, metadata); events.push('journal'); return Promise.resolve(); },
        read: () => Promise.resolve(undefined),
      },
    });
    const send = () => dispatch.run(() => Promise.resolve({
      close() { events.push('close'); },
      arm() { events.push('arm'); return Promise.resolve('handed-off'); },
    }), sub.signal);
    const prefix = ['BEGIN ISOLATION LEVEL READ COMMITTED', 'SET LOCAL ROLE v2_brain_ingress',
      'RESET ROLE', 'journal', 'PREPARE TRANSACTION'];
    if (ack === 'PREPARE') {
      assert.equal(await send(), 'handed-off');
      assert.deepEqual(events, [...prefix, 'arm', 'COMMIT PREPARED', 'reuse']);
    } else {
      await assert.rejects(send());
      assert.deepEqual(events, [...prefix, 'destroy']);
    }
  });
});

void test('caller abort after PREPARE ACK waits for sender close before resolution', async t => {
  for (const closeFails of [false, true]) await t.test(closeFails ? 'close throws' : 'close succeeds', async () => {
    const events: string[] = [];
    const caller = new AbortController();
    let released = false;
    let armed!: () => void;
    const ready = new Promise<void>(resolve => { armed = resolve; });
    const dispatch = createPreparedDispatch({
      pool: pool(statement => {
        if (released) return Promise.reject(new Error('connection_released'));
        if (statement.includes('pg_current_xact_id')) return Promise.resolve(result([{
          xid: metadata.xid, db: scope.database, login: scope.owner, role: scope.owner, capacity: 8,
        }]));
        if (statement.includes('pg_try_advisory_xact_lock')) return Promise.resolve(result([{ reserved: true }]));
        if (statement.startsWith('PREPARE TRANSACTION')) return Promise.resolve(result([], 'PREPARE'));
        if (statement.startsWith('ROLLBACK PREPARED')) events.push('rollback');
        return Promise.resolve(result());
      }, () => { released = true; events.push('release'); }),
      scope, maxInFlight: 1, allocateSender: () => Promise.resolve(sender),
      journal: { record: () => Promise.resolve(), read: () => Promise.resolve(undefined) },
    });
    const active = dispatch.run(() => Promise.resolve({
      close() {
        events.push('close');
        if (closeFails) throw new Error('fixture_close_failed');
      },
      arm() { armed(); return new Promise<never>(() => undefined); },
    }), caller.signal);
    await ready;
    caller.abort(new Error('fixture_caller_abort'));
    await assert.rejects(active);
    assert.deepEqual(events, closeFails ? ['close', 'release'] : ['close', 'rollback', 'release']);
  });
});

void test('D2b-2 managers use the same PostgreSQL slot before staging a claim', async t => {
  let reserved = false;
  const checkouts = () => pool(statement => {
    if (statement.includes('pg_current_xact_id')) return Promise.resolve(result([{
      xid: metadata.xid, db: scope.database, login: scope.owner, role: scope.owner, capacity: 8,
    }]));
    if (statement.includes('pg_try_advisory_xact_lock')) {
      if (reserved) return Promise.resolve(result([{ reserved: false }]));
      reserved = true;
      return Promise.resolve(result([{ reserved: true }]));
    }
    return Promise.resolve(result([], statement.startsWith('PREPARE TRANSACTION') ? 'PREPARE' : 'OK'));
  });
  const make = () => createPreparedDispatch({ pool: checkouts(), scope, maxInFlight: 1,
    allocateSender: () => Promise.resolve(sender),
    journal: { record: () => Promise.resolve(), read: () => Promise.resolve(undefined) },
  });
  let started!: () => void;
  let resume!: () => void;
  const claimed = new Promise<void>(resolve => { started = resolve; });
  const paused = new Promise<void>(resolve => { resume = resolve; });
  const active = make().run(async () => {
    started();
    await paused;
    return { close() {}, arm: () => Promise.resolve() };
  }, t.signal);
  await claimed;
  let excessClaims = 0;
  try {
    const excess = await make().run(() => {
      excessClaims++;
      return Promise.resolve({ close() {}, arm: () => Promise.resolve() });
    }, t.signal).catch((error: unknown) => error);
    assert.equal(excessClaims, 0);
    assert.match(String(excess), /brain_read_unavailable/);
  } finally {
    resume();
    await active;
  }
});

void test('D2b-2 recovery makes an ambiguous GID slot reusable', async t => {
  let prepared = false;
  let held = false;
  let loseAck = true;
  let rollbacks = 0;
  const pg = pool(statement => {
    if (statement.includes('pg_current_xact_id')) return Promise.resolve(result([{
      xid: metadata.xid, db: scope.database, login: scope.owner, role: scope.owner, capacity: 8,
    }]));
    if (statement.includes('pg_try_advisory_xact_lock')) {
      const reserved = !held;
      held = true;
      return Promise.resolve(result([{ reserved }]));
    }
    if (statement.includes('pg_prepared_xacts')) return Promise.resolve(result([{
      db: scope.database, login: scope.owner, role: scope.owner, prepared_db: scope.database,
      prepared_owner: scope.owner, prepared_xid: prepared ? '20' : null, xid_status: prepared ? 'in progress' : 'aborted',
    }]));
    if (statement.startsWith('PREPARE TRANSACTION')) {
      prepared = true;
      if (loseAck) {
        loseAck = false;
        return Promise.reject(new Error('ack_lost'));
      }
      return Promise.resolve(result([], 'PREPARE'));
    }
    if (statement.startsWith('ROLLBACK PREPARED')) rollbacks++;
    if (/^(?:COMMIT|ROLLBACK) PREPARED /.test(statement)) {
      held = false;
      prepared = false;
    }
    return Promise.resolve(result());
  });
  const journal = { record: () => Promise.resolve(), read: () => Promise.resolve(metadata) };
  const dispatch = createPreparedDispatch({
    pool: pg, scope, journal, maxInFlight: 1,
    allocateSender: () => Promise.resolve(loseAck ? sender : { ...sender, senderId: randomUUID() }),
  });
  const recover = createDispatchRecovery({ pool: pg, scope, journal, fence: {
    confirmSenderDead: () => Promise.resolve(true),
  } });
  await assert.rejects(dispatch.run(() => Promise.resolve({
    close() {}, arm: () => assert.fail('uncertain PREPARE cannot arm'),
  }), t.signal), /ack_lost/);
  await assert.rejects(dispatch.run(() => assert.fail('unresolved GID holds the slot'), t.signal),
    { message: 'brain_read_unavailable' });
  assert.equal(await recover(gid, t.signal), 'resolved');
  assert.equal(await recover(gid, t.signal), 'absent');
  assert.equal(rollbacks, 1);
  assert.equal(await dispatch.run(() => Promise.resolve({ close() {}, arm: () => Promise.resolve('accepted') }),
    t.signal).catch((error: unknown) => error instanceof Error ? error.message : error), 'accepted',
  'next dispatch can use the reconciled slot');
});

void test('dispatch journal distinguishes missing metadata from corrupt on-disk metadata', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'prepared-dispatch-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const journal = fileDispatchJournal(dir);
  assert.equal(await journal.read(gid), undefined);
  await journal.record(metadata);
  assert.deepEqual(await journal.read(gid), metadata);
  await writeFile(join(dir, gid), JSON.stringify({ ...metadata, xid: Number(metadata.xid) }));
  await assert.rejects(journal.read(gid), { name: 'ZodError' });
});

void test('recovery matches journal, instance, owner, database and XID only after a sender fence', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'prepared-dispatch-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const journal = fileDispatchJournal(dir);
  await journal.record(metadata);
  await assert.rejects(journal.record(metadata), { code: 'EEXIST' });
  assert.deepEqual(await journal.read(gid), metadata);

  let dead = false;
  let resolves = 0;
  let catalog = { db: scope.database, login: scope.owner, role: scope.owner, prepared_db: scope.database,
    prepared_owner: scope.owner, prepared_xid: '20' as string | null, xid_status: 'in progress' };
  const resolver = pool(statement => {
    if (statement.startsWith('SELECT')) return Promise.resolve(result([catalog]));
    assert.equal(statement, "ROLLBACK PREPARED '" + gid + "'");
    resolves++;
    catalog = { ...catalog, prepared_xid: null, xid_status: 'aborted' };
    return Promise.resolve(result());
  });
  const fence = { confirmSenderDead(row: DispatchMetadata) {
    assert.deepEqual(row, metadata);
    return Promise.resolve(dead);
  } };
  const recover = createDispatchRecovery({ scope, pool: resolver, journal, fence });
  assert.equal(await createDispatchRecovery({ scope, pool: resolver, journal })(gid, t.signal), 'held');
  assert.equal(await recover(gid, t.signal), 'held');
  dead = true;
  assert.equal(await createDispatchRecovery({ scope: { ...scope, instanceId: randomUUID() },
    pool: resolver, journal, fence })(gid, t.signal), 'held');
  assert.equal(await recover('foreign', t.signal), 'held');
  assert.equal(await recover(dispatchGid(scope, randomUUID()), t.signal), 'held');
  const original = catalog;
  for (const bad of [{ db: 'foreign' }, { login: 'foreign' }, { prepared_db: 'foreign' }, { prepared_owner: 'foreign' },
    { prepared_xid: '21' }, { prepared_xid: null }]) {
    catalog = { ...original, ...bad };
    assert.equal(await recover(gid, t.signal), 'held');
  }
  assert.equal(resolves, 0);
  catalog = original;
  assert.equal(await recover(gid, t.signal), 'resolved');
  assert.equal(await recover(gid, t.signal), 'absent');
  assert.equal(resolves, 1);
});
