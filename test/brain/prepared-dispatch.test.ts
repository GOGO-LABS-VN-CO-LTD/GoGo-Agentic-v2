import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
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
        if (statement.startsWith('SELECT')) return Promise.resolve(result([{
          xid: metadata.xid, db: scope.database, login: scope.owner, role: scope.owner,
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
      await assert.rejects(send(), { message: 'brain_read_unavailable' });
      assert.deepEqual(events, [...prefix, 'destroy'], 'unresolved capacity is held before claim');
    }
  });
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
