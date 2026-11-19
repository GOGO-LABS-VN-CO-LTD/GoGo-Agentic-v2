import assert from 'node:assert/strict';
import { postgresPool, transaction, withConnection } from '../../../src/persistence/postgres.ts';

const connectionString = await new Promise<unknown>(resolve => { process.once('message', resolve); });
assert.ok(typeof connectionString === 'string');
const pool = postgresPool(connectionString, 1);
try {
  let oldPid: unknown;
  await assert.rejects(withConnection(pool, connection => transaction(connection, async sql => {
    const original = await sql.query("SELECT pg_backend_pid() AS pid, set_config('idle_in_transaction_session_timeout', '250ms', true)");
    oldPid = original.rows[0]?.pid;
    assert.equal(typeof oldPid, 'number');
    await new Promise<void>(() => undefined);
  })), { code: '25P03' });
  const replacement = await withConnection(pool, sql => sql.query('SELECT pg_backend_pid() AS pid'));
  assert.equal(typeof replacement.rows[0]?.pid, 'number');
  assert.notEqual(replacement.rows[0]?.pid, oldPid);
} finally {
  await pool.end();
  process.disconnect?.();
}
