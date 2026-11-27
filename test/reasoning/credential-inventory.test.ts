import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { CredentialInventory } from '../../src/launcher/credential-inventory.ts';

const exec = Object.getOwnPropertyDescriptor(DatabaseSync.prototype, 'exec')?.value as DatabaseSync['exec'];

function stateDirectory(t: TestContext) {
  const state = mkdtempSync(join(tmpdir(), 'v2-owner-acquire-'));
  t.after(() => rmSync(state, { recursive: true, force: true }));
  return state;
}

void test('credential acquisition retries a real SQLITE_BUSY after closing the failed connection', t => {
  const state = stateDirectory(t);
  const blocker = new DatabaseSync(join(state, '.owner.sqlite'));
  t.after(() => { if (blocker.isOpen) blocker.close(); });
  blocker.exec('BEGIN EXCLUSIVE');

  let attempts = 0;
  const begin = t.mock.method(DatabaseSync.prototype, 'exec', function (this: DatabaseSync, sql: string) {
    if (sql !== 'BEGIN EXCLUSIVE' || ++attempts !== 1) return exec.call(this, sql);
    try {
      exec.call(this, sql);
    } catch (error) {
      assert.ok(error instanceof Error && 'errcode' in error);
      assert.equal(error.errcode, 5);
      blocker.close();
      throw error;
    }
    assert.fail('first BEGIN EXCLUSIVE must see the real blocker');
  });
  const wait = Atomics.wait;
  const sleep = t.mock.method(Atomics, 'wait', (buffer: Int32Array, index: number, value: number, delay?: number) => {
    const busyConnection = begin.mock.calls[0]?.this;
    assert.ok(busyConnection instanceof DatabaseSync);
    assert.equal(busyConnection.isOpen, false, 'close the failed connection before sleeping');
    return wait(buffer, index, value, delay);
  });

  assert.doesNotThrow(() => new CredentialInventory(state));
  assert.equal(attempts, 2);
  assert.equal(sleep.mock.callCount(), 1);
});

void test('legacy marker rejects acquisition once and releases the transaction', t => {
  const state = stateDirectory(t);
  writeFileSync(join(state, '.owner.lock'), '');
  const exec = t.mock.method(DatabaseSync.prototype, 'exec');
  const sleep = t.mock.method(Atomics, 'wait');
  assert.throws(() => new CredentialInventory(state), /^Error: credential_state_locked$/);
  assert.equal(exec.mock.calls.filter(call => call.arguments[0] === 'BEGIN EXCLUSIVE').length, 1);
  assert.equal(sleep.mock.callCount(), 0);

  const probe = new DatabaseSync(join(state, '.owner.sqlite'));
  try {
    probe.exec('BEGIN EXCLUSIVE');
  } finally {
    probe.close();
  }
});

void test('credential acquisition propagates a non-BUSY SQLite error and closes its connection', t => {
  let sqliteError: unknown;
  const begin = t.mock.method(DatabaseSync.prototype, 'exec', function (this: DatabaseSync, sql: string) {
    if (sql !== 'BEGIN EXCLUSIVE') return exec.call(this, sql);
    try {
      exec.call(this, 'SELECT * FROM missing_table');
    } catch (error) {
      sqliteError = error;
      throw error;
    }
  });
  const sleep = t.mock.method(Atomics, 'wait');
  assert.throws(() => new CredentialInventory(stateDirectory(t)), (error: unknown) => {
    assert.ok(error instanceof Error && 'errcode' in error);
    assert.equal(error.errcode, 1);
    assert.equal(error, sqliteError);
    return true;
  });
  assert.equal(begin.mock.callCount(), 1);
  assert.equal(sleep.mock.callCount(), 0);
  const failedConnection = begin.mock.calls[0]?.this;
  assert.ok(failedConnection instanceof DatabaseSync);
  assert.equal(failedConnection.isOpen, false);
});
