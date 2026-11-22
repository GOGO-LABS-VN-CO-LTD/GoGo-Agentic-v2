import assert from 'node:assert/strict';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { armGate, parseStat } from '../../src/execution/internal/supervisor.ts';

void test('G5S1-F-10 only a successful one-shot resume disarms the watchdog', async () => {
  let expirations = 0;
  const expire = () => { expirations++; };
  const abandoned = armGate(25, expire);
  const released = armGate(25, expire);
  assert.throws(() => abandoned(() => { throw new Error('failed SIGCONT'); }));
  assert.equal(released(() => {}), true);
  assert.equal(released(() => assert.fail('second SIGCONT')), false);
  await delay(60);
  assert.equal(expirations, 1);
  assert.equal(abandoned(() => assert.fail('late SIGCONT')), false);
});

void test('G5S1-F-14 state reads the sequence from the supervisor kernel thread name', () => {
  const fields = 'D 1 2 ' + Array<string>(16).fill('0').join(' ') + ' 12345';
  assert.equal(parseStat('2 (g5-r-312) ' + fields)?.heartbeat, 312);
  assert.equal(parseStat('3 (node) ' + fields)?.heartbeat, null);
});
