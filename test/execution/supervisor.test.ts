import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { armGate, parseStat, SUPERVISOR_EXIT } from '../../src/execution/internal/supervisor.ts';

const supervisorEntry = fileURLToPath(new URL('../../src/execution/internal/supervisor.ts', import.meta.url));
const forbidProcessAccess = `data:text/javascript,${encodeURIComponent(`
  import fs from 'node:fs';
  import { syncBuiltinESMExports } from 'node:module';
  const readFile = fs.readFileSync;
  const readDir = fs.readdirSync;
  const forbid = () => {
    process.stderr.write('unexpected process lookup or signal');
    process.exit(99);
  };
  fs.readFileSync = (path, ...args) => typeof path === 'string' && path.startsWith('/proc/')
    ? forbid() : readFile(path, ...args);
  fs.readdirSync = (path, ...args) => path === '/proc' ? forbid() : readDir(path, ...args);
  process.kill = forbid;
  syncBuiltinESMExports();
`)}`;

for (const [name, argv] of [
  ['unknown signal', ['signal', 'STOP', '2', '12345']],
  ['inherited signal key', ['signal', 'constructor', '2', '12345']],
  ['missing signal argument', ['signal', 'TERM', '2']],
  ['extra signal argument', ['signal', 'TERM', '2', '12345', 'extra']],
  ['extra state argument', ['state', 'extra']],
  ['extra inventory argument', ['inventory', 'extra']],
] as const) {
  void test(`supervisor CLI rejects ${name} before process lookup or signal delivery`, () => {
    const result = spawnSync(process.execPath, [
      '--disable-warning=ExperimentalWarning', '--experimental-strip-types',
      '--import', forbidProcessAccess, supervisorEntry, ...argv,
    ], { encoding: 'utf8', timeout: 5_000 });
    assert.ifError(result.error);
    assert.equal(result.status, SUPERVISOR_EXIT.usage, result.stderr);
    assert.equal(result.stdout, '');
  });
}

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
