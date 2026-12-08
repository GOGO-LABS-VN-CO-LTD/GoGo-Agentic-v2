import assert from 'node:assert/strict';
import childProcess from 'node:child_process';
import type { ExecFileOptionsWithStringEncoding } from 'node:child_process';
import { realpath } from 'node:fs/promises';
import { syncBuiltinESMExports } from 'node:module';
import os from 'node:os';
import { test } from 'node:test';
import { runPilotCli } from '../../tools/g5-pilot.ts';

void test('F-03 pilot CLI preflights the exact execution daemon readback as gogo-runtime', async t => {
  const operator = os.userInfo();
  const account = t.mock.method(os, 'userInfo', () => ({ ...operator, username: 'gogo-runtime' }));
  const binary = await realpath(process.execPath);
  const previous = { binary: process.env.G5_PILOT_DOCKER_BINARY, daemon: process.env.G5_DAEMON_ID };
  process.env.G5_PILOT_DOCKER_BINARY = process.execPath;
  process.env.G5_DAEMON_ID = 'execution-daemon';
  t.after(() => {
    t.mock.restoreAll();
    syncBuiltinESMExports();
    for (const [key, value] of Object.entries({ G5_PILOT_DOCKER_BINARY: previous.binary, G5_DAEMON_ID: previous.daemon })) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  });
  let daemon: string | undefined = 'execution-daemon';
  const spawn = t.mock.method(childProcess, 'execFile', (file: string, args: string[], options: ExecFileOptionsWithStringEncoding,
    callback: (error: Error | null, stdout: string, stderr: string) => void) => {
    assert.equal(file, '/usr/bin/sudo');
    assert.deepEqual(args, ['-n', '-H', '-u', 'gogo-exec', '--', binary,
      '--host', 'unix:///Users/gogo-exec/.colima/g5/docker.sock', 'info', '--format', '{{.ID}}']);
    assert.deepEqual(options, { env: { PATH: '/usr/bin:/bin' }, encoding: 'utf8', timeout: 1_000, maxBuffer: 4_096 });
    callback(daemon ? null : new Error('sudo denied'), daemon ? daemon + '\n' : '', '');
  });
  syncBuiltinESMExports();
  const preflight = () => runPilotCli(['execution-preflight']);
  assert.deepEqual(await preflight(), { daemonId: 'execution-daemon' });
  daemon = 'wrong-daemon';
  await assert.rejects(preflight(), { message: 'pilot_execution_daemon' });
  daemon = undefined;
  await assert.rejects(preflight(), { message: 'pilot_execution_probe' });
  const calls = spawn.mock.callCount();
  account.mock.mockImplementation(() => ({ ...operator, username: 'gogo-exec' }));
  await assert.rejects(preflight(), { message: 'pilot_execution_runtime' });
  assert.equal(spawn.mock.callCount(), calls);
});
