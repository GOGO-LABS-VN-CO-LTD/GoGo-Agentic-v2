import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { PRE_TURN_AUTH_EXIT } from '../../src/launcher/pins.ts';

// Execute the real entry and token reader with a local fixture in place of the read-only tmpfs.
// Record side effects synchronously so a listen followed immediately by exit(77) still fails.
const preload = `
  import fs from 'node:fs';
  import net from 'node:net';
  import childProcess from 'node:child_process';
  import { syncBuiltinESMExports } from 'node:module';
  const directory = '/run/turn-login';
  const tokenPath = directory + (process.env.FIXTURE_COLIMA ? '/provider-auth' : '/provider-token');
  const { existsSync, openSync, fstatSync, statfsSync, mkdirSync, writeSync, constants } = fs;
  const tokenDescriptors = new Set();
  const uid = process.env.FIXTURE_COLIMA ? 502 : 10001;
  const gid = process.env.FIXTURE_COLIMA ? 1000 : 10001;
  process.getuid = process.geteuid = () => uid;
  process.getegid = () => gid;
  fs.existsSync = path => path === tokenPath || existsSync(path);
  fs.statfsSync = path => path === directory ? { type: 0x01021994 } : statfsSync(path);
  fs.openSync = (path, flags, ...args) => {
    if (path !== tokenPath) return openSync(path, flags, ...args);
    if (flags & constants.O_WRONLY) throw Object.assign(new Error('read-only fixture'), { code: 'EROFS' });
    const fd = openSync(process.env.FIXTURE_TOKEN_FILE, flags, ...args);
    tokenDescriptors.add(fd);
    return fd;
  };
  fs.fstatSync = fd => {
    const stat = fstatSync(fd);
    return tokenDescriptors.has(fd) ? Object.assign(stat, { uid: process.env.FIXTURE_WRONG_OWNER ? 10001 : uid, gid }) : stat;
  };
  fs.mkdirSync = (path, ...args) => path.startsWith('/scratch/') ? undefined : mkdirSync(path, ...args);
  net.Server.prototype.listen = function () {
    writeSync(1, 'bridge.listen\\n');
    queueMicrotask(() => this.emit('listening'));
    return this;
  };
  childProcess.spawn = () => {
    writeSync(1, 'cli.spawn\\n');
    throw new Error('fixture blocked CLI');
  };
  syncBuiltinESMExports();
`;

void test('provider entry refuses a custody marker before bridge or CLI', async t => {
  const root = await mkdtemp(join(tmpdir(), 'v2-provider-entry-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const tokenFile = join(root, 'token');
  const entry = fileURLToPath(new URL('../../src/launcher/container-entry.ts', import.meta.url));
  const run = async (token: string) => {
    await writeFile(tokenFile, token, { mode: 0o600 });
    const result = spawnSync(process.execPath, ['--disable-warning=ExperimentalWarning', '--experimental-strip-types',
      '--import', 'data:text/javascript,' + encodeURIComponent(preload), entry, 'agent', 'claude'], {
      encoding: 'utf8', env: { FIXTURE_TOKEN_FILE: tokenFile }, timeout: 5000,
    });
    assert.ifError(result.error);
    assert.equal(result.signal, null);
    return result;
  };
  const control = await run('fixture-' + 'b'.repeat(64));
  assert.equal(control.stdout, 'bridge.listen\ncli.spawn\n', 'the probes must observe both provider side effects');

  const marker = await run('g5-custody-canary-' + 'a'.repeat(64));
  assert.equal(marker.stdout, '', 'provider must refuse the marker before bridge.listen or cli.spawn');
  assert.equal(marker.status, PRE_TURN_AUTH_EXIT);

  const probe = (args: string[], wrongOwner = false) => spawnSync(process.execPath, [
    '--disable-warning=ExperimentalWarning', '--experimental-strip-types',
    '--import', 'data:text/javascript,' + encodeURIComponent(preload), entry, 'credential-probe', ...args,
  ], {
    encoding: 'utf8', env: { FIXTURE_TOKEN_FILE: tokenFile, FIXTURE_COLIMA: '1',
      ...(wrongOwner && { FIXTURE_WRONG_OWNER: '1' }) }, timeout: 5000,
  });
  const mapped = probe(['provider-auth', 'colima']);
  assert.ifError(mapped.error);
  assert.equal(mapped.status, 0, mapped.stderr);
  assert.deepEqual(JSON.parse(mapped.stdout), { uid: 502, gid: 1000, mode: 0o600, size: Buffer.byteLength('g5-custody-canary-') + 64 });
  assert.match(probe(['provider-auth', 'colima'], true).stderr, /unsafe_delivered_credential/u);
  assert.match(probe(['provider-auth']).stderr, /credential_probe_wrong_user/u);
  assert.match(probe(['provider-token', 'colima']).stderr, /invalid_container_arity/u);
});
