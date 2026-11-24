import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { test } from 'node:test';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { DockerClient } from '../../src/launcher/docker.ts';
import { agentErrorFields, recordAgentRun, recordLauncherDiagnostics, safeDockerStderr } from '../integration/agent-diagnostics.ts';

const secret = '{"token":"real-credential-value"}';

void test('GOGO-82 a failed agent turn reports the first error fields, never stderr contents', () => {
  // What Node prints when the stub's delivered credential assertion meets other contents.
  const assertion = [
    'node:internal/process/esm_loader:40', '      internalBinding(\'errors\').triggerUncaughtException(',
    'AssertionError [ERR_ASSERTION]: Expected values to be strictly equal:', '',
    `'${secret}' !== '{"fixture":true}'`, '',
    '    at file:///test/reasoning/stub-agent.ts:22:10 {', '  generatedMessage: true,', "  code: 'ERR_ASSERTION',",
    `  actual: '${secret}',`, "  expected: '{\"fixture\":true}',", "  operator: 'strictEqual'", '}',
  ].join('\n');
  const fields = agentErrorFields(1, assertion);
  assert.deepEqual(fields, { exit: 1, code: 'ERR_ASSERTION' });
  assert.equal(JSON.stringify(fields).includes('real-credential-value'), false);

  const denied = [
    "Error: EACCES: permission denied, open '/run/turn-login/provider-auth'", '    at async open (node:internal/fs/promises:639:25) {',
    '  errno: -13,', "  code: 'EACCES',", "  syscall: 'open',", "  path: '/run/turn-login/provider-auth'", '}',
  ].join('\n');
  assert.deepEqual(agentErrorFields(1, denied), {
    exit: 1, code: 'EACCES', errno: -13, syscall: 'open', path: '/run/turn-login/provider-auth',
  });
  // A path outside the agent's mounts is named only as `other`.
  assert.deepEqual(agentErrorFields(1, denied.replaceAll('/run/turn-login/provider-auth', `/home/admission/${secret}`)),
    { exit: 1, code: 'EACCES', errno: -13, syscall: 'open', path: 'other' });
  assert.deepEqual(agentErrorFields(null, ''), { exit: null });
});

void test('GOGO-82 a composed agent failure never creates a secondary credential-mounting container', async () => {
  const agentId = 'b'.repeat(64);
  const calls: (readonly string[])[] = [];
  const docker: DockerClient = args => {
    calls.push(args);
    return Promise.resolve(args[0] === 'start'
    ? { code: 1, output: '', interrupted: false, stderr: `${secret}\n  errno: -13,\n  code: 'EACCES',\n  syscall: 'open',\n  path: '/run/turn-login/provider-auth'` }
    : { code: 0, output: args[0] === 'create' ? agentId : '', interrupted: false, stderr: '' });
  };
  const recorder = recordAgentRun(docker);
  const agentArgs = ['create', '--interactive', '--name', 'v2-node-x', '--mount', 'type=bind,src=/snapshots/turn-1,dst=/repo,readonly',
    '--mount', 'type=volume,src=v2-login-fixture,dst=/run/turn-login,readonly,volume-nocopy', 'image'];
  await recorder.client(['image', 'inspect', 'image'], undefined);
  assert.equal(recorder.last(), undefined);
  await recorder.client(agentArgs, undefined);
  await recorder.client(['start', '--attach', '--interactive', agentId], undefined);
  assert.deepEqual(recorder.last(), {
    agent: JSON.stringify({ exit: 1, code: 'EACCES', errno: -13, syscall: 'open', path: '/run/turn-login/provider-auth' }),
    context: 'credential-safe diagnostic: no secondary container',
  });
  assert.equal(calls.filter(args => args[0] === 'create').length, 1);
  // A bind probe (`--entrypoint`) is not the agent run, and a clean agent exit needs no context.
  const clean = recordAgentRun(args => Promise.resolve({ code: 0, output: args[0] === 'create' ? agentId : 'ok', interrupted: false, stderr: '' }));
  await clean.client(['run', '--entrypoint', '/bin/true', 'image'], undefined);
  assert.equal(clean.last(), undefined);
  await clean.client(agentArgs, undefined);
  await clean.client(['start', '--attach', '--interactive', agentId], undefined);
  assert.deepEqual(clean.last(), { agent: JSON.stringify({ exit: 0 }), context: 'agent exit 0' });
});

void test('launcher Docker diagnostics redact stdin, bind sources, secrets and canaries', async () => {
  const canary = 'PROMPT-canary:::9911';
  const docker: DockerClient = (_args, options) => Promise.resolve({
    code: 125,
    output: '',
    interrupted: true,
    timedOut: true,
    stderr: `docker failed ${canary} Bearer abc.def/ghi actual: '${secret}'\nunsafe \u0000 glyph`,
    inputObservedByFixture: options?.input,
  } as Awaited<ReturnType<DockerClient>>);
  const recorder = recordLauncherDiagnostics(docker);
  await recorder.client(['create', '--mount', 'type=bind,src=/private/snapshot,dst=/repo,readonly',
    '--name', 'v2-node-fixture', canary], { input: secret });
  const report = recorder.report([]);
  assert.match(report, /type=bind,src=\[path\],dst=\/repo,readonly/);
  assert.match(report, /"exit":125,"interrupted":true,"timedOut":true/);
  assert.equal(report.includes('/private/snapshot'), false);
  assert.equal(report.includes(secret), false);
  assert.equal(report.includes(canary), false);
  assert.equal(report.includes('abc.def/ghi'), false);
  assert.ok(report.length < 1200, 'diagnostic stays bounded for one command');
  assert.equal(safeDockerStderr('plain daemon failure').length > 0, true);
});

void test('failed attach TAP excludes arbitrary unstructured stderr', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'v2-attach-tap-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const file = join(dir, 'diagnostic.mjs');
  await writeFile(file, `
    import { test } from 'node:test';
    import { recordLauncherDiagnostics } from ${JSON.stringify(import.meta.resolve('../integration/agent-diagnostics.ts'))};
    test('failed attach', async () => {
      const recorder = recordLauncherDiagnostics(() => Promise.resolve({
        code: 23, interrupted: false, output: '', stderr: process.env.FIXTURE_STDERR,
      }));
      await recorder.client(['start', '--attach', '--interactive', 'a'.repeat(64)]);
      throw new Error(recorder.report([]));
    });
  `);
  const opaque = 'opaque-fixture-942318';
  const env: NodeJS.ProcessEnv = { ...process.env, FIXTURE_STDERR: opaque };
  delete env.NODE_TEST_CONTEXT;
  const nested = spawnSync(process.execPath, ['--import', 'tsx', '--test', '--test-reporter=tap', file], { env, encoding: 'utf8' });
  assert.equal(nested.status, 1);
  assert.match(nested.stdout, /not ok 1 - failed attach/);
  assert.match(nested.stdout, /"exit":23/);
  assert.equal((nested.stdout + nested.stderr).includes(opaque), false, 'TAP exposed arbitrary attach stderr');
});

void test('entrypoint accepts only a DAC or read-only error as denied write proof', () => {
  for (const code of ['EROFS', 'EACCES', 'EPERM', 'EIO', 'ENOENT']) {
    const script = `
      import fs from 'node:fs';
      import { syncBuiltinESMExports } from 'node:module';
      process.geteuid = process.getegid = () => 10001;
      fs.statfsSync = () => ({ type: 0x01021994 });
      const open = fs.openSync;
      fs.openSync = (path, flags, ...rest) => {
        if (path !== '/run/turn-login/provider-auth') return open(path, flags, ...rest);
        if (flags & fs.constants.O_WRONLY) throw Object.assign(new Error('probe'), { code: process.argv[1] });
        return 98765;
      };
      fs.fstatSync = () => ({ isFile: () => true, uid: 10001, gid: 10001, mode: 0o600, size: 1 });
      const close = fs.closeSync;
      fs.closeSync = fd => { if (fd !== 98765) close(fd); };
      syncBuiltinESMExports();
      process.argv.splice(2, Infinity, 'credential-probe', 'provider-auth');
      await import('./src/launcher/container-entry.ts');
    `;
    const probe = spawnSync(process.execPath, ['--experimental-strip-types', '--input-type=module', '-e', script, code],
      { encoding: 'utf8' });
    assert.equal(probe.status, ['EROFS', 'EACCES', 'EPERM'].includes(code) ? 0 : 1, code + probe.stderr);
  }
});

void test('credential helper changes ownership on the open FD before accepting delivery', () => {
  const script = `
    import fs from 'node:fs';
    import { syncBuiltinESMExports } from 'node:module';
    process.geteuid = () => 0;
    fs.statfsSync = () => ({ type: 0x01021994 });
    const open = fs.openSync, stat = fs.fstatSync, close = fs.closeSync;
    const descriptor = 98765;
    let size = 0, uid = 0, gid = 0;
    fs.openSync = (path, ...args) => path === '/run/turn-login/provider-auth' ? descriptor : open(path, ...args);
    fs.fstatSync = fd => fd === descriptor ? { size, uid, gid } : stat(fd);
    fs.writeSync = (fd, bytes) => { if (fd !== descriptor) throw Error('unexpected write'); size += bytes.length; return bytes.length; };
    fs.fchownSync = (fd, user, group) => { if (fd !== descriptor) throw Error('unexpected chown'); uid = user; gid = group; };
    fs.fsyncSync = fd => { if (fd !== descriptor) throw Error('unexpected fsync'); };
    fs.closeSync = fd => { if (fd !== descriptor) close(fd); };
    syncBuiltinESMExports();
    process.argv = [process.execPath, 'container-entry', 'credential-write', 'provider-auth'];
    await import('./src/launcher/container-entry.ts');
    if (uid !== 10001 || gid !== 10001 || size !== 3) throw Error('helper ownership mismatch');
  `;
  const result = spawnSync(process.execPath, ['--experimental-strip-types', '--input-type=module', '-e', script],
    { input: 'abc', encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr);
});
