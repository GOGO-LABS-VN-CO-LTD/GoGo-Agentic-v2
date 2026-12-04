import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { test } from 'node:test';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { DockerClient } from '../../src/launcher/docker.ts';
import { agentErrorFields, lastBuildStep, recordAgentRun, recordLauncherDiagnostics, safeDockerStderr } from '../integration/agent-diagnostics.ts';

import { fixtureToken } from '../integration/fixtures/g5-token.ts';

const secret = '{"token":"real-credential-value"}';

void test('Docker stderr redacts the entire GitHub token before truncating diagnostics', () => {
  for (const prefix of ['ghs_', 'ghp_', 'github_pat_']) {
    assert.equal(safeDockerStderr(`received ${prefix}${fixtureToken.slice(4)} from GitHub`), 'received [redacted] from GitHub');
  }
});

void test('F-01 the Buildx banner does not count as a daemon vertex', () => {
  const banner = '#0 building with "default" instance using docker driver\n';
  assert.equal(lastBuildStep(banner), 'unobserved');
  assert.deepEqual(lastBuildStep(banner + '\n#1 [internal] load build definition from Dockerfile\n#1 DONE 0.0s\n'), {
    vertex: '#1', step: '[internal] load build definition from Dockerfile', status: 'DONE',
  });
});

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

function runContainerEntry(args: string[], fixture = '', input?: string | Buffer) {
  return spawnSync(process.execPath, ['--experimental-strip-types', '--input-type=module', '-e', `
    import { syncBuiltinESMExports } from 'node:module';
    ${fixture}
    syncBuiltinESMExports();
    process.argv.splice(1, 0, 'container-entry');
    await import(${JSON.stringify(import.meta.resolve('../../src/launcher/container-entry.ts'))});
  `, ...args], { input, encoding: 'utf8', timeout: 5000 });
}

void test('container entry rejects an unknown mode', () => {
  const result = runContainerEntry(['unknown']);
  assert.equal(result.status, 1, result.stderr);
  assert.match(result.stderr, /Error: invalid_container_entrypoint/);
  assert.equal(result.stdout, '');
});

for (const args of [
  ['credential-hold'], ['credential-write', 'provider-auth'], ['credential-probe', 'provider-auth'],
  ['proxy', 'codex'], ['probe'],
]) {
  void test(`container entry rejects surplus arguments before ${args[0]} side effects`, () => {
    const result = runContainerEntry([...args, 'extra'], `
      import fs from 'node:fs';
      import net from 'node:net';
      const unexpected = () => { throw Error('unexpected_entry_side_effect'); };
      process.geteuid = process.getegid = unexpected;
      fs.statfsSync = unexpected;
      fs.rmSync = unexpected;
      net.Server.prototype.listen = unexpected;
      net.createConnection = unexpected;
    `);
    assert.equal(result.status, 1, result.stderr);
    assert.match(result.stderr, /Error: invalid_container_arity/);
    assert.doesNotMatch(result.stderr, /Error: unexpected_entry_side_effect/);
  });
}

for (const [name, chunks, error] of [
  ['non-ASCII status byte', ['\u00c8TTP/1.1 403 Forbidden\r\n'], 'egress_probe_failed'],
  ['split status line', ['HTTP/1.1 4', '03 Forbidden\r', '\nConnection: close\r\n\r\n'], null],
  ['unterminated status line', ['HTTP/1.1 403 Forbidden\r'], 'egress_probe_failed'],
  ['oversized status line', ['HTTP/1.1 403 Forbidden' + ' '.repeat(8192)], 'egress_probe_failed'],
] as const) {
  void test(`container proxy probe handles ${name}`, () => {
    const result = runContainerEntry(['probe'], `
      import net from 'node:net';
      import { Duplex } from 'node:stream';
      const chunks = ${JSON.stringify(chunks)};
      net.createConnection = path => {
        if (path !== '/run/egress/proxy.sock') throw Error('unexpected socket path');
        const client = new Duplex({
          read() {},
          write(request, _encoding, done) {
            if (request.toString() !== 'CONNECT forbidden.invalid:443 HTTP/1.1\\r\\n\\r\\n') {
              return done(Error('unexpected probe request'));
            }
            const send = () => {
              if (client.destroyed) return;
              const chunk = chunks.shift();
              client.push(chunk === undefined ? null : Buffer.from(chunk, 'latin1'));
              if (chunk !== undefined) setImmediate(send);
            };
            setImmediate(send);
            done();
          },
        });
        client.setTimeout = () => client;
        return client;
      };
    `);
    assert.equal(result.status, error ? 1 : 0, result.stderr);
    if (error) assert.match(result.stderr, new RegExp(`Error: ${error}`));
  });
}

function runCredentialWriter(input: string | Buffer) {
  const script = `
    import fs from 'node:fs';
    process.geteuid = () => 0;
    fs.statfsSync = () => ({ type: 0x01021994 });
    const open = fs.openSync, stat = fs.fstatSync, close = fs.closeSync;
    const descriptor = 98765;
    let size = 0, uid = 0, gid = 0;
    fs.openSync = (path, ...args) => path === '/run/turn-login/provider-auth' ? descriptor : open(path, ...args);
    fs.fstatSync = fd => fd === descriptor ? { size, uid, gid } : stat(fd);
    fs.writeSync = (fd, bytes) => { if (fd !== descriptor) throw Error('unexpected write'); size += bytes.length; return bytes.length; };
    fs.fchownSync = (fd, user, group) => {
      if (fd !== descriptor || user !== 10001 || group !== 10001 || size !== 3) throw Error('unexpected chown');
      uid = user;
      gid = group;
      process.stdout.write('credential ownership assigned');
    };
    fs.fsyncSync = fd => { if (fd !== descriptor) throw Error('unexpected fsync'); };
    fs.closeSync = fd => { if (fd !== descriptor) close(fd); };
  `;
  return runContainerEntry(['credential-write', 'provider-auth'], script, input);
}

void test('credential helper changes ownership on the open FD before accepting delivery', () => {
  const result = runCredentialWriter('abc');
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout, 'credential ownership assigned');
});

for (const [input, error] of [['', 'empty_credential'], [Buffer.alloc(1024 * 1024 + 1), 'credential_too_large']] as const) {
  void test(`credential helper rejects stdin with ${error} before assigning ownership`, () => {
    const result = runCredentialWriter(input);
    assert.equal(result.status, 1, result.stderr);
    assert.match(result.stderr, new RegExp(`Error: ${error}`));
    assert.equal(result.stdout, '');
  });
}
