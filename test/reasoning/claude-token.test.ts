import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { chmod, mkdir, mkdtemp, realpath, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { readClaudeToken, runClaudeWithToken } from '../../src/launcher/claude-token.ts';
import { DockerLauncher, LauncherError } from '../../src/launcher/docker.ts';
import type { DockerClient } from '../../src/launcher/docker.ts';
import { readCli } from '../../src/reasoning/receipt.ts';
import { cliArgs } from '../../src/reasoning/routes.ts';

const image = 'sha256:' + 'a'.repeat(64);
const id = 'b'.repeat(64);
const attempt = { attemptId: 'attempt', leaseId: 'lease', leaseEpoch: 1 };

async function fixture(t: TestContext) {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'v2-claude-token-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  const file = join(root, 'token');
  const legacy = join(root, '.claude/.credentials.json');
  const fakeToken = 'fixture-' + randomBytes(32).toString('hex');
  await mkdir(join(root, '.claude'));
  await writeFile(legacy, '{}', { mode: 0o600 });
  await writeFile(file, fakeToken + '\n', { mode: 0o600 });
  const turn = { provider: 'claude' as const, tenant: 'tenant', request: 'run', nonce: randomUUID() };
  return { root, file, legacy, fakeToken, turn };
}

void test('Claude token preflight rejects unsafe files before Docker and never falls back', async t => {
  const { root, file, turn } = await fixture(t);
  const prepare = (claudeTokenFile: string) => new DockerLauncher(() => assert.fail('unexpected Docker call'), {
    image, egressImage: image, operatorHome: root, daemonId: 'fixture-daemon', egressPrefix: 'fixture', claudeTokenFile,
  }).prepare(turn, 'challenger', root, 'sample');
  const refused = (path: string) => assert.rejects(prepare(path), (error: unknown) => {
    assert.ok(error instanceof LauncherError);
    assert.equal(error.message, 'unsafe_provider_login');
    assert.deepEqual(error.failure, { class: 'auth', exitCode: null, stderrTail: '' });
    return true;
  });

  const link = join(root, 'link');
  await symlink(file, link);
  await refused(link);
  await refused('token');
  await refused('');
  await refused(root);
  await refused(join(root, 'missing'));

  await chmod(file, 0o400);
  await refused(file);
  await chmod(file, 0o644);
  await refused(file);
  await chmod(file, 0o600);

  const uid = process.getuid!();
  const operator = t.mock.method(process as NodeJS.Process & { getuid(): number }, 'getuid', () => uid + 1);
  try { await refused(file); }
  finally { operator.mock.restore(); }

  await writeFile(file, '');
  await refused(file);
  await writeFile(file, 'x'.repeat(4097));
  await refused(file);
});

void test('Claude token content is checked in the container reader', async t => {
  const { file, fakeToken } = await fixture(t);
  assert.ok(readClaudeToken(file) === fakeToken);
  await writeFile(file, fakeToken + '\r\n');
  assert.ok(readClaudeToken(file) === fakeToken);
  for (const invalid of [fakeToken + '\n\n', fakeToken + '\nmore', fakeToken + ' ', fakeToken + '\0', 'x'.repeat(31) + '\n']) {
    await writeFile(file, invalid);
    assert.throws(() => readClaudeToken(file), { message: 'unsafe_provider_login' });
  }
});

void test('Claude token goes only into child env and stays out of Docker argv, inspect, output and receipt', async t => {
  const { root, file, legacy, fakeToken, turn } = await fixture(t);
  const calls: (readonly string[])[] = [];
  const inspections: string[] = [];
  const command = ['claude', ...cliArgs('challenger')];
  const docker: DockerClient = async args => {
    calls.push(args);
    let output = '';
    if (args[0] === 'info') output = 'fixture-daemon';
    if (args[0] === 'image') output = image;
    if (args[0] === 'container' && args[1] === 'inspect') {
      const name = args[2];
      const egress = name === 'fixture-claude';
      output = JSON.stringify([{ Id: id, Image: image, Name: '/' + name,
        Config: { Cmd: egress ? ['proxy', 'claude'] : command, Env: [],
          Labels: egress ? { 'gogo.v2.egress': 'claude' }
            : { 'gogo.v2.turn': turn.nonce, 'gogo.v2.attempt': attempt.attemptId } },
        Mounts: egress ? [{ Type: 'volume', Destination: '/run/egress', Name: name, RW: true }] : [],
        State: { Running: egress, ExitCode: 1, OOMKilled: false } }]);
      inspections.push(output);
    }
    if (args[0] === 'run' && !args.includes('--entrypoint')) {
      if (args.some(arg => arg.endsWith('dst=/provider-token,readonly'))) {
        const childScript = `
          const token = process.env.CLAUDE_CODE_OAUTH_TOKEN;
          if (!token?.startsWith('fixture-') || process.argv.join(' ').includes(token)) process.exit(2);
          process.stdout.write(token.slice(0, 16));
          setImmediate(() => {
            process.stdout.write(token.slice(16));
            process.stderr.write('authentication rejected: ' + token);
            process.exitCode = 1;
          });
        `;
        return { ...await runClaudeWithToken(process.execPath, ['-e', childScript], {}, readClaudeToken(file)),
          interrupted: false };
      }
      return { code: 1, output: '', interrupted: false };
    }
    return { code: 0, output, interrupted: false };
  };

  const config = { image, egressImage: image, operatorHome: root, daemonId: 'fixture-daemon', egressPrefix: 'fixture' };
  for (const useToken of [true, false]) {
    calls.length = 0;
    const launcher = new DockerLauncher(docker, { ...config, ...(useToken && { claudeTokenFile: file }) });
    const prepared = await launcher.prepare(turn, 'challenger', root, 'sample');
    const result = await prepared.start(attempt, new AbortController().signal);
    const runs = calls.filter(args => args[0] === 'run');
    assert.equal(runs.length, 2);
    const mount = useToken ? `src=${file},dst=/provider-token` : `src=${legacy},dst=/provider-auth`;
    for (const args of runs) {
      assert.ok(args.includes(`type=bind,${mount},readonly`));
      assert.equal(args.some(arg => arg.includes(useToken ? '/provider-auth' : '/provider-token')), false);
      assert.equal(args.some(arg => arg.includes('CLAUDE_CODE_OAUTH_TOKEN')), false);
    }
    const { receipt } = readCli('challenger', result.output, 'invocation', result);
    assert.ok(!JSON.stringify({ calls, inspections, result, receipt }).includes(fakeToken));
    assert.equal(result.code, 1);
    assert.equal(result.output, useToken ? '[redacted]' : '');
    assert.equal(result.stderr, useToken ? 'authentication rejected: [redacted]' : '');
    assert.equal(await prepared.cleanup(), true);
  }
});
