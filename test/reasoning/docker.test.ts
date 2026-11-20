import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { mkdir, mkdtemp, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { cliArgs } from '../../src/reasoning/routes.ts';
import { dockerClient, DockerLauncher, LauncherError } from '../../src/launcher/docker.ts';
import type { DockerClient } from '../../src/launcher/docker.ts';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import { gogo } from '../contracts/fixtures.ts';

const image = 'sha256:' + 'a'.repeat(64);
const containerId = 'b'.repeat(64);
const token = { attemptId: 'attempt-1', leaseId: 'lease-1', leaseEpoch: 5 };

void test('fake Docker enforces synchronous spawn boundary, narrow mounts and verified removal', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'v2-docker-fake-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  await mkdir(join(root, '.codex'));
  await writeFile(join(root, '.codex/auth.json'), '{}', { mode: 0o600 });
  await mkdir(join(root, 'tree'));
  const nonce = randomUUID();
  const turn = { provider: 'codex' as const, tenant: canonicalDigest(gogo), request: 'run-1', nonce };
  const labels = { 'gogo.v2.turn': nonce, 'gogo.v2.attempt': token.attemptId };
  const calls: (readonly string[])[] = [];
  let authLabel = false;
  let refusalOutput = '';
  let mode: 'valid' | 'lost' | 'wrong' | 'wrong_model' | 'resistant' | 'watchdog' | 'preflight' = 'valid';
  const docker: DockerClient = (args, options) => {
    calls.push(args);
    let output = '';
    let code = 0;
    if (args[0] === 'info') output = 'fixture-daemon';
    if (args[0] === 'image') output = image;
    if (args[0] === 'run') {
      assert.equal(options?.input, 'sample');
      if (mode === 'preflight') output = refusalOutput;
      code = mode === 'preflight' ? 77 : mode === 'watchdog' ? 124 : mode === 'resistant' ? 137 : 0;
      if (mode === 'lost') return Promise.resolve({ code: null, output: '', interrupted: true });
    }
    if (args[1] === 'inspect' && args[0] === 'container') {
      const name = args[2];
      const egress = name === 'fixture-egress-codex';
      output = JSON.stringify([{ Id: containerId, Image: image, Name: '/' + name,
        Config: { Cmd: egress ? ['proxy', 'codex'] : ['codex', ...cliArgs(mode === 'wrong_model' ? 'supervisor' : 'investigator')],
          Labels: egress ? { 'gogo.v2.egress': 'codex' } : mode === 'wrong' ? {} : { ...labels, ...(authLabel && { 'gogo.v2.pre-turn-auth': 'v1' }) } },
        Mounts: egress ? [{ Type: 'volume', Destination: '/run/egress', Name: name, RW: true }] : [],
        State: { Running: egress, ExitCode: mode === 'preflight' ? 77 : mode === 'watchdog' ? 124 : mode === 'resistant' ? 137 : 0, OOMKilled: false } }]);
    }
    return Promise.resolve({ code, output, interrupted: false });
  };
  const launcher = new DockerLauncher(docker, { image, egressImage: image, operatorHome: root,
    daemonId: 'fixture-daemon', egressPrefix: 'fixture-egress' });
  const prepare = () => launcher.prepare(turn, 'investigator', join(root, 'tree'), 'sample');

  const prevented = await prepare();
  const aborted = AbortSignal.abort();
  assert.throws(() => prevented.start(token, aborted));
  assert.equal(await prevented.cleanup(), true);
  assert.equal(calls.some(args => args[0] === 'run'), false);

  const started = await prepare();
  const pending = started.start(token, new AbortController().signal);
  const run = calls.at(-1) ?? assert.fail('missing start');
  assert.equal(run[0], 'run');
  assert.ok(run.includes('--network=none'));
  assert.ok(run.includes('--read-only'));
  assert.ok(run.includes('gogo.v2.attempt=attempt-1'));
  assert.ok(run.includes(`type=bind,src=${root}/.codex/auth.json,dst=/provider-auth,readonly`));
  assert.equal(run.some(arg => arg.includes('docker.sock') || arg.includes('/.aws') || arg.includes('/.claude')), false);
  assert.equal((await pending).model, 'gpt-6.2-sol');
  assert.ok(run.some(arg => arg.startsWith('/scratch:') && arg.includes('noexec') && arg.endsWith('size=256m')));
  assert.ok(run.includes('--memory=512m'), 'D-08 agent memory cap');
  assert.equal(await started.cleanup(), true);
  assert.ok(calls.some(args => args[1] === 'rm' && args[3] === containerId));

  mode = 'preflight';
  for (const [versioned, output, refusal] of [[false, '', undefined], [true, '', 'auth'], [true, ' ', undefined]] as const) {
    authLabel = versioned;
    refusalOutput = output;
    const prepared = await prepare();
    assert.equal((await prepared.start(token, new AbortController().signal)).preTurnRefusal, refusal);
    assert.equal(await prepared.cleanup(), true);
  }

  for (const [failure, kind, exitCode] of [
    ['lost', 'cli_error', null], ['wrong', 'identity_unverified', 0], ['wrong_model', 'identity_unverified', 0],
    ['resistant', 'cli_error', 137], ['watchdog', 'timeout', 124],
  ] as const) {
    mode = failure;
    const interrupted = await prepare();
    await assert.rejects(interrupted.start(token, new AbortController().signal), (error: unknown) => {
      assert.ok(error instanceof LauncherError);
      assert.deepEqual(error.failure, { class: kind, exitCode, stderrTail: '' });
      return true;
    });
    assert.equal(await interrupted.cleanup(), false);
  }
});

void test('Docker attach keeps stdout and diagnostic stderr separate under the shared output cap', async () => {
  const client = dockerClient(process.execPath, 'unix:///unused');
  const result = await client(['-e', "process.stdout.write('reply'); process.stderr.write('401 Unauthorized'); process.exitCode = 1"]);
  assert.equal(result.output, 'reply');
  assert.equal(result.stderr, '401 Unauthorized');
  assert.equal(result.code, 1);
  const oversized = await client(['-e', "process.stderr.write('x'.repeat(300000))"]);
  assert.equal(oversized.interrupted, true);
});

void test('R49-05 credential lookup failure is a path-free preflight auth diagnostic', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'v2-missing-auth-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  const launcher = new DockerLauncher(() => assert.fail('docker called before preflight'), {
    image, egressImage: image, operatorHome: root, daemonId: 'daemon', egressPrefix: 'fixture',
  });
  await assert.rejects(launcher.prepare({ provider: 'codex', tenant: 'tenant', request: 'run', nonce: randomUUID() },
    'investigator', root, 'sample'), (error: unknown) => {
    assert.ok(error instanceof LauncherError);
    assert.deepEqual(error.failure, { class: 'auth', exitCode: null, stderrTail: '' });
    assert.equal(error.message.includes(root), false);
    return true;
  });
});
