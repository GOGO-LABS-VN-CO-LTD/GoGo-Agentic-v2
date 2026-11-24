import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { DockerClient } from '../../src/launcher/docker.ts';
import { agentErrorFields, recordAgentRun } from '../integration/agent-diagnostics.ts';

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

void test('GOGO-82 a composed agent failure keeps its context from before the snapshot is removed', async () => {
  let snapshot = true;
  const docker: DockerClient = args => Promise.resolve(args[0] === 'run'
    ? { code: 1, output: '', interrupted: false, stderr: `${secret}\n  errno: -13,\n  code: 'EACCES',\n  syscall: 'open',\n  path: '/run/turn-login/provider-auth'` }
    : { code: 0, output: '', interrupted: false, stderr: '' });
  const recorder = recordAgentRun(docker, (tree, volume) => Promise.resolve(snapshot ? `bound ${tree} with ${volume}` : 'bind source path does not exist'));
  const agentArgs = ['run', '--interactive', '--name', 'v2-node-x', '--mount', 'type=bind,src=/snapshots/turn-1,dst=/repo,readonly',
    '--mount', 'type=volume,src=v2-login-fixture,dst=/run/turn-login,readonly,volume-nocopy', 'image'];
  await recorder.client(['image', 'inspect', 'image'], undefined);
  assert.equal(recorder.last(), undefined);
  await recorder.client(agentArgs, undefined);
  snapshot = false; // the reasoning Activity's finally removes the snapshot once the launcher returns
  assert.deepEqual(recorder.last(), {
    agent: JSON.stringify({ exit: 1, code: 'EACCES', errno: -13, syscall: 'open', path: '/run/turn-login/provider-auth' }),
    context: 'bound /snapshots/turn-1 with v2-login-fixture',
  });
  // A bind probe (`--entrypoint`) is not the agent run, and a clean agent exit needs no context.
  const clean = recordAgentRun(() => Promise.resolve({ code: 0, output: 'ok', interrupted: false, stderr: '' }),
    () => assert.fail('context must not run for a clean agent exit'));
  await clean.client(['run', '--entrypoint', '/bin/true', 'image'], undefined);
  assert.equal(clean.last(), undefined);
  await clean.client(agentArgs, undefined);
  assert.deepEqual(clean.last(), { agent: JSON.stringify({ exit: 0 }), context: 'agent exit 0' });
});
