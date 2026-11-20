import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';

void test('reasoning image build checks both DEV digests before tagging either image', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'v2-image-build-test-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const docker = join(directory, 'docker');
  const agent = 'sha256:' + 'a'.repeat(64);
  const egress = 'sha256:' + 'e'.repeat(64);
  await writeFile(docker, `#!${process.execPath}
const assert = require('node:assert/strict');
const { writeFileSync } = require('node:fs');
const args = process.argv.slice(2);
if (args[0] === 'build') {
  assert.equal(process.env.TEST_IMAGE_PHASE, 'build', 'verification attempted to rebuild');
  assert.ok(args.includes('NODE_BASE=node:22.22.2-alpine@sha256:8ea2348b068a9544dae7317b4f3aafcdc032df1647bb7d768a05a5cad1a7683f'));
  assert.ok(args.includes('CODEX_CLI=0.167.2'));
  assert.ok(args.includes('CLAUDE_CLI=2.1.328'));
  assert.ok(!args.includes('--tag'));
  const target = args[args.indexOf('--target') + 1];
  writeFileSync(args[args.indexOf('--iidfile') + 1], target === 'agent' ? '${agent}' : '${egress}');
} else if (args[1] === 'inspect') {
  const id = args.at(-1);
  assert.match(id, /^sha256:[a-f0-9]{64}$/);
  process.stdout.write(id === process.env.TEST_MISMATCH_ID ? 'sha256:' + '0'.repeat(64) : id);
} else {
  assert.equal(args[1], 'tag');
  process.stdout.write(args.slice(1).join(' ') + '\\n');
}
`, { mode: 0o700 });

  function invoke(phase: 'build' | 'verify', agentPin = '', mismatch = '') {
    return spawnSync(process.execPath, ['--import', 'tsx', 'tools/reasoning-images.ts', phase], {
      encoding: 'utf8', env: { ...process.env, TEST_IMAGE_PHASE: phase, TEST_MISMATCH_ID: mismatch,
        V2_DOCKER: docker, V2_EXPECTED_AGENT_DIGEST: agentPin, V2_EXPECTED_EGRESS_DIGEST: egress },
    });
  }
  const candidates = invoke('build');
  assert.equal(candidates.status, 0, candidates.stderr);
  assert.deepEqual(candidates.stdout.trim().split('\n'), [
    `gogo-v2-egress:v2-006 ${egress}`, `gogo-v2-agent:v2-006 ${agent}`,
  ]);
  for (const [pin, mismatch, error] of [
    ['', '', 'missing_reasoning_image_pin'], ['agent:latest', '', 'invalid_reasoning_image_id'],
    [agent, agent, 'reasoning_image_digest_mismatch'], [egress, '', 'duplicate_reasoning_image_pins'],
  ] as const) {
    const result = invoke('verify', pin, mismatch);
    assert.equal(result.status, 1);
    assert.match(result.stderr, new RegExp(error));
    assert.doesNotMatch(result.stdout, /^tag /m);
  }
  const verified = invoke('verify', agent);
  assert.equal(verified.status, 0, verified.stderr);
  assert.deepEqual(verified.stdout.split('\n').filter(line => line.startsWith('tag ')), [
    `tag ${egress} gogo-v2-egress:v2-006`, `tag ${agent} gogo-v2-agent:v2-006`,
  ]);
});
