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
  assert.ok(args.includes('NODE_BASE=node:22.22.2-alpine@sha256:8ea2348b068a9544dae7317b4f3aafcdc032df1647bb7d768a05a5cad1a7683f'));
  assert.ok(args.includes('CODEX_CLI=0.167.2'));
  assert.ok(args.includes('CLAUDE_CLI=2.1.328'));
  assert.ok(!args.includes('--tag'));
  const target = args[args.indexOf('--target') + 1];
  writeFileSync(args[args.indexOf('--iidfile') + 1], target === 'agent' ? '${agent}' : '${egress}');
} else if (args[1] === 'inspect') {
  process.stdout.write(args.at(-1));
} else {
  assert.equal(args[1], 'tag');
  process.stdout.write(args.slice(1).join(' ') + '\\n');
}
`, { mode: 0o700 });

  for (const [agentPin, expectedError] of [
    ['', 'missing_reasoning_image_pin'],
    [egress, 'reasoning_image_digest_mismatch'],
    [agent, ''],
  ]) {
    const result = spawnSync(process.execPath, ['--import', 'tsx', 'tools/reasoning-images.ts'], {
      encoding: 'utf8',
      env: { ...process.env, V2_DOCKER: docker, V2_EXPECTED_AGENT_DIGEST: agentPin, V2_EXPECTED_EGRESS_DIGEST: egress },
    });
    assert.match(result.stdout, new RegExp(`gogo-v2-agent:v2-006 ${agent}`));
    assert.match(result.stdout, new RegExp(`gogo-v2-egress:v2-006 ${egress}`));
    if (expectedError) {
      assert.equal(result.status, 1);
      assert.match(result.stderr, new RegExp(`${expectedError} V2_EXPECTED_AGENT_DIGEST`));
      assert.doesNotMatch(result.stdout, /^tag /m);
    } else {
      assert.equal(result.status, 0, result.stderr);
      assert.deepEqual(result.stdout.split('\n').filter(line => line.startsWith('tag ')), [
        `tag ${egress} gogo-v2-egress:v2-006`,
        `tag ${agent} gogo-v2-agent:v2-006`,
      ]);
    }
  }
});
