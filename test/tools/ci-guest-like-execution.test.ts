import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const repository = fileURLToPath(new URL('../../', import.meta.url));

void test('F-02 the harness executes TAP slots and rejects an incomplete real TAP stream', t => {
  const bin = mkdtempSync(join(tmpdir(), 'guest-like-test-'));
  t.after(() => rmSync(bin, { recursive: true, force: true }));
  // The v2 slot runs this test against a read-only, root-owned repository.
  const fixture = join(bin, 'checkout');
  execFileSync('git', ['clone', '--quiet', '--no-local', '--depth=1', '--', repository, fixture]);
  const command = join(bin, 'docker');
  writeFileSync(command, `#!${process.execPath}
const { execFileSync } = require('node:child_process');
const { readFileSync } = require('node:fs');
const args = process.argv.slice(2);
if (args.some(arg => arg.includes('node -v'))) {
  const { node } = JSON.parse(readFileSync('tools/trusted-admission/guest-image/inputs.lock.json'));
  process.stdout.write(node.version + '\\n' + node.npm + '\\n');
}
if (args[0] === 'exec' && args.some(arg => arg.includes('info --format'))) process.stdout.write('rootless\\n');
if (args[0] === 'network' && args[1] === 'disconnect' && process.env.GUEST_TEST_TAP === 'online') process.exit(43);
const script = args.at(-1);
const gate = JSON.parse(readFileSync('tools/trusted-admission/policy.json')).roster.find(
  gate => gate.kind === 'tap' && gate.script === script);
if (args[0] === 'run' && gate) {
  if (!args.some(arg => arg.startsWith('--network=container:'))) process.exit(42);
  const count = gate.minimum - Number(process.env.GUEST_TEST_TAP === 'short' && gate.slot === 'integration-postgres');
  const cases = Array.from({ length: count }, (_, i) =>
    'await t.test(' + JSON.stringify(i === 0 && process.env.GUEST_TEST_TAP !== 'missing' ?
      gate.requiredCase ?? 'fixture case 0' : 'fixture case ' + i) + ', () => {});').join('');
  const source = 'const {test} = require("node:test"); test(' + JSON.stringify(gate.title) +
    ', async t => {' + cases + '});';
  process.stdout.write(execFileSync(process.execPath, ['--test-reporter=tap', '-e', source], {
    env: { PATH: process.env.PATH }
  }));
}
`);
  chmodSync(command, 0o755);
  writeFileSync(join(bin, 'sudo'), '#!/bin/sh\nshift\nif [ "$1" = rm ]; then exec "$@"; fi\n', { mode: 0o755 });
  const head = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: fixture, encoding: 'utf8' }).trim();
  const run = (tap: string) => spawnSync(process.execPath, [
    'tools/ci-guest-like.ts', fixture, fixture, head,
  ], {
    cwd: repository, encoding: 'utf8', env: {
      ...process.env, PATH: `${bin}:${process.env.PATH}`,
      GUEST_LIKE_DAEMON_IMAGE: `docker@sha256:${'a'.repeat(64)}`, GUEST_TEST_TAP: tap,
    },
  });
  const full = run('full');
  assert.equal(full.status, 0, full.stderr);
  assert.equal(full.stdout.match(/^integration-.+ PASS$/gm)?.length, 8);
  for (const [tap, slot] of [['short', 'integration-postgres'], ['missing', 'integration-launcher']] as const) {
    const result = run(tap);
    assert.equal(result.status, 1, result.stderr);
    assert.ok(result.stderr.includes(`${slot} FAIL: Suite observation did not satisfy the policy`), result.stderr);
  }
  const online = run('online');
  assert.equal(online.status, 1, online.stderr);
  assert.match(online.stderr, /integration-postgres BLOCKED: .*daemon disconnect failed/);
  assert.doesNotMatch(online.stdout, /^\[integration-/m);
});
