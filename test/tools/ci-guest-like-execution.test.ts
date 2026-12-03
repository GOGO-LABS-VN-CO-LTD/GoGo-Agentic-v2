import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { chmodSync, copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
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
  execFileSync('git', ['init', '--quiet', '--template=', fixture]);
  mkdirSync(join(fixture, 'tools/trusted-admission/guest-image'), { recursive: true });
  for (const path of ['package.json', 'package-lock.json', 'tools/trusted-admission/policy.json',
    'tools/trusted-admission/guest-image/inputs.lock.json']) {
    copyFileSync(join(repository, path), join(fixture, path));
  }
  execFileSync('git', ['add', '.'], { cwd: fixture });
  execFileSync('git', ['-c', 'user.name=fixture', '-c', 'user.email=fixture@example.invalid',
    'commit', '--quiet', '--no-gpg-sign', '-m', 'Guest-like fixture'], { cwd: fixture });
  const command = join(bin, 'docker');
  writeFileSync(command, `#!${process.execPath}
const { execFileSync } = require('node:child_process');
const { readFileSync, symlinkSync, unlinkSync, writeFileSync } = require('node:fs');
const { dirname, join } = require('node:path');
const args = process.argv.slice(2);
const mounts = args.filter((arg, index) => args[index - 1] === '--mount');
const daemonSocketDir = mounts.find(mount => mount.endsWith(',dst=/ci-docker-socket'));
if (args[0] === 'run' && args.includes('--privileged')) {
  if (!daemonSocketDir || !args.includes('unix:///ci-docker-socket/docker.sock') ||
      !args.includes('XDG_RUNTIME_DIR=/ci-docker') || !args.includes('/ci-docker:rw,nosuid,nodev,mode=0700,uid=1000,gid=1000')) process.exit(44);
  writeFileSync(join(daemonSocketDir.split(',')[1].slice(4), 'docker.sock'), 'socket fixture');
}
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
  const checkout = mounts.find(mount => mount.endsWith(',dst=/checkout,readonly')).split(',')[1].slice(4);
  const runtime = join(dirname(checkout), 'docker-runtime');
  if (process.env.GUEST_TEST_TAP === 'symlink' && gate.slot === 'integration-postgres') {
    const socket = join(runtime, 'docker.sock');
    unlinkSync(socket);
    symlinkSync('missing-fixture', socket);
  }
  if (mounts.includes('type=bind,src=' + runtime + ',dst=/run/user/1000,readonly') &&
      !mounts.some(mount => mount.includes('dst=/run/user/1000/docker.sock'))) console.log('runtime directory mounted');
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
  writeFileSync(join(bin, 'sudo'), `#!${process.execPath}
const { execFileSync } = require('node:child_process');
const { lstatSync } = require('node:fs');
const args = process.argv.slice(3);
if (args[0] === 'rm') execFileSync(args[0], args.slice(1));
if (args[0] === 'stat') {
  if (args[1] !== '--format=%f:%u' || args[2] !== '--') process.exit(2);
  for (const path of args.slice(3)) {
    const entry = lstatSync(path);
    // Simulate the daemon's socket and ownership without binding a real socket or using sudo.
    const mode = path.endsWith('/docker.sock') && entry.isFile() ? 0o140600 : entry.mode;
    console.log(mode.toString(16) + ':1000');
  }
}
`, { mode: 0o755 });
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
  const symlink = run('symlink');
  assert.equal(symlink.status, 1, symlink.stderr);
  assert.match(symlink.stdout, /^integration-postgres PASS$/m);
  assert.match(symlink.stderr, /^integration-temporal-lifecycle BLOCKED: .*socket/m);
  assert.doesNotMatch(symlink.stdout, /^\[integration-(?!postgres\])/m);
  assert.match(full.stdout, /^\[integration-postgres\] runtime directory mounted$/m);
});
