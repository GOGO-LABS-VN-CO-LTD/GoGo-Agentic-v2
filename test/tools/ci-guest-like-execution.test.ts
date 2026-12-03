import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { chmodSync, copyFileSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const repository = fileURLToPath(new URL('../../', import.meta.url));

void test('F-02 the harness executes guest slots and enforces their prerequisites', async t => {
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
  const temp = join(bin, 'v2-tmp');
  const probe = join(bin, 'probe');
  mkdirSync(temp);
  mkdirSync(probe);
  const executable = (path: string, script: string) => writeFileSync(path, `#!/bin/sh\n${script}\n`, { mode: 0o755 });
  executable(join(bin, 'npm'), 'printf "check invoked\\n"');
  executable(join(bin, 'chmod'), 'if [ "$GUEST_TEST_TAP" = shim ]; then shift; /bin/chmod 0600 "$@"; else /bin/chmod "$@"; fi');
  executable(join(probe, 'readlink'), 'test "$1" = /proc/self/ns/net && printf "net:[1234]\\n"');
  executable(join(probe, 'ls'), 'test "$1" = /sys/class/net || exit 2\nprintf "lo\\n"\n' +
    'if [ "$GUEST_TEST_TAP" = uplink ]; then printf "eth0\\n"; fi');
  executable(join(probe, 'ip'), `case "$*" in
    '-4 route show')
      case "$GUEST_TEST_TAP" in
        ip-error) exit 2 ;;
        ipv4) printf 'default via 192.0.2.1 dev eth0\\n' ;;
      esac ;;
    '-6 route show default')
      if [ "$GUEST_TEST_TAP" = ipv6 ]; then printf 'default via fe80::1 dev eth0\\n'; fi ;;
    *) exit 3 ;;
  esac`);
  const swc = join(bin, 'node_modules/@swc');
  for (const [name, source] of [
    ['core-linux-x64-gnu', `if (process.env.GUEST_TEST_TAP === 'swc-load') {
      throw Object.assign(new Error('fixture shared library missing', { cause: new Error('fixture loader cause') }),
        { code: 'ERR_DLOPEN_FAILED' });
    }
    console.log('binding loaded');`],
    ['core', `exports.transformSync = source => {
      if (process.env.GUEST_TEST_TAP === 'swc-transform') throw new Error('fixture transform failed');
      console.log('transform called');
      return { code: source.replace(/:\\s*number\\b/g, '') };
    };`],
  ] as const) {
    mkdirSync(join(swc, name), { recursive: true });
    writeFileSync(join(swc, name, 'index.js'), source);
  }
  const command = join(bin, 'docker');
  writeFileSync(command, `#!${process.execPath}
const { execFileSync, spawnSync } = require('node:child_process');
const { readFileSync, symlinkSync, unlinkSync, writeFileSync } = require('node:fs');
const { dirname, join } = require('node:path');
const args = process.argv.slice(2);
const bin = __dirname;
function shell(shellArgs, env) {
  const result = spawnSync('/bin/sh', shellArgs, {
    cwd: bin, stdio: 'inherit', env: { PATH: process.env.PATH, GUEST_TEST_TAP: process.env.GUEST_TEST_TAP, ...env },
  });
  process.exit(result.status ?? 99);
}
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
if (args[0] === 'exec' && args[2] === 'sh' && args.at(-1).includes('/sys/class/net')) {
  console.log('probe namespace ' + args[1]);
  shell(args.slice(3), { PATH: join(bin, 'probe') + ':' + process.env.PATH });
}
const script = args.at(-1);
if (args[0] === 'run' && script === 'check') {
  console.log('check argv ' + JSON.stringify(args));
  const command = args.indexOf('sh', args.indexOf('-i'));
  if (command === -1) console.log('check invoked');
  else shell(args.slice(command + 1), { TMPDIR: join(bin, 'v2-tmp') });
}
const gate = JSON.parse(readFileSync('tools/trusted-admission/policy.json')).roster.find(
  gate => gate.kind === 'tap' && gate.script === script);
if (args[0] === 'run' && gate) {
  const network = args.find(arg => arg.startsWith('--network=container:'));
  if (!network) process.exit(42);
  console.log('TAP namespace ' + network.slice('--network=container:'.length));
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

  await t.test('v2 caller runs the executable shim and SWC before check in the same slot', () => {
    const argv = JSON.parse(full.stdout.match(/^\[v2\] check argv (.+)$/m)?.[1] ?? '[]') as string[];
    const tmpfs = '/v2-tmp:rw,exec,nosuid,nodev,uid=1000,gid=1000,mode=0700';
    assert.equal(argv[argv.indexOf(tmpfs) - 1], '--tmpfs', 'v2 caller must pass the executable tmpfs');
    assert.ok(argv.indexOf('TMPDIR=/v2-tmp') > argv.indexOf('-i'));
    assert.match(full.stdout, /\[v2\] shim PASS[\s\S]*\[v2\] swc resolve path=.*[\s\S]*binding loaded[\s\S]*\[v2\] swc load PASS[\s\S]*transform called[\s\S]*\[v2\] swc transform PASS[\s\S]*check invoked/);
    assert.deepEqual(readdirSync(temp), []);
  });

  for (const [scenario, diagnostic] of [
    ['shim', /\[v2\] .*Permission denied/],
    ['swc-load', /\[v2\] swc load failed path=.*core-linux-x64-gnu.*ERR_DLOPEN_FAILED.*fixture shared library missing[\s\S]*fixture loader cause/],
    ['swc-transform', /\[v2\] swc transform failed path=.*core-linux-x64-gnu.*fixture transform failed/],
  ] as const) {
    await t.test(`v2 ${scenario} failure blocks check`, () => {
      const result = run(scenario);
      assert.equal(result.status, 1, 'preflight must make the job fail');
      assert.match(result.stderr, /^v2 BLOCKED:/m);
      assert.doesNotMatch(result.stderr, /^v2 FAIL:/m);
      assert.match(result.stdout, diagnostic);
      assert.doesNotMatch(result.stdout, /^\[v2\] check invoked$/m);
      assert.deepEqual(readdirSync(temp), []);
    });
  }

  const assertProbe = (stdout: string) => {
    for (const measurement of ['command -v ip', 'readlink /proc/self/ns/net', 'ls /sys/class/net',
      'ip -4 route show', 'ip -6 route show default']) {
      assert.ok(stdout.includes(`[daemon offline] ${measurement} exit=`), `missing measurement ${measurement}`);
    }
  };
  await t.test('daemon measures the loopback-only namespace shared by all TAP callers', () => {
    assertProbe(full.stdout);
    const namespace = full.stdout.match(/^\[daemon offline\] probe namespace (\S+)$/m)?.[1];
    assert.ok(namespace);
    assert.deepEqual([...full.stdout.matchAll(/^\[integration-.+\] TAP namespace (\S+)$/gm)].map(match => match[1]),
      Array(8).fill(namespace));
    assert.match(full.stdout, /\[daemon offline\] predicate loopback-only=PASS ipv4-empty=PASS ipv6-default-empty=PASS/);
  });
  for (const [scenario, measurement, predicate] of [
    ['ip-error', /ip -4 route show exit=2 output=$/m, 'ipv4-empty=UNAVAILABLE'],
    ['uplink', /ls \/sys\/class\/net exit=0 output=(?:lo|eth0)\n\[daemon offline\] (?:eth0|lo)$/m, 'loopback-only=FAIL'],
    ['ipv4', /ip -4 route show exit=0 output=default via 192\.0\.2\.1 dev eth0/, 'ipv4-empty=FAIL'],
    ['ipv6', /ip -6 route show default exit=0 output=default via fe80::1 dev eth0/, 'ipv6-default-empty=FAIL'],
  ] as const) {
    await t.test(`daemon ${scenario} blocks all TAP callers`, () => {
      const result = run(scenario);
      assert.equal(result.status, 1);
      assertProbe(result.stdout);
      assert.match(result.stdout, measurement);
      assert.match(result.stdout, new RegExp(`^\\[daemon offline\\] predicate .*${predicate}`, 'm'));
      assert.equal(result.stderr.match(/^integration-.+ BLOCKED: .*daemon offline failed/gm)?.length, 8);
      assert.doesNotMatch(result.stdout, /^\[integration-/m);
    });
  }
});
