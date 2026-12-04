import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, copyFileSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const repository = fileURLToPath(new URL('../../', import.meta.url));
const tunnels = ['erspan0', 'gre0', 'gretap0', 'ip6gre0', 'ip6tnl0', 'sit0', 'tunl0'];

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
  const tree = execFileSync('git', ['write-tree'], { cwd: fixture, encoding: 'utf8' }).trim();
  const head = execFileSync('git', ['-c', 'user.name=fixture', '-c', 'user.email=fixture@example.invalid',
    'commit-tree', tree, '-m', 'Guest-like fixture'], { cwd: fixture, encoding: 'utf8' }).trim();
  execFileSync('git', ['update-ref', 'HEAD', head], { cwd: fixture });
  const guestDisk = 'offline guest disk fixture';
  writeFileSync(join(fixture, 'tools/trusted-admission/guest-image.json'), JSON.stringify({
    url: 'https://images.example.test/guest.qcow2', sha256: createHash('sha256').update(guestDisk).digest('hex'),
  }));
  const temp = join(bin, 'tmp');
  const probe = join(bin, 'probe');
  mkdirSync(temp);
  mkdirSync(probe);
  const executable = (path: string, script: string) => writeFileSync(path, `#!/bin/sh\n${script}\n`, { mode: 0o755 });
  executable(join(bin, 'npm'), 'test "$*" = "--ignore-scripts run --silent check" && printf "check invoked\\n"');
  executable(join(bin, 'node'), 'exec "' + process.execPath + '" "$@"');
  executable(join(bin, 'chmod'), 'if [ "$GUEST_TEST_TAP" = shim ]; then shift; /bin/chmod 0600 "$@"; else /bin/chmod "$@"; fi');
  executable(join(probe, 'readlink'), 'test "$1" = /proc/self/ns/net && printf "net:[1234]\\n"');
  executable(join(probe, 'ls'), `test "$1" = /sys/class/net || exit 2
    printf 'lo\\n'
    case "$GUEST_TEST_TAP" in
      tunnels) printf '%s\\n' ${tunnels.join(' ')} ;;
      link-*|addr-*|ipv4|ipv6) printf 'gre0\\n' ;;
      uplink) printf 'eth0\\n' ;;
    esac`);
  executable(join(probe, 'ip'), `case "$*" in
    '-o link show dev '*)
      case "$5" in
        ${tunnels.join('|')})
          flags='<NOARP>'
          case "$GUEST_TEST_TAP" in
            link-up) flags='<NOARP,UP>' ;;
            link-lower-up) flags='<NOARP,LOWER_UP>' ;;
            link-missing) exit 0 ;;
            link-unreadable) flags='<NOARP' ;;
          esac
          printf '2: %s@NONE: %s mtu 1476 state DOWN mode DEFAULT\\n' "$5" "$flags" ;;
        eth0) printf '9: eth0: <BROADCAST,MULTICAST> mtu 1500 state DOWN mode DEFAULT\\n' ;;
        *) exit 3 ;;
      esac ;;
    '-o addr show dev '*)
      case "$5" in
        lo) printf '1: lo inet 127.0.0.1/8 scope host lo\\n1: lo inet6 ::1/128 scope host\\n' ;;
        gre0)
          case "$GUEST_TEST_TAP" in
            addr-ipv4) printf '2: gre0 inet 192.0.2.2/32 scope global gre0\\n' ;;
            addr-ipv6) printf '2: gre0 inet6 fe80::1/64 scope link\\n' ;;
            addr-error) exit 2 ;;
          esac ;;
        ${tunnels.join('|')}|eth0) ;;
        *) exit 3 ;;
      esac ;;
    '-4 route show')
      case "$GUEST_TEST_TAP" in
        ip-error) exit 2 ;;
        ipv4) printf '192.0.2.0/24 dev gre0 scope link linkdown\\n' ;;
      esac ;;
    '-6 route show default')
      if [ "$GUEST_TEST_TAP" = ipv6 ]; then printf 'default dev gre0 metric 1024 linkdown pref medium\\n'; fi ;;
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
  if (args.some(arg => arg.includes('/etc/passwd'))) {
    const home = args.includes(process.env.GUEST_LIKE_RUNTIME_IMAGE) ? '/home/runner' : '/home/node';
    const passwd = 'root:x:0:0:root:/root:/bin/sh\\nrunner:x:1000:1000:runtime:' + home + ':/bin/sh\\n';
    const result = spawnSync('/bin/sh', ['-ec', args.at(-1).split('\\n').at(-1).replace('/etc/passwd', '')], {
      input: passwd, stdio: ['pipe', 'inherit', 'inherit'],
    });
    if (result.status !== 0) process.exit(result.status ?? 99);
  }
}
if (args[0] === 'exec' && args.some(arg => arg.includes('info --format'))) process.stdout.write('rootless\\n');
if (args[0] === 'network' && args[1] === 'disconnect' && process.env.GUEST_TEST_TAP === 'online') process.exit(43);
if (args[0] === 'exec' && args[2] === 'sh' && args.at(-1).includes('/sys/class/net')) {
  console.log('probe namespace ' + args[1]);
  shell(args.slice(3), { PATH: join(bin, 'probe') + ':' + process.env.PATH });
}
const script = args.at(-1);
if (args[0] === 'run' && script === 'check') {
  console.log('run argv ' + JSON.stringify(args));
  const command = args.indexOf('sh', args.indexOf('-i'));
  if (command === -1) console.log('check invoked');
  else shell(args.slice(command + 1), { TMPDIR: join(bin, 'tmp') });
}
const gate = JSON.parse(readFileSync('tools/trusted-admission/policy.json')).roster.find(
  gate => gate.kind === 'tap' && gate.script === script);
if (args[0] === 'run' && gate) {
  console.log('run argv ' + JSON.stringify(args));
  const network = args.find(arg => arg.startsWith('--network=container:'));
  if (!network) process.exit(42);
  console.log('TAP namespace ' + network.slice('--network=container:'.length));
  const checkout = mounts.find(mount => mount.endsWith(',dst=/checkout,readonly')).split(',')[1].slice(4);
  const runtime = join(dirname(checkout), 'docker-runtime');
  if (process.env.GUEST_TEST_TAP === 'symlink' && gate.slot === 'integration-postgres-a') {
    const socket = join(runtime, 'docker.sock');
    unlinkSync(socket);
    symlinkSync('missing-fixture', socket);
  }
  if (mounts.includes('type=bind,src=' + runtime + ',dst=/run/user/1000,readonly') &&
      !mounts.some(mount => mount.includes('dst=/run/user/1000/docker.sock'))) console.log('runtime directory mounted');
  const short = (process.env.GUEST_TEST_TAP === 'short' && gate.slot === 'integration-postgres-a') ||
  (process.env.GUEST_TEST_TAP === 'short-b' && gate.slot === 'integration-postgres-b');
  const count = gate.minimum - Number(short);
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
  executable(join(bin, 'xorriso'), 'touch seed.iso');
  executable(join(bin, 'curl'), "printf '%s' '" + guestDisk + "' > guest.qcow2");
  executable(join(bin, 'sha256sum'), [
    "node -e 'const { createHash } = require(\"node:crypto\");",
    'console.log(createHash("sha256").update(require("node:fs").readFileSync(process.argv[1])).digest("hex"));\' "$1"',
  ].join('\n'));
  executable(join(bin, 'qemu-img'), "printf '%s\\n' '{\"format\":\"qcow2\"}'");
  writeFileSync(join(bin, 'qemu-system-x86_64'), '#!' + process.execPath + '\n' + [
    "const assert = require('node:assert/strict');",
    "const { readFileSync, writeFileSync } = require('node:fs');",
    "const { join } = require('node:path');",
    "const head = readFileSync('seed/head', 'utf8').trim();",
    "assert.equal(readFileSync('seed/command', 'utf8'), 'test:g5-stop:it\\n');",
    "assert.match(readFileSync('seed/g5-fixture-image', 'utf8'), /^node:.+@sha256:[a-f0-9]{64}\\n$/);",
    "const measurements = readFileSync(join(__dirname, 'g5-measurements'), 'utf8');",
    "writeFileSync('status', 'admission-v1 ' + head + ' 0' + measurements + '\\n');",
    "const cases = Array.from({ length: 12 }, (_, i) =>",
    "  '    ok ' + (i + 1) + ' - ' + (i === 0 ? 'VerifiedStopUnder20ContendedRuns' : 'fixture case ' + i));",
    "console.log(['TAP version 13', '# Subtest: G5 supervised stop', ...cases, '    1..12',",
    "  'ok 1 - G5 supervised stop', '1..1', '# tests 13', '# fail 0', '# skipped 0', '# todo 0',",
    "  '# g5 fixture teardown containers=0 processes=0 cgroups=0',",
    "  '# g5 suite teardown containers=0 cgroups=0 volume_set=unchanged suite_exit=0'].join('\\n'));",
  ].join('\n'), { mode: 0o755 });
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
  const run = (scenario: string, image = '', kvmReady = '') => spawnSync(process.execPath, [
    'tools/ci-guest-like.ts', fixture, fixture, head,
  ], {
    cwd: repository, encoding: 'utf8', env: {
      ...process.env, PATH: `${bin}:${process.env.PATH}`,
      GUEST_LIKE_DAEMON_IMAGE: `docker@sha256:${'a'.repeat(64)}`, GUEST_TEST_TAP: scenario,
      GUEST_LIKE_RUNTIME_IMAGE: image, GUEST_LIKE_KVM_READY: kvmReady,
    },
  });
  const full = run('full');
  assert.match(full.stderr, /^integration-g5-stop BLOCKED: KVM preparation did not complete$/m);
  assert.doesNotMatch(full.stdout, /^\[integration-g5-stop\] run argv/m);
  assert.equal(full.status, 1, full.stderr);
  assert.equal(full.stdout.match(/^integration-.+ PASS$/gm)?.length, 8);
  for (const [name, measurements] of [
    ['legacy receipt', ''],
    ['missing fixture marker', ' g5-residue=ok'],
    ['missing residue marker', ' g5-fixture=ok'],
    ['both markers', ' g5-fixture=ok g5-residue=ok'],
  ] as const) {
    await t.test('G5 with 12 passing cases and ' + name, () => {
      writeFileSync(join(bin, 'g5-measurements'), measurements);
      const result = run('full', '', 'true');
      assert.match(result.stdout, /^\[integration-g5-stop\]     1\.\.12$/m, result.stderr);
      if (name === 'both markers') {
        assert.equal(result.status, 0, result.stderr);
        assert.match(result.stdout, /^integration-g5-stop PASS$/m);
      } else {
        assert.doesNotMatch(result.stdout, /^integration-g5-stop PASS$/m);
        assert.equal(result.status, 1, result.stderr);
        assert.match(result.stderr, /^integration-g5-stop FAIL: .*G5 fixture and residue/m);
      }
    });
  }
  for (const [tap, slot] of [['short', 'integration-postgres-a'], ['short-b', 'integration-postgres-b'], ['missing', 'integration-launcher']] as const) {
    const result = run(tap);
    assert.equal(result.status, 1, result.stderr);
    assert.ok(result.stderr.includes(`${slot} FAIL: Suite observation did not satisfy the policy`), result.stderr);
  }
  const online = run('online');
  assert.equal(online.status, 1, online.stderr);
  assert.match(online.stderr, /integration-postgres-a BLOCKED: .*daemon disconnect failed/);
  assert.match(online.stderr, /^integration-g5-stop BLOCKED: KVM preparation did not complete$/m);
  assert.doesNotMatch(online.stdout, /^\[integration-/m);
  const symlink = run('symlink');
  assert.equal(symlink.status, 1, symlink.stderr);
  assert.match(symlink.stdout, /^integration-postgres-a PASS$/m);
  assert.match(symlink.stderr, /^integration-postgres-b BLOCKED: .*socket/m);
  assert.doesNotMatch(symlink.stdout, /^\[integration-(?!postgres-a\])/m);
  assert.match(full.stdout, /^\[integration-postgres-a\] runtime directory mounted$/m);

  const slotArgs = (stdout: string) => [...stdout.matchAll(/^\[([^\]]+)\] run argv (.+)$/gm)]
    .map(([, slot, argv]) => {
      assert.ok(slot && argv);
      return { slot, args: JSON.parse(argv) as string[] };
    });
  const tmpfsMounts = (args: string[]) => args.filter((_, index) => args[index - 1] === '--tmpfs');
  await t.test('v2 uses one executable /tmp for the shim, SWC and check', () => {
    const { args } = slotArgs(full.stdout).find(({ slot }) => slot === 'v2') ?? assert.fail('missing v2');
    assert.deepEqual(tmpfsMounts(args), ['/tmp:rw,exec,nosuid,nodev,uid=1000,gid=1000,mode=0700']);
    assert.ok(args.indexOf('TMPDIR=/tmp') > args.indexOf('-i'));
    assert.match(full.stdout, /\[v2\] shim PASS[\s\S]*\[v2\] swc resolve path=.*[\s\S]*binding loaded[\s\S]*\[v2\] swc load PASS[\s\S]*transform called[\s\S]*\[v2\] swc transform PASS[\s\S]*check invoked/);
    assert.deepEqual(readdirSync(temp), []);
  });

  await t.test('only the launcher slot mounts a private Docker CLI directory', () => {
    const assertDockerMounts = (stdout: string, home: string) => {
      const slots = slotArgs(stdout).filter(({ slot }) => slot.startsWith('integration-'));
      assert.equal(slots.length, 8);
      for (const { slot, args } of slots) {
        const mounts = ['/tmp:rw,nosuid,nodev,mode=1777'];
        if (slot === 'integration-launcher') {
          mounts.push(`${home}/.docker:rw,noexec,nosuid,nodev,uid=1000,gid=1000,mode=0700`);
        }
        assert.deepEqual(tmpfsMounts(args), mounts, slot);
        assert.ok(args.includes('HOME=/home/admission'), slot);
      }
    };
    assertDockerMounts(full.stdout, '/home/node');
    const override = run('full', `node@sha256:${'b'.repeat(64)}`);
    assert.equal(override.status, 1, override.stderr);
    assertDockerMounts(override.stdout, '/home/runner');
  });

  await t.test('only test:it:a traces the real Telegram caller without a wrapper', () => {
    const slots = slotArgs(full.stdout);
    assert.deepEqual(slots.filter(({ args }) => args.includes('V2_TELEGRAM_PROCESS_TRACE=1')).map(({ slot }) => slot),
      ['integration-postgres-a']);
    const postgres = slots.find(({ slot }) => slot === 'integration-postgres-a')?.args ?? assert.fail('missing postgres');
    const command = postgres.slice(postgres.indexOf('-i') + 1).filter(arg => !/^[A-Z_][A-Z_0-9]*=/.test(arg));
    assert.deepEqual(command, ['npm', '--ignore-scripts', 'run', '--silent', 'test:it:a']);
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

  const measurements = ['command -v ip', 'readlink /proc/self/ns/net', 'ls /sys/class/net',
    'ip -4 route show', 'ip -6 route show default'];
  const assertProbe = (stdout: string) => {
    for (const measurement of measurements) {
      assert.ok(stdout.includes(`[daemon offline] ${measurement} exit=`), `missing measurement ${measurement}`);
    }
  };
  const assertTapsInProbeNamespace = (stdout: string) => {
    const namespace = stdout.match(/^\[daemon offline\] probe namespace (\S+)$/m)?.[1];
    assert.ok(namespace);
    assert.deepEqual([...stdout.matchAll(/^\[integration-.+\] TAP namespace (\S+)$/gm)].map(match => match[1]),
      Array(8).fill(namespace));
    assert.equal(stdout.match(/^integration-.+ PASS$/gm)?.length, 8);
  };
  await t.test('daemon accepts loopback with addresses in the namespace shared by all TAP callers', () => {
    assertProbe(full.stdout);
    assertTapsInProbeNamespace(full.stdout);
    for (const measurement of measurements) {
      assert.ok(full.stdout.includes(`[daemon offline] ${measurement} verdict=PASS\n`));
    }
  });
  await t.test('daemon accepts all seven inactive unaddressed kernel tunnels for all TAP callers', () => {
    const result = run('tunnels');
    const probeOutput = result.stdout.split('\n').filter(line => line.startsWith('[daemon offline]')).join('\n');
    assert.equal(result.status, 1, `${probeOutput}\n${result.stderr}`);
    assertProbe(result.stdout);
    assertTapsInProbeNamespace(result.stdout);
    for (const tunnel of tunnels) {
      assert.ok(probeOutput.includes(`ip -o link show dev ${tunnel} verdict=PASS`), probeOutput);
      assert.ok(probeOutput.includes(`ip -o addr show dev ${tunnel} verdict=PASS`), probeOutput);
    }
  });
  const link = 'ip -o link show dev gre0';
  const addr = 'ip -o addr show dev gre0';
  for (const [scenario, measurement, diagnostic, verdict] of [
    ['link-up', link, 'exit=0 output=2: gre0@NONE: <NOARP,UP>', 'FAIL'],
    ['link-lower-up', link, 'exit=0 output=2: gre0@NONE: <NOARP,LOWER_UP>', 'FAIL'],
    ['link-missing', link, 'exit=0 output=\n', 'FAIL'],
    ['link-unreadable', link, 'exit=0 output=2: gre0@NONE: <NOARP mtu', 'FAIL'],
    ['addr-ipv4', addr, 'exit=0 output=2: gre0 inet 192.0.2.2/32', 'FAIL'],
    ['addr-ipv6', addr, 'exit=0 output=2: gre0 inet6 fe80::1/64 scope link', 'FAIL'],
    ['addr-error', addr, 'exit=2 output=\n', 'UNAVAILABLE'],
    ['ip-error', 'ip -4 route show', 'exit=2 output=\n', 'UNAVAILABLE'],
    ['uplink', 'ls /sys/class/net', 'exit=0 output=lo\n[daemon offline] eth0\n', 'FAIL'],
    ['ipv4', 'ip -4 route show', 'exit=0 output=192.0.2.0/24 dev gre0 scope link', 'FAIL'],
    ['ipv6', 'ip -6 route show default', 'exit=0 output=default dev gre0', 'FAIL'],
  ] as const) {
    await t.test(`daemon ${scenario} blocks all TAP callers`, () => {
      const result = run(scenario);
      assert.equal(result.status, 1, result.stderr);
      assertProbe(result.stdout);
      assert.ok(result.stdout.includes(`[daemon offline] ${measurement} ${diagnostic}`), result.stdout);
      assert.ok(result.stdout.includes(`[daemon offline] ${measurement} verdict=${verdict}\n`), result.stdout);
      assert.equal(result.stderr.match(/^integration-.+ BLOCKED: .*daemon offline failed/gm)?.length, 8);
      assert.doesNotMatch(result.stdout, /^\[integration-/m);
    });
  }
});
