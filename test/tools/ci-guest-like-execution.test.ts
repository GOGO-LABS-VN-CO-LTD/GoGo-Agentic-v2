import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, copyFileSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { fileURLToPath } from 'node:url';
import { critiqueANames, critiqueASlot, critiqueBNames, critiqueBSlot, dispatchPlannerOnlyNames, dispatchPlannerSlot, historicalDispatchPlannerGate,
  historicalDispatchPlannerNames, historicalTransitionCloseGate, legacyDispatchPlannerOnlyNames, pilotSlots, transitionCloseNames,
  transitionCloseSlot } from './temporal-tap-fixtures.ts';
import { unitTap } from './unit-tap-fixtures.ts';
import { v2UnitShard, v2UnitShards, verificationShard } from '../../tools/ci-shards.ts';
import { policySchema } from '../../tools/trusted-admission/contract.ts';
import { callerReissueBaseSha } from '../../tools/trusted-admission/temporal-pilot.ts';

const repository = fileURLToPath(new URL('../../', import.meta.url));
const tunnels = ['erspan0', 'gre0', 'gretap0', 'ip6gre0', 'ip6tnl0', 'sit0', 'tunl0'];
const guestSlots = ['integration-postgres-a-entry', 'integration-postgres-a', 'integration-postgres-b-publication',
  'integration-postgres-b-publication-reconcile', 'integration-postgres-b-recovery', 'integration-postgres-c',
  'integration-launcher', 'integration-g5-stop'];
const daemonSlots = ['integration-temporal-lifecycle', ...pilotSlots, 'integration-temporal-workflow',
  'integration-temporal-brain', 'integration-temporal-br20', 'integration-g5-workspace'];

function guestLikeFixture(t: TestContext, beforePlannerCutover = false, splitV2 = false) {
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
  if (!splitV2 || beforePlannerCutover) {
    const file = join(fixture, 'tools/trusted-admission/policy.json');
    const policy = policySchema.parse(JSON.parse(readFileSync(file, 'utf8')));
    const historicalGates = beforePlannerCutover ? [historicalDispatchPlannerGate, historicalTransitionCloseGate] : [];
    const roster = policy.roster.filter(gate => splitV2 || !v2UnitShard(gate.slot)).map(
      gate => historicalGates.find(historical => historical.slot === gate.slot) ?? gate,
    );
    writeFileSync(file, JSON.stringify({ ...policy, roster }));
  }
  execFileSync('git', ['add', '.'], { cwd: fixture });
  const tree = execFileSync('git', ['write-tree'], { cwd: fixture, encoding: 'utf8' }).trim();
  const head = execFileSync('git', ['-c', 'user.name=fixture', '-c', 'user.email=fixture@example.invalid',
    'commit-tree', tree, '-m', 'Guest-like fixture'], { cwd: fixture, encoding: 'utf8' }).trim();
  execFileSync('git', ['update-ref', 'HEAD', head], { cwd: fixture });
  const guestDisk = 'offline guest disk fixture';
  const guestDigest = createHash('sha256').update(guestDisk).digest('hex');
  const pinPath = join(fixture, 'tools/trusted-admission/guest-image.json');
  const guestPin = JSON.stringify({ url: 'https://images.example.test/guest.qcow2', sha256: guestDigest });
  writeFileSync(pinPath, guestPin);
  const temp = join(bin, 'tmp');
  const probe = join(bin, 'probe');
  mkdirSync(temp);
  mkdirSync(probe);
  const executable = (path: string, script: string) => writeFileSync(path, `#!/bin/sh\n${script}\n`, { mode: 0o755 });
  executable(join(bin, 'npm'), [
    'case "$4" in',
    'check|check:verify) printf "check invoked\\n" ;;',
    ...v2UnitShards.map(shard => `${shard.script}) cat <<'UNIT_TAP'\n${unitTap(shard, 0)}UNIT_TAP\n;;`),
    '*) exit 1 ;;',
    'esac',
  ].join('\n'));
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
const { appendFileSync, readFileSync, symlinkSync, unlinkSync, writeFileSync } = require('node:fs');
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
  if (process.env.TEMPORAL_VM_SLOT) appendFileSync(join(bin, 'guest-events'), 'isolated daemon\\n');
  const sysctl = args.indexOf('--sysctl');
  if (sysctl === -1 || args[sysctl + 1] !== 'net.ipv4.ip_local_port_range=10000 32767') process.exit(45);
  if (!daemonSocketDir || !args.includes('unix:///ci-docker-socket/docker.sock') ||
      !args.includes('XDG_RUNTIME_DIR=/ci-docker') || !args.includes('/ci-docker:rw,nosuid,nodev,mode=0700,uid=1000,gid=1000')) process.exit(44);
  writeFileSync(join(daemonSocketDir.split(',')[1].slice(4), 'docker.sock'), 'socket fixture');
}
if (args.some(arg => arg.includes('node -v'))) {
  const { node } = JSON.parse(readFileSync('tools/trusted-admission/guest-image/inputs.lock.json'));
  process.stdout.write(node.version + '\\n' + node.npm + '\\n');
}
if (args[0] === 'exec' && args.some(arg => arg.includes('info --format'))) process.stdout.write('rootless\\n');
if (args[0] === 'exec' && args[2] === 'cat' && args[3] === '/proc/sys/net/ipv4/ip_local_port_range') {
  console.log('10000\\t32767');
}
if (args[0] === 'top' && args[2] === '-eo' && args[3] === 'pid,comm') {
  console.log('PID COMMAND\\n101 rootlesskit\\n102 dockerd');
}
if (args[0] === 'exec' && args[5] === 'port' && args[6] === 'port-range-probe') {
  console.log('127.0.0.1:32768');
}
if (args[0] === 'network' && args[1] === 'disconnect' && process.env.GUEST_TEST_TAP === 'online') process.exit(43);
if (args[0] === 'exec' && args[2] === 'sh' && args.at(-1).includes('/sys/class/net')) {
  console.log('probe namespace ' + args[1]);
  shell(args.slice(3), { PATH: join(bin, 'probe') + ':' + process.env.PATH });
}
const script = args.at(-1);
if (args[0] === 'run' && (script === 'check' || script === 'check:verify' || script.startsWith('test:v2:'))) {
  if (!args.includes('--network=none')) process.exit(42);
  console.log('run argv ' + JSON.stringify(args));
  const command = args.indexOf('sh', args.indexOf('-i'));
  if (command === -1) console.log('check invoked');
  else shell(args.slice(command + 1), { TMPDIR: join(bin, 'tmp') });
}
const gate = JSON.parse(readFileSync(join(bin, 'checkout', 'tools/trusted-admission/policy.json'))).roster.find(
  gate => gate.kind === 'tap' && gate.script === script);
if (args[0] === 'run' && gate) {
  console.log('run argv ' + JSON.stringify(args));
  const network = args.find(arg => arg.startsWith('--network=container:'));
  if (!network) process.exit(42);
  console.log('TAP namespace ' + network.slice('--network=container:'.length));
  const checkout = mounts.find(mount => mount.endsWith(',dst=/checkout,readonly')).split(',')[1].slice(4);
  const runtime = join(dirname(checkout), 'docker-runtime');
  if (process.env.GUEST_TEST_TAP === 'symlink' && gate.slot === 'integration-temporal-lifecycle') {
    const socket = join(runtime, 'docker.sock');
    unlinkSync(socket);
    symlinkSync('missing-fixture', socket);
  }
  if (mounts.includes('type=bind,src=' + runtime + ',dst=/run/user/1000,readonly') &&
      !mounts.some(mount => mount.includes('dst=/run/user/1000/docker.sock'))) console.log('runtime directory mounted');
  const cases = Array.from({ length: gate.minimum }, (_, i) =>
    'await t.test(' + JSON.stringify(gate.requiredCases?.[i] ?? (i === 0 ?
      gate.requiredCase ?? 'fixture case 0' : 'fixture case ' + i)) + ', () => {});').join('');
  const protectedNames = ${JSON.stringify({
    [historicalDispatchPlannerGate.script]: historicalDispatchPlannerNames,
    'test:temporal-pilot-planner-only:it': dispatchPlannerOnlyNames,
    'test:temporal-pilot-transition-close:it': transitionCloseNames,
    'test:temporal-pilot-critique-a:it': critiqueANames,
    'test:temporal-pilot-critique-b:it': critiqueBNames,
  })}[script];
  if (gate.slot === '${critiqueASlot}' && process.env.GUEST_TEST_TAP === 'extra-case') protectedNames.push('new critique case');
  const source = 'const {test} = require("node:test");' + (protectedNames
    ? protectedNames.map(name => 'test(' + JSON.stringify(name) + ', () => {});').join('')
    : 'test(' + JSON.stringify(gate.title) + ', async t => {' + cases + '});');
  process.stdout.write(execFileSync(process.execPath, ['--test-reporter=tap', '-e', source], {
    env: { PATH: process.env.PATH }
  }));
}
`);
  chmodSync(command, 0o755);
  executable(join(bin, 'xorriso'), 'touch seed.iso');
  executable(join(bin, 'curl'), `printf 'download\\n' >> "$(dirname "$0")/guest-events"
  case "$(cat "$(dirname "$0")/guest-scenario")" in
    download-error) exit 22 ;;
    bad-digest) printf 'wrong disk' > guest.qcow2 ;;
    *) printf '%s' '${guestDisk}' > guest.qcow2 ;;
  esac`);
  executable(join(bin, 'sha256sum'), [
    'printf "sha256\\n" >> "$(dirname "$0")/guest-events"',
    "node -e 'const { createHash } = require(\"node:crypto\");",
    'console.log(createHash("sha256").update(require("node:fs").readFileSync(process.argv[1])).digest("hex"));\' "$1"',
  ].join('\n'));
  executable(join(bin, 'qemu-img'), "printf '%s\\n' '{\"format\":\"qcow2\"}'");
  writeFileSync(join(bin, 'qemu-system-x86_64'), `#!${process.execPath}
const assert = require('node:assert/strict');
const { execFileSync, spawnSync } = require('node:child_process');
const { appendFileSync, chmodSync, existsSync, readFileSync, statSync, writeFileSync } = require('node:fs');
const { join } = require('node:path');
const head = readFileSync('seed/head', 'utf8').trim();
assert.equal(head, readFileSync(join(__dirname, 'expected-head'), 'utf8'));
// Keep Git's host warnings out of the fixture's QEMU stderr.
const packStdio = ['ignore', 'pipe', 'pipe'];
execFileSync('git', ['index-pack', 'seed/candidate.pack'], { stdio: packStdio });
const objects = execFileSync('git', ['verify-pack', '-v', 'seed/candidate.idx'], { encoding: 'utf8', stdio: packStdio });
assert.ok(objects.split('\\n').some(line => line.startsWith(head + ' commit ')), objects);
const script = readFileSync('seed/command', 'utf8').trim();
const roster = JSON.parse(readFileSync(join(__dirname, 'checkout/tools/trusted-admission/policy.json'))).roster;
const gate = roster.find(gate => gate.script === script);
assert.ok(${JSON.stringify([...guestSlots, ...pilotSlots])}.includes(gate?.slot), script);
const args = process.argv.slice(2);
assert.equal(args[args.indexOf('-nic') + 1], 'none');
assert.ok(args.includes('-snapshot'));
assert.equal(args[args.indexOf('-drive') + 1], 'file=guest.qcow2,if=virtio,format=qcow2');
assert.equal(statSync('guest.qcow2').mode & 0o777, 0o400);
appendFileSync(join(__dirname, 'guest-events'), 'boot ' + gate.slot + '\\n');
const pilotNames = ${JSON.stringify({
    [dispatchPlannerSlot]: dispatchPlannerOnlyNames, [transitionCloseSlot]: transitionCloseNames,
    [critiqueASlot]: critiqueANames, [critiqueBSlot]: critiqueBNames,
  })}[gate.slot];
const scenario = readFileSync(join(__dirname, 'guest-scenario'), 'utf8');
if (pilotNames) {
  const git = (args, input) => execFileSync('git', args, { encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'], input });
  git(['init', '--quiet', '--template=', 'unpacked']);
  git(['-C', 'unpacked', 'index-pack', '--stdin'], readFileSync('seed/candidate.pack'));
  assert.equal(git(['-C', 'unpacked', 'cat-file', '-t', head]).trim(), 'commit');
  if (gate.slot === '${critiqueBSlot}') {
    assert.equal(git(['-C', 'unpacked', 'cat-file', '-t', '${callerReissueBaseSha}']).trim(), 'commit');
  }
  const names = scenario === 'pilot-short' ? pilotNames.slice(1) : pilotNames;
  const source = 'const {test} = require("node:test");' + names.map(name => 'test(' + JSON.stringify(name) +
    ', () => {' + (scenario === 'pilot-fail' && name.endsWith('critic-prestart-retry')
      ? 'throw new Error("critic retry assertion");' : '') + '});').join('');
  const result = spawnSync(process.execPath, ['--test-reporter=tap', '-e', source]);
  assert.ok(result.status === 0 || result.status === 1);
  writeFileSync('status', 'admission-v1 ' + head + (result.status === 0 ? ' 0\\n' : ' fail:gate:1\\n'));
  console.log('# script ' + script);
  process.stdout.write(result.stdout);
  return;
}
const g5 = gate.slot === 'integration-g5-stop';
const fixturePath = 'seed/g5-fixture-image';
assert.equal(existsSync(fixturePath), g5);
if (scenario === 'runner-reuse' && readFileSync(join(__dirname, 'guest-events'), 'utf8').split('boot ').length > 2) {
  writeFileSync(2, 'second QEMU exited during startup');
  process.exit(1);
}
if (scenario === 'postgres-timeout' && gate.slot === 'integration-postgres-a') {
  setInterval(() => {}, 60_000);
  return;
}
if (scenario === 'full-roster') {
  const previousSlot = join(__dirname, 'postgres-a-directory');
  if (gate.slot === 'integration-postgres-a') writeFileSync(previousSlot, process.cwd());
  if (gate.slot === 'integration-postgres-b-publication') {
    const directory = readFileSync(previousSlot, 'utf8');
    assert.notEqual(directory, process.cwd());
    assert.equal(existsSync(directory), false, 'Postgres A slot directory still exists at B boot');
  }
}
if (gate.slot === 'integration-postgres-a' && scenario === 'qemu-boot-error') {
  writeFileSync(2, 'qemu fixture: successful boot warning\\n');
}
if (gate.slot === 'integration-postgres-b-publication' && scenario === 'qemu-boot-error') {
  writeFileSync(2, 'qemu fixture: boot\\x00 failed\\x1b\\u202e' + '.'.repeat(600) + 'truncated tail\\nsecond line\\n');
  process.exit(1);
}
let measurements = '';
if (g5) {
  assert.match(readFileSync(fixturePath, 'utf8'), /^node:.+@sha256:[a-f0-9]{64}\\n$/);
  if (scenario !== 'no-fixture' && scenario !== 'legacy') measurements += ' g5-fixture=ok';
  if (scenario !== 'no-residue' && scenario !== 'legacy') measurements += ' g5-residue=ok';
}
assert.equal(existsSync('seed/telegram-process-trace'), script === 'test:it:a');
const postgresA = gate.slot === 'integration-postgres-a';
if (gate.slot === 'integration-postgres-a-entry' && scenario === 'disk-changed') {
  chmodSync('guest.qcow2', 0o600);
  writeFileSync('guest.qcow2', 'changed between boots');
  chmodSync('guest.qcow2', 0o400);
}
const receiptHead = postgresA && scenario === 'wrong-head' ? '0'.repeat(40) : head;
const exit = postgresA && scenario === 'nonzero-exit' ? 1 : 0;
writeFileSync('status', 'admission-v1 ' + receiptHead + ' ' + exit + measurements + '\\n');
const short = (g5 && scenario === 'g5-short') || (postgresA && scenario === 'short') ||
  (gate.slot === 'integration-postgres-b-publication' && scenario === 'short-b') ||
  (gate.slot === 'integration-postgres-c' && scenario === 'short-c');
const count = (g5 ? 12 : gate.minimum) - Number(short) +
  Number(gate.slot === 'integration-postgres-b-recovery' && scenario === 'extra-case');
const requiredCase = gate.slot === 'integration-launcher' && scenario === 'missing' ? undefined : gate.requiredCase;
const cases = Array.from({ length: count }, (_, i) =>
  '    ok ' + (i + 1) + ' - ' + (gate.requiredCases?.[i] ?? (i === 0 && requiredCase ? requiredCase : 'fixture case ' + i)));
console.log(['TAP version 13', '# script ' + script, '# Subtest: ' + gate.title, ...cases, '    1..' + count,
  'ok 1 - ' + gate.title, '1..1', '# tests ' + (count + 1), '# fail 0', '# skipped 0', '# todo 0'].join('\\n'));
`, { mode: 0o755 });
  writeFileSync(join(bin, 'sudo'), `#!${process.execPath}
const { execFileSync } = require('node:child_process');
const { lstatSync } = require('node:fs');
const args = process.argv.slice(3);
if (args.join(' ') === 'nsenter --target 102 --net -- cat /proc/sys/net/ipv4/ip_local_port_range') {
  console.log(process.env.GUEST_TEST_TAP === 'overlap' ? '10000\\t32767' : '32768\\t60999');
}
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
  const clock = join(bin, 'timeout-clock.cjs');
  writeFileSync(clock, `const cp = require('node:child_process');
const spawn = cp.spawnSync;
cp.spawnSync = function(tool, args, options) {
  if (tool === 'qemu-system-x86_64') {
    require('node:assert/strict').equal(options.timeout, 1_080_000);
    const script = require('node:fs').readFileSync(require('node:path').join(options.cwd, 'seed/command'), 'utf8').trim();
    if (script === 'test:it:a') return spawn(tool, args, { ...options, timeout: 300 });
  }
  return spawn(tool, args, options);
};
require('node:module').syncBuiltinESMExports();`);
  const eventsPath = join(bin, 'guest-events');
  const guestEvents = () => readFileSync(eventsPath, 'utf8').trim().split('\n').filter(Boolean);
  const run = (scenario: string, image = '', kvmReady = '', group = '', candidate = fixture, candidateHead = head, temporalVmSlot = '') => {
    // Host tools receive only PATH and HOME.
    writeFileSync(join(bin, 'guest-scenario'), scenario);
    writeFileSync(join(bin, 'expected-head'), candidateHead);
    writeFileSync(eventsPath, '');
    return spawnSync(process.execPath, ['tools/ci-guest-like.ts', fixture, candidate, candidateHead], {
      cwd: repository, encoding: 'utf8', env: {
        ...process.env, ...(scenario === 'postgres-timeout' ? { NODE_OPTIONS: '--require=' + clock } : {}), PATH: `${bin}:${process.env.PATH}`,
        GUEST_LIKE_DAEMON_IMAGE: `docker@sha256:${'a'.repeat(64)}`, GUEST_TEST_TAP: scenario,
        GUEST_LIKE_GROUP: group, GUEST_LIKE_RUNTIME_IMAGE: image, GUEST_LIKE_KVM_READY: kvmReady, TEMPORAL_VM_SLOT: temporalVmSlot,
      },
    });
  };
  const slotArgs = (stdout: string) => [...stdout.matchAll(/^\[([^\]]+)\] run argv (.+)$/gm)]
    .map(([, slot, argv]) => {
      assert.ok(slot && argv);
      return { slot, args: JSON.parse(argv) as string[] };
    });
  return { bin, fixture, head, temp, guestPin, guestDigest, pinPath, guestEvents, run, slotArgs };
}

void test('#518 the CLI boots only the selected Temporal gate with its required Git objects', t => {
  const { bin, fixture, run, guestEvents, slotArgs } = guestLikeFixture(t, false, true);
  const candidate = join(bin, 'pilot-candidate');
  execFileSync('git', ['clone', '--quiet', fixture, candidate]);
  const git = (...args: string[]) => execFileSync('git', args, { cwd: candidate, encoding: 'utf8', stdio: 'pipe' }).trim();
  // Replay #503: the candidate raised unit A and retained the existing unit B minimum.
  const policyPath = 'tools/trusted-admission/policy.json';
  const policy = policySchema.parse(JSON.parse(readFileSync(join(candidate, policyPath), 'utf8')));
  for (const [slot, minimum] of [['integration-v2-unit-a', 1024], ['integration-v2-unit-b', 1610]] as const) {
    const gate = policy.roster.find(entry => entry.slot === slot);
    assert.ok(gate?.kind === 'tap');
    gate.minimum = minimum;
  }
  writeFileSync(join(candidate, policyPath), JSON.stringify(policy));
  git('add', policyPath);
  git('-c', 'user.name=fixture', '-c', 'user.email=fixture@example.invalid',
    'commit', '--quiet', '-m', 'Temporal candidate with updated unit A minimum');
  const head = git('rev-parse', 'HEAD');
  const execute = (slot: string, ready = 'true') => run('full', '', ready, slot, candidate, head, slot);
  const expectBoot = (slot: string, script: string) => {
    const result = execute(slot);
    assert.deepEqual(guestEvents(), ['download', 'sha256', 'boot ' + slot], result.stderr);
    assert.equal(result.status, 0, result.stderr);
    assert.deepEqual(slotArgs(result.stdout), []);
    assert.match(result.stdout, new RegExp('^\\[' + slot + '\\] receipt admission-v1 ' + head + ' 0$', 'm'));
    assert.ok(result.stdout.includes('[' + slot + '] # script ' + script + '\n'));
    assert.ok(result.stdout.includes('[' + slot + '] TAP version 13\n'));
  };
  for (const [slot, script] of [
    [dispatchPlannerSlot, 'test:temporal-pilot-planner-only:it'],
    [transitionCloseSlot, 'test:temporal-pilot-transition-close:it'],
    [critiqueASlot, 'test:temporal-pilot-critique-a:it'],
  ] as const) expectBoot(slot, script);

  const noKvm = execute(critiqueASlot, '');
  assert.equal(noKvm.status, 1);
  assert.match(noKvm.stderr, /KVM preparation did not complete/);
  assert.deepEqual(guestEvents(), []);

  const missingBase = execute(critiqueBSlot);
  const missingBaseEvents = guestEvents();

  const pack = readFileSync(join(repository, 'test/fixtures/caller-reissue-046e8b4.pack'));
  execFileSync('git', ['index-pack', '--stdin'], { cwd: candidate, input: pack, stdio: ['pipe', 'pipe', 'pipe'] });
  writeFileSync(join(candidate, '.git/shallow'), callerReissueBaseSha + '\n');
  expectBoot(critiqueBSlot, 'test:temporal-pilot-critique-b:it');
  assert.equal(missingBase.status, 1);
  assert.ok(missingBase.stderr.includes('Missing pinned caller reissue base ' + callerReissueBaseSha));
  assert.deepEqual(missingBaseEvents, []);

  const short = run('pilot-short', '', 'true', critiqueBSlot, candidate, head, critiqueBSlot);
  assert.equal(short.status, 1);
  assert.match(short.stderr, /Temporal pilot TAP did not report every expected top-level case exactly once/);
  const failure = run('pilot-fail', '', 'true', critiqueBSlot, candidate, head, critiqueBSlot);
  assert.equal(failure.status, 1);
  assert.match(failure.stdout, /^\[integration-temporal-pilot-critique-b\] not ok .*critic-prestart-retry$/m);
  assert.match(failure.stdout, /^\[integration-temporal-pilot-critique-b\] .*critic retry assertion/m);
  assert.match(failure.stderr, /guest supervisor step=gate exit=1/);
});

void test('#454 Guest-like blocks the legacy caller case when its pinned base is missing', t => {
  const { bin, fixture, run } = guestLikeFixture(t);
  const candidate = join(bin, 'legacy-caller');
  execFileSync('git', ['clone', '--quiet', fixture, candidate]);
  mkdirSync(join(candidate, 'test/integration'), { recursive: true });
  const path = 'test/integration/temporal-pilot-caller-reissue-legacy.test.ts';
  writeFileSync(join(candidate, path), '');
  execFileSync('git', ['add', path], { cwd: candidate });
  execFileSync('git', ['-c', 'user.name=fixture', '-c', 'user.email=fixture@example.invalid',
    'commit', '--quiet', '-m', 'Include the legacy caller case'], { cwd: candidate });
  const head = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: candidate, encoding: 'utf8' }).trim();
  const result = run('full', '', '', critiqueBSlot, candidate, head);
  assert.equal(result.status, 1);
  assert.match(result.stderr, /BLOCKED: preparation failed.*046e8b4b23d93e7529cef0b09687e3b91e30aa96/u);
});

void test('#426 Guest-like grades recovery and pilot TAP against the candidate increase', async t => {
  const { bin, fixture, run } = guestLikeFixture(t);
  const candidate = join(bin, 'proposal');
  execFileSync('git', ['clone', '--quiet', fixture, candidate]);
  const policyFile = join(candidate, 'tools/trusted-admission/policy.json');
  const policy = policySchema.parse(JSON.parse(readFileSync(policyFile, 'utf8')));
  const recoverySlot = 'integration-postgres-b-recovery';
  for (const gate of policy.roster) {
    if (gate.kind !== 'tap' || (gate.slot !== recoverySlot && gate.slot !== critiqueASlot)) continue;
    gate.minimum++;
    gate.script = 'untrusted-command';
    if (gate.slot === critiqueASlot) gate.pilotCases?.push('new critique case');
  }
  writeFileSync(policyFile, JSON.stringify(policy));
  execFileSync('git', ['-c', 'user.name=fixture', '-c', 'user.email=fixture@example.invalid',
    'commit', '--quiet', '-am', 'Raise TAP expectations'], { cwd: candidate });
  const proposal = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: candidate, encoding: 'utf8' }).trim();
  for (const slot of [recoverySlot, critiqueASlot]) await t.test(slot, () => {
    const increased = run('extra-case', '', 'true', slot, candidate, proposal);
    assert.equal(increased.status, 0, increased.stderr);
    assert.ok(increased.stdout.includes(slot + ' PASS'));
    const unchanged = run('extra-case', '', 'true', slot);
    assert.equal(unchanged.status, 1, unchanged.stderr);
    assert.ok(unchanged.stderr.includes(slot + ' FAIL:'));
  });
});

void test('#426 a candidate with an unedited older policy uses the current protected minimum', t => {
  const { bin, fixture, head, run } = guestLikeFixture(t);
  const candidate = join(bin, 'older');
  execFileSync('git', ['clone', '--quiet', fixture, candidate]);
  const slot = 'integration-postgres-b-recovery';
  const policyFile = join(fixture, 'tools/trusted-admission/policy.json');
  const policy = policySchema.parse(JSON.parse(readFileSync(policyFile, 'utf8')));
  const recovery = policy.roster.find(gate => gate.slot === slot);
  assert.ok(recovery?.kind === 'tap');
  recovery.minimum++;
  writeFileSync(policyFile, JSON.stringify(policy));
  execFileSync('git', ['-c', 'user.name=fixture', '-c', 'user.email=fixture@example.invalid',
    'commit', '--quiet', '-am', 'Advance protected minimum'], { cwd: fixture });
  execFileSync('git', ['fetch', '--quiet', 'origin'], { cwd: candidate });
  const result = run('full', '', 'true', slot, candidate, head);
  assert.equal(result.status, 0, result.stderr);
  assert.ok(result.stdout.includes(slot + ' PASS'));
});

void test('#458 guest-like runs the protected 28-case script against the planner cutover candidate', t => {
  const { bin, fixture, run, slotArgs } = guestLikeFixture(t, true);
  const candidate = join(bin, 'staged-policy');
  execFileSync('git', ['clone', '--quiet', fixture, candidate]);
  const policyFile = 'tools/trusted-admission/policy.json';
  const policy = policySchema.parse(JSON.parse(readFileSync(join(repository, policyFile), 'utf8')));
  const roster = policy.roster.map(gate => gate.slot === transitionCloseSlot ? historicalTransitionCloseGate
    : gate.slot === dispatchPlannerSlot ? {
      ...gate, minimum: legacyDispatchPlannerOnlyNames.length, pilotCases: [...legacyDispatchPlannerOnlyNames],
    } : gate);
  writeFileSync(join(candidate, policyFile), JSON.stringify({ ...policy, roster }));
  execFileSync('git', ['-c', 'user.name=fixture', '-c', 'user.email=fixture@example.invalid',
    'commit', '--quiet', '-am', 'Propose planner cutover'], { cwd: candidate });
  const head = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: candidate, encoding: 'utf8' }).trim();
  const result = run('full', '', '', dispatchPlannerSlot, candidate, head);
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(slotArgs(result.stdout).map(({ slot, args }) => [slot, args.at(-1)]),
    [[dispatchPlannerSlot, 'test:temporal-pilot-dispatch-planner:it']]);
  assert.match(result.stdout, /^guest-like 1\/1 slots PASS$/m);
});

void test('F-02 the harness executes guest slots and enforces their prerequisites', async t => {
  const { fixture, head, temp, guestPin, guestDigest, pinPath, guestEvents, run, slotArgs } = guestLikeFixture(t);
  await t.test('a second VM exits during startup on a reused runner but each matrix leg boots once', () => {
    const shared = run('runner-reuse', '', 'true');
    assert.equal(shared.status, 1);
    assert.match(shared.stdout, /^integration-postgres-a-entry PASS$/m);
    assert.match(shared.stderr, /integration-postgres-a.*stderr=second QEMU exited during startup/);
    const independent = run('runner-reuse', '', 'true', 'integration-postgres-b-publication');
    assert.equal(independent.status, 0, independent.stderr);
    assert.deepEqual(guestEvents(), ['download', 'sha256', 'boot integration-postgres-b-publication']);
  });
  await t.test('postgres-a at the 18-minute deadline fails without a receipt and leaves B runnable', () => {
    const timeout = run('postgres-timeout', '', 'true', 'integration-postgres-a');
    assert.equal(timeout.status, 1);
    assert.match(timeout.stderr, /Admission QEMU: outcome=ETIMEDOUT .*signal=SIGKILL/);
    assert.match(timeout.stderr, /^integration-postgres-a FAIL:/m);
    assert.doesNotMatch(timeout.stdout, / receipt | PASS$/m);
    const next = run('postgres-timeout', '', 'true', 'integration-postgres-b-publication');
    assert.equal(next.status, 0, next.stderr);
    assert.match(next.stdout, /^integration-postgres-b-publication PASS$/m);
  });
  const full = run('full');
  await t.test('KVM unavailable blocks only VM slots without daemon fallback', () => {
    assert.deepEqual(guestEvents(), []);
    assert.equal(full.status, 1, full.stderr);
    assert.doesNotMatch(full.stdout, /^guest-like \d+\/\d+ slots PASS$/m);
    assert.deepEqual([...full.stderr.matchAll(/^(\S+) BLOCKED: KVM preparation did not complete$/gm)]
      .map(([, slot]) => slot), guestSlots);
    assert.deepEqual([...full.stdout.matchAll(/^(\S+) PASS$/gm)].map(([, slot]) => slot), ['v2', ...daemonSlots]);
    for (const slot of guestSlots) assert.ok(!full.stdout.includes(`[${slot}] run argv`), slot);
  });
  await t.test('guest-like runs the full eighteen-slot TA roster with eight pinned offline VM callers', () => {
    const result = run('full-roster', '', 'true');
    assert.equal(result.status, 0, result.stderr);
    const { roster } = policySchema.parse(JSON.parse(readFileSync(
      join(fixture, 'tools/trusted-admission/policy.json'), 'utf8',
    )));
    assert.equal(roster.length, 18);
    assert.ok(!roster.some(({ slot }) => slot === 'integration-postgres'));
    assert.deepEqual(guestEvents(), ['download', 'sha256',
      ...guestSlots.flatMap(slot => ['sha256', `boot ${slot}`])]);
    assert.deepEqual([...result.stdout.matchAll(/^\[(integration-\S+)\] # script (\S+)$/gm)]
      .map(([, slot, script]) => [slot, script]), [
      ['integration-postgres-a-entry', 'test:it:a:entry'],
      ['integration-postgres-a', 'test:it:a'],
      ['integration-postgres-b-publication', 'test:it:b:publication'],
      ['integration-postgres-b-publication-reconcile', 'test:it:b:publication:reconcile'],
      ['integration-postgres-b-recovery', 'test:it:b:recovery'],
      ['integration-postgres-c', 'test:it:c'],
      ['integration-launcher', 'test:launcher:it'],
      ['integration-g5-stop', 'test:g5-stop:it'],
    ]);
    assert.deepEqual([...result.stdout.matchAll(/^(\S+) PASS$/gm)].map(([, slot]) => slot),
      roster.map(({ slot }) => slot));
    assert.deepEqual(
      slotArgs(result.stdout).map(({ slot, args }) => [slot, args.at(-1)]),
      roster.filter(({ slot }) => !guestSlots.includes(slot)).map(({ slot, script }) => [slot, script]),
    );
    assert.match(result.stdout, /^guest-like 18\/18 slots PASS$/m);
    assert.match(result.stdout, /client_range=10000 32767 allocator_range=32768 60999/);
    assert.match(result.stdout, /published_port=32768/);
    for (const slot of guestSlots) {
      const markers = slot === 'integration-g5-stop' ? ' g5-fixture=ok g5-residue=ok' : '';
      assert.ok(result.stdout.includes(`${slot} qcow2_sha256=${guestDigest}\n`), slot);
      assert.ok(result.stdout.includes(`[${slot}] receipt admission-v1 ${head} 0${markers}\n`), slot);
      assert.ok(!result.stdout.includes(`[${slot}] run argv`), slot);
    }
  });
  await t.test('matrix legs execute each roster slot once on the intended runner', () => {
    const containers = run('full', '', '', 'containers');
    assert.equal(containers.status, 0, containers.stderr);
    assert.deepEqual(guestEvents(), []);
    const containerSlots = daemonSlots.filter(slot => !pilotSlots.some(pilot => pilot === slot));
    assert.deepEqual([...containers.stdout.matchAll(/^(\S+) PASS$/gm)].map(([, slot]) => slot), ['v2', ...containerSlots]);
    assert.deepEqual(slotArgs(containers.stdout).map(({ slot }) => slot), ['v2', ...containerSlots]);
    for (const [slot, script] of [
      [dispatchPlannerSlot, 'test:temporal-pilot-planner-only:it'],
      [transitionCloseSlot, 'test:temporal-pilot-transition-close:it'],
      [critiqueASlot, 'test:temporal-pilot-critique-a:it'],
      [critiqueBSlot, 'test:temporal-pilot-critique-b:it'],
    ] as const) {
      const result = run('full', '', '', slot);
      assert.equal(result.status, 0, result.stderr);
      assert.deepEqual(guestEvents(), []);
      const args = slotArgs(result.stdout);
      assert.deepEqual(args.map(entry => [entry.slot, entry.args.at(-1)]), [[slot, script]]);
      assert.ok(args[0]?.args.some(arg => arg.startsWith('--network=container:')));
      assert.deepEqual([...result.stdout.matchAll(/^(\S+) PASS$/gm)].map(([, passed]) => passed), [slot]);
    }
    for (const slot of guestSlots) {
      const result = run('full', '', 'true', slot);
      assert.equal(result.status, 0, result.stderr);
      assert.deepEqual(guestEvents(), ['download', 'sha256', 'boot ' + slot]);
      if (slot === 'integration-postgres-b-publication' || slot === 'integration-postgres-b-recovery') {
        assert.deepEqual([...result.stdout.matchAll(/^\[(integration-\S+)\] # script (\S+)$/gm)]
          .map(([, id, script]) => [id, script]), [[slot, 'test:it:b:' + slot.split('-').at(-1)]]);
      }
      assert.deepEqual([...result.stdout.matchAll(/^(\S+) PASS$/gm)].map(([, passed]) => passed), [slot]);
      assert.doesNotMatch(result.stdout, /run argv/);
    }
    const failure = run('short-b', '', 'true', 'integration-postgres-b-publication');
    assert.equal(failure.status, 1);
    assert.match(failure.stderr, /integration-postgres-b-publication FAIL: Suite observation did not satisfy the policy/);
  });
  for (const [scenario, diagnostic] of [
    ['download-error', 'Admission guest host command failed'],
    ['bad-digest', 'Admission guest image digest mismatch'],
    ['missing-pin', 'Admission guest image is awaiting an approved pin'],
  ] as const) {
    await t.test(`VM prerequisite ${scenario} blocks only the VM slots`, () => {
      if (scenario === 'missing-pin') writeFileSync(pinPath, 'null');
      try {
        const result = run(scenario, '', 'true');
        assert.equal(result.status, 1, result.stderr);
        assert.deepEqual(guestEvents(), scenario === 'missing-pin' ? [] :
          scenario === 'download-error' ? ['download'] : ['download', 'sha256']);
        assert.deepEqual([...result.stdout.matchAll(/^(\S+) PASS$/gm)].map(([, slot]) => slot), ['v2', ...daemonSlots]);
        for (const slot of guestSlots) {
          assert.ok(result.stderr.includes(`${slot} BLOCKED: ${diagnostic}`), result.stderr);
          assert.ok(!result.stdout.includes(`[${slot}]`), slot);
        }
      } finally {
        if (scenario === 'missing-pin') writeFileSync(pinPath, guestPin);
      }
    });
  }
  await t.test('guest-like reports bounded QEMU stderr when B fails to boot after A', () => {
    const result = run('qemu-boot-error', '', 'true');
    assert.equal(result.status, 1, result.stderr);
    assert.ok(result.stdout.includes(`[integration-postgres-a] receipt admission-v1 ${head} 0\n`));
    assert.match(result.stdout, /^integration-postgres-a PASS$/m);
    assert.match(result.stderr, /^integration-postgres-b-publication FAIL: Admission guest host command failed$/m);
    const excerpt = 'qemu fixture: boot failed'.padEnd(512, '.');
    assert.ok(result.stderr.includes(`[integration-postgres-b-publication] QEMU exitStatus=1 stderr=${excerpt}\n`), result.stderr);
    assert.doesNotMatch(result.stderr, /successful boot warning|truncated tail|second line/);
    assert.doesNotMatch(result.stdout, /qemu fixture|^\[integration-postgres-b-publication\] receipt |^integration-postgres-b-publication PASS$/m);
    assert.deepEqual(guestEvents().filter(event => event.startsWith('boot ')), guestSlots.map(slot => `boot ${slot}`));
  });
  await t.test('changing the shared qcow2 after one boot blocks the remaining boots', () => {
    const result = run('disk-changed', '', 'true');
    assert.equal(result.status, 1, result.stderr);
    assert.deepEqual(guestEvents(), ['download', 'sha256', 'sha256', 'boot integration-postgres-a-entry',
      ...guestSlots.slice(1).map(() => 'sha256')]);
    assert.deepEqual([...result.stderr.matchAll(/^(\S+) BLOCKED: Admission guest image digest mismatch$/gm)]
      .map(([, slot]) => slot), guestSlots.slice(1));
    assert.deepEqual([...result.stdout.matchAll(/^(\S+) PASS$/gm)].map(([, slot]) => slot),
      ['v2', 'integration-postgres-a-entry', ...daemonSlots]);
    assert.deepEqual(readdirSync(temp), []);
  });
  for (const [scenario, slot, diagnostic] of [
    ['wrong-head', 'integration-postgres-a', 'Guest supervisor did not confirm successful execution'],
    ['nonzero-exit', 'integration-postgres-a', 'Guest supervisor did not confirm successful execution'],
    ['short', 'integration-postgres-a', 'Suite observation did not satisfy the policy'],
    ['short-b', 'integration-postgres-b-publication', 'Suite observation did not satisfy the policy'],
    ['short-c', 'integration-postgres-c', 'Suite observation did not satisfy the policy'],
    ['missing', 'integration-launcher', 'Suite observation did not satisfy the policy'],
    ['legacy', 'integration-g5-stop', 'Guest supervisor did not confirm G5 fixture and residue'],
    ['no-fixture', 'integration-g5-stop', 'Guest supervisor did not confirm G5 fixture and residue'],
    ['no-residue', 'integration-g5-stop', 'Guest supervisor did not confirm G5 fixture and residue'],
    // #426: the g5-stop minimum is now the 12 supervised subtests, so the policy gate refuses 11 first.
    ['g5-short', 'integration-g5-stop', 'Suite observation did not satisfy the policy'],
  ] as const) {
    await t.test(`VM rejects ${scenario} for ${slot}`, () => {
      const result = run(scenario, '', 'true');
      assert.equal(result.status, 1, result.stderr);
      assert.ok(result.stderr.includes(`${slot} FAIL: ${diagnostic}`), result.stderr);
      if (slot === 'integration-g5-stop' && scenario !== 'g5-short') {
        assert.match(result.stdout, /^\[integration-g5-stop\]     1\.\.12$/m);
      }
      assert.deepEqual([...result.stdout.matchAll(/^(\S+) PASS$/gm)].map(([, passed]) => passed).sort(),
        ['v2', ...daemonSlots, ...guestSlots].filter(expected => expected !== slot).sort());
      assert.ok(!result.stdout.includes(`[${slot}] run argv`), slot);
    });
  }
  const online = run('online');
  assert.equal(online.status, 1, online.stderr);
  for (const slot of daemonSlots) assert.ok(online.stderr.includes(`${slot} BLOCKED: isolated daemon preparation failed`));
  assert.match(online.stderr, /daemon disconnect failed/);
  assert.match(online.stderr, /^integration-g5-stop BLOCKED: KVM preparation did not complete$/m);
  assert.doesNotMatch(online.stdout, /^\[integration-/m);
  const overlap = run('overlap');
  assert.equal(overlap.status, 1, overlap.stderr);
  assert.match(overlap.stderr, /Unexpected RootlessKit client or dockerd allocator range/);
  for (const slot of daemonSlots) assert.ok(overlap.stderr.includes(`${slot} BLOCKED: isolated daemon preparation failed`));
  assert.doesNotMatch(overlap.stdout, /^\[integration-/m);
  const symlink = run('symlink');
  assert.equal(symlink.status, 1, symlink.stderr);
  assert.match(symlink.stdout, /^integration-temporal-lifecycle PASS$/m);
  for (const slot of daemonSlots.slice(1)) {
    assert.ok(symlink.stderr.includes(`${slot} BLOCKED: invalid isolated daemon runtime or socket`));
  }
  assert.doesNotMatch(symlink.stdout, /^\[integration-(?!temporal-lifecycle\])/m);
  for (const slot of daemonSlots) assert.ok(full.stdout.includes(`[${slot}] runtime directory mounted\n`), slot);

  const tmpfsMounts = (args: string[]) => args.filter((_, index) => args[index - 1] === '--tmpfs');
  await t.test('v2 uses one executable /tmp for the shim, SWC and check', () => {
    const { args } = slotArgs(full.stdout).find(({ slot }) => slot === 'v2') ?? assert.fail('missing v2');
    assert.deepEqual(tmpfsMounts(args), ['/tmp:rw,exec,nosuid,nodev,uid=1000,gid=1000,mode=0700']);
    assert.ok(args.indexOf('TMPDIR=/tmp') > args.indexOf('-i'));
    assert.match(full.stdout, /\[v2\] shim PASS[\s\S]*\[v2\] swc resolve path=.*[\s\S]*binding loaded[\s\S]*\[v2\] swc load PASS[\s\S]*transform called[\s\S]*\[v2\] swc transform PASS[\s\S]*check invoked/);
    assert.deepEqual(readdirSync(temp), []);
  });

  await t.test('all daemon slots keep their Docker mounts', () => {
    const assertDockerMounts = (stdout: string) => {
      const slots = slotArgs(stdout).filter(({ slot }) => slot.startsWith('integration-'));
      assert.deepEqual(slots.map(({ slot }) => slot), daemonSlots);
      for (const { slot, args } of slots) {
        assert.deepEqual(tmpfsMounts(args), ['/tmp:rw,nosuid,nodev,mode=1777'], slot);
        assert.ok(args.includes('HOME=/home/admission'), slot);
        assert.ok(!args.includes('V2_TELEGRAM_PROCESS_TRACE=1'), slot);
      }
    };
    assertDockerMounts(full.stdout);
    const override = run('full', `node@sha256:${'b'.repeat(64)}`);
    assert.equal(override.status, 1, override.stderr);
    assertDockerMounts(override.stdout);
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
    assert.deepEqual([...stdout.matchAll(/^\[(integration-\S+)\] TAP namespace (\S+)$/gm)]
      .map(([, slot, observedNamespace]) => [slot, observedNamespace]), daemonSlots.map(slot => [slot, namespace]));
    assert.deepEqual([...stdout.matchAll(/^(integration-\S+) PASS$/gm)].map(([, slot]) => slot), daemonSlots);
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
      assert.deepEqual([...result.stderr.matchAll(/^(integration-\S+) BLOCKED: .*daemon offline failed/gm)]
        .map(([, slot]) => slot), daemonSlots);
      assert.doesNotMatch(result.stdout, /^\[integration-/m);
    });
  }
});

void test('#489 guest-like preflights and runs split V2 slots without the integration daemon', t => {
  const { run, slotArgs } = guestLikeFixture(t, false, true);
  const result = run('full', '', 'true');
  assert.equal(result.status, 0, result.stderr);
  const expected = new Map<string, string>([
    ['v2', verificationShard.script],
    ...v2UnitShards.map(({ name, script }) => [name, script] as const),
  ]);
  const slots = slotArgs(result.stdout).filter(({ slot }) => expected.has(slot));
  assert.deepEqual(slots.map(({ slot, args }) => [slot, args.at(-1)]), [...expected]);
  for (const { slot, args } of slots) {
    assert.ok(args.includes('--network=none'), slot);
    assert.ok(args.includes('/tmp:rw,exec,nosuid,nodev,uid=1000,gid=1000,mode=0700'), slot);
    assert.ok(!args.some(arg => arg.includes('dst=/run/user/1000')), slot);
    assert.ok(result.stdout.includes(`[${slot}] swc transform PASS\n`), slot);
    assert.ok(result.stdout.includes(`\n${slot} PASS\n`), slot);
  }
  assert.match(result.stdout, /^guest-like 20\/20 slots PASS$/m);
});
