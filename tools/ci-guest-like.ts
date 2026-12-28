import { randomUUID } from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import { chmodSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { z } from 'zod';
import { v2UnitShard, v2UnitShards, verificationShard } from './ci-shards.ts';
import { gateCommand, hash, policyPath, policySchema, sha, type Policy } from './trusted-admission/contract.ts';
import { downloadMaxTime, downloadTimeout, hostTimeout, observeSuite,
  requireGuestImage, systemHost } from './trusted-admission/gate.ts';
import { localImageHost } from './trusted-admission/guest-image/accept.ts';
import { admittedPolicy, parsePolicyBlob } from './trusted-admission/effective-policy.ts';
import { parseTree } from './trusted-admission/inspect.ts';
import { gitBaseMeasurer } from './trusted-admission/retirement.ts';
import { requireObservation } from './trusted-admission/verify.ts';
import { callerReissueBaseSha, needsCallerReissueBase, temporalPilotCritiqueASlot, temporalPilotCritiqueBSlot, temporalPilotCritiqueSlot,
  temporalPilotDispatchPlannerSlot, temporalPilotTransitionCloseSlot } from './trusted-admission/temporal-pilot.ts';
import { runGuestSlot, vmSlots } from './ci-guest-like-vm.ts';
import { lockManifest, replayWarmLocks } from './replay-locks.ts';

const checkout = '/checkout';
const platform = 'linux/amd64';
const slotRuntime = '/run/user/1000';
const dockerSocket = `${slotRuntime}/docker.sock`;
const daemonRuntime = '/ci-docker';
const daemonSocketDir = '/ci-docker-socket';
const daemonHost = `unix://${daemonSocketDir}/docker.sock`;
const dockerCli = '/usr/local/bin/docker';
const buildx = '/usr/local/libexec/docker/cli-plugins/docker-buildx';
const scratch = '/scratch';
const preflightExit = 42;
class V2PreflightError extends Error {}

const v2Preflight = String.raw`
if ! (
  shim=$(mktemp "$TMPDIR/guest-like-shim.XXXXXX") || exit 1
  trap 'rm -f "$shim"' 0
  printf '%s\n' '#!/bin/sh' 'printf "guest-like-shim\n"' > "$shim" &&
    chmod 0700 "$shim" && output=$("$shim") && test "$output" = guest-like-shim
); then
  printf 'shim failed TMPDIR=%s\n' "$TMPDIR" >&2
  exit ${preflightExit}
fi
printf 'shim PASS\n'
node --input-type=commonjs - <<'SWC_PREFLIGHT' || exit ${preflightExit}
const assert = require('node:assert/strict');
const binding = '@swc/core-linux-x64-gnu';
let stage = 'resolve';
let path = binding;
try {
  path = require.resolve(binding);
  console.log('swc resolve path=' + path);
  stage = 'load';
  require(path);
  console.log('swc load PASS');
  stage = 'transform';
  const { code } = require('@swc/core').transformSync('const guestLike: number = 42;', {
    swcrc: false, configFile: false, jsc: { parser: { syntax: 'typescript' } },
  });
  assert.match(code, /\bguestLike\s*=\s*42\b/);
  assert.doesNotMatch(code, /:\s*number\b/);
  console.log('swc transform PASS');
} catch (error) {
  console.error('swc ' + stage + ' failed path=' + path + ' code=' + (error?.code ?? 'none'), error);
  process.exitCode = 1;
}
SWC_PREFLIGHT
"$@" || exit 1`;

const offlineProbe = String.raw`
failed=0
measure() {
  label=$1
  shift
  status=0
  output=$("$@" 2>&1) || status=$?
  printf '%s exit=%s output=%s\n' "$label" "$status" "$output"
}
check() {
  if [ "$status" -ne 0 ]; then verdict=UNAVAILABLE
  elif "$@"; then verdict=PASS
  else verdict=FAIL
  fi
  printf '%s verdict=%s\n' "$label" "$verdict"
  if [ "$verdict" != PASS ]; then failed=1; fi
}
link_is_down() {
  printf '%s\n' "$output" | awk -v device="$1" '
    $1 ~ /^[0-9]+:$/ && $2 ~ /:$/ {
      name = $2
      sub(/(@[^:]+)?:$/, "", name)
      if (name == device && $3 ~ /^<([[:alnum:]_]+(,[[:alnum:]_]+)*)?>$/ &&
          $3 !~ /[<,](UP|LOWER_UP)[,>]/) down = 1
    }
    END { exit !(NR == 1 && down) }
  '
}
no_ip_addresses() {
  printf '%s\n' "$output" | awk '$3 == "inet" || $3 == "inet6" { found = 1 } END { exit found }'
}
measure 'command -v ip' command -v ip
check true
measure 'readlink /proc/self/ns/net' readlink /proc/self/ns/net
check true
measure 'ls /sys/class/net' ls /sys/class/net
has_loopback=0
has_unknown=0
tunnels=
if [ "$status" -eq 0 ]; then
  while IFS= read -r interface; do
    case "$interface" in
      lo) has_loopback=1 ;;
      erspan0|gre0|gretap0|ip6gre0|ip6tnl0|sit0|tunl0) tunnels="$tunnels $interface" ;;
      *) has_unknown=1 ;;
    esac
  done <<EOF
$output
EOF
fi
check test "$has_loopback:$has_unknown" = 1:0
for interface in $tunnels; do
  measure "ip -o link show dev $interface" ip -o link show dev "$interface"
  check link_is_down "$interface"
  measure "ip -o addr show dev $interface" ip -o addr show dev "$interface"
  check no_ip_addresses
done
measure 'ip -4 route show' ip -4 route show
check test -z "$output"
measure 'ip -6 route show default' ip -6 route show default
check test -z "$output"
test "$failed" -eq 0`;

const admissionEnv = [
  'PATH=/usr/local/bin:/usr/bin:/bin', 'HOME=/home/admission',
  'GIT_CONFIG_NOSYSTEM=1', 'GIT_CONFIG_GLOBAL=/dev/null',
  'GIT_CONFIG_COUNT=1', 'GIT_CONFIG_KEY_0=safe.directory', `GIT_CONFIG_VALUE_0=${checkout}`,
  `XDG_RUNTIME_DIR=${slotRuntime}`, `DOCKER_HOST=unix://${dockerSocket}`,
  `V2_DOCKER_HOST=unix://${dockerSocket}`, 'TESTCONTAINERS_RYUK_DISABLED=true',
  'NPM_CONFIG_IGNORE_SCRIPTS=true',
];
// The mounted HOME is empty. npm rejects using one path for both user and global config.
const installEnv = ['NPM_CONFIG_CACHE=/cache', 'NPM_CONFIG_LOGS_MAX=0', 'NPM_CONFIG_GLOBALCONFIG=/dev/null'];
const installOptions = ['--ignore-scripts', '--no-audit', '--no-fund'];

type Container = { image: string; source: string; modules: string; dist: string; cache: string; home: string };

/**
 * #590: gates whose suites replay a historical release with its own `npm ci --offline`. Their slot gets the warmed
 * npm cache read-only, and nothing else changes; VM slots read the guest image's own cache.
 */
export function replaysLegacyRelease(script: string) {
  return needsCallerReissueBase(script) || script === 'check' || script === 'test:v2:a' || script === 'test:it:b:recovery:resume';
}
type IsolatedDaemon = { name: string; runtime: string; cli: string; buildx: string; scratch: string };

function bind(source: string, target: string, readOnly: boolean) {
  return ['--mount', `type=bind,src=${source},dst=${target}${readOnly ? ',readonly' : ''}`];
}

function containerArgs(config: Container, stage: 'cache' | 'install' | 'slot' | 'v2', command: string[], daemon?: IsolatedDaemon) {
  const warm = stage === 'cache';
  const v2 = stage === 'v2';
  const slot = stage === 'slot' || v2;
  const script = command.at(-1);
  const replay = slot && script !== undefined && replaysLegacyRelease(script);
  return [
    'run', '--rm', `--platform=${platform}`, `--network=${daemon ? `container:${daemon.name}` : warm ? 'bridge' : 'none'}`, '--pull=never',
    '--read-only', '--user', '1000:1000', '--cap-drop=ALL', '--security-opt=no-new-privileges',
    '--ipc=none', '--tmpfs', v2 ? '/tmp:rw,exec,nosuid,nodev,uid=1000,gid=1000,mode=0700' : '/tmp:rw,nosuid,nodev,mode=1777',
    '--workdir', checkout, '--entrypoint', '/usr/bin/env',
    ...bind(config.source, checkout, true),
    ...bind(config.home, '/home/admission', true),
    ...bind(config.modules, `${checkout}/node_modules`, slot),
    ...(warm ? [] : bind(config.dist, `${checkout}/dist`, false)),
    ...(slot && !replay ? [] : bind(config.cache, '/cache', !warm)),
    ...(daemon ? [
      ...bind(daemon.runtime, slotRuntime, true),
      ...bind(daemon.cli, dockerCli, true),
      ...bind(daemon.buildx, buildx, true),
      ...bind(daemon.scratch, scratch, false),
    ] : []),
    config.image, '-i', ...admissionEnv, ...(slot && !replay ? [] : installEnv),
    ...(v2 ? ['TMPDIR=/tmp'] : []),
    ...(slot && script === 'test:it:a' ? ['V2_TELEGRAM_PROCESS_TRACE=1'] : []),
    ...(daemon ? [`TMPDIR=${scratch}`, `V2_DOCKER=${dockerCli}`, 'TESTCONTAINERS_HOST_OVERRIDE=127.0.0.1'] : []),
    ...command,
  ];
}

export function guestInstallArgs(config: Container) {
  return containerArgs(config, 'install', ['npm', 'ci', '--offline', ...installOptions]);
}

export function guestSlotArgs(config: Container, script: string, daemon?: IsolatedDaemon) {
  const npm = ['npm', '--ignore-scripts', 'run', '--silent', script];
  if (script === 'check' || script === verificationShard.script || v2UnitShards.some(shard => shard.script === script)) return containerArgs(config, 'v2', ['sh', '-ec', v2Preflight, '--', ...npm]);
  return containerArgs(config, 'slot', npm, daemon);
}

function run(tool: string, args: string[]) {
  execFileSync(tool, args, { stdio: 'inherit' });
}

const gitEnv = { PATH: process.env.PATH, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null' };

function git(cwd: string, args: string[]) {
  return execFileSync('git', args, { cwd, encoding: 'utf8', env: gitEnv }).trim();
}

function stageCheckout(candidate: string, source: string, head: string, includeCallerReissueBase: boolean) {
  mkdirSync(source, { mode: 0o755 });
  git(source, ['init', '--quiet', '--template=']);
  // Fetch objects locally without carrying the runner checkout's config, hooks or credentials.
  git(source, ['-c', 'protocol.file.allow=always', 'fetch', '--quiet', '--no-tags', '--depth=1', candidate,
    head, ...(includeCallerReissueBase ? [callerReissueBaseSha] : [])]);
  git(source, ['checkout', '--quiet', '--detach', head]);
  const files = git(source, ['ls-files', '--stage', '-z']).split('\0');
  if (files.some(file => file && !/^100(?:644|755) /.test(file)) ||
      git(source, ['ls-files', '--', 'dist', 'node_modules'])) {
    throw new Error('Candidate tracks a symlink, submodule or reserved mount path');
  }
  mkdirSync(join(source, 'node_modules'));
  mkdirSync(join(source, 'dist'));
}

function docker(stage: string, args: string[]) {
  const result = spawnSync('docker', args, { encoding: 'utf8', maxBuffer: 8 * 1024 * 1024 });
  // Prefix subprocess lines so candidate output cannot become Actions commands.
  for (const output of [result.stdout, result.stderr]) {
    if (output) console.log(output.trimEnd().replace(/^/gm, `[${stage}] `));
  }
  if ((stage === 'v2' || v2UnitShard(stage)) && result.status === preflightExit) {
    throw new V2PreflightError('shim or SWC preflight failed');
  }
  if (result.error || result.status !== 0) {
    throw new Error(`${stage} failed (${result.error?.message ?? result.signal ?? `exit=${result.status}`})`);
  }
  return result.stdout;
}

const imageRef = z.string().regex(/^[a-z0-9][a-z0-9._/:\-]*@sha256:[a-f0-9]{64}$/);

function startIsolatedDaemon(work: string, name: string, refs: string[], probeImage: string): IsolatedDaemon {
  if (!process.env.GUEST_LIKE_DAEMON_IMAGE) {
    throw new Error('CI_GUEST_LIKE_DAEMON_IMAGE requires an approved rootless DinD image digest');
  }
  const image = imageRef.parse(process.env.GUEST_LIKE_DAEMON_IMAGE);
  const runtime = join(work, 'docker-runtime');
  const daemon = { name, runtime, cli: join(work, 'docker-cli'),
    buildx: join(work, 'docker-buildx'), scratch: join(work, 'scratch') };
  mkdirSync(runtime, { mode: 0o700 });
  mkdirSync(daemon.scratch, { mode: 0o700 });
  run('sudo', ['-n', 'chown', '1000:1000', runtime, daemon.scratch]);
  docker('daemon image', ['pull', `--platform=${platform}`, image]);

  // Only the protected bootstrap image has privileges. The candidate gets the nested
  // rootless socket directory. The daemon's other runtime files stay in its private tmpfs.
  // Privileged mode supplies host devices implicitly, so mask KVM from the rootless daemon.
  // RootlessKit's parent shares this range with the slots. Dockerd allocates
  // published ports in RootlessKit's child network namespace.
  docker('daemon start', ['run', '--detach', '--rm', '--name', name, `--platform=${platform}`,
    '--pull=never', '--privileged', '--user=1000:1000', '--network=bridge',
    '--sysctl', 'net.ipv4.ip_local_port_range=10000 32767',
    '--env', `XDG_RUNTIME_DIR=${daemonRuntime}`, '--tmpfs', `${daemonRuntime}:rw,nosuid,nodev,mode=0700,uid=1000,gid=1000`,
    ...bind('/dev/null', '/dev/kvm', true),
    ...bind(runtime, daemonSocketDir, false),
    ...bind(daemon.scratch, scratch, false), image, 'dockerd', '--host', daemonHost]);
  const client = `docker -H ${daemonHost}`;
  const security = docker('daemon health', ['exec', name, 'sh', '-ec', [
    'if ! test -c /dev/kvm || [ "$(stat -c %t:%T /dev/kvm)" != 1:3 ]; then',
    '  echo "Expected /dev/kvm to be masked by /dev/null" >&2',
    '  exit 1',
    'fi',
    `for i in $(seq 1 30); do if ${client} info >/dev/null 2>&1; then break; fi; sleep 1; done`,
    `${client} info --format '{{range .SecurityOptions}}{{println .}}{{end}}'`,
  ].join('\n')]);
  if (!security.split(/\r?\n/).some(line => line === 'rootless' || line === 'name=rootless')) {
    throw new Error('Expected a rootless daemon');
  }
  for (const ref of refs) {
    docker('daemon preload', ['exec', name, 'docker', '-H', daemonHost, 'pull', `--platform=${platform}`, ref]);
  }
  docker('daemon CLI', ['cp', `${name}:${dockerCli}`, daemon.cli]);
  docker('daemon buildx', ['cp', `${name}:${buildx}`, daemon.buildx]);
  docker('daemon disconnect', ['network', 'disconnect', 'bridge', name]);
  // Slots share the disconnected namespace so published fixture ports remain reachable
  // on loopback. Even a nested host-network build/container can only reach this namespace.
  docker('daemon offline', ['exec', name, 'sh', '-ec', offlineProbe]);
  const rangePath = '/proc/sys/net/ipv4/ip_local_port_range';
  const readRange = (output: string) => output.trim().replace(/\s+/g, ' ');
  const clientRange = readRange(docker('daemon client range', ['exec', name, 'cat', rangePath]));
  const processes = docker('daemon processes', ['top', name, '-eo', 'pid,comm']);
  const [pid, ...otherPids] = [...processes.matchAll(/^ *(\d+) +dockerd *$/gm)].map(match => match[1]);
  if (!pid || otherPids.length) throw new Error('Expected one dockerd in the isolated daemon container');
  const allocatorRange = readRange(execFileSync('sudo', ['-n', 'nsenter', '--target', pid,
    '--net', '--', 'cat', rangePath], { encoding: 'utf8' }));
  console.log(`DinD image=${image} client_range=${clientRange} allocator_range=${allocatorRange}`);
  if (clientRange !== '10000 32767' || allocatorRange !== '32768 60999') {
    throw new Error('Unexpected RootlessKit client or dockerd allocator range');
  }
  const nested = ['exec', name, 'docker', '-H', daemonHost];
  const probe = 'port-range-probe';
  docker('daemon probe create', [...nested, 'create', '--name', probe, '--pull=never',
    '-p', '127.0.0.1::5432', '--entrypoint', 'sleep', probeImage, '120']);
  try {
    docker('daemon probe start', [...nested, 'start', probe]);
    const address = docker('daemon probe port', [...nested, 'port', probe, '5432/tcp']).trim();
    const port = Number(/^127\.0\.0\.1:(\d+)$/.exec(address)?.[1]);
    if (!(port >= 32768 && port <= 60999)) throw new Error('Published port is outside the dockerd allocator range');
    console.log(`DinD probe_image=${probeImage} published_port=${port}`);
  } finally {
    docker('daemon probe remove', [...nested, 'rm', '--force', probe]);
  }
  for (const ref of refs) {
    docker('daemon pinned image', ['exec', name, 'docker', '-H', daemonHost, 'image', 'inspect',
      '--format', '{{.Id}}', ref]);
  }
  return daemon;
}

function validDaemonRuntime(runtime: string) {
  try {
    // The private staging parent is owned by the harness and is never mounted.
    const parent = lstatSync(dirname(runtime));
    if (!parent.isDirectory() || parent.uid !== process.getuid?.() || (parent.mode & 0o077) !== 0) return false;

    // GNU stat uses lstat semantics by default. sudo can traverse the daemon's 0700 directory.
    const entries = execFileSync('sudo', ['-n', 'stat', '--format=%f:%u', '--', runtime, join(runtime, 'docker.sock')], {
      encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
    }).trim().split('\n');
    // Linux st_mode starts with hex 4 for a directory and c for a Unix socket.
    return /^4[0-9a-f]{3}:1000$/.test(entries[0] ?? '') && /^c[0-9a-f]{3}:1000$/.test(entries[1] ?? '');
  } catch {
    return false;
  }
}

/**
 * #580: the images the containers leg preloads into its isolated daemon. Its daemon slots use the runtime pins only; the
 * F-05 stack images (lock source under deploy/cognee/f05/: Cognee, its Python base and the nginx front) serve the VM
 * leg's integration-cognee slot and are never pulled here.
 */
export function containerPreloadRefs(images: readonly { source: string; ref: string }[]): string[] {
  return images.filter(image => !image.source.startsWith('deploy/cognee/f05/')).map(image => image.ref);
}

const inputsSchema = z.object({
  node: z.object({ version: z.string().regex(/^v\d+\.\d+\.\d+$/), npm: z.string().regex(/^\d+\.\d+\.\d+$/) }),
  images: z.array(z.object({ source: z.string(), ref: imageRef, amd64: z.string().regex(/^sha256:[a-f0-9]{64}$/) })),
  npmLocks: z.array(z.string()),
  npmRegistry: z.literal('https://registry.npmjs.org/'),
});

function readJson(directory: string, path: string): unknown {
  return JSON.parse(readFileSync(join(directory, path), 'utf8'));
}

function prepareVmGuest(admission: string, work: string) {
  try {
    const image = requireGuestImage(readJson(admission, 'guest-image.json'));
    if (process.env.GUEST_LIKE_KVM_READY !== 'true') throw new Error('KVM preparation did not complete');

    // The private job directory is outside all candidate mounts.
    const filename = 'guest.qcow2';
    const disk = join(work, filename);
    systemHost.run('curl', ['--fail', '--silent', '--show-error', '--proto', '=https', '--max-filesize', '4294967296',
      '--max-time', String(downloadMaxTime), '--output', filename, '--url', image.url], { cwd: work, timeout: downloadTimeout });
    const digest = systemHost.run('sha256sum', [filename], { cwd: work, timeout: hostTimeout }).toString().split(/\s/, 1)[0];
    if (digest !== image.sha256) throw new Error('Admission guest image digest mismatch');
    chmodSync(disk, 0o400);
    // The host hard-links the base into each slot. runGuest rechecks it before booting with -snapshot.
    return { image, host: localImageHost(disk) };
  } catch (error) {
    return { error };
  }
}

function main(protectedPath: string, candidatePath: string, head: string) {
  const trusted = resolve(protectedPath);
  const candidate = resolve(candidatePath);
  if (git(candidate, ['rev-parse', 'HEAD']) !== sha.parse(head)) throw new Error('Candidate checkout SHA mismatch');
  const admission = join(trusted, 'tools/trusted-admission');
  const protectedHead = git(trusted, ['rev-parse', 'HEAD']);
  const activePolicy = policySchema.parse(readJson(trusted, policyPath));
  // A branch behind the protected tip may still carry an older, unedited policy.
  const mergeBase = sha.parse(git(candidate, ['merge-base', '--all', protectedHead, head]));
  const policyEntry = (revision: string) => git(candidate, ['ls-tree', revision, '--', policyPath]);
  const proposal = policyEntry(head);
  // #578: the same resolver as TA, also when the policy is unchanged, so standing bans always bind.
  const tree = (revision: string) => parseTree(execFileSync('git', ['ls-tree', '-r', '-z', '--full-tree', revision], {
    cwd: candidate, env: gitEnv, maxBuffer: 64 * 1024 * 1024,
  }));
  const protectedTree = tree(protectedHead);
  let proposed: Policy | undefined;
  if (proposal !== policyEntry(mergeBase)) {
    if (!proposal.startsWith('100644 blob ')) throw new Error('Admission policy must be a regular Git blob');
    proposed = parsePolicyBlob(execFileSync('git', ['cat-file', 'blob', `${head}:${policyPath}`], {
      cwd: candidate, env: gitEnv, maxBuffer: 64 * 1024 * 1024,
    }));
  }
  // The protected tip is both the control revision and the target base here, as in the admission request.
  const fullRoster = admittedPolicy({ control: protectedTree, base: protectedTree, mergeBase: tree(mergeBase), candidate: tree(head) },
    oid => execFileSync('git', ['cat-file', 'blob', oid], { cwd: candidate, env: gitEnv, maxBuffer: 64 * 1024 * 1024 }),
    activePolicy, proposed, gitBaseMeasurer(candidate, protectedHead)).roster;
  const lock = inputsSchema.parse(readJson(admission, 'guest-image/inputs.lock.json'));
  const nodeImage = lock.images.find(image => image.source === 'src/launcher/pins.ts NODE_BASE');
  if (!nodeImage?.ref.startsWith(`node:${lock.node.version.slice(1)}-alpine@sha256:`)) {
    throw new Error('BLOCKED: no pinned linux/amd64 Node runtime');
  }
  const image = process.env.GUEST_LIKE_RUNTIME_IMAGE
    ? imageRef.parse(process.env.GUEST_LIKE_RUNTIME_IMAGE)
    : `node@${nodeImage.amd64}`;
  console.log(`candidate=${head} protected=${protectedHead} image=${image}`);

  const group = process.env.GUEST_LIKE_GROUP;
  const isolatedGroups = new Set<string>([temporalPilotDispatchPlannerSlot, temporalPilotTransitionCloseSlot, temporalPilotCritiqueSlot, temporalPilotCritiqueASlot, temporalPilotCritiqueBSlot]);
  const groupedGate = fullRoster.find(gate => gate.slot === group && (vmSlots.has(group) || isolatedGroups.has(group)));
  if (group && group !== 'containers' && !groupedGate) throw new Error('Unknown guest-like group');
  const vmGate = groupedGate && vmSlots.has(groupedGate.slot) ? groupedGate : undefined;
  const roster = groupedGate ? [groupedGate] : fullRoster.filter(gate =>
    group !== 'containers' || (!vmSlots.has(gate.slot) && !isolatedGroups.has(gate.slot)));
  const work = mkdtempSync(join(realpathSync(tmpdir()), 'ci-guest-like-'));
  const config = {
    image, source: join(work, 'source'), modules: join(work, 'modules'), dist: join(work, 'dist'),
    cache: join(work, 'cache'), home: join(work, 'home'),
  };
  const daemonName = `guest-like-${randomUUID()}`;
  let daemonAttempted = false;
  try {
    const includeCallerReissueBase = roster.some(gate => needsCallerReissueBase(gate.script))
      && Boolean(git(candidate, ['ls-tree', head, '--', 'test/integration/temporal-pilot-caller-reissue-legacy.test.ts']));
    if (includeCallerReissueBase) {
      try { git(candidate, ['cat-file', '-e', callerReissueBaseSha + '^{commit}']); }
      catch (cause) { throw new Error('Missing pinned caller reissue base ' + callerReissueBaseSha, { cause }); }
    }
    stageCheckout(candidate, config.source, head, includeCallerReissueBase);
    // Only the approved lock from the staged, symlink-free tree enters online cache preparation.
    const packageLock = join(config.source, 'package-lock.json');
    if (!lock.npmLocks.includes(hash(readFileSync(packageLock)))) {
      throw new Error('package-lock.json has no approved input pin');
    }
    if (vmGate) {
      const passed = runGuestSlot(vmGate, () => {
        if (process.env.GUEST_LIKE_KVM_READY !== 'true') throw new Error('KVM preparation did not complete');
        return { image: requireGuestImage(readJson(admission, 'guest-image.json')), host: systemHost };
      }, config.source, head, nodeImage.ref);
      if (!passed) process.exitCode = 1;
      return;
    }
    const manifest = join(work, 'manifest');
    const warmModules = join(work, 'warm-modules');
    for (const path of [manifest, config.home, config.modules, config.dist, config.cache, warmModules]) {
      mkdirSync(path, { mode: 0o755 });
    }
    // #590: replayed releases install their own locks offline from the same cache. Their locks are read from the
    // protected checkout's fixtures, never the candidate's, and each one must be approved too.
    const candidateLock = readFileSync(packageLock);
    const warmLocks = new Map<string, Buffer>([[hash(candidateLock), candidateLock]]);
    if (roster.some(gate => replaysLegacyRelease(gateCommand(gate, fullRoster)))) {
      for (const [digest, historical] of replayWarmLocks(trusted, lock.npmLocks, work)) warmLocks.set(digest, historical);
    }
    // The manifest comes from each approved lock's root package, never from either checkout's package.json.
    const manifests = [...warmLocks.entries()].map(([digest, bytes]) => {
      const directory = join(manifest, digest);
      mkdirSync(join(directory, 'node_modules'), { recursive: true });
      writeFileSync(join(directory, 'package.json'), lockManifest(bytes));
      writeFileSync(join(directory, 'package-lock.json'), bytes);
      console.log(`warm lock=${digest}`);
      return directory;
    });
    run('sudo', ['-n', 'chown', '-R', '0:0', config.source, config.home, manifest]);
    run('sudo', ['-n', 'chown', '1000:1000', config.modules, config.dist, config.cache, warmModules]);

    run('docker', ['pull', `--platform=${platform}`, image]);
    for (const source of manifests) {
      docker('cache', containerArgs({ ...config, source, modules: warmModules }, 'cache', [
        'npm', 'ci', ...installOptions, `--registry=${lock.npmRegistry}`,
      ]));
    }
    docker('install', guestInstallArgs(config));
    run('sudo', ['-n', 'chown', '-hR', '0:0', config.modules]);

    const runtime = docker('runtime', containerArgs(config, 'slot', ['sh', '-ec', [
      'for tool in git bash openssl; do command -v "$tool" >/dev/null || { printf "missing %s\\n" "$tool"; exit 1; }; done',
      'node -v', 'npm -v',
    ].join('\n')]));
    if (runtime.trimEnd() !== `${lock.node.version}\n${lock.node.npm}`) {
      throw new Error('pinned runtime does not match the Node/npm toolchain');
    }

    let unsuccessful = false;
    let daemon: IsolatedDaemon | undefined;
    let daemonError: unknown;
    let guest: ReturnType<typeof prepareVmGuest> | undefined;
    const getGuest = () => guest ??= prepareVmGuest(admission, work);
    for (const gate of roster) {
      const needsDaemon = gate.kind === 'tap' && !v2UnitShard(gate.slot);
      if (vmSlots.has(gate.slot)) {
        if (!runGuestSlot(gate, getGuest, config.source, head, nodeImage.ref)) unsuccessful = true;
        continue;
      }
      if (needsDaemon && !daemonAttempted) {
        daemonAttempted = true;
        try {
          daemon = startIsolatedDaemon(work, daemonName, containerPreloadRefs(lock.images), nodeImage.ref);
        } catch (error) {
          daemonError = error;
        }
      }
      if (needsDaemon && !daemon) {
        console.error(`${gate.slot} BLOCKED: isolated daemon preparation failed (${String(daemonError)})`);
        unsuccessful = true;
        continue;
      }
      const slotDaemon = needsDaemon ? daemon : undefined;
      if (slotDaemon && !validDaemonRuntime(slotDaemon.runtime)) {
        console.error(`${gate.slot} BLOCKED: invalid isolated daemon runtime or socket`);
        unsuccessful = true;
        continue;
      }
      const started = performance.now();
      try {
        const command = gateCommand(gate, fullRoster);
        const tap = docker(gate.slot, guestSlotArgs(config, command, slotDaemon));
        requireObservation(observeSuite(gate, tap, command), gate, command, 'host');
        console.log(`${gate.slot} PASS`);
      } catch (error) {
        const verdict = error instanceof V2PreflightError ? 'BLOCKED' : 'FAIL';
        console.error(`${gate.slot} ${verdict}: ${error instanceof Error ? error.message : String(error)}`);
        unsuccessful = true;
      } finally {
        console.log(`${gate.slot} elapsed_ms=${Math.round(performance.now() - started)}`);
      }
    }
    if (unsuccessful) {
      process.exitCode = 1;
      return;
    }
    console.log(`guest-like ${roster.length}/${roster.length} slots PASS`);
  } catch (error) {
    for (const { slot } of roster) {
      console.error(`${slot} BLOCKED: preparation failed (${error instanceof Error ? error.message : String(error)})`);
    }
    process.exitCode = 1;
  } finally {
    if (daemonAttempted) spawnSync('docker', ['rm', '--force', daemonName], { stdio: 'ignore' });
    run('sudo', ['-n', 'rm', '-rf', '--', work]);
  }
}

if (import.meta.main) {
  try {
    const [trusted, candidate, head] = process.argv.slice(2);
    if (!trusted || !candidate || !head) throw new Error('Expected protected checkout, candidate checkout and candidate SHA');
    main(trusted, candidate, head);
  } catch (error) {
    console.error(`guest-like: ${error instanceof Error ? error.message : String(error)}`);
    process.exitCode = 1;
  }
}
