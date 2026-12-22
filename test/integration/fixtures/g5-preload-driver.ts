import assert from 'node:assert/strict';
import childProcess from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import { createRequire, syncBuiltinESMExports } from 'node:module';
import os from 'node:os';
import { dirname, join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { PassThrough } from 'node:stream';
import { setTimeout as delay } from 'node:timers/promises';
import { ExecutionRequestSchema } from '../../../src/contracts/execution.ts';
import { postgresPool } from '../../../src/persistence/postgres.ts';
import { fixtureVerificationCredentials, seedPublishVerification } from './g5-publish-verification.ts';
import { runGuestScan } from './g5-guest.ts';
import { fixtureBasic, fixtureRepo as repo, fixtureToken as token } from './g5-token.ts';
const bootId = '0d4f7a9e-1111-4c2b-9a3e-5f6a7b8c9d0e';
const image = `sha256:${'a'.repeat(64)}`;

const root = process.env.G5_TEST_ROOT!;
const tree = process.env.G5_TEST_TREE!;
const state = process.env.G5_TEST_EFFECTS!;
const socket = 'unix:///Users/gogo-exec/.colima/g5/docker.sock';
const docker = join(root, 'fixture-docker');
const colima = join(root, 'fixture-colima');
const egressImage = `sha256:${'b'.repeat(64)}`;
const egress = 'g5-fixture-codex';
const supervisor = ['node', '--disable-warning=ExperimentalWarning', '--experimental-strip-types', '/opt/g5/supervisor.ts'];
if (process.env.G5_TEST_NOW) Date.now = () => Number(process.env.G5_TEST_NOW);
const effects = { pemOpens: 0, installationChecks: 0, launches: 0, pushes: 0, pulls: 0, postgresConnections: 0, ref: '', sha: '', head: '', probeCounts: 0,
  manifestOpens: 0, workload: [] as string[], workloadMounts: [] as object[] };
if (fs.existsSync(state)) Object.assign(effects, JSON.parse(fs.readFileSync(state, 'utf8')));
process.on('exit', () => fs.writeFileSync(state, JSON.stringify(effects)));

const remoteLog = process.env.G5_TEST_REMOTE_LOG;
const barrierStage = process.env.G5_TEST_PUBLISH_STAGE;
const barrierPath = process.env.G5_TEST_PUBLISH_BARRIER;
const hidden = process.env.G5_TEST_HIDE_READBACK;
let entered = false;
async function publishBarrier(stage: string) {
  if (stage !== barrierStage || !barrierPath || entered) return;
  entered = true;
  if (hidden) fs.writeFileSync(hidden, '');
  fs.writeFileSync(barrierPath + '.entered', stage);
  while (!fs.existsSync(barrierPath + '.release')) await delay(15, undefined, { ref: false });
}
type RemoteCall = { kind: 'push'; sha: string; ref: string } | { kind: 'pull'; head: string; base: string };
function recordRemote(call: RemoteCall) {
  if (remoteLog) fs.appendFileSync(remoteLog, JSON.stringify(call) + '\n');
}
function remoteState() {
  if (!remoteLog || !fs.existsSync(remoteLog)) return { ref: effects.ref, sha: effects.sha, head: effects.head, pulls: effects.pulls };
  const calls = fs.readFileSync(remoteLog, 'utf8').trim().split('\n').map(line => JSON.parse(line) as RemoteCall);
  const push = calls.find(call => call.kind === 'push');
  const pull = calls.find(call => call.kind === 'pull');
  return { ref: push?.ref ?? '', sha: push?.sha ?? '', head: pull?.head ?? '', pulls: pull ? 1 : 0 };
}

if (process.env.G5_TEST_OFFLINE_POSTGRES === '1') {
  const pg = createRequire(import.meta.url)('pg') as typeof import('pg');
  pg.Pool.prototype.connect = (() => {
    effects.postgresConnections++;
    return Promise.reject(new Error('fixture stops at the database boundary'));
  }) as typeof pg.Pool.prototype.connect;
}

const runner = os.userInfo();
const operator = { ...runner, uid: 502, username: 'gogo-exec', homedir: root };
Object.defineProperty(os, 'userInfo', { value: () => operator });
Object.defineProperty(process, 'getuid', { value: () => 502 });
type CustodyNode = { uid: number; mode: number; writable: boolean; accessError?: string; aclReadError?: boolean;
  acl?: string; readNativeAcl?: boolean; directoryOpenDenied?: boolean; inodeChangesAfterLoginOpen?: boolean };
const custody = new Map<string, CustodyNode>();
for (let node = root; ; node = dirname(node)) {
  custody.set(node, { uid: 0, mode: node === root ? 0o711 : 0o755, writable: false });
  if (node === '/') break;
}
const overrides = JSON.parse(process.env.G5_TEST_CUSTODY ?? '{}') as Record<string, Partial<CustodyNode>>;
const metadata = (path: string) => {
  const node = custody.get(path);
  return node ? { ...node, ...overrides[path] } : undefined;
};
const owner = <T extends fs.Stats | fs.BigIntStats>(path: fs.PathLike, stat: T): T => {
  const node = metadata(String(path));
  const uid = overrides[String(path)]?.uid ?? node?.uid ?? (String(path).startsWith(root + '/') ? 502 : undefined);
  const mode = overrides[String(path)]?.mode ?? node?.mode;
  if (uid !== undefined) Object.assign(stat, { uid: typeof stat.uid === 'bigint' ? BigInt(uid) : uid });
  if (mode !== undefined) {
    const bits = (Number(stat.mode) & ~0o7777) | mode;
    Object.assign(stat, { mode: typeof stat.mode === 'bigint' ? BigInt(bits) : bits });
  }
  return stat;
};
const originalStat = fs.lstatSync;
Object.defineProperty(fs, 'lstatSync', { value: (path: fs.PathLike, options?: Parameters<typeof fs.lstatSync>[1]) => {
  const stat = originalStat(path, options);
  return stat && owner(path, stat);
} });
// The parent provisions and reconciles as the runner. Project its persisted UID
// into the executor's view on reads and back to the runner's view on writes.
const ledgerPath = process.env.G5_LEDGER_PATH;
if (ledgerPath && runner.uid !== operator.uid) {
  const record = join(dirname(ledgerPath), '.publish-ledger.json');
  const temporaryPrefix = join(dirname(ledgerPath), '.publish-ledger-');
  // The parent also stores the legacy Owner proof as the runner. Its custody check reads the open descriptor.
  const proofPrefix = join(dirname(ledgerPath), '.legacy-publish-absence-');
  const descriptors = new Set<number>();
  const proofs = new Set<number>();
  const { openSync, closeSync, fstatSync, readFileSync, writeFileSync } = fs;
  fs.openSync = (path, flags, mode) => {
    const fd = openSync(path, flags, mode);
    if (path === record || typeof path === 'string' && path.startsWith(temporaryPrefix)) descriptors.add(fd);
    if (typeof path === 'string' && path.startsWith(proofPrefix)) proofs.add(fd);
    return fd;
  };
  fs.closeSync = fd => {
    descriptors.delete(fd);
    proofs.delete(fd);
    closeSync(fd);
  };
  fs.fstatSync = ((fd: number, options?: fs.StatOptions) => {
    const stat = fstatSync(fd, options);
    if (proofs.has(fd) && Number(stat.uid) === runner.uid) {
      Object.assign(stat, { uid: typeof stat.uid === 'bigint' ? BigInt(operator.uid) : operator.uid });
    }
    return stat;
  }) as typeof fs.fstatSync;
  function translateUid(json: string) {
    const body = JSON.parse(json) as { uid: number };
    if (body.uid === runner.uid) return JSON.stringify({ ...body, uid: operator.uid });
    if (body.uid === operator.uid) return JSON.stringify({ ...body, uid: runner.uid });
    return json;
  }
  fs.readFileSync = ((file, options) => {
    const data = readFileSync(file, options);
    return typeof file === 'number' && descriptors.has(file) && typeof data === 'string'
      ? translateUid(data) : data;
  }) as typeof fs.readFileSync;
  fs.writeFileSync = (file, data, options) => writeFileSync(file,
    typeof file === 'number' && descriptors.has(file) && typeof data === 'string'
      ? translateUid(data) : data, options);
}
const originalAsyncStat = fs.promises.lstat;
let loginOpened = false;
fs.promises.lstat = (async (path: fs.PathLike, options?: Parameters<typeof fs.promises.lstat>[1]) => {
  const stat = owner(path, await originalAsyncStat(path, options));
  if (loginOpened && overrides[String(path)]?.inodeChangesAfterLoginOpen) {
    Object.assign(stat, { ino: typeof stat.ino === 'bigint' ? stat.ino + 1n : stat.ino + 1 });
  }
  return stat;
}) as typeof fs.promises.lstat;
const access = fs.promises.access;
fs.promises.access = async (path, mode) => {
  const node = metadata(String(path));
  if (!node || mode !== fs.constants.W_OK) return access(path, mode);
  if (!node.writable) throw Object.assign(new Error('fixture access denied'), { code: node.accessError ?? 'EACCES' });
};
const entryFault = process.env.G5_TEST_ENTRY_FAULT;
const entryCanary = process.env.G5_TEST_ENTRY_CANARY ?? '';
if (entryFault === 'inventory') {
  const openSync = fs.openSync;
  fs.openSync = (path, flags, mode) => {
    if (flags === 'wx' && dirname(String(path)) === process.env.G5_INVENTORY_ROOT) {
      throw Object.assign(new Error(entryCanary), { code: 'EACCES' });
    }
    return openSync(path, flags, mode);
  };
}
if (entryFault && entryFault !== 'inventory' && entryFault !== 'launch') {
  const { mock } = await import('node:test');
  const { ProviderSlots } = await import('../../../src/launcher/slots.ts');
  type Slots = InstanceType<typeof ProviderSlots>;
  const slotFile = process.env.G5_SLOT_PATH!;
  const duringLock = <T>(work: () => T): T => {
    const lock = new DatabaseSync(slotFile);
    try {
      lock.exec('BEGIN IMMEDIATE');
      return work();
    } finally { lock.close(); }
  };
  const withCanary = <T>(work: () => T): T => {
    try { return work(); }
    catch (error) {
      assert.ok(error instanceof Error);
      error.message += ': ' + entryCanary;
      throw error;
    }
  };
  if (entryFault === 'unstarted') {
    const record = mock.method(ProviderSlots.prototype, 'recordUnstarted', function (this: Slots,
      ...args: Parameters<Slots['recordUnstarted']>) {
      record.mock.restore();
      return withCanary(() => duringLock(() => this.recordUnstarted(...args)));
    });
  } else {
    const claim = mock.method(ProviderSlots.prototype, 'claim', function (this: Slots,
      ...args: Parameters<Slots['claim']>) {
      claim.mock.restore();
      return withCanary(() => {
        if (entryFault === 'busy') return duringLock(() => this.claim(...args));
        if (entryFault === 'lookalike') {
          throw Object.assign(new Error('slot dependency failed'), { errcode: 14, code: 'G5_SLOT_CANTOPEN', at: 'inventory.write' });
        }
        if (entryFault === 'cantopen') {
          const failed = new DatabaseSync(join(root, entryCanary, 'unavailable.sqlite'));
          failed.close();
          return assert.fail('SQLite opened a database under a missing directory');
        }
        const reader = new DatabaseSync(join(root, entryCanary + '.sqlite'));
        const writer = new DatabaseSync(join(root, entryCanary + '.sqlite'));
        try {
          reader.exec('PRAGMA journal_mode=WAL; CREATE TABLE snapshots (value INTEGER); BEGIN; SELECT * FROM snapshots');
          writer.exec('INSERT INTO snapshots VALUES (1)');
          reader.exec('INSERT INTO snapshots VALUES (2)');
          return assert.fail('SQLite updated a stale snapshot');
        } finally { reader.close(); writer.close(); }
      });
    });
  }
}
const originalOpen = fs.promises.open;
fs.promises.open = async (path, ...args) => {
  const flags = args[0];
  if (typeof flags === 'number' && (flags & fs.constants.O_DIRECTORY)
      && overrides[String(path)]?.directoryOpenDenied) {
    throw Object.assign(new Error('fixture directory open denied'), { code: 'EACCES' });
  }
  if (path === process.env.G5_GITHUB_PRIVATE_KEY_PATH) effects.pemOpens++;
  if (path === process.env.G5_MANIFEST_PATH) effects.manifestOpens++;
  const handle = await originalOpen(path, ...args);
  if (path === join(root, '.codex', 'auth.json')) loginOpened = true;
  const stat = handle.stat.bind(handle);
  handle.stat = (async (options?: Parameters<typeof handle.stat>[0]) => owner(path, await stat(options))) as typeof handle.stat;
  return handle;
};

type Container = ReturnType<typeof container>;
type FakeChild = ReturnType<typeof createChild>;
const containers = new Map<string, Container>();
const volumes = new Map<string, object>();
const values = (args: string[], key: string) => args.flatMap((value, i) => args[i - 1] === key ? [value] : []);
const fields = (pairs: string[]) => Object.fromEntries(pairs.map(pair => pair.split(/=(.*)/su).slice(0, 2))) as Record<string, string>;
const labels = (args: string[]) => fields(values(args, '--label'));
const volumeSource = (name: string) => `/var/lib/docker/volumes/${name}/_data`;
function container(args: string[], running: boolean) {
  const workload = args[0] === 'create' && args.includes('--init');
  const img = args.find(value => value === image || value === egressImage)!;
  const mount = values(args, '--mount').map(value => {
    const { type, src, dst } = fields(value.split(','));
    return { Type: type, Source: type === 'volume' ? volumeSource(src!) : src, Destination: dst,
      RW: !value.split(',').includes('readonly'), ...(type === 'volume' ? { Name: src, Driver: 'local', Propagation: '' } : { Propagation: 'rprivate' }) };
  });
  const created = {
    Id: randomUUID().replaceAll('-', '').padEnd(64, '0'), Image: img, Name: '/' + values(args, '--name')[0],
    Config: { Labels: labels(args), Env: [], User: values(args, '--user')[0], WorkingDir: args.find(arg => arg.startsWith('--workdir='))?.slice('--workdir='.length),
      Entrypoint: workload ? supervisor : ['node'], Cmd: args.slice(args.indexOf(img) + 1) },
    Mounts: mount,
    HostConfig: { ReadonlyRootfs: args.includes('--read-only'), NetworkMode: 'none', CapDrop: ['ALL'],
      CapAdd: args.includes('--cap-add=CHOWN') ? ['CHOWN'] : null, SecurityOpt: ['no-new-privileges=true'],
      Memory: args.includes('--memory=512m') ? 512 * 1024 * 1024 : 0, NanoCpus: 1_000_000_000, PidsLimit: 64,
      Ulimits: [{ Name: 'nofile', Soft: 256, Hard: 256 }],
      Tmpfs: Object.fromEntries(values(args, '--tmpfs').map(value => {
        const [name, options] = value.split(/:(.*)/su);
        return [name!, options!] as const;
      })) },
    State: { Running: running, Pid: running ? 710 : 0, StartedAt: running ? new Date().toISOString() : '0001-01-01T00:00:00Z',
      ExitCode: 0, OOMKilled: false },
    attach: undefined as FakeChild | undefined,
    workloadReleased: false,
  };
  if (workload) {
    effects.launches++;
    effects.workload = args;
    effects.workloadMounts = mount;
    // The workload was created even if SIGKILL prevents the worker's exit handler from running.
    fs.writeFileSync(state, JSON.stringify(effects));
  }
  return created;
}
const proxy = container(['run', '--name', egress, '--label', 'gogo.v2.egress=codex', '--read-only', '--memory=512m',
  '--mount', `type=volume,src=${egress},dst=/run/egress`, egressImage, 'proxy', 'codex'], true);
containers.set(proxy.Id, proxy);

function createChild() {
  const child = Object.assign(new EventEmitter(), { stdout: new PassThrough(), stderr: new PassThrough(),
    stdin: new PassThrough(), kill: () => (child.finish('', '', 137), true),
    finish(output = '', stderr = '', status = 0) {
      child.stdout.end(output);
      child.stderr.end(stderr);
      child.emit('close', status);
    } });
  child.stdin.resume();
  return child;
}

function dockerCall(args: string[], child: FakeChild) {
  const [command, sub] = args;
  const last = args.at(-1)!;
  const lookup = (name: string) => containers.get(name) ?? [...containers.values()].find(item => item.Name === '/' + name);
  if (command === 'info') return child.finish('daemon-1\n');
  if (command === 'image' && sub === 'inspect') return child.finish(JSON.stringify([{ Id: last, Config: { Entrypoint: ['node'] } }]));
  if (command === 'volume') {
    if (sub === 'inspect') return volumes.has(last) ? child.finish(JSON.stringify([volumes.get(last)]))
      : child.finish('[]', `Error: No such volume: ${last}`, 1);
    if (sub === 'ls') return child.finish([...volumes.keys()].filter(name => {
      const filter = values(args, '--filter')[0]!;
      return new RegExp(filter.slice('name='.length), 'u').test(name);
    }).join('\n'));
    if (sub === 'create') {
      volumes.set(last, { Name: last, Labels: labels(args), Driver: 'local', Mountpoint: volumeSource(last),
        Options: fields(values(args, '--opt')) });
      return child.finish(last);
    }
    assert.equal(sub, 'rm');
    assert.ok(volumes.delete(last));
    return child.finish();
  }
  if (command === 'container') {
    if (sub === 'ls') {
      const filter = values(args, '--filter')[0]!;
      const result = [...containers.values()].filter(item => filter.startsWith('id=') ? item.Id === filter.slice(3)
        : filter.startsWith('name=') ? new RegExp(filter.slice(5), 'u').test(item.Name)
          : filter.startsWith('label=') && Object.entries(item.Config.Labels).some(([key, value]) => filter === `label=${key}=${value}`));
      return child.finish(result.map(item => item.Id).join('\n'));
    }
    const item = lookup(last);
    if (sub === 'inspect') return item ? child.finish(JSON.stringify([{ ...item, attach: undefined }]))
      : child.finish('[]', `Error: No such container: ${last}`, 1);
    assert.equal(sub, 'rm');
    assert.ok(item && containers.delete(item.Id));
    return child.finish(item.Id);
  }
  if (command === 'run' && args.includes('--rm')) return child.finish();
  if (command === 'run' || command === 'create') {
    const item = container(args, command === 'run');
    containers.set(item.Id, item);
    return child.finish(item.Id);
  }
  const item = lookup(command === 'exec' ? sub! : last) ?? assert.fail(args.join(' '));
  if (command === 'start') {
    if (args.includes('--interactive')) {
      assert.ok(item.Config.Cmd.includes('credential-write'));
      const finish = () => child.finish();
      if (child.stdin.readableEnded) finish();
      else child.stdin.once('end', finish);
      return;
    }
    item.State = { ...item.State, Running: true, Pid: 710, StartedAt: new Date().toISOString() };
    item.attach = child;
    return;
  }
  assert.equal(command, 'exec');
  if (args.includes('state')) return child.finish(JSON.stringify({ identity: { pid: 7, pgid: 7, processStart: '123', bootId,
    supervisorPid: 6 }, gated: !item.workloadReleased,
    // The supervisor advances its sequence every 50 ms, independently of wall-clock adjustments.
    supervisor: { pid: 6, heartbeat: item.workloadReleased ? 1 + Math.floor(performance.now() / 50) : 1, state: 'S' },
    workloadReady: item.workloadReleased }));
  if (args.includes('release')) {
    if (process.env.G5_TEST_EMPTY_DIFF !== '1') fs.writeFileSync(join(tree, 'g5-proof.txt'), (process.env.G5_TEST_PROOF_CONTENT ?? 'approved run') + '\n');
    if (process.env.G5_TEST_UNSAFE_DIFF === '1') fs.writeFileSync(join(tree, 'package.json'), '{}\n');
    item.workloadReleased = true;
    if (process.env.G5_TEST_RELEASE_FILE) {
      fs.writeFileSync(process.env.G5_TEST_RELEASE_FILE, item.Id);
      return child.finish();
    }
    if (process.env.G5_TEST_EXECUTION_FAILED === '1') {
      item.State = { ...item.State, Running: false, Pid: 0, ExitCode: 1 };
      item.attach?.finish('', '', 1);
      return child.finish();
    }
    item.State = { ...item.State, Running: false, Pid: 0 };
    const diagnostic = [
      { type: 'item.completed', item: { type: 'command_execution', exit_code: 1, aggregated_output: 'fixture-private-output' } },
      { type: 'item.completed', item: { type: 'mcp_tool_call', status: 'failed', error: { message: 'fixture final tool error' } } },
      { type: 'item.completed', item: { type: 'agent_message', text: 'fixture final sk-p499sentinel567\u001b ' + 'é'.repeat(600) } },
    ].map(event => JSON.stringify(event)).join('\n');
    item.attach?.finish(process.env.G5_TEST_DIAGNOSTIC === '1' ? diagnostic + '\n{broken'
      : process.env.G5_TEST_USAGE_LAUNCH_BARRIER ? JSON.stringify({
      type: 'turn.completed', usage: { input_tokens: 100, cached_input_tokens: 25, output_tokens: 20, reasoning_output_tokens: 5 },
    }) + '\n' : '{"type":"fixture"}');
  } else if (args.includes('signal') && item.workloadReleased) {
    item.State = { ...item.State, Running: false, Pid: 0, ExitCode: 143 };
    item.attach?.finish('', '', 143);
  } else assert.ok(args.includes('probe') || args.includes('inventory'), args.join(' '));
  return child.finish(args.includes('inventory') ? '[]' : '');
}

const spawn = childProcess.spawn;
childProcess.spawn = ((binary: string, args: string[], options: childProcess.SpawnOptions) => {
  if (binary !== docker) return spawn(binary, args, options);
  assert.deepEqual(options.env, { PATH: '/usr/bin:/bin', DOCKER_HOST: socket });
  assert.doesNotMatch(args.join(' '), /PRIVATE KEY|fixture-installation-token|app\.pem/u);
  assert.ok(!JSON.stringify({ args, env: options.env }).includes(fixtureBasic));
  const child = createChild();
  setImmediate(() => {
    if (entryFault === 'launch' && args[0] === 'create' && args.includes('--init')) {
      child.emit('error', Object.assign(new Error(entryCanary), { code: 'ENOENT' }));
      return;
    }
    const launchBarrier = process.env.G5_TEST_USAGE_LAUNCH_BARRIER;
    if (!launchBarrier || args[0] !== 'create' || !args.includes('--init')) return dockerCall(args, child);
    fs.writeFileSync(launchBarrier + '.entered', '');
    void (async () => {
      while (!fs.existsSync(launchBarrier + '.release')) await delay(10);
      dockerCall(args, child);
    })();
  });
  return child;
}) as typeof childProcess.spawn;

const execFileSync = childProcess.execFileSync;
childProcess.execFileSync = ((binary: string, args: string[], options: childProcess.ExecFileSyncOptions) => {
  if (binary !== colima) return execFileSync(binary, args, options);
  assert.deepEqual(args.slice(0, 11), ['ssh', '--profile', 'g5', '--', 'sudo', '-n', '/bin/sh', '-s', '--', args[9], bootId]);
  assert.equal(args[11], 'daemon-1');
  assert.doesNotMatch(JSON.stringify({ args, env: options.env }), /PRIVATE KEY|fixture-installation-token|app\.pem/u);
  assert.ok(!JSON.stringify({ args, env: options.env }).includes(fixtureBasic));
  if (args[9] === 'ready' && process.env.G5_TEST_PROBE_UNAVAILABLE === '1') throw new Error('fixture guest unavailable');
  if (args[9] === 'count') {
    if (process.env.G5_TEST_PROBE_LOST === '1') throw new Error('fixture guest probe unavailable');
    assert.equal(containers.has(args[12]!), false);
    effects.probeCounts++;
  }
  if (args[9] === 'attest') {
    assert.equal(containers.get(args[12]!)?.State.Pid, Number(args[13]));
  }
  assert.ok(typeof options.input === 'string');
  return runGuestScan(args, options.input, root, process.env.G5_TEST_DESCENDANT === '1',
    process.env.G5_TEST_SHARE_HOME);
}) as typeof childProcess.execFileSync;

const execFile = childProcess.execFile;
childProcess.execFile = ((binary: string, args: string[], options: childProcess.ExecFileOptions, done: (err: Error | null) => void) => {
  if (binary === '/usr/bin/ruby') {
    assert.deepEqual(args.slice(0, 3), ['--disable-gems', '-rfiddle/import', '-e']);
    assert.equal(args.at(-2), '--');
    const path = args.at(-1)!;
    const node = metadata(path);
    assert.ok(node);
    if (node.readNativeAcl && process.platform === 'darwin') return execFile(binary, args, options, done);
    const finish = done as (error: Error | null, stdout: string, stderr: string) => void;
    setImmediate(() => finish(node.aclReadError ? new Error('fixture ACL read failed') : null, node.acl ?? '', ''));
    return new EventEmitter();
  }
  if (binary !== 'git' || !args.includes('push')) return execFile(binary, args, options, done);
  assert.equal(args[1], tree);
  assert.equal(args.at(-2), `https://github.com/${repo.full_name}.git`);
  assert.equal(options.env?.GIT_CONFIG_VALUE_0, 'Authorization: Basic ' + fixtureBasic);
  assert.doesNotMatch(args.join(' '), /PRIVATE KEY|fixture-installation-token/u);
  const [sha, ref] = args.at(-1)!.split(':');
  assert.match(sha!, /^[0-9a-f]{40}$/u);
  assert.match(ref!, /^refs\/heads\/g5\/[0-9a-f]{64}$/u);
  assert.equal(args[4], `--force-with-lease=${ref}:`);
  effects.sha = sha!;
  effects.ref = ref!;
  effects.pushes++;
  recordRemote({ kind: 'push', sha: sha!, ref: ref! });
  void publishBarrier('push').then(() => done(null), done);
  return new EventEmitter();
}) as typeof childProcess.execFile;
syncBuiltinESMExports();

// Other publication cases exercise the remote effect boundary with the verifier already satisfied.
async function seedVerificationFixture() {
  const file = process.env.G5_TEST_VERIFICATION_DB_FILE;
  if (!file) return;
  const request = ExecutionRequestSchema.parse(JSON.parse(fs.readFileSync(process.env.G5_TEST_REQUEST!, 'utf8')));
  const pool = postgresPool(fs.readFileSync(file, 'utf8').trim(), 1);
  try {
    await seedPublishVerification(pool, request, await fixtureVerificationCredentials(process.env.G5_TEST_VERIFICATION_CREDENTIALS!));
  } finally {
    await pool.end();
  }
}

globalThis.fetch = (input, init) => {
  assert.ok(typeof input === 'string');
  const url = new URL(input);
  assert.equal(url.origin, 'https://api.github.com');
  const auth = new Headers(init?.headers).get('Authorization');
  assert.equal(auth, 'Bearer ' + token);
  if (url.pathname === '/installation/repositories') {
    assert.equal(url.search, '?per_page=2');
    assert.equal(init?.method, undefined);
    assert.equal(init?.redirect, 'error');
    effects.installationChecks++;
    const variant = process.env.G5_TEST_INSTALLATION;
    if (variant === 'unavailable') return Promise.reject(new Error(token + ' ' + fixtureBasic));
    const repositories = variant === 'wrong ID' ? [{ ...repo, id: 1 }]
      : variant === 'wrong slug' ? [{ ...repo, full_name: 'elsewhere/sandbox' }]
      : variant === 'extra repo' ? [repo, { id: 1, full_name: 'elsewhere/sandbox' }] : [repo];
    return Promise.resolve(Response.json({ total_count: repositories.length, repositories },
      variant === 'next page' ? { headers: { link: '<https://api.github.com/installation/repositories?page=2>; rel="next"' } } : {}));
  }
  const api = '/repos/' + repo.full_name;
  const { write: remote } = JSON.parse(fs.readFileSync(process.env.G5_TEST_REQUEST!, 'utf8')) as {
    write: { baseSha: string; baseRef: string };
  };
  if (url.pathname === api) return Promise.resolve(Response.json(repo));
  if (url.pathname.startsWith(api + '/git/ref/')) {
    const ref = 'refs/' + url.pathname.slice((api + '/git/ref/').length);
    if (ref === effects.ref && process.env.G5_TEST_PUSH_READBACK_LOST === '1') {
      return Promise.reject(new Error('fixture lost publish readback'));
    }
    const snapshot = remoteState();
    const stage = ref === remote.baseRef ? snapshot.ref ? 'before-pull' : 'before-push' : snapshot.ref ? 'read-after-push' : 'read';
    return publishBarrier(stage).then(async () => {
      if (ref === remote.baseRef) await seedVerificationFixture();
      const current = remoteState();
      const sha = ref === remote.baseRef ? remote.baseSha
        : ref === current.ref && !(hidden && fs.existsSync(hidden)) ? current.sha : undefined;
      return sha ? Response.json({ ref, object: { type: 'commit', sha } }) : new Response('', { status: 404 });
    });
  }
  if (url.pathname === api + '/commits/' + effects.sha) {
    const parents = execFileSync('git', ['-C', tree, 'show', '--no-patch', '--format=%P', effects.sha], { encoding: 'utf8' })
      .trim().split(' ').map(sha => ({ sha }));
    const files = execFileSync('git', ['-C', tree, 'diff-tree', '--no-commit-id', '--name-only', '-r', '-z',
      remote.baseSha, effects.sha], { encoding: 'utf8' }).split('\0').filter(Boolean).map(filename => ({ filename }));
    return Promise.resolve(Response.json({ sha: effects.sha, parents, files }));
  }
  if (url.pathname === api + '/contents/g5-proof.txt') {
    assert.equal(url.searchParams.get('ref'), effects.sha);
    const content = process.env.G5_TEST_CONFLICTING_CONTENT === '1' ? Buffer.from('different publication') :
      execFileSync('git', ['-C', tree, 'show', effects.sha + ':g5-proof.txt']);
    return Promise.resolve(Response.json({ type: 'file', path: 'g5-proof.txt', size: content.length,
      encoding: 'base64', content: content.toString('base64') }));
  }
  assert.equal(url.pathname, api + '/pulls');
  const snapshot = remoteState();
  if (init?.method === 'POST') {
    assert.equal(typeof init.body, 'string');
    const { head, base } = JSON.parse(init.body as string) as { head: string; base: string };
    assert.equal(head, snapshot.ref.slice(11));
    assert.equal(base, remote.baseRef.slice(11));
    effects.head = head;
    effects.pulls++;
    recordRemote({ kind: 'pull', head, base });
  }
  if (init?.method !== 'POST') assert.equal(url.searchParams.get('state'), 'all');
  const current = remoteState();
  const pull = { number: 7, html_url: `https://github.com/${repo.full_name}/pull/7`,
    head: { ref: current.head, sha: current.sha, repo },
    base: { ref: remote.baseRef.slice(11), sha: remote.baseSha, repo } };
  if (init?.method === 'POST') return publishBarrier('pull').then(() => Response.json(pull));
  return Promise.resolve(Response.json(current.pulls && !(hidden && fs.existsSync(hidden)) ? [pull] : []));
};
