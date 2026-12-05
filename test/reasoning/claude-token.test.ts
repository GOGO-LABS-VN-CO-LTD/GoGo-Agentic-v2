import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { chmod, mkdir, mkdtemp, readFile, realpath, rename, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import { readClaudeToken, readPilotClaudeToken, runClaudeWithToken } from '../../src/launcher/claude-token.ts';
import { DockerLauncher, LauncherError } from '../../src/launcher/docker.ts';
import type { DockerClient, PreparedLaunch } from '../../src/launcher/docker.ts';
import { CUSTODY_CANARY_ENV, CUSTODY_CANARY_PROTOCOL, CUSTODY_CANARY_READY } from '../../src/launcher/pins.ts';
import type { Turn } from '../../src/launcher/slots.ts';
import { readCli } from '../../src/reasoning/receipt.ts';
import { cliArgs } from '../../src/reasoning/routes.ts';
import { runG5Canary } from '../../tools/g5-canary-launch.ts';

const image = 'sha256:' + 'a'.repeat(64);
const id = 'b'.repeat(64);
const attempt = { checkLease: () => Promise.resolve(), attemptId: 'attempt', leaseId: 'lease', leaseEpoch: 1 };
const fixtureEntrypoint = ['node', '--disable-warning=ExperimentalWarning', '--experimental-strip-types',
  '/opt/agent/container-entry.ts'];

async function fixture(t: TestContext) {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'v2-claude-token-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  const file = join(root, 'token');
  const legacy = join(root, '.claude/.credentials.json');
  const fakeToken = 'fixture-' + randomBytes(32).toString('hex');
  await mkdir(join(root, '.claude'));
  await writeFile(legacy, '{}', { mode: 0o600 });
  await writeFile(file, fakeToken + '\n', { mode: 0o600 });
  const turn: Turn = { provider: 'claude', tenant: 'tenant', request: 'run', nonce: randomUUID() };
  return { root, file, legacy, fakeToken, turn };
}

void test('Claude token preflight rejects unsafe files before Docker and never falls back', async t => {
  const { root, file, turn } = await fixture(t);
  const prepare = (claudeTokenFile: string) => new DockerLauncher(() => assert.fail('unexpected Docker call'), {
    image, egressImage: image, operatorHome: root, daemonId: 'fixture-daemon', egressPrefix: 'fixture', claudeTokenFile,
    credentialState: join(root, randomUUID()), credentialBindings: { tenant: { claude: { operatorHome: root, claudeTokenFile } } },
  }).prepare(turn, 'challenger', root, 'sample');
  const refused = (path: string) => assert.rejects(prepare(path), (error: unknown) => {
    assert.ok(error instanceof LauncherError);
    assert.equal(error.message, 'unsafe_provider_login');
    assert.deepEqual(error.failure, { class: 'auth', exitCode: null, stderrTail: '' });
    return true;
  });

  const link = join(root, 'link');
  await symlink(file, link);
  await refused(link);
  await refused('token');
  await refused('');
  await refused(root);
  await refused(join(root, 'missing'));

  await chmod(file, 0o400);
  await refused(file);
  await chmod(file, 0o644);
  await refused(file);
  await chmod(file, 0o600);

  const uid = process.getuid!();
  const operator = t.mock.method(process as NodeJS.Process & { getuid(): number }, 'getuid', () => uid + 1);
  try { await refused(file); }
  finally { operator.mock.restore(); }

  await writeFile(file, '');
  await refused(file);
  await writeFile(file, 'x'.repeat(4097));
  await refused(file);
});

void test('Pilot provider token reader refuses a custody marker', async t => {
  const { file, fakeToken } = await fixture(t);
  assert.equal(readPilotClaudeToken(file, []), fakeToken);
  const marker = 'g5-custody-canary-' + 'a'.repeat(64);
  for (const suffix of ['', '\n', '\r\n']) {
    await writeFile(file, marker + suffix);
    assert.throws(() => readPilotClaudeToken(file, []), { message: 'unsafe_provider_login' });
  }
});

void test('Claude token content is checked in the container reader', async t => {
  const { file, fakeToken } = await fixture(t);
  assert.ok(readClaudeToken(file) === fakeToken);
  await writeFile(file, fakeToken + '\r\n');
  assert.ok(readClaudeToken(file) === fakeToken);
  for (const invalid of [fakeToken + '\n\n', fakeToken + '\nmore', fakeToken + ' ', fakeToken + '\0', 'x'.repeat(31) + '\n']) {
    await writeFile(file, invalid);
    assert.throws(() => readClaudeToken(file), { message: 'unsafe_provider_login' });
  }
});

void test('Canary token reader requires the exact marker bytes', async t => {
  const { file, fakeToken } = await fixture(t);
  const marker = 'g5-custody-canary-' + 'aB'.repeat(32);
  await writeFile(file, marker);
  assert.equal(readClaudeToken(file, undefined, 'canary'), marker);
  for (const invalid of [fakeToken, marker.slice(0, -1), marker + '0', marker + '\n', marker + '\r\n', marker + ' ']) {
    await writeFile(file, invalid);
    assert.throws(() => readClaudeToken(file, undefined, 'canary'), { message: 'unsafe_provider_login' });
  }
});

void test('Claude token goes only into child env and stays out of Docker argv, inspect, output and receipt', async t => {
  const { root, file, legacy, fakeToken, turn } = await fixture(t);
  const calls: (readonly string[])[] = [];
  const inspections: string[] = [];
  const delivered = join(root, 'delivered');
  const shared = join(root, 'shared-token');
  await writeFile(shared, 'fixture-' + randomBytes(32).toString('hex'), { mode: 0o600 });
  const command = ['claude', ...cliArgs('challenger')];
  let volumeName = '';
  let volumeCreated = false;
  let deliveredName = '';
  let holderCommand: readonly string[] = [];
  let helperCommand: readonly string[] = [];
  let holderCreated = false;
  let helperCreated = false;
  let agentCreated = false;
  let agentRunning = false;
  let criticMode: 'provider' | 'canary' | undefined;
  let inspectedEnv: string[] = [];
  let toolAttempt: string | undefined;
  const realAgentEntrypoint = ['/sbin/tini', '--', ...fixtureEntrypoint, 'agent'];
  const holderId = 'c'.repeat(64);
  const helperId = 'd'.repeat(64);
  const docker: DockerClient = async (args, options) => {
    calls.push(args);
    let output = '';
    if (args[0] === 'info') output = 'fixture-daemon';
    if (args[0] === 'image') output = JSON.stringify([{ Id: image, Config: { Entrypoint: criticMode ? realAgentEntrypoint : fixtureEntrypoint } }]);
    if (args[0] === 'exec' && args.at(-1) === 'custody-canary-version') output = CUSTODY_CANARY_PROTOCOL;
    if (args[0] === 'volume' && args[1] === 'inspect') {
      if (!volumeCreated) return { code: 1, output: '[]',
        stderr: `Error response from daemon: get ${args[2]}: no such volume`, interrupted: false };
      output = JSON.stringify([{ Name: volumeName, Driver: 'local', Mountpoint: `/volumes/${volumeName}/_data`, Labels: {
        'gogo.v2.turn': turn.nonce, 'gogo.v2.attempt': toolAttempt ?? attempt.attemptId,
      }, Options: { type: 'tmpfs', device: 'tmpfs', o: 'nosuid,nodev,noexec,size=1048576' } }]);
    }
    if (args[0] === 'volume' && args[1] === 'ls') output = volumeCreated ? volumeName : '';
    if (args[0] === 'volume' && args[1] === 'create') {
      volumeName = args.at(-1)!;
      if (toolAttempt !== undefined) {
        turn.nonce = volumeName.slice('v2-login-'.length);
        toolAttempt = turn.nonce;
      }
      volumeCreated = true;
      output = volumeName;
    }
    if (args[0] === 'volume' && args[1] === 'rm') volumeCreated = false;
    if (args[0] === 'container' && args[1] === 'inspect') {
      const name = args[2];
      if (!agentCreated && (name === id || name === `v2-node-${turn.nonce}`)) {
        return { code: 1, output: '[]', stderr: `Error: No such container: ${name}`, interrupted: false };
      }
      const egress = name === 'fixture-claude';
      const holder = name === holderId;
      const helper = name === helperId || String(name).startsWith('v2-login-helper-');
      const containerName = holder ? `v2-login-holder-${turn.nonce}` : helper ? `v2-login-helper-${turn.nonce}`
        : name === id ? `v2-node-${turn.nonce}` : name;
      output = JSON.stringify([{ Id: holder ? holderId : helper ? helperId : id, Image: image, Name: '/' + containerName,
        Config: { Entrypoint: holder || helper ? ['node'] : criticMode ? realAgentEntrypoint : fixtureEntrypoint,
          Cmd: egress ? ['proxy', 'claude'] : holder ? holderCommand : helper ? helperCommand : command,
          Env: egress || holder || helper ? [] : inspectedEnv, WorkingDir: criticMode ? '/scratch' : '/repo',
          User: helper ? '0:0' : egress ? undefined : '10001:10001',
          Labels: egress ? { 'gogo.v2.egress': 'claude' }
            : { 'gogo.v2.turn': turn.nonce, 'gogo.v2.attempt': toolAttempt ?? attempt.attemptId } },
        Mounts: egress ? [{ Type: 'volume', Source: `/volumes/${name}/_data`, Destination: '/run/egress', Name: name,
          Driver: 'local', Mode: 'z', RW: true, Propagation: '' }]
          : holder || helper ? [{ Type: 'volume', Source: `/volumes/${volumeName}/_data`, Destination: '/run/turn-login', Name: volumeName,
            Driver: 'local', Mode: 'z', RW: helper, Propagation: '' }]
          : [...(!criticMode ? [{ Type: 'bind', Source: root, Destination: '/repo', Mode: '', RW: false, Propagation: 'rprivate' }] : []),
            { Type: 'volume', Source: '/volumes/fixture-claude/_data', Destination: '/run/egress', Name: 'fixture-claude',
              Driver: 'local', Mode: 'z', RW: false, Propagation: '' },
            { Type: 'volume', Source: `/volumes/${volumeName}/_data`, Destination: '/run/turn-login', Name: volumeName,
              Driver: 'local', Mode: 'z', RW: false, Propagation: '' }],
        State: { Running: egress || holder || (!helper && agentRunning), ExitCode: helper ? 0 : 1, OOMKilled: false },
        HostConfig: { ReadonlyRootfs: true, NetworkMode: egress ? 'bridge' : 'none', CapDrop: ['ALL'],
          CapAdd: helper ? ['CAP_CHOWN'] : null, SecurityOpt: ['no-new-privileges:true'],
          Memory: egress || (!holder && !helper) ? 536870912 : 0, NanoCpus: 1_000_000_000, PidsLimit: 64,
          Ulimits: [{ Name: 'nofile', Soft: 256, Hard: 256 }],
          ...(!egress && !holder && !helper && { Tmpfs: { '/scratch': 'rw,nosuid,nodev,noexec,uid=10001,gid=10001,mode=0700,size=256m',
            '/tmp': 'rw,nosuid,nodev,noexec,size=16m' } }) } }]);
      inspections.push(output);
    }
    if (args[0] === 'run' && args.includes('credential-hold')) {
      holderCreated = true;
      holderCommand = args.slice(args.indexOf(image) + 1);
      output = holderId;
    }
    if (args[0] === 'create' && args.includes('credential-write')) {
      helperCreated = true;
      helperCommand = args.slice(args.indexOf(image) + 1);
      deliveredName = args.at(-1)!;
      output = helperId;
    }
    if (args[0] === 'start' && args.at(-1) === helperId) {
      const input = options?.input;
      assert.ok(input && typeof input !== 'string');
      const chunks: Buffer[] = [];
      const stream = Buffer.isBuffer(input) ? [input] : input as AsyncIterable<unknown>;
      for await (const value of stream) {
        if (!Buffer.isBuffer(value)) return assert.fail('helper input must be bytes');
        chunks.push(value);
      }
      await writeFile(delivered, Buffer.concat(chunks), { mode: 0o600 });
    }
    if (args[0] === 'create' && !args.includes('credential-write')) {
      agentCreated = true;
      output = id;
    }
    if (args[0] === 'start' && args.at(-1) === id) {
      if (criticMode === 'canary') {
        agentRunning = true;
        options?.onStdout?.(Buffer.from(CUSTODY_CANARY_READY));
        const signal = options?.signal;
        assert.ok(signal);
        if (!signal.aborted) {
          await new Promise<void>(resolve => signal.addEventListener('abort', () => resolve(), { once: true }));
        }
        return { code: null, output: CUSTODY_CANARY_READY, interrupted: true };
      }
      assert.equal(options?.timeout, 45_000, 'provider watchdog');
      if (deliveredName === 'provider-token') {
        const childScript = `
          const token = process.env.CLAUDE_CODE_OAUTH_TOKEN;
          if (!token?.startsWith('fixture-') || process.argv.join(' ').includes(token)) process.exit(2);
          process.stdout.write(token.slice(0, 16));
          setImmediate(() => {
            process.stdout.write(token.slice(16));
            process.stderr.write('authentication rejected: ' + token);
            process.exitCode = 1;
          });
        `;
        return { ...await runClaudeWithToken(process.execPath, ['-e', childScript], {}, readClaudeToken(delivered)),
          interrupted: false };
      }
      return { code: 1, output: '', interrupted: false };
    }
    if (args[0] === 'container' && args[1] === 'ls') {
      const filter = args.find(value => value.startsWith('name=')) ?? '';
      output = filter.includes(`v2-login-holder-${turn.nonce}`) && holderCreated ? holderId
        : filter.includes(`v2-login-helper-${turn.nonce}`) && helperCreated ? helperId
        : filter.includes(`v2-node-${turn.nonce}`) && agentCreated ? id : '';
    }
    if (args[0] === 'container' && args[1] === 'rm') {
      if (args[3] === holderId) holderCreated = false;
      if (args[3] === helperId) helperCreated = false;
      if (args[3] === id) {
        agentCreated = false;
        agentRunning = false;
      }
    }
    return { code: 0, output, interrupted: false };
  };

  const config = { image, egressImage: image, operatorHome: root, daemonId: 'fixture-daemon', egressPrefix: 'fixture',
    credentialState: join(root, 'credential-state') };
  const launcher = new DockerLauncher(docker, { ...config, claudeTokenFile: shared, credentialBindings: {
    A: { claude: { operatorHome: root, claudeTokenFile: file } }, B: { claude: { operatorHome: root } },
  } });
  for (const useToken of [true, false]) {
    calls.length = 0;
    volumeCreated = false;
    deliveredName = '';
    holderCommand = [];
    helperCommand = [];
    turn.nonce = randomUUID();
    turn.tenant = useToken ? 'A' : 'B';
    const prepared = await launcher.prepare(turn, 'challenger', root, 'sample');
    const result = await prepared.start(attempt, new AbortController().signal);
    assert.equal(deliveredName, useToken ? 'provider-token' : 'provider-auth');
    assert.ok((await readFile(delivered, 'utf8')) === (useToken ? fakeToken + '\n' : '{}'), 'incorrect tenant bytes');
    const commands = calls.filter(args => ['run', 'create', 'start'].includes(args[0] ?? ''));
    for (const args of commands) {
      assert.equal(args.some(arg => arg.includes(file) || arg.includes(legacy)), false);
      assert.equal(args.some(arg => arg.includes('CLAUDE_CODE_OAUTH_TOKEN')), false);
      assert.equal(args.some(arg => arg.includes(fakeToken)), false);
    }
    const { receipt } = readCli('challenger', result.output, 'invocation', result);
    assert.ok(!JSON.stringify({ calls, inspections, result, receipt }).includes(fakeToken));
    assert.equal(result.code, 1);
    assert.equal(result.output, useToken ? '[redacted]' : '');
    assert.equal(result.stderr, useToken ? 'authentication rejected: [redacted]' : '');
    assert.equal(await prepared.cleanup(), true);
  }

  await t.test('F-02: rejects unsafe marker bytes before Docker receives any input', async () => {
    criticMode = 'canary';
    inspectedEnv = [CUSTODY_CANARY_ENV + '=canary'];
    const marker = 'g5-custody-canary-' + 'aB'.repeat(32);
    const oauth = 'sk-ant-oat01-' + 'f'.repeat(marker.length - 'sk-ant-oat01-'.length);
    for (const invalid of [oauth, marker.slice(0, -1), marker + 'a', marker + '\n', marker + '\r\n',
      Buffer.concat([Buffer.from(marker.slice(0, -1)), Buffer.from([0xe2])])]) {
      await writeFile(file, invalid);
      turn.nonce = randomUUID();
      calls.length = 0;
      const critic: DockerLauncher = new DockerLauncher(docker, { ...config, credentialState: join(root, turn.nonce),
        pilotCritic: { tenant: turn.tenant, tokenFile: file, forbiddenRoots: [], mode: criticMode } });
      let prepared: PreparedLaunch | undefined;
      try {
        prepared = await critic.prepare(turn, 'challenger', '', 'sample');
      } catch (error) {
        assert.ok(error instanceof LauncherError);
        assert.equal(error.message, 'unsafe_provider_login');
        assert.equal(error.failure.class, 'auth');
      }
      if (prepared) {
        const stop = new AbortController();
        try { await prepared.start(attempt, stop.signal, () => stop.abort()); }
        finally { assert.equal(await prepared.cleanup(), true); }
      }
      assert.equal(calls.some(args => args[0] === 'start' && args.at(-1) === helperId), false,
        'invalid marker reached credential helper stdin');
      assert.deepEqual(calls, []);
      assert.equal(critic.inventory.read(turn.nonce), null);
    }
  });

  await t.test('F-01: the doneFile handshake returns the verified cleanup receipt and resource IDs', async () => {
    criticMode = 'canary';
    inspectedEnv = [CUSTODY_CANARY_ENV + '=canary'];
    const marker = 'g5-custody-canary-' + 'aB'.repeat(32);
    await writeFile(file, marker);
    const scope = { version: 1, kind: 'organization', organizationId: 'org', workspaceId: 'ws', productId: 'product' } as const;
    const critic = new DockerLauncher(docker, { ...config, credentialState: join(root, randomUUID()),
      pilotCritic: { tenant: canonicalDigest(scope), tokenFile: file, forbiddenRoots: [], mode: criticMode } });
    toolAttempt = '';
    let readyNonce: string | undefined;
    let acknowledge: Promise<void> | undefined;
    const receipt = await runG5Canary(scope, { reconcile: () => Promise.resolve(critic), forbidden: [], profile: root }, {
      doneDirectory: root, timeoutMs: 3_000, signal: t.signal,
      onReady: ({ nonce, doneFile }) => {
        readyNonce = nonce;
        acknowledge = writeFile(doneFile + '.tmp', nonce, { mode: 0o600, flag: 'wx' })
          .then(() => rename(doneFile + '.tmp', doneFile));
      },
    }).finally(() => { toolAttempt = undefined; });
    await acknowledge;
    assert.equal(agentCreated || holderCreated || helperCreated || volumeCreated, false);
    assert.deepEqual(receipt, {
      nonce: readyNonce, outcome: 'done', ready: true,
      verifiedRemoval: { agent: true, helper: true, holder: true, volume: true },
      volumeName: 'v2-login-' + readyNonce, agentId: id, helperId, holderId,
    });
  });

  await t.test('pilot mode mismatches prevent agent start and preserve quarantine', async () => {
    const binding = CUSTODY_CANARY_ENV + '=canary';
    for (const context of [
      { mode: 'canary', env: [] },
      { mode: 'canary', env: [CUSTODY_CANARY_ENV + '=provider'] },
      { mode: 'canary', env: [binding, binding] },
      { mode: 'provider', env: [binding] },
    ] as const) {
      criticMode = context.mode;
      inspectedEnv = [...context.env];
      turn.nonce = randomUUID();
      calls.length = 0;
      volumeCreated = false;
      holderCreated = false;
      helperCreated = false;
      await writeFile(file, criticMode === 'canary' ? 'g5-custody-canary-' + 'a'.repeat(64) : fakeToken + '\n');
      const critic = new DockerLauncher(docker, { ...config, credentialState: join(root, turn.nonce),
        pilotCritic: { tenant: turn.tenant, tokenFile: file, forbiddenRoots: [], mode: criticMode } });
      const prepared = await critic.prepare(turn, 'challenger', '', 'sample');
      await assert.rejects(prepared.start(attempt, t.signal), /unverified_container_identity:inspect_mismatch:.*Config\.Env/);
      const agentCreate = calls.find(args => args[0] === 'create' && !args.includes('credential-write'));
      assert.ok(agentCreate);
      assert.deepEqual(agentCreate.slice(agentCreate.indexOf(image) + 1), command);
      assert.equal(agentCreate.includes(binding), criticMode === 'canary');
      assert.equal(calls.some(args => args[0] === 'start' && args.at(-1) === id), false);
      assert.equal(await prepared.cleanup(), false);
      assert.equal(critic.inventory.read(turn.nonce)?.phase, 'quarantined');
    }
  });

  await t.test('a ready canary leaves a replayable v1 record if the launcher dies', async () => {
    criticMode = 'canary';
    inspectedEnv = [CUSTODY_CANARY_ENV + '=canary'];
    turn.nonce = randomUUID();
    volumeCreated = false;
    holderCreated = false;
    helperCreated = false;
    agentCreated = false;
    const marker = 'g5-custody-canary-' + 'aB'.repeat(32);
    await writeFile(file, marker);
    const credentialState = join(root, turn.nonce);
    const critic = new DockerLauncher(docker, { ...config, credentialState,
      pilotCritic: { tenant: turn.tenant, tokenFile: file, forbiddenRoots: [], mode: criticMode } });
    const prepared = await critic.prepare(turn, 'challenger', '', 'sample');
    // A same-size in-place rewrite keeps the FD and its metadata valid.
    await writeFile(file, 'fixture-'.padEnd(marker.length, 'f'));
    const stop = new AbortController();
    const result = await prepared.start(attempt, stop.signal, () => stop.abort());
    assert.deepEqual(await readFile(delivered), Buffer.from(marker), 'only the verified FD snapshot reached helper stdin');
    assert.equal(result.canaryAttachStopped, true);
    assert.ok(agentRunning && volumeCreated);
    const recordFile = turn.nonce + '.json';
    const saved = await readFile(join(credentialState, recordFile), 'utf8');
    const record = JSON.parse(saved) as Record<string, unknown>;
    assert.equal(record.phase, 'agent_start_dispatched');
    assert.equal(record.agentId, id);
    assert.equal(record.agentIdentityVerified, true);
    // Give the recovery launcher only the durable record. The daemon still owns the live objects.
    const recoveryState = join(root, 'rollback');
    await mkdir(recoveryState, { mode: 0o700 });
    await writeFile(join(recoveryState, recordFile), saved, { mode: 0o600 });
    const rollback = new DockerLauncher(docker, { ...config, credentialState: recoveryState });
    assert.deepEqual(await rollback.reconcile(), [
      { provider: 'claude', tenant: turn.tenant, request: turn.request, slotNonce: turn.nonce, released: true },
    ]);
    assert.deepEqual(rollback.inventory.read(turn.nonce)?.verifiedRemoval,
      { agent: true, helper: true, holder: true, volume: true });
    assert.equal(agentCreated || holderCreated || helperCreated || volumeCreated, false);
    assert.deepEqual(Object.keys(record).sort(), [
      'agentCommand', 'agentId', 'agentIdentityVerified', 'attemptId', 'daemonId', 'dispatched', 'helperId', 'helperName',
      'holderId', 'holderName', 'imageId', 'leaseEpoch', 'leaseId', 'phase', 'provider', 'request', 'revision', 'slotNonce',
      'source', 'sourceBytes', 'tenant', 'updatedAt', 'verifiedRemoval', 'version', 'volumeName',
    ], 'the rollback reader accepts only known v1 keys');
  });
});
