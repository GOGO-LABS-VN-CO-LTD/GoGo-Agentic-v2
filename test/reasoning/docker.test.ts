import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { mkdir, mkdtemp, readdir, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { cliArgs } from '../../src/reasoning/routes.ts';
import { dockerClient, DockerLauncher, LauncherError, PreStartLauncherError } from '../../src/launcher/docker.ts';
import type { DockerClient } from '../../src/launcher/docker.ts';
import { CredentialInventory } from '../../src/launcher/credential-inventory.ts';
import { ProviderSlots } from '../../src/launcher/slots.ts';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import { NO_BRAIN } from '../../src/brain/activity.ts';
import { createReasoningActivity } from '../../src/reasoning/activity.ts';
import type { ReasoningStore, TurnRequest } from '../../src/reasoning/store.ts';
import type { Collected } from '../../src/context/collection.ts';
import { ConnectionBroker } from '../../src/persistence/postgres.ts';
import { end, evidence, gogo, planPath, start } from '../contracts/fixtures.ts';

const image = 'sha256:' + 'a'.repeat(64);
const containerId = 'b'.repeat(64);
const holderId = 'c'.repeat(64);
const helperId = 'd'.repeat(64);
const token = { attemptId: 'attempt-1', leaseId: 'lease-1', leaseEpoch: 5 };
const mountError = 'docker: Error response from daemon: invalid mount config for type "bind": bind source path does not exist: /host_mnt/fixture/tree';

void test('fake Docker enforces synchronous spawn boundary, narrow mounts and verified removal', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'v2-docker-fake-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  await mkdir(join(root, '.codex'));
  const credentialCanary = 'launcher-credential-canary';
  await writeFile(join(root, '.codex/auth.json'), credentialCanary, { mode: 0o600 });
  await mkdir(join(root, 'tree'));
  const nonce = randomUUID();
  const turn = { provider: 'codex' as const, tenant: canonicalDigest(gogo), request: 'run-1', nonce };
  const labels = { 'gogo.v2.turn': nonce, 'gogo.v2.attempt': token.attemptId };
  const calls: (readonly string[])[] = [];
  let authLabel = false;
  let refusalOutput = '';
  let invisibleProbes = 0;
  let rejectedRuns = 0;
  let listedContainer = '';
  let listUnavailable = false;
  let onProbe: (() => void) | undefined;
  let volumeExists = false;
  let volumeName = '';
  let helperInput = '';
  let volumeOptions = 'nosuid,nodev,noexec,size=1048576';
  let probeUid = 10001;
  let helperCaps = ['CHOWN'];
  let helperNnp = true;
  let agentCredentialRw = false;
  let agentExtraMount = false;
  let mode: 'valid' | 'lost' | 'wrong' | 'wrong_model' | 'resistant' | 'watchdog' | 'preflight' = 'valid';
  const docker: DockerClient = async (args, options) => {
    calls.push(args);
    let output = '';
    let code = 0;
    if (args[0] === 'info') output = 'fixture-daemon';
    if (args[0] === 'image') output = image;
    if (args[0] === 'volume' && args[1] === 'inspect') {
      if (!volumeExists) return { code: 1, output: '', interrupted: false };
      output = JSON.stringify([{ Name: volumeName, Driver: 'local',
        Labels: { 'gogo.v2.turn': nonce, 'gogo.v2.attempt': token.attemptId },
        Options: { type: 'tmpfs', device: 'tmpfs', o: volumeOptions } }]);
      volumeExists = false;
    }
    if (args[0] === 'volume' && args[1] === 'ls') output = volumeExists ? volumeName : '';
    if (args[0] === 'volume' && args[1] === 'create') {
      volumeName = args.at(-1)!;
      volumeExists = true;
      output = volumeName;
    }
    if (args[0] === 'volume' && args[1] === 'rm') {
      volumeExists = false;
      output = args[2]!;
    }
    if (args[0] === 'run') {
      if (args.includes('credential-hold')) output = holderId;
      else if (args.includes('credential-write')) {
        const input = options?.input;
        assert.ok(input && typeof input !== 'string');
        helperInput = '';
        for await (const value of input as AsyncIterable<unknown>) {
          if (!Buffer.isBuffer(value)) return assert.fail('helper input must be bytes');
          helperInput += value.toString();
        }
      } else if (args.includes('credential-probe')) {
        output = JSON.stringify({ uid: probeUid, gid: probeUid, mode: 0o600, size: Buffer.byteLength(helperInput) });
      } else if (args.includes('--entrypoint')) {
        assert.equal(options?.input, undefined);
        assert.ok(options?.signal);
        onProbe?.();
        return invisibleProbes-- > 0
          ? { code: 125, output: '', stderr: mountError, interrupted: false }
          : { code: 0, output: '', interrupted: false };
      } else {
        assert.equal(options?.input, 'sample');
        if (rejectedRuns-- > 0) return { code: 125, output: '', stderr: mountError, interrupted: false };
        if (mode === 'preflight') output = refusalOutput;
        code = mode === 'preflight' ? 77 : mode === 'watchdog' ? 124 : mode === 'resistant' ? 137 : 0;
        if (mode === 'lost') return { code: null, output: '', interrupted: true };
      }
    }
    if (args[0] === 'container' && args[1] === 'ls' && args.some(arg => arg.startsWith('name='))) {
      assert.ok(args.includes('-aq'));
      const agentLookup = args.some(arg => arg.includes(`v2-node-${nonce}`));
      output = agentLookup ? listedContainer : '';
      code = agentLookup && listUnavailable ? 1 : 0;
    }
    if (args[0] === 'container' && args[1] === 'rm' && args[3] === containerId) listedContainer = '';
    if (args[1] === 'inspect' && args[0] === 'container') {
      const name = args[2];
      const egress = name === 'fixture-egress-codex';
      const holder = name === holderId;
      const helper = name === helperId || String(name).startsWith('v2-login-helper-');
      const actualName = holder ? `v2-login-holder-${nonce}` : helper ? `v2-login-helper-${nonce}`
        : name === containerId ? `v2-node-${nonce}` : name;
      output = JSON.stringify([{ Id: holder ? holderId : helper ? helperId : containerId, Image: image, Name: '/' + actualName,
        Config: { Cmd: egress ? ['proxy', 'codex'] : holder
          ? ['--disable-warning=ExperimentalWarning', '--experimental-strip-types', '/opt/agent/container-entry.ts', 'credential-hold']
          : helper ? ['--disable-warning=ExperimentalWarning', '--experimental-strip-types', '/opt/agent/container-entry.ts',
            'credential-write', 'provider-auth']
          : ['codex', ...cliArgs(mode === 'wrong_model' ? 'supervisor' : 'investigator')],
          User: helper ? '0:0' : egress ? undefined : '10001:10001', Env: [],
          Labels: egress ? { 'gogo.v2.egress': 'codex' } : mode === 'wrong' && !holder && !helper ? {}
            : { ...labels, ...(authLabel && { 'gogo.v2.pre-turn-auth': 'v1' }) } },
        Mounts: egress ? [{ Type: 'volume', Source: '/volumes/egress', Destination: '/run/egress', Name: name, RW: true }]
          : holder || helper ? [{ Type: 'volume', Source: '/volumes/login', Destination: '/run/turn-login', Name: volumeName, RW: helper }]
          : [{ Type: 'bind', Source: join(root, 'tree'), Destination: '/repo', RW: false },
            { Type: 'volume', Source: '/volumes/egress', Destination: '/run/egress', Name: 'fixture-egress-codex', RW: false },
            { Type: 'volume', Source: '/volumes/login', Destination: '/run/turn-login', Name: volumeName, RW: agentCredentialRw },
            ...(agentExtraMount ? [{ Type: 'bind', Source: '/var/run/docker.sock', Destination: '/var/run/docker.sock', RW: true }] : [])],
        State: { Running: egress || holder, ExitCode: helper ? 0 : mode === 'preflight' ? 77 : mode === 'watchdog' ? 124 : mode === 'resistant' ? 137 : 0,
          OOMKilled: false },
        HostConfig: { ReadonlyRootfs: true, NetworkMode: egress ? 'bridge' : 'none', CapDrop: ['ALL'],
          CapAdd: helper ? helperCaps : null, SecurityOpt: helper && !helperNnp ? [] : ['no-new-privileges'],
          ...(!egress && !holder && !helper && { Tmpfs: { '/scratch': 'rw,nosuid,nodev,noexec,uid=10001,gid=10001,mode=0700,size=256m',
            '/tmp': 'rw,nosuid,nodev,noexec,size=16m' } }) } }]);
    }
    return { code, output, interrupted: false };
  };
  let launcherIndex = 0;
  const launcher = () => new DockerLauncher(docker, { image, egressImage: image, operatorHome: root,
    daemonId: 'fixture-daemon', egressPrefix: 'fixture-egress', credentialState: join(root, `credential-state-${launcherIndex++}`) });
  const prepare = () => launcher().prepare(turn, 'investigator', join(root, 'tree'), 'sample');

  const prevented = await prepare();
  const aborted = AbortSignal.abort();
  await assert.rejects(prevented.start(token, aborted));
  assert.equal(await prevented.cleanup(), true);
  assert.equal(calls.some(args => args[0] === 'run' && !args.includes('--entrypoint')), false);

  const started = await prepare();
  const pending = started.start(token, new AbortController().signal);
  const result = await pending;
  const run = calls.findLast(args => args[0] === 'run' && !args.includes('--entrypoint')) ?? assert.fail('missing start');
  assert.equal(run[0], 'run');
  assert.ok(run.includes('--network=none'));
  assert.ok(run.includes('--read-only'));
  assert.ok(run.includes('gogo.v2.attempt=attempt-1'));
  assert.ok(run.includes(`type=volume,src=v2-login-${nonce},dst=/run/turn-login,readonly,volume-nocopy`));
  assert.equal(run.some(arg => arg.includes('docker.sock') || arg.includes('/.aws') || arg.includes('/.claude')), false);
  assert.equal(result.model, 'gpt-6.2-sol');
  assert.ok(run.some(arg => arg.startsWith('/scratch:') && arg.includes('noexec') && arg.endsWith('size=256m')));
  assert.ok(run.includes('--memory=512m'), 'D-08 agent memory cap');
  assert.equal(await started.cleanup(), true);
  assert.ok(calls.some(args => args[1] === 'rm' && args[3] === containerId));
  const helper = calls.find(args => args.includes('credential-write')) ?? assert.fail('credential helper missing');
  assert.ok(helper.includes('--read-only'));
  assert.ok(helper.includes('--network=none'));
  assert.ok(helper.includes('--cap-drop=ALL'));
  assert.ok(helper.includes('--cap-add=CHOWN'));
  assert.ok(helper.includes('--user') && helper.includes('0:0'));
  assert.equal(helperInput, credentialCanary);
  assert.equal(JSON.stringify(calls).includes(credentialCanary), false);
  assert.equal(JSON.stringify(started).includes(credentialCanary), false);
  assert.equal(launcherIndex > 0 && new CredentialInventory(join(root, 'credential-state-1')).read(nonce)?.phase, 'released');

  await t.test('credential delivery mutants fail closed before provider execution', async () => {
    mode = 'valid';
    volumeOptions = 'nodev,noexec,size=1048576';
    const wrongTmpfs = await prepare();
    await assert.rejects(wrongTmpfs.start(token, new AbortController().signal), /credential_volume_unverified/);
    assert.equal(await wrongTmpfs.cleanup(), false);
    volumeOptions = 'nosuid,nodev,noexec,size=1048576';

    probeUid = 0;
    const missingChown = await prepare();
    await assert.rejects(missingChown.start(token, new AbortController().signal), /credential_probe_failed/);
    assert.equal(await missingChown.cleanup(), true);
    probeUid = 10001;

    helperCaps = ['CHOWN', 'DAC_OVERRIDE'];
    const extraCapability = await prepare();
    await assert.rejects(extraCapability.start(token, new AbortController().signal), /credential_helper_unverified/);
    assert.equal(await extraCapability.cleanup(), false);
    helperCaps = ['CHOWN'];

    helperNnp = false;
    const missingNnp = await prepare();
    await assert.rejects(missingNnp.start(token, new AbortController().signal), /credential_helper_unverified/);
    assert.equal(await missingNnp.cleanup(), false);
    helperNnp = true;

    agentCredentialRw = true;
    const writableMount = await prepare();
    await assert.rejects(writableMount.start(token, new AbortController().signal), /unverified_container_identity/);
    assert.equal(await writableMount.cleanup(), false);
    agentCredentialRw = false;

    agentExtraMount = true;
    const crossSlotMount = await prepare();
    await assert.rejects(crossSlotMount.start(token, new AbortController().signal), /unverified_container_identity/);
    assert.equal(await crossSlotMount.cleanup(), false);
    agentExtraMount = false;
  });

  mode = 'preflight';
  for (const [versioned, output, refusal] of [[false, '', undefined], [true, '', 'auth'], [true, ' ', undefined]] as const) {
    authLabel = versioned;
    refusalOutput = output;
    const prepared = await prepare();
    assert.equal((await prepared.start(token, new AbortController().signal)).preTurnRefusal, refusal);
    assert.equal(await prepared.cleanup(), true);
  }

  for (const [failure, kind, exitCode, cleaned] of [
    ['lost', 'cli_error', null, false], ['wrong', 'identity_unverified', 0, false], ['wrong_model', 'identity_unverified', 0, false],
    ['resistant', 'cli_error', 137, true], ['watchdog', 'timeout', 124, true],
  ] as const) {
    mode = failure;
    const interrupted = await prepare();
    await assert.rejects(interrupted.start(token, new AbortController().signal), (error: unknown) => {
      assert.ok(error instanceof LauncherError);
      assert.deepEqual(error.failure, { class: kind, exitCode, stderrTail: '' });
      return true;
    });
    assert.equal(await interrupted.cleanup(), cleaned);
  }

  await t.test('R02 waits for both binds with a networkless probe before launching', async () => {
    mode = 'valid';
    invisibleProbes = 2;
    calls.length = 0;
    const prepared = await prepare();
    assert.equal(prepared.didStart(), false);
    const probes = calls.filter(args => args[0] === 'run');
    assert.equal(probes.length, 3);
    for (const probe of probes) {
      for (const flag of ['--rm', '--pull=never', '--read-only', '--network=none']) assert.ok(probe.includes(flag));
      assert.deepEqual(probe.slice(-3), ['--entrypoint', '/bin/true', image]);
      assert.deepEqual(probe.flatMap((value, i) => value === '--mount' ? [probe[i + 1]] : []), [
        `type=bind,src=${root}/tree,dst=/repo,readonly`,
      ]);
    }
    await prepared.start(token, t.signal);
    assert.equal(await prepared.cleanup(), true);
  });

  await t.test('R02 persistent invisibility fails before the agent can start', async () => {
    invisibleProbes = Infinity;
    calls.length = 0;
    await assert.rejects(prepare(), (error: unknown) => {
      assert.ok(error instanceof PreStartLauncherError);
      assert.equal(error.message, 'docker_bind_probe_failed');
      assert.deepEqual(error.failure, { class: 'cli_error', exitCode: 125, stderrTail: '[redacted]' });
      return true;
    });
    const runs = calls.filter(args => args[0] === 'run');
    assert.equal(runs.length, 10);
    assert.ok(runs.every(args => args.includes('--entrypoint')));
    invisibleProbes = 0;
  });

  await t.test('R02 cancellation stops bind probing before dispatch', async () => {
    const cancel = new AbortController();
    invisibleProbes = Infinity;
    onProbe = () => cancel.abort();
    calls.length = 0;
    try {
      await assert.rejects(launcher().prepare(turn, 'investigator', join(root, 'tree'), 'sample', cancel.signal),
        { name: 'AbortError' });
      assert.equal(calls.filter(args => args[0] === 'run').length, 1);
    } finally {
      invisibleProbes = 0;
      onProbe = undefined;
    }
  });

  await t.test('R02 mount rejection with no turn container retries under the same fence once', async () => {
    rejectedRuns = 1;
    calls.length = 0;
    const prepared = await prepare();
    await prepared.start(token, t.signal);
    const runs = calls.filter(args => args[0] === 'run' && !args.includes('--entrypoint'));
    assert.equal(runs.length, 2);
    assert.deepEqual(runs[0], runs[1]);
    assert.ok(runs[0]?.includes('gogo.v2.attempt=attempt-1'));
    assert.ok(calls.some(args => args.includes(`name=^/?v2-node-${nonce}$`)));
    assert.equal(await prepared.cleanup(), true);
  });

  await t.test('R02 two proven mount rejections leave no started container', async () => {
    rejectedRuns = 2;
    calls.length = 0;
    const prepared = await prepare();
    await assert.rejects(prepared.start(token, t.signal), { message: 'docker_mount_rejected' });
    assert.equal(calls.filter(args => args[0] === 'run' && !args.includes('--entrypoint')).length, 2);
    assert.equal(prepared.didStart(), true);
    assert.equal(await prepared.cleanup(), true);
    await assert.rejects(prepared.start(token, t.signal), /agent_already_started/);
  });

  for (const proof of ['present', 'unavailable']) {
    await t.test(`R02 mount rejection stays uncertain when container proof is ${proof}`, async () => {
      listedContainer = proof === 'present' ? containerId : '';
      listUnavailable = proof === 'unavailable';
      rejectedRuns = 1;
      calls.length = 0;
      const prepared = await prepare();
      await assert.rejects(prepared.start(token, t.signal), { message: 'docker_client_lost' });
      assert.equal(calls.filter(args => args[0] === 'run' && !args.includes('--entrypoint')).length, 1);
      assert.ok(calls.some(args => args.includes(`name=^/?v2-node-${nonce}$`)));
      assert.equal(prepared.didStart(), true);
      assert.equal(await prepared.cleanup(), proof === 'present');
    });
  }

  await t.test('R02 activity releases the slot and snapshot without dispatch or quarantine on a failed bind probe', async () => {
    invisibleProbes = Infinity;
    calls.length = 0;
    const snapshots = join(root, 'snapshots');
    await mkdir(snapshots);
    const slots = new ProviderSlots(join(root, 'slots.sqlite'));
    const fail = () => assert.fail('pre-start bind failure reached dispatch');
    const bytes = Buffer.from('snapshot fixture');
    const ref = { ...evidence, digest: sha256(bytes) };
    const origin = { kind: 'file' as const, repositoryId: 'repository-1', installationId: 'installation-1',
      sourceRevision: 'a'.repeat(40), locator: 'README.md' };
    const item: Collected = { bytes, ref, provenance: { ref, origin, brain: 'brain',
      ownershipRoot: gogo, collector: 'fixture', collectedAt: start, freshUntil: end, corpusRevision: 'fixture-1',
      contentDigest: ref.digest, brainAclRevision: ref.digest, lineage: [] } };
    const request = { args: { role: 'supervisor', snapshot: {
      repositoryId: origin.repositoryId, commit: origin.sourceRevision, files: [{ path: origin.locator, digest: ref.digest }],
    } }, attempt: { deliveryAttemptId: token.attemptId } } as TurnRequest;
    const notices: string[] = [];
    const store = {
      load: () => Promise.resolve({ kind: 'ready' as const, turn: request, ownerTask: { objective: 'Read snapshot' }, prePlan: true }),
      evidence: <T>(_path: unknown, _args: unknown, _stage: unknown, signal: AbortSignal,
        consume: (items: readonly Collected[], signal: AbortSignal) => T | Promise<T>) => Promise.resolve(consume([item], signal)),
      reserve: fail,
      checkpoint: fail,
      notice: (_path: unknown, _sequence: unknown, _attempt: unknown, _provider: unknown, code: string) => {
        notices.push(code);
        return Promise.resolve();
      },
      deliverNotice: () => Promise.resolve(false),
    } satisfies Pick<ReasoningStore, 'load' | 'evidence' | 'reserve' | 'checkpoint' | 'notice' | 'deliverNotice'>;
    let permitReleased = false;
    try {
      const reasoning = await createReasoningActivity({
      effectPolicy: { grant: fail, gate: { authorizeIn: fail, checkIn: fail, withAuthorizedIn: fail, requireAuthorizedOperation: fail } },
      brain: NO_BRAIN,
        store: store as unknown as ReasoningStore, slots, launcher: launcher(), root: snapshots, window: 'fixture',
        broker: new ConnectionBroker({ connect: fail, end: fail }, { head: fail }),
        resolveEffect: fail, resolvePlanDigests: fail, recipient: fail,
        requirements: () => Promise.resolve({ acceptance: [], contracts: [] }),
        v1Permit: () => Promise.resolve(() => { permitReleased = true; }), notify: fail,
      });
      assert.equal(await reasoning({ path: planPath, commandId: 'probe-failure', expectedRevision: 2,
        signal: t.signal, progress() {} }), 'queued');
      assert.equal(slots.read('codex'), null);
      assert.equal(permitReleased, true);
      assert.deepEqual(await readdir(snapshots), []);
      assert.deepEqual(notices, ['provider_unavailable']);
      const runs = calls.filter(args => args[0] === 'run');
      assert.equal(runs.length, 10);
      assert.ok(runs.every(args => args.includes('--entrypoint')));
    } finally {
      slots.close();
    }
  });
});

void test('Docker attach keeps stdout and diagnostic stderr separate under the shared output cap', async () => {
  const client = dockerClient(process.execPath, 'unix:///unused');
  const result = await client(['-e', "process.stdout.write('reply'); process.stderr.write('401 Unauthorized'); process.exitCode = 1"]);
  assert.equal(result.output, 'reply');
  assert.equal(result.stderr, '401 Unauthorized');
  assert.equal(result.code, 1);
  const oversized = await client(['-e', "process.stderr.write('x'.repeat(300000))"]);
  assert.equal(oversized.interrupted, true);
});

void test('R49-05 credential lookup failure is a path-free preflight auth diagnostic', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'v2-missing-auth-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  const launcher = new DockerLauncher(() => assert.fail('docker called before preflight'), {
    image, egressImage: image, operatorHome: root, daemonId: 'daemon', egressPrefix: 'fixture',
    credentialState: join(root, 'credential-state'),
  });
  await assert.rejects(launcher.prepare({ provider: 'codex', tenant: 'tenant', request: 'run', nonce: randomUUID() },
    'investigator', root, 'sample'), (error: unknown) => {
    assert.ok(error instanceof LauncherError);
    assert.deepEqual(error.failure, { class: 'auth', exitCode: null, stderrTail: '' });
    assert.equal(error.message.includes(root), false);
    return true;
  });
});
