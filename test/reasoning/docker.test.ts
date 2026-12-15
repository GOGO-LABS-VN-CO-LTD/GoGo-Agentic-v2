import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { mkdir, mkdtemp, readFile, readdir, realpath, rename, rm, writeFile } from 'node:fs/promises';
import { availableParallelism, tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { Worker } from 'node:worker_threads';
import { ZodError } from 'zod';
import { cliArgs } from '../../src/reasoning/routes.ts';
import { PRE_TURN_AUTH_EXIT } from '../../src/launcher/pins.ts';
import { dockerClient, dockerInspectAbsentOutput, dockerObjectAbsent, DockerLauncher, LauncherError,
  PreStartLauncherError } from '../../src/launcher/docker.ts';
import type { DockerClient } from '../../src/launcher/docker.ts';
import { CredentialInventory } from '../../src/launcher/credential-inventory.ts';
import { ProviderSlots } from '../../src/launcher/slots.ts';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import { NO_BRAIN } from '../../src/brain/activity.ts';
import { createReasoningActivity } from '../../src/reasoning/activity.ts';
import type { ReasoningStore, TurnRequest } from '../../src/reasoning/store.ts';
import type { Collected } from '../../src/context/collection.ts';
import { ConnectionBroker } from '../../src/persistence/postgres.ts';
import { end, evidence, gogo, planPath, productB, start } from '../contracts/fixtures.ts';
import { launcherFixture } from '../integration/g2-regressions.ts';

const image = 'sha256:' + 'a'.repeat(64);
const containerId = 'b'.repeat(64);
const holderId = 'c'.repeat(64);
const helperId = 'd'.repeat(64);
const token = { checkLease: () => Promise.resolve(), attemptId: 'attempt-1', leaseId: 'lease-1', leaseEpoch: 5 };
const mountError = 'docker: Error response from daemon: invalid mount config for type "bind": bind source path does not exist: /host_mnt/fixture/tree';
const fixtureEntrypoint = ['node', '--disable-warning=ExperimentalWarning', '--experimental-strip-types',
  '/opt/agent/container-entry.ts'];

void test('legacy launcher fixture releases a fully removed credential delivery after provider refusal', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'v2-legacy-launcher-cleanup-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  await mkdir(join(root, '.codex'));
  await writeFile(join(root, '.codex/auth.json'), '{}', { mode: 0o600 });
  await mkdir(join(root, 'tree'));
  const nonce = randomUUID();
  const { launcher } = launcherFixture(root, () => Promise.resolve(PRE_TURN_AUTH_EXIT));
  const prepared = await launcher.prepare({ provider: 'codex', tenant: canonicalDigest(gogo), request: 'refusal', nonce },
    'investigator', join(root, 'tree'), JSON.stringify({ evidence: [{ ref: {}, text: 'sample' }] }));
  assert.equal((await prepared.start(token, t.signal)).code, PRE_TURN_AUTH_EXIT);
  assert.equal(await prepared.cleanup(), true);
  assert.equal(launcher.inventory.read(nonce)?.phase, 'released');
});

void test('legacy launcher fixture releases one provider turn before the next tenant starts', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'v2-legacy-launcher-handoff-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  await mkdir(join(root, '.codex'));
  await writeFile(join(root, '.codex/auth.json'), '{}', { mode: 0o600 });
  await mkdir(join(root, 'tree'));
  const slots = new ProviderSlots(join(root, 'slots.sqlite'));
  t.after(() => slots.close());
  const tenantA = canonicalDigest(gogo);
  const tenantB = canonicalDigest(productB);
  const first = slots.claim('codex', tenantA, 'gogo-first', randomUUID());
  assert.ok(first);
  assert.equal(slots.enqueue('codex', tenantB, 'product-b'), false);
  const launched: string[] = [];
  const { launcher } = launcherFixture(root, text => {
    launched.push(text);
    return Promise.resolve(0);
  });
  const firstLaunch = await launcher.prepare(first, 'investigator', join(root, 'tree'),
    JSON.stringify({ evidence: [{ ref: {}, text: 'gogo-first' }] }));
  assert.equal((await firstLaunch.start(token, t.signal)).code, 0);
  assert.equal(await firstLaunch.cleanup(), true, 'verified cleanup must release the provider slot');
  slots.release(first);
  const second = slots.claim('codex', tenantB, 'product-b', randomUUID());
  assert.ok(second, 'the queued tenant must receive the provider after verified cleanup');
  const secondLaunch = await launcher.prepare(second, 'investigator', join(root, 'tree'),
    JSON.stringify({ evidence: [{ ref: {}, text: 'product-b' }] }));
  assert.equal((await secondLaunch.start({ ...token, attemptId: 'attempt-2' }, t.signal)).code, 0);
  assert.equal(await secondLaunch.cleanup(), true);
  slots.release(second);
  assert.deepEqual(launched, ['gogo-first', 'product-b']);
  assert.equal(slots.read('codex'), null);
});

void test('Docker absence messages bind the exact object across legacy and daemon-get formats', () => {
  const volume = 'v2-login-00000000-0000-4000-8000-000000000000';
  const container = 'a'.repeat(64);
  assert.equal(dockerObjectAbsent(`Error response from daemon: No such volume: ${volume}`, 'volume', volume), true);
  assert.equal(dockerObjectAbsent(`Error response from daemon: get ${volume}: no such volume`, 'volume', volume), true);
  assert.equal(dockerObjectAbsent(`Error: No such container: ${container}`, 'container', container), true);
  assert.equal(dockerObjectAbsent(`Error response from daemon: get ${container}: no such object`, 'container', container), true);
  assert.equal(dockerObjectAbsent(`Error response from daemon: get ${volume}-other: no such volume`, 'volume', volume), false);
  assert.equal(dockerObjectAbsent(`prefix get ${container}: no such container suffix`, 'container', container), false);
});

void test('failed Docker inspect accepts only bounded empty output or an empty JSON array as absence', () => {
  for (const output of ['', ' \n', '[]', ' [ ]\n']) assert.equal(dockerInspectAbsentOutput(output), true, output);
  for (const output of ['[{}]', '{"Name":"present"}', 'not-json', 'x'.repeat(1024 * 1024 + 1)]) {
    assert.equal(dockerInspectAbsentOutput(output), false, output.slice(0, 80));
  }
});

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
  let selectedModel = 'gpt-6.2-sol';
  let scratchOptions = 'rw,nosuid,nodev,noexec,uid=10001,gid=10001,mode=0700,size=256m';
  let tempOptions = 'rw,nosuid,nodev,noexec,size=16m';
  let volumeInspectFault: 'timeout' | 'malformed' | undefined;
  let duplicateImageRows = false;
  let malformedCreate: 'holder' | 'helper' | 'agent' | undefined;
  const malformedId = 'truncated-container-id';
  let volumeMissingStyle: 'legacy' | 'daemon-get' | 'wrong-name' = 'daemon-get';
  let volumeListOverride: string | undefined;
  let volumeCreateLostAck = false;
  let inspectAgentThrows = false;
  let helperStartLostAck = false;
  let helperCaps: string[] | null = ['CAP_CHOWN'];
  let helperCapDrop = ['ALL'];
  let helperSecurityOpt = ['no-new-privileges:true'];
  let helperMountRw = true;
  let helperUser = '0:0';
  let agentBindRw = false;
  let agentBindMode = '';
  let agentCredentialRw = false;
  let agentExtraMount = false;
  let agentTmpfsHostMounts: unknown[] | undefined;
  let agentTmpfsMissingScratch = false;
  let agentTmpfsScratchDestination = '/scratch';
  let agentTmpfsExtra = false;
  let helperCreated = false;
  let holderCreated = false;
  let agentCreated = false;
  let agentStarted = false;
  let mode: 'valid' | 'lost' | 'wrong' | 'wrong_model' | 'resistant' | 'watchdog' | 'preflight' = 'valid';
  const docker: DockerClient = async (args, options) => {
    calls.push(args);
    let output = '';
    let code = 0;
    if (args[0] === 'info') output = 'fixture-daemon';
    if (args[0] === 'image') {
      const observed = { Id: image, Config: { Entrypoint: fixtureEntrypoint } };
      output = JSON.stringify(duplicateImageRows ? [observed, observed] : [observed]);
    }
    if (args[0] === 'volume' && args[1] === 'inspect') {
      if (volumeInspectFault === 'timeout') return { code: null, output: '', interrupted: true, timedOut: true };
      if (volumeInspectFault === 'malformed') return { code: 0, output: '{}', interrupted: false };
      if (!volumeExists) {
        const reference = volumeMissingStyle === 'wrong-name' ? `${args[2]}-other` : args[2];
        const stderr = volumeMissingStyle === 'legacy' ? `Error response from daemon: No such volume: ${reference}`
          : `Error response from daemon: get ${reference}: no such volume`;
        return { code: 1, output: '[]', stderr, interrupted: false };
      }
      output = JSON.stringify([{ Name: volumeName, Driver: 'local', Mountpoint: `/volumes/${volumeName}/_data`,
        Labels: { 'gogo.v2.turn': nonce, 'gogo.v2.attempt': token.attemptId },
        Options: { type: 'tmpfs', device: 'tmpfs', o: volumeOptions } }]);
    }
    if (args[0] === 'volume' && args[1] === 'create') {
      volumeName = args.at(-1)!;
      volumeExists = true;
      output = volumeName;
      if (volumeCreateLostAck) return { code: null, output: '', interrupted: true };
    }
    if (args[0] === 'volume' && args[1] === 'rm') {
      volumeExists = false;
      output = args[2]!;
    }
    if (args[0] === 'volume' && args[1] === 'ls') {
      output = volumeListOverride ?? (volumeExists ? volumeName : '');
    }
    if (args[0] === 'run') {
      if (args.includes('credential-hold')) { holderCreated = true; output = malformedCreate === 'holder' ? malformedId : holderId; }
      else if (args.includes('--entrypoint')) {
        assert.equal(options?.input, undefined);
        assert.ok(options?.signal);
        onProbe?.();
        return invisibleProbes-- > 0
          ? { code: 125, output: '', stderr: mountError, interrupted: false }
          : { code: 0, output: '', interrupted: false };
      }
    }
    if (args[0] === 'create' && args.includes('credential-write')) {
      helperCreated = true;
      output = malformedCreate === 'helper' ? malformedId : helperId;
    } else if (args[0] === 'create') {
      if (rejectedRuns-- > 0) return { code: 125, output: '', stderr: mountError, interrupted: false };
      agentCreated = true;
      listedContainer = containerId;
      output = malformedCreate === 'agent' ? malformedId : containerId;
    }
    if (args[0] === 'start' && args.at(-1) === helperId) {
      assert.equal(helperCreated, true);
      const input = options?.input;
      assert.ok(input && typeof input !== 'string');
      helperInput = '';
      for await (const value of input as AsyncIterable<unknown>) {
        if (!Buffer.isBuffer(value)) return assert.fail('helper input must be bytes');
        helperInput += value.toString();
      }
      if (helperStartLostAck) return { code: null, output: '', interrupted: true };
    } else if (args[0] === 'start' && args.at(-1) === containerId) {
      assert.equal(agentCreated, true);
      assert.equal(options?.input, 'sample');
      agentStarted = true;
      if (mode === 'preflight') output = refusalOutput;
      code = mode === 'preflight' ? 77 : mode === 'watchdog' ? 124 : mode === 'resistant' ? 137 : 0;
      if (mode === 'lost') return { code: null, output: '', interrupted: true };
    }
    if (args[0] === 'container' && args[1] === 'ls' && args.some(arg => arg.startsWith('name='))) {
      assert.ok(args.includes('-aq'));
      const agentLookup = args.some(arg => arg.includes(`v2-node-${nonce}`));
      const holderLookup = args.some(arg => arg.includes(`v2-login-holder-${nonce}`));
      const helperLookup = args.some(arg => arg.includes(`v2-login-helper-${nonce}`));
      output = agentLookup ? listedContainer : holderLookup && holderCreated ? holderId : helperLookup && helperCreated ? helperId : '';
      code = agentLookup && listUnavailable ? 1 : 0;
    }
    if (args[0] === 'container' && args[1] === 'rm' && args[3] === containerId) {
      listedContainer = '';
      agentCreated = false;
      agentStarted = false;
    }
    if (args[0] === 'container' && args[1] === 'rm' && args[3] === helperId) helperCreated = false;
    if (args[0] === 'container' && args[1] === 'rm' && args[3] === holderId) holderCreated = false;
    if (args[1] === 'inspect' && args[0] === 'container') {
      const name = args[2];
      if (name === containerId && inspectAgentThrows) throw new Error('agent_inspect_failed');
      const egress = name === 'fixture-egress-codex';
      const holder = name === holderId;
      const helper = name === helperId || String(name).startsWith('v2-login-helper-');
      const actualName = holder ? `v2-login-holder-${nonce}` : helper ? `v2-login-helper-${nonce}`
        : name === containerId ? `v2-node-${nonce}` : name;
      output = JSON.stringify([{ Id: holder ? holderId : helper ? helperId : containerId, Image: image, Name: '/' + actualName,
        Config: { Entrypoint: holder || helper ? ['node'] : fixtureEntrypoint,
          Cmd: egress ? ['proxy', 'codex'] : holder
          ? ['--disable-warning=ExperimentalWarning', '--experimental-strip-types', '/opt/agent/container-entry.ts', 'credential-hold']
          : helper ? ['--disable-warning=ExperimentalWarning', '--experimental-strip-types', '/opt/agent/container-entry.ts',
            'credential-write', 'provider-auth']
          : ['codex', ...(mode === 'wrong_model' ? cliArgs('supervisor')
            : cliArgs('investigator', { provider: 'codex', model: selectedModel }))],
          User: helper ? helperUser : egress ? undefined : '10001:10001', Env: [],
          Labels: egress ? { 'gogo.v2.egress': 'codex' } : mode === 'wrong' && !holder && !helper ? {}
            : { ...labels, ...(authLabel && { 'gogo.v2.pre-turn-auth': 'v1' }) } },
        Mounts: egress ? [{ Type: 'volume', Source: `/volumes/${name}/_data`, Destination: '/run/egress', Name: name,
          Driver: 'local', Mode: 'z', RW: true, Propagation: '' }]
          : holder || helper ? [{ Type: 'volume', Source: `/volumes/${volumeName}/_data`, Destination: '/run/turn-login', Name: volumeName,
            Driver: 'local', Mode: helper ? '' : 'z', RW: helper ? helperMountRw : false, Propagation: '' }]
          : [{ Type: 'bind', Source: join(root, 'tree'), Destination: '/repo', Mode: agentBindMode,
              RW: agentBindRw, Propagation: 'rprivate' },
            { Type: 'volume', Source: '/volumes/fixture-egress-codex/_data', Destination: '/run/egress', Name: 'fixture-egress-codex',
              Driver: 'local', Mode: '', RW: false, Propagation: '' },
            { Type: 'volume', Source: `/volumes/${volumeName}/_data`, Destination: '/run/turn-login', Name: volumeName,
              Driver: 'local', Mode: 'z', RW: agentCredentialRw, Propagation: '' },
            ...(agentExtraMount ? [{ Type: 'bind', Source: '/var/run/docker.sock', Destination: '/var/run/docker.sock',
              Mode: '', RW: true, Propagation: 'rprivate' }] : [])],
        State: { Running: egress || holder, ExitCode: helper ? 0 : agentStarted && mode === 'preflight' ? 77
          : agentStarted && mode === 'watchdog' ? 124 : agentStarted && mode === 'resistant' ? 137 : 0,
          OOMKilled: false },
        HostConfig: { ReadonlyRootfs: true, NetworkMode: egress ? 'bridge' : 'none',
          CapDrop: helper ? helperCapDrop : ['ALL'],
          CapAdd: helper ? helperCaps : null, SecurityOpt: helper ? helperSecurityOpt : ['no-new-privileges:true'],
          Memory: egress || (!holder && !helper) ? 536870912 : 0, NanoCpus: 1_000_000_000, PidsLimit: 64,
          Ulimits: [{ Name: 'nofile', Soft: 256, Hard: 256 }],
          ...(!egress && !holder && !helper && (agentTmpfsHostMounts
            ? { Mounts: agentTmpfsHostMounts }
            : { Tmpfs: {
              ...(!agentTmpfsMissingScratch && { [agentTmpfsScratchDestination]: scratchOptions }),
              '/tmp': tempOptions,
              ...(agentTmpfsExtra && { '/extra': tempOptions }),
            } })) } }]);
    }
    return { code, output, interrupted: false };
  };
  let launcherIndex = 0;
  const launcher = () => new DockerLauncher(docker, { image, egressImage: image, operatorHome: root,
    credentialBindings: { [turn.tenant]: { codex: { operatorHome: root } } },
    daemonId: 'fixture-daemon', egressPrefix: 'fixture-egress', credentialState: join(root, `credential-state-${launcherIndex++}`) });
  const prepare = () => launcher().prepare(turn, 'investigator', join(root, 'tree'), 'sample');

  const prevented = await prepare();
  const aborted = AbortSignal.abort();
  await assert.rejects(prevented.start(token, aborted));
  assert.equal(await prevented.cleanup(), true);
  assert.equal(calls.some(args => args[0] === 'create' && !args.includes('credential-write')), false);

  const owner = launcher();
  selectedModel = 'gpt-6.2-astra';
  const started = await owner.prepare(turn, 'investigator', join(root, 'tree'), 'sample', undefined,
    { provider: 'codex', model: 'gpt-6.2-astra', family: 'gpt' });
  const pending = started.start(token, new AbortController().signal);
  const result = await pending;
  const run = calls.findLast(args => args[0] === 'create' && !args.includes('--entrypoint')) ?? assert.fail('missing start');
  assert.equal(run[0], 'create');
  assert.ok(run.includes('--network=none'));
  assert.ok(run.includes('--read-only'));
  assert.ok(run.includes('gogo.v2.attempt=attempt-1'));
  assert.ok(run.includes(`type=volume,src=v2-login-${nonce},dst=/run/turn-login,readonly,volume-nocopy`));
  assert.equal(run.some(arg => arg.includes('docker.sock') || arg.includes('/.aws') || arg.includes('/.claude')), false);
  assert.equal(result.model, 'gpt-6.2-astra');
  assert.equal(run[run.indexOf('--model') + 1], 'gpt-6.2-astra');
  assert.ok(run.some(arg => arg.startsWith('/scratch:') && arg.includes('noexec') && arg.endsWith('size=256m')));
  assert.ok(run.includes('--memory=512m'), 'D-08 agent memory cap');
  assert.equal(await started.cleanup(), true);
  selectedModel = 'gpt-6.2-sol';
  assert.ok(calls.some(args => args[1] === 'rm' && args[3] === containerId));
  const helper = calls.find(args => args.includes('credential-write')) ?? assert.fail('credential helper missing');
  assert.ok(helper.includes('--read-only'));
  assert.ok(helper.includes('--network=none'));
  assert.ok(helper.includes('--cap-drop=ALL'));
  assert.ok(helper.includes('--cap-add=CHOWN'));
  assert.ok(helper.includes('--user') && helper.includes('0:0'));
  assert.ok(sha256(helperInput) === sha256(credentialCanary), 'helper credential digest mismatch');
  assert.equal(JSON.stringify(calls).includes(credentialCanary), false);
  assert.equal(JSON.stringify(started).includes(credentialCanary), false);
  assert.equal(owner.inventory.read(nonce)?.phase, 'released');

  await t.test('credential delivery mutants fail closed before provider execution', async () => {
    const operatorReset = () => {
      volumeExists = false;
      holderCreated = false;
      helperCreated = false;
      agentCreated = false;
      agentStarted = false;
      listedContainer = '';
    };
    mode = 'valid';

    volumeOptions = 'size=1048576,noexec,nosuid,nodev';
    helperCaps = ['CHOWN'];
    helperCapDrop = ['CAP_ALL'];
    helperSecurityOpt = ['no-new-privileges'];
    agentBindMode = 'ro';
    scratchOptions = 'size=256m,mode=0700,gid=10001,uid=10001,noexec,nodev,nosuid,rw';
    tempOptions = 'size=16m,noexec,nodev,nosuid,rw';
    const acceptedAliases = await prepare();
    await acceptedAliases.start(token, new AbortController().signal);
    assert.equal(await acceptedAliases.cleanup(), true, 'Docker-equivalent aliases and reordered volume options must pass');
    operatorReset();
    agentBindMode = '';
    volumeOptions = 'nosuid,nodev,noexec,size=1048576';
    scratchOptions = 'rw,nosuid,nodev,noexec,uid=10001,gid=10001,mode=0700,size=256m';
    tempOptions = 'rw,nosuid,nodev,noexec,size=16m';
    helperCaps = ['cap_chown'];
    helperCapDrop = ['all'];
    helperSecurityOpt = ['no-new-privileges=true'];
    const acceptedNormalizedCase = await prepare();
    await acceptedNormalizedCase.start(token, new AbortController().signal);
    assert.equal(await acceptedNormalizedCase.cleanup(), true, 'normalized capability case and equals NNP must pass');
    operatorReset();
    agentTmpfsHostMounts = [
      { Type: 'tmpfs', Target: '/scratch', ReadOnly: false, TmpfsOptions: { SizeBytes: 256 * 1024 * 1024,
        Mode: 0o700, Options: [['nosuid'], ['nodev'], ['noexec'], ['uid', '10001'], ['gid', '10001']] } },
      { Type: 'tmpfs', Target: '/tmp', ReadOnly: false, TmpfsOptions: { SizeBytes: 16 * 1024 * 1024,
        Options: [['nosuid'], ['nodev'], ['noexec']] } },
    ];
    const acceptedHostMountTmpfs = await prepare();
    await acceptedHostMountTmpfs.start(token, new AbortController().signal);
    assert.equal(await acceptedHostMountTmpfs.cleanup(), true, 'HostConfig.Mounts tmpfs representation must pass exactly');
    operatorReset();
    agentTmpfsHostMounts = undefined;
    volumeOptions = 'nosuid,nodev,noexec,size=1048576';
    helperCaps = ['CAP_CHOWN'];
    helperCapDrop = ['ALL'];
    helperSecurityOpt = ['no-new-privileges:true'];

    volumeOptions = 'nodev,noexec,size=1048576';
    const wrongTmpfs = await prepare();
    await assert.rejects(wrongTmpfs.start(token, new AbortController().signal), /credential_volume_unverified/);
    assert.equal(await wrongTmpfs.cleanup(), false);
    operatorReset();
    volumeOptions = 'nosuid,nodev,noexec,size=1048576';

    agentTmpfsMissingScratch = true;
    const missingAgentTmpfs = await prepare();
    await assert.rejects(missingAgentTmpfs.start(token, new AbortController().signal),
      /unverified_container_identity:inspect_mismatch:.*Tmpfs\.observed.*HostConfig\.Tmpfs/);
    assert.equal(await missingAgentTmpfs.cleanup(), false);
    operatorReset();
    agentTmpfsMissingScratch = false;

    scratchOptions = 'rw,nosuid,nodev,uid=10001,gid=10001,mode=0700,size=256m';
    const missingAgentTmpfsOption = await prepare();
    await assert.rejects(missingAgentTmpfsOption.start(token, new AbortController().signal),
      /unverified_container_identity:inspect_mismatch:.*HostConfig\.Tmpfs/);
    assert.equal(await missingAgentTmpfsOption.cleanup(), false);
    operatorReset();
    scratchOptions = 'rw,nosuid,nodev,noexec,uid=10001,gid=10001,mode=0700,size=256m';

    agentTmpfsScratchDestination = '/wrong-scratch';
    const wrongAgentTmpfsDestination = await prepare();
    await assert.rejects(wrongAgentTmpfsDestination.start(token, new AbortController().signal),
      /unverified_container_identity:inspect_mismatch:.*Tmpfs\.observed.*map=\[other,\/tmp\]/);
    assert.equal(await wrongAgentTmpfsDestination.cleanup(), false);
    operatorReset();
    agentTmpfsScratchDestination = '/scratch';

    agentTmpfsExtra = true;
    const extraAgentTmpfs = await prepare();
    await assert.rejects(extraAgentTmpfs.start(token, new AbortController().signal),
      /unverified_container_identity:inspect_mismatch:.*HostConfig\.Tmpfs/);
    assert.equal(await extraAgentTmpfs.cleanup(), false);
    operatorReset();
    agentTmpfsExtra = false;

    for (const [label, capabilities] of [
      ['extra', ['CAP_CHOWN', 'CAP_DAC_OVERRIDE']], ['missing-chown', ['CAP_DAC_OVERRIDE']], ['empty', []], ['null', null],
    ] as const) {
      helperCaps = capabilities === null ? null : [...capabilities];
      const mutant = await prepare();
      await assert.rejects(mutant.start(token, new AbortController().signal), (error: unknown) => {
        assert.ok(error instanceof LauncherError);
        assert.match(error.message, /credential_helper_unverified:inspect_mismatch:.*HostConfig\.CapAdd/);
        assert.equal(error.message.includes(credentialCanary), false, `${label} diagnostic leaked credential`);
        assert.equal(error.message.includes(root), false, `${label} diagnostic leaked path`);
        return true;
      });
      assert.equal(await mutant.cleanup(), false, `${label} cap mutant must quarantine`);
      operatorReset();
    }
    helperCaps = ['CAP_CHOWN'];

    helperCapDrop = ['ALL', 'CAP_NET_RAW'];
    const extraCapDrop = await prepare();
    await assert.rejects(extraCapDrop.start(token, new AbortController().signal),
      /credential_helper_unverified:inspect_mismatch:.*HostConfig\.CapDrop/);
    assert.equal(await extraCapDrop.cleanup(), false);
    operatorReset();
    helperCapDrop = ['ALL'];

    helperSecurityOpt = [];
    const missingNnp = await prepare();
    await assert.rejects(missingNnp.start(token, new AbortController().signal), /credential_helper_unverified/);
    assert.equal(await missingNnp.cleanup(), false);
    operatorReset();
    helperSecurityOpt = ['no-new-privileges:true'];

    helperSecurityOpt = ['no-new-privileges:true', 'seccomp=unconfined'];
    const extraSecurityOpt = await prepare();
    await assert.rejects(extraSecurityOpt.start(token, new AbortController().signal),
      /credential_helper_unverified:inspect_mismatch:.*HostConfig\.SecurityOpt/);
    assert.equal(await extraSecurityOpt.cleanup(), false);
    operatorReset();
    helperSecurityOpt = ['no-new-privileges:true'];

    helperMountRw = false;
    const helperReadonly = await prepare();
    await assert.rejects(helperReadonly.start(token, new AbortController().signal),
      /credential_helper_unverified:inspect_mismatch:.*Mounts\[volume\]\.RW/);
    assert.equal(await helperReadonly.cleanup(), false);
    operatorReset();
    helperMountRw = true;

    helperUser = '0';
    const wrongHelperUser = await prepare();
    await assert.rejects(wrongHelperUser.start(token, new AbortController().signal),
      /credential_helper_unverified:inspect_mismatch:.*Config\.User/);
    assert.equal(await wrongHelperUser.cleanup(), false);
    operatorReset();
    helperUser = '0:0';

    agentBindRw = true;
    const writableRepo = await prepare();
    await assert.rejects(writableRepo.start(token, new AbortController().signal), (error: unknown) => {
      assert.ok(error instanceof LauncherError);
      assert.match(error.message, /unverified_container_identity:inspect_mismatch:.*Mounts\.observed.*bind:\/repo:rw.*Mounts\[bind\]\.RW/);
      assert.equal(error.message.includes(root), false, 'redacted mount diagnostic leaked host source path');
      return true;
    });
    assert.equal(await writableRepo.cleanup(), false);
    operatorReset();
    agentBindRw = false;

    agentCredentialRw = true;
    const writableMount = await prepare();
    await assert.rejects(writableMount.start(token, new AbortController().signal), /unverified_container_identity/);
    assert.equal(await writableMount.cleanup(), false);
    operatorReset();
    agentCredentialRw = false;

    agentExtraMount = true;
    const crossSlotMount = await prepare();
    await assert.rejects(crossSlotMount.start(token, new AbortController().signal), (error: unknown) => {
      assert.ok(error instanceof LauncherError);
      assert.match(error.message, /unverified_container_identity:inspect_mismatch:.*Mounts\.observed.*bind:other:rw/);
      assert.equal(error.message.includes('/var/run/docker.sock'), false, 'redacted mount diagnostic leaked unexpected path');
      return true;
    });
    assert.equal(await crossSlotMount.cleanup(), false);
    operatorReset();
    agentExtraMount = false;
  });

  await t.test('unacknowledged volume can appear after cleanup and recovery', async () => {
    const owner = launcher();
    const prepared = await owner.prepare(turn, 'investigator', join(root, 'tree'), 'sample');
    volumeCreateLostAck = true;
    try { await assert.rejects(prepared.start(token, t.signal), /docker_unavailable|credential_volume_create_failed/); }
    finally { volumeCreateLostAck = false; }
    volumeExists = false;
    assert.equal(await prepared.cleanup(), false, 'pending create must retain the slot');
    assert.equal(owner.inventory.read(nonce)?.phase, 'quarantined');
    assert.equal(owner.inventory.read(nonce)?.verifiedRemoval.volume, false);
    assert.equal((await owner.reconcile())[0]?.released, false);
    volumeExists = true;
    assert.equal((await owner.reconcile())[0]?.released, true);
    assert.equal(volumeExists, false);
  });

  await t.test('unverified agent survives cleanup after inspect throws or mismatches', async t => {
    for (const fault of ['throw', 'wrong'] as const) await t.test(fault, async () => {
      calls.length = 0;
      mode = fault === 'wrong' ? 'wrong' : 'valid';
      inspectAgentThrows = fault === 'throw';
      try {
        const prepared = await prepare();
        await assert.rejects(prepared.start(token, t.signal), /agent_inspect_failed|unverified_container_identity/);
        const clean = await prepared.cleanup();
        assert.equal(calls.some(args => args[1] === 'rm' && args[3] === containerId), false, 'removed unverified agent');
        assert.equal(clean, false);
      } finally {
        inspectAgentThrows = false;
        mode = 'valid';
        listedContainer = '';
        volumeExists = holderCreated = agentCreated = false;
      }
    });
  });

  await t.test('GAP 184: prepare rejects a multi-row image inspect before any probe or create', async () => {
    calls.length = 0;
    duplicateImageRows = true;
    try {
      const error = await prepare().then(async prepared => {
        await prepared.cleanup();
        return null;
      }, (error: unknown) => error);
      assert.ok(calls.some(args => args[0] === 'image' && args[1] === 'inspect'));
      assert.ok(!calls.some(args => ['exec', 'run', 'create'].includes(args[0]!)));
      assert.match(String(error), /image_state_unverified/);
    } finally { duplicateImageRows = false; }
  });

  for (const stage of ['holder', 'helper', 'agent'] as const) {
    await t.test(`GAP 188: malformed ${stage} create ID stops before identity use`, async () => {
      calls.length = 0;
      const owner = launcher();
      const prepared = await owner.prepare(turn, 'investigator', join(root, 'tree'), 'sample');
      malformedCreate = stage;
      try {
        await assert.rejects(prepared.start(token, t.signal), error =>
          error instanceof ZodError && error.issues.some(issue => issue.path.length === 0 && issue.code === 'invalid_format'));
        assert.equal(calls.some(args => args[0] === 'run' && args.includes('credential-hold')), true);
        assert.equal(calls.some(args => args[0] === 'create' && args.includes('credential-write')), stage !== 'holder');
        assert.equal(calls.some(args => args[0] === 'start' && args.at(-1) === helperId), stage === 'agent');
        assert.equal(calls.some(args => args[0] === 'create' && !args.includes('credential-write')), stage === 'agent');
        assert.equal(calls.some(args => args[0] === 'start' && args.at(-1) === containerId), false);
        assert.equal(calls.some(args => args.includes(malformedId)), false);
        assert.equal(owner.inventory.read(nonce)?.[`${stage}Id`], null);
      } finally {
        try { await prepared.cleanup(); } finally {
          malformedCreate = undefined;
          listedContainer = '';
          volumeExists = holderCreated = agentCreated = helperCreated = false;
        }
      }
    });
  }

  await t.test('malformed tmpfs assignment fails the stopped agent inspection', async () => {
    agentTmpfsHostMounts = [
      { Type: 'tmpfs', Target: '/scratch', ReadOnly: false, TmpfsOptions: { SizeBytes: 268435456, Mode: 0o700,
        Options: [['nosuid'], ['nodev'], ['noexec'], ['uid', '10001=other'], ['gid', '10001']] } },
      { Type: 'tmpfs', Target: '/tmp', ReadOnly: false, TmpfsOptions: { SizeBytes: 16777216,
        Options: [['nosuid'], ['nodev'], ['noexec']] } },
    ];
    try {
      const prepared = await prepare();
      await assert.rejects(prepared.start(token, t.signal), /unverified_container_identity/);
      assert.equal(await prepared.cleanup(), false);
    } finally {
      agentTmpfsHostMounts = undefined;
      listedContainer = '';
      volumeExists = holderCreated = agentCreated = false;
    }
  });

  await t.test('recovery skips a live credential delivery before cleanup', async () => {
    const owner = launcher();
    const prepared = await owner.prepare(turn, 'investigator', join(root, 'tree'), 'sample');
    await prepared.start(token, t.signal);
    assert.deepEqual(await owner.reconcile(), [], 'receipt belongs to an active launch');
    assert.equal(holderCreated && volumeExists, true);
    assert.equal(await prepared.cleanup(), true);
  });

  await t.test('a revoked lease prevents helper credential stdin', async () => {
    const prepared = await prepare();
    calls.length = 0;
    const checkLease = () => {
      if (helperCreated) throw new Error('stale_lease_or_execution');
      return Promise.resolve();
    };
    try {
      await assert.rejects(prepared.start({ ...token, checkLease }, t.signal), /stale_lease_or_execution/);
      assert.equal(calls.some(args => args[0] === 'start' && args.at(-1) === helperId), false);
      assert.equal(await prepared.cleanup(), true);
    } finally {
      listedContainer = '';
      volumeExists = holderCreated = helperCreated = agentCreated = false;
    }
  });

  await t.test('volume timeout and malformed output remain unknown without volume-list fallback', async () => {
    for (const fault of ['timeout', 'malformed'] as const) {
      calls.length = 0;
      volumeInspectFault = fault;
      const prepared = await prepare();
      await assert.rejects(prepared.start(token, t.signal), /credential_volume_state_unknown/);
      assert.equal(calls.some(args => args[0] === 'volume' && args[1] === 'ls'), false);
      assert.equal(await prepared.cleanup(), true);
      volumeInspectFault = undefined;
    }
  });

  await t.test('volume absence requires the exact Docker error name and an independent empty list', async () => {
    for (const style of ['legacy', 'daemon-get'] as const) {
      calls.length = 0;
      volumeMissingStyle = style;
      const prepared = await prepare();
      await prepared.start(token, t.signal);
      assert.ok(calls.some(args => args[0] === 'volume' && args[1] === 'ls'
        && args.includes(`name=^v2-login-${nonce}$`)), `${style} absence was not confirmed by exact volume list`);
      assert.equal(await prepared.cleanup(), true);
    }

    calls.length = 0;
    volumeMissingStyle = 'wrong-name';
    const wrongName = await prepare();
    await assert.rejects(wrongName.start(token, t.signal), /credential_volume_state_unknown/);
    assert.equal(calls.some(args => args[0] === 'volume' && args[1] === 'ls'), false,
      'a mismatched error name must not reach the absence confirmation');
    volumeMissingStyle = 'daemon-get';
    assert.equal(await wrongName.cleanup(), true);

    calls.length = 0;
    volumeListOverride = `v2-login-${nonce}`;
    const conflictingList = await prepare();
    await assert.rejects(conflictingList.start(token, t.signal), /credential_volume_state_unknown/);
    assert.equal(calls.some(args => args[0] === 'volume' && args[1] === 'ls'), true);
    volumeListOverride = undefined;
    assert.equal(await conflictingList.cleanup(), true);
  });

  await t.test('source replacement after prepare streams the pinned FD, not credential B', async () => {
    const auth = join(root, '.codex/auth.json');
    const original = join(root, '.codex/auth.original');
    const prepared = await prepare();
    await rename(auth, original);
    await writeFile(auth, 'replacement-credential-b', { mode: 0o600 });
    try {
      await prepared.start(token, t.signal);
      assert.ok(sha256(helperInput) === sha256(credentialCanary), 'source replacement changed pinned credential bytes');
      assert.ok(sha256(helperInput) !== sha256('replacement-credential-b'), 'credential B was delivered to credential A turn');
      assert.equal(await prepared.cleanup(), true);
    } finally {
      await rm(auth, { force: true });
      await rename(original, auth);
    }
  });

  await t.test('duplicate volume and lost acknowledgements never become false absence', async () => {
    volumeName = `v2-login-${nonce}`;
    volumeExists = true;
    const duplicate = await prepare();
    await assert.rejects(duplicate.start(token, t.signal), /credential_volume_exists/);
    assert.equal(await duplicate.cleanup(), true, 'an undispatched collision must not quarantine the provider slot');
    assert.equal(volumeExists, true, 'pre-existing volume must not be removed');
    volumeExists = false;

    volumeCreateLostAck = true;
    const lostVolume = await prepare();
    await assert.rejects(lostVolume.start(token, t.signal), /credential_volume_create_failed|docker_unavailable/);
    volumeCreateLostAck = false;
    assert.equal(await lostVolume.cleanup(), true, 'known labeled volume must be reconciled after lost create acknowledgement');

    helperStartLostAck = true;
    const lostHelper = await prepare();
    await assert.rejects(lostHelper.start(token, t.signal), /credential_helper_failed/);
    helperStartLostAck = false;
    assert.equal(await lostHelper.cleanup(), true, 'known helper, holder and volume must be reclaimed after lost start acknowledgement');
  });

  await t.test('no-new-privileges=false is rejected before credential stdin', async () => {
    helperSecurityOpt = ['no-new-privileges:false'];
    calls.length = 0;
    const original = docker;
    const falseNnp: DockerClient = async (args, options) => {
      const result = await original(args, options);
      if (args[0] === 'container' && args[1] === 'inspect' && result.code === 0 && args[2] === helperId) {
        const parsed = JSON.parse(result.output) as Array<{ HostConfig: { SecurityOpt: string[] } }>;
        parsed[0]!.HostConfig.SecurityOpt = ['no-new-privileges:false'];
        return { ...result, output: JSON.stringify(parsed) };
      }
      return result;
    };
    const candidate = new DockerLauncher(falseNnp, { image, egressImage: image, operatorHome: root,
      credentialBindings: { [turn.tenant]: { codex: { operatorHome: root } } },
    daemonId: 'fixture-daemon', egressPrefix: 'fixture-egress', credentialState: join(root, `credential-state-${launcherIndex++}`) });
    const prepared = await candidate.prepare(turn, 'investigator', join(root, 'tree'), 'sample');
    await assert.rejects(prepared.start(token, t.signal), /credential_helper_unverified/);
    assert.ok(sha256(helperInput) === sha256(credentialCanary), 'helper stdin must remain unchanged before rejected start');
    helperSecurityOpt = ['no-new-privileges:true'];
    volumeExists = false;
    holderCreated = false;
    helperCreated = false;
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
    ['lost', 'cli_error', null, true], ['wrong', 'identity_unverified', 0, false], ['wrong_model', 'identity_unverified', 0, false],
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
    if (!cleaned) {
      // Simulate operator repair between independent fault cases.
      listedContainer = '';
      agentCreated = volumeExists = holderCreated = false;
    }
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
    const runs = calls.filter(args => args[0] === 'create' && !args.includes('credential-write'));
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
    assert.equal(calls.filter(args => args[0] === 'create' && !args.includes('credential-write')).length, 2);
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
      assert.equal(calls.filter(args => args[0] === 'create' && !args.includes('credential-write')).length, 1);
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
    } }, invocation: { invocationId: 'fixture' }, attempt: { deliveryAttemptId: token.attemptId } } as TurnRequest;
    const notices: string[] = [];
    const store = {
      load: () => Promise.resolve({ kind: 'ready' as const, turn: request, ownerTask: { objective: 'Read snapshot' }, prePlan: true, skillDigests: [] }),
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
      for (const binding of ['probe', 'explicit', 'legacy'] as const) {
        const auth = binding === 'probe' ? launcher() : new DockerLauncher(docker, {
          image, egressImage: image, operatorHome: root, daemonId: 'fixture-daemon', egressPrefix: 'fixture-egress',
          credentialState: join(root, binding), ...(binding === 'explicit' && { credentialBindings: {} }),
        });
        if (binding === 'legacy') await writeFile(join(root, binding, 'codex.tenant.json'),
          JSON.stringify({ version: 1, provider: 'codex', tenant: canonicalDigest(productB) }));
        notices.length = calls.length = 0;
        permitReleased = false;
        const reasoning = await createReasoningActivity({
          effectPolicy: { grant: fail, gate: { authorizeIn: fail, checkIn: fail, withAuthorizedIn: fail, requireAuthorizedOperation: fail } },
          brain: NO_BRAIN,
          store: store as unknown as ReasoningStore, slots, launcher: auth, root: snapshots, window: 'fixture',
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
        assert.equal(runs.length, binding === 'probe' ? 10 : 0);
        assert.ok(runs.every(args => args.includes('--entrypoint')));
      }
    } finally {
      slots.close();
    }
  });
});

void test('released credential receipt never reopens an already quarantined provider slot', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'v2-released-quarantine-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  const slots = new ProviderSlots(join(root, 'slots.sqlite'));
  t.after(() => slots.close());
  for (const race of [false, true]) {
    const turn = slots.claim('codex', canonicalDigest(gogo), 'request', randomUUID());
    assert.ok(turn);
    const originalRead = slots.read.bind(slots);
    if (race) t.mock.method(slots, 'read', (provider: Parameters<ProviderSlots['read']>[0]) => {
      const before = originalRead(provider);
      slots.quarantine(turn);
      return before;
    }, { times: 1 });
    else slots.quarantine(turn);
    const fail = () => assert.fail('recovery setup performed unrelated work');
    await createReasoningActivity({
      effectPolicy: { grant: fail, gate: { authorizeIn: fail, checkIn: fail, withAuthorizedIn: fail, requireAuthorizedOperation: fail } },
      brain: NO_BRAIN, store: {} as ReasoningStore, slots,
      launcher: { reconcile: () => Promise.resolve([{ provider: 'codex' as const, slotNonce: turn.nonce,
        tenant: turn.tenant, request: turn.request, released: true }]) } as DockerLauncher,
      root, window: 'fixture', broker: new ConnectionBroker({ connect: fail, end: fail }, { head: fail }),
      resolveEffect: fail, resolvePlanDigests: fail, recipient: fail,
      requirements: () => Promise.resolve({ acceptance: [], contracts: [] }),
      v1Permit: () => Promise.resolve(fail), notify: fail,
    });
    assert.equal(originalRead('codex')?.state, 'quarantined');
    slots.release(turn);
  }
});

void test('startup reconciliation runs once per shared launcher and cannot release a live slot', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'v2-reconcile-once-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  const slots = new ProviderSlots(join(root, 'slots.sqlite'));
  t.after(() => slots.close());
  let reconcileCalls = 0;
  let recoveries: Awaited<ReturnType<DockerLauncher['reconcile']>> = [];
  const launcher = { reconcile: () => {
    reconcileCalls++;
    return Promise.resolve(recoveries);
  } } as DockerLauncher;
  const fail = () => assert.fail('activity construction performed unrelated work');
  const config = {
    effectPolicy: { grant: fail, gate: { authorizeIn: fail, checkIn: fail, withAuthorizedIn: fail,
      requireAuthorizedOperation: fail } },
    brain: NO_BRAIN, store: {} as ReasoningStore, slots, launcher,
    root, window: 'fixture', broker: new ConnectionBroker({ connect: fail, end: fail }, { head: fail }),
    resolveEffect: fail, resolvePlanDigests: fail, recipient: fail,
    requirements: () => Promise.resolve({ acceptance: [], contracts: [] }),
    v1Permit: () => Promise.resolve(fail), notify: fail,
  } satisfies Parameters<typeof createReasoningActivity>[0];

  await createReasoningActivity(config);
  const active = slots.claim('codex', canonicalDigest(gogo), 'live-request', randomUUID());
  assert.ok(active);
  recoveries = [{ provider: active.provider, slotNonce: active.nonce,
    tenant: active.tenant, request: active.request, released: true }];
  await createReasoningActivity(config);

  assert.equal(reconcileCalls, 1, 'one launcher instance has one startup recovery boundary');
  assert.deepEqual(slots.read('codex'), { tenant: active.tenant, request: active.request,
    nonce: active.nonce, state: 'held' });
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
    credentialState: join(root, 'credential-state'), credentialBindings: { tenant: { codex: { operatorHome: root } } },
  });
  await assert.rejects(launcher.prepare({ provider: 'codex', tenant: 'tenant', request: 'run', nonce: randomUUID() },
    'investigator', root, 'sample'), (error: unknown) => {
    assert.ok(error instanceof LauncherError);
    assert.deepEqual(error.failure, { class: 'auth', exitCode: null, stderrTail: '' });
    assert.equal(error.message.includes(root), false);
    return true;
  });
});

void test('tenant binding rejects credential A/B misdelivery before opening an unauthorized source', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'v2-tenant-login-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  const a = join(root, 'a');
  const b = join(root, 'b');
  await mkdir(join(a, '.codex'), { recursive: true });
  await mkdir(join(b, '.codex'), { recursive: true });
  await writeFile(join(a, '.codex/auth.json'), 'credential-a-distinct', { mode: 0o600 });
  await writeFile(join(b, '.codex/auth.json'), 'credential-b-distinct', { mode: 0o644 });
  let dockerCalls = 0;
  const launcher = new DockerLauncher(() => { dockerCalls++; return Promise.reject(new Error('docker_called')); }, {
    image, egressImage: image, operatorHome: a, daemonId: 'daemon', egressPrefix: 'fixture',
    credentialState: join(root, 'state'), credentialBindings: {
      'tenant-a': { codex: { operatorHome: a } },
      'tenant-b': { codex: { operatorHome: b } },
    },
  });
  await assert.rejects(launcher.prepare({ provider: 'codex', tenant: 'tenant-b', request: 'b', nonce: randomUUID() },
    'investigator', root, 'sample'), /unsafe_provider_login/);
  await assert.rejects(launcher.prepare({ provider: 'codex', tenant: 'tenant-c', request: 'c', nonce: randomUUID() },
    'investigator', root, 'sample'), /credential_tenant_binding_required/);
  assert.equal(dockerCalls, 0, 'binding rejection must happen before Docker dispatch');
});

void test('a partially published legacy PID is an unknown live owner', async t => {
  const state = await realpath(await mkdtemp(join(tmpdir(), 'v2-partial-owner-')));
  t.after(() => rm(state, { recursive: true, force: true }));
  await writeFile(join(state, '.owner.lock'), '');
  assert.throws(() => new CredentialInventory(state), /credential_state_locked/);
});

void test('credential inventory fences live workers, stale writers and malformed files', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'v2-credential-inventory-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  const locked = join(root, 'locked');
  const child = spawn(process.execPath, ['--import', 'tsx', '--input-type=module', '-e',
    "import { CredentialInventory } from './src/launcher/credential-inventory.ts'; globalThis.inventory = new CredentialInventory(process.argv[1]); process.stdout.write('ready\\n'); setInterval(() => {}, 1000);",
    locked], { cwd: process.cwd(), stdio: ['ignore', 'pipe', 'inherit'] });
  const exit = once(child, 'exit');
  t.after(async () => { child.kill('SIGKILL'); await exit; });
  await once(child.stdout, 'data');
  const metadataPath = join(locked, '.owner.json');
  const metadata = await readFile(metadataPath);
  const started = performance.now();
  assert.throws(() => new CredentialInventory(locked), /credential_state_locked/);
  const elapsed = performance.now() - started;
  assert.ok(elapsed >= 240 && elapsed < 2000, `live owner contention took ${elapsed.toFixed(1)} ms`);
  assert.deepEqual(await readFile(metadataPath), metadata, 'contender must preserve live owner metadata');
  child.kill('SIGKILL');
  await exit;
  const owner = new CredentialInventory(locked);
  assert.throws(() => new CredentialInventory(locked), /credential_state_locked/, 'second owner in same process');
  assert.deepEqual(owner.records(), [], 'replacement owner remains live');
  const unsafe = join(root, 'unsafe');
  await mkdir(unsafe, { mode: 0o755 });
  assert.throws(() => new CredentialInventory(unsafe), /unsafe_credential_state_directory/);

  const state = join(root, 'state');
  await mkdir(state, { mode: 0o700 });
  const nonce = randomUUID();
  await writeFile(join(state, `${nonce}.json`), '{malformed', { mode: 0o600 });
  await writeFile(join(state, `.${nonce}.${randomUUID()}.tmp`), 'stale', { mode: 0o600 });
  // Re-opening performs startup cleanup; malformed records are quarantined instead of crashing records().
  const inventory = new CredentialInventory(state);
  assert.deepEqual(inventory.records(), []);
  const files = await readdir(state);
  assert.ok(files.includes(`${nonce}.json.quarantined`));
  assert.equal(files.some(name => name.endsWith('.tmp')), false);

  const record = inventory.write({ version: 1, revision: 0, slotNonce: randomUUID(), attemptId: 'attempt',
    leaseId: 'lease', leaseEpoch: 1, tenant: 'tenant', request: 'request', daemonId: 'daemon', provider: 'codex',
    source: 'provider_login', sourceBytes: 10, imageId: image, volumeName: `v2-login-${randomUUID()}`,
    holderName: `v2-login-holder-${randomUUID()}`, helperName: `v2-login-helper-${randomUUID()}`,
    holderId: null, helperId: null, agentId: null, agentCommand: ['codex'],
    dispatched: { volume: false, holder: false, helper: false, agent: false }, phase: 'intent',
    verifiedRemoval: { agent: false, helper: false, holder: false, volume: false }, updatedAt: new Date().toISOString() }, true);
  inventory.write({ ...record, revision: 1, phase: 'volume_create_dispatched', updatedAt: new Date().toISOString() });
  assert.throws(() => inventory.write({ ...record, revision: 1, phase: 'quarantined', updatedAt: new Date().toISOString() }),
    /credential_inventory_fence_lost/);
  for (const change of [{ leaseId: 'another' }, { leaseEpoch: 2 }]) {
    assert.throws(() => inventory.write({ ...record, revision: 2, ...change }), /credential_inventory_fence_lost/);
  }
});

void test('DockerLauncher.reconcile releases only after canonical same-daemon absence proofs', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'v2-reconcile-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  for (const [index, missingOutput] of ['', '[]'].entries()) {
    const nonce = randomUUID();
    const docker: DockerClient = args => {
      if (args[0] === 'info') return Promise.resolve({ code: 0, output: 'daemon', interrupted: false });
      if (args[0] === 'container' && args[1] === 'ls') return Promise.resolve({ code: 0, output: '', interrupted: false });
      if (args[0] === 'container' && args[1] === 'inspect') {
        const reference = args[2]!;
        const stderr = reference === containerId ? `Error response from daemon: No such container: ${reference}`
          : `Error response from daemon: get ${reference}: no such container`;
        return Promise.resolve({ code: 1, output: missingOutput, stderr, interrupted: false });
      }
      if (args[0] === 'volume' && args[1] === 'inspect') return Promise.resolve({ code: 1, output: missingOutput,
        stderr: `Error response from daemon: get ${args[2]}: no such volume`, interrupted: false });
      if (args[0] === 'volume' && args[1] === 'ls') return Promise.resolve({ code: 0, output: '', interrupted: false });
      return Promise.reject(new Error(`unexpected Docker call: ${args.slice(0, 2).join(' ')}`));
    };
    const launcher = new DockerLauncher(docker, { image, egressImage: image, operatorHome: root, daemonId: 'daemon',
      egressPrefix: 'fixture', credentialState: join(root, `state-${index}`) });
    launcher.inventory.write({ version: 1, revision: 0, slotNonce: nonce, attemptId: 'attempt', leaseId: 'lease',
      leaseEpoch: 1, tenant: 'tenant', request: 'request', daemonId: 'daemon', provider: 'codex', source: 'provider_login',
      sourceBytes: 10, imageId: image, volumeName: `v2-login-${nonce}`, holderName: `v2-login-holder-${nonce}`,
      helperName: `v2-login-helper-${nonce}`, holderId, helperId, agentId: containerId, agentCommand: ['codex'],
      dispatched: { volume: true, holder: true, helper: true, agent: true }, phase: 'agent_started',
      verifiedRemoval: { agent: false, helper: false, holder: false, volume: false }, updatedAt: new Date().toISOString() }, true);
    assert.deepEqual(await launcher.reconcile(), [
      { provider: 'codex', slotNonce: nonce, tenant: 'tenant', request: 'request', released: true },
    ], `missing inspect output ${JSON.stringify(missingOutput)}`);
    assert.equal(launcher.inventory.read(nonce)?.phase, 'released');
    assert.equal((await launcher.reconcile(() => false))[0]?.released, true);
    assert.deepEqual(await launcher.reconcile(() => true), []);
    assert.equal(launcher.inventory.read(nonce), null);
  }
});

void test('credential reconciliation releases durable no-dispatch proof but quarantines dispatched unknown state', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'v2-reconcile-dispatch-boundary-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  const record = (nonce: string, dispatched: boolean) => ({ version: 1 as const, revision: 0, slotNonce: nonce,
    attemptId: 'attempt', leaseId: 'lease', leaseEpoch: 1, tenant: 'tenant', request: 'request', daemonId: 'daemon',
    provider: 'codex' as const, source: 'provider_login' as const, sourceBytes: 10, imageId: image,
    volumeName: `v2-login-${nonce}`, holderName: `v2-login-holder-${nonce}`, helperName: `v2-login-helper-${nonce}`,
    holderId: dispatched ? holderId : null, helperId: dispatched ? helperId : null, agentId: dispatched ? containerId : null, agentCommand: ['codex'],
    dispatched: { volume: dispatched, holder: dispatched, helper: dispatched, agent: dispatched },
    phase: dispatched ? 'agent_started' as const : 'intent' as const,
    verifiedRemoval: { agent: false, helper: false, holder: false, volume: false }, updatedAt: new Date().toISOString() });

  let undispatchedDockerCalls = 0;
  const undispatchedNonce = randomUUID();
  const undispatched = new DockerLauncher(() => {
    undispatchedDockerCalls++;
    return Promise.reject(new Error('Docker must not be consulted for durable no-dispatch proof'));
  }, { image, egressImage: image, operatorHome: root, daemonId: 'daemon', egressPrefix: 'fixture',
    credentialState: join(root, 'undispatched') });
  undispatched.inventory.write(record(undispatchedNonce, false), true);
  assert.deepEqual(await undispatched.reconcile(), [
    { provider: 'codex', slotNonce: undispatchedNonce, tenant: 'tenant', request: 'request', released: true },
  ]);
  assert.equal(undispatchedDockerCalls, 0);
  assert.equal(undispatched.inventory.read(undispatchedNonce)?.phase, 'released');

  for (const evidence of [{ agentId: containerId }, { helperId }, { holderId }, { phase: 'agent_started' as const }]) {
    const nonce = randomUUID();
    const inconsistent = { ...record(nonce, false), ...evidence };
    await writeFile(join(root, 'undispatched', nonce + '.json'), JSON.stringify(inconsistent));
    assert.equal((await undispatched.reconcile()).find(outcome => outcome.slotNonce === nonce)?.released, false,
      'inconsistent durable proof must quarantine');
    assert.equal(undispatched.inventory.read(nonce)?.phase, 'quarantined');
    assert.equal(undispatchedDockerCalls, 0);
  }

  const legacyNonce = randomUUID();
  await writeFile(join(root, 'undispatched', legacyNonce + '.json'), JSON.stringify({
    ...record(legacyNonce, false), phase: 'released',
    dispatched: { volume: true, holder: false, helper: false, agent: false },
    verifiedRemoval: { volume: true, holder: true, helper: true, agent: true },
  }));
  assert.equal((await undispatched.reconcile()).find(outcome => outcome.slotNonce === legacyNonce)?.released, false,
    'legacy receipt may have been written during a late create');
  assert.equal(undispatched.inventory.read(legacyNonce)?.phase, 'quarantined');

  const dispatchedNonce = randomUUID();
  const unknown: DockerClient = args => {
    if (args[0] === 'info') return Promise.resolve({ code: 0, output: 'daemon', interrupted: false });
    if (args[0] === 'container' && args[1] === 'ls') {
      return Promise.resolve({ code: 1, output: '', stderr: 'fixture Docker unavailable', interrupted: false });
    }
    return Promise.reject(new Error(`unexpected Docker call: ${args.slice(0, 2).join(' ')}`));
  };
  const dispatched = new DockerLauncher(unknown, { image, egressImage: image, operatorHome: root, daemonId: 'daemon',
    egressPrefix: 'fixture', credentialState: join(root, 'dispatched') });
  dispatched.inventory.write(record(dispatchedNonce, true), true);
  assert.deepEqual(await dispatched.reconcile(), [
    { provider: 'codex', slotNonce: dispatchedNonce, tenant: 'tenant', request: 'request', released: false },
  ]);
  assert.equal(dispatched.inventory.read(dispatchedNonce)?.phase, 'quarantined');
});

void test('first requester cannot enroll itself into a fresh provider binding', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'v2-enroll-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  const launcher = new DockerLauncher(() => assert.fail('Docker before authorization'), {
    image, egressImage: image, operatorHome: root, daemonId: 'daemon', egressPrefix: 'fixture',
    credentialState: join(root, 'state'),
  });
  await assert.rejects(launcher.prepare({ provider: 'codex', tenant: 'first', request: 'run', nonce: randomUUID() },
    'investigator', root, 'sample'), PreStartLauncherError);
  assert.ok(!(await readdir(join(root, 'state'))).includes('codex.tenant.json'));
});

void test('two workers racing after owner death acquire exactly one credential state lock', { timeout: 180_000 }, async t => {
  const stress = process.env.V2_LAUNCHER_RACE_STRESS === '1';
  const rounds = stress ? 100 : 1;
  const load: Worker[] = [];
  t.after(() => Promise.all(load.map(worker => worker.terminate())));
  if (stress) {
    for (let cpu = 0; cpu < availableParallelism(); cpu++) {
      load.push(new Worker('for (;;) Math.random()', { eval: true }));
    }
    await Promise.all(load.map(worker => once(worker, 'online')));
  }
  const script = `
    import { CredentialInventory } from './src/launcher/credential-inventory.ts';
    process.on('message', () => {
      try {
        globalThis.inventory = new CredentialInventory(process.argv[1]);
        process.send('owned');
      } catch (error) { process.send(error.message); }
    });
    process.send('ready');
  `;
  const failures: Record<string, number> = {};
  for (let round = 0; round < rounds; round++) {
    const state = await realpath(await mkdtemp(join(tmpdir(), 'v2-owner-race-')));
    const worker = () => {
      const child = spawn(process.execPath, ['--import', 'tsx', '--input-type=module', '-e', script, state],
        { stdio: ['ignore', 'ignore', 'inherit', 'ipc'] });
      const exit = once(child, 'exit');
      const message = () => Promise.race([
        once(child, 'message', { signal: t.signal }),
        exit.then(([code, signal]) => { throw new Error(`race worker exited: ${code} ${signal}`); }),
      ]);
      return { child, exit, message, ready: message() };
    };
    const first = worker();
    const contenders = [worker(), worker()];
    const workers = [first, ...contenders];
    const acquire = async (candidate: typeof first) => {
      const reply = candidate.message();
      candidate.child.send('acquire');
      return (await reply)[0] as string;
    };
    try {
      assert.deepEqual((await Promise.all(workers.map(candidate => candidate.ready))).map(([message]: unknown[]) => message),
        ['ready', 'ready', 'ready']);
      assert.equal(await acquire(first), 'owned');
      first.child.kill('SIGKILL');
      assert.deepEqual(await first.exit, [null, 'SIGKILL']);
      const results = (await Promise.all(contenders.map(acquire))).sort();
      try {
        assert.deepEqual(results, ['credential_state_locked', 'owned']);
        assert.throws(() => new CredentialInventory(state), /^Error: credential_state_locked$/);
      } catch (error) {
        const failure = `${results.join(', ')}: ${error instanceof Error ? error.message : String(error)}`;
        failures[failure] = (failures[failure] ?? 0) + 1;
      }
    } finally {
      for (const { child } of workers) child.kill('SIGKILL');
      await Promise.all(workers.map(worker => worker.exit));
      await rm(state, { recursive: true, force: true });
    }
  }
  const failedRounds = Object.values(failures).reduce((total, count) => total + count, 0);
  const summary = `${failedRounds}/${rounds} failed rounds with ${load.length} CPU workers`;
  t.diagnostic(summary);
  assert.equal(failedRounds, 0, `${summary}\n${JSON.stringify(failures, null, 2)}`);
});
