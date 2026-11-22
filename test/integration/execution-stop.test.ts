// G5 / V2-017 slice 1 real suite. Runs only in the integration-g5-stop CI shard on Linux with a
// local Docker daemon: real launcher Docker client, real containers, real OS processes. Fault
// injection wraps the real client (as in launcher.test.ts); there is no fake daemon here.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { randomUUID } from 'node:crypto';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { mkdir, mkdtemp, readdir, realpath, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import type { ExecutionProvider, ProcessIdentity, StopResult } from '../../src/contracts/execution.ts';
import { submitExecution } from '../../src/execution/index.ts';
import { ExecutionInventory } from '../../src/execution/internal/inventory.ts';
import { hostProcessProbe } from '../../src/execution/internal/host-processes.ts';
import { ProcessLifecycle, redactOutput, SLOT_LABEL } from '../../src/execution/internal/process-lifecycle.ts';
import type { Limits, RunningProcess } from '../../src/execution/internal/process-lifecycle.ts';
import { dockerClient } from '../../src/launcher/docker.ts';
import type { DockerClient } from '../../src/launcher/docker.ts';
import { NODE_BASE } from '../../src/launcher/pins.ts';
import { ProviderSlots } from '../../src/launcher/slots.ts';
import { postgresPool, withConnection } from '../../src/persistence/postgres.ts';
import { PostgreSqlContainer } from '@testcontainers/postgresql';
import { reasoningFixture, seedReasoningScope } from './reasoning-fixture.ts';
import { genesis } from '../../src/persistence/journal.ts';
import { countRemoteCalls } from '../execution/remote-calls.ts';
import { bootstrap, fixtureBroker, CONTAINER_QUOTA, PGVECTOR_IMAGE } from './pg-fixture.ts';
import { executionRequest, fixtureAdmission, gogoTenant, operations, productBTenant } from '../execution/fixtures.ts';

const limits: Limits = { startMs: 20_000, graceMs: 1_500, verifyMs: 15_000, heartbeatMs: 250, runMs: 600_000 };
const workload = (mode: string, ...args: string[]) =>
  ['node', '--disable-warning=ExperimentalWarning', '--experimental-strip-types', '/opt/g5-fixture/g5-workload.ts', mode, ...args];
const supervisorExec = ['node', '--disable-warning=ExperimentalWarning', '--experimental-strip-types', '/opt/g5/supervisor.ts'];
const thirdTenant = canonicalDigest({ fixture: 'g5-third-contender' });

// Host-side oracle, independent of the mechanism: processes whose cgroup names the container.
// Linux only; a missing /proc fails the suite instead of skipping it.
function hostResidue(containerId: string): number {
  assert.ok(existsSync('/proc/self/cgroup'), 'host /proc is required for the descendant oracle');
  let count = 0;
  for (const entry of readdirSync('/proc')) {
    if (!/^[0-9]+$/.test(entry)) continue;
    try { if (readFileSync(`/proc/${entry}/cgroup`, 'utf8').includes(containerId)) count++; }
    catch (error) {
      if (!['ENOENT', 'ESRCH'].includes((error as NodeJS.ErrnoException).code ?? '') || existsSync(`/proc/${entry}`)) throw error;
    }
  }
  return count;
}

void test('G5 supervised stop', { timeout: 1_080_000 }, async t => {
  const started = Date.now();
  const phases: Record<string, number> = {};
  const mark = (name: string, since: number) => { phases[name] = Date.now() - since; };
  const docker = dockerClient(process.env.V2_DOCKER ?? '/usr/bin/docker', process.env.V2_DOCKER_HOST ?? 'unix:///var/run/docker.sock');
  const run = async (args: string[], timeout = 15_000) => {
    const result = await docker(args, { timeout });
    assert.equal(result.code, 0, `Docker command failed: ${args.slice(0, 3).join(' ')} ${result.stderr ?? ''}`);
    return result.output.trim();
  };
  const suffix = randomUUID().slice(0, 12);
  const tag = `v2-it-g5-stop:${suffix}`;
  const host = await realpath(await mkdtemp(join(tmpdir(), 'v2-g5-stop-')));
  const fixtureRoot = join(host, 'worktrees');
  const artifactRoot = join(host, 'artifacts');
  await mkdir(fixtureRoot);
  await mkdir(artifactRoot);
  const slotFile = join(host, 'slots.sqlite');
  const inventoryDir = join(host, 'inventory');
  const opened: ProviderSlots[] = [];
  const openSlots = () => { const slots = new ProviderSlots(slotFile); opened.push(slots); return slots; };
  const closeSlots = (slots: ProviderSlots) => {
    const index = opened.indexOf(slots);
    if (index >= 0) opened.splice(index, 1);
    slots.close();
  };
  t.after(async () => {
    for (const slots of opened) slots.close();
    const left = await docker(['container', 'ls', '-aq', '--no-trunc', '--filter', `ancestor=${tag}`], { timeout: 15_000 });
    for (const id of left.output.split('\n').filter(Boolean)) await docker(['container', 'rm', '--force', id], { timeout: 15_000 });
    await docker(['image', 'rm', '--force', tag], { timeout: 30_000 });
    await rm(host, { recursive: true, force: true });
  });

  const setup = Date.now();
  await run(['build', '-f', 'deploy/reasoning/Dockerfile', '--build-arg', `NODE_BASE=${NODE_BASE}`, '--target', 'g5-stop', '-t', tag, '.'], 240_000);
  const image = await run(['image', 'inspect', '--format', '{{.Id}}', tag]);
  const daemonId = await run(['info', '--format', '{{.ID}}']);
  const bootId = readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim();
  const config = { image, hostId: `ci-${suffix}`, bootId, daemonId, limits };
  const inventory = new ExecutionInventory(inventoryDir);
  const lifecycle = (client: DockerClient = docker, slots = openSlots(), overrides: Partial<typeof config> = {}) =>
    new ProcessLifecycle(client, slots, inventory, { ...config, ...overrides });
  const labelled = async () => (await run(['container', 'ls', '-aq', '--no-trunc', '--filter', `label=${SLOT_LABEL}`])).split('\n').filter(Boolean);
  const awaitReady = async (subject: ProcessLifecycle, process: RunningProcess) => {
    const deadline = Date.now() + 20_000;
    while (!(await subject.state(process.identity.containerId))?.workloadReady) {
      assert.ok(Date.now() < deadline, 'workload never reported readiness');
      await delay(50);
    }
  };
  const startRunning = async (subject: ProcessLifecycle, mode: string, overrides: Parameters<typeof executionRequest>[0] = {},
    tenant = gogoTenant) => {
    const outcome = await subject.start(fixtureAdmission(executionRequest({ attemptId: `attempt-${randomUUID()}`, ...overrides })),
      { tenant, argv: workload(mode) });
    assert.equal(outcome.kind, 'running', JSON.stringify(outcome));
    if (outcome.kind !== 'running') throw new Error('unreachable');
    await awaitReady(subject, outcome.process);
    return outcome.process;
  };
  // expect.killed: whether the containment kill was needed; expect.requested: the first signal.
  const assertVerified = async (result: StopResult, identity: ProcessIdentity,
    expect: { requested: readonly string[]; killed: boolean }) => {
    assert.equal(result.outcome, 'verified_stopped', JSON.stringify(result));
    if (result.outcome !== 'verified_stopped') return;
    assert.ok(expect.requested.includes(result.requestedSignal), `requested ${result.requestedSignal} not in ${expect.requested.join(',')}`);
    assert.equal(result.killed, expect.killed, JSON.stringify(result));
    assert.equal(result.observation.hostProcesses, 0, 'mechanism host inventory empty before release');
    assert.equal(hostResidue(identity.containerId), 0, 'descendants alive after verified stop');
    assert.equal(await run(['container', 'ls', '-aq', '--no-trunc', '--filter', `id=${identity.containerId}`]), '');
    assert.equal(inventory.read(identity.slotNonce)?.phase, 'released');
  };
  mark('setup', setup);

  await t.test('VerifiedStopUnder20ContendedRuns', async () => {
    const since = Date.now();
    const contenders = [gogoTenant, productBTenant, thirdTenant].map((tenant, index) => ({ tenant, index, subject: lifecycle() }));
    const modes = ['graceful', 'ignore-term', 'escape', 'escape-ignore'] as const;
    // 'none': the signal exec lost its result because the run ended the container under it; the
    // stop is still proven by exit and removal readback, and KILL never happened.
    const killed = { 'graceful': false, 'ignore-term': true, 'escape': false, 'escape-ignore': true } as const;
    const results: StopResult[] = [];
    for (let iteration = 0; iteration < 20; iteration++) {
      const mode = modes[iteration % modes.length] ?? 'graceful';
      const outcomes = await Promise.all(contenders.map(({ tenant, index, subject }) => subject.start(
        fixtureAdmission(executionRequest({ invocationId: `contender-${index}`, attemptId: `attempt-${iteration}-${index}` })),
        { tenant, argv: workload(mode) }).then(outcome => ({ outcome, subject }))));
      const winners = outcomes.filter(({ outcome }) => outcome.kind === 'running');
      assert.equal(winners.length, 1, `iteration ${iteration}: exactly one contender holds the provider slot`);
      assert.equal(outcomes.filter(({ outcome }) => outcome.kind === 'busy').length, 2);
      const [winner] = winners;
      if (!winner || winner.outcome.kind !== 'running') throw new Error('unreachable');
      const { process } = winner.outcome;
      assert.equal((await labelled()).length, 1, 'at most one real container per provider');
      await awaitReady(winner.subject, process);
      assert.ok(hostResidue(process.identity.containerId) > 0, 'oracle sees the running workload');
      assert.ok((hostProcessProbe(process.identity.containerId, inventory.read(process.identity.slotNonce)?.procView, bootId) ?? 0) > 0, 'positive control: the mechanism probe sees it too');
      const first = iteration % 5 === 0 ? 'INT' : 'TERM';
      const result = await winner.subject.stop(process, first);
      await assertVerified(result, process.identity, { requested: [first], killed: killed[mode] });
      results.push(result);
    }
    const queue = openSlots();
    for (const [index, tenant] of [gogoTenant, productBTenant, thirdTenant].entries()) queue.withdrawQueued('codex', tenant, `contender-${index}`);
    assert.equal(results.length, 20);
    assert.ok(results.every(result => result.outcome === 'verified_stopped'));
    mark('contended20', since);
  });

  await t.test('NegativeControlTermOnlyAndClientExitAreNotStopProof', async () => {
    const since = Date.now();
    const subject = lifecycle();
    const process = await startRunning(subject, 'escape-ignore');
    const { containerId, pgid, processStart } = process.identity;
    // TERM to the matched group alone: the TERM-ignoring leader and the escaped descendant survive.
    assert.equal(await run(['exec', containerId, ...supervisorExec, 'signal', 'TERM', String(pgid), processStart]), '');
    await delay(limits.graceMs * 2);
    assert.equal(await run(['inspect', '--format', '{{.State.Running}}', containerId]), 'true');
    assert.ok(hostResidue(containerId) >= 3, 'oracle detects survivors after a TERM-only stop');
    // A Docker client that exits (here: killed by its timeout) proves nothing about the container.
    const client = await docker(['attach', '--no-stdin', containerId], { timeout: 500 });
    assert.equal(client.interrupted, true);
    assert.equal(await run(['inspect', '--format', '{{.State.Running}}', containerId]), 'true');
    assert.ok(hostResidue(containerId) >= 3);
    await assertVerified(await subject.stop(process), process.identity, { requested: ['TERM'], killed: true });
    mark('negativeControl', since);
  });

  await t.test('ForeignIdentityOrReusedPidIsNeverSignalled', async () => {
    const since = Date.now();
    const codexSlots = openSlots();
    const codex = lifecycle(docker, codexSlots);
    const claude = lifecycle();
    const a = await startRunning(codex, 'graceful');
    const b = await startRunning(claude, 'graceful', { provider: 'claude', invocationId: 'invocation-b' }, productBTenant);
    const notSignalled = async (process: RunningProcess) => {
      assert.equal(await run(['inspect', '--format', '{{.State.Running}}', process.identity.containerId]), 'true');
      const marker = await docker(['exec', process.identity.containerId, 'test', '-e', '/run/g5/workload-signal'], { timeout: 15_000 });
      assert.equal(marker.code, 1, 'workload must not have received a signal');
    };
    // Same PID, different start time: what a reused PID looks like. The in-container signaller
    // refuses it (exit 3) without signalling, and the mechanism refuses it before any exec.
    const wrongStart = String(BigInt(a.identity.processStart) + 1n);
    const refused = await docker(['exec', a.identity.containerId, ...supervisorExec, 'signal', 'TERM', String(a.identity.pgid), wrongStart],
      { timeout: 15_000 });
    assert.equal(refused.code, 3, 'signaller refuses a reused PID');
    await notSignalled(a);
    const reused = await codex.stopIdentity({ ...a.identity, processStart: wrongStart });
    assert.ok(reused.outcome === 'stop_unconfirmed' && reused.reason === 'identity_mismatch', JSON.stringify(reused));
    await notSignalled(a);
    assert.equal(codexSlots.read('codex')?.state, 'quarantined');
    assert.equal(codexSlots.claim('codex', thirdTenant, 'replacement', randomUUID()), null, 'no replacement while uncertain');
    codexSlots.withdrawQueued('codex', thirdTenant, 'replacement');
    // A recorded identity that points at another attempt's container.
    const foreign = await codex.stopIdentity({ ...a.identity, containerId: b.identity.containerId });
    assert.ok(foreign.outcome === 'stop_unconfirmed' && foreign.reason === 'identity_mismatch', JSON.stringify(foreign));
    await notSignalled(b);
    await notSignalled(a);
    // Exact identity: verified stop, then release of the quarantined slot.
    await assertVerified(await codex.stop(a), a.identity, { requested: ['TERM'], killed: false });
    await assertVerified(await claude.stop(b), b.identity, { requested: ['TERM'], killed: false });
    assert.equal(codexSlots.read('codex'), null);
    mark('foreignIdentity', since);
  });

  await t.test('LostAckDaemonLossAndWorkerRestart', async () => {
    const since = Date.now();
    const lostRemoval: DockerClient = (argv, options) => argv[0] === 'container' && argv[1] === 'rm'
      ? Promise.resolve({ code: null, output: '', interrupted: true }) : docker(argv, options);
    const firstSlots = openSlots();
    const first = lifecycle(lostRemoval, firstSlots);
    const process = await startRunning(first, 'graceful');
    const lost = await first.stop(process);
    assert.ok(lost.outcome === 'stop_unconfirmed' && lost.reason === 'removal_unconfirmed', JSON.stringify(lost));
    assert.equal(firstSlots.claim('codex', thirdTenant, 'replacement', randomUUID()), null);
    firstSlots.withdrawQueued('codex', thirdTenant, 'replacement');
    closeSlots(firstSlots);
    // A different daemon identity after restart never reconciles the record.
    const signalHistory = inventory.read(process.identity.slotNonce)?.exitObserved?.signals;
    assert.ok(signalHistory && signalHistory.requestedSignal === 'TERM');
    const otherDaemon = lifecycle(docker, openSlots(), { daemonId: 'unrelated-daemon' });
    assert.ok((await otherDaemon.reconcile()).some(entry => entry.slotNonce === process.identity.slotNonce && entry.outcome === 'skipped'));
    // Worker restart: fresh slot handle and lifecycle, same durable slot file and inventory.
    const restartedSlots = openSlots();
    const restarted = lifecycle(docker, restartedSlots);
    assert.equal(restartedSlots.read('codex')?.nonce, process.identity.slotNonce);
    const outcomes = await restarted.reconcile();
    assert.ok(outcomes.some(entry => entry.slotNonce === process.identity.slotNonce && entry.outcome === 'verified_stopped'));
    assert.equal(hostResidue(process.identity.containerId), 0);
    assert.equal(restartedSlots.read('codex'), null);
    const receipt = inventory.read(process.identity.slotNonce)?.stop;
    assert.ok(receipt?.outcome === 'verified_stopped');
    assert.deepEqual({ requestedSignal: receipt.requestedSignal, signalDelivery: receipt.signalDelivery, killed: receipt.killed }, signalHistory);

    const daemonLost: DockerClient = (argv, options) => argv[0] === 'info'
      ? Promise.resolve({ code: null, output: '', interrupted: true }) : docker(argv, options);
    const blind = lifecycle(daemonLost, restartedSlots);
    const running = await startRunning(lifecycle(docker, restartedSlots), 'ignore-term');
    const unknown = await blind.stop(running);
    assert.ok(unknown.outcome === 'stop_unconfirmed' && unknown.reason === 'daemon_unavailable');
    assert.ok(hostResidue(running.identity.containerId) > 0, 'nothing was released or signalled');
    assert.equal(restartedSlots.read('codex')?.state, 'quarantined');
    assert.ok((await restarted.reconcile()).some(entry => entry.slotNonce === running.identity.slotNonce && entry.outcome === 'verified_stopped'));
    assert.equal(hostResidue(running.identity.containerId), 0);
    assert.equal(restartedSlots.read('codex'), null);
    mark('restart', since);
  });

  await t.test('MaintenanceLoginLockContention', async () => {
    const since = Date.now();
    const slots = openSlots();
    const subject = lifecycle(docker, slots);
    const maintenance = slots.claim('codex', thirdTenant, 'maintenance', randomUUID());
    assert.ok(maintenance, 'maintenance takes the same provider/login lock');
    const before = await labelled();
    assert.deepEqual(await subject.start(fixtureAdmission(executionRequest({ attemptId: 'attempt-maintenance' })),
      { tenant: gogoTenant, argv: workload('graceful') }), { kind: 'busy' });
    assert.deepEqual(await labelled(), before, 'no container is created while maintenance holds the lock');
    slots.release(maintenance);
    const process = await startRunning(subject, 'graceful', { attemptId: 'attempt-maintenance-2' });
    assert.equal(slots.claim('codex', thirdTenant, 'maintenance-2', randomUUID()), null, 'maintenance waits for the run');
    await assertVerified(await subject.stop(process), process.identity, { requested: ['TERM'], killed: false });
    slots.withdrawQueued('codex', thirdTenant, 'maintenance-2');
    mark('maintenance', since);
  });

  await t.test('CancelInCreateStartWindow', async () => {
    const since = Date.now();
    const slots = openSlots();
    const admission = fixtureAdmission(executionRequest({ attemptId: 'attempt-cancelled' }));
    let created: string[] = [];
    const outcome = await lifecycle(docker, slots).start(admission, { tenant: gogoTenant, argv: workload('graceful') }, {
      afterCreate: async () => { created = await labelled(); admission.revoke(); },
    });
    assert.equal(created.length, 1, 'the container existed between create and start');
    assert.ok(outcome.kind === 'ended' && outcome.result.outcome === 'never_started', JSON.stringify(outcome));
    assert.deepEqual(await labelled(), []);
    assert.equal(slots.read('codex'), null);
    mark('cancelWindow', since);
  });

  await t.test('GateTimeoutAndImmediateWorkloadStop', async () => {
    const abandoned = await docker(['run', '--rm', '--init', '--network=none', image, 'run', '--gate-timeout-ms', '250',
      '--', '/bin/true'], { timeout: 15_000 });
    assert.equal(abandoned.code, 70, 'no release was requested before the gate deadline');

    const startMs = 2000;
    const subject = lifecycle(docker, openSlots(), { limits: { ...limits, startMs } });
    const started = await subject.start(fixtureAdmission(executionRequest({ attemptId: 'attempt-immediate-stop' })), {
      tenant: gogoTenant, argv: ['/bin/sh', '-c', 'kill -STOP $$; exit 0'],
    });
    assert.ok(started.kind === 'running', JSON.stringify(started));
    const { containerId, pgid, processStart } = started.process.identity;
    await delay(startMs + 100);
    assert.equal(await run(['inspect', '--format', '{{.State.Running}}', containerId]), 'true');
    assert.equal((await subject.state(containerId))?.gated, false);
    const replay = await docker(['exec', containerId, ...supervisorExec, 'release', String(pgid), processStart]);
    assert.equal(replay.code, 5, 'a self-stopped workload cannot reopen the gate');
    const result = await subject.stop(started.process);
    assert.ok(result.outcome === 'verified_stopped' && result.requestedSignal === 'TERM', JSON.stringify(result));
    assert.equal(hostResidue(containerId), 0);
  });

  await t.test('RevocationAtIdentityReadbackKeepsGateClosed', async () => {
    const admission = fixtureAdmission(executionRequest({ attemptId: 'attempt-revoke-gated' }));
    let released = false;
    const subject = lifecycle(async (argv, options) => {
      const observed = await docker(argv, options);
      if (argv[0] === 'container' && argv[1] === 'inspect') admission.revoke();
      if (argv.includes('release')) released = true;
      return observed;
    });
    const outcome = await subject.start(admission, { tenant: gogoTenant, argv: workload('graceful') });
    assert.ok(outcome.kind === 'ended' && outcome.result.outcome === 'verified_stopped', JSON.stringify(outcome));
    assert.equal(released, false);
    assert.equal(hostResidue(outcome.result.identity.containerId), 0);
  });

  await t.test('HeartbeatLossDeadlineAndCancelStop', async () => {
    const since = Date.now();
    const subject = lifecycle();
    const stalled = await startRunning(subject, 'graceful');
    const beat = (await subject.state(stalled.identity.containerId))?.supervisor?.heartbeat;
    assert.ok(beat);
    await delay(limits.heartbeatMs);
    assert.ok(((await subject.state(stalled.identity.containerId))?.supervisor?.heartbeat ?? 0) > beat);
    const processes = JSON.parse(await run(['exec', stalled.identity.containerId, ...supervisorExec, 'inventory'])) as { pid: number; ppid: number }[];
    const supervisorPid = processes.find(entry => entry.ppid === 1 && entry.pid !== stalled.identity.pid)?.pid;
    assert.ok(supervisorPid, 'supervisor process found under init');
    await run(['exec', stalled.identity.containerId, 'kill', '-STOP', String(supervisorPid)]);
    const heartbeat = await subject.supervise(stalled, new AbortController().signal);
    assert.ok('trigger' in heartbeat && heartbeat.trigger === 'heartbeat', JSON.stringify(heartbeat));
    await assertVerified(heartbeat.result, stalled.identity, { requested: ['TERM'], killed: true });

    const short = lifecycle(docker, openSlots(), { limits: { ...limits, runMs: 1_000 } });
    const overdue = await startRunning(short, 'ignore-term');
    const deadline = await short.supervise(overdue, new AbortController().signal);
    assert.ok('trigger' in deadline && deadline.trigger === 'deadline');
    await assertVerified(deadline.result, overdue.identity, { requested: ['TERM'], killed: true });

    const cancel = new AbortController();
    const cancelled = await startRunning(subject, 'graceful');
    cancel.abort();
    const stopped = await subject.supervise(cancelled, cancel.signal);
    assert.ok('trigger' in stopped && stopped.trigger === 'cancel');
    await assertVerified(stopped.result, cancelled.identity, { requested: ['TERM'], killed: false });
    mark('heartbeat', since);
  });

  await t.test('DeployFilenameUsageAndRedaction', async st => {
    const since = Date.now();
    // Record each Docker exchange of this run so a failure shows what the supervisor reported.
    const exchanges: string[] = [];
    const recording: DockerClient = async (argv, options) => {
      const result = await docker(argv, options);
      exchanges.push(JSON.stringify({ argv: argv.slice(0, 2).concat(argv.slice(-2)), code: result.code, interrupted: result.interrupted,
        output: redactOutput(result.output.slice(0, 400)), stderr: redactOutput((result.stderr ?? '').slice(0, 400)) }));
      return result;
    };
    const subject = lifecycle(recording);
    const outcome = await subject.start(fixtureAdmission(executionRequest({ attemptId: 'attempt-deploy' })),
      { tenant: gogoTenant, argv: workload('print', 'deploy/reasoning/redeploy-notes.txt') });
    if (outcome.kind !== 'running') st.diagnostic(`deploy run exchanges ${exchanges.join(' | ')}`);
    assert.ok(outcome.kind === 'running', JSON.stringify(outcome));
    const finished = await subject.finish(outcome.process);
    await assertVerified(finished.result, outcome.process.identity, { requested: ['none'], killed: false });
    assert.ok(finished.result.outcome === 'verified_stopped' && finished.result.observation.exitCode === 0,
      'a legal filename containing deploy is an ordinary argument');
    assert.deepEqual(finished.usage && finished.usage.status, 'reported');
    assert.match(finished.stderr, /opened deploy\/reasoning\/redeploy-notes\.txt Authorization: \[redacted\]/);
    assert.doesNotMatch(finished.stderr + finished.output, /sk-fixture/);
    mark('deployUsage', since);
  });

  await t.test('WorkloadGatedUntilIdentityDurableAndPrivateSession', async () => {
    const since = Date.now();
    let gate: { gated: boolean; workloadReady: boolean; durable: boolean } | null = null;
    const inspecting: DockerClient = async (argv, options) => {
      if (argv[0] === 'exec' && argv.includes('release')) {
        const id = argv[1] ?? '';
        const state = await lifecycle().state(id);
        const durable = inventory.list().some(record => record.containerId === id && record.identity?.containerId === id);
        gate = { gated: state?.gated === true, workloadReady: state?.workloadReady === true, durable };
      }
      return docker(argv, options);
    };
    const subject = lifecycle(inspecting);
    for (const attempt of ['attempt-session-1', 'attempt-session-2']) {
      gate = null;
      const outcome = await subject.start(fixtureAdmission(executionRequest({ attemptId: attempt, sessionId: `session-${attempt}` })),
        { tenant: gogoTenant, argv: workload('session') });
      assert.ok(outcome.kind === 'running', JSON.stringify(outcome));
      assert.deepEqual(gate, { gated: true, workloadReady: false, durable: true },
        'the workload had not run when the identity became durable and the gate opened');
      assert.equal(outcome.process.identity.sessionId, `session-${attempt}`);
      const finished = await subject.finish(outcome.process);
      await assertVerified(finished.result, outcome.process.identity, { requested: ['none'], killed: false });
      assert.ok(finished.result.outcome === 'verified_stopped' && finished.result.observation.exitCode === 0,
        'the session store from the earlier run is not visible');
    }
    mark('gateSession', since);
  });

  await t.test('PublicEntryZeroSideEffectsWithDetectionControl', async st => {
    const since = Date.now();
    const slots = openSlots();
    const providers: ExecutionProvider[] = ['codex', 'claude'];
    const pg = await new PostgreSqlContainer(PGVECTOR_IMAGE).withDatabase('test').withResourcesQuota(CONTAINER_QUOTA).start();
    const admin = postgresPool(pg.getConnectionUri(), 2);
    st.after(async () => { await admin.end(); await pg.stop(); });
    await bootstrap(admin);
    const rows = () => withConnection(admin, async sql => {
      const counted = await sql.query(`SELECT (SELECT count(*) FROM v2.leases)::int AS leases,
        (SELECT count(*) FROM v2.execution_bindings)::int AS bindings, (SELECT count(*) FROM v2.executions)::int AS executions`);
      return counted.rows[0] as { leases: number; bindings: number; executions: number };
    });
    const writableBinds = async () => {
      const ids = (await run(['container', 'ls', '-aq', '--no-trunc'])).split('\n').filter(Boolean);
      if (!ids.length) return 0;
      const mounts = JSON.parse(await run(['container', 'inspect', '--format', '{{json .Mounts}}', ...ids]).then(text =>
        `[${text.split('\n').filter(Boolean).join(',')}]`)) as { Type: string; RW: boolean }[][];
      return mounts.flat().filter(mount => mount.Type === 'bind' && mount.RW).length;
    };
    let remoteCalls = 0;
    const measure = async () => ({
      remoteCalls,
      ...(await rows()),
      writableBinds: await writableBinds(),
      containers: (await labelled()).length,
      volumes: (await run(['volume', 'ls', '-q'])).split('\n').filter(Boolean).length,
      inventoryRecords: inventory.list().length,
      slotHolders: providers.filter(provider => slots.read(provider) !== null).length,
      worktreeDirs: (await readdir(fixtureRoot)).length,
      artifacts: (await readdir(artifactRoot)).length,
    });
    const before = await measure();
    remoteCalls += await countRemoteCalls(async () => {
      for (const operation of operations) {
        for (const provider of providers) {
          assert.deepEqual(await submitExecution(executionRequest({ operation, provider })), { status: 'denied', reason: 'policy_unavailable' });
        }
      }
    });
    assert.deepEqual(await measure(), before, 'the public entry has zero side effects under the production composition');
    assert.deepEqual([before.leases, before.bindings, before.executions], [0, 0, 0]);
    // Detection control for writable bind mounts: a real RW bind is counted by the same measurement.
    const probeMount = await run(['create', '--mount', `type=bind,src=${artifactRoot},dst=/probe`, image, 'run', '--', 'true']);
    assert.equal((await measure()).writableBinds, before.writableBinds + 1);
    await run(['container', 'rm', '--force', probeMount]);
    // Detection control: the same measurement sees the real mechanism's spawn, inventory and lock.
    const process = await startRunning(lifecycle(docker, slots), 'graceful', { attemptId: 'attempt-detection' });
    const during = await measure();
    assert.equal(during.containers, before.containers + 1);
    assert.equal(during.inventoryRecords, before.inventoryRecords + 1);
    assert.equal(during.slotHolders, before.slotHolders + 1);
    await assertVerified(await lifecycle(docker, slots).stop(process), process.identity, { requested: ['TERM'], killed: false });
    // Exercise the same counters with a real registered Git worktree, a committed lease and HTTP.
    const gitRoot = join(host, 'git-control');
    execFileSync('git', ['init', '-q', gitRoot]);
    execFileSync('git', ['-C', gitRoot, '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
      'commit', '--allow-empty', '-qm', 'fixture']);
    execFileSync('git', ['-C', gitRoot, 'worktree', 'add', '--quiet', '--detach', join(fixtureRoot, 'control')]);
    const journal = { head: () => Promise.resolve(genesis) };
    await withConnection(admin, sql => sql.query('UPDATE v2.recovery_gate SET is_open=true WHERE singleton'));
    const bindings = await seedReasoningScope(admin, executionRequest().path.scope, journal);
    const control = await reasoningFixture(admin, fixtureBroker(admin, journal, true), bindings, 'g5-lease-control');
    await control.begin();
    const server = createServer((_req, res) => res.end('ok'));
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    st.after(() => new Promise<void>(resolve => server.close(() => resolve())));
    const address = server.address();
    assert.ok(address && typeof address === 'object');
    remoteCalls += await countRemoteCalls(async () => {
      assert.equal(await (await fetch(`http://127.0.0.1:${address.port}/control`)).text(), 'ok');
    });
    const detected = await measure();
    assert.equal(detected.remoteCalls, before.remoteCalls + 1);
    assert.equal(detected.leases, before.leases + 1);
    assert.equal(detected.worktreeDirs, before.worktreeDirs + 1);
    mark('publicEntry', since);
  });

  t.diagnostic(`g5-stop phases ms ${JSON.stringify(phases)} total ${Date.now() - started}`);
});
