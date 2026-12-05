import { LegacyGoalIngressFixture as GoalIngress } from '../fixtures/legacy-ingress.ts';
import { fixtureBroker } from './pg-fixture.ts';
import { codexSample } from '../reasoning/codex-sample.ts';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { mkdir, mkdtemp, readdir, realpath, rename, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { setTimeout } from 'node:timers/promises';
import { Client } from '@temporalio/client';
import { NativeConnection } from '@temporalio/worker';
import { EvidenceRefSchema } from '../../src/contracts/scope.ts';
import { UsageLedgerRecordSchema } from '../../src/contracts/usage.ts';
import { workflowKey } from '../../src/persistence/commands.ts';
import { postgresPool, withConnection } from '../../src/persistence/postgres.ts';
import { opaqueWorkflowId } from '../../src/temporal/wire.ts';
import { createGoalWorker } from '../../src/temporal/worker.ts';
import { STATE_QUERY } from '../../src/temporal/workflows/protocol.ts';
import type { Snapshot } from '../../src/temporal/workflows/protocol.ts';
import { openWindow, reasoningFixture, seedReasoningScope } from './reasoning-fixture.ts';
import { environmentId, fields, namespace } from './temporal-fixture.ts';
import { withTopology } from './temporal-topology.ts';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import { dockerClient, dockerInspectAbsentOutput, dockerObjectAbsent, DockerLauncher, egressArguments } from '../../src/launcher/docker.ts';
import type { DockerClient } from '../../src/launcher/docker.ts';
import { CUSTODY_CANARY_ENV, NODE_BASE } from '../../src/launcher/pins.ts';
import { BRIDGE_PORT } from '../../src/launcher/egress.ts';
import { ProviderSlots } from '../../src/launcher/slots.ts';
import { loadGraph } from '../../src/reasoning/graph.ts';
import { gogo, productB } from '../contracts/fixtures.ts';
import { cliArgs } from '../../src/reasoning/routes.ts';
import { createPilotCriticRuntime } from '../../src/entry/g5-pilot-planning-services.ts';
import { g5PilotRuntimeHome } from '../../src/entry/execution-config.ts';
import { runG5Canary } from '../../tools/g5-canary-launch.ts';
import { agentErrorFields, lastBuildStep, recordAgentRun, recordLauncherDiagnostics, safeDockerStderr } from './agent-diagnostics.ts';

type LauncherConfig = ConstructorParameters<typeof DockerLauncher>[1];
type LauncherDiagnostics = ReturnType<typeof recordLauncherDiagnostics>;

const canaryLane = process.env.G5_CANARY_IT;
if (canaryLane) void test('Pilot custody canary through the production tool and g5rt launcher', { timeout: 240_000 }, async t => {
  assert.ok(canaryLane === 'provider' || canaryLane === 'canary' || canaryLane === 'legacy-image');
  const binary = process.env.G5_PILOT_DOCKER_BINARY ?? assert.fail('missing Docker binary');
  const prefix = process.env.G5_PILOT_EGRESS_PREFIX ?? assert.fail('missing sidecar prefix');
  assert.match(prefix, /^[a-z][a-z0-9-]{2,40}$/u);
  const docker = dockerClient(await realpath(binary), 'unix://' + join(g5PilotRuntimeHome(), '.colima/g5rt/docker.sock'));
  const readback = async (args: string[]) => {
    const result = await docker(args);
    assert.equal(result.code, 0, args.slice(0, 2).join(' '));
    assert.equal(result.interrupted, false);
    return result.output.trim();
  };
  // The isolated test sidecar must pass the launcher probe while having no route to a provider.
  assert.equal(await readback(['container', 'inspect', '--format', '{{.HostConfig.NetworkMode}}', prefix + '-claude']), 'none');
  const fixtureBase = await realpath(process.env.G5_CANARY_IT_DIRECTORY ?? assert.fail('missing private fixture directory'));
  const root = await mkdtemp(join(fixtureBase, 'critic-canary-it-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const tokenFile = join(root, 'provider-token');
  const marker = 'g5-custody-canary-' + 'a'.repeat(64);
  await writeFile(tokenFile, marker, { mode: 0o600 });
  const runtime = await createPilotCriticRuntime(gogo, {
    tenantRoot: process.cwd(), worktreeRoot: process.cwd(), repository: process.cwd(),
  }, { tokenFile, ...(canaryLane !== 'provider' && { mode: 'canary' }) });
  const launcher = await runtime.reconcile(t.signal);
  const launch = (onReady: Parameters<typeof runG5Canary>[2]['onReady'], timeoutMs = 30_000, signal = t.signal) =>
    runG5Canary(gogo, runtime, { doneDirectory: root, timeoutMs, signal, onReady });
  const absentObject = async (kind: 'container' | 'volume', reference: string) => {
    const result = await docker([kind, 'inspect', reference]);
    assert.ok(result.code !== 0 && !result.interrupted && !result.timedOut);
    assert.ok(dockerInspectAbsentOutput(result.output) && dockerObjectAbsent(result.stderr, kind, reference));
  };
  const verifyDrain = async (receipt: Awaited<ReturnType<typeof runG5Canary>>) => {
    const record = launcher.inventory.read(receipt.nonce) ?? assert.fail('missing inventory receipt');
    assert.equal(record.phase, 'released');
    assert.equal(record.tenant, canonicalDigest(gogo));
    assert.deepEqual(record.verifiedRemoval, { agent: true, helper: true, holder: true, volume: true });
    assert.deepEqual(receipt.verifiedRemoval, record.verifiedRemoval);
    assert.equal(receipt.volumeName, record.volumeName);
    assert.equal(receipt.agentId, record.agentId);
    assert.equal(receipt.helperId, record.helperId);
    assert.equal(receipt.holderId, record.holderId);
    await absentObject('container', 'v2-node-' + receipt.nonce);
    await absentObject('container', record.helperName);
    await absentObject('container', record.holderName);
    await absentObject('volume', record.volumeName);
    for (const id of [record.agentId, record.helperId, record.holderId]) if (id) await absentObject('container', id);
    t.diagnostic(JSON.stringify(receipt));
    return record;
  };
  if (canaryLane === 'provider') {
    await t.test('provider mode returns a pre-turn auth refusal and drains', async () => {
      const receipt = await launch(() => assert.fail('unexpected canary readiness'));
      assert.equal(receipt.outcome, 'auth');
      assert.equal(receipt.ready, false);
      const record = await verifyDrain(receipt);
      assert.deepEqual(record.agentCommand, ['claude', ...cliArgs('challenger')]);
    });
    return;
  }
  if (canaryLane === 'legacy-image') {
    const receipt = await launch(() => assert.fail('legacy image reported readiness'));
    assert.equal(receipt.outcome, 'failed');
    const record = await verifyDrain(receipt);
    assert.equal(record.dispatched.agent, false);
    assert.equal(record.dispatched.helper, false);
    return;
  }
  await t.test('done file is accepted after a live isolated critic is ready', async () => {
    const stop = new AbortController();
    let observation: Promise<void> | undefined;
    let observationError: unknown;
    const receipt = await launch(({ nonce, doneFile }) => {
      observation = (async () => {
        const name = 'v2-node-' + nonce;
        const record = launcher.inventory.read(nonce) ?? assert.fail('missing live inventory');
        assert.equal(record.phase, 'agent_start_dispatched');
        const facts = await readback(['container', 'inspect', '--format',
          '{{json .Id}} {{json .Image}} {{json .State.Running}} {{json .Config.User}} {{json .Config.WorkingDir}} {{json .HostConfig.NetworkMode}} {{json .Config.Cmd}}', name]);
        assert.equal(facts, [record.agentId, record.imageId, true, '10001:10001', '/scratch', 'none',
          ['claude', ...cliArgs('challenger')]].map(value => JSON.stringify(value)).join(' '));
        const env = await readback(['container', 'inspect', '--format', '{{range .Config.Env}}{{println .}}{{end}}', name]);
        assert.deepEqual(env.split('\n').filter(value => value.startsWith(CUSTODY_CANARY_ENV + '=')), [CUSTODY_CANARY_ENV + '=canary']);
        const mounts = await readback(['container', 'inspect', '--format',
          '{{range .Mounts}}{{if eq .Type "volume"}}{{println .Destination .Name .RW}}{{end}}{{end}}', name]);
        assert.deepEqual(mounts.split('\n').sort(), [`/run/egress ${prefix}-claude false`, `/run/turn-login ${record.volumeName} false`]);
        const [, ...processes] = (await readback(['top', name, '-eo', 'args'])).split('\n');
        assert.equal(processes.length, 2);
        assert.ok(processes.some(line => line.trimStart().startsWith('/sbin/tini -- node ')));
        assert.ok(processes.some(line => line.trimStart().startsWith('node ') && line.includes('/opt/agent/container-entry.ts agent claude')));
        const sockets = await readback(['exec', name, 'cat', '/proc/net/tcp', '/proc/net/tcp6']);
        assert.doesNotMatch(sockets, new RegExp(':' + BRIDGE_PORT.toString(16).padStart(4, '0') + '\\s', 'iu'));
        await writeFile(doneFile + '.tmp', nonce, { mode: 0o600, flag: 'wx' });
        await rename(doneFile + '.tmp', doneFile);
      })().catch(error => { observationError = error; stop.abort(); });
    }, 30_000, AbortSignal.any([t.signal, stop.signal]));
    await observation;
    if (observationError) throw new Error('live canary observation failed', { cause: observationError });
    assert.equal(receipt.outcome, 'done');
    assert.equal(receipt.ready, true);
    await verifyDrain(receipt);
  });
  await t.test('timeout after readiness fails with verified drain', async () => {
    const receipt = await launch(() => {});
    assert.equal(receipt.outcome, 'timeout');
    assert.equal(receipt.ready, true);
    await verifyDrain(receipt);
  });
  await t.test('non-marker and malformed marker bytes refuse before provisioning', async () => {
    for (const value of ['fixture-' + 'b'.repeat(64), marker.slice(0, -1), marker + 'a', marker + '\n', marker + '\r\n']) {
      const before = launcher.inventory.records();
      await writeFile(tokenFile, value);
      await assert.rejects(launch(() => assert.fail('invalid marker reported readiness')), /unsafe_provider_login/);
      assert.deepEqual(launcher.inventory.records(), before);
    }
    await rm(tokenFile);
    await assert.rejects(launch(() => assert.fail('missing marker reported readiness')), /unsafe_provider_login/);
  });
});

// Preserve the production launcher exactly while making swallowed prepare/start/cleanup failures visible in TAP.
class DiagnosticDockerLauncher extends DockerLauncher {
  constructor(docker: DockerClient, config: LauncherConfig, private readonly diagnostics: LauncherDiagnostics) {
    super(docker, config);
  }

  #failure(stage: string, error: unknown): never {
    this.diagnostics.error(stage, error);
    if (error instanceof Error) {
      error.message = `${safeDockerStderr(error.message)}\nlauncher diagnostic: ${this.diagnostics.report(this.inventory.records())}`;
    }
    throw error;
  }

  override async reconcile(...args: Parameters<DockerLauncher['reconcile']>) {
    try {
      const outcomes = await super.reconcile(...args);
      for (const outcome of outcomes) {
        if (!outcome.released) this.diagnostics.event('reconcile', `quarantined:${outcome.slotNonce}`);
      }
      return outcomes;
    } catch (error) {
      return this.#failure('reconcile', error);
    }
  }

  override async prepare(...args: Parameters<DockerLauncher['prepare']>) {
    let prepared: Awaited<ReturnType<DockerLauncher['prepare']>>;
    try { prepared = await super.prepare(...args); }
    catch (error) { return this.#failure('prepare', error); }
    return {
      didStart: () => prepared.didStart(),
      start: async (...startArgs: Parameters<typeof prepared.start>) => {
        try {
          const result = await prepared.start(...startArgs);
          if (result.output === '') this.diagnostics.event('start', `empty_output:exit=${result.code}`);
          return result;
        } catch (error) {
          return this.#failure('start', error);
        }
      },
      cleanup: async () => {
        try {
          const clean = await prepared.cleanup();
          if (!clean) this.diagnostics.event('cleanup', 'returned_false:quarantined');
          return clean;
        } catch (error) {
          return this.#failure('cleanup', error);
        }
      },
    };
  }
}

void test('LangGraph and Docker launcher isolation, fairness and quarantine', { timeout: 540_000 }, async t => {
  const graph = await loadGraph();
  let count = 0;
  const outcome = await graph(() => {
    ++count;
    return Promise.resolve({ kind: 'wait', code: 'fixture', scratch: { corrections: 0, objection: null, preceding: null } });
  }, t.signal);
  assert.equal(count, 1);
  assert.equal(outcome.kind, 'wait');

  const docker = dockerClient(process.env.V2_DOCKER ?? '/usr/bin/docker', process.env.V2_DOCKER_HOST ?? 'unix:///var/run/docker.sock');
  const diagnostics = recordLauncherDiagnostics(docker);
  const run = async (args: string[], timeout?: number) => {
    const result = await docker(args, timeout === undefined ? undefined : { timeout });
    assert.equal(result.code, 0, `Docker command failed: ${args.slice(0, 3).join(' ')}`);
    return result.output.trim();
  };
  const suffix = randomUUID().slice(0, 12);
  const prefix = 'v2-egress-' + suffix;
  const sidecar = prefix + '-codex';
  const tags = { egress: 'v2-it-egress:' + suffix, stub: 'v2-it-stub:' + suffix };
  const host = await realpath(await mkdtemp(join(tmpdir(), 'v2-docker-it-')));
  const active = new Set<string>();
  const slotFile = join(host, 'slots.sqlite');
  let slots = new ProviderSlots(slotFile);
  t.after(async () => {
    slots.close();
    for (const name of active) await docker(['container', 'rm', '--force', name]);
    await docker(['volume', 'rm', sidecar]);
    await docker(['image', 'rm', tags.stub, tags.egress]);
    await rm(host, { recursive: true, force: true });
  });
  const images = new Map<string, string>();
  for (const [target, tag] of Object.entries(tags)) {
    const started = performance.now();
    const result = await docker(['build', '--progress=plain', '-f', 'deploy/reasoning/Dockerfile',
      '--build-arg', `NODE_BASE=${NODE_BASE}`, '--target', target, '-t', tag, '.'], { timeout: 120_000 });
    if (result.code !== 0 || result.interrupted) {
      assert.fail(`Docker build --target ${target} ${JSON.stringify({
        code: result.code, timedOut: result.timedOut ?? false, interrupted: result.interrupted ?? false,
        elapsed_ms: Math.round(performance.now() - started), last: lastBuildStep(result.stderr ?? ''),
      })}`);
    }
    images.set(target, await run(['image', 'inspect', '--format', '{{.Id}}', tag]));
  }
  const image = images.get('stub') ?? assert.fail('stub image missing');
  const egressImage = images.get('egress') ?? assert.fail('egress image missing');
  active.add(sidecar);
  await run(egressArguments(sidecar, 'codex', egressImage));
  for (let i = 0; i < 40; ++i) {
    const readiness = await docker(['exec', sidecar, 'node', '--experimental-strip-types', '/opt/agent/container-entry.ts', 'probe']);
    if (readiness.code === 0) break;
    await setTimeout(100, undefined, { signal: t.signal });
  }
  await mkdir(join(host, '.codex'));
  await writeFile(join(host, '.codex/auth.json'), '{"fixture":true}', { mode: 0o600 });
  const otherHome = join(host, 'tenant-b');
  await mkdir(join(otherHome, '.codex'), { recursive: true });
  await writeFile(join(otherHome, '.codex/auth.json'), '{"fixture":"product-b"}', { mode: 0o600 });
  const tree = join(host, 'tree');
  await mkdir(tree);
  await writeFile(join(tree, 'proof.txt'), 'gogo');
  await writeFile(join(tree, 'gogo-only.txt'), 'gogo fixture');
  const otherTree = join(host, 'other-tree');
  await mkdir(otherTree);
  await writeFile(join(otherTree, 'proof.txt'), 'product-b');
  const daemonId = await run(['info', '--format', '{{.ID}}']);
  const a = canonicalDigest(gogo);
  const b = canonicalDigest(productB);
  const conf = { image, egressImage, operatorHome: host, daemonId, egressPrefix: prefix,
    credentialState: join(host, 'credential-state'), credentialBindings: {
      [a]: { codex: { operatorHome: host } },
      [b]: { codex: { operatorHome: otherHome } },
    } };
  let activeClient = diagnostics.client;
  const launcher = new DiagnosticDockerLauncher((args, options) => activeClient(args, options), conf, diagnostics);
  const agentFailure = (result: { code: number; stderr: string }) =>
    `agent: ${JSON.stringify(agentErrorFields(result.code, result.stderr))}; credential-safe diagnostic only\n` +
    `launcher diagnostic: ${diagnostics.report(launcher.inventory.records())}`;
  await t.test('G2-02 combined Temporal to #43 to Docker launcher with stub credentials', async t => {
    const snapshots = join(host, 'snapshots');
    await mkdir(snapshots);
    await withTopology(async topology => {
      const pool = postgresPool(topology.app, 5);
      try {
        const broker = fixtureBroker(pool, { head: () => Promise.resolve({ sequence: 0, hash: '0'.repeat(64) }) });
        const bindings = await seedReasoningScope(topology.admin, gogo);
        const fixture = await reasoningFixture(topology.admin, broker, bindings, 'g2-composed');
        await openWindow(topology.admin, gogo, fixture.window);
        // GOGO-82: the composed turn's own agent result, for the diagnostic if the Goal pauses (recordAgentRun takes
        // the context as soon as the agent run fails, while its snapshot still exists).
        const composed = recordAgentRun(diagnostics.client);
        const dockerWithFenceCheck: DockerClient = async (args, options) => {
          if (args[0] === 'create' && !args.includes('credential-write')) {
            const name = args[args.indexOf('--name') + 1] ?? assert.fail('container name missing');
            active.add(name);
            const label = args.find(value => value.startsWith('gogo.v2.attempt=')) ?? assert.fail('attempt label missing');
            assert.deepEqual(await fixture.dbState(label.slice('gogo.v2.attempt='.length)), { start: true, statuses: [] });
          }
          return composed.client(args, options);
        };
        const notices: string[] = [];
        let receiverAvailable = false;
        activeClient = dockerWithFenceCheck;
        const reason = await fixture.runtime(launcher, slots, snapshots, {
          notify(event) {
            notices.push(event.eventId);
            return receiverAvailable ? Promise.resolve() : Promise.reject(new Error('lost send'));
          },
        });
        const connection = await NativeConnection.connect({ address: topology.first.address });
        try {
          const config = { connection, namespace, environmentId, buildId: 'v2-g2-composed', order: fixture.order, scope: gogo };
          const controls = await createGoalWorker({ ...config,
            notifyWorkflow: () => assert.fail('successful launcher fixture fenced the Goal') });
          const activities = await createGoalWorker(config, reason);
          const client = new Client({ namespace, connection: topology.first.connection });
          const ingress = new GoalIngress(broker, fixture.commands, client, environmentId);
          // Commit the usage event before the Workflow worker can claim the turn.
          // The launcher must use the older immutable reasoning trigger.
          await fixture.execute(fixture.create);
          const turn = await fixture.bindTurn();
          await fixture.execute(fixture.start);
          const usageEvent = await fixture.appendPlanningUsage(fixture.sequence);
          await fixture.store.notice(fixture.path, fixture.sequence, turn.attempt.deliveryAttemptId, 'codex', 'provider_busy');
          await controls.runUntil(() => activities.runUntil(async () => {
            assert.equal(await ingress.wake(fixture.ownerContext, fixture.path), 'sent');
            const handle = client.workflow.getHandle(opaqueWorkflowId(workflowKey(environmentId, fixture.path)));
            const signal = AbortSignal.any([t.signal, AbortSignal.timeout(60_000)]);
            for (;;) {
              signal.throwIfAborted();
              const state = await client.connection.withDeadline(Date.now() + 3000, () => handle.query<Snapshot>(STATE_QUERY)).catch(() => null);
              if (!state) {
                await setTimeout(100, undefined, { signal });
                continue;
              }
              assert.equal(state.fence, false);
              if (state.phase === 'paused') {
                const composedRun = composed.last();
                assert.fail(`Goal paused: ${JSON.stringify(state).slice(0, 2000)}\ncomposed agent: ${composedRun
                  ? `${composedRun.agent}\ncontext: ${composedRun.context}` : 'no agent run recorded'}\n` +
                  `launcher diagnostic: ${diagnostics.report(launcher.inventory.records())}`);
              }
              if (state.phase === 'waiting_input' && state.wait?.kind === 'handoff') {
                assert.ok(state.cursor.sequence > usageEvent.sequence);
                break;
              }
              await setTimeout(100, undefined, { signal });
            }
            assert.deepEqual(await fixture.dbState(turn.attempt.deliveryAttemptId), { start: true, statuses: ['confirmed'] });
            const saved = await withConnection(topology.admin, async sql => {
              const reference = (await sql.query(`SELECT workflow_control->'checkpoint' AS reference FROM v2.outbox
                WHERE (scope_id,goal_id)=($1,$2) AND workflow_control->>'kind'='reasoned'`, fixture.keys)).rows[0]?.reference;
              const receipt = (await sql.query(`SELECT body FROM v2.usage_ledger WHERE scope_id=$1
                AND invocation_id=$2 AND kind='settlement'`, [fixture.keys[0], turn.invocation.invocationId])).rows[0]?.body;
              return { reference, receipt };
            });
            const record = await fixture.store.readCheckpoint(fixture.path, EvidenceRefSchema.parse(saved.reference), signal);
            assert.equal(record.outcome.kind, 'handoff');
            const usage = UsageLedgerRecordSchema.parse(saved.receipt);
            assert.equal(usage.kind, 'settlement');
            assert.deepEqual(usage.served, turn.invocation.requested);
            assert.equal(usage.servedSource, 'attested_requested');
            assert.deepEqual(usage.units.inputTokens, { status: 'reported', value: 13504 });
            assert.equal(slots.read('codex'), null, 'G2-03 cleanup must not quarantine a confirmed removed container');
            assert.deepEqual(await readdir(snapshots), []);
            await t.test('G2-09 idle worker redelivers and acknowledges a notice after the Goal enters its handoff wait', async () => {
              assert.ok(notices.length > 0, 'the send must fail before leaving reasoning');
              receiverAvailable = true;
              const deadline = Date.now() + 10_000;
              for (;;) {
                const delivery = await withConnection(topology.admin, sql => sql.query(`SELECT event_id,delivered_at FROM v2.outbox
                  WHERE (scope_id,goal_id)=($1,$2) AND delivery_channel='reasoning-notice'`, fixture.keys));
                assert.equal(delivery.rowCount, 1);
                if (delivery.rows[0]?.delivered_at) {
                  assert.ok(notices.length >= 2);
                  assert.deepEqual([...new Set(notices)], [delivery.rows[0].event_id]);
                  break;
                }
                assert.ok(Date.now() < deadline, 'pending notice never acknowledged while waiting for handoff');
                await setTimeout(100, undefined, { signal });
              }
            });
            await t.test('G2-15 stopping a queued Goal retires its waiter before the active slot is released', async () => {
              const active = slots.claim('codex', canonicalDigest(productB), 'running', randomUUID());
              assert.ok(active);
              const stopped = await reasoningFixture(topology.admin, broker, bindings, 'g2-stopped-waiter');
              await stopped.execute(stopped.create);
              await stopped.bindTurn();
              await stopped.execute(stopped.start);
              await ingress.wake(stopped.ownerContext, stopped.path);
              const waitFor = async (check: () => Promise<boolean>) => {
                while (!await check()) await setTimeout(100, undefined, { signal });
              };
              await waitFor(() => withConnection(topology.admin, async sql => Boolean((await sql.query(
                "SELECT 1 FROM v2.reasoning_notices WHERE (scope_id,goal_id)=($1,$2) AND code='provider_busy'", stopped.keys)).rowCount)));
              const state = await ingress.status(stopped.ownerContext, stopped.path);
              await ingress.submit(stopped.ownerContext, { ...fields(stopped.path, 'stop', state.commandRevision),
                kind: 'goal_control', control: { kind: 'stop' } });
              const waiting = client.workflow.getHandle(opaqueWorkflowId(workflowKey(environmentId, stopped.path)));
              await waitFor(async () => (await waiting.query<Snapshot>(STATE_QUERY)).phase === 'paused');
              slots.release(active);
              const eligible = slots.claim('codex', canonicalDigest(gogo), 'eligible', randomUUID());
              assert.ok(eligible, 'stopped Goal blocked the next eligible waiter');
              slots.release(eligible);
            });
          }));
        } finally { await connection.close(); }
      } finally { await pool.end(); }
    });
  });
  activeClient = diagnostics.client;
  const first = slots.claim('codex', a, 'gogo-1', randomUUID());
  assert.ok(first);
  assert.equal(slots.claim('codex', a, 'gogo-2', randomUUID()), null);
  assert.equal(slots.claim('codex', b, 'b-1', randomUUID()), null);
  slots.close();
  slots = new ProviderSlots(slotFile);
  assert.equal(slots.read('codex')?.nonce, first.nonce);
  const token = { checkLease: () => Promise.resolve(), leaseId: 'fixture-lease', leaseEpoch: 1, attemptId: 'fixture-attempt' };
  const launch = await launcher.prepare(first, 'investigator', tree, 'gogo');
  active.add('v2-node-' + first.nonce);
  const started = await launch.start(token, t.signal);
  // Name the agent's own failure (exit code, error fields, identity context) instead of only an empty-output diff.
  assert.ok(canonicalDigest(started.output) === canonicalDigest(codexSample), agentFailure(started));
  assert.equal(await launch.cleanup(), true);
  assert.equal(await run(['ps', '-aq', '--filter', `label=gogo.v2.turn=${first.nonce}`]), '');
  slots.release(first);
  assert.equal(slots.claim('codex', a, 'gogo-2', randomUUID()), null);
  const second = slots.claim('codex', b, 'b-1', randomUUID());
  assert.ok(second);
  const isolated = await launcher.prepare(second, 'investigator', otherTree, 'product-b');
  active.add('v2-node-' + second.nonce);
  const isolatedRun = await isolated.start(token, t.signal);
  assert.ok(canonicalDigest(isolatedRun.output) === canonicalDigest(codexSample), agentFailure(isolatedRun));
  assert.equal(await isolated.cleanup(), true);
  slots.release(second);

  const third = slots.claim('codex', a, 'gogo-2', randomUUID());
  assert.ok(third);
  let stalledAgentId: string | undefined;
  const stalledClient: DockerClient = async (args, options) => {
    const result = await diagnostics.client(args, args[0] === 'start' && args.at(-1) === stalledAgentId
      ? { ...options, input: '__fixture_hold__' } : options);
    if (args[0] === 'create' && !args.includes('credential-write') && result.code === 0) stalledAgentId = result.output.trim();
    return result;
  };
  activeClient = stalledClient;
  const stalled = await launcher.prepare(third, 'investigator', tree, '');
  const cancel = new AbortController();
  const name = 'v2-node-' + third.nonce;
  active.add(name);
  const response = stalled.start(token, cancel.signal);
  const rejection = assert.rejects(response, /docker_client_lost/);
  try {
    for (let i = 0; i < 60; ++i) {
      const status = await docker(['exec', name, 'test', '-f', '/scratch/term-ready']);
      if (status.code === 0) break;
      await setTimeout(50, undefined, { signal: t.signal });
    }
    assert.equal(await run(['inspect', '--format', '{{.State.Running}}', name]), 'true');
    await run(['exec', name, 'test', '-f', '/scratch/term-ready']);
    await run(['kill', '--signal', 'TERM', name]);
    await setTimeout(250, undefined, { signal: t.signal });
    assert.equal(await run(['inspect', '--format', '{{.State.Running}}', name]), 'true');
  } finally { cancel.abort(); }
  await rejection;
  assert.equal(await stalled.cleanup(), true, 'abort must reconcile agent, holder and credential volume');
  assert.equal(launcher.inventory.read(third.nonce)?.phase, 'released');
  slots.release(third);
  assert.ok(slots.claim('codex', b, 'b-2', randomUUID()));
});
