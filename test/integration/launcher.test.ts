import { LegacyGoalIngressFixture as GoalIngress } from '../fixtures/legacy-ingress.ts';
import { fixtureBroker } from './pg-fixture.ts';
import { codexSample } from '../reasoning/codex-sample.ts';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { mkdir, mkdtemp, readdir, realpath, rm, stat, writeFile } from 'node:fs/promises';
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
import { controls, dockerClient, DockerLauncher, egressArguments } from '../../src/launcher/docker.ts';
import type { DockerClient } from '../../src/launcher/docker.ts';
import { NODE_BASE } from '../../src/launcher/pins.ts';
import { ProviderSlots } from '../../src/launcher/slots.ts';
import { loadGraph } from '../../src/reasoning/graph.ts';
import { gogo, productB } from '../contracts/fixtures.ts';

// Run inside the agent container on failure: identities, id maps, owner:group/mode and access bits only (no contents).
const identityProbe = [
  "const fs = require('node:fs'); const read = p => { try { return fs.readFileSync(p, 'utf8').trim(); } catch (e) { return e.code; } };",
  "const can = (p, m) => { try { fs.accessSync(p, m); return true; } catch (e) { return e.code; } };",
  "const out = { euid: process.geteuid(), egid: process.getegid(), uid_map: read('/proc/self/uid_map'), gid_map: read('/proc/self/gid_map') };",
  "for (const p of ['/provider-auth', '/repo', '/repo/proof.txt', '/scratch', '/run/egress']) { try { const s = fs.statSync(p);",
  "  out[p] = { owner: s.uid + ':' + s.gid, mode: (s.mode & 0o7777).toString(8), read: can(p, fs.constants.R_OK), write: can(p, fs.constants.W_OK) };",
  "} catch (e) { out[p] = e.code; } }",
  'console.log(JSON.stringify(out));',
].join(' ');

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
    await run(['build', '-f', 'deploy/reasoning/Dockerfile', '--build-arg', `NODE_BASE=${NODE_BASE}`,
      '--target', target, '-t', tag, '.'], 120_000);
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
  const tree = join(host, 'tree');
  await mkdir(tree);
  await writeFile(join(tree, 'proof.txt'), 'gogo');
  await writeFile(join(tree, 'gogo-only.txt'), 'gogo fixture');
  const otherTree = join(host, 'other-tree');
  await mkdir(otherTree);
  await writeFile(join(otherTree, 'proof.txt'), 'product-b');
  const daemonId = await run(['info', '--format', '{{.ID}}']);
  const conf = { image, egressImage, operatorHome: host, daemonId, egressPrefix: prefix };
  const launcher = new DockerLauncher(docker, conf);
  // GOGO-82 diagnostic for a failed agent turn (guest daemon is rootless, CI is rootful). It names identities,
  // id maps and owner:group/mode only, never file contents, and the credential is the fixture above. The container
  // view reuses the launcher's user (from stat of the auth file), mounts and scratch tmpfs on the same stub image.
  const launchContext = async (agentTree: string) => {
    try {
      const auth = join(host, '.codex/auth.json');
      const fileStat = await stat(auth);
      const owner = `${fileStat.uid}:${fileStat.gid}`;
      const view = await docker(['run', '--rm', ...controls, '--memory=512m', '--network=none', '--user', owner,
        '--tmpfs', `/scratch:rw,nosuid,nodev,noexec,uid=${fileStat.uid},gid=${fileStat.gid},mode=0700,size=1m`,
        '--mount', `type=bind,src=${agentTree},dst=/repo,readonly`, '--mount', `type=bind,src=${auth},dst=/provider-auth,readonly`,
        '--mount', `type=volume,src=${sidecar},dst=/run/egress,readonly,volume-nocopy`,
        '--entrypoint', 'node', image, '-e', identityProbe]);
      const security = await docker(['info', '--format', '{{json .SecurityOptions}}']);
      return JSON.stringify({ hostEuid: process.geteuid?.(), hostEgid: process.getegid?.(),
        hostAuth: `${owner} ${(fileStat.mode & 0o7777).toString(8)}`, daemon: security.output.trim(),
        container: { code: view.code, output: view.output.trim(), stderr: (view.stderr ?? '').slice(-500) } });
    } catch (error) {
      // The context must never replace the failure it explains.
      return `context unavailable: ${error instanceof Error ? error.message : String(error)}`.slice(0, 500);
    }
  };
  const agentFailure = async (result: { code: number; stderr: string }, agentTree: string) =>
    `agent exit ${result.code}: ${result.stderr.slice(-2000)}\ncontext: ${await launchContext(agentTree)}`;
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
        // GOGO-82: the composed turn's own agent result, for the diagnostic if the Goal pauses.
        let composedRun: { code: number | null; stderr: string; tree: string | undefined } | undefined;
        const dockerWithFenceCheck: DockerClient = async (args, options) => {
          if (args[0] === 'run' && !args.includes('--entrypoint')) {
            const name = args[args.indexOf('--name') + 1] ?? assert.fail('container name missing');
            active.add(name);
            const label = args.find(value => value.startsWith('gogo.v2.attempt=')) ?? assert.fail('attempt label missing');
            assert.deepEqual(await fixture.dbState(label.slice('gogo.v2.attempt='.length)), { start: true, statuses: [] });
          }
          const result = await docker(args, options);
          if (args[0] === 'run' && !args.includes('--entrypoint')) {
            const repo = args.find(value => value.startsWith('type=bind,') && value.includes(',dst=/repo,'));
            composedRun = { code: result.code, stderr: result.stderr ?? '', tree: /,src=([^,]+),/.exec(repo ?? '')?.[1] };
          }
          return result;
        };
        const notices: string[] = [];
        let receiverAvailable = false;
        const reason = await fixture.runtime(new DockerLauncher(dockerWithFenceCheck, conf), slots, snapshots, {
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
                assert.fail(`Goal paused: ${JSON.stringify(state).slice(0, 2000)}\ncomposed agent: ${composedRun
                  ? `exit ${composedRun.code}: ${composedRun.stderr.slice(-2000)}\ncontext: ${composedRun.tree
                    ? await launchContext(composedRun.tree) : 'no /repo bind'}` : 'no agent run recorded'}`);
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
  const a = canonicalDigest(gogo);
  const b = canonicalDigest(productB);
  const first = slots.claim('codex', a, 'gogo-1', randomUUID());
  assert.ok(first);
  assert.equal(slots.claim('codex', a, 'gogo-2', randomUUID()), null);
  assert.equal(slots.claim('codex', b, 'b-1', randomUUID()), null);
  slots.close();
  slots = new ProviderSlots(slotFile);
  assert.equal(slots.read('codex')?.nonce, first.nonce);
  const token = { leaseId: 'fixture-lease', leaseEpoch: 1, attemptId: 'fixture-attempt' };
  const launch = await launcher.prepare(first, 'investigator', tree, 'gogo');
  active.add('v2-node-' + first.nonce);
  const started = await launch.start(token, t.signal);
  // Name the agent's own failure (exit code, stderr, identity context) instead of only an empty-output diff.
  assert.equal(started.output, codexSample, started.output === codexSample ? undefined : await agentFailure(started, tree));
  assert.equal(await launch.cleanup(), true);
  assert.equal(await run(['ps', '-aq', '--filter', `label=gogo.v2.turn=${first.nonce}`]), '');
  slots.release(first);
  assert.equal(slots.claim('codex', a, 'gogo-2', randomUUID()), null);
  const second = slots.claim('codex', b, 'b-1', randomUUID());
  assert.ok(second);
  const isolated = await launcher.prepare(second, 'investigator', otherTree, 'product-b');
  active.add('v2-node-' + second.nonce);
  const isolatedRun = await isolated.start(token, t.signal);
  assert.equal(isolatedRun.output, codexSample,
    isolatedRun.output === codexSample ? undefined : await agentFailure(isolatedRun, otherTree));
  slots.release(second);

  const third = slots.claim('codex', a, 'gogo-2', randomUUID());
  assert.ok(third);
  const stalledClient: DockerClient = (args, options) =>
    docker(args[0] === 'run' && !args.includes('--entrypoint') ? [...args, '--hold'] : args, options);
  const stalled = await new DockerLauncher(stalledClient, conf).prepare(third, 'investigator', tree, '');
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
  assert.equal(await stalled.cleanup(), false);
  slots.quarantine(third);
  assert.equal(slots.claim('codex', b, 'b-2', randomUUID()), null);
  const id = await run(['inspect', '--format', '{{.Id}}', name]);
  assert.match(id, /^[a-f0-9]{64}$/);
  await run(['container', 'rm', '--force', id]);
  assert.equal(await run(['ps', '-aq', '--no-trunc', '--filter', `id=${id}`]), '');
  slots.release(third);
  assert.ok(slots.claim('codex', b, 'b-2', randomUUID()));
});
