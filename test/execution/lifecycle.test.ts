// Unit tests with a scripted Docker client. Real Docker behaviour is proven only by the
// integration-g5-stop shard (test/integration/execution-stop.test.ts).
import assert from 'node:assert/strict';
import childProcess from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { env, execPath } from 'node:process';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { ProviderSlots } from '../../src/launcher/slots.ts';
import type { AgentExecution, Lease } from '../../src/contracts/domain.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import { AttemptCancelled } from '../../src/execution/internal/attempt-cancellation.ts';
import { executionEntryDiagnostic } from '../../src/execution/internal/entry-diagnostic.ts';
import { g5GuestProbe } from '../../src/execution/internal/host-processes.ts';
import { ExecutionInventory } from '../../src/execution/internal/inventory.ts';
import { boundedLimits, ProcessLifecycle, redactOutput } from '../../src/execution/internal/process-lifecycle.ts';
import { InventoryStopAuthority } from '../../src/execution/internal/saved-work.ts';
import { WorkspaceLeaseCoordinator } from '../../src/execution/internal/workspace-leases.ts';
import type { WorkspaceBinding } from '../../src/execution/internal/worktrees.ts';
import type { Sql } from '../../src/persistence/postgres.ts';
import { worker } from '../contracts/fixtures.ts';
import { runGuestScan } from '../integration/fixtures/g5-guest.ts';
import { fixtureToken } from '../integration/fixtures/g5-token.ts';
import { codexSample } from '../reasoning/codex-sample.ts';
import { executionRequest, fixtureAdmission, gogoTenant, productBTenant } from './fixtures.ts';

import { bootId, daemon, image, limits, ok } from './fake-daemon.ts';
import type { Faults } from './fake-daemon.ts';

function harness(t: { after(fn: () => void): void }, faults?: Parameters<typeof daemon>[0], probe: (id: string) => number | null = () => 0) {
  const dir = mkdtempSync(join(tmpdir(), 'g5-unit-'));
  const slots = new ProviderSlots(join(dir, 'slots.sqlite'));
  const inventory = new ExecutionInventory(join(dir, 'inventory'));
  const fake = daemon(faults);
  t.after(() => { slots.close(); rmSync(dir, { recursive: true, force: true }); });
  const probes: string[] = [];
  const config = { image, hostId: 'unit-host', bootId, daemonId: 'daemon-1', limits,
    processProbe: (id: string) => { probes.push(id); return probe(id); } };
  return { dir, slots, inventory, fake, config, probes, lifecycle: new ProcessLifecycle(fake.client, slots, inventory, config) };
}
const spec = { tenant: gogoTenant, argv: ['node', '/opt/g5-fixture/g5-workload.ts', 'graceful'] };

void test('G5 guest scan keeps the lease and slot quarantined when a descendant survives removal', async t => {
  const h = harness(t);
  const request = executionRequest({ repositoryId: 'a'.repeat(64) });
  const probe = g5GuestProbe('fixture-colima', h.config.daemonId, bootId, h.dir);
  const execute = childProcess.execFileSync;
  const mock = t.mock.method(childProcess, 'execFileSync', (binary: string, args: string[], options: { input: string }) => {
    if (binary !== 'fixture-colima') return execute(binary, args, options);
    if (args[9] === 'count') assert.equal(h.fake.containers.size, 0);
    return runGuestScan(args, options.input, h.dir, true);
  });
  syncBuiltinESMExports();
  t.after(() => { mock.mock.restore(); syncBuiltinESMExports(); });
  const lifecycle = new ProcessLifecycle(h.fake.client, h.slots, h.inventory, { ...h.config, processProbe: probe });
  const started = await lifecycle.start(fixtureAdmission(request), spec);
  assert.ok(started.kind === 'running', JSON.stringify(started));
  const stop = await lifecycle.stop(started.process);
  assert.equal(stop.outcome, 'stop_unconfirmed');
  assert.ok(stop.outcome === 'stop_unconfirmed' && stop.reason === 'descendants_remaining', JSON.stringify(stop));
  assert.equal(h.inventory.list()[0]?.phase, 'quarantined');
  assert.equal(h.slots.read('codex')?.state, 'quarantined');
  assert.equal(h.slots.claim('codex', productBTenant, 'replacement', randomUUID()), null);

  const { path, leaseId, leaseEpoch, worktreeId, repositoryId, sessionId, invocationId, planDigest, scopeEpoch } = request;
  const binding: WorkspaceBinding = { version: 1, path, leaseId, leaseEpoch, worktreeId, repositoryId, sessionId,
    queueId: 'g5', credentialRef: 'g5', canonicalRef: 'refs/heads/main', baseOid: 'a'.repeat(40), allowedPathsDigest: 'b'.repeat(64) };
  const execution: AgentExecution = { version: 1, path, planDigest, scopeEpoch, leaseEpoch, sessionId, invocationId,
    agentId: 'g5', state: 'running', fixRoundId: null, requestedModel: { provider: 'codex', model: 'sol', family: 'gpt' },
    servedModel: null, isolation: { version: 1, scope: path.scope, queueId: binding.queueId, credentialId: binding.credentialRef,
      repositoryId, worktreeId, leaseId } };
  let lease: Lease = { version: 1, path, leaseId, worktreeId, holder: worker, epoch: leaseEpoch, scopeEpoch, state: 'held',
    acquiredAt: new Date(0).toISOString(), expiresAt: new Date(120_000).toISOString() };
  const sql: Sql = { query(statement, params) {
    if (statement.includes('SELECT pg_advisory')) return Promise.resolve({ rows: [], rowCount: 1 });
    if (statement.includes('SELECT body, state FROM v2.leases')) return Promise.resolve({ rows: [{ body: lease, state: lease.state }], rowCount: 1 });
    if (statement.includes('SELECT body FROM v2.executions')) return Promise.resolve({ rows: [{ body: execution }], rowCount: 1 });
    assert.match(statement, /UPDATE v2\.leases SET state=\$5/);
    lease = params?.[5] as Lease;
    assert.equal(params?.[4], lease.state);
    return Promise.resolve({ rows: [], rowCount: 1 });
  } };
  const context = { principal: { scope: path.scope } } as TenantContext;
  const leases = new WorkspaceLeaseCoordinator({ run: (_context, _operation, work) => work(sql) }, context,
    new InventoryStopAuthority(h.inventory), { assertEvidence: () => assert.fail('unexpected saved-work evidence') });
  assert.equal(await leases.recordStop(binding, stop), 'blocked');
  assert.equal(lease.state, 'stop_unconfirmed');
});

void test('G5 unit: maintenance holding the provider lock makes a fixture start busy with zero Docker calls', async t => {
  const h = harness(t);
  const maintenance = h.slots.claim('codex', productBTenant, 'maintenance', randomUUID());
  assert.ok(maintenance);
  assert.deepEqual(await h.lifecycle.start(fixtureAdmission(executionRequest()), spec), { kind: 'busy' });
  assert.deepEqual(h.fake.calls, []);
  assert.deepEqual(h.inventory.list(), []);
});

void test('G5 unit: a start without an active admission or with a non-start operation is refused before any effect', async t => {
  const h = harness(t);
  const admission = fixtureAdmission(executionRequest());
  admission.revoke();
  await assert.rejects(h.lifecycle.start(admission, spec), /execution_not_admitted/);
  await assert.rejects(h.lifecycle.start(fixtureAdmission(executionRequest({ operation: 'grant_mount' })), spec), /execution_not_admitted/);
  assert.equal(h.slots.read('codex'), null);
  assert.deepEqual(h.fake.calls, []);
});

void test('G5 unit: a lost create with an empty lookup quarantines; a daemon rejection with an empty lookup is never_started', async t => {
  const lost = harness(t, { create: 'interrupted' });
  const outcome = await lost.lifecycle.start(fixtureAdmission(executionRequest()), spec);
  assert.ok(outcome.kind === 'ended' && outcome.result.outcome === 'stop_unconfirmed' && outcome.result.reason === 'create_unknown');
  assert.equal(lost.slots.read('codex')?.state, 'quarantined');
  assert.equal(lost.slots.claim('codex', productBTenant, 'replacement', randomUUID()), null, 'no replacement while uncertain');
  assert.ok(!lost.fake.calls.some(call => call[0] === 'start'));
  const rejected = harness(t, { create: 'reject' });
  const never = await rejected.lifecycle.start(fixtureAdmission(executionRequest()), spec);
  assert.ok(never.kind === 'ended' && never.result.outcome === 'never_started');
  assert.equal(rejected.slots.read('codex'), null);
  assert.equal(rejected.inventory.list()[0]?.phase, 'released');
});

void test('G5 unit: cancellation between create and start removes the container and records never_started', async t => {
  const h = harness(t);
  const admission = fixtureAdmission(executionRequest());
  const outcome = await h.lifecycle.start(admission, spec, { afterCreate: () => { admission.revoke(); return Promise.resolve(); } });
  assert.ok(outcome.kind === 'ended' && outcome.result.outcome === 'never_started');
  assert.equal(h.fake.containers.size, 0);
  assert.ok(!h.fake.calls.some(call => call[0] === 'start'));
  assert.equal(h.slots.read('codex'), null);
});

void test('G5 unit: a start-time mismatch is never signalled or killed and keeps the slot quarantined', async t => {
  const h = harness(t, { signal: 3 });
  const outcome = await h.lifecycle.start(fixtureAdmission(executionRequest()), spec);
  assert.equal(outcome.kind, 'running');
  if (outcome.kind !== 'running') return;
  const result = await h.lifecycle.stop(outcome.process);
  assert.ok(result.outcome === 'stop_unconfirmed' && result.reason === 'identity_mismatch');
  assert.ok(!h.fake.calls.some(call => call[0] === 'kill' || (call[0] === 'container' && call[1] === 'rm')));
  assert.equal(h.slots.read('codex')?.state, 'quarantined');
  assert.equal(h.inventory.list()[0]?.phase, 'quarantined');
});

void test('GAP 191: malformed daemon inspect keeps container state unknown and quarantines the slot', async t => {
  const faults: Faults = {};
  const h = harness(t, faults);
  const outcome = await h.lifecycle.start(fixtureAdmission(executionRequest()), spec);
  assert.equal(outcome.kind, 'running');
  faults.malformedInspect = true;
  h.fake.calls.length = 0;
  const result = await h.lifecycle.stop(outcome.process);
  assert.equal(result.outcome, 'stop_unconfirmed');
  assert.equal(result.reason, 'daemon_unavailable');
  assert.deepEqual(result.inventory, { containerId: outcome.process.identity.containerId, containerState: 'unknown', processes: [] });
  assert.ok(h.fake.calls.some(args => args[0] === 'container' && args[1] === 'inspect'));
  assert.ok(!h.fake.calls.some(args => ['exec', 'kill'].includes(args[0]!) || args[1] === 'rm'));
  assert.equal(h.slots.read('codex')?.state, 'quarantined');
});

void test('GAP 193: malformed supervisor inventory contributes no process identity to quarantine', async t => {
  const h = harness(t, { signal: 3, malformedInventory: true });
  const outcome = await h.lifecycle.start(fixtureAdmission(executionRequest()), spec);
  assert.equal(outcome.kind, 'running');
  const result = await h.lifecycle.stop(outcome.process);
  assert.equal(result.outcome, 'stop_unconfirmed');
  assert.equal(result.inventory.containerState, 'running');
  assert.ok(h.fake.calls.some(args => args[0] === 'exec' && args.includes('inventory')));
  assert.deepEqual(result.inventory.processes, []);
  assert.equal(h.slots.read('codex')?.state, 'quarantined');
});

void test('G5 unit: an unclear signal result (usage error or lost exec) quarantines instead of escalating', async t => {
  for (const signal of [64, 1]) {
    const h = harness(t, { signal });
    const outcome = await h.lifecycle.start(fixtureAdmission(executionRequest()), spec);
    assert.ok(outcome.kind === 'running');
    const result = await h.lifecycle.stop(outcome.process);
    assert.ok(result.outcome === 'stop_unconfirmed' && result.reason === 'signal_unconfirmed', JSON.stringify(result));
    assert.ok(!h.fake.calls.some(call => call[0] === 'kill'));
    assert.equal(h.slots.read('codex')?.state, 'quarantined');
  }
});

void test('G5 unit: a lost signal result is cleared only by readback of an exited container', async t => {
  const h = harness(t, { signal: 137, signalExits: true });
  const outcome = await h.lifecycle.start(fixtureAdmission(executionRequest()), spec);
  assert.ok(outcome.kind === 'running');
  const result = await h.lifecycle.stop(outcome.process);
  assert.ok(result.outcome === 'verified_stopped' && result.requestedSignal === 'TERM' && result.signalDelivery === 'unconfirmed'
    && !result.killed, JSON.stringify(result));
  assert.ok(!h.fake.calls.some(call => call[0] === 'kill'));
  assert.equal(h.slots.read('codex'), null);
});

void test('G5 unit: TERM-ignoring workload escalates to KILL, then exit and removal readback release the slot', async t => {
  const h = harness(t, { ignoreTerm: true });
  const outcome = await h.lifecycle.start(fixtureAdmission(executionRequest()), spec);
  assert.ok(outcome.kind === 'running');
  const result = await h.lifecycle.stop(outcome.process);
  assert.ok(result.outcome === 'verified_stopped' && result.requestedSignal === 'TERM' && result.signalDelivery === 'confirmed'
    && result.killed && result.observation.exitCode === 137 && result.observation.hostProcesses === 0);
  assert.equal(h.slots.read('codex'), null);
  const [record] = h.inventory.list();
  assert.equal(record?.phase, 'released');
  assert.equal(record?.stop?.outcome, 'verified_stopped');
});

void test('G5 unit: lost removal acknowledgement quarantines; restart reconcile releases only after readback', async t => {
  const h = harness(t, { rmLost: true });
  const outcome = await h.lifecycle.start(fixtureAdmission(executionRequest()), spec);
  assert.ok(outcome.kind === 'running');
  const result = await h.lifecycle.stop(outcome.process);
  assert.ok(result.outcome === 'stop_unconfirmed' && result.reason === 'removal_unconfirmed');
  assert.equal(h.slots.claim('codex', productBTenant, 'replacement', randomUUID()), null);
  // A different host or boot never reconciles this record.
  const foreign = new ProcessLifecycle(h.fake.client, h.slots, h.inventory, { ...h.config, hostId: 'other-host' });
  assert.deepEqual((await foreign.reconcile()).map(entry => entry.outcome), ['skipped']);
  assert.equal(h.slots.read('codex')?.state, 'quarantined');
  const restarted = daemon();
  for (const [id, container] of h.fake.containers) restarted.containers.set(id, container);
  const after = new ProcessLifecycle(restarted.client, h.slots, h.inventory, h.config);
  assert.deepEqual((await after.reconcile()).map(entry => entry.outcome), ['verified_stopped']);
  assert.equal(h.slots.read('codex'), null);
  assert.ok(h.slots.claim('codex', productBTenant, 'replacement', randomUUID()));
});

void test('G5 unit: a removal whose acknowledgement was lost is not released by the same worker', async t => {
  const h = harness(t, { rmAckLost: true });
  const outcome = await h.lifecycle.start(fixtureAdmission(executionRequest()), spec);
  assert.ok(outcome.kind === 'running');
  const result = await h.lifecycle.stop(outcome.process);
  assert.ok(result.outcome === 'stop_unconfirmed' && result.reason === 'removal_unconfirmed', JSON.stringify(result));
  assert.equal(h.slots.read('codex')?.state, 'quarantined');
  assert.deepEqual((await h.lifecycle.reconcile()).map(entry => entry.outcome), ['verified_stopped']);
  assert.equal(h.slots.read('codex'), null);
});

void test('G5 unit: a durable receipt whose slot release crashed is completed by reconcile', async t => {
  const h = harness(t);
  const outcome = await h.lifecycle.start(fixtureAdmission(executionRequest()), spec);
  assert.ok(outcome.kind === 'running');
  await h.lifecycle.stop(outcome.process);
  const [record] = h.inventory.list();
  assert.ok(record?.stop);
  // Model a crash after the receipt write and before the release.
  h.inventory.write({ ...record, phase: 'stopped' });
  const turn = h.slots.claim('codex', record.tenant, record.request, record.slotNonce);
  assert.ok(turn);
  assert.deepEqual((await h.lifecycle.reconcile()).map(entry => entry.outcome), ['verified_stopped']);
  assert.equal(h.slots.read('codex'), null);
});

void test('G5 unit: operator inventory is atomic, schema-checked and fails closed on a corrupt record', t => {
  const h = harness(t);
  assert.throws(() => h.inventory.write(JSON.parse('{"phase":"released"}') as never));
  writeFileSync(join(h.dir, 'inventory', `${randomUUID()}.json`), '{"phase":"released"}');
  assert.throws(() => h.inventory.list());
});

void test('G5 unit: deadlines come from bounded configuration', () => {
  assert.deepEqual(boundedLimits(limits), limits);
  assert.throws(() => boundedLimits({ ...limits, graceMs: 0 }), /graceMs/);
  assert.throws(() => boundedLimits({ ...limits, runMs: 7_200_000 }), /runMs/);
});

void test('G5 unit: stored output drops bearer phrases and provider tokens', () => {
  const line = `opened deploy/reasoning/redeploy-notes.txt Authorization: Bearer sk-fixture-${'x'.repeat(24)}`;
  assert.equal(redactOutput(line), 'opened deploy/reasoning/redeploy-notes.txt Authorization: [redacted]');
  assert.equal(redactOutput(`key sk-ant-${'a'.repeat(20)} token ghp_${'b'.repeat(24)} AKIA${'C'.repeat(16)}`),
    'key [redacted] token [redacted] [redacted]');
  for (const prefix of ['ghs_', 'ghp_', 'github_pat_']) {
    assert.equal(redactOutput(`received ${prefix}${fixtureToken.slice(4)}- from GitHub`),
      'received [redacted] from GitHub');
  }
});

void test('G5 unit: stored output redacts a stateless GitHub token after an underscore', () => {
  assert.equal(redactOutput(`received prefix_${fixtureToken} from GitHub`),
    'received prefix_[redacted] from GitHub');
});

void test('stored output redacts the entire GitHub token after sk-', () => {
  assert.equal(redactOutput(`received sk-${fixtureToken} from GitHub`), 'received sk-[redacted] from GitHub');
});

const running = async (h: ReturnType<typeof harness>, request = executionRequest()) => {
  const outcome = await h.lifecycle.start(fixtureAdmission(request), spec);
  assert.equal(outcome.kind, 'running', JSON.stringify(outcome));
  if (outcome.kind !== 'running') throw new Error('unreachable');
  return outcome.process;
};

void test('G5S1-F-01 an identity that differs from the durable record is never acted on and never releases', async t => {
  const h = harness(t);
  const process = await running(h);
  const other = randomUUID().replaceAll('-', '').padEnd(64, '1');
  const result = await h.lifecycle.stopIdentity({ ...process.identity, containerId: other });
  assert.ok(result.outcome === 'stop_unconfirmed' && result.reason === 'identity_mismatch', JSON.stringify(result));
  assert.ok(!h.fake.calls.some(call => call.includes('signal') || call[0] === 'kill' || call[1] === 'rm'));
  assert.equal(h.slots.read('codex')?.state, 'quarantined');
  assert.equal(h.fake.containers.get(process.identity.containerId)?.running, true, 'the real container keeps running');
});

void test('G5S1-F-01 an absent container without durable exit readback stays quarantined', async t => {
  const h = harness(t);
  const process = await running(h);
  h.fake.containers.delete(process.identity.containerId);
  const result = await h.lifecycle.stop(process);
  assert.ok(result.outcome === 'stop_unconfirmed' && result.reason === 'exit_unconfirmed', JSON.stringify(result));
  assert.equal(h.slots.read('codex')?.state, 'quarantined');
});

void test('G5S1-F-02 start_dispatched without identity is never turned into never_started; reconcile checks the live daemon', async t => {
  const h = harness(t);
  const process = await running(h);
  const record = h.inventory.read(process.identity.slotNonce);
  assert.ok(record?.startDispatched);
  // Crash after `docker start`, before the identity was written; the container is gone.
  h.inventory.write({ ...record, phase: 'start_dispatched', identity: null });
  h.fake.containers.delete(process.identity.containerId);
  const elsewhere = new ProcessLifecycle(daemon({ daemonId: 'another-daemon' }).client, h.slots, h.inventory, h.config);
  assert.deepEqual((await elsewhere.reconcile()).map(entry => entry.outcome), ['skipped'], 'socket now points at another daemon');
  const [outcome] = await h.lifecycle.reconcile();
  assert.equal(outcome?.outcome, 'stop_unconfirmed');
  const stop = h.inventory.read(process.identity.slotNonce)?.stop;
  assert.ok(stop?.outcome === 'stop_unconfirmed' && stop.reason === 'start_unknown');
  assert.equal(h.slots.read('codex')?.state, 'quarantined');
});

void test('G5S1-F-03 restart reconcile and finish use TERM and grace before any KILL', async t => {
  const h = harness(t, { ignoreTerm: true });
  await running(h);
  const restarted = new ProcessLifecycle(h.fake.client, h.slots, h.inventory, h.config);
  assert.deepEqual((await restarted.reconcile()).map(entry => entry.outcome), ['verified_stopped']);
  const signal = h.fake.calls.findIndex(call => call.includes('signal') && call.includes('TERM'));
  const kill = h.fake.calls.findIndex(call => call[0] === 'kill');
  assert.ok(signal >= 0 && kill > signal, 'TERM precedes the containment kill');
  const g = harness(t);
  const second = await running(g);
  const container = g.fake.containers.get(second.identity.containerId);
  assert.ok(container);
  // The attach client returns while the daemon still reports the container running.
  container.done?.(ok('{}'));
  const finished = await g.lifecycle.finish(second);
  assert.ok(finished.result.outcome === 'verified_stopped' && finished.result.requestedSignal === 'TERM' && !finished.result.killed);
});

void test('G5S1-F-06 an attempt starts at most once, and revocation during the daemon check prevents create', async t => {
  const h = harness(t);
  const first = await running(h);
  await h.lifecycle.stop(first);
  await assert.rejects(h.lifecycle.start(fixtureAdmission(executionRequest()), spec), /execution_attempt_consumed/);
  assert.equal(h.fake.calls.filter(call => call[0] === 'create').length, 1);
  assert.equal(h.slots.read('codex'), null, 'the refused start releases its claim');
  const admission = fixtureAdmission(executionRequest({ attemptId: 'attempt-revoked' }));
  const r = harness(t, { onInfo: () => admission.revoke() });
  const outcome = await r.lifecycle.start(admission, spec);
  assert.ok(outcome.kind === 'ended' && outcome.result.outcome === 'never_started');
  assert.ok(!r.fake.calls.some(call => call[0] === 'create'));
});

void test('G5S1-F-07 the workload stays gated until the identity is durable; the gate opens only once', async t => {
  const durableAtRelease: boolean[] = [];
  const faults: Faults = {};
  const h = harness(t, faults);
  faults.onRelease = () => durableAtRelease.push(h.inventory.list().some(record => record.identity !== null));
  const process = await running(h);
  assert.deepEqual(durableAtRelease, [true], 'identity durable before the gate opens');
  const order = h.fake.calls.map(call => call.includes('release') ? 'release' : call.includes('state') ? 'state' : call[0]);
  assert.ok(order.indexOf('release') > order.lastIndexOf('state'));
  assert.equal(h.inventory.read(process.identity.slotNonce)?.identity?.processStart, '123');
  const failing = harness(t, { release: 5 });
  const outcome = await failing.lifecycle.start(fixtureAdmission(executionRequest()), spec);
  assert.ok(outcome.kind === 'ended' && outcome.result.outcome === 'verified_stopped', 'a failed release ends the run by the stop protocol');
});

void test('G5S1-F-08 the host process inventory gates every release', async t => {
  const unobservable = harness(t, {}, () => null);
  const a = await running(unobservable);
  const r1 = await unobservable.lifecycle.stop(a);
  assert.ok(r1.outcome === 'stop_unconfirmed' && r1.reason === 'descendants_unobservable');
  assert.equal(unobservable.slots.read('codex')?.state, 'quarantined');
  const remaining = harness(t, {}, () => 2);
  const b = await running(remaining);
  const r2 = await remaining.lifecycle.stop(b);
  assert.ok(r2.outcome === 'stop_unconfirmed' && r2.reason === 'descendants_remaining');
  const clean = harness(t);
  const c = await running(clean);
  const r3 = await clean.lifecycle.stop(c);
  assert.ok(r3.outcome === 'verified_stopped' && r3.observation.hostProcesses === 0);
  assert.deepEqual(clean.probes, [c.identity.containerId], 'probed after removal, before release');
});

void test('G5S1-F-09 usage is reported for Codex and Claude, and pending with a reason otherwise', async t => {
  const claudeResult = JSON.stringify({ type: 'result', is_error: false, result: '{}', session_id: 'session-1',
    modelUsage: { 'claude-fable-5-2': {} }, usage: { input_tokens: 10, output_tokens: 2 } });
  for (const [provider, output] of [['codex', codexSample], ['claude', claudeResult]] as const) {
    const h = harness(t);
    const process = await running(h, executionRequest({ provider }));
    const container = h.fake.containers.get(process.identity.containerId);
    assert.ok(container);
    // Natural exit: the workload ends, then finish() runs the stop protocol on the exited container.
    container.running = false;
    container.done?.(ok(output));
    const finished = await h.lifecycle.finish(process);
    assert.ok(finished.result.outcome === 'verified_stopped' && finished.result.requestedSignal === 'none', provider);
    assert.equal(finished.usage.status, 'reported', provider);
  }
  const empty = harness(t);
  const e = await running(empty);
  const ec = empty.fake.containers.get(e.identity.containerId);
  assert.ok(ec);
  ec.output = ok('');
  ec.running = false;
  ec.done?.(ec.output);
  const emptyResult = await empty.lifecycle.finish(e);
  assert.deepEqual(emptyResult.usage, { status: 'pending', reason: 'not_reported' });
  assert.equal(Object.hasOwn(emptyResult, 'diagnostic'), false);
  const builder = harness(t);
  const process = await running(builder);
  const container = builder.fake.containers.get(process.identity.containerId)!;
  container.running = false;
  container.done?.(ok([
    { type: 'error', message: 'first failed tool' },
    { type: 'item.completed', item: { type: 'command_execution', exit_code: 1, aggregated_output: 'private command output' } },
    { type: 'item.completed', item: { type: 'mcp_tool_call', status: 'failed', error: { message: 'last failed tool' } } },
    { type: 'item.completed', item: { type: 'agent_message', text: 'first assistant message' } },
    { type: 'item.completed', item: { type: 'agent_message', text: 'sk-fixturesentinel99\u001b ' + 'é'.repeat(600) } },
  ].map(event => JSON.stringify(event)).join('\n') + '\n{broken'));
  const finished = await builder.lifecycle.finish(process);
  assert.deepEqual(finished.diagnostic, {
    finalAssistantMessage: '[redacted] ' + 'é'.repeat(506),
    lastFailedToolError: 'last failed tool',
  });
  assert.equal(builder.inventory.read(process.identity.slotNonce)?.exitObserved?.diagnostic, undefined);
  const lost = harness(t);
  const l = await running(lost);
  const lc = lost.fake.containers.get(l.identity.containerId);
  assert.ok(lc);
  lc.running = false;
  lc.done?.({ code: null, output: '', interrupted: true });
  assert.deepEqual((await lost.lifecycle.finish(l)).usage, { status: 'pending', reason: 'lost_response' });
});

void test('G5 builder keeps usage and redacted diagnostics when stop recovery crosses a worker restart', async t => {
  const faults = { rmAckLost: true };
  const h = harness(t, faults);
  const config = { ...h.config, workspaceLauncher: {
    stageG5: () => Promise.resolve({ args: [], mounts: [], cleanup: () => Promise.resolve(true) }),
    verifyG5Container: () => Promise.resolve(true), recoverG5Credentials: () => Promise.resolve(true),
  } };
  const lifecycle = new ProcessLifecycle(h.fake.client, h.slots, h.inventory, config);
  const request = executionRequest();
  const started = await lifecycle.start({ ...fixtureAdmission(request), check: () => Promise.resolve() }, {
    ...spec, workspace: { root: h.dir, credentialRef: 'test-credential', worktreeGitLink: 'a'.repeat(64),
      assertHeld: () => Promise.resolve(), withHeld: work => work() },
  });
  assert.ok(started.kind === 'running');
  const { identity } = started.process;
  const container = h.fake.containers.get(identity.containerId);
  assert.ok(container);
  container.running = false;
  const output = [
    '{"type":"item.completed","item":{"type":"command_execution","exit_code":0,"aggregated_output":"private workload output"}}',
    '{"type":"item.completed","item":{"type":"agent_message","text":"Finished sk-fixture123456"}}',
    '{"type":"turn.completed","usage":{"input_tokens":100,"output_tokens":20}}',
  ].join('\n');
  container.done?.(ok(output));
  const finished = await lifecycle.finish(started.process);
  assert.equal(finished.result.outcome, 'stop_unconfirmed');
  const restarted = new ProcessLifecycle(h.fake.client, h.slots, new ExecutionInventory(h.inventory.directory), config);
  faults.rmAckLost = false;
  assert.deepEqual((await restarted.reconcile()).map(result => result.outcome), ['verified_stopped']);
  const record = h.inventory.read(identity.slotNonce);
  assert.partialDeepStrictEqual(record, { phase: 'released', exitObserved: {
    usage: { source: 'codex_turn_completed', eventId: request.invocationId, usage: { input_tokens: 100, output_tokens: 20 } },
    diagnostic: { finalAssistantMessage: 'Finished [redacted]' },
  } });
  assert.doesNotMatch(JSON.stringify(record), /private workload output|sk-fixture123456/u);
});

void test('G5S1 Q4 a lost signal result followed by an absent container is not proof', async t => {
  const h = harness(t, { signalLostAndRemoved: true });
  const process = await running(h);
  const result = await h.lifecycle.stop(process);
  assert.ok(result.outcome === 'stop_unconfirmed' && result.reason === 'signal_unconfirmed', JSON.stringify(result));
  assert.equal(h.slots.read('codex')?.state, 'quarantined');
});

void test('G5S1-F-02 Created after start dispatch is quarantined without removal', async t => {
  const h = harness(t);
  const proc = await running(h);
  const record = h.inventory.read(proc.turn.nonce);
  const container = h.fake.containers.get(proc.identity.containerId);
  assert.ok(record && container);
  h.inventory.write({ ...record, phase: 'start_dispatched', identity: null });
  container.running = false;
  container.startedAt = '0001-01-01T00:00:00Z';
  await h.lifecycle.reconcile();
  const receipt = h.inventory.read(proc.turn.nonce)?.stop;
  assert.ok(receipt?.outcome === 'stop_unconfirmed' && receipt.reason === 'start_unknown');
  assert.equal(h.slots.read('codex')?.state, 'quarantined');
  assert.ok(!h.fake.calls.some(call => call[1] === 'rm'));
});

void test('G5S1-F-06 revoke during identity inspect stops the still-gated workload', async t => {
  const admission = fixtureAdmission(executionRequest());
  const h = harness(t, { onInspect: () => admission.revoke() });
  const outcome = await h.lifecycle.start(admission, spec);
  assert.ok(outcome.kind === 'ended' && outcome.result.outcome === 'verified_stopped');
  assert.ok(!h.fake.calls.some(call => call.includes('release')));
  assert.equal(h.slots.read('codex'), null);
});

void test('G5S1-F-11 interrupted intent persistence rolls back claim and consume together', async t => {
  const h = harness(t);
  const write = h.inventory.write.bind(h.inventory);
  h.inventory.write = input => {
    write(input); // fsynced before the SQLite commit
    throw new Error('private-inventory-canary');
  };
  await assert.rejects(h.lifecycle.start(fixtureAdmission(executionRequest()), spec), (error: unknown) => {
    assert.deepEqual(executionEntryDiagnostic(error, 'execution.submit'), { code: 'G5_UNCLASSIFIED', at: 'inventory.write' });
    return true;
  });
  const slots = new ProviderSlots(join(h.dir, 'slots.sqlite'));
  t.after(() => slots.close());
  assert.equal(slots.read('codex'), null);
  const db = new DatabaseSync(join(h.dir, 'slots.sqlite'), { readOnly: true });
  try { assert.equal(db.prepare('SELECT 1 FROM execution_attempts').get(), undefined); }
  finally { db.close(); }
  const inventory = new ExecutionInventory(h.inventory.directory);
  const restarted = new ProcessLifecycle(h.fake.client, slots, inventory, h.config);
  assert.deepEqual((await restarted.reconcile()).map(r => r.outcome), ['never_started']);
  const result = await restarted.start(fixtureAdmission(executionRequest()), spec);
  assert.ok(result.kind === 'running');
  assert.equal((await restarted.stop(result.process)).outcome, 'verified_stopped');
});

void test('#473 lifecycle classifies SQLite errors at the slot call site', async t => {
  const h = harness(t);
  const sqlite = join(h.dir, 'sqlite-faults.sqlite');
  const reader = new DatabaseSync(sqlite);
  const writer = new DatabaseSync(sqlite);
  t.after(() => { reader.close(); writer.close(); });
  reader.exec('PRAGMA journal_mode=WAL; CREATE TABLE snapshot (value INTEGER); BEGIN; SELECT * FROM snapshot');
  writer.exec('INSERT INTO snapshot VALUES (1)');

  const sqliteError = (work: () => unknown, errcode: number): unknown => {
    let caught: unknown;
    assert.throws(work, (error: unknown) => {
      assert.ok(error instanceof Error);
      assert.equal(Reflect.get(error, 'errcode'), errcode);
      caught = error;
      return true;
    });
    return caught;
  };
  const snapshot = sqliteError(() => reader.exec('INSERT INTO snapshot VALUES (2)'), 517);
  const cannotOpen = sqliteError(() => new DatabaseSync(join(h.dir, 'missing', 'private-sqlite-canary')), 14);
  const locker = new DatabaseSync(join(h.dir, 'slots.sqlite'));
  try {
    locker.exec('BEGIN IMMEDIATE');
    await assert.rejects(h.lifecycle.start(fixtureAdmission(executionRequest()), spec), (error: unknown) => {
      assert.deepEqual(executionEntryDiagnostic(error, 'execution.submit'), { code: 'G5_SLOT_BUSY', at: 'slots.claim' });
      return true;
    });
  } finally { locker.close(); }

  for (const [error, code] of [
    [snapshot, 'G5_SLOT_BUSY'],
    [cannotOpen, 'G5_SLOT_CANTOPEN'],
    [Object.assign(new Error('private-slot-canary'), { code: 'G5_SLOT_CANTOPEN', at: 'inventory.write', errcode: 14 }), 'G5_UNCLASSIFIED'],
  ] as const) {
    const claim = t.mock.method(h.slots, 'claim', () => { throw error; });
    try {
      await assert.rejects(h.lifecycle.start(fixtureAdmission(executionRequest()), spec), (failure: unknown) => {
        assert.deepEqual(executionEntryDiagnostic(failure, 'execution.submit'), { code, at: 'slots.claim' });
        return true;
      });
    } finally { claim.mock.restore(); }
  }
  assert.deepEqual(h.fake.calls, []);
});

void test('#473 lifecycle distinguishes failure recording an unstarted workspace attempt', async t => {
  const h = harness(t);
  assert.ok(h.slots.claim('codex', productBTenant, 'maintenance', randomUUID()));
  const unexpected = () => assert.fail('unexpected launch');
  const lifecycle = new ProcessLifecycle(h.fake.client, h.slots, h.inventory, { ...h.config,
    workspaceLauncher: { stageG5: unexpected, verifyG5Container: unexpected, recoverG5Credentials: unexpected } });
  const request = executionRequest();
  const admission = { ...fixtureAdmission(request), check: unexpected };
  const workspace = { root: h.dir, credentialRef: 'fixture', worktreeGitLink: 'fixture',
    assertHeld: unexpected, withHeld: unexpected };
  const claim = h.slots.claim.bind(h.slots);
  const lock = new DatabaseSync(join(h.dir, 'slots.sqlite'));
  t.mock.method(h.slots, 'claim', (...args: Parameters<ProviderSlots['claim']>) => {
    const turn = claim(...args);
    lock.exec('BEGIN IMMEDIATE');
    return turn;
  });
  try {
    await assert.rejects(lifecycle.start(admission, { ...spec, workspace }), (error: unknown) => {
      assert.deepEqual(executionEntryDiagnostic(error, 'execution.submit'), { code: 'G5_SLOT_BUSY', at: 'slots.recordUnstarted' });
      return true;
    });
  } finally { lock.close(); }
  assert.deepEqual(h.fake.calls, []);
});

void test('G5S1-F-11 committed claim before create is recoverable and consumed on restart', async t => {
  const h = harness(t, { onInfo: () => { throw new Error('worker died'); } });
  await assert.rejects(h.lifecycle.start(fixtureAdmission(executionRequest()), spec), /worker died/);
  assert.ok(h.slots.read('codex'));
  const slots = new ProviderSlots(join(h.dir, 'slots.sqlite'));
  t.after(() => slots.close());
  const restarted = new ProcessLifecycle(daemon().client, slots, new ExecutionInventory(h.inventory.directory), h.config);
  assert.deepEqual((await restarted.reconcile()).map(r => r.outcome), ['never_started']);
  assert.equal(slots.read('codex'), null);
  await assert.rejects(restarted.start(fixtureAdmission(executionRequest()), spec), /execution_attempt_consumed/);
});

void test('G5S1-F-12 independent scopes may reuse an attempt ID and each scope consumes it once', async t => {
  const h = harness(t);
  const req = executionRequest();
  await h.lifecycle.stop(await running(h, req));
  const other = { ...req, path: { ...req.path, scope: { ...req.path.scope, productId: 'other' } } };
  await h.lifecycle.stop(await running(h, other));
  for (const request of [req, other]) {
    await assert.rejects(h.lifecycle.start(fixtureAdmission(request), spec), /execution_attempt_consumed/);
  }
  assert.equal(h.fake.calls.filter(call => call[0] === 'start').length, 2);
});

void test('G5S1-F-13 restart preserves signal and escalation history across both removal ACK outcomes', async t => {
  for (const removed of [true, false]) {
    const faults = { rmLost: !removed, rmAckLost: removed, ignoreTerm: true };
    const h = harness(t, faults);
    const proc = await running(h);
    assert.equal((await h.lifecycle.stop(proc, 'INT')).outcome, 'stop_unconfirmed');
    faults.rmLost = faults.rmAckLost = false;
    const restarted = new ProcessLifecycle(h.fake.client, h.slots, new ExecutionInventory(h.inventory.directory), h.config);
    assert.deepEqual((await restarted.reconcile()).map(entry => entry.outcome), ['verified_stopped']);
    const receipt = h.inventory.read(proc.turn.nonce)?.stop;
    assert.ok(receipt?.outcome === 'verified_stopped');
    assert.deepEqual([receipt.requestedSignal, receipt.signalDelivery, receipt.killed, receipt.observation.exitCode],
      ['INT', 'confirmed', true, 137]);
    assert.equal(h.fake.calls.filter(call => call[0] === 'kill').length, 1);
  }
});

void test('G5S1-F-14 stalled supervisor sequence triggers heartbeat stop before deadline', async t => {
  let polls = 0;
  const h = harness(t, { supervisorState: 'D', heartbeat: () => Math.min(++polls, 5) });
  const proc = await running(h);
  const subject = new ProcessLifecycle(h.fake.client, h.slots, h.inventory, { ...h.config, limits: { ...limits, runMs: 3500 } });
  const stopped = await subject.supervise(proc, new AbortController().signal);
  assert.ok('trigger' in stopped && stopped.trigger === 'heartbeat');
  assert.equal(polls, 8, 'progress resets staleness; three consecutive stale reads stop the workload');
});

void test('F-03 one failed cancellation read leaves the attempt running until a cancel is observed', async t => {
  let heartbeat = 0;
  const h = harness(t, { heartbeat: () => ++heartbeat });
  const proc = await running(h);
  let reads = 0;
  const stopped = await h.lifecycle.supervise(proc, undefined, () => {
    if (++reads === 1) return Promise.reject(new Error('read unavailable'));
    return Promise.resolve(true);
  });
  assert.ok('trigger' in stopped && stopped.trigger === 'cancel');
  assert.equal(stopped.result.outcome, 'verified_stopped');
  assert.equal(reads, 2);
});

void test('#499 F-02 prep probes the actual builder identity and mounts before #473 completion fencing', async t => {
  const daemonId = randomUUID();
  const h = harness(t, { daemonId });
  const mountArgs = (login: string, egress: string) => [
    `type=volume,src=${egress},dst=/run/egress,readonly,volume-nocopy`,
    `type=volume,src=${login},dst=/run/turn-login,readonly,volume-nocopy`,
  ];
  const lifecycle = new ProcessLifecycle(h.fake.client, h.slots, h.inventory, { ...h.config, daemonId, workspaceLauncher: {
    stageG5: () => Promise.resolve({ args: mountArgs('builder-login', 'builder-egress').flatMap(mount => ['--mount', mount]),
      mounts: [{ type: 'volume', name: 'builder-login', destination: '/run/turn-login', rw: false },
        { type: 'volume', name: 'builder-egress', destination: '/run/egress', rw: false }],
      colimaWorktree: true as const, cleanup: () => Promise.resolve(true) }),
    verifyG5Container: () => Promise.resolve(true),
    recoverG5Credentials: () => Promise.resolve(true),
  } });
  const ready = () => Promise.resolve();
  const started = await lifecycle.start({ ...fixtureAdmission(executionRequest()), check: ready }, {
    ...spec, workspace: { root: h.dir, credentialRef: 'test-credential', worktreeGitLink: 'a'.repeat(64),
      assertHeld: ready, withHeld: work => work() },
  });
  assert.ok(started.kind === 'running');
  const { process: runningProcess } = started;
  const container = h.fake.containers.get(runningProcess.identity.containerId);
  assert.ok(container);
  const kit = join(h.dir, 'kit');
  mkdirSync(kit);
  writeFileSync(join(kit, 'g5-prep-host.sh'), '\ncanary-launch)\n');
  writeFileSync(join(kit, 'g5-run-pilot-prep.sh'), 'g5-prep-db.mjs "${pilot_runners[@]}")\nstage "Credential provider · nhập ẩn qua TTY"\n');
  childProcess.execFileSync(execPath, ['--import', 'tsx', 'deploy/g5/host/g5-stage-prep-worktree-write.ts', kit]);
  const fixture = join(kit, 'fixture.sh');
  const base = 'a'.repeat(40);
  const dir = childProcess.execFileSync('pwd', ['-P'], { cwd: h.dir, encoding: 'utf8' }).trim();
  writeFileSync(fixture, `
id() { printf '0\\n'; }
uuidgen() { printf 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\\n'; }
stat() { printf 'gogo-runtime:700\\n'; }
sudo() {
  shift 2
  case "$1:$2" in
    git:-C)
      case "$4 $5" in
        'rev-parse refs/heads/main') printf '%s\\n' "$base" ;;
        'worktree remove') rm -rf -- "$7" ;;
      esac ;;
    /bin/bash:-c) mkdir "$6" ;;
    cmp:-s) command "$@" ;;
    /opt/homebrew/bin/docker:--host)
      shift 3
      case "$1:$2" in
        info:--format) printf '%s\\n' "$daemon" ;;
        image:inspect) printf '%s\\n' "$image" ;;
        run:--interactive) cat > "$PROBE_WRITER_INPUT" || return 1 ;;
        run:--init)
          printf '%s\\n' "$@" >&2
          shift
          while [[ $# -gt 0 && $1 != --user ]]; do shift; done
          [[ $# -gt 1 && $2 == "$PROBE_WORKTREE_OWNER" ]] || return 1
          printf '%s\\n' "$nonce" > "$root/$marker" ;;
      esac ;;
  esac
  return 0
}
`);
  const helper = 'g5-probe-worktree-write.sh';
  const probe = (writable: boolean, script = join(kit, helper)) => childProcess.spawnSync('/bin/bash', [script,
    base, daemonId, h.config.image, dir, dir, base], {
    encoding: 'utf8', env: { ...env, BASH_ENV: fixture, PROBE_WRITER_INPUT: join(kit, 'writer-input'), PROBE_WORKTREE_OWNER: writable ? '502:1000' : '10001:10001' },
  });
  const refused = probe(false);
  assert.equal(refused.status, 1);
  assert.equal(refused.stdout, '');
  const checked = probe(true);
  assert.equal(checked.status, 0, checked.stderr);
  assert.equal(readFileSync(join(kit, 'writer-input'), 'utf8'), 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n');
  const probeArgs = checked.stderr.trim().split('\n');
  const options = (args: string[], flag: string) => args.flatMap((arg, index) => arg === flag ? [args[index + 1]!] : []).sort();
  const builderArgs = container.createArgs;
  assert.equal(options(builderArgs, '--user').length, 1);
  assert.deepEqual(options(probeArgs, '--user'), options(builderArgs, '--user'));
  assert.deepEqual(options(probeArgs, '--tmpfs'), options(builderArgs, '--tmpfs'));
  const mountShape = (args: string[]) => options(args, '--mount').map(mount => mount.replace(/,src=[^,]+/u, '')).sort();
  assert.deepEqual(mountShape(probeArgs), mountShape(builderArgs));
  assert.match(probe(true, join('deploy/g5/host', helper)).stderr, /missing staged builder identity/u);
  assert.ok(container.createArgs.includes(`type=bind,src=${h.dir},dst=/repo`));
  container.running = false;
  container.done?.(ok(''));
  const stopped = await lifecycle.supervise(runningProcess, undefined, () => Promise.resolve(false), () => {
    throw new AttemptCancelled();
  });
  assert.ok('trigger' in stopped && stopped.trigger === 'cancel');
  assert.equal(stopped.result.outcome, 'verified_stopped');
  assert.equal(h.inventory.read(runningProcess.identity.slotNonce)?.publishReady, undefined);
});

void test('F-03 cancellation polling fails closed after three consecutive read errors', async t => {
  let heartbeat = 0;
  const h = harness(t, { heartbeat: () => ++heartbeat });
  const proc = await running(h);
  let reads = 0;
  const stopped = await h.lifecycle.supervise(proc, undefined, () => {
    if (++reads === 3) return Promise.resolve(false);
    return Promise.reject(new Error('read unavailable'));
  });
  assert.ok('trigger' in stopped && stopped.trigger === 'heartbeat');
  assert.equal(stopped.result.outcome, 'verified_stopped');
  assert.equal(reads, 6, 'a successful read resets the consecutive failure count');
});

void test('G5S1-F-02 cleanup in the created window fences a concurrent start', async t => {
  const h = harness(t);
  const restarted = new ProcessLifecycle(h.fake.client, h.slots, h.inventory, h.config);
  await assert.rejects(h.lifecycle.start(fixtureAdmission(executionRequest()), spec, {
    afterCreate: async () => {
      assert.deepEqual((await restarted.reconcile()).map(entry => entry.outcome), ['never_started']);
    },
  }), /stale_provider_turn/);
  assert.ok(!h.fake.calls.some(call => call[0] === 'start'));
  assert.equal(h.slots.read('codex'), null);
});
