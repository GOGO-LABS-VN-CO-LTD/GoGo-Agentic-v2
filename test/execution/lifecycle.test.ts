// Unit tests with a scripted Docker client. Real Docker behaviour is proven only by the
// integration-g5-stop shard (test/integration/execution-stop.test.ts).
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import type { DockerClient } from '../../src/launcher/docker.ts';
import { ProviderSlots } from '../../src/launcher/slots.ts';
import { ExecutionInventory } from '../../src/execution/internal/inventory.ts';
import { boundedLimits, ProcessLifecycle, redactOutput, SLOT_LABEL } from '../../src/execution/internal/process-lifecycle.ts';
import { executionRequest, fixtureAdmission, gogoTenant, productBTenant } from './fixtures.ts';

type Result = Awaited<ReturnType<DockerClient>>;
type Container = { id: string; labels: Record<string, string>; running: boolean; startedAt: string; exitCode: number; done?: (r: Result) => void };
const image = `sha256:${'a'.repeat(64)}`;
const bootId = '0d4f7a9e-1111-4c2b-9a3e-5f6a7b8c9d0e';
const limits = { startMs: 1_000, graceMs: 100, verifyMs: 1_000, heartbeatMs: 100, runMs: 60_000 };
const ok = (output = ''): Result => ({ code: 0, output, interrupted: false, stderr: '' });

function daemon(faults: { create?: 'interrupted' | 'reject'; signal?: number; signalExits?: boolean; rmLost?: boolean; rmAckLost?: boolean; ignoreTerm?: boolean } = {}) {
  const containers = new Map<string, Container>();
  const calls: string[][] = [];
  const stop = (c: Container, code: number) => {
    c.running = false;
    c.exitCode = code;
    c.done?.(ok('{"type":"fixture"}'));
  };
  const client: DockerClient = (argv) => {
    calls.push([...argv]);
    const [command, ...rest] = argv;
    if (command === 'info') return Promise.resolve(ok('daemon-1\n'));
    if (command === 'create') {
      if (faults.create === 'interrupted') return Promise.resolve({ code: null, output: '', interrupted: true });
      if (faults.create === 'reject') return Promise.resolve({ code: 125, output: '', interrupted: false, stderr: 'rejected' });
      const labels = Object.fromEntries(rest.flatMap((value, i) => rest[i - 1] === '--label' ? [value.split('=') as [string, string]] : []));
      const id = randomUUID().replaceAll('-', '').padEnd(64, '0');
      containers.set(id, { id, labels, running: false, startedAt: '0001-01-01T00:00:00Z', exitCode: 0 });
      return Promise.resolve(ok(id + '\n'));
    }
    if (command === 'container' && rest[0] === 'ls') {
      const [key, value] = (rest.at(-1) ?? '').split(/=(.*)/s);
      const found = [...containers.values()].filter(c => key === 'id' ? c.id === value : `${SLOT_LABEL}=${c.labels[SLOT_LABEL]}` === value);
      return Promise.resolve(ok(found.map(c => c.id).join('\n')));
    }
    const c = containers.get(argv.at(command === 'container' || command === 'kill' ? -1 : command === 'start' ? 2 : 1) ?? '');
    if (command === 'container' && rest[0] === 'inspect') {
      if (!c) return Promise.resolve({ code: 1, output: '', interrupted: false, stderr: 'Error: No such container' });
      return Promise.resolve(ok(JSON.stringify([{ Id: c.id, Image: image, Name: '/x', Config: { Labels: c.labels },
        State: { Running: c.running, ExitCode: c.exitCode, StartedAt: c.startedAt } }])));
    }
    if (!c) return Promise.resolve({ code: 1, output: '', interrupted: false, stderr: 'missing' });
    if (command === 'start') {
      c.running = true;
      c.startedAt = new Date().toISOString();
      return new Promise(resolve => { c.done = resolve; });
    }
    if (command === 'exec' && argv.includes('state')) {
      return Promise.resolve(ok(JSON.stringify({ identity: { pid: 7, pgid: 7, processStart: '123', bootId },
        readiness: null, workloadReady: true, heartbeat: { sequence: calls.length }, exit: null })));
    }
    if (command === 'exec' && argv.includes('signal')) {
      const code = faults.signal ?? 0;
      if ((code === 0 || faults.signalExits) && !faults.ignoreTerm) stop(c, 0);
      return Promise.resolve({ code, output: '', interrupted: false });
    }
    if (command === 'exec' && argv.includes('inventory')) return Promise.resolve(ok('[{"pid":1,"ppid":0,"pgid":1,"start":"1"}]'));
    if (command === 'kill') {
      stop(c, 137);
      return Promise.resolve(ok());
    }
    if (command === 'container' && rest[0] === 'rm') {
      if (faults.rmLost) return Promise.resolve({ code: null, output: '', interrupted: true });
      containers.delete(c.id);
      // The daemon removed the container but the acknowledgement never reached the client.
      if (faults.rmAckLost) return Promise.resolve({ code: null, output: '', interrupted: true });
      return Promise.resolve(ok());
    }
    return Promise.resolve({ code: 1, output: '', interrupted: false });
  };
  return { client, calls, containers };
}

function harness(t: { after(fn: () => void): void }, faults?: Parameters<typeof daemon>[0]) {
  const dir = mkdtempSync(join(tmpdir(), 'g5-unit-'));
  const slots = new ProviderSlots(join(dir, 'slots.sqlite'));
  const inventory = new ExecutionInventory(join(dir, 'inventory'));
  const fake = daemon(faults);
  t.after(() => { slots.close(); rmSync(dir, { recursive: true, force: true }); });
  const config = { image, hostId: 'unit-host', bootId, daemonId: 'daemon-1', limits };
  return { dir, slots, inventory, fake, config, lifecycle: new ProcessLifecycle(fake.client, slots, inventory, config) };
}
const spec = { tenant: gogoTenant, argv: ['node', '/opt/g5-fixture/g5-workload.ts', 'graceful'] };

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
  assert.ok(result.outcome === 'verified_stopped' && result.signal === 'none', JSON.stringify(result));
  assert.ok(!h.fake.calls.some(call => call[0] === 'kill'));
  assert.equal(h.slots.read('codex'), null);
});

void test('G5 unit: TERM-ignoring workload escalates to KILL, then exit and removal readback release the slot', async t => {
  const h = harness(t, { ignoreTerm: true });
  const outcome = await h.lifecycle.start(fixtureAdmission(executionRequest()), spec);
  assert.ok(outcome.kind === 'running');
  const result = await h.lifecycle.stop(outcome.process);
  assert.ok(result.outcome === 'verified_stopped' && result.signal === 'KILL' && result.observation.exitCode === 137);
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
});
