import assert from 'node:assert/strict';
import { readdir, readFile } from 'node:fs/promises';
import { join, relative } from 'node:path';
import { test } from 'node:test';
import { MockActivityEnvironment } from '@temporalio/testing';
import { BrainTurnOutcomeSchema } from '../../src/brain/activity.ts';
import type { BrainTurn } from '../../src/brain/activity.ts';
import type { ConnectionBroker, Sql } from '../../src/persistence/postgres.ts';
import { PostgresBrainAudit } from '../../src/persistence/brain-audit.ts';
import { createProductionBrain } from '../../src/reasoning/root.ts';
import type { BrainPorts } from '../../src/reasoning/root.ts';
import { authenticate } from '../contracts/fixtures.ts';
import { brainWorld, goal, runId, workflowId } from './activity-fixture.ts';
import { compositionViolations } from './composition-guard.ts';

const root = join(import.meta.dirname, '../..');

async function sources(directory: string): Promise<string[]> {
  const entries = await readdir(directory, { withFileTypes: true });
  const nested = await Promise.all(entries.map(entry => entry.isDirectory()
    ? sources(join(directory, entry.name)) : Promise.resolve(entry.name.endsWith('.ts') ? [join(directory, entry.name)] : [])));
  return nested.flat();
}

async function applicationFiles() {
  return new Map(await Promise.all((await sources(join(root, 'src')))
    .map(async file => [relative(root, file), await readFile(file, 'utf8')] as const)));
}

void test('S10 every createReasoningActivity call in src passes createBrainTurns, and there is a production root', async () => {
  const files = await applicationFiles();
  const { calls, violations } = compositionViolations(files);
  assert.ok(calls >= 1, 'src has no production composition root for the reasoning Activity');
  assert.deepEqual(violations, []);
});

void test('S10 the guard rejects an opt-out, a hand-written gate and an override of brain', async () => {
  const files = await applicationFiles();
  const path = 'src/reasoning/root.ts';
  const original = files.get(path) ?? assert.fail('missing production root');
  const mutants: [string, (source: string) => string][] = [
    ['NO_BRAIN opt-out', source => source.replace('const brain = createProductionBrain(brainPorts, collector, audit, brainOptions);',
      'const brain = NO_BRAIN;')],
    ['hand-written gate', source => source.replace('const brain = createProductionBrain(brainPorts, collector, audit, brainOptions);',
      "const brain = async () => ({ kind: 'none' as const });")],
    ['brain overridden by a later spread', source => source.replace('createReasoningActivity({ ...reasoning, brain })',
      'createReasoningActivity({ brain, ...reasoning })')],
    ['gate factory that does not return createBrainTurns', source => source.replace('  return createBrainTurns({',
      "  if (ports) return async () => ({ kind: 'none' as const });\n  return createBrainTurns({")],
  ];
  for (const [name, mutate] of mutants) {
    const changed = mutate(original);
    assert.notEqual(changed, original, name + ' must change the source');
    const { violations } = compositionViolations(new Map([...files, [path, changed]]));
    assert.equal(violations.length, 1, name);
  }
});

function audited(broker: Pick<ConnectionBroker, 'run'>, timeoutMs?: number) {
  return new PostgresBrainAudit(broker, authenticate('worker'), timeoutMs);
}

function scriptedBroker(query: (statement: string, parameters: unknown[]) => Promise<{ rows: Record<string, unknown>[]; rowCount: number }>) {
  const statements: { statement: string; parameters: unknown[] }[] = [];
  const broker: Pick<ConnectionBroker, 'run'> = {
    run: (_context, request, work) => {
      assert.deepEqual(request, { purpose: 'command', action: 'read' });
      const sql: Sql = { query: (statement, parameters = []) => {
        statements.push({ statement, parameters });
        return query(statement, parameters);
      } };
      return work(sql);
    },
  };
  return { broker, statements };
}

async function productionTurn(t: { mock: { timers: { enable(options: { apis: ['Date']; now: number }): void } } },
  audit: PostgresBrainAudit, ports?: (world: ReturnType<typeof brainWorld>) => BrainPorts) {
  const world = brainWorld();
  world.state.assignments.set('builder:investigator', authenticate('worker').principal.subject);
  t.mock.timers.enable({ apis: ['Date'], now: world.state.now });
  const brain = createProductionBrain(ports ? ports(world) : world.ports, world.collector, audit);
  const turn: BrainTurn = { path: goal, role: 'investigator', critiqueRequestDigest: null, deliveryAttemptId: 'attempt-1',
    evidence: [world.evidence] };
  const outcome = BrainTurnOutcomeSchema.parse(await new MockActivityEnvironment({ workflowExecution: { workflowId, runId },
    activityId: '1', attempt: 1 }).run(brain, turn, new AbortController().signal));
  return { world, outcome };
}

void test('S10 the production root records each outcome durably before the turn uses it', async t => {
  const db = scriptedBroker(() => Promise.resolve({ rows: [], rowCount: 1 }));
  const { world, outcome } = await productionTurn(t, audited(db.broker));
  assert.equal(outcome.kind, 'ok');
  const inserts = db.statements.filter(entry => entry.statement.includes('INSERT INTO v2.brain_turn_records'));
  assert.equal(inserts.length, 1);
  assert.deepEqual(inserts[0]?.parameters.slice(2, 9), [workflowId, runId, '1', 1, 'builder:investigator', 'attempt-1', 'ok']);
  assert.deepEqual(inserts[0]?.parameters[9], outcome);
  assert.equal(world.adapter.calls.length, 1, 'one gateway-authorized search for the partition');
});

void test('S10 an audit outage, a hung database or a conflicting record fails the turn closed', async t => {
  const cases: [string, PostgresBrainAudit][] = [
    ['database outage', audited(scriptedBroker(() => Promise.reject(new Error('connection refused'))).broker)],
    ['hung database', audited(scriptedBroker(() => new Promise(() => undefined)).broker, 50)],
    ['conflicting record for the same invocation', audited(scriptedBroker(statement => Promise.resolve(statement.includes('INSERT')
      ? { rows: [], rowCount: 0 } : { rows: [{ delivery_attempt_id: 'attempt-1', body: { kind: 'none' } }], rowCount: 1 })).broker)],
  ];
  for (const [name, audit] of cases) {
    await t.test(name, async t2 => {
      const { outcome } = await productionTurn(t2, audit);
      assert.deepEqual([outcome.kind, 'reason' in outcome ? outcome.reason : undefined], ['context_recovery_required', 'unavailable']);
    });
  }
  await t.test('an identical replay of the same invocation is idempotent', async t2 => {
    let saved: unknown;
    const db = scriptedBroker((statement, parameters) => {
      if (statement.includes('INSERT')) {
        if (saved) return Promise.resolve({ rows: [], rowCount: 0 });
        saved = parameters[9];
        return Promise.resolve({ rows: [], rowCount: 1 });
      }
      return Promise.resolve({ rows: [{ delivery_attempt_id: 'attempt-1', body: saved }], rowCount: 1 });
    });
    const audit = audited(db.broker);
    assert.equal((await productionTurn(t2, audit)).outcome.kind, 'ok');
  });
});

void test('S10 the production root refuses to start without every live Brain port', () => {
  const world = brainWorld();
  const audit = audited(scriptedBroker(() => Promise.resolve({ rows: [], rowCount: 1 })).broker);
  for (const name of ['executions', 'policy', 'snapshots', 'credentials', 'routes'] as const) {
    assert.throws(() => createProductionBrain({ ...world.ports, [name]: undefined }, world.collector, audit),
      { message: `brain_port_required:${name}` });
  }
  assert.throws(() => createProductionBrain(world.ports, world.collector, { record: undefined } as unknown as PostgresBrainAudit),
    { message: 'brain_port_required:audit' });
});
