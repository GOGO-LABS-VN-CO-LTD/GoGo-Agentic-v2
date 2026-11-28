import assert from 'node:assert/strict';
import { readdir, readFile } from 'node:fs/promises';
import { join, relative } from 'node:path';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { ApplicationFailure } from '@temporalio/activity';
import { MockActivityEnvironment } from '@temporalio/testing';
import { BrainTurnOutcomeSchema } from '../../src/brain/activity.ts';
import type { BrainTurn } from '../../src/brain/activity.ts';
import type { ConnectionBroker, Sql } from '../../src/persistence/postgres.ts';
import { PostgresBrainAudit } from '../../src/persistence/brain-audit.ts';
import { createProductionBrain } from '../../src/reasoning/root.ts';
import type { BrainPorts } from '../../src/reasoning/root.ts';
import { fixtureBroker } from '../integration/pg-fixture.ts';
import { brokerOwner } from '../fixtures/broker-owner.ts';
import { genesis } from '../../src/persistence/journal.ts';
import { scopeKey } from '../../src/persistence/postgres.ts';
import { authenticate, worker } from '../contracts/fixtures.ts';
import { brainWorld, goal, runId, workflowId } from './activity-fixture.ts';
import { compositionViolations } from './composition-guard.ts';
import { harness } from './reasoning-harness.ts';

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
  assert.equal(calls, 1, 'src must call createReasoningActivity exactly once, in the production root');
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
    ['brain overridden by a later spread', source => source.replace('createReasoningActivity({ ...reasoning, store, brain })',
      'createReasoningActivity({ brain, ...reasoning, store })')],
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

void test('A3S10-F-02 the guard resolves symbols: alias, namespace, shadowing and a second call site are rejected', async () => {
  const files = await applicationFiles();
  const rootPath = 'src/reasoning/root.ts';
  const REASONING_MODULE = 'src/reasoning/activity.ts';
  const original = files.get(rootPath) ?? assert.fail('missing production root');
  const handGate = "async () => ({ kind: 'none' as const })";
  const extra: [string, Record<string, string>][] = [
    ['second call through an import alias', { 'src/reasoning/second.ts': `import { createReasoningActivity as make } from './activity.ts';
import type { RunReasoning } from '../temporal/activities.ts';
export function second(config: Parameters<typeof make>[0]): Promise<RunReasoning> {
  return make({ ...config, brain: ${handGate} });
}
` }],
    ['second call through a namespace import', { 'src/reasoning/second.ts': `import * as reasoning from './activity.ts';
export const second = (config: Parameters<typeof reasoning.createReasoningActivity>[0]) =>
  reasoning.createReasoningActivity({ ...config, brain: ${handGate} });
` }],
    ['namespace member taken by element access', { 'src/reasoning/second.ts': `import * as reasoning from './activity.ts';
export const make = reasoning['createReasoningActivity'];
` }],
    ['factory stored by shorthand', { 'src/reasoning/second.ts': `import { createReasoningActivity as make } from './activity.ts';
const factories = { make };
export const second = (config: Parameters<typeof make>[0]) => factories.make(config);` }],
    ['element access through a renamed re-export', {
      'src/reasoning/barrel.ts': "export { createReasoningActivity as build } from './activity.ts';",
      'src/reasoning/second.ts': `import * as reasoning from './barrel.ts';
export const second = (config: Parameters<typeof reasoning.build>[0]) => reasoning['build'](config);`,
    }],
    ['the factory passed around as a value', { 'src/reasoning/second.ts': `import { createReasoningActivity } from './activity.ts';
export const make = createReasoningActivity;
` }],
    ['a second, otherwise valid call site while the root exists', { 'src/reasoning/second.ts': `import { createBrainTurns } from '../brain/activity.ts';
import { createReasoningActivity } from './activity.ts';
export const second = (config: Parameters<typeof createReasoningActivity>[0], brain: Parameters<typeof createBrainTurns>[0]) =>
  createReasoningActivity({ ...config, brain: createBrainTurns(brain) });
` }],
    ['a wrapper call inside the reasoning Activity module', { [REASONING_MODULE]: (files.get(REASONING_MODULE) ?? '')
      + '\nexport const again = (config: Config) => createReasoningActivity({ ...config, brain: NO_BRAIN });\n' }],
    ['a shadowed createBrainTurns in another scope', { [rootPath]: original
      .replace("import { createBrainTurns } from '../brain/activity.ts';\n", '')
      .replace('export function createProductionBrain(', `function createBrainTurns(_config: unknown) { return ${handGate}; }\nexport function createProductionBrain(`) }],
    ['a shadowed const brain in another scope', { [rootPath]: original
      .replace('const brain = createProductionBrain(brainPorts, collector, audit, brainOptions);', `const brain = ${handGate};`)
      + `\nexport function unrelated(ports: BrainPorts, collector: ContextCollector, audit: PostgresBrainAudit) {
  const brain = createProductionBrain(ports, collector, audit);
  return brain;
}
` }],
  ];
  const accepted: string[] = [];
  for (const [name, changes] of extra) {
    for (const [path, code] of Object.entries(changes)) assert.notEqual(code, files.get(path), name + ' must change the source');
    if (!compositionViolations(new Map([...files, ...Object.entries(changes)])).violations.length) accepted.push(name);
  }
  assert.deepEqual(accepted, []);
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
  // A3S10-F-03: only the durable sink itself is accepted, never a callback that resolves without a committed row.
  const resolveOnly = { record: () => Promise.resolve() } as unknown as PostgresBrainAudit;
  class Subclass extends PostgresBrainAudit {}
  const subclass = new Subclass(scriptedBroker(() => Promise.resolve({ rows: [], rowCount: 1 })).broker, authenticate('worker'));
  for (const sink of [resolveOnly, subclass, Object.create(PostgresBrainAudit.prototype) as PostgresBrainAudit]) {
    assert.throws(() => createProductionBrain(world.ports, world.collector, sink), { message: 'brain_port_required:audit' });
  }
  assert.throws(() => { (audit as { record: unknown }).record = () => Promise.resolve(); }, TypeError);
});

void test('G2 #8 production rejects a store wired to a different collector before evidence selection', async t => {
  let foreignReads = 0;
  await assert.rejects(async () => {
    const h = await harness(t, 'investigator', { production: { broker: scriptedBroker(
      () => assert.fail('unexpected SQL')).broker, foreignStoreEvidence: () => {
      foreignReads++;
      throw new Error('foreign_store_evidence_reached');
    } } });
    await h.invoke();
  }, (error: unknown) => {
    assert.equal(foreignReads, 0, `foreign store.evidence calls: ${foreignReads}`);
    assert.match(String(error), /reasoning_external_store/);
    return true;
  });
});

void test('A3S10-F-03 through createProductionReasoning a failed audit write blocks assembly, reservation and launch', async t => {
  const cases: [string, Pick<ConnectionBroker, 'run'>][] = [
    ['write rejected', scriptedBroker(() => Promise.reject(new Error('connection refused'))).broker],
    ['broker unavailable', { run: () => Promise.reject(new Error('denial_authority_unavailable')) }],
  ];
  for (const [name, broker] of cases) {
    await t.test(name, async t2 => {
      const h = await harness(t2, 'investigator', { production: { broker } });
      h.world.state.assignments.set('builder:investigator', worker);
      // context_recovery_required/unavailable fails the Activity retryably: Temporal retries, nothing advances.
      await assert.rejects(h.invoke(), (error: unknown) => error instanceof ApplicationFailure
        && error.type === 'GOAL_ACTIVITY_UNAVAILABLE' && !error.nonRetryable);
      assert.deepEqual(h.outcomes, [], 'no outcome was committed');
      assert.deepEqual(h.calls.stages, ['selection']);
      assert.equal(h.calls.reserve, 0);
      assert.equal(h.calls.prepare, 0);
      assert.equal(h.calls.apiTurn, 0);
      assert.deepEqual([h.calls.checkpoints.length, h.calls.finish, h.world.adapter.calls.length], [0, 0, 1]);
    });
  }
  await t.test('a committed write lets the same turn proceed', async t2 => {
    const db = scriptedBroker(() => Promise.resolve({ rows: [], rowCount: 1 }));
    const h = await harness(t2, 'investigator', { production: { broker: db.broker } });
    h.world.state.assignments.set('builder:investigator', worker);
    await h.invoke();
    assert.deepEqual(h.outcomes.map(outcome => outcome.kind), ['ok']);
    assert.deepEqual(h.calls.stages, ['selection', 'assembly']);
    assert.equal(h.calls.reserve, 1);
    assert.equal(db.statements.filter(entry => entry.statement.includes('INSERT INTO v2.brain_turn_records')).length, 1);
  });
});

// A broker that models the transaction boundary: COMMIT happens only if `work` resolves, after `commitMs`.
function transactionalBroker(insertMs: number, commitMs = 0) {
  const state = { committed: 0, rolledBack: 0, statements: [] as string[] };
  const broker: Pick<ConnectionBroker, 'run'> = {
    run: async (_context, _request, work) => {
      const sql: Sql = { query: async statement => {
        state.statements.push(statement);
        if (statement.includes('INSERT')) await delay(insertMs);
        return { rows: [], rowCount: 1 };
      } };
      let result: Awaited<ReturnType<typeof work>>;
      try {
        result = await work(sql);
      } catch (error) {
        state.rolledBack++;
        throw error;
      }
      await delay(commitMs);
      state.committed++;
      return result;
    },
  };
  return { broker, state };
}

const recordBinding = Object.freeze({ temporal: Object.freeze({ workflowId, runId, activityId: '1', attempt: 1 }), path: goal,
  participantId: 'builder:investigator', role: 'investigator', critiqueRequestDigest: null, deliveryAttemptId: 'attempt-1' });

void test('A3S10-F-01 the audit deadline reaches the transaction: a late write rolls back, a returned callback commits', async t => {
  await t.test('an INSERT that returns after the deadline rolls back instead of committing', async () => {
    const db = transactionalBroker(150);
    await assert.rejects(audited(db.broker, 50).record(recordBinding, { kind: 'none' }, new AbortController().signal),
      /brain_record_timeout/);
    await delay(250);
    assert.deepEqual([db.state.committed, db.state.rolledBack], [0, 1], 'no late commit after the turn saw unavailable');
  });
  await t.test('the remaining budget bounds lock waits and statements in PostgreSQL', async () => {
    const db = transactionalBroker(0);
    await audited(db.broker, 400).record(recordBinding, { kind: 'none' }, new AbortController().signal);
    const insert = db.state.statements.findIndex(statement => statement.includes('INSERT'));
    const bound = db.state.statements.findIndex(statement => statement.includes("set_config('lock_timeout'")
      && statement.includes("set_config('statement_timeout'"));
    assert.ok(bound >= 0 && bound < insert, 'lock_timeout and statement_timeout are set before the INSERT');
  });
  await t.test('a broker that resolves without running the write has not recorded anything', async () => {
    const skipping: Pick<ConnectionBroker, 'run'> = { run: () => Promise.resolve(undefined as never) };
    await assert.rejects(audited(skipping).record(recordBinding, { kind: 'none' }, new AbortController().signal),
      /brain_record_not_committed/);
  });
  await t.test('an ACK inside the client budget confirms COMMIT', async () => {
    const db = transactionalBroker(0, 10);
    await audited(db.broker, 250).record(recordBinding, { kind: 'none' }, new AbortController().signal);
    assert.deepEqual([db.state.committed, db.state.rolledBack], [1, 0]);
  });
});

void test('A3S10-F-07 a blocked event loop cannot commit an expired write', async () => {
  const commands: string[] = [];
  const broker: Pick<ConnectionBroker, 'run'> = { run: async (_context, _request, work) => {
    try {
      const result = await work({ query: statement => {
        if (statement.includes('INSERT')) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 100);
        return Promise.resolve({ rows: [], rowCount: 1 });
      } });
      commands.push('COMMIT');
      return result;
    } catch (error) {
      commands.push('ROLLBACK');
      throw error;
    }
  } };
  await assert.rejects(audited(broker, 30).record(recordBinding, { kind: 'none' }, new AbortController().signal),
    /brain_record_timeout/);
  assert.deepEqual(commands, ['ROLLBACK']);
});

void test('A3S10-F-06 an acknowledged COMMIT past the client deadline still stops the turn', async () => {
  const broker: Pick<ConnectionBroker, 'run'> = { run: async (_context, _request, work) => {
    const result = await work({ query: () => Promise.resolve({ rows: [], rowCount: 1 }) });
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 100);
    return result;
  } };
  await assert.rejects(audited(broker, 30).record(recordBinding, { kind: 'none' }, new AbortController().signal),
    /brain_record_commit_ack_late/);
});

void test('A3S10-F-06 a lost COMMIT ACK discards the client and reconciles the exact invocation', async t => {
  for (const [receipt, code] of [
    ['matched', 'brain_record_commit_ack_lost'], ['absent', 'brain_record_commit_unknown'],
    ['different', 'brain_record_conflict'], ['unreachable', 'brain_record_commit_unknown'],
  ] as const) {
    await t.test(receipt, async () => {
      const cancelled = new AbortController();
      const releases: [number, boolean | undefined][] = [];
      const reads: unknown[][] = [];
      let connections = 0;
      const broker = fixtureBroker({ end: () => Promise.resolve(), connect: () => {
        const number = ++connections;
        return Promise.resolve({
          release: destroy => { releases.push([number, destroy]); },
          query(statement, parameters = []) {
            if (number === 1 && statement === 'COMMIT') {
              if (receipt === 'matched') cancelled.abort();
              return new Promise(() => undefined);
            }
            if (statement.includes('SELECT delivery_attempt_id, body')) {
              assert.equal(number, 2);
              reads.push(parameters);
              if (receipt === 'unreachable') return new Promise(() => undefined);
              const rows = receipt === 'absent' ? [] : [{ delivery_attempt_id: receipt === 'different' ? 'other' : 'attempt-1',
                body: { kind: 'none' } }];
              return Promise.resolve({ rows, rowCount: rows.length });
            }
            return Promise.resolve({ rows: [{ ready: true }], rowCount: 1 });
          },
        });
      } }, { head: () => Promise.resolve(genesis) });
      const audit = new PostgresBrainAudit(broker, brokerOwner, 80);
      const watchdog = new AbortController();
      const fallback = delay(1000, 'test_watchdog', { signal: watchdog.signal });
      const error = await Promise.race([audit.record(recordBinding, { kind: 'none' }, cancelled.signal)
        .then(() => 'resolved', (e: Error) => e.message), fallback]).finally(() => watchdog.abort());
      assert.equal(error, code);
      assert.deepEqual(reads, [[scopeKey(goal.scope), goal.goalId, workflowId, runId, '1', 1, recordBinding.participantId]]);
      assert.deepEqual(releases, [[1, true], [2, receipt === 'unreachable']]);
    });
  }
});

void test('A3S10-F-06 an unacknowledged write stops reasoning before assembly and launch', { timeout: 2000 }, async t => {
  const db = transactionalBroker(0, 250);
  const h = await harness(t, 'investigator', { production: { broker: db.broker, auditTimeoutMs: 50 } });
  h.world.state.assignments.set('builder:investigator', worker);
  await assert.rejects(h.invoke(), (error: unknown) => error instanceof ApplicationFailure && error.type === 'GOAL_ACTIVITY_UNAVAILABLE');
  assert.deepEqual(h.calls.stages, ['selection']);
  assert.deepEqual([h.calls.reserve, h.calls.prepare, h.calls.apiTurn], [0, 0, 0]);
});
