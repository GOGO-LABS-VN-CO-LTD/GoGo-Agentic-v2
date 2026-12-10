import assert from 'node:assert/strict';
import { test } from 'node:test';
import { canonicalDigest, planDigest } from '../../src/contracts/digests.ts';
import type { UsageLedgerRecord } from '../../src/contracts/usage.ts';
import { UsageLedgerRecordSchema } from '../../src/contracts/usage.ts';
import type { Sql } from '../../src/persistence/postgres.ts';
import type { CritiqueRequest } from '../../src/planning/critique.ts';
import { evidence, planAuthority } from '../contracts/fixtures.ts';
import { challenger, fixtureAuthor, materialCritique } from '../fixtures/critique.ts';

void test('#383 Astra F-04 preserves N, charges N+1 once per turn, and persists nothing on exhausted headroom', async () => {
  const parent = planAuthority().plan;
  const path = { ...parent.path, planId: 'successor' };
  const plan = { ...parent, path, tasks: parent.tasks.map(task => ({ ...task, path: { ...path, taskId: task.path.taskId } })) };
  const previous = fixtureAuthor(parent).usage;
  const records: UsageLedgerRecord[] = [previous];
  const invocations = new Map<string, unknown>();
  let remaining = 0;
  const run = async <T>(work: (sql: Sql) => Promise<T>) => {
    const pending = new Map(invocations);
    const entries: typeof records = [];
    const sql: Sql = { query(statement, parameters = []) {
      const invocationId = String(parameters[1]);
      let rows: Record<string, unknown>[] = [];
      let rowCount = 1;
      if (statement.startsWith('INSERT INTO v2.usage_reservations')) pending.set(invocationId, parameters[8]);
      else if (statement.startsWith('SELECT body FROM v2.usage_reservations')) rows = [{ body: pending.get(invocationId) }];
      else if (statement.startsWith('INSERT INTO v2.usage_ledger')) entries.push(UsageLedgerRecordSchema.parse(parameters[10]));
      else {
        assert.match(statement, /^SELECT v2.reserve_g3/u);
        assert.deepEqual(parameters, ['window', invocationId, 0]);
        rows = [{ allowed: remaining > 0 }];
        rowCount = rows.length;
      }
      return Promise.resolve({ rows, rowCount });
    } };
    const result = await work(sql);
    for (const [id, invocation] of pending) invocations.set(id, invocation);
    for (const entry of entries) if (entry.kind === 'reservation') remaining--;
    records.push(...entries);
    return result;
  };
  const request: CritiqueRequest = {
    plan, planDigest: planDigest(plan), turnId: canonicalDigest('successor-ba'), profile: 'standard', slot: 'ba',
    review: [{ discipline: 'ba', focus: ['requirements'] }], route: challenger, skillDigest: canonicalDigest('skill'),
    freshSession: true, readOnly: true, requirements: { acceptance: [], contracts: [] },
    evidence: [{ scope: plan.path.scope, brain: 'fixture', ref: evidence }], manifestDigest: canonicalDigest('manifest'),
  };
  await assert.rejects(materialCritique(run, 'window', request), /g3_window_exhausted/u);
  assert.deepEqual(records, [previous]);
  assert.equal(invocations.size, 0);

  remaining = 1;
  const { receipt } = await materialCritique(run, 'window', request);
  assert.deepEqual(records[0], previous);
  assert.deepEqual(records.slice(1).map(({ kind }) => kind), ['reservation', 'settlement']);
  assert.equal(invocations.size, 1);
  for (const record of records.slice(1)) {
    assert.equal(record.invocation.invocationId, receipt.invocationId);
    assert.deepEqual(record.invocation.work, { kind: 'planning', planningWorkId: plan.path.planId, goalId: plan.path.goalId });
    assert.equal(record.invocation.phase, 'critique');
  }
});
