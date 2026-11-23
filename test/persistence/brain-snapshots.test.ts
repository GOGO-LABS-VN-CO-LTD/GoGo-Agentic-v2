import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { ScopedEvidence } from '../../src/context/collection.ts';
import { sha256 } from '../../src/contracts/digests.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import type { Scope } from '../../src/contracts/scope.ts';
import { freezePartition, PostgresBrainSnapshots, recordOrigin } from '../../src/persistence/brain-snapshots.ts';
import { scopeKey, transaction } from '../../src/persistence/postgres.ts';
import type { Connection, ConnectionBroker, Sql } from '../../src/persistence/postgres.ts';
import { gogo, organization, productB } from '../contracts/fixtures.ts';

// Unit level (no database): the store's classification and partition filtering over canned rows.
// Real PostgreSQL coverage is test/integration/brain-snapshots.ts.
const path = { scope: gogo, goalId: 'goal-s6a2' };
const ref = (name: string, scope: Scope = gogo): ScopedEvidence => ({ scope, brain: 'brain-1', ref: { evidenceId: name, revision: 1, digest: sha256(name) } });
const originRow = (item: ScopedEvidence, origin: string, digest = item.ref.digest) => ({ evidence_scope_id: scopeKey(item.scope),
  brain_id: item.brain, evidence_id: item.ref.evidenceId, revision: String(item.ref.revision), digest, origin });
const search = { text: 'q', mode: 'citations', limit: 4 };
const context = {} as TenantContext;

function broker(origins: Record<string, unknown>[], partitions: Record<string, unknown>[], seen: { statements: string[]; params: unknown[][] } = { statements: [], params: [] }) {
  const sql: Sql = { query: (statement, params = []) => {
    seen.statements.push(statement);
    seen.params.push(params);
    if (statement.includes('goal_evidence_origins') && statement.includes('brain_turn_snapshots')) {
      return Promise.resolve({ rows: [{ origins, partitions }], rowCount: 1 });
    }
    return Promise.resolve({ rows: statement.includes('goal_evidence_origins') ? origins : partitions, rowCount: 0 });
  } };
  const value: Pick<ConnectionBroker, 'run'> = { run: (_context, _request, work) => work(sql) };
  return value;
}

void test('S6a-2 store: only direct with the same digest is not Brain-derived; unknown, retrieval and mismatch are', async () => {
  const [direct, retrieval, mismatch, unknown] = [ref('d'), ref('r'), ref('m'), ref('u')];
  const seen = { statements: [] as string[], params: [] as unknown[][] };
  const store = new PostgresBrainSnapshots(broker([originRow(direct, 'direct'), originRow(retrieval, 'brain_retrieval'),
    originRow(mismatch, 'direct', sha256('other'))], [], seen), context);
  const resolution = await store.resolve(path, [direct, retrieval, mismatch, unknown], new AbortController().signal);
  assert.deepEqual(resolution, []);
  assert.deepEqual([direct, retrieval, mismatch, unknown].map(item => store.derived(item, resolution)), [false, true, true, true]);
  assert.equal(store.derived(ref('d'), resolution), true, 'an equal copy was never resolved');
  // One read, bound to the exact Goal and to the turn's refs.
  assert.equal(seen.statements.length, 1, 'origins and partitions share one PostgreSQL statement snapshot');
  assert.deepEqual(seen.params[0]!.slice(0, 2), [scopeKey(gogo), path.goalId]);
  assert.deepEqual(JSON.parse(seen.params[0]![2] as string), [direct, retrieval, mismatch, unknown]
    .map(item => ({ s: scopeKey(item.scope), b: item.brain, e: item.ref.evidenceId, r: 1 })));
});

void test('S6a-2 store: partitions keep only refs in the turn, drop empty ones and restore the Brain scope', async () => {
  const [p1, p2, p3] = [ref('p1'), ref('p2'), ref('p3')];
  const orgRef = ref('o1', organization);
  const store = new PostgresBrainSnapshots(broker([], [
    { brain_scope_id: scopeKey(gogo), brain_id: 'brain-1', purpose: 'reason-read', body: { search, refs: [p1, p2] } },
    { brain_scope_id: scopeKey(productB), brain_id: 'brain-1', purpose: 'reason-read', body: { search, refs: [ref('b1', productB)] } },
    { brain_scope_id: scopeKey(organization), brain_id: 'brain-1', purpose: 'reason-read', body: { search, refs: [orgRef] } },
  ]), context);
  const snapshot = await store.resolve(path, [ref('p1'), p3, ref('o1', organization)], new AbortController().signal);
  assert.deepEqual(snapshot, [
    { brain: 'brain-1', brainScope: gogo, purpose: 'reason-read', search, refs: [p1] },
    { brain: 'brain-1', brainScope: organization, purpose: 'reason-read', search, refs: [orgRef] },
  ]);
});

void test('S6a-2 store: a read error or a malformed row throws, never "no Brain evidence"', async () => {
  const failing: Pick<ConnectionBroker, 'run'> = { run: () => Promise.reject(new Error('read_failed')) };
  await assert.rejects(new PostgresBrainSnapshots(failing, context).resolve(path, [ref('a')], new AbortController().signal), /read_failed/);
  await assert.rejects(new PostgresBrainSnapshots(broker([{ ...originRow(ref('a'), 'unknown_kind') }], []), context)
    .resolve(path, [ref('a')], new AbortController().signal));
  await assert.rejects(new PostgresBrainSnapshots(broker([], [{ brain_scope_id: 'organization|x|y|z|extra', brain_id: 'brain-1',
    purpose: 'reason-read', body: { search, refs: [ref('a')] } }]), context).resolve(path, [ref('a')], new AbortController().signal),
  /brain_snapshot_scope_invalid/);
  const aborted = new AbortController();
  aborted.abort(new Error('stopped'));
  await assert.rejects(new PostgresBrainSnapshots(broker([], []), context).resolve(path, [ref('a')], aborted.signal), /stopped/);
});

void test('S6a-2 writers refuse to run outside a transaction', async () => {
  const sql: Sql = { query: () => assert.fail('no statement outside a transaction') };
  await assert.rejects(recordOrigin(sql, path, ref('a'), 'direct'), /policy_transaction_required/);
  await assert.rejects(freezePartition(sql, path, { brain: 'brain-1', brainScope: gogo, purpose: 'p', search, refs: [ref('a')] }),
    /policy_transaction_required/);
});

void test('S6a-2 recordOrigin preserves an equal row and rejects a conflicting row', async () => {
  const item = ref('origin');
  const statements: string[] = [];
  const connection: Connection = {
    release() {},
    query(statement) {
      statements.push(statement);
      if (statement.includes('SELECT digest, origin FROM v2.goal_evidence_origins')) {
        return Promise.resolve({ rows: [{ digest: item.ref.digest, origin: 'direct' }], rowCount: 1 });
      }
      return Promise.resolve({ rows: [], rowCount: null });
    },
  };
  await transaction(connection, sql => recordOrigin(sql, path, item, 'direct'));
  assert.equal(statements.filter(statement => statement.includes('INSERT INTO v2.goal_evidence_origins')).length, 0);
  await assert.rejects(transaction(connection, sql => recordOrigin(sql, path, item, 'brain_retrieval')),
    /evidence_origin_conflict/);
  assert.equal(statements.filter(statement => statement.includes('INSERT INTO v2.goal_evidence_origins')).length, 0);
});

void test('S6a-2 freezePartition poisons the transaction when its conflict is caught by the caller', async () => {
  const conflict = ref('conflict');
  const statements: string[] = [];
  const connection: Connection = {
    release() {},
    query(statement, params = []) {
      statements.push(statement);
      if (statement.includes('SELECT digest, origin FROM v2.goal_evidence_origins') && params[4] === conflict.ref.evidenceId) {
        return Promise.resolve({ rows: [{ digest: conflict.ref.digest, origin: 'direct' }], rowCount: 1 });
      }
      return Promise.resolve({ rows: [], rowCount: statement.startsWith('INSERT') ? 1 : null });
    },
  };
  await assert.rejects(transaction(connection, async sql => {
    try {
      await freezePartition(sql, path, {
        brain: 'brain-1', brainScope: gogo, purpose: 'p', search, refs: [ref('inserted-first'), conflict],
      });
    } catch (error) {
      assert.match(String(error), /evidence_origin_conflict/);
    }
  }), /evidence_origin_conflict/);
  assert.equal(statements.at(-1), 'ROLLBACK');
  assert.ok(!statements.includes('COMMIT'));
});

void test('S6a-2 same ref object reused by overlapping Goals stays fail-closed', async () => {
  const shared = ref('shared');
  const direct = originRow(shared, 'direct');
  const value: Pick<ConnectionBroker, 'run'> = {
    run: (_context, _request, work) => work({ query: (statement, params = []) => {
      const origins = params[1] === 'goal-direct' ? [direct] : [];
      if (statement.includes('goal_evidence_origins') && statement.includes('brain_turn_snapshots')) {
        return Promise.resolve({ rows: [{ origins, partitions: [] }], rowCount: 1 });
      }
      return Promise.resolve({ rows: statement.includes('goal_evidence_origins') ? origins : [], rowCount: 0 });
    } }),
  };
  const store = new PostgresBrainSnapshots(value, context);
  const missing = await store.resolve({ scope: gogo, goalId: 'goal-missing' }, [shared], new AbortController().signal);
  const found = await store.resolve({ scope: gogo, goalId: 'goal-direct' }, [shared], new AbortController().signal);
  assert.equal(store.derived(shared, found), false);
  assert.equal(store.derived(shared, missing), true, 'reuse cannot downgrade the missing-origin Goal to direct');
});

void test('S6a-2 same Goal retry reclassifies a shared ref without changing the first resolution', async () => {
  const shared = ref('retry');
  const rows: Record<string, unknown>[] = [];
  const store = new PostgresBrainSnapshots(broker(rows, []), context);
  const signal = new AbortController().signal;
  const first = await store.resolve(path, [shared], signal);
  rows.push(originRow(shared, 'direct'));
  const retry = await store.resolve(path, [shared], signal);
  assert.equal(store.derived(shared, retry), false, 'retry sees the matching direct row');
  assert.equal(store.derived(shared, first), true, 'earlier resolution still sees a missing origin');
});
