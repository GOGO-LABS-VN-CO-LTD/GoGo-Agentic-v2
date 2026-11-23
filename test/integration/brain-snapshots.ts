import assert from 'node:assert/strict';
import type { TestContext } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { MockActivityEnvironment } from '@temporalio/testing';
import { BrainTurnOutcomeSchema, createBrainTurns } from '../../src/brain/activity.ts';
import type { BrainSnapshot, BrainSnapshots, BrainTurn, BrainTurnOutcome } from '../../src/brain/activity.ts';
import type { ScopedEvidence } from '../../src/context/collection.ts';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import type { GoalPath } from '../../src/contracts/scope.ts';
import { freezePartition, PostgresBrainSnapshots, recordOrigin } from '../../src/persistence/brain-snapshots.ts';
import type { EvidenceOrigin } from '../../src/persistence/brain-snapshots.ts';
import { scopeKey, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionBroker, ConnectionPool, Sql } from '../../src/persistence/postgres.ts';

// G4 S6a-2 (design Revision 3.9 (d)): the origin and snapshot store against real PostgreSQL, fed into the real
// createBrainTurns gate. `worker` holds the command privilege in the Goal's scope; `foreign` is another scope.
export type BrainSnapshotDb = { broker: Pick<ConnectionBroker, 'run'>; admin: ConnectionPool; worker: TenantContext;
  foreign: TenantContext; path: GoalPath };

const control = { purpose: 'command', action: 'read' } as const;
const BRAIN = 'brain-s6a2';
const search = { text: 'frozen s6a2 query', mode: 'citations', limit: 8 };

export async function brainSnapshotCases(t: TestContext, db: BrainSnapshotDb) {
  const { broker, worker, foreign } = db;
  const scope = db.path.scope;
  const goal = (goalId: string): GoalPath => ({ scope, goalId });
  // A fresh object with the same content every call: the store must never key on content.
  const ref = (name: string, brain = BRAIN): ScopedEvidence =>
    ({ scope: { ...scope }, brain, ref: { evidenceId: name, revision: 1, digest: sha256(name) } });
  const partition = (refs: ScopedEvidence[], brain = BRAIN): BrainSnapshot[number] =>
    ({ brain, brainScope: scope, purpose: 'reason-read', search, refs });
  const origin = (path: GoalPath, item: ScopedEvidence, kind: EvidenceOrigin) =>
    broker.run(worker, control, sql => recordOrigin(sql, path, item, kind));
  const freeze = (path: GoalPath, value: BrainSnapshot[number]) =>
    broker.run(worker, control, sql => freezePartition(sql, path, value));
  const signal = () => new AbortController().signal;
  const rows = (table: string, goalId: string) => withConnection(db.admin, sql => sql.query(
    `SELECT * FROM v2.${table} WHERE scope_id=$1 AND goal_id=$2`, [scopeKey(scope), goalId])).then(result => result.rows);

  // The real Activity gate with every port after the snapshot check recorded and refused.
  async function turn(store: BrainSnapshots, path: GoalPath, evidence: ScopedEvidence[], critic = false) {
    const records: BrainTurnOutcome[] = [];
    const calls: string[] = [];
    const gate = createBrainTurns({
      executions: { resolve: () => { calls.push('executions'); return Promise.resolve(undefined); } },
      policy: () => { calls.push('policy'); return Promise.reject(new Error('unexpected policy call')); },
      snapshots: store, collector: {} as never, credentials: {} as never,
      routes: () => { calls.push('routes'); return Promise.reject(new Error('unexpected route call')); },
      record: (_binding, outcome) => { records.push(outcome); return Promise.resolve(); },
    });
    const input: BrainTurn = { path, role: 'investigator', critiqueRequestDigest: critic ? sha256('s6a2-critique') : null,
      deliveryAttemptId: 'attempt-s6a2', evidence };
    const outcome = BrainTurnOutcomeSchema.parse(await new MockActivityEnvironment({ workflowExecution: { workflowId: 'goal-' + 'f'.repeat(64), runId: 'run-s6a2' },
      activityId: critic ? 'critic' : 'builder', attempt: 1 }).run(gate, input, signal()));
    assert.deepEqual(records, [outcome], 'every outcome is recorded once before it is used');
    return { outcome, calls };
  }

  await t.test('S6a-2 equal evidence gives two participants the same partition and digest; refs outside it are not returned', async () => {
    const path = goal('s6a2-equal');
    await freeze(path, partition([ref('p1'), ref('p2'), ref('p3')]));
    await origin(path, ref('d1'), 'direct');
    const evidence = () => [ref('p1'), ref('p2'), ref('d1'), ref('outside')];
    const builder = new PostgresBrainSnapshots(broker, worker);
    const critic = new PostgresBrainSnapshots(broker, worker);
    const a = await builder.resolve(path, evidence(), signal());
    const b = await critic.resolve(path, evidence(), signal());
    assert.deepEqual(a, b);
    // p3 is frozen but not in this turn's evidence; d1 and `outside` are in the evidence but not in the partition.
    assert.deepEqual(a.map(item => item.refs.map(value => value.ref.evidenceId)), [['p1', 'p2']]);
    const first = await turn(builder, path, evidence());
    const second = await turn(critic, path, evidence(), true);
    assert.ok(first.outcome.kind !== 'none' && second.outcome.kind !== 'none');
    assert.equal(first.outcome.snapshotDigest, second.outcome.snapshotDigest);
    // `outside` has no origin row: it is Brain-derived and uncovered, so the turn is refused before any port.
    assert.deepEqual(first.outcome, { kind: 'context_recovery_required', snapshotDigest: first.outcome.snapshotDigest,
      reason: 'invalid', receipts: [] });
    // Without `outside` the turn passes the snapshot check and reaches the execution resolver, with the same digest.
    const covered = () => [ref('p1'), ref('p2'), ref('d1')];
    const third = await turn(new PostgresBrainSnapshots(broker, worker), path, covered());
    const fourth = await turn(new PostgresBrainSnapshots(broker, worker), path, covered(), true);
    assert.ok(third.outcome.kind !== 'none' && fourth.outcome.kind !== 'none');
    assert.equal(third.outcome.snapshotDigest, fourth.outcome.snapshotDigest);
    assert.equal(third.outcome.snapshotDigest, first.outcome.snapshotDigest);
    assert.ok(!(third.outcome.kind === 'context_recovery_required' && third.outcome.reason === 'invalid'));
    assert.ok(third.calls.includes('executions') && fourth.calls.includes('executions'));
  });

  await t.test('S6a-2 a brain_retrieval origin without a partition, or no origin row, is invalid; all direct is none', async () => {
    const path = goal('s6a2-uncovered');
    await origin(path, ref('r1'), 'brain_retrieval');
    await origin(path, ref('d1'), 'direct');
    const retrieval = await turn(new PostgresBrainSnapshots(broker, worker), path, [ref('d1'), ref('r1')]);
    assert.equal(retrieval.outcome.kind, 'context_recovery_required');
    assert.equal(retrieval.outcome.kind === 'context_recovery_required' && retrieval.outcome.reason, 'invalid');
    assert.deepEqual(retrieval.calls, []);
    const unknown = await turn(new PostgresBrainSnapshots(broker, worker), path, [ref('d1'), ref('no-row')]);
    assert.equal(unknown.outcome.kind === 'context_recovery_required' && unknown.outcome.reason, 'invalid');
    assert.deepEqual(unknown.calls, []);
    // A direct row whose digest differs from the turn's ref is not proof of a direct origin.
    const changed = { ...ref('d1'), ref: { evidenceId: 'd1', revision: 1, digest: sha256('d1-changed') } };
    const mismatch = await turn(new PostgresBrainSnapshots(broker, worker), path, [changed]);
    assert.equal(mismatch.outcome.kind === 'context_recovery_required' && mismatch.outcome.reason, 'invalid');
    const direct = await turn(new PostgresBrainSnapshots(broker, worker), path, [ref('d1')]);
    assert.deepEqual(direct.outcome, { kind: 'none' });
    assert.deepEqual(direct.calls, []);
  });

  await t.test('S6a-2 retry on the same Goal sees a newly recorded direct origin for the same object', async () => {
    const path = goal('s6a2-retry');
    const store = new PostgresBrainSnapshots(broker, worker);
    const evidence = [ref('retry')];
    const first = await turn(store, path, evidence);
    assert.equal(first.outcome.kind === 'context_recovery_required' && first.outcome.reason, 'invalid');
    await origin(path, evidence[0]!, 'direct');
    const retry = await turn(store, path, evidence);
    assert.deepEqual(retry.outcome, { kind: 'none' });
    assert.deepEqual(retry.calls, []);
  });

  await t.test('S6a-2 recordOrigin: same origin is a no-op, a different origin or digest is evidence_origin_conflict', async () => {
    const path = goal('s6a2-conflict');
    await origin(path, ref('c1'), 'direct');
    await origin(path, ref('c1'), 'direct');
    await assert.rejects(origin(path, ref('c1'), 'brain_retrieval'), /evidence_origin_conflict/);
    const changed = { ...ref('c1'), ref: { evidenceId: 'c1', revision: 1, digest: sha256('c1-changed') } };
    await assert.rejects(origin(path, changed, 'direct'), /evidence_origin_conflict/);
    assert.deepEqual((await rows('goal_evidence_origins', path.goalId)).map(row => [row.evidence_id, row.origin, row.digest]),
      [['c1', 'direct', sha256('c1')]]);
    // The same ref under another Goal is a separate row.
    await origin(goal('s6a2-conflict-other'), ref('c1'), 'brain_retrieval');
    // freezePartition poisons its transaction: catching the conflict inside the callback cannot commit its earlier inserts.
    await assert.rejects(broker.run(worker, control, async sql => {
      try {
        await freezePartition(sql, path, partition([ref('f1'), ref('c1')]));
      } catch (error) {
        assert.match(String(error), /evidence_origin_conflict/);
      }
    }), /evidence_origin_conflict/);
    assert.deepEqual(await rows('brain_turn_snapshots', path.goalId), []);
    assert.deepEqual((await rows('goal_evidence_origins', path.goalId)).map(row => row.evidence_id), ['c1']);
    // An identical re-freeze is a no-op; a different one is refused.
    await freeze(path, partition([ref('f1'), ref('f2')]));
    await freeze(path, partition([ref('f1'), ref('f2')]));
    await assert.rejects(freeze(path, partition([ref('f1')])), /brain_snapshot_conflict/);
    assert.equal((await rows('brain_turn_snapshots', path.goalId)).length, 1);
    // The writers run only inside the caller's transaction.
    await assert.rejects(withConnection(db.admin, sql => recordOrigin(sql, path, ref('x'), 'direct')), /policy_transaction_required/);
  });

  await t.test('S6a-2 concurrent first writers serialize equal and conflicting origins and partitions', async () => {
    async function overlap(first: (sql: Sql) => Promise<void>, contender: (sql: Sql) => Promise<void>, conflict?: RegExp) {
      let checkContender: Promise<void> | undefined;
      try {
        await broker.run(worker, control, async winner => {
          await first(winner);
          let contenderPid: unknown;
          const second = broker.run(worker, control, async other => {
            contenderPid = (await other.query('SELECT pg_backend_pid() AS pid')).rows[0]!.pid;
            await contender(other);
          });
          checkContender = conflict ? assert.rejects(second, conflict) : second;
          // Attach a handler immediately; finally awaits the verdict after the winner releases its locks.
          void checkContender.catch(() => undefined);
          for (let attempt = 0; attempt < 100; attempt++) {
            if (contenderPid !== undefined) {
              const { rows } = await winner.query('SELECT pg_backend_pid() = ANY(pg_blocking_pids($1)) AS blocked', [contenderPid]);
              if (rows[0]?.blocked === true) return;
            }
            await delay(20);
          }
          assert.fail('the contender never blocked on the winner transaction');
        });
      } finally {
        await checkContender;
      }
    }

    const equalOriginPath = goal('s6a2-race-origin-equal');
    const equalOrigin = ref('race-origin-equal');
    await overlap(
      sql => recordOrigin(sql, equalOriginPath, equalOrigin, 'direct'),
      sql => recordOrigin(sql, equalOriginPath, equalOrigin, 'direct'),
    );
    assert.equal((await rows('goal_evidence_origins', equalOriginPath.goalId)).length, 1);

    const conflictOriginPath = goal('s6a2-race-origin-conflict');
    const conflictOrigin = ref('race-origin-conflict');
    await overlap(
      sql => recordOrigin(sql, conflictOriginPath, conflictOrigin, 'direct'),
      sql => recordOrigin(sql, conflictOriginPath, conflictOrigin, 'brain_retrieval'),
      /evidence_origin_conflict/,
    );

    const equalPartitionPath = goal('s6a2-race-partition-equal');
    const equalPartition = partition([ref('race-partition-equal')]);
    await overlap(
      sql => freezePartition(sql, equalPartitionPath, equalPartition),
      sql => freezePartition(sql, equalPartitionPath, equalPartition),
    );
    assert.equal((await rows('brain_turn_snapshots', equalPartitionPath.goalId)).length, 1);

    const conflictPartitionPath = goal('s6a2-race-partition-conflict');
    await overlap(
      sql => freezePartition(sql, conflictPartitionPath, partition([ref('race-partition-a')])),
      sql => freezePartition(sql, conflictPartitionPath, partition([ref('race-partition-b')])),
      /brain_snapshot_conflict/,
    );
  });

  await t.test('S6a-2 memo is per object: an equal copy, another Goal and a hidden row all count as Brain-derived', async () => {
    const a = goal('s6a2-memo-a');
    const b = goal('s6a2-memo-b');
    await origin(a, ref('m1'), 'direct');
    await freeze(b, partition([ref('m1')]));
    const store = new PostgresBrainSnapshots(broker, worker);
    const fromA = ref('m1');
    const fromB = ref('m1');
    assert.equal(canonicalDigest(fromA), canonicalDigest(fromB));
    const aSnapshot = await store.resolve(a, [fromA], signal());
    assert.deepEqual(aSnapshot, []);
    assert.equal(store.derived(fromA, aSnapshot), false);
    assert.equal(store.derived(ref('m1'), aSnapshot), true, 'equal copy was never resolved');
    const bSnapshot = await store.resolve(b, [fromB, fromA], signal());
    assert.equal(bSnapshot.length, 1);
    assert.equal(store.derived(fromB, bSnapshot), true);
    assert.equal(store.derived(fromA, bSnapshot), true, 'Goal B sees its retrieval origin for the shared ref');
    assert.equal(store.derived(fromA, aSnapshot), false, 'Goal A still sees its direct origin');
    assert.equal(new PostgresBrainSnapshots(broker, worker).derived(fromA, aSnapshot), true);
    const hidden = new PostgresBrainSnapshots(broker, foreign);
    const seen = ref('m1');
    const hiddenSnapshot = await hidden.resolve(a, [seen], signal());
    assert.deepEqual(hiddenSnapshot, []);
    assert.equal(hidden.derived(seen, hiddenSnapshot), true);
    assert.deepEqual(await hidden.resolve(b, [seen], signal()), []);
  });

  await t.test('S6a-2 the store is append-only, scoped and fails closed on a read error', async () => {
    const path = goal('s6a2-rls');
    await freeze(path, partition([ref('a1')]));
    for (const write of ["UPDATE v2.goal_evidence_origins SET origin='direct'", 'DELETE FROM v2.goal_evidence_origins',
      "UPDATE v2.brain_turn_snapshots SET purpose='other'", 'DELETE FROM v2.brain_turn_snapshots']) {
      await assert.rejects(broker.run(worker, control, sql => sql.query(write)), { code: '42501' }, write);
    }
    // A foreign scope cannot write into this Goal's scope.
    await assert.rejects(broker.run(foreign, control, sql => recordOrigin(sql, path, ref('a2'), 'direct')), { code: '42501' });
    await assert.rejects(broker.run(foreign, control, sql => freezePartition(sql, path, partition([ref('a3')]))), { code: '42501' });
    const valid = ref('body');
    for (const [label, body] of [
      ['array body', []], ['string body', 'x'], ['empty object', {}],
      ['missing refs', { search }], ['missing search', { refs: [ref('body')] }],
      ['refs is not an array', { search, refs: {} }], ['search is not an object', { search: [], refs: [ref('body')] }],
      ['empty refs', { search, refs: [] }],
      ['null ref', { search, refs: [null] }],
      ['null ref after valid ref', { search, refs: [valid, null] }],
      ['missing scope', { search, refs: [{ brain: valid.brain, ref: valid.ref }] }],
      ['bad brain type', { search, refs: [{ ...valid, brain: 1 }] }],
      ['bad scope kind', { search, refs: [{ ...valid, scope: { ...scope, kind: 'other' } }] }],
      ['product without workspace', { search, refs: [{ ...valid, scope: { version: 1, kind: 'organization',
        organizationId: 'org', productId: 'product' } }] }],
      ['null scope id', { search, refs: [{ ...valid, scope: { ...scope, organizationId: null } }] }],
      ['wrong personal scope', { search, refs: [{ ...valid, scope: { ...scope, kind: 'personal_domain' } }] }],
      ['bad evidence id', { search, refs: [{ ...valid, ref: { ...valid.ref, evidenceId: 'a b' } }] }],
      ['bad digest', { search, refs: [{ ...valid, ref: { ...valid.ref, digest: 'short' } }] }],
      ['fractional revision', { search, refs: [{ ...valid, ref: { ...valid.ref, revision: 0.5 } }] }],
      ['unsafe revision', { search, refs: [{ ...valid, ref: { ...valid.ref, revision: 2 ** 53 } }] }],
      ['extra ref key', { search, refs: [{ ...valid, extra: 0 }] }],
      ['invalid query limit', { search: { ...search, limit: 0 }, refs: [valid] }],
      ['blank query text', { search: { ...search, text: '  ' }, refs: [valid] }],
      ['overlong query', { search: { ...search, text: '🌱'.repeat(8193) }, refs: [valid] }],
      ['extra body key', { search, refs: [valid], extra: 0 }],
    ] as const) {
      await assert.rejects(broker.run(worker, control, sql => sql.query(`INSERT INTO v2.brain_turn_snapshots
        (scope_id,goal_id,brain_scope_id,brain_id,purpose,body) VALUES ($1,'s6a2-check',$1,$2,'reason-read',$3::jsonb)`,
      [scopeKey(scope), BRAIN, JSON.stringify(body)])), { code: '23514', constraint: 'brain_turn_snapshot_body' }, label);
    }
    // All four ScopeSchema variants and the query length and integer boundaries are readable after INSERT.
    const { organizationId, workspaceId } = scope;
    const org = { version: 1, kind: 'organization', organizationId } as const;
    const validRefs = [org, { ...org, workspaceId }, scope, { version: 1, kind: 'personal_domain', personalDomainId: 'domain' } as const]
      .map((scope, index) => ({ ...valid, scope, ref: { ...valid.ref, revision: index === 0 ? 0 : Number.MAX_SAFE_INTEGER } }));
    const validPath = goal('s6a2-check-valid');
    const expected = validRefs.map(item => ({ brain: BRAIN, brainScope: item.scope, purpose: 'reason-read',
      search: { ...search, limit: 64, text: '🌱'.repeat(8192) }, refs: [item] }));
    for (const value of expected) await freeze(validPath, value);
    const stored = await new PostgresBrainSnapshots(broker, worker).resolve(validPath, validRefs, signal());
    assert.deepEqual(stored.map(canonicalDigest).sort(), expected.map(canonicalDigest).sort());
    await assert.rejects(broker.run(worker, control, sql => sql.query(`INSERT INTO v2.goal_evidence_origins
      (scope_id,goal_id,evidence_scope_id,brain_id,evidence_id,revision,digest,origin) VALUES ($1,'s6a2-check','k','b','e',1,$2,'other')`,
    [scopeKey(scope), sha256('e')])), { code: '23514' });
    const failing: Pick<ConnectionBroker, 'run'> = { run: () => Promise.reject(new Error('s6a2_read_failed')) };
    const store = new PostgresBrainSnapshots(failing, worker);
    const item = ref('a1');
    await assert.rejects(store.resolve(path, [item], signal()), /s6a2_read_failed/);
    assert.equal(store.derived(item, []), true);
  });
}
