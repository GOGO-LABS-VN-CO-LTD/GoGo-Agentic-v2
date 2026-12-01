import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import type { TestContext } from 'node:test';
import { provenanceManifest } from '../../src/context/collection.ts';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import { Effects } from '../../src/persistence/effects.ts';
import { PolicyDenied } from '../../src/persistence/policy.ts';
import { withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, DenialAuthority } from '../../src/persistence/postgres.ts';
import { disableSkillVersion, publishSkillVersion } from '../../src/persistence/skill-versions.ts';
import { authorizeReasoningEvidence } from '../../src/reasoning/activity.ts';
import { ReasoningStore } from '../../src/reasoning/store.ts';
import { gogo, hash } from '../contracts/fixtures.ts';
import { fixtureBroker, fixtureDispatchCheck } from './pg-fixture.ts';
import { closeWindow, openWindow, reasoningFixture, seedReasoningScope } from './reasoning-fixture.ts';

export async function skillVersionCases(t: TestContext, admin: ConnectionPool, app: ConnectionPool, journal: DenialAuthority) {
  const scopeA = { ...gogo, productId: 'skill-pin-a' };
  const scopeB = { ...gogo, productId: 'skill-pin-b' };
  const v1 = hash;
  const v2 = sha256('reasoning skill v2');
  const broker = fixtureBroker(app, journal);

  async function prepare(st: TestContext, scope: typeof scopeA, goalId: string, upgrade = false) {
    const bindings = await seedReasoningScope(admin, scope, journal);
    const f = await reasoningFixture(admin, broker, bindings, goalId);
    const original = await f.begin();
    if (upgrade) assert.equal(await publishSkillVersion(admin, scope, v2), true);
    await openWindow(admin, scope, f.window);
    st.after(async () => {
      await closeWindow(admin, scope, f.window);
      await f.retireClaim();
    });
    const anchor = f.anchor();
    const claim = { trigger: anchor.cursor, generation: 1, incidentId: randomUUID() };
    assert.equal((await f.order.claim({ ...anchor, turn: claim })).status, 'ready');
    const { path, sequence, workerContext, window } = f;
    const store = new ReasoningStore(broker, workerContext, f.collector, f.encryption, f.artifact.keyId, f.commands);
    const loaded = await store.load(path, sequence, true, claim);
    assert.equal(loaded?.kind, 'ready');
    const { turn, skillDigests } = loaded;
    assert.deepEqual(skillDigests, [v1]);
    assert.equal(turn.args.role, original.args.role);
    const signal = AbortSignal.timeout(60_000);
    const manifest = await store.evidence(path, turn.args, 'assembly', signal, provenanceManifest);
    const manifestDigest = canonicalDigest(manifest);
    const nonce = randomUUID();
    assert.equal(await store.reserve(path, sequence, window, turn, nonce, manifestDigest, claim), true);
    const resolve = authorizeReasoningEvidence(store, async (...args) => {
      const { rows } = await args[4].sql.query(`SELECT row_security_active('v2.skill_versions'::regclass) AS rls`);
      assert.deepEqual(rows, [{ rls: true }]);
      return f.resolve(...args);
    }, turn, window, manifestDigest, nonce, signal, undefined, claim);
    const dispatcher = new Effects(broker, resolve, f.resolvePlanDigests, f.effectPolicy, fixtureDispatchCheck({
      ...f.snapshot, reasoningTrigger: claim.trigger,
      recovery: { kind: 'Active', generation: claim.generation, parkGeneration: 0, turn: claim },
    }));
    let calls = 0;
    const dispatch = () => dispatcher.dispatch(workerContext, turn.intent, turn.attempt, turn.args, attempt => {
      assert.deepEqual(attempt, original.attempt);
      calls++;
      return Promise.resolve({ kind: 'single_match', receipt: f.input.ref });
    }, { prePlan: loaded.prePlan });
    const receipt = async () => {
      const { rows } = await withConnection(admin, sql => sql.query(`SELECT p.body->'skillDigests' AS pins,
        a.action_id, a.attempt_id, a.invocation_id, a.started_at
        FROM v2.plan_versions p
        JOIN v2.action_intents i USING (scope_id,goal_id,plan_id)
        LEFT JOIN v2.delivery_attempts a ON
          (a.scope_id,a.goal_id,a.plan_id,a.task_id,a.run_id,a.action_id) =
          (i.scope_id,i.goal_id,i.plan_id,i.task_id,i.run_id,i.action_id)
          AND a.attempt_id=$6
        WHERE (p.scope_id,p.goal_id,p.plan_id,p.digest,i.action_id)=($1,$2,$3,$4,$5)
          AND i.body->>'planDigest'=p.digest`,
      [...f.keys, original.intent.path.planId, original.intent.planDigest, original.intent.logicalActionId, original.attempt.deliveryAttemptId]));
      assert.equal(rows.length, 1);
      const [row] = rows;
      assert.ok(row);
      assert.deepEqual(row.pins, [v1]);
      st.diagnostic(JSON.stringify({ ...row, preparedAttempt: original.attempt.deliveryAttemptId, calls }));
      return row;
    };
    return { dispatch, receipt, f, original, calls: () => calls };
  }

  async function assertStarted(c: Awaited<ReturnType<typeof prepare>>) {
    assert.equal(await c.dispatch(), 'confirmed');
    const row = await c.receipt();
    assert.equal(row.action_id, c.original.intent.logicalActionId);
    assert.equal(row.attempt_id, c.original.attempt.deliveryAttemptId);
    assert.equal(row.invocation_id, c.original.invocation.invocationId);
    assert.ok(row.started_at instanceof Date);
    assert.equal(c.calls(), 1);
  }

  await t.test('#38 DoD 3.01 published v2 leaves the reloaded action and started attempt pinned to v1', async st => {
    const c = await prepare(st, scopeA, 'skill-upgrade', true);
    const { rows } = await broker.run(c.f.workerContext, { purpose: 'command', action: 'read' },
      sql => sql.query('SELECT skill_digest,enabled FROM v2.skill_versions WHERE scope_id=$1 ORDER BY skill_digest', [c.f.keys[0]]));
    assert.deepEqual(rows, [v1, v2].sort().map(skill_digest => ({ skill_digest, enabled: true })));
    await assertStarted(c);
  });

  await t.test('#38 DoD 3.02 committed disable fences the prepared attempt and preserves the other scope', async st => {
    const a = await prepare(st, scopeA, 'skill-disable');
    assert.equal(await disableSkillVersion(admin, scopeA, v1), true);
    const outcome = await a.dispatch().catch((error: unknown) => error);
    const row = await a.receipt();
    await closeWindow(admin, scopeA, a.f.window);
    await a.f.retireClaim();
    const b = await prepare(st, scopeB, 'skill-peer');
    await assertStarted(b);
    assert.equal(a.calls(), 0, 'disabled pin must permit zero new starts');
    assert.equal(row.started_at, null);
    assert.ok(outcome instanceof PolicyDenied);
    const { rows } = await withConnection(admin, sql => sql.query(`SELECT outcome,code FROM v2.policy_decisions
      WHERE decision_id=$1`, [outcome.decisionId]));
    assert.deepEqual(rows, [{ outcome: 'deny', code: 'reasoning_skill_pin_disabled' }]);
  });
}
