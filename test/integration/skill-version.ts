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
import type { TurnRequest } from '../../src/reasoning/store.ts';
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
    const { path, sequence, workerContext } = f;
    const store = new ReasoningStore(broker, workerContext, f.collector, f.encryption, f.artifact.keyId, f.commands);
    const loaded = await store.load(path, sequence, true, claim);
    assert.equal(loaded?.kind, 'ready');
    assert.deepEqual(loaded.skillDigests, [v1]);
    assert.deepEqual(loaded.turn, original);
    return { f, original: loaded.turn, store, claim, prePlan: loaded.prePlan };
  }

  async function reserveAttempt(st: TestContext, { f, store, claim, prePlan }: Awaited<ReturnType<typeof prepare>>,
    turn: TurnRequest, beforeStart?: () => Promise<void>) {
    const { path, sequence, workerContext, window } = f;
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
    const dispatchBroker = fixtureBroker(app, journal);
    if (beforeStart) {
      const run = dispatchBroker.run.bind(dispatchBroker);
      let committed = 0;
      st.mock.method(dispatchBroker, 'run', async (...args: Parameters<typeof run>) => {
        const result = await run(...args);
        // Claim and pending proof both committed. The next transaction proves and writes the start.
        if (++committed === 2) await beforeStart();
        return result;
      });
    }
    const dispatcher = new Effects(dispatchBroker, resolve, f.resolvePlanDigests, f.effectPolicy, fixtureDispatchCheck({
      ...f.snapshot, reasoningTrigger: claim.trigger,
      recovery: { kind: 'Active', generation: claim.generation, parkGeneration: 0, turn: claim },
    }));
    let calls = 0;
    const dispatch = () => dispatcher.dispatch(workerContext, turn.intent, turn.attempt, turn.args, attempt => {
      assert.deepEqual(attempt, turn.attempt);
      calls++;
      return Promise.resolve({ kind: 'single_match', receipt: f.input.ref });
    }, { prePlan });
    const receipt = async () => {
      const { rows } = await withConnection(admin, sql => sql.query(`SELECT p.body->'skillDigests' AS pins,
        a.action_id, a.attempt_id, a.invocation_id, a.started_at
        FROM v2.plan_versions p
        JOIN v2.action_intents i USING (scope_id,goal_id,plan_id)
        JOIN v2.delivery_attempts a ON
          (a.scope_id,a.goal_id,a.plan_id,a.task_id,a.run_id,a.action_id) =
          (i.scope_id,i.goal_id,i.plan_id,i.task_id,i.run_id,i.action_id)
          AND a.attempt_id=$6
        WHERE (p.scope_id,p.goal_id,p.plan_id,p.digest,i.action_id)=($1,$2,$3,$4,$5)
          AND i.body->>'planDigest'=p.digest`,
      [...f.keys, turn.intent.path.planId, turn.intent.planDigest, turn.intent.logicalActionId, turn.attempt.deliveryAttemptId]));
      assert.equal(rows.length, 1);
      const [row] = rows;
      assert.ok(row);
      assert.deepEqual(row.pins, [v1]);
      assert.equal(row.action_id, turn.intent.logicalActionId);
      assert.equal(row.attempt_id, turn.attempt.deliveryAttemptId);
      assert.equal(row.invocation_id, turn.invocation.invocationId);
      st.diagnostic(JSON.stringify({ ...row, calls }));
      return row;
    };
    const assertStarted = async () => {
      assert.equal(await dispatch(), 'confirmed');
      assert.ok((await receipt()).started_at instanceof Date);
      assert.equal(calls, 1);
    };
    return { dispatch, receipt, assertStarted, calls: () => calls };
  }

  await t.test('#38 DoD 3.01 the same Goal starts with v1 after v2 is published and after v2 is disabled', async st => {
    const c = await prepare(st, scopeA, 'skill-upgrade', true);
    const { rows } = await broker.run(c.f.workerContext, { purpose: 'command', action: 'read' },
      sql => sql.query('SELECT skill_digest,enabled FROM v2.skill_versions WHERE scope_id=$1 ORDER BY skill_digest', [c.f.keys[0]]));
    assert.deepEqual(rows, [v1, v2].sort().map(skill_digest => ({ skill_digest, enabled: true })));
    await (await reserveAttempt(st, c, c.original)).assertStarted();

    assert.equal(await disableSkillVersion(admin, scopeA, v2), true);
    // Bind another invocation to the same Goal and plan for the real dispatch/start checks.
    const next = await c.f.bindTurn(1);
    assert.equal(next.intent.planDigest, c.original.intent.planDigest);
    await (await reserveAttempt(st, c, next)).assertStarted();
  });

  await t.test('#38 DoD 3.02 disable committed after claim fences the start and preserves the other scope', async st => {
    const a = await prepare(st, scopeA, 'skill-disable');
    let disabledBeforeStart = false;
    const attempt = await reserveAttempt(st, a, a.original, async () => {
      assert.equal((await attempt.receipt()).started_at, null);
      assert.equal(await disableSkillVersion(admin, scopeA, v1), true);
      disabledBeforeStart = true;
    });
    const outcome = await attempt.dispatch().catch((error: unknown) => error);
    assert.equal(disabledBeforeStart, true);
    const row = await attempt.receipt();
    assert.equal(attempt.calls(), 0, 'disabled pin must permit zero new starts');
    assert.equal(row.started_at, null);
    assert.ok(outcome instanceof PolicyDenied);
    const { rows } = await withConnection(admin, sql => sql.query(`SELECT outcome,code FROM v2.policy_decisions
      WHERE decision_id=$1`, [outcome.decisionId]));
    assert.deepEqual(rows, [{ outcome: 'deny', code: 'reasoning_skill_pin_disabled' }]);

    await closeWindow(admin, scopeA, a.f.window);
    await a.f.retireClaim();
    const b = await prepare(st, scopeB, 'skill-peer');
    await (await reserveAttempt(st, b, b.original)).assertStarted();
  });
}
