import assert from 'node:assert/strict';
import type { TestContext } from 'node:test';
import { scopeKey, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, DenialAuthority, Sql } from '../../src/persistence/postgres.ts';
import { planBytes, planDigest } from '../../src/contracts/digests.ts';
import type { GoalPath } from '../../src/contracts/scope.ts';
import { reconcileCopiedState } from '../../tools/copied-state-rehearsal.ts';
import { git } from '../../tools/inputs.ts';
import { epoch, gogo, planAuthority } from '../contracts/fixtures.ts';
import { copy, manifestBytes, manifestSha256 } from '../tools/fixtures/copied-state-rehearsal/inputs.ts';
import { fixtureBroker } from './pg-fixture.ts';
import { seedReasoningScope } from './reasoning-fixture.ts';
import { goalFor } from './temporal-fixture.ts';

export async function copiedStateRehearsalCases(
  t: TestContext, admin: ConnectionPool, app: ConnectionPool, journal: DenialAuthority,
) {
  await t.test('V2-027 copied-state rehearsal through PostgreSQL app RLS', async suite => {
    const [b, a] = copy;
    assert.ok(a?.binding && b?.binding);
    const bindingA = a.binding;
    const bindingB = b.binding;
    const scope = { ...gogo, productId: 'copied-state-rehearsal' };
    const scopeId = scopeKey(scope);
    const foreign = { ...scope, productId: 'copied-state-foreign' };
    const { ownerContext } = await seedReasoningScope(admin, scope, journal);
    await seedReasoningScope(admin, foreign, journal);

    const basePlan = planAuthority().plan;
    const planId = 'copied-plan';
    const insertGoal = async (sql: Sql, path: GoalPath, binding: typeof bindingA | null) => {
      const goal = goalFor(path);
      const keys = [scopeKey(path.scope), path.goalId];
      await sql.query('INSERT INTO v2.goals (scope_id, goal_id, owner_id, owner_actor, body) VALUES ($1,$2,$3,$4,$5)',
        [...keys, goal.owner.principalId, goal.owner.actorId, goal]);
      if (binding) {
        const planPath = { ...path, planId };
        const plan = { ...basePlan, path: planPath, revision: binding.revision, risk: binding.risk,
          effectiveConfigDigest: binding.policy,
          tasks: basePlan.tasks.map(task => ({ ...task, path: { ...planPath, taskId: task.path.taskId } })) };
        await sql.query(`
          INSERT INTO v2.plan_versions (scope_id, goal_id, plan_id, revision, digest, body, canonical_bytes)
          VALUES ($1,$2,$3,$4,$5,$6,$7)
        `, [...keys, planId, plan.revision, planDigest(plan), plan, planBytes(plan)]);
        const { legacyApprovalDigest, actor, tenant, scope: legacyScope } = binding;
        await sql.query(`
          INSERT INTO copied_state_fixture.approval_bindings (scope_id, goal_id, plan_id, binding)
          VALUES ($1,$2,$3,$4)
        `, [...keys, planId, { legacyApprovalDigest, actor, tenant, scope: legacyScope }]);
      }
      await sql.query('INSERT INTO v2.goal_heads (scope_id, goal_id, scope_epoch, plan_id, revision) VALUES ($1,$2,$3,$4,$5)',
        [...keys, epoch, binding ? planId : null, binding?.revision ?? 0]);
    };

    // The rehearsal intake can contain duplicate logical IDs. The actual Goal
    // tables retain their production uniqueness and admission guards.
    await withConnection(admin, client => transaction(client, async sql => {
      await sql.query(`
        CREATE SCHEMA copied_state_fixture;
        CREATE TABLE copied_state_fixture.intake (
          sequence integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
          scope_id text NOT NULL,
          goal_id text NOT NULL,
          FOREIGN KEY (scope_id, goal_id) REFERENCES v2.goals
        );
        ALTER TABLE copied_state_fixture.intake ENABLE ROW LEVEL SECURITY;
        ALTER TABLE copied_state_fixture.intake FORCE ROW LEVEL SECURITY;
        CREATE POLICY copy_read ON copied_state_fixture.intake FOR SELECT TO v2_app USING (
          EXISTS (SELECT 1 FROM v2.goals g WHERE (g.scope_id, g.goal_id) = (intake.scope_id, intake.goal_id))
        );
        CREATE TABLE copied_state_fixture.approval_bindings (
          scope_id text NOT NULL,
          goal_id text NOT NULL,
          plan_id text NOT NULL,
          binding jsonb NOT NULL,
          PRIMARY KEY (scope_id, goal_id, plan_id),
          FOREIGN KEY (scope_id, goal_id, plan_id) REFERENCES v2.plan_versions ON DELETE CASCADE
        );
        ALTER TABLE copied_state_fixture.approval_bindings ENABLE ROW LEVEL SECURITY;
        ALTER TABLE copied_state_fixture.approval_bindings FORCE ROW LEVEL SECURITY;
        CREATE POLICY binding_read ON copied_state_fixture.approval_bindings FOR SELECT TO v2_app USING (
          EXISTS (SELECT 1 FROM v2.plan_versions p
            WHERE (p.scope_id, p.goal_id, p.plan_id) = (approval_bindings.scope_id, approval_bindings.goal_id, approval_bindings.plan_id))
        );
        GRANT USAGE ON SCHEMA copied_state_fixture TO v2_app;
        GRANT SELECT ON copied_state_fixture.intake, copied_state_fixture.approval_bindings TO v2_app;
      `);
      for (const [product, goalId, binding] of [
        [scope, b.goalId, bindingB], [scope, a.goalId, bindingA], [foreign, 'foreign-goal', null],
      ] as const) {
        await insertGoal(sql, { scope: product, goalId }, binding);
        await sql.query('INSERT INTO copied_state_fixture.intake (scope_id, goal_id) VALUES ($1,$2)', [scopeKey(product), goalId]);
      }
    }));
    suite.after(() => withConnection(admin, client => transaction(client, async sql => {
      await sql.query('DROP TABLE copied_state_fixture.intake');
      await sql.query('DROP TABLE copied_state_fixture.approval_bindings');
      await sql.query('DROP SCHEMA copied_state_fixture');
      const scopeIds = [scopeKey(scope), scopeKey(foreign)];
      await sql.query('DELETE FROM v2.goal_heads WHERE scope_id = ANY($1::text[])', [scopeIds]);
      await sql.query('DELETE FROM v2.plan_versions WHERE scope_id = ANY($1::text[])', [scopeIds]);
      await sql.query('DELETE FROM v2.goals WHERE scope_id = ANY($1::text[])', [scopeIds]);
    })));

    const deleteGoal = async (sql: Sql, goalId: string) => {
      await sql.query('DELETE FROM v2.goal_heads WHERE (scope_id, goal_id)=($1,$2)', [scopeId, goalId]);
      await sql.query('DELETE FROM v2.plan_versions WHERE (scope_id, goal_id)=($1,$2)', [scopeId, goalId]);
      await sql.query('DELETE FROM v2.goals WHERE (scope_id, goal_id)=($1,$2)', [scopeId, goalId]);
    };
    const testedHeadSha = git(process.cwd(), 'rev-parse', 'HEAD').trim();
    const broker = fixtureBroker(app, journal);
    const read = () => broker.run(ownerContext, { purpose: 'command', action: 'read' }, async sql => {
      assert.deepEqual((await sql.query(`
        SELECT current_user AS role, row_security_active('v2.goals') AS goals_rls,
          row_security_active('v2.goal_heads') AS heads_rls, row_security_active('v2.plan_versions') AS plans_rls,
          row_security_active('copied_state_fixture.intake') AS intake_rls,
          row_security_active('copied_state_fixture.approval_bindings') AS bindings_rls
      `)).rows, [{ role: 'v2_app_fixture', goals_rls: true, heads_rls: true, plans_rls: true, intake_rls: true, bindings_rls: true }]);
      // Start at the destination inventory. Intake only supplies multiplicity.
      const copied = await sql.query(`
        SELECT g.goal_id AS "goalId", COALESCE(h.admission_open, true) AS "admissionOpen",
          CASE WHEN p.plan_id IS NOT NULL THEN b.binding || jsonb_build_object(
            'revision', p.revision, 'risk', p.body->>'risk', 'policy', p.body->>'effectiveConfigDigest'
          ) END AS binding
        FROM v2.goals g
        LEFT JOIN copied_state_fixture.intake c USING (scope_id, goal_id)
        LEFT JOIN v2.goal_heads h USING (scope_id, goal_id)
        LEFT JOIN v2.plan_versions p ON (p.scope_id, p.goal_id, p.plan_id) = (h.scope_id, h.goal_id, h.plan_id)
        LEFT JOIN copied_state_fixture.approval_bindings b
          ON (b.scope_id, b.goal_id, b.plan_id) = (p.scope_id, p.goal_id, p.plan_id)
        ORDER BY c.sequence, g.goal_id
      `);
      return reconcileCopiedState(manifestBytes, manifestSha256, copied.rows);
    });
    const readAdmission = (goalId: string) => broker.run(ownerContext, { purpose: 'command', action: 'read' }, async sql => {
      const { rows } = await sql.query('SELECT admission_open FROM v2.goal_heads WHERE goal_id=$1', [goalId]);
      assert.deepEqual(rows, [{ admission_open: false }]);
      return false;
    });

    await suite.test('V2-027 #28/1.01–02 PG copy B,A reconciles with both approvals eligible', async it => {
      const receipt = await read();
      assert.equal(receipt.ok, true);
      assert.equal(receipt.copiedCount, 2);
      assert.deepEqual(receipt.goals.map(g => [g.goalId, g.disposition, g.admissionOpen]), [
        [a.goalId, 'eligible', false], [b.goalId, 'eligible', false],
      ]);
      it.diagnostic(JSON.stringify({ testedHeadSha, manifestSha256: receipt.manifestSha256,
        goals: receipt.goals.map(g => [g.goalId, g.disposition, g.admissionOpen]) }));
    });

    await suite.test('F-01 PG missing current plan preserves history and admission stays closed', async it => {
      const setHead = (currentPlan: string | null, revision: number) => withConnection(admin, sql => sql.query(`
        UPDATE v2.goal_heads SET plan_id=$3, revision=$4 WHERE (scope_id, goal_id)=($1,$2)
      `, [scopeId, a.goalId, currentPlan, revision]));
      assert.equal((await setHead(null, 0)).rowCount, 1);
      try {
        const receipt = await read();
        const rejected = receipt.goals.find(goal => goal.goalId === a.goalId);
        assert.equal(rejected?.disposition, 'history_only');
        assert.equal(rejected.historical?.legacyApprovalDigest, bindingA.legacyApprovalDigest);
        assert.equal(rejected.historical.legacyActorId, bindingA.actor);
        assert.equal(receipt.ok, false);
        assert.equal(receipt.goals.find(goal => goal.goalId === b.goalId)?.disposition, 'eligible');
        it.diagnostic(JSON.stringify({ testedHeadSha, manifestSha256: receipt.manifestSha256, goalId: a.goalId,
          disposition: rejected.disposition, admissionOpen: await readAdmission(a.goalId) }));
      } finally {
        await setHead(planId, bindingA.revision);
      }
    });

    await suite.test('F-02 PG same-scope extra destination Goal without intake appears in receipt', async it => {
      const extra = { scope, goalId: 'extra-goal' };
      await withConnection(admin, client => transaction(client, sql => insertGoal(sql, extra, null)));
      try {
        const receipt = await read();
        assert.deepEqual(receipt.unexpected, [extra.goalId]);
        assert.equal(receipt.copiedCount, 3);
        assert.equal(receipt.ok, false);
        it.diagnostic(JSON.stringify({ testedHeadSha, manifestSha256: receipt.manifestSha256,
          copiedCount: receipt.copiedCount, unexpected: receipt.unexpected }));
      } finally {
        await withConnection(admin, client => transaction(client, sql => deleteGoal(sql, extra.goalId)));
      }
    });

    await suite.test('V2-027 #28/1.01 PG same total reports missing B and duplicate A', async it => {
      await withConnection(admin, client => transaction(client, async sql => {
        await sql.query('UPDATE copied_state_fixture.intake SET goal_id=$3 WHERE (scope_id, goal_id)=($1,$2)',
          [scopeId, b.goalId, a.goalId]);
        await deleteGoal(sql, b.goalId);
      }));
      try {
        const receipt = await read();
        assert.equal(receipt.ok, false);
        assert.equal(receipt.copiedCount, 2);
        assert.deepEqual(receipt.missing, [b.goalId]);
        assert.deepEqual(receipt.duplicate, [a.goalId]);
        it.diagnostic(JSON.stringify({ testedHeadSha, manifestSha256: receipt.manifestSha256,
          copiedCount: receipt.copiedCount, missing: receipt.missing, duplicate: receipt.duplicate }));
      } finally {
        await withConnection(admin, client => transaction(client, async sql => {
          await insertGoal(sql, { scope, goalId: b.goalId }, bindingB);
          await sql.query(`
            UPDATE copied_state_fixture.intake SET goal_id=$2
            WHERE sequence=(SELECT min(sequence) FROM copied_state_fixture.intake WHERE scope_id=$1)
          `, [scopeId, b.goalId]);
        }));
      }
    });

    for (const [field, value] of [
      ['legacyApprovalDigest', bindingB.legacyApprovalDigest], ['scope', 'fixture/other'], ['actor', bindingB.actor],
    ] as const) {
      await suite.test(`V2-027 #28/1.02 PG ${field} mismatch preserves history and admission stays closed`, async it => {
        const update = (next: string) => withConnection(admin, sql => sql.query(`
          UPDATE copied_state_fixture.approval_bindings SET binding=jsonb_set(binding, ARRAY[$4::text], to_jsonb($5::text))
          WHERE (scope_id, goal_id, plan_id)=($1,$2,$3)
        `, [scopeId, a.goalId, planId, field, next]));
        await update(value);
        try {
          const receipt = await read();
          assert.equal(receipt.ok, false);
          const rejected = receipt.goals.find(goal => goal.goalId === a.goalId);
          assert.equal(rejected?.disposition, 'history_only');
          assert.equal(rejected.historical?.legacyActorId, bindingA.actor);
          assert.equal(rejected.historical.legacyApprovalDigest, bindingA.legacyApprovalDigest);
          assert.equal(receipt.goals.find(goal => goal.goalId === b.goalId)?.disposition, 'eligible');
          const admissionOpen = await readAdmission(a.goalId);
          it.diagnostic(JSON.stringify({ testedHeadSha, manifestSha256: receipt.manifestSha256, goalId: a.goalId,
            mismatch: field, disposition: rejected.disposition, admissionOpen }));
        } finally {
          await update(bindingA[field]);
        }
      });
    }
  });
}
