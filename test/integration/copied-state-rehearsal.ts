import assert from 'node:assert/strict';
import type { TestContext } from 'node:test';
import { scopeKey, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, DenialAuthority } from '../../src/persistence/postgres.ts';
import { reconcileCopiedState } from '../../tools/copied-state-rehearsal.ts';
import { git } from '../../tools/inputs.ts';
import { epoch, gogo } from '../contracts/fixtures.ts';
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
    const scope = { ...gogo, productId: 'copied-state-rehearsal' };
    const foreign = { ...scope, productId: 'copied-state-foreign' };
    const { ownerContext } = await seedReasoningScope(admin, scope, journal);
    await seedReasoningScope(admin, foreign, journal);

    // The rehearsal intake can contain duplicate logical IDs. The actual Goal
    // tables retain their production uniqueness and admission guards.
    await withConnection(admin, client => transaction(client, async sql => {
      await sql.query(`
        CREATE SCHEMA copied_state_fixture;
        CREATE TABLE copied_state_fixture.intake (
          sequence integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
          scope_id text NOT NULL,
          goal_id text NOT NULL,
          binding jsonb,
          FOREIGN KEY (scope_id, goal_id) REFERENCES v2.goals
        );
        ALTER TABLE copied_state_fixture.intake ENABLE ROW LEVEL SECURITY;
        ALTER TABLE copied_state_fixture.intake FORCE ROW LEVEL SECURITY;
        CREATE POLICY copy_read ON copied_state_fixture.intake FOR SELECT TO v2_app USING (
          EXISTS (SELECT 1 FROM v2.goals g WHERE (g.scope_id, g.goal_id) = (intake.scope_id, intake.goal_id))
        );
        GRANT USAGE ON SCHEMA copied_state_fixture TO v2_app;
        GRANT SELECT ON copied_state_fixture.intake TO v2_app;
      `);
      for (const [product, goalId, binding] of [
        [scope, b.goalId, b.binding], [scope, a.goalId, bindingA], [foreign, 'foreign-goal', null],
      ] as const) {
        const goal = goalFor({ scope: product, goalId });
        const keys = [scopeKey(product), goalId];
        await sql.query('INSERT INTO v2.goals (scope_id, goal_id, owner_id, owner_actor, body) VALUES ($1,$2,$3,$4,$5)',
          [...keys, goal.owner.principalId, goal.owner.actorId, goal]);
        await sql.query('INSERT INTO v2.goal_heads (scope_id, goal_id, scope_epoch) VALUES ($1,$2,$3)', [...keys, epoch]);
        await sql.query('INSERT INTO copied_state_fixture.intake (scope_id, goal_id, binding) VALUES ($1,$2,$3)', [...keys, binding]);
      }
    }));
    suite.after(() => withConnection(admin, client => transaction(client, async sql => {
      await sql.query('DROP TABLE copied_state_fixture.intake');
      await sql.query('DROP SCHEMA copied_state_fixture');
      const scopeIds = [scopeKey(scope), scopeKey(foreign)];
      await sql.query('DELETE FROM v2.goal_heads WHERE scope_id = ANY($1::text[])', [scopeIds]);
      await sql.query('DELETE FROM v2.goals WHERE scope_id = ANY($1::text[])', [scopeIds]);
    })));

    const testedHeadSha = git(process.cwd(), 'rev-parse', 'HEAD').trim();
    const broker = fixtureBroker(app, journal);
    const read = () => broker.run(ownerContext, { purpose: 'command', action: 'read' }, async sql => {
      assert.deepEqual((await sql.query(`
        SELECT current_user AS role, row_security_active('v2.goal_heads') AS heads_rls,
          row_security_active('copied_state_fixture.intake') AS intake_rls
      `)).rows, [{ role: 'v2_app_fixture', heads_rls: true, intake_rls: true }]);
      const intake = await sql.query(`
        SELECT c.goal_id AS "goalId", c.binding, h.admission_open AS "admissionOpen"
        FROM copied_state_fixture.intake c JOIN v2.goal_heads h USING (scope_id, goal_id)
        ORDER BY c.sequence
      `);
      return reconcileCopiedState(manifestBytes, manifestSha256, intake.rows);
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

    await suite.test('V2-027 #28/1.01 PG same total reports missing B and duplicate A', async it => {
      const key = scopeKey(scope);
      await withConnection(admin, sql => sql.query(`
        UPDATE copied_state_fixture.intake SET goal_id=$3, binding=$4 WHERE (scope_id, goal_id)=($1,$2)
      `, [key, b.goalId, a.goalId, bindingA]));
      try {
        const receipt = await read();
        assert.equal(receipt.ok, false);
        assert.equal(receipt.copiedCount, 2);
        assert.deepEqual(receipt.missing, [b.goalId]);
        assert.deepEqual(receipt.duplicate, [a.goalId]);
        it.diagnostic(JSON.stringify({ testedHeadSha, manifestSha256: receipt.manifestSha256,
          copiedCount: receipt.copiedCount, missing: receipt.missing, duplicate: receipt.duplicate }));
      } finally {
        await withConnection(admin, sql => sql.query(`
          UPDATE copied_state_fixture.intake SET goal_id=$2, binding=$3
          WHERE sequence=(SELECT min(sequence) FROM copied_state_fixture.intake WHERE scope_id=$1)
        `, [key, b.goalId, b.binding]));
      }
    });

    for (const [field, value] of [
      ['legacyApprovalDigest', b.binding.legacyApprovalDigest], ['scope', 'fixture/other'], ['actor', b.binding.actor],
    ] as const) {
      await suite.test(`V2-027 #28/1.02 PG ${field} mismatch preserves history and admission stays closed`, async it => {
        const update = (binding: typeof bindingA) => withConnection(admin, sql => sql.query(`
          UPDATE copied_state_fixture.intake SET binding=$3 WHERE (scope_id, goal_id)=($1,$2)
        `, [scopeKey(scope), a.goalId, binding]));
        await update({ ...bindingA, [field]: value });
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
          await update(bindingA);
        }
      });
    }
  });
}
