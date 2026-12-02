import assert from 'node:assert/strict';
import type { TestContext } from 'node:test';
import { sha256 } from '../../src/contracts/digests.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import type { Product, Scope } from '../../src/contracts/scope.ts';
import type { UsageCost, UsageSettlement } from '../../src/contracts/usage.ts';
import { exportFinanceReport, readFinanceReport } from '../../src/persistence/finance-report.ts';
import { scopeKey } from '../../src/persistence/postgres.ts';
import type { ConnectionBroker, ConnectionPool } from '../../src/persistence/postgres.ts';
import { provision } from './pg-fixture.ts';

type Fixtures = {
  companyAdmin: TenantContext;
  companyReader: TenantContext;
  workspaceOwner: TenantContext;
  productB: Product;
  goCosts: UsageCost[];
  bCosts: UsageCost[];
  addExcludedUsage: () => Promise<UsageSettlement>;
};

export async function companyFinanceTotalsCases(t: TestContext, admin: ConnectionPool, broker: ConnectionBroker,
  { companyAdmin, companyReader, workspaceOwner, productB, goCosts, bCosts, addExcludedUsage }: Fixtures) {
  const read = (context = companyAdmin) => readFinanceReport(broker, context);
  const exportJson = (context = companyAdmin) => exportFinanceReport(broker, context);
  async function rotateCredential(test: TestContext, scope: Scope) {
    const { principalId } = companyAdmin.principal.subject;
    const original = sha256(principalId);
    const replacement = sha256(principalId + '-rotated');
    const bindingKey = [scopeKey(scope), principalId, companyAdmin.channel, original, replacement];
    await provision(admin, async sql => {
      const inserted = await sql.query(`WITH revoked AS (
        UPDATE v2.identity_bindings SET active = false
        WHERE scope_id = $1 AND principal_id = $2 AND channel = $3 AND external_digest = $4 AND active
        RETURNING channel, actor_id, scope_id, principal_id, epoch, named_by
      )
      INSERT INTO v2.identity_bindings (channel, external_digest, actor_id, scope_id, principal_id, epoch, active, named_by)
      SELECT channel, $5, actor_id, scope_id, principal_id, epoch, true, named_by FROM revoked
      RETURNING external_digest`, bindingKey);
      assert.deepEqual(inserted.rows, [{ external_digest: replacement }]);
    });
    test.after(() => provision(admin, async sql => {
      const restored = await sql.query(`UPDATE v2.identity_bindings SET active = (external_digest = $4)
        WHERE scope_id = $1 AND principal_id = $2 AND channel = $3 AND external_digest IN ($4, $5)`, bindingKey);
      assert.equal(restored.rowCount, 2);
    }));
  }
  const coverage = (knownSubtotal: number | null, reportedCount: number, missingCount: number) =>
    ({ knownSubtotal, reportedCount, missingCount });
  type Report = Awaited<ReturnType<typeof read>>;
  function assertTotals(report: unknown, bothProducts: boolean) {
    const invocationCount = bothProducts ? 4 : 2;
    const missing = coverage(null, 0, invocationCount);
    const costs = bothProducts ? [...goCosts, ...bCosts] : goCosts;
    const estimatedMillis = costs.reduce((sum, cost) => {
      assert.equal(cost.kind, 'estimated');
      assert.equal(cost.currency, 'USD');
      return sum + Math.round(Number(cost.amount) * 1000);
    }, 0);
    assert.equal(estimatedMillis, bothProducts ? 62 : 40);
    assert.deepEqual(report, {
      scope: companyAdmin.principal.scope,
      rows: [], byTask: [], byIssue: [], byGoal: [], byAgentRole: [], byProvider: [], byModel: [], byPhase: [],
      totals: {
        invocationCount, invocationIds: [], costs,
        counters: {
          inputTokens: bothProducts ? coverage(62, 4, 0) : coverage(40, 2, 0),
          outputTokens: bothProducts ? coverage(16, 3, 1) : coverage(11, 1, 1),
          cacheReadTokens: missing, cacheWriteTokens: missing, reasoningTokens: missing, cliMilliseconds: missing,
          totalInputTokens: missing, totalOutputTokens: missing,
        },
      },
    });
  }

  let baselineRead: Report | undefined;
  let baselineExport: string | undefined;
  await t.test('#40/1.02 Company read returns authorized Product totals', async () => {
    baselineRead = await read();
    assertTotals(baselineRead, true);
    await broker.run(companyAdmin, { purpose: 'metering', action: 'read' }, async sql => {
      assert.deepEqual((await sql.query(`SELECT current_user AS role,
        (SELECT count(*)::int FROM v2.usage_reservations) AS reservations,
        (SELECT count(*)::int FROM v2.usage_ledger) AS ledger`)).rows,
      [{ role: 'v2_app', reservations: 0, ledger: 0 }]);
    });
  });
  await t.test('#40/1.02 Company export returns authorized Product totals', async () => {
    baselineExport = await exportJson();
    assertTotals(JSON.parse(baselineExport), true);
  });

  const personalSettlement = await addExcludedUsage();
  await t.test('#40/1.02 Company totals exclude Personal, ungranted Product and other Company usage', async () => {
    assert.deepEqual(await read(), baselineRead);
    const exported = await exportJson();
    assert.equal(exported, baselineExport);
    assert.deepEqual(JSON.parse(exported), baselineRead);
  });
  await t.test('F-01 Product binding rotates at the same epoch', async rotation => {
    await rotateCredential(rotation, productB);
    await rotation.test('Company read excludes Product B for the old credential', async () => {
      assertTotals(await read(), false);
    });
    await rotation.test('Company export excludes Product B for the old credential', async () => {
      assertTotals(JSON.parse(await exportJson()), false);
    });
  });
  await t.test('F-01 Company binding rotates at the same epoch', async rotation => {
    await rotateCredential(rotation, companyAdmin.principal.scope);
    await rotation.test('Company read denies the old credential', async () => {
      await assert.rejects(read(), /usage_report_finance_required/);
    });
    await rotation.test('Company export denies the old credential', async () => {
      await assert.rejects(exportJson(), /usage_report_finance_required/);
    });
  });
  await t.test('#40/1.02 Company read and export enforce action on both levels', async () => {
    assert.deepEqual(await read(companyReader), baselineRead);
    await assert.rejects(exportJson(companyReader), /usage_report_finance_required/);
    await assert.rejects(read(workspaceOwner), /finance_product_scope_required/);
    await assert.rejects(exportJson(workspaceOwner), /finance_product_scope_required/);
    await provision(admin, async sql => {
      const updated = await sql.query(`UPDATE v2.memberships SET privileges = ARRAY['finance', 'read', 'command']
        WHERE scope_id = $1 AND principal_id = $2`, [scopeKey(productB), companyAdmin.principal.subject.principalId]);
      assert.equal(updated.rowCount, 1);
    });
    assert.deepEqual(await read(), baselineRead);
    assertTotals(JSON.parse(await exportJson()), false);
  });
  await t.test('#40/1.02 Existing Company context drops Product B after its binding is revoked', async () => {
    await provision(admin, async sql => {
      const updated = await sql.query(`UPDATE v2.identity_bindings SET active = false
        WHERE scope_id = $1 AND principal_id = $2 AND channel = $3 AND active`,
      [scopeKey(productB), companyAdmin.principal.subject.principalId, companyAdmin.channel]);
      assert.equal(updated.rowCount, 1);
    });
    const report = await read();
    assertTotals(report, false);
    assert.deepEqual(JSON.parse(await exportJson()), report);
  });
  return personalSettlement;
}
