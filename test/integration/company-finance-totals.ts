import assert from 'node:assert/strict';
import type { TestContext } from 'node:test';
import type { TenantContext } from '../../src/contracts/identity.ts';
import type { Product } from '../../src/contracts/scope.ts';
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
        WHERE scope_id = $1 AND principal_id = $2 AND channel = $3`,
      [scopeKey(productB), companyAdmin.principal.subject.principalId, companyAdmin.channel]);
      assert.equal(updated.rowCount, 1);
    });
    const report = await read();
    assertTotals(report, false);
    assert.deepEqual(JSON.parse(await exportJson()), report);
  });
  return personalSettlement;
}
