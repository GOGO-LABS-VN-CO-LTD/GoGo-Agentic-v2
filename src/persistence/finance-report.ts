import type { TenantContext } from '../contracts/identity.ts';
import { deny } from '../contracts/scope.ts';
import type { ConnectionBroker } from './postgres.ts';
import { formatUsageReport, loadCompanyFinanceTotals, loadFinanceReportDetails, summarizeUsage } from './usage-report.ts';

async function financeReport(broker: ConnectionBroker, context: TenantContext, action: 'read' | 'export') {
  const report = await broker.run(context, { purpose: 'metering', action }, async sql => {
    const { scope } = context.principal;
    if (scope.kind === 'organization' && !('productId' in scope)) {
      if ('workspaceId' in scope) return deny('finance_product_scope_required');
      return { scope, totals: await loadCompanyFinanceTotals(sql) };
    }
    return { scope, details: await loadFinanceReportDetails(sql, scope, action) };
  });
  const { scope, totals, details } = report;
  if (totals) return formatUsageReport(scope, [], () => totals);
  return formatUsageReport(scope, details, rows => ({
    ...summarizeUsage(rows),
    costs: rows.map(row => row.cost),
  }));
}

export function readFinanceReport(broker: ConnectionBroker, context: TenantContext) {
  return financeReport(broker, context, 'read');
}

export async function exportFinanceReport(broker: ConnectionBroker, context: TenantContext): Promise<string> {
  return JSON.stringify(await financeReport(broker, context, 'export'));
}
