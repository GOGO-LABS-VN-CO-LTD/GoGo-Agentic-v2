import assert from 'node:assert/strict';
import type { TestContext } from 'node:test';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import type { Principal, RunPath, Scope } from '../../src/contracts/scope.ts';
import { normalizeCliUsage } from '../../src/contracts/usage.ts';
import type { UsageInvocation, UsageSettlement } from '../../src/contracts/usage.ts';
import { exportFinanceReport, readFinanceReport } from '../../src/persistence/finance-report.ts';
import { scopeKey, scopeParts } from '../../src/persistence/postgres.ts';
import type { ConnectionBroker, ConnectionPool, DenialAuthority } from '../../src/persistence/postgres.ts';
import { appendUsage } from '../../src/persistence/usage.ts';
import { critic, gogo, hash, organization, personal, productB, run, session, start } from '../contracts/fixtures.ts';
import { companyFinanceTotalsCases } from './company-finance-totals.ts';
import { provision, resolveFixtureIdentity, seedFixtureIdentity } from './pg-fixture.ts';

const company = { ...organization, organizationId: 'finance-company' };
const go = { ...gogo, organizationId: company.organizationId };
const b = { ...productB, organizationId: company.organizationId };
const ungranted = { ...go, productId: 'finance-ungranted' };
const otherCompany = { ...company, organizationId: 'finance-other-company' };
const otherProduct = { ...go, organizationId: otherCompany.organizationId };
const companyWorkspace = { ...company, workspaceId: go.workspaceId };
const privateScope = { ...personal, personalDomainId: 'finance-personal' };
const request = { purpose: 'metering', action: 'read' } as const;
const owner = { actorId: 'finance-owner', principalId: 'finance-owner' };
const invocationId = 'finance-invocation';
const secondInvocationId = 'finance-invocation-2';
const issueId = '40';
const secondIssueId = '41';
const coverage = (knownSubtotal: number | null, reportedCount: number, missingCount: number) =>
  ({ knownSubtotal, reportedCount, missingCount });

export async function financeScopeCases(t: TestContext, admin: ConnectionPool, broker: ConnectionBroker, journal: DenialAuthority) {
  async function identity(scope: Scope, privileges: string[], label = owner.principalId,
    role: Principal['role'] = 'owner') {
    const input = session({ actorId: label, principalId: label }, scope, role);
    const context = createTrustedAdapter(() => input)(null);
    await provision(admin, async sql => {
      await sql.query(`INSERT INTO v2.memberships (scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
        VALUES ($1,$2,$2,$3,$4,$5,$6)`, [scopeKey(scope), label, role, input.scopeEpoch, [request.purpose], privileges]);
      await seedFixtureIdentity(sql, context);
    });
    return resolveFixtureIdentity(admin, context, journal);
  }

  await provision(admin, async sql => {
    const scopes = [company, otherCompany, privateScope, companyWorkspace,
      { ...company, workspaceId: b.workspaceId }, { ...otherCompany, workspaceId: otherProduct.workspaceId },
      go, b, ungranted, otherProduct];
    for (const scope of scopes) {
      await sql.query('INSERT INTO v2.scopes (root_kind,root_id,workspace,product) VALUES ($1,$2,$3,$4)', scopeParts(scope));
    }
  });

  const goOwner = await identity(go, ['command', 'read', 'export', 'finance']);
  const bOwner = await identity(b, ['command', 'read', 'export', 'finance']);
  const companyAdmin = await identity(company, ['read', 'export', 'finance'], owner.principalId, 'admin');
  const readOnly = await identity(go, ['read', 'finance'], 'finance-reader', 'employee');
  const personalOwner = await identity(privateScope, ['read', 'export']);
  const personalWriter = await identity(privateScope, ['finance'], 'finance-personal-meter', 'service');

  async function record(context: typeof goOwner, account: string, inputTokens: number, outputTokens: number | undefined,
    amount: string, sample: { run?: RunPath; invocationId?: string; issueId?: string } = {}) {
    const { scope, subject } = context.principal;
    const usage = { input_tokens: inputTokens, ...(outputTokens !== undefined && { output_tokens: outputTokens }) };
    const raw = [{ source: 'claude_result', eventId: 'finance-result', usage, total_cost_usd: amount }] as const;
    const cost = { kind: 'estimated', amount, currency: 'USD', sourceId: raw[0].eventId, sourceVersion: 'receipt-v1',
      billingPeriod: '2026-11', tariffVersion: 'claude-cli-v1' } as const;
    const work: UsageInvocation['work'] = sample.run
      ? { kind: 'execution', run: sample.run, deliveryAttemptId: 'finance-attempt', fixRoundId: null }
      : { kind: 'planning', planningWorkId: 'finance-planning', goalId: null };
    const invocation: UsageInvocation = {
      version: 1, invocationId: sample.invocationId ?? invocationId, scope, costCenterId: account, brainId: null,
      work, issueId: sample.issueId ?? issueId, agentRole: 'builder',
      phase: 'execute', traceId: 'finance-trace', correlationId: 'finance-correlation',
      requested: critic, route: 'claude_cli', billingAccountId: account, reservedAt: start,
    };
    const settlement: UsageSettlement = {
      version: 1, kind: 'settlement', invocation, recordId: 'finance-settle', recordedAt: start, outcome: 'succeeded',
      served: critic, providerRequestId: null, raw: [...raw], units: normalizeCliUsage([...raw]), cost,
    };
    await broker.run(context, request, async sql => {
      assert.equal((await sql.query('SELECT current_user AS role')).rows[0]?.role, 'v2_app');
      assert.equal((await sql.query("SELECT relforcerowsecurity AS forced FROM pg_class WHERE oid = 'v2.usage_ledger'::regclass")).rows[0]?.forced, true);
      if (work.kind === 'execution') {
        const { goalId, planId, taskId, executionRunId } = work.run;
        const keys = [scopeKey(scope), goalId, planId, taskId];
        const goal = { goalId, scope };
        await sql.query('INSERT INTO v2.goals VALUES ($1,$2,$3,$4,$5) ON CONFLICT (scope_id,goal_id) DO NOTHING',
          [...keys.slice(0, 2), subject.principalId, subject.actorId, { path: goal, owner: subject }]);
        await sql.query(`INSERT INTO v2.plan_versions (scope_id,goal_id,plan_id,revision,digest,body)
          VALUES ($1,$2,$3,1,$4,$5) ON CONFLICT (scope_id,goal_id,plan_id) DO NOTHING`,
          [...keys.slice(0, 3), hash, { path: { ...goal, planId }, revision: 1 }]);
        await sql.query('INSERT INTO v2.plan_tasks VALUES ($1,$2,$3,$4)', keys);
        await sql.query('INSERT INTO v2.executions VALUES ($1,$2,$3,$4,$5,$6)',
          [...keys, executionRunId, { path: work.run }]);
      }
      await appendUsage(sql, { version: 1, kind: 'reservation', invocation, recordId: 'finance-reserve', recordedAt: start });
      await appendUsage(sql, settlement);
    });
    return settlement;
  }

  const goSecondGoalId = 'goal-2';
  const bSecondTaskId = 'task-2';
  const goFirst = await record(goOwner, 'finance-gogo', 17, undefined, '0.017', { run: { ...run, scope: go } });
  const goSecond = await record(goOwner, 'finance-gogo', 23, 11, '0.023', {
    run: { ...run, scope: go, goalId: goSecondGoalId }, invocationId: secondInvocationId, issueId: secondIssueId,
  });
  const bFirst = await record(bOwner, 'finance-b', 8, 0, '0.008', { run: { ...run, scope: b } });
  const bSecond = await record(bOwner, 'finance-b', 14, 5, '0.014', {
    run: { ...run, scope: b, taskId: bSecondTaskId }, invocationId: secondInvocationId, issueId: secondIssueId,
  });

  async function readAndExport(context: typeof goOwner) {
    const report = await readFinanceReport(broker, context);
    const payload: unknown = JSON.parse(await exportFinanceReport(broker, context));
    assert.deepEqual(payload, report);
    return report;
  }

  async function denyReadAndExport(context: typeof goOwner, reason: RegExp) {
    await assert.rejects(readFinanceReport(broker, context), reason);
    await assert.rejects(exportFinanceReport(broker, context), reason);
  }

  await t.test('#40/1.01 Owner reads and exports GoGo Goals/issues and Product B tasks with colliding IDs', async () => {
    const goReport = await readAndExport(goOwner);
    const bReport = await readAndExport(bOwner);
    function expectedGroup(key: unknown, settlement: UsageSettlement) {
      const { inputTokens, outputTokens } = settlement.units;
      const missing = coverage(null, 0, 1);
      return {
        key, invocationIds: [settlement.invocation.invocationId], costs: [settlement.cost],
        counters: {
          inputTokens: inputTokens.status === 'reported' ? coverage(inputTokens.value, 1, 0) : missing,
          outputTokens: outputTokens.status === 'reported' ? coverage(outputTokens.value, 1, 0) : missing,
          cacheReadTokens: missing, cacheWriteTokens: missing, reasoningTokens: missing, cliMilliseconds: missing,
          totalInputTokens: missing, totalOutputTokens: missing,
        },
      };
    }
    assert.deepEqual(goReport.scope, go);
    assert.deepEqual(goReport.totals.invocationIds, [invocationId, secondInvocationId]);
    assert.deepEqual(goReport.totals.costs, [goFirst.cost, goSecond.cost]);
    assert.deepEqual(goReport.totals.counters.inputTokens, coverage(40, 2, 0));
    assert.deepEqual(goReport.totals.counters.outputTokens, coverage(11, 1, 1));
    assert.deepEqual(goReport.rows.map(row => row.cost), [goFirst.cost, goSecond.cost]);
    assert.deepEqual(goReport.rows[0]?.counters.outputTokens, { value: null, reason: 'not_reported' });
    assert.deepEqual(goReport.byGoal,
      [expectedGroup(run.goalId, goFirst), expectedGroup(goSecondGoalId, goSecond)], 'GoGo cost by Goal');
    assert.deepEqual(goReport.byIssue,
      [expectedGroup(issueId, goFirst), expectedGroup(secondIssueId, goSecond)], 'GoGo cost by issue');

    assert.deepEqual(bReport.scope, b);
    assert.deepEqual(bReport.totals.invocationIds, [invocationId, secondInvocationId]);
    assert.deepEqual(bReport.totals.costs, [bFirst.cost, bSecond.cost]);
    assert.deepEqual(bReport.totals.counters.inputTokens, coverage(22, 2, 0));
    assert.deepEqual(bReport.totals.counters.outputTokens, coverage(5, 2, 0));
    assert.deepEqual(bReport.rows.map(row => row.cost), [bFirst.cost, bSecond.cost]);
    assert.deepEqual(bReport.rows[0]?.counters.outputTokens, { value: 0, reason: null });
    const bTask = { scope: b, goalId: run.goalId, planId: run.planId, taskId: run.taskId };
    assert.deepEqual(bReport.byTask,
      [expectedGroup(bTask, bFirst), expectedGroup({ ...bTask, taskId: bSecondTaskId }, bSecond)], 'Product B cost by task');
  });

  await t.test('#40/1.03 Finance read privilege does not authorize export', async () => {
    const report = await readFinanceReport(broker, readOnly);
    assert.deepEqual(report.totals.costs, [goFirst.cost, goSecond.cost]);
    await assert.rejects(exportFinanceReport(broker, readOnly), /usage_report_finance_required/);
    await denyReadAndExport(personalWriter, /usage_report_finance_required/);
  });

  const otherOwner = await identity(otherProduct, ['finance', 'read', 'export']);
  const ungrantedOwner = await identity(ungranted, ['finance', 'read', 'export'], 'finance-other-owner');
  const companyReader = await identity(company, ['finance', 'read'], 'finance-company-reader', 'employee');
  for (const scope of [go, b]) await identity(scope, ['finance', 'read', 'export'], 'finance-company-reader', 'employee');
  const workspaceOwner = await identity(companyWorkspace, ['finance', 'read', 'export']);
  const { cost } = await companyFinanceTotalsCases(t, admin, broker, {
    companyAdmin, companyReader, workspaceOwner, productB: b,
    goCosts: [goFirst.cost, goSecond.cost], bCosts: [bFirst.cost, bSecond.cost],
    async addExcludedUsage() {
      await record(ungrantedOwner, 'finance-ungranted', 700, 400, '2.50');
      await record(otherOwner, 'finance-other-company', 800, 450, '3.00');
      return record(personalWriter, 'finance-personal', 900, 500, '3.50');
    },
  });

  await t.test('#40/1.03 Personal requires its own live finance privilege for read and export', async () => {
    await denyReadAndExport(personalOwner, /usage_report_finance_required/);
    async function setPersonalPrivileges(privileges: string[], revoke: boolean) {
      await provision(admin, async sql => {
        const change = await sql.query(`UPDATE v2.memberships SET privileges = $3, epoch = epoch + $4
          WHERE scope_id = $1 AND principal_id = $2`, [scopeKey(privateScope), owner.principalId, privileges, Number(revoke)]);
        assert.equal(change.rowCount, 1);
      });
    }
    await setPersonalPrivileges(['read', 'export', 'finance'], false);
    const report = await readAndExport(personalOwner);
    assert.deepEqual(report.scope, privateScope);
    assert.deepEqual(report.totals.invocationIds, [invocationId]);
    assert.deepEqual(report.totals.costs, [cost]);
    assert.deepEqual(report.totals.counters.inputTokens, coverage(900, 1, 0));
    assert.deepEqual(report.totals.counters.outputTokens, coverage(500, 1, 0));
    await setPersonalPrivileges(['read', 'export'], true);
    await denyReadAndExport(personalOwner, /usage_report_finance_required/);
  });
}
