import { canonicalDigest } from '../contracts/digests.ts';
import { deny, sameScope } from '../contracts/scope.ts';
import type { GoalPath } from '../contracts/scope.ts';
import { settlementDisposition, UsageLedgerRecordSchema } from '../contracts/usage.ts';
import type { UsageLedgerRecord } from '../contracts/usage.ts';
import { scopeKey } from './postgres.ts';
import type { Sql } from './postgres.ts';

export async function appendUsage(sql: Sql, input: UsageLedgerRecord, forGoal?: GoalPath): Promise<void> {
  const record = UsageLedgerRecordSchema.parse(input);
  const { invocation } = record;
  const { work } = invocation;
  const scope = scopeKey(invocation.scope);
  const run = work.kind === 'execution' ? work.run : null;
  const goal = work.kind === 'planning' ? work.goalId : run?.goalId ?? null;
  if (forGoal && (!sameScope(forGoal.scope, invocation.scope) || forGoal.goalId !== goal)) deny('wrong_usage_parent');
  if (record.kind === 'task_link' && goal !== null && record.task.goalId !== goal) {
    deny('wrong_usage_parent');
  }
  const keys = [scope, invocation.invocationId, invocation.billingAccountId];
  if (record.kind === 'reservation') {
    await sql.query(`INSERT INTO v2.usage_reservations
      (scope_id,invocation_id,account_id,brain_id,goal_id,plan_id,task_id,run_id,body)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT (scope_id,invocation_id) DO NOTHING`,
    [...keys, invocation.brainId, goal, run?.planId ?? null, run?.taskId ?? null, run?.executionRunId ?? null, invocation]);
  }
  const stored = await sql.query(`SELECT body FROM v2.usage_reservations
    WHERE scope_id=$1 AND invocation_id=$2 AND account_id=$3`, keys);
  if (!stored.rows[0] || canonicalDigest(stored.rows[0].body) !== canonicalDigest(invocation)) deny('usage_reservation_mismatch');
  const task = record.kind === 'task_link' ? record.task : null;
  const inserted = await sql.query(`INSERT INTO v2.usage_ledger
    (scope_id,invocation_id,account_id,record_id,kind,provider_request_id,goal_id,plan_id,task_id,adjusts_id,body)
    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) ON CONFLICT DO NOTHING`, [
    ...keys, record.recordId, record.kind, record.kind === 'settlement' ? record.providerRequestId : null,
    task?.goalId ?? null, task?.planId ?? null, task?.taskId ?? null, record.kind === 'adjustment' ? record.adjustsRecordId : null,
    record,
  ]);
  if (inserted.rowCount === 1) return;
  const existing = await sql.query(`SELECT body FROM v2.usage_ledger WHERE scope_id=$1 AND invocation_id=$2 AND account_id=$3`, keys);
  const records = existing.rows.map(row => UsageLedgerRecordSchema.parse(row.body));
  if (record.kind === 'settlement') {
    if (settlementDisposition(record, records.find(row => row.kind === 'reservation'), records) === 'duplicate') return;
  } else if (records.some(row => canonicalDigest(row) === canonicalDigest(record))) return;
  deny('usage_reconciliation_required');
}
