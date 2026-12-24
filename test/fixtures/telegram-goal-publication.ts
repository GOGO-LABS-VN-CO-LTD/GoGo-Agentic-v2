import { DatabaseSync } from 'node:sqlite';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import { publishDeliveryKey } from '../../src/contracts/execution.ts';
import type { GoalPath } from '../../src/contracts/scope.ts';
import { scopeKey, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { task } from '../contracts/fixtures.ts';

// One confirmed publication of the first Goal: its receipt sits in the host publish ledger and in effect_receipts.
export const pull = { status: 'published', number: 353, url: 'https://github.com/fixture/sandbox/pull/353', sha: 'b'.repeat(40) } as const;
export const publication = { actionId: canonicalDigest('goal-status-publish-action'), attemptId: 'goal-status-attempt',
  intent: canonicalDigest('goal-status-publish-intent') };

export async function seedPublication(admin: ConnectionPool, path: GoalPath, planId: string) {
  const keys = [scopeKey(path.scope), path.goalId, planId, task.path.taskId, path.goalId + '-run'];
  const runPath = { ...path, planId, taskId: task.path.taskId, executionRunId: path.goalId + '-run' };
  const { actionId, attemptId, intent } = publication;
  await withConnection(admin, async sql => {
    const lease = { path: runPath, worktreeId: 'goal-status-worktree', leaseId: 'goal-status-lease', epoch: 1, scopeEpoch: 1,
      state: 'held', expiresAt: '2999-01-01T00:00:00Z' };
    await sql.query(`INSERT INTO v2.leases
      (scope_id,goal_id,plan_id,task_id,run_id,worktree_id,lease_id,epoch,scope_epoch,state,expires_at,body,launch_intent,launch_started)
      VALUES ($1,$2,$3,$4,$5,$6,$7,1,1,'held',$8,$9,$10,true)`, [...keys, lease.worktreeId, lease.leaseId, lease.expiresAt, lease, attemptId]);
    await sql.query(`INSERT INTO v2.action_intents (scope_id,goal_id,plan_id,task_id,run_id,action_id,invocation_id,body)
      VALUES ($1,$2,$3,$4,$5,$6,NULL,$7)`, [...keys, actionId, { path: runPath, logicalActionId: actionId, state: 'recorded', kind: 'g5_publish' }]);
    await sql.query(`INSERT INTO v2.delivery_attempts
      (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id,sequence,invocation_id,body,lease_id,lease_epoch)
      VALUES ($1,$2,$3,$4,$5,$6,$7,1,NULL,$8,$9,1)`, [...keys, actionId, attemptId, { kind: 'g5_publish', intent, sha: pull.sha },
      lease.leaseId]);
    await sql.query(`INSERT INTO v2.effect_receipts
      (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id,sequence,status,evidence_id,evidence_revision,evidence_digest)
      VALUES ($1,$2,$3,$4,$5,$6,$7,1,'confirmed','goal-status-evidence',1,$8)`, [...keys, actionId, attemptId, canonicalDigest(pull)]);
  });
}

export function writeLedger(ledgerPath: string) {
  const ledger = new DatabaseSync(ledgerPath);
  try {
    ledger.exec(`CREATE TABLE g5_publish (key TEXT PRIMARY KEY, prepared TEXT NOT NULL, receipt TEXT,
      push_dispatched INTEGER NOT NULL DEFAULT 0, pull_dispatched INTEGER NOT NULL DEFAULT 0)`);
    ledger.prepare('INSERT INTO g5_publish (key,prepared,receipt) VALUES (?,?,?)').run(
      publishDeliveryKey(publication.actionId, publication.attemptId), JSON.stringify({ intent: publication.intent }), JSON.stringify(pull));
  } finally { ledger.close(); }
}
