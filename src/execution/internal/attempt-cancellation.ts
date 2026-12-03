import { z } from 'zod';
import { canonicalDigest } from '../../contracts/digests.ts';
import type { ExecutionRequest } from '../../contracts/execution.ts';
import type { GrantRef } from '../../contracts/expansion.ts';
import { id } from '../../contracts/scope.ts';
import { scopeKey } from '../../persistence/postgres.ts';
import type { Sql } from '../../persistence/postgres.ts';

const decision = z.enum(['cancelled', 'published', 'publish_recovery_required']);
const receiptRow = z.object({ disposition: decision, command_id: id, claim_request_id: id });

export class AttemptCancelled extends Error {
  constructor() { super('execution_attempt_cancelled'); }
}

export function attemptCancellation(request: ExecutionRequest) {
  const { path, attemptId, sessionId, leaseId, leaseEpoch } = request;
  const goal = [scopeKey(path.scope), path.goalId];
  const requestDigest = canonicalDigest(request);
  const keys = [...goal, path.planId, path.taskId, path.executionRunId, attemptId,
    requestDigest, sessionId, leaseId, leaseEpoch];
  const lockGoal = (sql: Sql, owner = false) => sql.query(
    'SELECT 1 FROM v2.goal_heads WHERE scope_id=$1 AND goal_id=$2 ' + (owner ? 'FOR UPDATE' : 'FOR SHARE'), goal);
  const read = async (sql: Sql) => {
    const { rows: [row] } = await sql.query(`SELECT disposition, command_id, claim_request_id FROM v2.g5_attempt_cancellations
      WHERE (scope_id,goal_id,plan_id,task_id,run_id,attempt_id,request_digest,session_id,lease_id,lease_epoch)
        =($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, keys);
    return row && receiptRow.parse(row);
  };
  const receipt = (row: z.infer<typeof receiptRow>) => ({ status: row.disposition, attemptId, path, sessionId, leaseId, leaseEpoch,
    requestDigest, claimRequestId: row.claim_request_id, correlationId: row.command_id });

  return {
    lockGoal,
    async blocksMutation(this: void, sql: Sql) {
      const row = await read(sql);
      return row !== undefined && row.disposition !== 'published';
    },
    async readDisposition(this: void, sql: Sql) {
      return (await read(sql))?.disposition;
    },
    async record(sql: Sql, claimRequestId: string, commandId: string, grant: GrantRef,
      observePublish: () => Promise<z.infer<typeof decision>>) {
      // Caller holds the Goal exclusively before inspecting launch/publish evidence.
      const previous = await read(sql);
      if (previous) return receipt(previous);
      const disposition = await observePublish();
      const { rows: [row] } = await sql.query(`INSERT INTO v2.g5_attempt_cancellations
        (scope_id,goal_id,plan_id,task_id,run_id,attempt_id,request_digest,session_id,lease_id,lease_epoch,
         claim_request_id,command_id,disposition,grant_id,grant_revision,grant_epoch)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
        RETURNING disposition, command_id, claim_request_id`,
      [...keys, claimRequestId, commandId, disposition, grant.grantId, grant.revision, grant.revokeEpoch]);
      return receipt(receiptRow.parse(row));
    },
  };
}
