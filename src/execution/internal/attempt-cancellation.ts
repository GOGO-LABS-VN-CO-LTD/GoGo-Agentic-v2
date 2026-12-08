import { createHmac } from 'node:crypto';
import { z } from 'zod';
import { canonicalDigest } from '../../contracts/digests.ts';
import type { ExecutionRequest } from '../../contracts/execution.ts';
import type { GrantRef } from '../../contracts/expansion.ts';
import { id } from '../../contracts/scope.ts';
import { scopeKey } from '../../persistence/postgres.ts';
import type { Sql } from '../../persistence/postgres.ts';
import type { PublishTarget } from './publisher.ts';
import type { WorkspaceBinding } from './worktrees.ts';

const decision = z.enum(['cancelled', 'published', 'publish_recovery_required']);
const receiptRow = z.object({ disposition: decision, command_id: id, claim_request_id: id });

export class AttemptCancelled extends Error {
  constructor() { super('execution_attempt_cancelled'); }
}

export function schedulerStopAttestor(environment: string, key: Uint8Array) {
  if (key.byteLength !== 32) throw new Error('scheduler_stop_key_invalid');
  const secret = Buffer.from(key);
  return (requestDigest: string, evidenceDigest: string) => createHmac('sha256', secret)
    .update(`g5-scheduler-stop-v1:${environment}:${requestDigest}:${evidenceDigest}`).digest('hex');
}

export function attemptCancellation(request: ExecutionRequest, target: PublishTarget, binding: WorkspaceBinding,
  attestStop?: ReturnType<typeof schedulerStopAttestor>) {
  const { path, attemptId, sessionId, leaseId, leaseEpoch, claimRequestId, worktreeId, write } = request;
  const goal = [scopeKey(path.scope), path.goalId];
  const requestDigest = canonicalDigest(request);
  const keys = [...goal, path.planId, path.taskId, path.executionRunId, attemptId,
    requestDigest, sessionId, leaseId, leaseEpoch];
  const lockGoal = (sql: Sql, owner = false) => sql.query(
    'SELECT 1 FROM v2.goal_heads WHERE scope_id=$1 AND goal_id=$2 ' + (owner ? 'FOR UPDATE' : 'FOR SHARE'), goal);
  const claimKeys = [...keys.slice(0, 4), claimRequestId, requestDigest, path.executionRunId,
    attemptId, leaseId, leaseEpoch, worktreeId];
  const proveStop = (stopDigest: string) => {
    const attestation = attestStop?.(requestDigest, stopDigest);
    return attestation && { digest: stopDigest, attestation };
  };
  const reconcileClaim = async (sql: Sql, verifiedStop?: string) => {
    const proof = verifiedStop && proveStop(verifiedStop);
    if (verifiedStop && !proof) throw new Error('scheduler_stop_authority_unavailable');
    const { rows: [row] } = await sql.query(
      'SELECT v2.reconcile_scheduler_claim($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) AS reconciled',
      [...claimKeys, verifiedStop ?? null, proof ? proof.attestation : null]);
    if (verifiedStop && row?.reconciled !== true) throw new Error('scheduler_stop_evidence_denied');
  };
  const read = async (sql: Sql) => {
    const { rows: [row] } = await sql.query(`SELECT disposition, command_id, claim_request_id FROM v2.g5_attempt_cancellations
      WHERE (scope_id,goal_id,plan_id,task_id,run_id,attempt_id,request_digest,session_id,lease_id,lease_epoch)
        =($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, keys);
    return row && receiptRow.parse(row);
  };
  const receipt = (row: z.infer<typeof receiptRow>) => ({ status: row.disposition, attemptId, path, sessionId, leaseId, leaseEpoch,
    requestDigest, claimRequestId: row.claim_request_id, correlationId: row.command_id });
  const observePublish = async (sql: Sql): Promise<z.infer<typeof decision>> => {
    if (!write) throw new Error('cancel_attempt_binding');
    const key = canonicalDigest({ repositoryId: target.repositoryId, key: write.key });
    const intent = canonicalDigest({ write, target, binding, attemptId });
    const { rows: [row] } = await sql.query(`SELECT r.status, a.g5_publish_fenced, d.attempt_id IS NOT NULL AS dispatched
      FROM v2.delivery_attempts a
      LEFT JOIN v2.g5_publish_dispatches d USING (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id)
      LEFT JOIN v2.effect_receipts r ON
        (r.scope_id,r.goal_id,r.plan_id,r.task_id,r.run_id,r.action_id,r.attempt_id)=
        (a.scope_id,a.goal_id,a.plan_id,a.task_id,a.run_id,a.action_id,a.attempt_id) AND r.status IN ('confirmed','absent')
      WHERE (a.scope_id,a.goal_id,a.plan_id,a.task_id,a.run_id,a.action_id,a.attempt_id,a.lease_id,a.lease_epoch)=
        ($1,$2,$3,$4,$5,$6,$7,$8,$9) AND a.body->>'kind'='g5_publish' AND a.body->>'intent'=$10`,
    [...keys.slice(0, 5), key, attemptId, leaseId, leaseEpoch, intent]);
    if (row?.status === 'confirmed') return 'published';
    if (row && row.status !== 'absent' && (row.dispatched === true || row.g5_publish_fenced !== true)) {
      return 'publish_recovery_required';
    }
    return 'cancelled';
  };
  const reconciled = async (sql: Sql, row: z.infer<typeof receiptRow>) =>
    row.disposition === 'publish_recovery_required' && await observePublish(sql) === 'published'
      ? { ...row, disposition: 'published' as const } : row;

  return {
    lockGoal,
    async bindClaim(sql: Sql) {
      const { rows: [row] } = await sql.query(
        'SELECT v2.bind_scheduler_claim($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) AS bound', claimKeys);
      return row?.bound === true;
    },
    reconcileClaim,
    proveStop,
    async blocksMutation(this: void, sql: Sql) {
      return await read(sql) !== undefined;
    },
    async readDisposition(this: void, sql: Sql) {
      const row = await read(sql);
      return row && (await reconciled(sql, row)).disposition;
    },
    async record(sql: Sql, claimRequestId: string, commandId: string, grant: GrantRef) {
      // Caller holds the Goal exclusively before inspecting launch/publish evidence.
      const previous = await read(sql);
      if (previous) {
        const current = await reconciled(sql, previous);
        if (current.disposition === 'cancelled') await reconcileClaim(sql);
        return receipt(current);
      }
      const disposition = await observePublish(sql);
      const { rows: [row] } = await sql.query(`INSERT INTO v2.g5_attempt_cancellations
        (scope_id,goal_id,plan_id,task_id,run_id,attempt_id,request_digest,session_id,lease_id,lease_epoch,
         claim_request_id,command_id,disposition,grant_id,grant_revision,grant_epoch)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
        RETURNING disposition, command_id, claim_request_id`,
      [...keys, claimRequestId, commandId, disposition, grant.grantId, grant.revision, grant.revokeEpoch]);
      if (disposition === 'cancelled') await reconcileClaim(sql);
      return receipt(receiptRow.parse(row));
    },
  };
}
