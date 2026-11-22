import { LeaseSchema, AgentExecutionSchema } from '../../contracts/domain.ts';
import type { AgentExecution, Lease } from '../../contracts/domain.ts';
import { StopResultSchema } from '../../contracts/execution.ts';
import type { StopResult } from '../../contracts/execution.ts';
import { EvidenceRefSchema } from '../../contracts/scope.ts';
import type { EvidenceRef } from '../../contracts/scope.ts';
import { ExecutionIsolationSchema } from '../../contracts/scope.ts';
import { scopeKey } from '../../persistence/postgres.ts';
import { canonicalDigest } from '../../contracts/digests.ts';
import type { ConnectionPool, Sql } from '../../persistence/postgres.ts';
import { transaction, withConnection } from '../../persistence/postgres.ts';
import { WorkspaceBindingSchema } from './worktrees.ts';
import type { WorkspaceBinding } from './worktrees.ts';

export type LeaseClaim = { binding: WorkspaceBinding; execution: AgentExecution; lease: Lease };
export type LeaseClaimResult = { kind: 'claimed'; epoch: number } | { kind: 'busy'; holder: string; epoch: number };

function fields(binding: WorkspaceBinding): [string, string, string, string, string] {
  const { path } = binding;
  return [scopeKey(path.scope), path.goalId, path.planId, path.taskId, path.executionRunId];
}

async function lockKeys(sql: Sql, binding: WorkspaceBinding): Promise<void> {
  const keys = [`ref:${binding.repositoryId}:${binding.canonicalRef}`, `tree:${binding.worktreeId}`].sort();
  for (const key of keys) await sql.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 0))', [key]);
}

function leaseBody(row: Record<string, unknown>): Lease {
  return LeaseSchema.parse(row.body);
}

export class WorkspaceLeaseCoordinator {
  constructor(private readonly pool: ConnectionPool) {}

  claim(input: LeaseClaim): Promise<LeaseClaimResult> {
    const binding = WorkspaceBindingSchema.parse(input.binding);
    const execution = AgentExecutionSchema.parse(input.execution);
    let lease = LeaseSchema.parse(input.lease);
    if (scopeKey(binding.path.scope) !== scopeKey(execution.path.scope)
        || scopeKey(binding.path.scope) !== scopeKey(lease.path.scope)
        || binding.path.executionRunId !== execution.path.executionRunId
        || binding.path.executionRunId !== lease.path.executionRunId
        || binding.sessionId !== execution.sessionId || binding.leaseId !== execution.isolation.leaseId
        || binding.leaseId !== lease.leaseId || binding.leaseEpoch !== execution.leaseEpoch
        || binding.leaseEpoch !== lease.epoch || binding.worktreeId !== lease.worktreeId
        || binding.queueId !== execution.isolation.queueId || binding.credentialRef !== execution.isolation.credentialId
        || binding.repositoryId !== execution.isolation.repositoryId || binding.worktreeId !== execution.isolation.worktreeId) {
      throw new Error('lease_claim_binding_mismatch');
    }
    return withConnection(this.pool, client => transaction(client, async sql => {
      await lockKeys(sql, binding);
      const clock = await sql.query('SELECT clock_timestamp()::text AS now');
      const acquiredAt = new Date(String(clock.rows[0]?.now)).toISOString();
      if (Date.parse(lease.expiresAt) <= Date.parse(acquiredAt)) throw new Error('lease_deadline_elapsed');
      lease = LeaseSchema.parse({ ...lease, acquiredAt });
      const scope = scopeKey(binding.path.scope);
      const bound = await sql.query(`SELECT body FROM v2.execution_bindings
        WHERE scope_id=$1 AND worktree_id=$2 AND lease_id=$3 FOR SHARE`, [scope, binding.worktreeId, binding.leaseId]);
      if (bound.rowCount !== 1) throw new Error('workspace_not_provisioned');
      const provisioned = ExecutionIsolationSchema.parse(bound.rows[0]?.body);
      const expected = { version: 1 as const, scope: binding.path.scope, queueId: binding.queueId,
        credentialId: binding.credentialRef, repositoryId: binding.repositoryId,
        worktreeId: binding.worktreeId, leaseId: binding.leaseId };
      if (canonicalDigest(provisioned) !== canonicalDigest(expected)) throw new Error('workspace_binding_mismatch');
      const active = await sql.query(`SELECT body FROM v2.leases
        WHERE scope_id=$1 AND worktree_id=$2 AND state <> 'released' FOR UPDATE`, [scope, binding.worktreeId]);
      if (active.rowCount) {
        const holder = leaseBody(active.rows[0]!);
        return { kind: 'busy', holder: holder.path.executionRunId, epoch: holder.epoch };
      }
      const history = await sql.query('SELECT COALESCE(MAX(epoch),0)::text AS epoch FROM v2.leases WHERE scope_id=$1 AND worktree_id=$2',
        [scope, binding.worktreeId]);
      const previous = Number(history.rows[0]?.epoch ?? 0);
      if (lease.epoch <= previous) throw new Error('lease_epoch_not_monotonic');
      const key = fields(binding);
      await sql.query(`INSERT INTO v2.executions(scope_id,goal_id,plan_id,task_id,run_id,body)
        VALUES ($1,$2,$3,$4,$5,$6)`, [...key, execution]);
      await sql.query(`INSERT INTO v2.leases
        (scope_id,goal_id,plan_id,task_id,run_id,worktree_id,lease_id,epoch,scope_epoch,state,expires_at,body)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
      [...key, lease.worktreeId, lease.leaseId, lease.epoch, lease.scopeEpoch, lease.state, lease.expiresAt, lease]);
      return { kind: 'claimed', epoch: lease.epoch };
    }));
  }

  async requireMutation(bindingInput: WorkspaceBinding): Promise<Lease> {
    const binding = WorkspaceBindingSchema.parse(bindingInput);
    return withConnection(this.pool, client => transaction(client, async sql => {
      await lockKeys(sql, binding);
      const row = await sql.query(`SELECT body, state, expires_at <= clock_timestamp() AS expired FROM v2.leases
        WHERE scope_id=$1 AND lease_id=$2 AND worktree_id=$3 AND epoch=$4 FOR SHARE`,
      [scopeKey(binding.path.scope), binding.leaseId, binding.worktreeId, binding.leaseEpoch]);
      if (row.rowCount !== 1) throw new Error('stale_lease_epoch');
      const lease = leaseBody(row.rows[0]!);
      if (row.rows[0]?.state !== 'held') throw new Error('lease_not_held');
      if (row.rows[0]?.expired === true) throw new Error('lease_expired');
      if (lease.path.executionRunId !== binding.path.executionRunId) throw new Error('lease_run_mismatch');
      const execution = await sql.query(`SELECT body FROM v2.executions
        WHERE scope_id=$1 AND goal_id=$2 AND plan_id=$3 AND task_id=$4 AND run_id=$5`, fields(binding));
      const run = AgentExecutionSchema.parse(execution.rows[0]?.body);
      if (run.sessionId !== binding.sessionId || run.isolation.leaseId !== binding.leaseId || run.leaseEpoch !== binding.leaseEpoch) {
        throw new Error('lease_session_mismatch');
      }
      return lease;
    }));
  }

  async recordStop(bindingInput: WorkspaceBinding, attemptId: string, receiptInput: StopResult,
    savedWork?: EvidenceRef): Promise<'blocked' | 'released'> {
    const binding = WorkspaceBindingSchema.parse(bindingInput);
    const receipt = StopResultSchema.parse(receiptInput);
    const receiptAttempt = receipt.outcome === 'verified_stopped' ? receipt.identity.attemptId : receipt.attemptId;
    const receiptPath = receipt.outcome === 'verified_stopped' ? receipt.identity.path : receipt.path;
    if (receiptAttempt !== attemptId || canonicalDigest(receiptPath) !== canonicalDigest(binding.path)
        || (receipt.outcome === 'verified_stopped' && receipt.identity.sessionId !== binding.sessionId)) {
      throw new Error('foreign_stop_receipt');
    }
    if (receipt.outcome === 'verified_stopped' && !EvidenceRefSchema.safeParse(savedWork).success) {
      throw new Error('saved_work_evidence_required');
    }
    if (savedWork && !savedWork.evidenceId.startsWith('saved-work:')) throw new Error('invalid_saved_work_evidence');
    return withConnection(this.pool, client => transaction(client, async sql => {
      await lockKeys(sql, binding);
      const row = await sql.query(`SELECT body FROM v2.leases
        WHERE scope_id=$1 AND lease_id=$2 AND worktree_id=$3 AND epoch=$4 FOR UPDATE`,
      [scopeKey(binding.path.scope), binding.leaseId, binding.worktreeId, binding.leaseEpoch]);
      if (row.rowCount !== 1) throw new Error('stale_lease_epoch');
      const lease = leaseBody(row.rows[0]!);
      if (lease.path.executionRunId !== binding.path.executionRunId) throw new Error('lease_run_mismatch');
      const state = receipt.outcome === 'stop_unconfirmed' ? 'stop_unconfirmed' : 'released';
      const next = LeaseSchema.parse({ ...lease, state });
      await sql.query(`UPDATE v2.leases SET state=$5, body=$6
        WHERE scope_id=$1 AND lease_id=$2 AND worktree_id=$3 AND epoch=$4`,
      [scopeKey(binding.path.scope), binding.leaseId, binding.worktreeId, binding.leaseEpoch, state, next]);
      return state === 'released' ? 'released' : 'blocked';
    }));
  }
}
