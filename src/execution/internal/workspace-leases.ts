import { withEntryStage } from './entry-diagnostic.ts';
import { LeaseSchema, AgentExecutionSchema } from '../../contracts/domain.ts';
import type { AgentExecution, Lease } from '../../contracts/domain.ts';
import { StopResultSchema } from '../../contracts/execution.ts';
import type { StopResult } from '../../contracts/execution.ts';
import { deny, EvidenceRefSchema } from '../../contracts/scope.ts';
import type { EvidenceRef } from '../../contracts/scope.ts';
import { ExecutionIsolationSchema } from '../../contracts/scope.ts';
import type { TenantContext } from '../../contracts/identity.ts';
import { scopeKey } from '../../persistence/postgres.ts';
import type { ConnectionBroker, Sql } from '../../persistence/postgres.ts';
import { canonicalDigest } from '../../contracts/digests.ts';
import type { MutationGuard, StopReceiptAuthority, WorkspaceHandoff, WorkspaceMutationFence } from './saved-work.ts';
import { WorkspaceBindingSchema } from './worktrees.ts';
import type { WorkspaceBinding } from './worktrees.ts';

export type LeaseClaim = { binding: WorkspaceBinding; execution: AgentExecution; lease: Lease };
export type LeaseClaimResult = { kind: 'claimed'; epoch: number } | { kind: 'busy'; holder: string; epoch: number }
  | { kind: 'never_started' };

export interface SavedWorkEvidenceAuthority {
  assertEvidence(binding: WorkspaceBinding, evidence: EvidenceRef, receipt: StopResult): void | 'quarantined';
}

type ClaimLifecycle = {
  lockGoal(sql: Sql): Promise<{ rowCount: number | null }>;
  bindClaim(sql: Sql): Promise<void>;
  reconcileClaim(sql: Sql, verifiedStop?: string): Promise<unknown>;
};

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

function receiptPath(receipt: StopResult) {
  return receipt.outcome === 'verified_stopped' ? receipt.identity.path : receipt.path;
}

export class WorkspaceLeaseCoordinator implements WorkspaceMutationFence {
  readonly #handoffs: ReadonlySet<string>;

  constructor(private readonly broker: Pick<ConnectionBroker, 'run'>, private readonly context: TenantContext,
    private readonly stops: StopReceiptAuthority, private readonly savedWork: SavedWorkEvidenceAuthority,
    trustedHandoffs: readonly WorkspaceHandoff[] = [], private readonly scheduler?: ClaimLifecycle) {
    // Supplied by trusted composition, independently of restore requests. Snapshot exact grants at construction.
    this.#handoffs = new Set(trustedHandoffs.map(grant => canonicalDigest(grant)));
  }

  #run<T>(binding: WorkspaceBinding, work: (sql: Sql) => Promise<T>, purpose = 'command'): Promise<T> {
    if (canonicalDigest(binding.path.scope) !== canonicalDigest(this.context.principal.scope)) {
      throw new Error('workspace_tenant_denied');
    }
    return this.broker.run(this.context, { purpose, action: 'read' }, work);
  }

  async #recoverableUnstarted(sql: Sql, binding: WorkspaceBinding, launchIntent: string): Promise<Lease | undefined> {
    const { rows: [row] } = await sql.query(`SELECT body FROM v2.leases
      WHERE (scope_id,goal_id,plan_id,task_id,run_id,worktree_id,lease_id,epoch,launch_intent)=($1,$2,$3,$4,$5,$6,$7,$8,$9)
        AND NOT launch_started AND (state='released' OR (state='held' AND expires_at <= clock_timestamp()))`,
    [...fields(binding), binding.worktreeId, binding.leaseId, binding.leaseEpoch, launchIntent]);
    if (!row) return undefined;
    const lease = leaseBody(row);
    await this.#assertExecution(sql, binding, lease);
    return lease;
  }

  canRecoverUnstarted(bindingInput: WorkspaceBinding, launchIntent: string): Promise<boolean> {
    const binding = WorkspaceBindingSchema.parse(bindingInput);
    return this.#run(binding, async sql => Boolean(await this.#recoverableUnstarted(sql, binding, launchIntent)), 'execution');
  }

  #releaseUnstarted(sql: Sql, lease: Lease) {
    return sql.query(`UPDATE v2.leases SET state='released', body=$4
      WHERE (scope_id,lease_id,epoch)=($1,$2,$3)`,
    [scopeKey(lease.path.scope), lease.leaseId, lease.epoch, { ...lease, state: 'released' }]);
  }

  releaseExpiredUnstarted(bindingInput: WorkspaceBinding, launchIntent: string): Promise<void> {
    const binding = WorkspaceBindingSchema.parse(bindingInput);
    return this.#run(binding, async sql => {
      await lockKeys(sql, binding);
      const lease = await this.#recoverableUnstarted(sql, binding, launchIntent);
      if (lease?.state === 'held') await this.#releaseUnstarted(sql, lease);
    }, 'execution');
  }

  claim(input: LeaseClaim, beforeClaim?: (sql: Sql) => void | Promise<void>, launchIntent?: string): Promise<LeaseClaimResult> {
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
    return this.#run(binding, async sql => {
      const scope = scopeKey(binding.path.scope);
      // Match the publisher's Goal-before-workspace lock order for execution claims.
      if (launchIntent !== undefined) {
        const goal = await sql.query('SELECT 1 FROM v2.goal_heads WHERE scope_id=$1 AND goal_id=$2 FOR SHARE',
          [scope, binding.path.goalId]);
        if (goal.rowCount !== 1) return deny('goal_unavailable');
      }
      await lockKeys(sql, binding);
      const clock = await sql.query('SELECT clock_timestamp()::text AS now');
      const acquiredAt = new Date(String(clock.rows[0]?.now)).toISOString();
      if (Date.parse(lease.expiresAt) <= Date.parse(acquiredAt)) throw new Error('lease_deadline_elapsed');
      lease = LeaseSchema.parse({ ...lease, acquiredAt });
      // execution_bindings is provisioner-owned and SELECT-only for v2_app. Advisory locks serialize the logical ref.
      await withEntryStage('lease.binding', async () => {
        const bound = await sql.query(`SELECT body FROM v2.execution_bindings
          WHERE scope_id=$1 AND worktree_id=$2 AND lease_id=$3`, [scope, binding.worktreeId, binding.leaseId]);
        if (bound.rowCount !== 1) throw new Error('workspace_not_provisioned');
        const provisioned = ExecutionIsolationSchema.parse(bound.rows[0]?.body);
        const expected = { version: 1 as const, scope: binding.path.scope, queueId: binding.queueId,
          credentialId: binding.credentialRef, repositoryId: binding.repositoryId,
          worktreeId: binding.worktreeId, leaseId: binding.leaseId };
        if (canonicalDigest(provisioned) !== canonicalDigest(expected)) throw new Error('workspace_binding_mismatch');
      });
      const active = await sql.query(`SELECT body, launch_intent, launch_started, expires_at <= clock_timestamp() AS expired FROM v2.leases
        WHERE scope_id=$1 AND worktree_id=$2 AND state <> 'released' FOR UPDATE`, [scope, binding.worktreeId]);
      const unstarted = launchIntent === undefined ? undefined : await this.#recoverableUnstarted(sql, binding, launchIntent);
      if (unstarted) {
        if (unstarted.state === 'held') await this.#releaseUnstarted(sql, unstarted);
        return { kind: 'never_started' };
      }
      const row = active.rows[0];
      const holder = row && leaseBody(row);
      const releasePending = holder && holder.epoch <= lease.epoch && holder.state === 'held'
        && row.expired === true && row.launch_intent !== null && row.launch_started === false;
      if (releasePending) {
        // A pending intent could not pass beginLaunch under these same locks.
        await this.#releaseUnstarted(sql, holder);
      }
      if (holder && !releasePending) return { kind: 'busy', holder: holder.path.executionRunId, epoch: holder.epoch };
      const history = await sql.query('SELECT COALESCE(MAX(epoch),0)::text AS epoch FROM v2.leases WHERE scope_id=$1 AND worktree_id=$2',
        [scope, binding.worktreeId]);
      if (lease.epoch <= Number(history.rows[0]?.epoch ?? 0)) throw new Error('lease_epoch_not_monotonic');
      await beforeClaim?.(sql);
      const key = fields(binding);
      await sql.query(`INSERT INTO v2.executions(scope_id,goal_id,plan_id,task_id,run_id,body)
        VALUES ($1,$2,$3,$4,$5,$6)`, [...key, execution]);
      await sql.query(`INSERT INTO v2.leases
        (scope_id,goal_id,plan_id,task_id,run_id,worktree_id,lease_id,epoch,scope_epoch,state,expires_at,body,launch_intent)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
      [...key, lease.worktreeId, lease.leaseId, lease.epoch, lease.scopeEpoch, lease.state, lease.expiresAt, lease, launchIntent ?? null]);
      await this.scheduler?.bindClaim(sql);
      return { kind: 'claimed', epoch: lease.epoch };
    }, launchIntent === undefined ? 'command' : 'execution');
  }

  beginLaunch(bindingInput: WorkspaceBinding, attemptId: string): Promise<void> {
    const binding = WorkspaceBindingSchema.parse(bindingInput);
    return this.#run(binding, async sql => {
      await this.#requireMutation(sql, binding);
      const result = await sql.query(`UPDATE v2.leases SET launch_started=true
        WHERE (scope_id,lease_id,epoch,launch_intent)=($1,$2,$3,$4) AND NOT launch_started
          AND expires_at > clock_timestamp()`, [scopeKey(binding.path.scope), binding.leaseId, binding.leaseEpoch, attemptId]);
      if (result.rowCount !== 1) throw new Error('launch_intent_unavailable');
    });
  }

  async #requireMutation(sql: Sql, binding: WorkspaceBinding): Promise<Lease> {
    await lockKeys(sql, binding);
    const row = await sql.query(`SELECT body, state, expires_at <= clock_timestamp() AS expired FROM v2.leases
      WHERE scope_id=$1 AND lease_id=$2 AND worktree_id=$3 AND epoch=$4 FOR SHARE`,
    [scopeKey(binding.path.scope), binding.leaseId, binding.worktreeId, binding.leaseEpoch]);
    if (row.rowCount !== 1) throw new Error('stale_lease_epoch');
    if (row.rows[0]?.state !== 'held') throw new Error('lease_not_held');
    if (row.rows[0]?.expired === true) throw new Error('lease_expired');
    const lease = leaseBody(row.rows[0]);
    await this.#assertExecution(sql, binding, lease);
    return lease;
  }

  async #assertExecution(sql: Sql, binding: WorkspaceBinding, lease: Lease): Promise<void> {
    if (canonicalDigest(lease.path) !== canonicalDigest(binding.path)) throw new Error('lease_run_mismatch');
    const execution = await sql.query(`SELECT body FROM v2.executions
      WHERE scope_id=$1 AND goal_id=$2 AND plan_id=$3 AND task_id=$4 AND run_id=$5`, fields(binding));
    if (execution.rowCount !== 1) throw new Error('lease_execution_missing');
    const run = AgentExecutionSchema.parse(execution.rows[0]?.body);
    if (run.sessionId !== binding.sessionId || run.isolation.leaseId !== binding.leaseId || run.leaseEpoch !== binding.leaseEpoch
        || run.isolation.queueId !== binding.queueId || run.isolation.repositoryId !== binding.repositoryId
        || run.isolation.worktreeId !== binding.worktreeId || run.isolation.credentialId !== binding.credentialRef) {
      throw new Error('lease_session_mismatch');
    }
  }

  requireMutation(bindingInput: WorkspaceBinding): Promise<Lease> {
    const binding = WorkspaceBindingSchema.parse(bindingInput);
    return this.#run(binding, sql => this.#requireMutation(sql, binding));
  }

  // A grant is usable only on the released source lease immediately preceding the current holder.
  async #requireHandoff(sql: Sql, source: WorkspaceBinding, target: WorkspaceBinding): Promise<void> {
    const scope = scopeKey(target.path.scope);
    if (scopeKey(source.path.scope) !== scope || source.worktreeId !== target.worktreeId) throw new Error('saved_work_handoff_denied');
    const previous = await sql.query(`SELECT body, state, lease_id, epoch::text AS epoch FROM v2.leases
      WHERE scope_id=$1 AND worktree_id=$2 AND epoch < $3 ORDER BY epoch DESC LIMIT 1`,
    [scope, target.worktreeId, target.leaseEpoch]);
    const row = previous.rows[0];
    if (!row || row.state !== 'released' || row.lease_id !== source.leaseId || Number(row.epoch) !== source.leaseEpoch
        || canonicalDigest(leaseBody(row).path) !== canonicalDigest(source.path)) throw new Error('saved_work_handoff_denied');
    const execution = await sql.query(`SELECT body FROM v2.executions
      WHERE scope_id=$1 AND goal_id=$2 AND plan_id=$3 AND task_id=$4 AND run_id=$5`, fields(source));
    const run = execution.rowCount === 1 ? AgentExecutionSchema.parse(execution.rows[0]?.body) : undefined;
    if (run?.sessionId !== source.sessionId || run.isolation.leaseId !== source.leaseId || run.leaseEpoch !== source.leaseEpoch) {
      throw new Error('saved_work_handoff_denied');
    }
  }

  // The transaction, its advisory locks and the shared row lock stay open while `work` runs, so no claim or
  // release can interleave. `guard.assertHeld()` re-reads state and database-clock expiry on that transaction.
  withMutation<T>(bindingInput: WorkspaceBinding, work: (guard: MutationGuard, sql: Sql) => Promise<T> | T,
    handoff?: WorkspaceHandoff, execution?: { lockGoal(sql: Sql): Promise<unknown> }): Promise<T> {
    const binding = WorkspaceBindingSchema.parse(bindingInput);
    if (handoff && (canonicalDigest(handoff.target) !== canonicalDigest(binding)
        || !this.#handoffs.has(canonicalDigest(handoff)))) return Promise.reject(new Error('saved_work_handoff_denied'));
    return this.#run(binding, async sql => {
      if (execution) await execution.lockGoal(sql);
      await this.#requireMutation(sql, binding);
      if (handoff) await this.#requireHandoff(sql, handoff.source, binding);
      return work({ assertHeld: async () => { await this.#requireMutation(sql, binding); } }, sql);
    }, execution ? 'execution' : 'command');
  }

  recordStop(bindingInput: WorkspaceBinding, receiptInput: StopResult,
    savedWork?: EvidenceRef | (() => EvidenceRef)): Promise<'blocked' | 'released'> {
    const binding = WorkspaceBindingSchema.parse(bindingInput);
    const receipt = StopResultSchema.parse(receiptInput);
    if (canonicalDigest(receiptPath(receipt)) !== canonicalDigest(binding.path)
        || (receipt.outcome === 'verified_stopped' && receipt.identity.sessionId !== binding.sessionId)) {
      throw new Error('foreign_stop_receipt');
    }
    if (receipt.outcome === 'verified_stopped' && typeof savedWork !== 'function' && !EvidenceRefSchema.safeParse(savedWork).success) {
      throw new Error('saved_work_evidence_required');
    }
    return this.#run(binding, async sql => {
      if (this.scheduler && (await this.scheduler.lockGoal(sql)).rowCount !== 1) return deny('goal_unavailable');
      await lockKeys(sql, binding);
      const row = await sql.query(`SELECT body, state FROM v2.leases
        WHERE scope_id=$1 AND lease_id=$2 AND worktree_id=$3 AND epoch=$4 FOR UPDATE`,
      [scopeKey(binding.path.scope), binding.leaseId, binding.worktreeId, binding.leaseEpoch]);
      if (row.rowCount !== 1) throw new Error('stale_lease_epoch');
      const lease = leaseBody(row.rows[0]!);
      await this.#assertExecution(sql, binding, lease);
      if (row.rows[0]?.state === 'released') {
        await this.scheduler?.reconcileClaim(sql);
        return 'released';
      }
      this.stops.assertCurrent(binding, receipt);
      let disposition: void | 'quarantined' = undefined;
      let evidence: EvidenceRef | undefined;
      if (savedWork) {
        evidence = EvidenceRefSchema.parse(typeof savedWork === 'function' ? savedWork() : savedWork);
        disposition = this.savedWork.assertEvidence(binding, evidence, receipt);
        this.stops.assertCurrent(binding, receipt);
      }
      // An identity quarantine keeps the workspace fenced even though the process was verified stopped.
      const state = receipt.outcome === 'stop_unconfirmed' || disposition === 'quarantined' ? 'stop_unconfirmed' : 'released';
      const next = LeaseSchema.parse({ ...lease, state });
      await sql.query(`UPDATE v2.leases SET state=$5, body=$6
        WHERE scope_id=$1 AND lease_id=$2 AND worktree_id=$3 AND epoch=$4 AND state <> 'released'`,
      [scopeKey(binding.path.scope), binding.leaseId, binding.worktreeId, binding.leaseEpoch, state, next]);
      if (state === 'released') {
        await this.scheduler?.reconcileClaim(sql, receipt.outcome === 'verified_stopped'
          ? canonicalDigest({ receipt, evidence }) : undefined);
      }
      return state === 'released' ? 'released' : 'blocked';
    }, this.scheduler ? 'execution' : 'command');
  }
}
