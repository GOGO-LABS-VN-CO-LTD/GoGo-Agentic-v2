import { createRequire } from 'node:module';
import { readFile } from 'node:fs/promises';
import { requirePrincipalOrigin } from './principal-broker.ts';
import type { DeploymentBinding } from './principal-broker.ts';
import type { ReasoningMigrationKeys } from '../reasoning/migrate.ts';
import { z } from 'zod';
import { sha256 } from '../contracts/digests.ts';
import { requireContext } from '../contracts/identity.ts';
import { rolePolicyDigest, RolePolicySchema } from '../contracts/policy.ts';
import type { RolePolicy } from '../contracts/policy.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { deny, id, ScopeSchema } from '../contracts/scope.ts';
import type { Scope } from '../contracts/scope.ts';

export type Sql = {
  failure?: Promise<never>;
  query(sql: string, parameters?: unknown[]): Promise<{ rows: Record<string, unknown>[]; rowCount: number | null; command?: string | null }>;
};
export type Connection = Sql & { release(destroy?: boolean): void };
export type ConnectionPool = {
  connect(): Promise<Connection>;
  end(): Promise<void>;
};

const requirePackage = createRequire(import.meta.url);
const applicationPoolCap = 16;
const idleTransactionTimeoutMs = 15_000;
let reservedConnections = 0;
type PoolConfig = {
  connectionString: string;
  max: number;
  allowExitOnIdle?: boolean;
  connectionTimeoutMillis?: number;
  statement_timeout: number;
  idle_in_transaction_session_timeout: number;
};
type ErrorListener = (error: Error) => void;
type DriverClient = Connection & {
  on(event: 'error', listener: ErrorListener): void;
  removeListener(event: 'error', listener: ErrorListener): void;
};
type DriverPool = Omit<ConnectionPool, 'connect'> & {
  connect(): Promise<DriverClient>;
  on(event: 'error', listener: ErrorListener): void;
};
function hasPool(value: unknown): value is { Pool: new (config: PoolConfig) => DriverPool } {
  return typeof value === 'object' && value !== null && 'Pool' in value && typeof value.Pool === 'function';
}

// The driver is loaded only in processes that open PostgreSQL connections.
export function postgresPool(connectionString: string, max: number,
  options?: Pick<PoolConfig, 'allowExitOnIdle' | 'connectionTimeoutMillis'>): ConnectionPool {
  if (!Number.isInteger(max) || max < 1 || reservedConnections + max > applicationPoolCap) return deny('invalid_pool_cap');
  const driver: unknown = requirePackage('pg');
  if (!hasPool(driver)) return deny('invalid_pg_driver');
  const pool = new driver.Pool({ ...options, connectionString, max, statement_timeout: 30_000,
    idle_in_transaction_session_timeout: idleTransactionTimeoutMs });
  // pg removes the failed idle client before emitting this event on the pool.
  pool.on('error', () => process.emitWarning('PostgreSQL idle client disconnected', { code: 'V2_PG_IDLE_CLIENT' }));
  reservedConnections += max;
  let closing: Promise<void> | undefined;
  return {
    async connect() {
      const client = await pool.connect();
      let disconnected: Error | undefined;
      let released = false;
      let reject!: (error: Error) => void;
      const failure = new Promise<never>((_resolve, fail) => { reject = fail; });
      // Direct consumers can use query/release without observing the failure promise.
      void failure.catch(() => undefined);
      const onError: ErrorListener = error => {
        disconnected ??= error;
        reject(error);
      };
      client.on('error', onError);
      return {
        failure,
        query(statement, parameters) {
          if (disconnected) return Promise.reject(disconnected);
          if (released) return Promise.reject(new Error('connection_released'));
          return client.query(statement, parameters);
        },
        release(destroy) {
          released = true;
          client.removeListener('error', onError);
          client.release(destroy || disconnected !== undefined);
        },
      };
    },
    end() {
      closing ??= pool.end().then(() => { reservedConnections -= max; });
      return closing;
    },
  };
}

export function scopeParts(input: Scope): [string, string, string, string] {
  const scope = ScopeSchema.parse(input);
  return scope.kind === 'personal_domain'
    ? [scope.kind, scope.personalDomainId, '', '']
    : [scope.kind, scope.organizationId, 'workspaceId' in scope ? scope.workspaceId : '',
      'productId' in scope ? scope.productId : ''];
}

export function scopeKey(scope: Scope): string { return scopeParts(scope).join('|'); }

type RollbackAction = { error: unknown; afterRollback?: () => Promise<void> };
const activeTransactions = new WeakMap<Sql, { rollback?: RollbackAction }>();
const releasedActions = new WeakMap<Connection, (() => Promise<void>)[]>();

export function requireTransaction(sql: Sql): void {
  if (!activeTransactions.has(sql)) deny('policy_transaction_required');
}

// A denial must survive the rollback, even when the caller catches it inside the transaction.
export function rollbackWith(sql: Sql, error: unknown, afterRollback?: () => Promise<void>): never {
  const state = activeTransactions.get(sql);
  if (!state) return deny('policy_transaction_required');
  state.rollback ??= { error, ...(afterRollback && { afterRollback }) };
  throw state.rollback.error;
}

// A read-only snapshot never takes a row lock, so it cannot wait on a writer or block one. An imported snapshot
// (pg_export_snapshot of a transaction that is still open) gives a second login the exact same view.
export type ReadOnlySnapshot = { readOnly: true; importSnapshot?: string };
const exportedSnapshot = /^[0-9A-F]{8}-[0-9A-F]{8}-[0-9]{1,10}$/u;
// SET TRANSACTION SNAPSHOT takes no bind parameter: the literal is formed only from an id of pg_export_snapshot's shape.
function snapshotStatement(snapshotId: string) {
  if (!exportedSnapshot.test(snapshotId)) return deny('snapshot_binding');
  return `SET TRANSACTION SNAPSHOT '${snapshotId}'`;
}

export async function transaction<T>(client: Connection, work: (sql: Sql) => Promise<T>,
  snapshot: boolean | ReadOnlySnapshot = false): Promise<T> {
  const readOnly = typeof snapshot === 'object' ? snapshot : undefined;
  const importing = readOnly?.importSnapshot === undefined ? undefined : snapshotStatement(readOnly.importSnapshot);
  await client.query(readOnly ? 'BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY'
    : snapshot ? 'BEGIN ISOLATION LEVEL REPEATABLE READ' : 'BEGIN');
  const sql: Sql = {
    ...(client.failure && { failure: client.failure }),
    query: (statement, parameters) => client.query(statement, parameters),
  };
  const state: { rollback?: RollbackAction } = {};
  activeTransactions.set(sql, state);
  try {
    // An imported snapshot must be set before any other query of the transaction.
    if (importing) await client.query(snapshotStatement(readOnly!.importSnapshot!));
    const result = await work(sql);
    if (state.rollback) throw state.rollback.error;
    await client.query('COMMIT');
    return result;
  } catch (error) {
    await client.query('ROLLBACK').catch(() => undefined);
    if (state.rollback?.afterRollback) {
      const actions = releasedActions.get(client);
      if (actions) actions.push(state.rollback.afterRollback);
      else await state.rollback.afterRollback();
    }
    throw error;
  } finally {
    activeTransactions.delete(sql);
    tenantBindings.delete(sql);
  }
}

// Bound the caller's wait even when the underlying driver never settles.
export async function untilAborted<T>(operation: Promise<T>, signal: AbortSignal): Promise<T> {
  let abort!: () => void;
  const stopped = new Promise<never>((_resolve, reject) => {
    abort = () => reject(signal.reason instanceof Error ? signal.reason : new Error('transaction_aborted', { cause: signal.reason }));
    signal.addEventListener('abort', abort, { once: true });
    if (signal.aborted) abort();
  });
  try {
    return await Promise.race([stopped, operation]);
  } finally {
    signal.removeEventListener('abort', abort);
  }
}

export async function withConnection<T>(pool: ConnectionPool, work: (client: Connection) => Promise<T>,
  signal?: AbortSignal): Promise<T> {
  signal?.throwIfAborted();
  const checkout = pool.connect();
  let client: Connection;
  try {
    client = await (signal ? untilAborted(checkout, signal) : checkout);
  } catch (error) {
    if (signal?.aborted) {
      // A queued checkout cannot be cancelled in pg. Return any late idle client.
      void checkout.then(late => late.release()).catch(() => undefined);
    }
    throw error;
  }
  // If checkout itself outlasted the request, the idle client is still healthy.
  if (signal?.aborted) {
    client.release();
    signal.throwIfAborted();
  }
  const actions: (() => Promise<void>)[] = [];
  releasedActions.set(client, actions);
  let destroy = true;
  try {
    const operation = work(client);
    const connected = client.failure ? Promise.race([client.failure, operation]) : operation;
    const result = await (signal ? untilAborted(connected, signal) : connected);
    destroy = false;
    return result;
  } finally {
    releasedActions.delete(client);
    client.release(destroy);
    for (const action of actions) await action();
  }
}

export async function withTimeout<T>(work: (signal: AbortSignal) => Promise<T>, timeoutMs: number, code: string): Promise<T> {
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => {
      const error = new Error(code);
      reject(error);
      controller.abort(error);
    }, timeoutMs);
  });
  try {
    return await Promise.race([work(controller.signal), timeout]);
  } finally {
    clearTimeout(timer);
  }
}

// Authority callbacks may hold row locks. Fail before PostgreSQL's idle transaction timeout.
export function transactionIO<T>(work: () => Promise<T>): Promise<T> {
  // Some paths resolve two authorities between SQL statements.
  return withTimeout(work, 5_000, 'transaction_authority_timeout');
}

export const JournalHeadSchema = z.strictObject({
  sequence: z.int().nonnegative(), hash: z.string().regex(/^[a-f0-9]{64}$/),
});
export type JournalHead = z.infer<typeof JournalHeadSchema>;
export interface DenialAuthority {
  head(): Promise<JournalHead>;
}

export type DeploymentPolicy = { environmentId: string; rolePolicy: RolePolicy; legacyPreplanClose?: true };
type BrokerRequest = { purpose: string; action: 'read' | 'export'; snapshot?: boolean;
  preplanCloseIssuance?: true; order?: { lineage: string; sequence: number; token: string };
  // TGP-P1b: a transaction that mints a grant (0114). It takes the shared recovery lock first, then binds its tenant,
  // then the recovery gate exclusively, before any Goal lock.
  planningClaim?: true;
  // TGP-P1b: a claimed planning attempt's provider start (and later publish). It takes the shared recovery lock before
  // the journal head and the normal shared gate, so recovery's exclusive lock order is never inverted; the transaction
  // then fences the route/binding/pin keys and rechecks the attempt on this same connection.
  recoveryShared?: true;
  readOnly?: true; importSnapshot?: string };

// The non-locking form of lock_open_gate for a read-only snapshot: the recovery gate must be open at the bound
// watermark/head, read in the transaction's own snapshot, for a member that holds the command purpose and privilege.
export const readOnlyGate = "SELECT v2.binding('command') AS ready";

const tenantBindings = new WeakMap<Sql, { context: TenantContext; request: BrokerRequest; head: JournalHead;
  deployment: DeploymentBinding | undefined }>();

export function tenantBinding(sql: Sql) {
  return tenantBindings.get(sql);
}

// Call only in a transaction. Mutators bind here and take their own exclusive gate lock in SQL.
export async function bindTenantSettings(sql: Sql, context: TenantContext, request: BrokerRequest,
  head: JournalHead, deployment?: DeploymentBinding): Promise<void> {
  const { principal, scopeEpoch, sessionId } = context;
  requireContext(context, principal.scope, scopeEpoch);
  const { environmentId, policyDigest, externalDigest } = requirePrincipalOrigin(context, deployment);
  const purpose = id.parse(request.purpose);
  const action = z.enum(['read', 'export']).parse(request.action);
  const [kind, root, workspace, product] = scopeParts(principal.scope);
  await sql.query(`SELECT set_config('v2.actor', $1, true), set_config('v2.principal', $2, true),
    set_config('v2.root_kind', $3, true), set_config('v2.root_id', $4, true),
    set_config('v2.workspace', $5, true), set_config('v2.product', $6, true),
    set_config('v2.purpose', $7, true), set_config('v2.action', $8, true), set_config('v2.epoch', $9, true),
    set_config('v2.role', $10, true), set_config('v2.watermark', $11, true), set_config('v2.head', $12, true),
    set_config('v2.session', $13, true), set_config('v2.environment', $14, true),
    set_config('v2.policy', $15, true), set_config('v2.channel', $16, true),
    set_config('v2.external_digest', $17, true)`, [
    principal.subject.actorId, principal.subject.principalId, kind, root, workspace, product, purpose, action,
    String(scopeEpoch), principal.role, String(head.sequence), head.hash, sessionId,
    environmentId, policyDigest, context.channel, externalDigest,
  ]);
  if (context.telegram) await sql.query("SELECT set_config('v2.telegram_bot', $1, true)", [context.telegram.botId]);
  if (request.order) {
    const { lineage, sequence, token } = request.order;
    await sql.query(`SELECT set_config('v2.order_lineage', $1, true), set_config('v2.order_sequence', $2, true),
      set_config('v2.order_token', $3, true)`, [lineage, String(sequence), token]);
  }
  tenantBindings.set(sql, { context, request: { ...request }, head, deployment });
}

export class ConnectionBroker {
  private readonly deployment: DeploymentBinding | undefined;

  constructor(private readonly pool: ConnectionPool, private readonly denials: DenialAuthority,
    private readonly assumeAppRole = false, deployment?: DeploymentPolicy) {
    this.deployment = deployment && Object.freeze({
      environmentId: id.parse(deployment.environmentId), policyDigest: rolePolicyDigest(RolePolicySchema.parse(deployment.rolePolicy), deployment.legacyPreplanClose),
    });
  }

  async run<T>(context: TenantContext, request: BrokerRequest, work: (sql: Sql) => Promise<T>,
    signal?: AbortSignal): Promise<T> {
    if (!context?.principal) return deny('invalid_or_stale_scope');
    requireContext(context, context.principal.scope, context.scopeEpoch);
    id.parse(request.purpose);
    z.enum(['read', 'export']).parse(request.action);
    if (request.readOnly) {
      if (request.preplanCloseIssuance || request.order || request.purpose !== 'command' || request.action !== 'read') {
        return deny('read_only_binding');
      }
      return withConnection(this.pool, client => transaction(client, async sql => {
        if (this.assumeAppRole) await sql.query('SET LOCAL ROLE v2_app');
        const head = JournalHeadSchema.parse(await transactionIO(() => this.denials.head()));
        await bindTenantSettings(sql, context, request, head, this.deployment);
        if ((await sql.query(readOnlyGate)).rows[0]?.ready !== true) return deny('denial_authority_unavailable');
        return work(sql);
      }, { readOnly: true, ...(request.importSnapshot !== undefined && { importSnapshot: request.importSnapshot }) }), signal);
    }
    return withConnection(this.pool, client => transaction(client, async sql => {
      if (this.assumeAppRole) await sql.query('SET LOCAL ROLE v2_app');
      if (request.planningClaim) {
        await sql.query('SELECT pg_advisory_xact_lock_shared(171, 2)');
        const fenced = JournalHeadSchema.parse(await transactionIO(() => this.denials.head()));
        await bindTenantSettings(sql, context, request, fenced, this.deployment);
        const locked = await sql.query('SELECT v2.lock_telegram_planning_gate($1, $2) AS ready', [String(fenced.sequence), fenced.hash]);
        if (locked.rows[0]?.ready !== true) return deny('denial_authority_unavailable');
        return work(sql);
      }
      if (request.recoveryShared) await sql.query('SELECT pg_advisory_xact_lock_shared(171, 2)');
      const head = JournalHeadSchema.parse(await transactionIO(() => this.denials.head()));
      const gate = await sql.query(request.preplanCloseIssuance
        ? 'SELECT v2.lock_preplan_close_gate($1, $2) AS ready'
        : 'SELECT v2.lock_open_gate($1, $2) AS ready', [String(head.sequence), head.hash]);
      if (gate.rows[0]?.ready !== true) return deny('denial_authority_unavailable');
      await bindTenantSettings(sql, context, request, head, this.deployment);
      return work(sql);
    }, request.snapshot), signal);
  }
}

// Append only, in merge order. The runner is positional: history row N must equal the Nth name here,
// so the file number is not the order. Never insert or reorder entries already applied anywhere.
const migrationsThroughS2 = ['0001_identity.sql', '0002_brain.sql', '0003_control.sql', '0005_effect_fences.sql',
  '0006_effect_start.sql', '0007_workflow.sql', '0008_reasoning.sql', '0009_context.sql', '0010_reasoning_fences.sql',
  '0011_reasoning_recovery.sql', '0012_launcher_failure.sql', '0013_workflow_retry.sql', '0014_exhausted_reasoning_claim.sql', '0015_goal_recovery.sql',
  '0016_candidate_bytes.sql', '0017_plan_critique.sql', '0018_planning_benchmark.sql', '0019_owner_review.sql',
  '0020_replan.sql', '0021_owner_review_repair.sql', '0022_critique_authority.sql', '0023_verified_reviews.sql',
  '0024_critique_attest.sql', '0025_critique_attest_binding.sql', '0026_policy.sql'] as const;
const migrationsThroughS3 = [...migrationsThroughS2, '0028_policy_facts.sql'] as const;
export const recovery033Migrations = [...migrationsThroughS3, '0029_command_policy.sql', '0030_notice_openrouter.sql',
  '0031_brain_turn_records.sql', '0032_brain_snapshots.sql', '0033_brain_provider_bindings.sql',
  '0034_brain_registry_recovery.sql'] as const;
export const recovery035Migrations = [...recovery033Migrations, '0035_brain_credential_issuance.sql'] as const;
const recovery036Migrations = [...recovery035Migrations, '0036_brain_consume_peer_binding.sql'] as const;
const recovery037Migrations = [...recovery036Migrations, '0037_brain_claim_peer_binding.sql'] as const;
const recovery038Migrations = [...recovery037Migrations, '0038_goal_evidence_bindings.sql'] as const;
const recovery039Migrations = [...recovery038Migrations, '0039_company_goal_evidence.sql'] as const;
const recovery042Migrations = [...recovery039Migrations, '0040_v1_import_history.sql', '0041_v1_import_history_write.sql',
  '0042_v1_import_receipt_guard.sql'] as const;
const recovery043Migrations = [...recovery042Migrations, '0043_v1_import_write_guard.sql'] as const;
const recovery044Migrations = [...recovery043Migrations, '0044_g5_execution_recovery.sql'] as const;
const recovery045Migrations = [...recovery044Migrations, '0045_scheduler_claims.sql'] as const;
const recovery046Migrations = [...recovery045Migrations, '0046_company_finance_totals.sql'] as const;
const recovery047Migrations = [...recovery046Migrations, '0047_handoff_reassignment.sql'] as const;
const recovery048Migrations = [...recovery047Migrations, '0048_skill_versions.sql'] as const;
const recovery050Migrations = [...recovery048Migrations, '0049_g5_owner_key_pin.sql', '0050_g5_owner_key_pin_rls.sql'] as const;
const recovery051Migrations = [...recovery050Migrations, '0051_g5_owner_approval.sql'] as const;
const recovery052Migrations = [...recovery051Migrations, '0052_telegram_open_recovery.sql'] as const;
const recovery053Migrations = [...recovery052Migrations, '0053_telegram_binding.sql'] as const;
// Append to recovery/053 so the existing ledger ordinals are preserved.
const recovery054Migrations = [...recovery053Migrations, '0054_g5_worker_key_pin.sql'] as const;
const recovery055Migrations = [...recovery054Migrations, '0055_g5_attempt_cancellation.sql'] as const;
const recovery056Migrations = [...recovery055Migrations, '0056_scheduler_claim_expiry.sql'] as const;
const recovery057Migrations = [...recovery056Migrations, '0057_scheduler_claim_lifecycle.sql'] as const;
const recovery058Migrations = [...recovery057Migrations, '0058_scheduler_claim_supersession.sql'] as const;
const recovery059Migrations = [...recovery058Migrations, '0059_scheduler_claim_completion.sql'] as const;
const recovery060Migrations = [...recovery059Migrations, '0060_g5_readback_authority.sql'] as const;
const recovery061Migrations = [...recovery060Migrations, '0061_pilot_planner_turns.sql'] as const;
const recovery062Migrations = [...recovery061Migrations, '0062_pilot_critic_turns.sql'] as const;
const recovery063Migrations = [...recovery062Migrations, '0063_g5_planning_window_readback.sql'] as const;
const recovery064Migrations = [...recovery063Migrations, '0064_request_identity.sql'] as const;
const recovery066Migrations = [...recovery064Migrations, '0065_run_checkpoints.sql', '0066_checkpoint_read_scope.sql'] as const;
const recovery067Migrations = [...recovery066Migrations, '0067_goal_authorization_wait.sql'] as const;
const recovery068Migrations = [...recovery067Migrations, '0068_run_renewal.sql'] as const;
const recovery069Migrations = [...recovery068Migrations, '0069_scheduler_claim_successions.sql'] as const;
const recovery070Migrations = [...recovery069Migrations, '0070_budget_window_continuity.sql'] as const;
const recovery071Migrations = [...recovery070Migrations, '0071_command_id_conflicts.sql'] as const;
const recovery072Migrations = [...recovery071Migrations, '0072_g5_logical_publish_effects.sql'] as const;
const recovery073Migrations = [...recovery072Migrations, '0073_pilot_reasoning_attempts.sql'] as const;
const recovery074Migrations = [...recovery073Migrations, '0074_pilot_critic_prestart_retry.sql'] as const;
const recovery075Migrations = [...recovery074Migrations, '0075_builder_usage_receipts.sql'] as const;
const recovery076Migrations = [...recovery075Migrations, '0076_builder_usage_record_link.sql'] as const;
const recovery077Migrations = [...recovery076Migrations, '0077_g5_dml_authority.sql'] as const;
const recovery078Migrations = [...recovery077Migrations, '0078_pilot_reasoning_generations.sql'] as const;
const recovery079Migrations = [...recovery078Migrations, '0079_g5_verification_receipts.sql'] as const;
const recovery080Migrations = [...recovery079Migrations, '0080_g5_publish_rebase.sql'] as const;
const recovery081Migrations = [...recovery080Migrations, '0081_g5_publish_verification.sql'] as const;
const recovery082Migrations = [...recovery081Migrations, '0082_g5_pilot_root_grants.sql'] as const;
const recovery083Migrations = [...recovery082Migrations, '0083_deployment_transition.sql'] as const;
const recovery084Migrations = [...recovery083Migrations, '0084_g5_verifier_authority.sql'] as const;
const recovery085Migrations = [...recovery084Migrations, '0085_preplan_goal_close.sql'] as const;
const recovery086Migrations = [...recovery085Migrations, '0086_preplan_close_grants.sql'] as const;
const recovery087Migrations = [...recovery086Migrations, '0087_caller_grant_reissue.sql'] as const;
const recovery088Migrations = [...recovery087Migrations, '0088_caller_grant_reissue_create.sql'] as const;
const recovery089Migrations = [...recovery088Migrations, '0089_role_routes.sql'] as const;
const recovery090Migrations = [...recovery089Migrations, '0090_goal_route_snapshot.sql'] as const;
const recovery091Migrations = [...recovery090Migrations, '0091_pilot_telegram_binding.sql'] as const;
const recovery092Migrations = [...recovery091Migrations, '0092_telegram_transition_checkpoint.sql'] as const;
const recovery093Migrations = [...recovery092Migrations, '0093_g5_owner_recovery.sql'] as const;
const recovery094Migrations = [...recovery093Migrations, '0094_g5_pre_publish_release.sql'] as const;
const recovery095Migrations = [...recovery094Migrations, '0095_g5_same_deployment_caller_reissue.sql'] as const;
const recovery096Migrations = [...recovery095Migrations, '0096_telegram_review_feedback.sql'] as const;
const recovery097Migrations = [...recovery096Migrations, '0097_telegram_catalog_read.sql'] as const;
const recovery098Migrations = [...recovery097Migrations, '0098_telegram_outbox.sql'] as const;
const recovery099Migrations = [...recovery098Migrations, '0099_telegram_intake_route.sql'] as const;
const recovery100Migrations = [...recovery099Migrations, '0100_telegram_intake_goal.sql'] as const;
const recovery109Migrations = [...recovery100Migrations, '0109_telegram_intake_direct_origin.sql'] as const;
const recovery112Migrations = [...recovery109Migrations, '0112_telegram_planning_manifest.sql'] as const;
const recovery114Migrations = [...recovery112Migrations, '0114_telegram_planning_attempts.sql'] as const;
const recovery115Migrations = [...recovery114Migrations, '0115_telegram_planning_grant_set.sql'] as const;
const recovery116Migrations = [...recovery115Migrations, '0116_telegram_planning_turns.sql'] as const;
const recovery117Migrations = [...recovery116Migrations, '0117_telegram_planning_budget.sql'] as const;
const recovery118Migrations = [...recovery117Migrations, '0118_telegram_planning_dispatch.sql'] as const;
const recovery119Migrations = [...recovery118Migrations, '0119_telegram_planning_fence_context.sql'] as const;
const recovery120Migrations = [...recovery119Migrations, '0120_telegram_planning_lost_request.sql'] as const;
const recovery121Migrations = [...recovery120Migrations, '0121_telegram_planning_trusted_roles.sql'] as const;
const recovery122Migrations = [...recovery121Migrations, '0122_telegram_planning_lost_adjustment.sql'] as const;
const recovery123Migrations = [...recovery122Migrations, '0123_telegram_planning_reconciliation.sql'] as const;
const recovery124Migrations = [...recovery123Migrations, '0124_telegram_planning_cli_dispatch.sql'] as const;
const recovery125Migrations = [...recovery124Migrations, '0125_telegram_planning_handoff.sql'] as const;
const recovery126Migrations = [...recovery125Migrations, '0126_telegram_planning_publish_binding.sql'] as const;
const recovery127Migrations = [...recovery126Migrations, '0127_telegram_planning_binding_facts.sql'] as const;
const recovery128Migrations = [...recovery127Migrations, '0128_telegram_planning_direct_input.sql'] as const;
const recovery129Migrations = [...recovery128Migrations, '0129_telegram_planning_review_evidence.sql'] as const;
const recovery130Migrations = [...recovery129Migrations, '0130_artifact_brain_keys.sql'] as const;
const recovery131Migrations = [...recovery130Migrations, '0131_critique_writer.sql'] as const;
const recovery132Migrations = [...recovery131Migrations, '0132_telegram_planning_schedule_evidence.sql'] as const;
const recovery133Migrations = [...recovery132Migrations, '0133_telegram_planning_critic_observation.sql'] as const;
const recovery134Migrations = [...recovery133Migrations, '0134_telegram_planning_author_fence.sql'] as const;
const recovery135Migrations = [...recovery134Migrations, '0135_brain_inventory_pin_current.sql'] as const;
export const migrations = [...recovery135Migrations, '0136_telegram_intake_workflow_notice.sql'] as const;
const recoveryScript = '0027_policy_recovery.sql';
export const recovery014Migrations = [...migrationsThroughS2, recoveryScript] as const;
const recoveryManifests = [recovery014Migrations, [...migrationsThroughS3, recoveryScript]] as const;
const recovery033Manifest: ReadonlyMap<string, string> = new Map([
  ['0001_identity.sql', 'dc7e3bab2aff931fe0b551054d567230e1eec83fe88a50026559d75b9fbcb9b0'],
  ['0002_brain.sql', '2a96f2a1ca7b4ecc1e822460801891d1bf7512a702ae0595aa4324475d0f3a40'],
  ['0003_control.sql', '4b3d14f20bdb22e17a7d2923e9e525ce354dcebbc77422b9ee67f1917486de17'],
  ['0005_effect_fences.sql', 'fc5c0931d97079870c56d5fdc905748632ef32db66d8ba60ef82fb10eb21d240'],
  ['0006_effect_start.sql', 'a6f477cfd6a147ca821d337a0dadf54709123027cb28d8de285cff20c11ccddb'],
  ['0007_workflow.sql', '0244644598c2d5b85e7a3610bddee0b491947c52a313ebf7290a6be2bbbb039d'],
  ['0008_reasoning.sql', '9fe167388057c683bad269e0b5bb0e4e84630c89a404c4703f808feb85960e1b'],
  ['0009_context.sql', '8ac1caacd5d98b2ef30f62bb86b203d8894591905b876986a06b66721e3036c5'],
  ['0010_reasoning_fences.sql', '0b6aedecab4d15796be15106be7dda09c2e7b26d0b93e35c5b5cc7dfe44f14f6'],
  ['0011_reasoning_recovery.sql', '46cf638186ff6677b5f029459f18ada96117dfeeb8615645c9dc543e0180bcfc'],
  ['0012_launcher_failure.sql', 'dc2ee5dab7ebc5591e03b289f71ff8b850ecc510156196eded78d58315fbdbf0'],
  ['0013_workflow_retry.sql', '416f1295851c10aafa3d957e3c91cac1275ecab70f5c006cb295dc7c4f78414d'],
  ['0014_exhausted_reasoning_claim.sql', 'c4a2f3b6a068cfcbc09b8a1fda259f1fbbb20743ccf6ce5b6cf28847a6e2cf4a'],
  ['0015_goal_recovery.sql', 'b261390cd220f7cd69557a9969975ef898bafe54ecc22c06c6e09a26d2f40dd5'],
  ['0016_candidate_bytes.sql', 'f7529a5f0e152542036159a60d2b02476dd98e1a4b21690ce323cca7c5199677'],
  ['0017_plan_critique.sql', '57ad20f8ba81b40fd924fb4bbbcd547c858fbc01f60f0d865caa988d6550eb29'],
  ['0018_planning_benchmark.sql', 'c4794f8538bc041e5254a80fe4ce141cd9972fa8a9f8d51f1c407d2906715bb4'],
  ['0019_owner_review.sql', '0b2b46964ede5b769cbca1aac33c38430e25105d48b3c9152864395502d62d6b'],
  ['0020_replan.sql', '80d717b7e1813de7da60fa3fc5dd2fe232a7ba339f968503a355326dad85adba'],
  ['0021_owner_review_repair.sql', '08c2e8074ba10613b5ff67a93dcccf22b0ccd603aeadc750a87aa853263c0563'],
  ['0022_critique_authority.sql', '278c6a8c33177e27995c956d5804b6cb24e6af89133312758cc8c9cab55f1b91'],
  ['0023_verified_reviews.sql', 'd56a24c3e2df6c1fcb870dabdc518abd2892798de80feef7862f31db5a2f5fa2'],
  ['0024_critique_attest.sql', '3e33d504ad95fafc8b0a010f2653ba9c52ef1cfc2d91cdc283957c0e831b85f8'],
  ['0025_critique_attest_binding.sql', '24509ef0e8e9e47aa15e564f1826235c4b3d6ba3f2142f46895e7c91001372d2'],
  ['0026_policy.sql', 'f4990f8556fe3cc591d2b142050494367f790c9968e4897c4c8812a577da2004'],
  ['0028_policy_facts.sql', '932079f57623ebc91ce097f8bfa75f2912091d69e5573b91a0de8b66c5223b95'],
  ['0029_command_policy.sql', 'd2d34e9abf43246e90b346884552007369c095e99c709db4c7a3e1c1ac815dbe'],
  ['0030_notice_openrouter.sql', '731eda1345603f64131f5a76d810775dd0a8be50366771acab22127241d7c80f'],
  ['0031_brain_turn_records.sql', 'a9def928f1fbb3f7f89988b5b95daa4dd1141e7417a0f87a9eb642772f1537e2'],
  ['0032_brain_snapshots.sql', 'ddbd982357fff957572e1500fdf3ded38725953ea398f7e8cc505fa9d983e422'],
  ['0033_brain_provider_bindings.sql', '518ec3e762a9db00b59cb7a88b8ca3f8721dcf6279307b6f0319daa32d6d8277'],
  ['0034_brain_registry_recovery.sql', '015b7e78bbeab47bde1b3c0d6ea9a54514b1be122d480a8fd113210941e9316a'],
]);

const recovery035Manifest: ReadonlyMap<string, string> = new Map([
  ...recovery033Manifest,
  ['0035_brain_credential_issuance.sql', '0d0105e2a71f85e70cd1262ca0ca2898bc86dae05d796f0957534a3548b8026e'],
]);

const recovery036Manifest: ReadonlyMap<string, string> = new Map([
  ...recovery035Manifest,
  ['0036_brain_consume_peer_binding.sql', '00ad5dbbadcf14d5af0268f1951c33487e1329a33a00a5c9a88a7b7ee79637c9'],
]);

const recovery037Manifest: ReadonlyMap<string, string> = new Map([
  ...recovery036Manifest,
  ['0037_brain_claim_peer_binding.sql', 'c65ca24ad5134ec147135202b12b21511cf8f5c1ff26a6bd0a3153d82913f218'],
]);

const recovery038Manifest: ReadonlyMap<string, string> = new Map([
  ...recovery037Manifest,
  ['0038_goal_evidence_bindings.sql', '6b8271957925888433bf0e5fd31c35d5809487bff0210eff6608fd6ebd905ed7'],
]);

const recovery039Manifest: ReadonlyMap<string, string> = new Map([
  ...recovery038Manifest,
  ['0039_company_goal_evidence.sql', 'a56f69d3fed4c9d25b2544d3cd4431b33a35b6f60b1a6bcb790a7cd7500b4790'],
]);

const recovery042Manifest: ReadonlyMap<string, string> = new Map([
  ...recovery039Manifest,
  ['0040_v1_import_history.sql', '81e7393497c4377014b11255526dee1d418ea3a42cafc31eee0da807ecd10d23'],
  ['0041_v1_import_history_write.sql', '7c5482ae84a5f1a0fc503d9ce099cf3923f8c8e86e20d0461a6dc9da1178b1bf'],
  ['0042_v1_import_receipt_guard.sql', 'ef52308851ffc77ee2fb7f58842ccc3857caed75430cdbc77fb623d9e03a128f'],
]);

const recovery043Manifest: ReadonlyMap<string, string> = new Map([
  ...recovery042Manifest,
  ['0043_v1_import_write_guard.sql', '01c5a8cebe29d40980c146c4bbfda62022bd615fb567a225ddaf495443d3972c'],
]);

const recovery044Manifest: ReadonlyMap<string, string> = new Map([
  ...recovery043Manifest,
  ['0044_g5_execution_recovery.sql', '159c6f31fe33d49ef8bfaa0592a615e49a20f707ccf753dc13d176dd95d9290a'],
]);

const recovery045Manifest: ReadonlyMap<string, string> = new Map([
  ...recovery044Manifest,
  ['0045_scheduler_claims.sql', '74bf5db954966ab66bbc359f414fc9254fe6490a180bcbd32b537c23db44d7e8'],
]);

const recovery046Manifest: ReadonlyMap<string, string> = new Map([
  ...recovery045Manifest,
  ['0046_company_finance_totals.sql', '591c6215cb5ad580fed9d66f84bf81503d03cb42ca456d1a1024e7713c3417c8'],
]);

const recovery047Manifest: ReadonlyMap<string, string> = new Map([
  ...recovery046Manifest,
  ['0047_handoff_reassignment.sql', '275e61b80b357b4d9d58bd5146b7847b46962607be59ebe5694170368871dcfb'],
]);

const recovery048Manifest: ReadonlyMap<string, string> = new Map([
  ...recovery047Manifest,
  ['0048_skill_versions.sql', '4b61b5f69aed824b5af547ea11e8829700dd04c23a425698a8dc9f87428746fa'],
]);

const recovery050Manifest: ReadonlyMap<string, string> = new Map([
  ...recovery048Manifest,
  ['0049_g5_owner_key_pin.sql', 'f2b4933bbd817c827a6d7f2a3367b21fbe5203e63bb3426bcd6845bd51e30d98'],
  ['0050_g5_owner_key_pin_rls.sql', '4af22118ab17fb34ef2b0e896b218c45f890e6c4964ba21d63d927ce61e54517'],
]);

const recovery051Manifest: ReadonlyMap<string, string> = new Map([
  ...recovery050Manifest,
  ['0051_g5_owner_approval.sql', 'b1a8b40f905987b0ab05956c4fe30c31b9acab5ddc40969fac7d450fc530dffe'],
]);

const recovery052Manifest: ReadonlyMap<string, string> = new Map([
  ...recovery051Manifest,
  ['0052_telegram_open_recovery.sql', 'e819ca2ae2ba6a6f8bf0d40e12caf16f372ed35f0aef003baff19c0366abd5d2'],
]);

const recovery053Manifest: ReadonlyMap<string, string> = new Map([
  ...recovery052Manifest,
  ['0053_telegram_binding.sql', '0378ddb02c96ffa2a7e4efd5fc3f3961433efb35fcf089fab57dd4975f72b19c'],
]);

const recovery054Manifest: ReadonlyMap<string, string> = new Map([
  ...recovery053Manifest,
  ['0054_g5_worker_key_pin.sql', '473568e2b4a7a2bef617ef221d1304fbd04760b2dcac5dbea82eb9c423296b57'],
]);

const recovery055Manifest: ReadonlyMap<string, string> = new Map([
  ...recovery054Manifest,
  ['0055_g5_attempt_cancellation.sql', '4d4f5ee11bb2aa3713a72b020a74c726d9e7266af0d8906690566753a0b4af48'],
]);

const recovery056Manifest: ReadonlyMap<string, string> = new Map([
  ...recovery055Manifest,
  ['0056_scheduler_claim_expiry.sql', '6f1b83b12f31a9b5973599c0f72dbe9f50f3242bbd096fa6231dd50c08407193'],
]);

const recovery057Manifest: ReadonlyMap<string, string> = new Map([
  ...recovery056Manifest,
  ['0057_scheduler_claim_lifecycle.sql', 'cf7c6d05683cd4e7b3e52d7ef3000c81f83f39d7b718a9b02865882cfbf05541'],
]);

const recovery058Manifest: ReadonlyMap<string, string> = new Map([
  ...recovery057Manifest,
  ['0058_scheduler_claim_supersession.sql', 'a5f222aa2562b1f51da1f4cae2ba2f730855dafcb17799de613b7dcd1a98c564'],
]);

const recovery059Manifest: ReadonlyMap<string, string> = new Map([
  ...recovery058Manifest,
  ['0059_scheduler_claim_completion.sql', 'd78ee0b5eb1cd18870faf22a22fde0f9f1d88115a1dd43f09368c427e209c79c'],
]);

const recovery060Manifest: ReadonlyMap<string, string> = new Map([
  ...recovery059Manifest,
  ['0060_g5_readback_authority.sql', 'a06ba2af56fb9036b0e6fbac0b2db782036e9b2f6322e95e8af8c109f7f81ea9'],
]);

const recovery061Manifest: ReadonlyMap<string, string> = new Map([
  ...recovery060Manifest,
  ['0061_pilot_planner_turns.sql', '4e733205b6bf406067759704f046f6a982e330c8b2c889e94f2b9a4bf9148364'],
]);
const recovery062Manifest: ReadonlyMap<string, string> = new Map([
  ...recovery061Manifest,
  ['0062_pilot_critic_turns.sql', 'b9035f6cee35503078b457e1cab87ff7f16f13f0d9ca62c71ccda41b57ca9af0'],
]);

const recovery063Manifest: ReadonlyMap<string, string> = new Map([
  ...recovery062Manifest,
  ['0063_g5_planning_window_readback.sql', '6fb7a45d73a975504fc3537af8802cf6a8e9526a921c837ab3b9e96a125df71a'],
]);

const recovery064Manifest: ReadonlyMap<string, string> = new Map([
  ...recovery063Manifest,
  ['0064_request_identity.sql', '765b1dda16433332a712f37763efc1648d0ae6b814f5bed68a0b46362ad21a70'],
]);

const recovery066Manifest: ReadonlyMap<string, string> = new Map([
  ...recovery064Manifest,
  ['0065_run_checkpoints.sql', 'fedbabfe141362711086db13d40f952d3eff2ccdb3996a68a993e4fa69203f07'],
  ['0066_checkpoint_read_scope.sql', '01bdd6cf8308d9dba5af04c383f2df074d41bcedf795e77b3b194ecdca55ea16'],
]);

const recovery067Manifest: ReadonlyMap<string, string> = new Map([
  ...recovery066Manifest,
  ['0067_goal_authorization_wait.sql', 'fb0bf881ae8bbf5d332d89ebb33ed9dcc4690cbd8564f1f10a8d26721305327e'],
]);

const recovery068Manifest: ReadonlyMap<string, string> = new Map([
  ...recovery067Manifest,
  ['0068_run_renewal.sql', '54377a2063c1d90adc35da5d16371c24b76bb0f0690c935d57aa1d06a679dba6'],
]);

const recovery069Manifest = new Map([...recovery068Manifest,
  ['0069_scheduler_claim_successions.sql', '717c9c422c3775155155cee397575783e07e4e0cade028ec10955a5d7dc72100']]);

const recovery070Manifest = new Map([...recovery069Manifest,
  ['0070_budget_window_continuity.sql', '5309349c44e7d1d807fd16a39d4a132917a87338af64a8ff552852be59be9a48']]);
const recovery071Manifest = new Map([...recovery070Manifest,
  ['0071_command_id_conflicts.sql', 'd32be29a2760073f94641c85631dc549ef7444ed8cb99917cb53f53ee8a04d61']]);
const recovery072Manifest = new Map([...recovery071Manifest,
  ['0072_g5_logical_publish_effects.sql', 'b7ea611048d8cedfa858115c91e248a0372ca37068ef4f3809ffa147c8fc0c6a']]);
const recovery073Manifest = new Map([...recovery072Manifest,
  ['0073_pilot_reasoning_attempts.sql', '882d0d1b0c5372bf8c41467fc73032c69b369d67027a3f4319602cce8115044d']]);
const recovery074Manifest = new Map([...recovery073Manifest,
  ['0074_pilot_critic_prestart_retry.sql', 'd543198ac0a434638ef4f7a06231d05e47ac342f6978530426a1806ae1aae208']]);

const recovery075Manifest = new Map([...recovery074Manifest,
  ['0075_builder_usage_receipts.sql', '3dc0ff03728a4dad5ac065d88925e34bddf561ca541d7a26d304f5fd08d31db5']]);
const recovery076Manifest = new Map([...recovery075Manifest,
  ['0076_builder_usage_record_link.sql', '2384e96e65b84414c92fc9b918151022f9696cf0c8a49f42bcd7cd83e09d0a11']]);
const recovery077Manifest = new Map([...recovery076Manifest,
  ['0077_g5_dml_authority.sql', '765780311332e990a161b6b5510d1ebe9a869181bd43e42c2f48810a071bc2f7']]);
const recovery078Manifest = new Map([...recovery077Manifest,
  ['0078_pilot_reasoning_generations.sql', '3cfb73b903c7ce322efc2864bac572384fd908dfee1f27a91f37bfc02e0df2d6']]);
const recovery079Manifest = new Map([...recovery078Manifest,
  ['0079_g5_verification_receipts.sql', '4cff019e3fcc35d79fd798634464458fe7a1946b7ef760c1dd2c4378c76a4082']]);

const recovery080Manifest = new Map([...recovery079Manifest,
  ['0080_g5_publish_rebase.sql', 'b74ba68a35fddde16bf0fadad437d1d1647c76593e678e3655c3de3a06c0252d']]);

const recovery081Manifest = new Map([...recovery080Manifest,
  ['0081_g5_publish_verification.sql', 'cb0cc22bb70c001d4e70e998e56d7b2e0f6960097635396e5bbcfd0e812800c2']]);
const recovery082Manifest = new Map([...recovery081Manifest,
  ['0082_g5_pilot_root_grants.sql', 'a5ebfd836326b518f805d8247f36d43248ea700364d98184f5662f42461b5ffe']]);
const recovery083Manifest = new Map([...recovery082Manifest,
  ['0083_deployment_transition.sql', 'cfe7b0ebb7d02a2b6651419a3f664d33da660d68690ccff6517fcfaf718fae20']]);
const recovery084Manifest = new Map([...recovery083Manifest,
  ['0084_g5_verifier_authority.sql', '8053c374b3adda8b2d2adf31d91b5289bd250615aa8a093274af4a530e70521a']]);
const recovery085Manifest = new Map([...recovery084Manifest,
  ['0085_preplan_goal_close.sql', 'd75b7feeccb7ccfab7cd7bf96e2d1671ec0aeb878714fb932dff518cc41b4d64']]);
const recovery086Manifest = new Map([...recovery085Manifest,
  ['0086_preplan_close_grants.sql', 'c346c074683bdca54774233080c25e9d71b9ed9464e20f5c3589195f475546c8']]);
const recovery087Manifest = new Map([...recovery086Manifest,
  ['0087_caller_grant_reissue.sql', '9287698da701f29c4cdd1e6e462727932c4366d9ab24af09dd610c9abc9f0f32']]);
const recovery088Manifest = new Map([...recovery087Manifest,
  ['0088_caller_grant_reissue_create.sql', 'b0640fabcd787bc796b847f87da1d0a756f8277d6146f5435a30241d77a3c7de']]);
const recovery089Manifest = new Map([...recovery088Manifest,
  ['0089_role_routes.sql', '72d67012a54f3155870bcb200bee881d1fd4e3c7463e2b47f0b6aa0473a96930']]);
const recovery090Manifest = new Map([...recovery089Manifest,
  ['0090_goal_route_snapshot.sql', '6177e8deb952688f1f14c46b2902055598eb16e16e42a797d41b9a0f660b7843']]);
const recovery091Manifest = new Map([...recovery090Manifest,
  ['0091_pilot_telegram_binding.sql', '08105eb51d685a12fc83bea7b3181a508274c0de4f64e049e2ce5ccc90aeb805']]);
const recovery092Manifest = new Map([...recovery091Manifest,
  ['0092_telegram_transition_checkpoint.sql', '32d0761a893c1c8b67a4cf881f878ae3e20633f8be08fa7462bfc65391d1bcf2']]);
const recovery093Manifest = new Map([...recovery092Manifest,
  ['0093_g5_owner_recovery.sql', '757602f323c98711253eb7d3b563ca8c98abd37b8be9fd6c468f48118758b1fe']]);
const recovery094Manifest = new Map([...recovery093Manifest,
  ['0094_g5_pre_publish_release.sql', '88e8b8f284422ecf39a7545b4b22207593c7aee2d47719c9de6370b9f7305025']]);
const recovery095Manifest = new Map([...recovery094Manifest,
  ['0095_g5_same_deployment_caller_reissue.sql', 'ae1b00e0710652975d2647c96429f25b875366085e1de201f1e0297ca68b6594']]);
const recovery096Manifest = new Map([...recovery095Manifest,
  ['0096_telegram_review_feedback.sql', '58928629420651a09a362c195a6c70f6e9b3594aa12ce3da45e14d9a482f7c51']]);
const recovery097Manifest = new Map([...recovery096Manifest,
  ['0097_telegram_catalog_read.sql', 'c227f4a63f4823c2bb5e9ac404a30e588c2b56f3bbcc88305cf213de44e5fa8e']]);
const recovery098Manifest = new Map([...recovery097Manifest,
  ['0098_telegram_outbox.sql', 'ccdb7200e8d95bf141911c9205dd1f7513968a9ce20953ff93641b6e3eed2dea']]);
const recovery099Manifest = new Map([...recovery098Manifest,
  ['0099_telegram_intake_route.sql', '538d9758b5759e0c3bfa616b1050552ee717584bc233a7591f4dc8c71ac1a1eb']]);
const recovery100Manifest = new Map([...recovery099Manifest,
  ['0100_telegram_intake_goal.sql', '119cf36375e9f35270549867f0c31fee70ab774d6fd6a565b02ad32736d3aa9a']]);
const recovery109Manifest = new Map([...recovery100Manifest,
  ['0109_telegram_intake_direct_origin.sql', '11b0b6e21912017ce6b1d796784b54f249f359e0ca26954f9cb837e8ece3ea79']]);
const recovery112Manifest = new Map([...recovery109Manifest,
  ['0112_telegram_planning_manifest.sql', 'f72e668e2dabd60d62cda08da5a98d24ebe88634e6a7717ab85baa19142adc73']]);
const recovery114Manifest = new Map([...recovery112Manifest,
  ['0114_telegram_planning_attempts.sql', '9c7544bf7396f70864eb06f4a83ed8e16d49fc59b4dfc7a64d5d6b0da89b1a64']]);
const recovery115Manifest = new Map([...recovery114Manifest,
  ['0115_telegram_planning_grant_set.sql', '11a85bd5c1d9e6a1905e5557dbeb6fd5921270a6eb61e309df00254978c9ab08']]);
const recovery116Manifest = new Map([...recovery115Manifest,
  ['0116_telegram_planning_turns.sql', 'efd39c94e33f0d60dd76af321bf13b45d22a15bac1f0071fb86763d11a7f7e4f']]);
const recovery117Manifest = new Map([...recovery116Manifest,
  ['0117_telegram_planning_budget.sql', 'cb27999280784878b54ec203b37c13f322f19ce0e13295d6c898744ee58072d4']]);
const recovery118Manifest = new Map([...recovery117Manifest,
  ['0118_telegram_planning_dispatch.sql', '5e1caec35b17a722512e0c59cc87eacc3fc07ab64cf9b51918240a3e0fdc1980']]);
const recovery119Manifest = new Map([...recovery118Manifest,
  ['0119_telegram_planning_fence_context.sql', '062a345b811fdc1f95f621a46e1ce4359adbb60e907d7e0fe2cdec570d9af035']]);
const recovery120Manifest = new Map([...recovery119Manifest,
  ['0120_telegram_planning_lost_request.sql', 'e1771227bdfa71b3700bb7be69a317bba4ff63363a5f788dea162c4b892ca55c']]);
const recovery121Manifest = new Map([...recovery120Manifest,
  ['0121_telegram_planning_trusted_roles.sql', '77d78595988707507ac76c213c0d2f531887aeb15e7db0774c475f90ae7c64b9']]);
const recovery122Manifest = new Map([...recovery121Manifest,
  ['0122_telegram_planning_lost_adjustment.sql', '428c7b8ed82ec8099df1289bfb588e87d53c02ff41a43f824dac5c3b1779044a']]);
const recovery123Manifest = new Map([...recovery122Manifest,
  ['0123_telegram_planning_reconciliation.sql', '0972885f1e167c141a6b84f11de2bc0be910386f86cc74135a8595068751d0ec']]);
const recovery124Manifest = new Map([...recovery123Manifest,
  ['0124_telegram_planning_cli_dispatch.sql', '168479aab1e7ad8c6cef5a94c2a8d7a2af51b58e3bf729a09f73881dcdb9f4b3']]);
const recovery125Manifest = new Map([...recovery124Manifest,
  ['0125_telegram_planning_handoff.sql', 'd2234591613fb1c4201f579f84a94f7a4e580dca25bc20bf736e5ca79cb15a5c']]);
const recovery126Manifest = new Map([...recovery125Manifest,
  ['0126_telegram_planning_publish_binding.sql', '6d295620021e1ce047325728a76637529a5bd9d3b65bce0b187971d23ae75bfa']]);
const recovery127Manifest = new Map([...recovery126Manifest,
  ['0127_telegram_planning_binding_facts.sql', '5aa012cf5d00073fa3aa1b06b0e44b8ee14db0e4df776d9bcbbfd6d1ea0446ed']]);
const recovery128Manifest = new Map([...recovery127Manifest,
  ['0128_telegram_planning_direct_input.sql', 'a099317be5fbd9b69368567d5e2fb7d3a0c3216ef6572c9509dff95785f26c95']]);
const recovery129Manifest = new Map([...recovery128Manifest,
  ['0129_telegram_planning_review_evidence.sql', '937eb6f5f84b176d5ce9bceb378451ec758741346940437f53b69aa4628181f5']]);
const recovery130Manifest = new Map([...recovery129Manifest,
  ['0130_artifact_brain_keys.sql', '620dcc3b4657b5eba8eb6a16f164ae557e130d050d0b8231fc34cdcc536d6ceb']]);
const recovery131Manifest = new Map([...recovery130Manifest,
  ['0131_critique_writer.sql', '547f38b04e6398f92af3313c56d58a1727b8cde8c6d1963a0462b9f37cb8ba5a']]);
const recovery132Manifest = new Map([...recovery131Manifest,
  ['0132_telegram_planning_schedule_evidence.sql', '8f62399c4f01a5f0fbea0cbb6f748c468d9c4ee0f387da16ea7dbb0fb23813a0']]);
const recovery133Manifest = new Map([...recovery132Manifest,
  ['0133_telegram_planning_critic_observation.sql', '7899045b21633c0a6f9735beccdbc75b43730c186b6b70f9652293d51c12b234']]);
const recovery134Manifest = new Map([...recovery133Manifest,
  ['0134_telegram_planning_author_fence.sql', 'f0cb567cd69cb2f2e6a9b5042873e20c44b9773016ee71fc8e39759d5e62e629']]);
const recovery135Manifest = new Map([...recovery134Manifest,
  ['0135_brain_inventory_pin_current.sql', 'e90f7f5047d6d116825800f543c184eadb979f7ef809f9c44d4bcfccac11ffa5']]);
const registryRecoveryCuts = {
  'recovery/033': { names: recovery033Migrations, manifest: recovery033Manifest, failure: 'recovery_033' },
  'recovery/035': { names: recovery035Migrations, manifest: recovery035Manifest, failure: 'recovery_035' },
  'recovery/036': { names: recovery036Migrations, manifest: recovery036Manifest, failure: 'recovery_036' },
  'recovery/037': { names: recovery037Migrations, manifest: recovery037Manifest, failure: 'recovery_037' },
  'recovery/038': { names: recovery038Migrations, manifest: recovery038Manifest, failure: 'recovery_038' },
  'recovery/039': { names: recovery039Migrations, manifest: recovery039Manifest, failure: 'recovery_039' },
  'recovery/042': { names: recovery042Migrations, manifest: recovery042Manifest, failure: 'recovery_042' },
  'recovery/043': { names: recovery043Migrations, manifest: recovery043Manifest, failure: 'recovery_043' },
  'recovery/044': { names: recovery044Migrations, manifest: recovery044Manifest, failure: 'recovery_044' },
  'recovery/045': { names: recovery045Migrations, manifest: recovery045Manifest, failure: 'recovery_045' },
  'recovery/046': { names: recovery046Migrations, manifest: recovery046Manifest, failure: 'recovery_046' },
  'recovery/047': { names: recovery047Migrations, manifest: recovery047Manifest, failure: 'recovery_047' },
  'recovery/048': { names: recovery048Migrations, manifest: recovery048Manifest, failure: 'recovery_048' },
  'recovery/050': { names: recovery050Migrations, manifest: recovery050Manifest, failure: 'recovery_050' },
  'recovery/051': { names: recovery051Migrations, manifest: recovery051Manifest, failure: 'recovery_051' },
  'recovery/052': { names: recovery052Migrations, manifest: recovery052Manifest, failure: 'recovery_052' },
  'recovery/053': { names: recovery053Migrations, manifest: recovery053Manifest, failure: 'recovery_053' },
  'recovery/054': { names: recovery054Migrations, manifest: recovery054Manifest, failure: 'recovery_054' },
  'recovery/055': { names: recovery055Migrations, manifest: recovery055Manifest, failure: 'recovery_055' },
  'recovery/056': { names: recovery056Migrations, manifest: recovery056Manifest, failure: 'recovery_056' },
  'recovery/057': { names: recovery057Migrations, manifest: recovery057Manifest, failure: 'recovery_057' },
  'recovery/058': { names: recovery058Migrations, manifest: recovery058Manifest, failure: 'recovery_058' },
  'recovery/059': { names: recovery059Migrations, manifest: recovery059Manifest, failure: 'recovery_059' },
  'recovery/060': { names: recovery060Migrations, manifest: recovery060Manifest, failure: 'recovery_060' },
  'recovery/061': { names: recovery061Migrations, manifest: recovery061Manifest, failure: 'recovery_061' },
  'recovery/062': { names: recovery062Migrations, manifest: recovery062Manifest, failure: 'recovery_062' },
  'recovery/063': { names: recovery063Migrations, manifest: recovery063Manifest, failure: 'recovery_063' },
  'recovery/064': { names: recovery064Migrations, manifest: recovery064Manifest, failure: 'recovery_064' },
  'recovery/066': { names: recovery066Migrations, manifest: recovery066Manifest, failure: 'recovery_066' },
  'recovery/067': { names: recovery067Migrations, manifest: recovery067Manifest, failure: 'recovery_067' },
  'recovery/068': { names: recovery068Migrations, manifest: recovery068Manifest, failure: 'recovery_068' },
  'recovery/069': { names: recovery069Migrations, manifest: recovery069Manifest, failure: 'recovery_069' },
  'recovery/070': { names: recovery070Migrations, manifest: recovery070Manifest, failure: 'recovery_070' },
  'recovery/071': { names: recovery071Migrations, manifest: recovery071Manifest, failure: 'recovery_071' },
  'recovery/072': { names: recovery072Migrations, manifest: recovery072Manifest, failure: 'recovery_072' },
  'recovery/073': { names: recovery073Migrations, manifest: recovery073Manifest, failure: 'recovery_073' },
  'recovery/074': { names: recovery074Migrations, manifest: recovery074Manifest, failure: 'recovery_074' },
  'recovery/075': { names: recovery075Migrations, manifest: recovery075Manifest, failure: 'recovery_075' },
  'recovery/076': { names: recovery076Migrations, manifest: recovery076Manifest, failure: 'recovery_076' },
  'recovery/077': { names: recovery077Migrations, manifest: recovery077Manifest, failure: 'recovery_077' },
  'recovery/078': { names: recovery078Migrations, manifest: recovery078Manifest, failure: 'recovery_078' },
  'recovery/079': { names: recovery079Migrations, manifest: recovery079Manifest, failure: 'recovery_079' },
  'recovery/080': { names: recovery080Migrations, manifest: recovery080Manifest, failure: 'recovery_080' },
  'recovery/081': { names: recovery081Migrations, manifest: recovery081Manifest, failure: 'recovery_081' },
  'recovery/082': { names: recovery082Migrations, manifest: recovery082Manifest, failure: 'recovery_082' },
  'recovery/083': { names: recovery083Migrations, manifest: recovery083Manifest, failure: 'recovery_083' },
  'recovery/084': { names: recovery084Migrations, manifest: recovery084Manifest, failure: 'recovery_084' },
  'recovery/085': { names: recovery085Migrations, manifest: recovery085Manifest, failure: 'recovery_085' },
  'recovery/086': { names: recovery086Migrations, manifest: recovery086Manifest, failure: 'recovery_086' },
  'recovery/087': { names: recovery087Migrations, manifest: recovery087Manifest, failure: 'recovery_087' },
  'recovery/088': { names: recovery088Migrations, manifest: recovery088Manifest, failure: 'recovery_088' },
  'recovery/089': { names: recovery089Migrations, manifest: recovery089Manifest, failure: 'recovery_089' },
  'recovery/090': { names: recovery090Migrations, manifest: recovery090Manifest, failure: 'recovery_090' },
  'recovery/091': { names: recovery091Migrations, manifest: recovery091Manifest, failure: 'recovery_091' },
  'recovery/092': { names: recovery092Migrations, manifest: recovery092Manifest, failure: 'recovery_092' },
  'recovery/093': { names: recovery093Migrations, manifest: recovery093Manifest, failure: 'recovery_093' },
  'recovery/094': { names: recovery094Migrations, manifest: recovery094Manifest, failure: 'recovery_094' },
  'recovery/095': { names: recovery095Migrations, manifest: recovery095Manifest, failure: 'recovery_095' },
  'recovery/096': { names: recovery096Migrations, manifest: recovery096Manifest, failure: 'recovery_096' },
  'recovery/097': { names: recovery097Migrations, manifest: recovery097Manifest, failure: 'recovery_097' },
  'recovery/098': { names: recovery098Migrations, manifest: recovery098Manifest, failure: 'recovery_098' },
  'recovery/099': { names: recovery099Migrations, manifest: recovery099Manifest, failure: 'recovery_099' },
  'recovery/100': { names: recovery100Migrations, manifest: recovery100Manifest, failure: 'recovery_100' },
  'recovery/109': { names: recovery109Migrations, manifest: recovery109Manifest, failure: 'recovery_109' },
  'recovery/112': { names: recovery112Migrations, manifest: recovery112Manifest, failure: 'recovery_112' },
  'recovery/114': { names: recovery114Migrations, manifest: recovery114Manifest, failure: 'recovery_114' },
  'recovery/115': { names: recovery115Migrations, manifest: recovery115Manifest, failure: 'recovery_115' },
  'recovery/116': { names: recovery116Migrations, manifest: recovery116Manifest, failure: 'recovery_116' },
  'recovery/117': { names: recovery117Migrations, manifest: recovery117Manifest, failure: 'recovery_117' },
  'recovery/118': { names: recovery118Migrations, manifest: recovery118Manifest, failure: 'recovery_118' },
  'recovery/119': { names: recovery119Migrations, manifest: recovery119Manifest, failure: 'recovery_119' },
  'recovery/120': { names: recovery120Migrations, manifest: recovery120Manifest, failure: 'recovery_120' },
  'recovery/121': { names: recovery121Migrations, manifest: recovery121Manifest, failure: 'recovery_121' },
  'recovery/122': { names: recovery122Migrations, manifest: recovery122Manifest, failure: 'recovery_122' },
  'recovery/123': { names: recovery123Migrations, manifest: recovery123Manifest, failure: 'recovery_123' },
  'recovery/124': { names: recovery124Migrations, manifest: recovery124Manifest, failure: 'recovery_124' },
  'recovery/125': { names: recovery125Migrations, manifest: recovery125Manifest, failure: 'recovery_125' },
  'recovery/126': { names: recovery126Migrations, manifest: recovery126Manifest, failure: 'recovery_126' },
  'recovery/127': { names: recovery127Migrations, manifest: recovery127Manifest, failure: 'recovery_127' },
  'recovery/128': { names: recovery128Migrations, manifest: recovery128Manifest, failure: 'recovery_128' },
  'recovery/129': { names: recovery129Migrations, manifest: recovery129Manifest, failure: 'recovery_129' },
  'recovery/130': { names: recovery130Migrations, manifest: recovery130Manifest, failure: 'recovery_130' },
  'recovery/131': { names: recovery131Migrations, manifest: recovery131Manifest, failure: 'recovery_131' },
  'recovery/132': { names: recovery132Migrations, manifest: recovery132Manifest, failure: 'recovery_132' },
  'recovery/133': { names: recovery133Migrations, manifest: recovery133Manifest, failure: 'recovery_133' },
  'recovery/134': { names: recovery134Migrations, manifest: recovery134Manifest, failure: 'recovery_134' },
  'recovery/135': { names: recovery135Migrations, manifest: recovery135Manifest, failure: 'recovery_135' },
  'recovery/136': { names: migrations, manifest: new Map([...recovery135Manifest,
    ['0136_telegram_intake_workflow_notice.sql', 'a5dc0c2850d9c5b33ef08aad92ea9e34099a47138d6cefa2d8506f1b472539d9']]), failure: 'recovery_136' },
} as const;

// Issue #424: callers derive registry slices instead of re-typing migration names per change.
export type RecoveryRelease = keyof typeof registryRecoveryCuts;
export const latestRecoveryRelease = Object.keys(registryRecoveryCuts).at(-1) as RecoveryRelease;
export function migrationsFrom(first: (typeof migrations)[number]): readonly string[] {
  const index = migrations.indexOf(first);
  if (index < 0) throw new Error(`unknown migration ${first}`);
  return migrations.slice(index);
}
/** Read-only view of the registry for tools/check-migrations.ts. */
export const migrationRegistry = {
  migrations,
  cuts: Object.entries(registryRecoveryCuts).map(([release, cut]) => ({ release, names: cut.names,
    manifest: cut.manifest })),
} as const;

const migrationDirectory = import.meta.filename.endsWith('.ts') ? '../../migrations/' : '../../../migrations/';

async function readMigration(name: string) {
  const sql = await readFile(new URL(migrationDirectory + name, import.meta.url), 'utf8');
  return { sql, digest: sha256(sql) };
}

export async function checkDefaultMigrationHistory(sql: Sql, requireHead = false): Promise<void> {
  const { rows } = await sql.query(`SELECT c.relkind, r.rolname,
    to_regnamespace('v2') IS NOT NULL AS has_schema
    FROM (SELECT to_regclass('public.v2_migration_history') AS ledger) status
    LEFT JOIN pg_class c ON c.oid=status.ledger LEFT JOIN pg_roles r ON r.oid=c.relowner`);
  const status = rows[0];
  if (!requireHead && status?.relkind === null && status.has_schema === false) return;
  if (status?.relkind !== 'r' || status.rolname !== 'v2_owner' || !status.has_schema) deny('migration_history_mismatch');
  const history = await sql.query('SELECT ordinal, name, digest FROM public.v2_migration_history ORDER BY ordinal');
  if (history.rows.length === 0 || (requireHead && history.rows.length !== migrations.length)) deny('migration_history_mismatch');
  await Promise.all(history.rows.map(async (row, index) => {
    const name = migrations[index];
    if (name === undefined || row.ordinal !== index + 1 || row.name !== name
        || row.digest !== (await readMigration(name)).digest) deny('migration_history_mismatch');
  }));
}

export async function migrate(pool: ConnectionPool, reasoningKeys?: ReasoningMigrationKeys,
  release?: 'recovery/014' | keyof typeof registryRecoveryCuts): Promise<void> {
  // SQL files are a deployment artifact next to src or two directories above the emitted module.
  const registryCut = release && release !== 'recovery/014' ? registryRecoveryCuts[release] : undefined;
  const registered = release === 'recovery/014' ? [...migrationsThroughS3, recoveryScript] as const
    : registryCut?.names ?? migrations;
  const scripts = new Map(await Promise.all(registered.map(async name => [name, await readMigration(name)] as const)));
  await withConnection(pool, client => transaction(client, async sql => {
    await sql.query('SET LOCAL ROLE v2_owner');
    await sql.query("SELECT pg_advisory_xact_lock(171, 1)");
    await sql.query(`CREATE TABLE IF NOT EXISTS public.v2_migration_history (
      ordinal integer PRIMARY KEY, name text NOT NULL UNIQUE, digest text NOT NULL
    )`);
    const history = await sql.query('SELECT ordinal, name, digest FROM public.v2_migration_history ORDER BY ordinal');
    if (release !== 'recovery/014' && history.rows.some(row => row.name === '0027_policy_recovery.sql')) {
      return deny('unknown_migration_history');
    }
    let names: readonly (typeof registered)[number][] = migrations;
    if (release === 'recovery/014') {
      // Only a complete rehearsed prefix, with or without its final recovery row, may start.
      const manifest = recoveryManifests.find(candidate =>
        (history.rows.length === candidate.length - 1 || history.rows.length === candidate.length)
        && history.rows.every((row, i) => row.name === candidate[i]));
      if (!manifest) return deny('recovery_014_unapproved_prefix');
      names = manifest;
    } else if (registryCut) {
      const { manifest, failure } = registryCut;
      names = registryCut.names;
      if (history.rows.length !== names.length - 1 && history.rows.length !== names.length) {
        return deny(failure + '_unapproved_prefix');
      }
      if (manifest.size !== names.length || names.some((name, index) => {
        const pinned = manifest.get(name);
        const packaged = scripts.get(name)?.digest;
        const previous = history.rows[index];
        return !pinned || packaged !== pinned || (previous !== undefined
          && (previous.ordinal !== index + 1 || previous.name !== name || previous.digest !== pinned));
      })) return deny(failure + '_manifest_mismatch');
    }
    if (history.rows.length > names.length) return deny('unknown_migration_history');
    for (const [index, name] of names.entries()) {
      const script = scripts.get(name);
      if (!script) return deny('unknown_migration_history');
      const previous = history.rows[index];
      if (previous) {
        if (previous.ordinal !== index + 1 || previous.name !== name || previous.digest !== script.digest) {
          return deny('migration_history_mismatch');
        }
      } else {
        await sql.query(script.sql);
        if (name === '0011_reasoning_recovery.sql') {
          const { migrateReasoningContent } = await import('../reasoning/migrate.ts');
          await migrateReasoningContent(sql, reasoningKeys);
        }
        await sql.query('INSERT INTO public.v2_migration_history VALUES ($1, $2, $3)', [index + 1, name, script.digest]);
      }
    }
    // Each registry recovery cut asserts the restore boundary atomically with its ledger.
    // It also takes a new registry incarnation, so every ticket issued in the snapshot is stale (design §2, §3.2);
    // a plain flag update would let Recovery.restore keep the snapshot incarnation.
    if (registryCut) {
      await sql.query('SELECT v2.begin_registry_restore()');
    }
  }));
  if (!release || registered.some(name => name === '0039_company_goal_evidence.sql')) {
    // Release the ALTER TABLE lock before scanning. Retry this phase even when the ledger is already complete.
    await withConnection(pool, client => transaction(client, async sql => {
      await sql.query('SET LOCAL ROLE v2_owner');
      await sql.query('SELECT pg_advisory_xact_lock(171, 1)');
      await sql.query('ALTER TABLE v2.goal_evidence_bindings VALIDATE CONSTRAINT goal_evidence_binding_scope');
    }));
  }
}
