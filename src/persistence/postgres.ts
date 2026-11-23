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
  query(sql: string, parameters?: unknown[]): Promise<{ rows: Record<string, unknown>[]; rowCount: number | null }>;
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
export function postgresPool(connectionString: string, max: number): ConnectionPool {
  if (!Number.isInteger(max) || max < 1 || reservedConnections + max > applicationPoolCap) return deny('invalid_pool_cap');
  const driver: unknown = requirePackage('pg');
  if (!hasPool(driver)) return deny('invalid_pg_driver');
  const pool = new driver.Pool({ connectionString, max, statement_timeout: 30_000,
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

export async function transaction<T>(client: Connection, work: (sql: Sql) => Promise<T>): Promise<T> {
  await client.query('BEGIN');
  const sql: Sql = {
    ...(client.failure && { failure: client.failure }),
    query: (statement, parameters) => client.query(statement, parameters),
  };
  const state: { rollback?: RollbackAction } = {};
  activeTransactions.set(sql, state);
  try {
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
  const client = await pool.connect();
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

export type DeploymentPolicy = { environmentId: string; rolePolicy: RolePolicy };
type BrokerRequest = { purpose: string; action: 'read' | 'export'; order?: { lineage: string; sequence: number; token: string } };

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
  requirePrincipalOrigin(context, deployment);
  const purpose = id.parse(request.purpose);
  const action = z.enum(['read', 'export']).parse(request.action);
  const [kind, root, workspace, product] = scopeParts(principal.scope);
  await sql.query(`SELECT set_config('v2.actor', $1, true), set_config('v2.principal', $2, true),
    set_config('v2.root_kind', $3, true), set_config('v2.root_id', $4, true),
    set_config('v2.workspace', $5, true), set_config('v2.product', $6, true),
    set_config('v2.purpose', $7, true), set_config('v2.action', $8, true), set_config('v2.epoch', $9, true),
    set_config('v2.role', $10, true), set_config('v2.watermark', $11, true), set_config('v2.head', $12, true),
    set_config('v2.session', $13, true), set_config('v2.environment', $14, true),
    set_config('v2.policy', $15, true), set_config('v2.channel', $16, true)`, [
    principal.subject.actorId, principal.subject.principalId, kind, root, workspace, product, purpose, action,
    String(scopeEpoch), principal.role, String(head.sequence), head.hash, sessionId,
    deployment.environmentId, deployment.policyDigest, context.channel,
  ]);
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
      environmentId: id.parse(deployment.environmentId), policyDigest: rolePolicyDigest(RolePolicySchema.parse(deployment.rolePolicy)),
    });
  }

  async run<T>(context: TenantContext, request: BrokerRequest, work: (sql: Sql) => Promise<T>,
    signal?: AbortSignal): Promise<T> {
    if (!context?.principal) return deny('invalid_or_stale_scope');
    requireContext(context, context.principal.scope, context.scopeEpoch);
    id.parse(request.purpose);
    z.enum(['read', 'export']).parse(request.action);
    return withConnection(this.pool, client => transaction(client, async sql => {
      if (this.assumeAppRole) await sql.query('SET LOCAL ROLE v2_app');
      const head = JournalHeadSchema.parse(await transactionIO(() => this.denials.head()));
      const gate = await sql.query('SELECT v2.lock_open_gate($1, $2) AS ready', [String(head.sequence), head.hash]);
      if (gate.rows[0]?.ready !== true) return deny('denial_authority_unavailable');
      await bindTenantSettings(sql, context, request, head, this.deployment);
      return work(sql);
    }), signal);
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
export const migrations = [...migrationsThroughS3, '0029_command_policy.sql', '0030_notice_openrouter.sql',
  '0031_brain_turn_records.sql', '0032_brain_snapshots.sql', '0033_brain_provider_bindings.sql'] as const;
const recoveryScript = '0027_policy_recovery.sql';
export const recovery014Migrations = [...migrationsThroughS2, recoveryScript] as const;
const recoveryManifests = [recovery014Migrations, [...migrationsThroughS3, recoveryScript]] as const;

export async function migrate(pool: ConnectionPool, reasoningKeys?: ReasoningMigrationKeys, release?: 'recovery/014'): Promise<void> {
  // SQL files are a deployment artifact next to src or two directories above the emitted module.
  const directory = import.meta.filename.endsWith('.ts') ? '../../migrations/' : '../../../migrations/';
  const registered = release === 'recovery/014' ? [...migrationsThroughS3, recoveryScript] as const : migrations;
  const scripts = new Map(await Promise.all(registered.map(async name => {
    const sql = await readFile(new URL(directory + name, import.meta.url), 'utf8');
    return [name, { sql, digest: sha256(sql) }] as const;
  })));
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
  }));
}
