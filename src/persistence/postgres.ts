import { createRequire } from 'node:module';
import { readFile } from 'node:fs/promises';
import { z } from 'zod';
import { sha256 } from '../contracts/digests.ts';
import { requireContext } from '../contracts/identity.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { deny, id, ScopeSchema } from '../contracts/scope.ts';
import type { Scope } from '../contracts/scope.ts';

export type Sql = {
  query(sql: string, parameters?: unknown[]): Promise<{ rows: Record<string, unknown>[]; rowCount: number | null }>;
};
export type Connection = Sql & { release(destroy?: boolean): void };
export type ConnectionPool = {
  connect(): Promise<Connection>;
  end(): Promise<void>;
};

const requirePackage = createRequire(import.meta.url);
const applicationPoolCap = 16;
let reservedConnections = 0;
type PoolConfig = {
  connectionString: string;
  max: number;
  statement_timeout: number;
  idle_in_transaction_session_timeout: number;
};
type DriverPool = ConnectionPool & { on(event: 'error', listener: (error: Error) => void): void };
function hasPool(value: unknown): value is { Pool: new (config: PoolConfig) => DriverPool } {
  return typeof value === 'object' && value !== null && 'Pool' in value && typeof value.Pool === 'function';
}

// The driver is loaded only in processes that open PostgreSQL connections.
export function postgresPool(connectionString: string, max: number): ConnectionPool {
  if (!Number.isInteger(max) || max < 1 || reservedConnections + max > applicationPoolCap) return deny('invalid_pool_cap');
  const driver: unknown = requirePackage('pg');
  if (!hasPool(driver)) return deny('invalid_pg_driver');
  const pool = new driver.Pool({ connectionString, max, statement_timeout: 30_000, idle_in_transaction_session_timeout: 15_000 });
  // pg removes the failed idle client before emitting this event on the pool.
  pool.on('error', () => process.emitWarning('PostgreSQL idle client disconnected', { code: 'V2_PG_IDLE_CLIENT' }));
  reservedConnections += max;
  let closing: Promise<void> | undefined;
  return {
    connect: () => pool.connect(),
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

export async function transaction<T>(client: Connection, work: (sql: Sql) => Promise<T>): Promise<T> {
  await client.query('BEGIN');
  try {
    const result = await work(client);
    await client.query('COMMIT');
    return result;
  } catch (error) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw error;
  }
}

export async function withConnection<T>(pool: ConnectionPool, work: (client: Connection) => Promise<T>): Promise<T> {
  const client = await pool.connect();
  let destroy = true;
  try {
    const result = await work(client);
    destroy = false;
    return result;
  } finally {
    client.release(destroy);
  }
}

export const JournalHeadSchema = z.strictObject({
  sequence: z.int().nonnegative(), hash: z.string().regex(/^[a-f0-9]{64}$/),
});
export type JournalHead = z.infer<typeof JournalHeadSchema>;
export interface DenialAuthority {
  head(): Promise<JournalHead>;
}

export class ConnectionBroker {
  constructor(private readonly pool: ConnectionPool, private readonly denials: DenialAuthority) {}

  async run<T>(context: TenantContext, request: { purpose: string; action: 'read' | 'export' }, work: (sql: Sql) => Promise<T>): Promise<T> {
    if (!context?.principal) return deny('invalid_or_stale_scope');
    const { principal, scopeEpoch, sessionId } = context;
    requireContext(context, principal.scope, scopeEpoch);
    const purpose = id.parse(request.purpose);
    const action = z.enum(['read', 'export']).parse(request.action);
    const [kind, root, workspace, product] = scopeParts(principal.scope);
    return withConnection(this.pool, client => transaction(client, async sql => {
      const head = JournalHeadSchema.parse(await this.denials.head());
      const gate = await sql.query('SELECT v2.lock_open_gate($1, $2) AS ready', [String(head.sequence), head.hash]);
      if (gate.rows[0]?.ready !== true) return deny('denial_authority_unavailable');
      await sql.query(`SELECT set_config('v2.actor', $1, true), set_config('v2.principal', $2, true),
        set_config('v2.root_kind', $3, true), set_config('v2.root_id', $4, true),
        set_config('v2.workspace', $5, true), set_config('v2.product', $6, true),
        set_config('v2.purpose', $7, true), set_config('v2.action', $8, true), set_config('v2.epoch', $9, true),
        set_config('v2.role', $10, true), set_config('v2.watermark', $11, true), set_config('v2.head', $12, true),
        set_config('v2.session', $13, true)`, [
        principal.subject.actorId, principal.subject.principalId, kind, root, workspace, product, purpose, action,
        String(scopeEpoch), principal.role, String(head.sequence), head.hash, sessionId,
      ]);
      return work(sql);
    }));
  }
}

export const migrations = ['0001_identity.sql', '0002_brain.sql', '0003_control.sql', '0005_effect_fences.sql'] as const;

export async function migrate(pool: ConnectionPool): Promise<void> {
  // SQL files are a deployment artifact next to src or two directories above the emitted module.
  const directory = import.meta.filename.endsWith('.ts') ? '../../migrations/' : '../../../migrations/';
  const scripts = await Promise.all(migrations.map(async name => ({
    name, sql: await readFile(new URL(directory + name, import.meta.url), 'utf8'),
  })));
  await withConnection(pool, client => transaction(client, async sql => {
    await sql.query('SET LOCAL ROLE v2_owner');
    await sql.query("SELECT pg_advisory_xact_lock(171, 1)");
    await sql.query(`CREATE TABLE IF NOT EXISTS public.v2_migration_history (
      ordinal integer PRIMARY KEY, name text NOT NULL UNIQUE, digest text NOT NULL
    )`);
    const history = await sql.query('SELECT ordinal, name, digest FROM public.v2_migration_history ORDER BY ordinal');
    if (history.rows.length > scripts.length) return deny('unknown_migration_history');
    for (const [index, script] of scripts.entries()) {
      const checksum = sha256(script.sql);
      const previous = history.rows[index];
      if (previous) {
        if (previous.ordinal !== index + 1 || previous.name !== script.name || previous.digest !== checksum) {
          return deny('migration_history_mismatch');
        }
      } else {
        await sql.query(script.sql);
        await sql.query('INSERT INTO public.v2_migration_history VALUES ($1, $2, $3)', [index + 1, script.name, checksum]);
      }
    }
  }));
}
