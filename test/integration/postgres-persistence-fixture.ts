import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdir, mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { TestContext } from 'node:test';
import type { Goal } from '../../src/contracts/domain.ts';
import { gogo } from '../contracts/fixtures.ts';
import { FileDenialJournal } from '../../src/persistence/journal.ts';
import { postgresPool, withConnection, type ConnectionPool } from '../../src/persistence/postgres.ts';
import { PG_PREPARED_CAPACITY, PGVECTOR_IMAGE, startPostgres } from './pg-fixture.ts';

export const persistenceGoal: Goal = {
  version: 1, path: { scope: gogo, goalId: 'goal-1' }, environmentId: 'dev-fixture',
  owner: { actorId: 'gogo-member', principalId: 'gogo-member' },
  phase: 'intake', workflowSequence: 0, projectionLag: 0, objective: 'Copied Goal fixture', createdAt: '2020-01-01T00:00:00Z',
};

/** `t` owns teardown: a test context, or any phase owner with the same `after` (brain-receiver-ledger.ts PhaseScope). */
export async function startPersistenceFixture(t: { after(close: () => unknown): void }) {
  const container = await startPostgres(undefined, true);
  const active = new Map<ConnectionPool, { label: string; max: number }>();
  async function close(pool: ConnectionPool) {
    await pool.end();
    active.delete(pool);
  }
  t.after(async () => {
    const results = await Promise.allSettled(Array.from(active.keys(), close));
    await container.stop();
    const failures = results.filter(result => result.status === 'rejected');
    if (failures.length) {
      throw new AggregateError(failures.map((result): unknown => result.reason), 'PostgreSQL pool teardown failed');
    }
  });
  const temporary = await mkdtemp(join(tmpdir(), 'v2-pg-it-'));
  t.after(() => rm(temporary, { recursive: true, force: true }));
  const ledgerDir = join(temporary, 'journal');
  const witnessDir = join(temporary, 'witness');
  await mkdir(ledgerDir, { mode: 0o700 });
  await mkdir(witnessDir, { mode: 0o700 });
  const journal = new FileDenialJournal(ledgerDir, join(witnessDir, 'head.json'), randomBytes(32));
  await journal.initialize();

  return { container, active, close, temporary, journal };
}

export async function persistencePools(t: Pick<TestContext, 'diagnostic'>, { container, active }: Awaited<ReturnType<typeof startPersistenceFixture>>) {
  const containerUri = new URL(container.getConnectionUri());
  if (containerUri.hostname === 'localhost') containerUri.hostname = '127.0.0.1';
  const pg17Gate = postgresPool(containerUri.href, 1);
  try {
    await withConnection(pg17Gate, async sql => {
      const version = Number((await sql.query('SHOW server_version_num')).rows[0]?.server_version_num);
      const capacity = Number((await sql.query('SHOW max_prepared_transactions')).rows[0]?.max_prepared_transactions);
      assert.ok(version >= 170000 && version < 180000, 'dispatch fixture requires PostgreSQL 17');
      assert.equal(capacity, PG_PREPARED_CAPACITY);
      assert.match(PGVECTOR_IMAGE, /^pgvector\/pgvector:0\.8\.1-pg17@sha256:[0-9a-f]{64}$/);
      t.diagnostic(`2PC fixture image=${PGVECTOR_IMAGE} postgres=${version} capacity=${capacity}`);
    });
  } finally {
    await pg17Gate.end();
  }

  function databaseUri(db: string, user?: 'app' | 'runtime_admin' | 'recovery' | 'route_writer' | 'credential_writer' | 'brain_broker' | 'brain_ingress' | 'brain_receiver' | 'brain_gate' | 'brain_inventory_verifier', applicationName?: string) {
    const url = new URL(containerUri);
    url.pathname = '/' + db;
    if (user) {
      url.username = 'v2_' + user + '_fixture';
      url.password = 'v2-' + user + '-fixture';
    }
    if (applicationName) url.searchParams.set('application_name', applicationName);
    return url.toString();
  }
  function pool(db = 'test', user?: 'app' | 'runtime_admin' | 'recovery' | 'route_writer' | 'credential_writer' | 'brain_broker' | 'brain_ingress' | 'brain_receiver' | 'brain_gate' | 'brain_inventory_verifier', max = 1, applicationName?: string,
    options?: Parameters<typeof postgresPool>[2]) {
    const label = `${db}/${user ?? 'admin'}${applicationName ? `/${applicationName}` : ''}`;
    try {
      const result = postgresPool(databaseUri(db, user, applicationName), max, options);
      active.set(result, { label, max });
      return result;
    } catch (error) {
      if (!(error instanceof Error) || error.message !== 'invalid_pool_cap') throw error;
      const reservations = [...active.values()];
      const total = reservations.reduce((sum, pool) => sum + pool.max, 0);
      const details = reservations.map(pool => `${pool.label}=${pool.max}`).join(', ');
      throw new Error(`invalid_pool_cap: ${label} requested ${max}; tracked total ${total} + ${max} = ${total + max} (${details})`, { cause: error });
    }
  }
  return { databaseUri, pool };
}
