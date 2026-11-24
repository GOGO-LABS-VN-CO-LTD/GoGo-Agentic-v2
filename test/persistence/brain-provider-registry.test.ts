import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { sha256 } from '../../src/contracts/digests.ts';
import { migrate, migrations } from '../../src/persistence/postgres.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';

const migrationUrl = new URL('../../migrations/0033_brain_provider_bindings.sql', import.meta.url);

function requireD1Contract(sql: string): void {
  for (const table of [
    'brain_route_generations',
    'brain_source_registrations',
    'brain_principal_credentials',
    'brain_provider_events',
  ]) {
    assert.match(sql, new RegExp(`CREATE TABLE v2\\.${table} \\(`), `missing ${table}`);
    assert.match(sql, new RegExp(`ALTER TABLE v2\\.${table} ENABLE ROW LEVEL SECURITY;`),
      `${table} must enable RLS`);
    assert.match(sql, new RegExp(`ALTER TABLE v2\\.${table} FORCE ROW LEVEL SECURITY;`),
      `${table} must force RLS`);
    assert.match(sql, new RegExp(`REVOKE ALL ON v2\\.${table} FROM PUBLIC;`),
      `${table} must revoke PUBLIC`);
  }

  assert.match(sql, /CONSTRAINT brain_source_registration_route_fk FOREIGN KEY\s*\(environment_id, caller_scope_id, brain_scope_id, brain_id, generation, dataset_id\)/,
    'registration FK must carry the complete route scope and dataset');
  assert.match(sql, /CREATE UNIQUE INDEX one_active_brain_route_generation\s+ON v2\.brain_route_generations \(environment_id, caller_scope_id, brain_scope_id, brain_id\)\s+WHERE status = 'active';/,
    'one active generation per route is mandatory');
  assert.match(sql, /CONSTRAINT brain_route_dataset_owner UNIQUE \(dataset_id\)/,
    'dataset UUID ownership must never be reassigned through a provider-instance alias');
  assert.match(sql, /CREATE UNIQUE INDEX one_active_brain_principal_credential/,
    'one active credential mapping is mandatory');
  assert.match(sql, /CREATE FUNCTION v2\.stage_brain_route_generation\(/);
  assert.match(sql, /CREATE FUNCTION v2\.activate_brain_route_generation\(/);
  assert.match(sql, /CREATE FUNCTION v2\.revoke_brain_route_generation\(/);
  assert.match(sql, /CREATE FUNCTION v2\.advance_brain_credential_epoch\(/);
  assert.match(sql, /CREATE FUNCTION v2\.revoke_brain_principal_credential\(/);
  assert.match(sql, /CREATE FUNCTION v2\.ack_brain_principal_credential_revocation\(/);
  assert.match(sql, /CREATE FUNCTION v2\.issue_brain_ticket\(/);
  assert.match(sql, /CREATE FUNCTION v2\.consume_brain_ticket\(/);
  assert.doesNotMatch(sql, /GRANT EXECUTE ON FUNCTION v2\.(?:stage|register|activate|revoke|advance)_brain[^;]+TO v2_runtime_admin;/,
    'broad runtime administration must not be a registry mutation entry role');
  assert.doesNotMatch(sql, /\b(jwt|password|signing_key|bearer|refresh_token)\b\s+(?:text|bytea|jsonb)/i,
    'migration must not persist native secrets');
}

void test('D1 migration is ordinal 0033 and registered after the signed 0032 history', async () => {
  assert.equal(migrations.at(-3), '0032_brain_snapshots.sql');
  assert.equal(migrations.at(-2), '0033_brain_provider_bindings.sql');
  assert.equal(migrations.at(-1), '0034_brain_registry_recovery.sql');
  requireD1Contract(await readFile(migrationUrl, 'utf8'));
});

void test('D1 P0/P1 structural mutants are rejected by the offline contract oracle', async () => {
  const sql = await readFile(migrationUrl, 'utf8');
  requireD1Contract(sql);
  const mutants = [
    sql.replace(/  CONSTRAINT brain_source_registration_route_fk FOREIGN KEY\n    \(environment_id, caller_scope_id, brain_scope_id, brain_id, generation, dataset_id\)\n    REFERENCES v2\.brain_route_generations\n      \(environment_id, caller_scope_id, brain_scope_id, brain_id, generation, dataset_id\),\n/, ''),
    sql.replace('ALTER TABLE v2.brain_route_generations FORCE ROW LEVEL SECURITY;', ''),
    sql.replace('CREATE UNIQUE INDEX one_active_brain_route_generation',
      'CREATE INDEX one_active_brain_route_generation'),
  ];
  for (const mutant of mutants) assert.throws(() => requireD1Contract(mutant), assert.AssertionError);
});

void test('D1 exact 0032 history prefix still applies signed 0033 once before 0034', async () => {
  const prefix = migrations.slice(0, -2);
  const history = await Promise.all(prefix.map(async (name, index) => ({
    ordinal: index + 1, name, digest: sha256(await readFile(new URL(`../../migrations/${name}`, import.meta.url), 'utf8')),
  })));
  const writes: string[] = [];
  const pool: ConnectionPool = {
    end: () => Promise.resolve(),
    connect: () => Promise.resolve({
      release() {},
      query(statement, parameters = []) {
        if (statement.startsWith('SELECT ordinal')) return Promise.resolve({ rows: [...history], rowCount: history.length });
        if (statement.startsWith('INSERT INTO public.v2_migration_history')) {
          const [ordinal, name, digest] = parameters as [number, (typeof migrations)[number], string];
          history.push({ ordinal, name, digest });
        } else if (statement.startsWith('-- G4 PR-D D1:')) writes.push(statement);
        return Promise.resolve({ rows: [], rowCount: null });
      },
    }),
  };
  await migrate(pool);
  await migrate(pool);
  const source = await readFile(migrationUrl, 'utf8');
  assert.deepEqual(writes, [source]);
  assert.deepEqual(history.at(-2), {
    ordinal: migrations.length - 1, name: '0033_brain_provider_bindings.sql', digest: sha256(source),
  });
});
