// #576 B1 / ADR 0006 option (a): migration 0111 catalog, privilege and uniqueness oracle on a real PostgreSQL 17.
// Runs only in the integration-cognee lane (`npm run test:cognee:it`); the issuance-chain races, both revoke orders,
// restart replay and the end-to-end R/A/E/U counts belong to test/integration/brain-f05-cognee.test.ts (B1 remaining).
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { withConnection } from '../../src/persistence/postgres.ts';
import type { Sql } from '../../src/persistence/postgres.ts';
import { bootstrap } from './pg-fixture.ts';
import { persistencePools, startPersistenceFixture } from './postgres-persistence-fixture.ts';

const optedIn = process.env.V2_PG_IT === '1';
const path = ['search_path=pg_catalog, v2, pg_temp'];
// name, owner, security definer, executable by receiver, executable by gate, executable by ingress.
const functions = [
  ['reserve_brain_receiver', true, true, false, false],
  ['brain_receiver_mint_window', true, true, false, false],
  ['spend_brain_admission', true, false, true, false],
  ['witness_brain_admission', true, false, true, false],
  ['check_brain_execution', true, false, true, false],
  ['finish_brain_execution', true, false, true, false],
  ['read_brain_dispatch_ledger', true, true, true, false],
  ['lock_brain_forward_v2', true, false, false, true],
  ['brain_reservation_ticket', false, false, false, false],
  ['brain_admission_scope_digest', false, false, false, false],
] as const;
const tables = ['brain_receiver_reservations', 'brain_admission_spends', 'brain_execution_receipts'] as const;

async function catalog(sql: Sql) {
  const { rows } = await sql.query(`SELECT p.proname, p.prosecdef, p.proconfig, pg_get_userbyid(p.proowner) AS owner,
      EXISTS (SELECT 1 FROM aclexplode(COALESCE(p.proacl, acldefault('f',p.proowner))) a
        WHERE a.grantee = 0 AND a.privilege_type = 'EXECUTE') AS public_execute,
      has_function_privilege('v2_brain_receiver',p.oid,'EXECUTE') AS receiver,
      has_function_privilege('v2_brain_gate',p.oid,'EXECUTE') AS gate,
      has_function_privilege('v2_brain_ingress',p.oid,'EXECUTE') AS ingress,
      has_function_privilege('v2_app',p.oid,'EXECUTE') AS app
    FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'v2' AND p.proname = ANY($1)`,
  [functions.map(([name]) => name)]);
  assert.equal(rows.length, functions.length);
  for (const [name, definer, receiver, gate, ingress] of functions) {
    const row = rows.find(entry => entry.proname === name);
    assert.ok(row, name);
    assert.deepEqual([row.prosecdef, row.owner, row.public_execute, row.receiver, row.gate, row.ingress, row.app],
      [definer, 'v2_brain_issuance_definer', false, receiver, gate, ingress, false], name);
    assert.deepEqual(row.proconfig, path, name);
  }
  for (const table of tables) {
    const { rows: [privileges] } = await sql.query(`SELECT c.relrowsecurity AS rls, c.relforcerowsecurity AS forced,
        has_table_privilege('v2_app','v2.' || $1,'SELECT,INSERT,UPDATE,DELETE') AS app,
        has_table_privilege('v2_brain_receiver','v2.' || $1,'SELECT,INSERT,UPDATE,DELETE') AS receiver,
        has_table_privilege('v2_brain_gate','v2.' || $1,'SELECT,INSERT,UPDATE,DELETE') AS gate,
        has_table_privilege('v2_brain_ingress','v2.' || $1,'SELECT,INSERT,UPDATE,DELETE') AS ingress,
        has_table_privilege('v2_brain_issuance_definer','v2.' || $1,'DELETE') AS definer_delete
      FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'v2' AND c.relname = $1`, [table]);
    assert.deepEqual(privileges, { rls: true, forced: true, app: false, receiver: false, gate: false, ingress: false,
      definer_delete: false }, table);
  }
}

void test('Brain receiver ledger (migration 0111)', {
  skip: optedIn ? false : 'Set V2_PG_IT=1 or run npm run test:cognee:it',
  timeout: 10 * 60_000,
}, async t => {
  const fixture = await startPersistenceFixture(t);
  const { pool } = await persistencePools(t, fixture);
  const admin = pool();
  const receiver = pool('test', 'brain_receiver');
  const gate = pool('test', 'brain_gate');
  await bootstrap(admin);

  await t.test('B1 0111 functions and ledger tables expose only the intended login boundary', async () => {
    await withConnection(admin, catalog);
  });

  await t.test('B1 0111 stored proof columns are v2.brain_read_head field by field and A reads them as fields', async () => {
    await withConnection(admin, async sql => {
      const typeOf = `SELECT a.attname::text AS name, format_type(a.atttypid, a.atttypmod) AS type FROM pg_attribute a
        WHERE a.attrelid = $1::regclass AND a.attnum > 0 AND NOT a.attisdropped AND a.attname = ANY($2) ORDER BY a.attnum`;
      const head = await sql.query(typeOf, ['v2.brain_read_head', ['watermark', 'head_hash', 'inventory_digest']]);
      const stored = await sql.query(typeOf, ['v2.brain_receiver_reservations',
        ['proof_watermark', 'proof_head_hash', 'proof_inventory_digest']]);
      assert.deepEqual(head.rows.map(row => row.type), ['v2.counter', 'v2.digest', 'v2.digest']);
      assert.deepEqual(stored.rows.map(row => [row.name, row.type]), [['proof_watermark', 'v2.counter'],
        ['proof_head_hash', 'v2.digest'], ['proof_inventory_digest', 'v2.digest']]);
      // PG-A 51780807514: `SELECT ROW(...)::v2.brain_read_head INTO proof` put the whole row into the bigint watermark
      // field. A must select the three columns into the composite variable.
      const { rows: [spend] } = await sql.query(`SELECT pg_get_functiondef(
        'v2.spend_brain_admission(uuid,v2.digest,v2.digest,v2.digest,v2.digest,text,integer,uuid)'::regprocedure) AS body`);
      assert.match(String(spend?.body), /SELECT x\.proof_watermark, x\.proof_head_hash, x\.proof_inventory_digest INTO proof/);
      assert.doesNotMatch(String(spend?.body), /ROW\([^)]*proof_watermark/);
    });
  });

  await t.test('B1 0111 definer lookups resolve the receiver and gate service environments', async () => {
    await withConnection(admin, async sql => {
      const { rows: [row] } = await sql.query(`SELECT pg_get_functiondef('v2.brain_issuance_environment()'::regprocedure) AS body,
        pg_get_userbyid(p.proowner) AS owner FROM pg_proc p WHERE p.oid = 'v2.brain_issuance_environment()'::regprocedure`);
      for (const role of ['v2_brain_broker', 'v2_brain_ingress', 'v2_brain_receiver', 'v2_brain_gate']) {
        assert.match(String(row?.body), new RegExp(`brain_issuance_service_environment\\('${role}'\\)`), role);
      }
      assert.equal(row?.owner, 'v2_brain_issuance_definer');
    });
  });

  await t.test('B1 0111 handle and dispatch uniqueness are two independent constraints', async () => {
    await withConnection(admin, async sql => {
      const { rows } = await sql.query(`SELECT conrelid::regclass::text AS relation, pg_get_constraintdef(oid) AS definition
        FROM pg_constraint WHERE contype IN ('u','p','f') AND conrelid = ANY(ARRAY['v2.brain_receiver_reservations'::regclass,
          'v2.brain_admission_spends'::regclass,'v2.brain_execution_receipts'::regclass]) ORDER BY 1, 2`);
      const definitions = rows.map(row => `${String(row.relation)} ${String(row.definition)}`);
      for (const expected of [
        'v2.brain_receiver_reservations UNIQUE (issuance_id)',
        'v2.brain_receiver_reservations UNIQUE (dispatch_id)',
        'v2.brain_receiver_reservations UNIQUE (claim_id)',
        'v2.brain_receiver_reservations UNIQUE (jti_digest)',
        'v2.brain_receiver_reservations FOREIGN KEY (claim_id, issuance_id) REFERENCES v2.brain_forward_claims(claim_id, issuance_id)',
        'v2.brain_admission_spends PRIMARY KEY (reservation_id)',
        'v2.brain_admission_spends UNIQUE (jti_digest)',
        'v2.brain_admission_spends FOREIGN KEY (reservation_id, jti_digest) REFERENCES v2.brain_receiver_reservations(reservation_id, jti_digest)',
        'v2.brain_execution_receipts FOREIGN KEY (reservation_id) REFERENCES v2.brain_admission_spends(reservation_id)',
      ]) assert.ok(definitions.includes(expected), expected);
    });
  });

  await t.test('B1 0111 service logins cannot write the ledger or call the other side', async () => {
    await withConnection(receiver, async sql => {
      await assert.rejects(sql.query('SELECT reservation_id FROM v2.brain_receiver_reservations'), { code: '42501' });
      await assert.rejects(sql.query('SELECT * FROM v2.spend_brain_admission(NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL)'),
        { code: '42501' });
      // Not provisioned in v2.brain_read_service_logins: the definer refuses before any lock or write.
      const { rows } = await sql.query(`SELECT * FROM v2.reserve_brain_receiver(NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,
        NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL)`);
      assert.deepEqual(rows, []);
    });
    await withConnection(gate, async sql => {
      await assert.rejects(sql.query('INSERT INTO v2.brain_admission_spends DEFAULT VALUES'), { code: '42501' });
      await assert.rejects(sql.query(`SELECT * FROM v2.reserve_brain_receiver(NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,
        NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL)`), { code: '42501' });
      assert.deepEqual((await sql.query('SELECT * FROM v2.witness_brain_admission(gen_random_uuid(), repeat(\'0\',64))')).rows,
        [{ witness_brain_admission: null }]);
    });
  });
});
