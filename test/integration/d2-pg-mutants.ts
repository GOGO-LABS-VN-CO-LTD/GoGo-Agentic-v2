import assert from 'node:assert/strict';
import type { TestContext } from 'node:test';
import { sha256 } from '../../src/contracts/digests.ts';
import type { ConnectionPool, Sql } from '../../src/persistence/postgres.ts';
import { withConnection } from '../../src/persistence/postgres.ts';

type Guard = {
  definition(sql: Sql): Promise<string | null>;
  remove(sql: Sql, definition: string): Promise<void>;
};

export function functionGuard(name: string, replacements: readonly [string, string][]): Guard {
  return {
    async definition(sql) {
      const result = await sql.query('SELECT pg_get_functiondef($1::regproc) AS ddl', ['v2.' + name]);
      const ddl = result.rows[0]?.ddl;
      assert.equal(typeof ddl, 'string');
      return String(ddl);
    },
    async remove(sql, ddl) {
      for (const [before, after] of replacements) {
        assert.equal(ddl.split(before).length, 2, name + ' must contain exactly one selected predicate');
        ddl = ddl.replace(before, after);
      }
      await sql.query(ddl);
    },
  };
}

export function uniqueGuard(table: string, firstColumn: string): Guard {
  const target = 'v2.' + table;
  const constraint = async (sql: Sql) => {
    const result = await sql.query(`SELECT quote_ident(c.conname) AS name, pg_get_constraintdef(c.oid) AS ddl
      FROM pg_constraint c JOIN pg_attribute a ON (a.attrelid,a.attnum)=(c.conrelid,c.conkey[1])
      WHERE c.conrelid=$1::regclass AND c.contype='u' AND a.attname=$2`, [target, firstColumn]);
    assert.ok(result.rows.length <= 1);
    return result.rows[0];
  };
  return {
    async definition(sql) {
      const row = await constraint(sql);
      return row ? String(row.ddl) : null;
    },
    async remove(sql) {
      const row = await constraint(sql);
      assert.ok(row);
      await sql.query(`ALTER TABLE ${target} DROP CONSTRAINT ${String(row.name)}`);
    },
  };
}

// All DDL, role changes and phase writes stay inside this backend's uncommitted transaction.
export async function provePgMutant(t: TestContext, admin: ConnectionPool, id: string, assertion: string,
  guards: readonly Guard[], probe: (sql: Sql) => Promise<boolean>) {
  await withConnection(admin, async sql => {
    await sql.query('BEGIN');
    try {
      assert.deepEqual((await sql.query('SELECT current_database() AS db')).rows, [{ db: 'v2_d1_registry' }]);
      const snapshot = async () => {
        const definitions = [];
        for (const guard of guards) definitions.push(await guard.definition(sql));
        return definitions;
      };
      const oracle = async () => {
        await sql.query('SAVEPOINT probe');
        try { assert.equal(await probe(sql), false, assertion); }
        finally {
          await sql.query('ROLLBACK TO SAVEPOINT probe');
          await sql.query('RELEASE SAVEPOINT probe');
        }
      };
      const base = await snapshot();
      await oracle();
      await sql.query('SAVEPOINT guards');
      for (const [index, guard] of guards.entries()) {
        const ddl = base[index];
        assert.ok(ddl);
        await guard.remove(sql, ddl);
      }
      const mutant = await snapshot();
      assert.notDeepEqual(mutant, base);
      await assert.rejects(oracle, (error: unknown) => error instanceof assert.AssertionError
        && error.message.split('\n')[0] === assertion && error.actual === true && error.expected === false);
      await sql.query('ROLLBACK TO SAVEPOINT guards');
      const fixed = await snapshot();
      assert.deepEqual(fixed, base);
      await oracle();
      const digest = (definitions: (string | null)[]) => sha256(JSON.stringify({ id, definitions }));
      t.diagnostic(JSON.stringify({ mutant_id: id, assertion, candidate_sha: process.env.CANDIDATE_SHA, base_sha256: digest(base), mutant_sha256: digest(mutant),
        fixed_sha256: digest(fixed), base: 'green', mutant: 'red', fixed: 'green', actual: true, expected: false }));
    } finally {
      await sql.query('ROLLBACK');
    }
  });
}
