import { deny, digest, ProductSchema } from '../contracts/scope.ts';
import type { Product } from '../contracts/scope.ts';
import { scopeKey, transaction, withConnection } from './postgres.ts';
import type { ConnectionPool, Sql } from './postgres.ts';

// The pool must be the separate provisioning login. Publish is idempotent, even after disable.
export function publishSkillVersion(pool: ConnectionPool, scope: Product, candidate: string) {
  const key = [scopeKey(ProductSchema.parse(scope)), digest.parse(candidate)];
  return withConnection(pool, client => transaction(client, async sql => {
    await sql.query('SET LOCAL ROLE v2_provision');
    const result = await sql.query(`INSERT INTO v2.skill_versions (scope_id,skill_digest) VALUES ($1,$2)
      ON CONFLICT (scope_id,skill_digest) DO NOTHING`, key);
    return result.rowCount === 1;
  }));
}

export function disableSkillVersion(pool: ConnectionPool, scope: Product, candidate: string) {
  const key = [scopeKey(ProductSchema.parse(scope)), digest.parse(candidate)];
  return withConnection(pool, client => transaction(client, async sql => {
    await sql.query('SET LOCAL ROLE v2_provision');
    const result = await sql.query('UPDATE v2.skill_versions SET enabled=false WHERE scope_id=$1 AND skill_digest=$2 AND enabled', key);
    return result.rowCount === 1;
  }));
}

export async function requireEnabledSkillVersions(sql: Sql, pins: readonly string[]) {
  if (pins.length === 0) return;
  const { rows } = await sql.query(`SELECT v2.lock_skill_version(pin) AS enabled
    FROM unnest($1::v2.digest[]) AS pins(pin)`, [[...new Set(pins)]]);
  if (rows.some(row => row.enabled === false)) return deny('reasoning_skill_pin_disabled');
  if (rows.some(row => row.enabled !== true)) return deny('reasoning_skill_pin_unavailable');
}
