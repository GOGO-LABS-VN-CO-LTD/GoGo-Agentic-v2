import { withConnection } from '../persistence/postgres.ts';
import type { ConnectionPool } from '../persistence/postgres.ts';

export async function requireG5AppLogin(pool: ConnectionPool): Promise<void> {
  await withConnection(pool, async sql => {
    const { rows } = await sql.query(`SELECT NOT (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication)
      AND pg_has_role(current_user, 'v2_app', 'MEMBER')
      AND NOT EXISTS (SELECT FROM pg_roles WHERE rolname NOT IN ('v2_app', current_user)
        AND pg_has_role(current_user, oid, 'MEMBER')) AS app_only FROM pg_roles WHERE rolname = current_user`);
    if (rows[0]?.app_only !== true) throw new Error('g5_app_role_required');
  });
}
