import { scopeKey, transaction, withConnection } from '../../../src/persistence/postgres.ts';
import type { ConnectionPool } from '../../../src/persistence/postgres.ts';
import type { Scope } from '../../../src/contracts/scope.ts';
import type { RegisterKey } from './g5-artifact-keyring.ts';

// TGP-P1b I6 (#574, tgp1b-brainkey-decision.md): registers a staged artifact key ID for its commissioned Brain through
// the dedicated commissioning login (member of v2_artifact_key_registrar, NOINHERIT; never the writer's v2_provision).
// Idempotent for the exact (scope, Brain, key ID); a key ID already owned by another Brain stops the activation
// (artifact_key_collision); an unknown Brain fails on the registry's Brain FK. Snapshot keys register against the
// signed policy Brain, intake keys against telegramIntakeBrain.
export function artifactKeyRegistrar(pool: ConnectionPool, target: Readonly<{ scope: Scope; brainId: string }>): RegisterKey {
  const scope = scopeKey(target.scope);
  return keyId => withConnection(pool, client => transaction(client, async sql => {
    await sql.query('SET LOCAL ROLE v2_artifact_key_registrar');
    await sql.query('INSERT INTO v2.brain_keys (scope_id, brain_id, key_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING',
      [scope, target.brainId, keyId]);
    const { rows } = await sql.query('SELECT scope_id, brain_id FROM v2.brain_keys WHERE key_id = $1', [keyId]);
    const owner = rows[0] as { scope_id?: unknown; brain_id?: unknown } | undefined;
    if (owner?.scope_id !== scope || owner.brain_id !== target.brainId) throw new Error('artifact_key_collision');
  }));
}
