import { PrincipalBroker } from '../../src/persistence/policy.ts';
import { genesis } from '../../src/persistence/journal.ts';
import { scopeKey } from '../../src/persistence/postgres.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { epoch, gogo, owner } from '../contracts/fixtures.ts';
import { fixtureDeployment, fixturePolicyDigest } from '../integration/pg-fixture.ts';

// Unit fixtures keep credential resolution separate from the instrumented business connection.
const pool: ConnectionPool = {
  end: () => Promise.resolve(),
  connect: () => Promise.resolve({
    release() {},
    query(statement) {
      let rows: Record<string, unknown>[] = [];
      if (statement.includes('v2.lock_open_gate')) rows = [{ ready: true }];
      if (statement.includes('v2.resolve_principal')) rows = [{ scope_id: scopeKey(gogo), actor_id: owner.actorId,
        principal_id: owner.principalId, role: 'owner', epoch }];
      if (statement.includes('v2.policy_facts')) rows = [{ environment_id: fixtureDeployment.environmentId, policy_digest: fixturePolicyDigest }];
      return Promise.resolve({ rows, rowCount: rows.length });
    },
  }),
};
const principals = new PrincipalBroker(pool, { head: () => Promise.resolve(genesis) }, fixtureDeployment,
  (credential: string) => Promise.resolve({ channel: 'cli', externalId: credential, sessionId: 'session-1' }));
export const brokerOwner = await principals.resolve('owner', gogo);
