import { Client, Connection } from '@temporalio/client';
import { sha256 } from '../../src/contracts/digests.ts';
import { deny } from '../../src/contracts/scope.ts';
import type { PlanPath } from '../../src/contracts/scope.ts';
import type { GrantRef } from '../../src/contracts/expansion.ts';
import type { GoalCliDeployment } from '../../src/entry/goal-config.ts';
import type { CommandAuthority } from '../../src/persistence/commands.ts';
import type { ConnectionPool, JournalHead } from '../../src/persistence/postgres.ts';
import { postgresPool, scopeKey } from '../../src/persistence/postgres.ts';
import { productB } from '../contracts/fixtures.ts';
import { emptyGoalIntake } from '../fixtures/goal-artifacts.ts';
import { fixtureDeployment } from './pg-fixture.ts';

export type GoalCliFixtureConfig = {
  postgresUri: string;
  head: JournalHead;
  sessionTicket: 'fixture-b-ticket' | 'fixture-owner-ticket';
  offline?: true;
  grants: Record<string, GrantRef | undefined>;
  temporal?: { address: string; namespace: string };
  review?: {
    path: PlanPath;
    bindings: Awaited<ReturnType<CommandAuthority['resolvePlanDigests']>>;
    decision: Awaited<ReturnType<NonNullable<CommandAuthority['authorizeReviewDecision']>>>;
  };
};

const offlinePool: ConnectionPool = {
  connect: () => Promise.resolve({
    query: (sql, params) => {
      if (sql.includes('v2.lock_open_gate')) return Promise.resolve({ rows: [{ ready: true }], rowCount: 1 });
      if (sql.includes('v2.resolve_principal')) {
        if (params?.[0] !== 'cli' || params[1] !== sha256('cli-b-external') || params[2] !== scopeKey(productB)) {
          throw new Error('fixture_wrong_binding');
        }
        return Promise.resolve({ rows: [], rowCount: 0 });
      }
      if (!/^(BEGIN|SET LOCAL ROLE v2_app|ROLLBACK)$/u.test(sql)) throw new Error('fixture_unexpected_query');
      return Promise.resolve({ rows: [], rowCount: 0 });
    },
    release() {},
  }),
  end: () => Promise.resolve(),
};

export function fixtureGoalDeployment(
  config: Omit<GoalCliFixtureConfig, 'sessionTicket'> & { sessionPublicKey: string },
): GoalCliDeployment {
  const pool = config.offline ? offlinePool : postgresPool(config.postgresUri, 1, { connectionTimeoutMillis: 4_000 });
  const connection = Connection.lazy({ address: config.temporal?.address ?? '127.0.0.1:1', connectTimeout: '1 second' });
  const review = config.review;
  const authority: CommandAuthority | undefined = review && {
    resolvePlanDigests: (_context, path) => {
      if (path.goalId !== review.path.goalId || path.planId !== review.path.planId) return deny('fixture_plan_unregistered');
      return Promise.resolve(review.bindings);
    },
    resolveDecision: () => deny('fixture_direct_decision_unavailable'),
    resolveReplan: () => deny('fixture_replan_unavailable'),
    authorizeReviewDecision: (_context, callback) => {
      if (callback.action !== 'approve') return deny('fixture_decision_unregistered');
      return Promise.resolve(review.decision);
    },
    reviewExecution: () => Promise.resolve('eligible'),
  };
  return {
    pool, deployment: fixtureDeployment, intake: emptyGoalIntake, sessionPublicKey: config.sessionPublicKey,
    journal: { head: () => Promise.resolve(config.head) },
    grant: (_context, request) => Promise.resolve(config.grants[request.operation]),
    client: new Client({ connection, ...(config.temporal && { namespace: config.temporal.namespace }) }),
    ...(authority && { authority }),
    close: async () => { await Promise.all([connection.close(), pool.end()]); },
  };
}
