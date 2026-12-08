import { openGoalDeployment } from '../../src/entry/goal-services.ts';
import { sha256 } from '../../src/contracts/digests.ts';
import { deny } from '../../src/contracts/scope.ts';
import type { PlanVersion } from '../../src/contracts/domain.ts';
import type { PlanDigests } from '../../src/contracts/admission.ts';
import { fixtureReviewFor } from '../fixtures/critique.ts';
import type { GrantRef } from '../../src/contracts/expansion.ts';
import type { GoalCliDeployment } from '../../src/entry/goal-config.ts';
import type { CommandAuthority } from '../../src/persistence/commands.ts';
import type { ConnectionPool, JournalHead } from '../../src/persistence/postgres.ts';
import { scopeKey } from '../../src/persistence/postgres.ts';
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
    candidate: PlanVersion;
    digests: PlanDigests;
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

export async function fixtureGoalDeployment(
  config: Omit<GoalCliFixtureConfig, 'sessionTicket'> & { sessionPublicKey: string },
): Promise<GoalCliDeployment> {
  const review = config.review;
  const authority: CommandAuthority | undefined = review && {
    resolvePlanDigests: (_context, path) => {
      if (path.goalId !== review.candidate.path.goalId || path.planId !== review.candidate.path.planId) return deny('fixture_plan_unregistered');
      return Promise.resolve({ ...review.digests, review: fixtureReviewFor(review.candidate) });
    },
    resolveDecision: () => deny('fixture_direct_decision_unavailable'),
    resolveReplan: () => deny('fixture_replan_unavailable'),
    authorizeReviewDecision: (_context, callback) => {
      if (callback.action !== 'approve') return deny('fixture_decision_unregistered');
      return Promise.resolve(review.decision);
    },
    reviewExecution: () => Promise.resolve('eligible'),
  };
  const deployment = await openGoalDeployment({
    postgresUri: config.postgresUri, temporal: config.temporal ?? { address: '127.0.0.1:1', namespace: 'default' },
    deployment: fixtureDeployment, intake: emptyGoalIntake, sessionPublicKey: config.sessionPublicKey,
    journal: { head: () => Promise.resolve(config.head) },
    grant: (_context, request) => Promise.resolve(config.grants[request.operation + ':' + request.resource.resourceId] ?? config.grants[request.operation]),
    ...(authority && { authority }),
  });
  return config.offline ? { ...deployment, pool: offlinePool } : deployment;
}
