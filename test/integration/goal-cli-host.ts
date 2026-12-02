import { readFileSync } from 'node:fs';
import { Client, Connection } from '@temporalio/client';
import { deny } from '../../src/contracts/scope.ts';
import type { PlanPath } from '../../src/contracts/scope.ts';
import type { GrantRef } from '../../src/contracts/expansion.ts';
import { configureGoalCliHost } from '../../src/entry/goal-config.ts';
import type { CommandAuthority } from '../../src/persistence/commands.ts';
import type { JournalHead } from '../../src/persistence/postgres.ts';
import { postgresPool } from '../../src/persistence/postgres.ts';
import { emptyGoalIntake } from '../fixtures/goal-artifacts.ts';
import { fixtureDeployment } from './pg-fixture.ts';

export type GoalCliFixtureConfig = {
  postgresUri: string;
  head: JournalHead;
  sessionTicket: string;
  grants: Record<string, GrantRef | undefined>;
  temporal?: { address: string; namespace: string };
  review?: {
    path: PlanPath;
    bindings: Awaited<ReturnType<CommandAuthority['resolvePlanDigests']>>;
    decision: Awaited<ReturnType<NonNullable<CommandAuthority['authorizeReviewDecision']>>>;
  };
};

const config = JSON.parse(readFileSync(0, 'utf8')) as GoalCliFixtureConfig;
const registeredSessions = new Map([
  ['fixture-b-ticket', { externalId: 'cli-b-external', sessionId: 'cli-b-session' }],
  ['fixture-owner-ticket', { externalId: 'gogo-member', sessionId: 'verified-cli-owner' }],
]);
const pool = postgresPool(config.postgresUri, 1, { connectionTimeoutMillis: 4_000 });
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

configureGoalCliHost({
  pool, deployment: fixtureDeployment, intake: emptyGoalIntake,
  journal: { head: () => Promise.resolve(config.head) },
  authenticate: () => {
    const session = registeredSessions.get(config.sessionTicket) ?? deny('cli_session_required');
    return Promise.resolve({ channel: 'cli', ...session });
  },
  grant: (_context, request) => Promise.resolve(config.grants[request.operation]),
  client: new Client({ connection, ...(config.temporal && { namespace: config.temporal.namespace }) }),
  ...(authority && { authority }),
  close: async () => { await Promise.all([connection.close(), pool.end()]); },
});
