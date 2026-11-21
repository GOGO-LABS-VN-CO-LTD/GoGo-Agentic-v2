import { LegacyCommandsFixture as Commands } from '../fixtures/legacy-ingress.ts';
import assert from 'node:assert/strict';
import { fixtureReviewFor } from '../fixtures/critique.ts';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import type { Goal, PlanVersion } from '../../src/contracts/domain.ts';
import type { GoalPath } from '../../src/contracts/scope.ts';
import type { CommandAuthority } from '../../src/persistence/commands.ts';
import { scopeKey, scopeParts } from '../../src/persistence/postgres.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { callback, decisionAuthority, epoch, evidence, gogo, hash, owner, ownerGrant, planAuthority, session, worker,
  organization, workspace, grantAuthority, planningMetadata } from '../contracts/fixtures.ts';
import { fixtureBroker, provision, resolveFixtureIdentity, seedFixtureIdentity, storeGrant } from './pg-fixture.ts';

export const environmentId = 'dev-temporal-fixture';
export const namespace = 'gogo-v2-fixture';
export const markers = ['PROMPT-canary:::9911', 'CLI-canary:::9922', 'PERSONAL-canary:::9933', 'COMPANY-canary:::9944'];
export function scanHistory(value: unknown, forbidden = markers, visited = new Set<object>()): void {
  if (typeof value === 'string') {
    for (const marker of forbidden) assert.ok(!value.includes(marker), 'content canary in Temporal history');
  } else if (value instanceof Uint8Array) {
    scanHistory(Buffer.from(value).toString('utf8'), forbidden, visited);
  } else if (value && typeof value === 'object' && !visited.has(value)) {
    visited.add(value);
    for (const part of Object.values(value)) scanHistory(part, forbidden, visited);
  }
}

export const authenticate = createTrustedAdapter((name: 'owner' | 'worker') =>
  name === 'owner' ? session(owner, gogo, 'owner') : { ...session(worker, gogo, 'service'), channel: 'worker', sessionId: 'worker-session' });
export const ownerContext = authenticate('owner');
export const workerContext = authenticate('worker');
export const retryScope = { ...gogo, productId: 'workflow-retry-fixture' };
export const retryWorkerContext = createTrustedAdapter(() => ({
  ...session(worker, retryScope, 'service'), channel: 'worker',
}))(null);
export const pathFor = (goalId: string): GoalPath => ({ scope: gogo, goalId });
export const approvalPath = pathFor('goal-1');
const basePlan = planAuthority().plan;
export const fixturePlan: PlanVersion = { ...basePlan, revision: 2, planning: planningMetadata(basePlan, environmentId) };
export const fixtureCallback = { ...callback({ ...planAuthority(), plan: fixturePlan, revision: 2 }),
  expiresAt: '2999-01-01T00:00:00Z' };
const grant = { ...ownerGrant, kind: 'direct', expiresAt: '2999-01-01T00:00:00Z' } as const;
export const question = { ...evidence, evidenceId: 'question-1' };
export const goalFor = (path: GoalPath): Goal => ({
  version: 1, path, environmentId, owner, phase: 'intake', workflowSequence: 0, projectionLag: 0,
  objective: markers.join(' '), createdAt: '2026-01-01T00:00:00Z',
});
export const fields = (path: GoalPath, key: string, expectedRevision: number) => ({
  path, commandId: `${path.goalId}/${key}`, eventId: `${path.goalId}/${key}`, correlationId: 'integration', expectedRevision,
});

export function dependencies(pool: ConnectionPool) {
  const broker = fixtureBroker(pool, { head: () => Promise.resolve({ sequence: 0, hash: '0'.repeat(64) }) });
  const authority: CommandAuthority = {
    resolvePlanDigests: (_context, path) => {
      const review = path.planId === fixturePlan.path.planId ? fixtureReviewFor(fixturePlan) : undefined;
      return Promise.resolve({ effectiveConfigDigest: hash, grantSnapshotDigest: hash, budgetPolicyDigest: hash, ...(review && { review }) });
    },
    resolveDecision: (_context, _id, live) => Promise.resolve({
      ...decisionAuthority(live, fixtureCallback), grants: { ...grantAuthority([grant]), denyWatermark: 0, replayedDenyWatermark: 0 },
    }),
    resolveReplan: () => Promise.reject(new Error('fixture replan unavailable')),
    reviewExecution: () => Promise.resolve('eligible'),
    authorizeAdmission: () => Promise.resolve(grant),
    bindAnswer: (_context, _path, control) => Promise.resolve(control.answer.evidenceId === evidence.evidenceId),
    reconcileLifecycle: (_context, _path, control) => Promise.resolve(control.evidence.evidenceId === evidence.evidenceId),
  };
  return { broker, commands: new Commands(broker, authority) };
}

export async function seedFixture(pool: ConnectionPool) {
  await provision(pool, async sql => {
    for (const scope of [organization, workspace, gogo]) {
      await sql.query('INSERT INTO v2.scopes(root_kind,root_id,workspace,product) VALUES ($1,$2,$3,$4)', scopeParts(scope));
    }
    for (const context of [ownerContext, workerContext]) {
      const { principal, scopeEpoch } = context;
      await sql.query(`INSERT INTO v2.memberships
        (scope_id,principal_id,actor_id,role,epoch,purposes,privileges) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
      [scopeKey(gogo), principal.subject.principalId, principal.subject.actorId, principal.role, scopeEpoch,
        ['command', 'jobs'], ['read', 'goal_read', 'command', 'jobs']]);
      await seedFixtureIdentity(sql, context);
    }
    await storeGrant(sql, grant, ownerContext);
  });
  return { ownerContext: await resolveFixtureIdentity(pool, ownerContext), workerContext: await resolveFixtureIdentity(pool, workerContext) };
}
export const testEpoch = epoch;
