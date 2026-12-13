import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { test } from 'node:test';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import type { ConnectionBroker, Sql } from '../../src/persistence/postgres.ts';
import { changeRoleRoute, readRoleRoute } from '../../src/persistence/role-route-change.ts';
import { CLI_ROUTES, defaultSelection, loadRouteRegistry, modelIdentity, type Role, type RouteSelection } from '../../src/reasoning/routes.ts';
import { authenticate, now, owner, planPath, run } from '../contracts/fixtures.ts';

void test('#459 the first Owner change freezes the untouched defaults before any reservation', async () => {
  const registry = loadRouteRegistry();
  const after = registry.roles.synthesis.default;
  registry.roles.investigator.allow.push(after);
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const target = { path: planPath, runId: run.executionRunId, environmentId: 'dev', key: publicKey };
  let defaults: Record<Role, RouteSelection> | undefined;
  const revisions = new Map<Role, { route: RouteSelection; revision: number }>();
  const sql: Sql = { query(statement, parameters) {
    const role = parameters?.[2] as Role;
    let rows: Record<string, unknown>[] = [];
    if (statement.includes('FROM v2.goal_heads')) rows = [{ revision: 1, sequence: 1, scope_epoch: 3,
      plan_id: null, admission_open: false, workflow_sequence: 1 }];
    else if (statement.includes('FROM v2.goals')) rows = [{ owner_actor: owner.actorId, owner_id: owner.principalId, environment: 'dev' }];
    else if (statement.includes('clock_timestamp()')) rows = [{ now: new Date(now) }];
    else if (statement.includes('WHERE scope_id=$1 AND nonce=$2')) rows = [];
    else if (statement.includes('FROM v2.goal_role_routes') && revisions.has(role)) rows = [revisions.get(role)!];
    else if (statement.includes('AS route FROM v2.goal_reasoning_defaults') && defaults) rows = [{ route: defaults[role] }];
    else if (statement.includes('INSERT INTO v2.goal_reasoning_defaults')) defaults ??= parameters?.[2] as typeof defaults;
    else if (statement.includes('INSERT INTO v2.goal_role_routes')) {
      revisions.set(role, { route: parameters?.[4] as RouteSelection, revision: Number(parameters?.[3]) });
    } else assert.match(statement, /FROM v2\.goal_(role_routes|reasoning_defaults)/u);
    return Promise.resolve({ rows, rowCount: rows.length });
  } };
  const broker: Pick<ConnectionBroker, 'run'> = { run: (_context, _request, work) => work(sql) };
  const change = async (role: Role, next: RouteSelection) => {
    const claims = { version: 1, scope: planPath.scope, goalId: planPath.goalId, runId: target.runId,
      environmentId: target.environmentId, role, planDigest: null, expectedRevision: 0, registryDigest: canonicalDigest(registry),
      before: registry.roles[role].default, after: next, nonce: `change-${role}`, expiresAt: '2026-01-02T00:01:00Z' };
    const signature = sign(null, Buffer.from(canonicalDigest({ domain: 'g5-owner-route-change-v1', claims }), 'ascii'),
      privateKey).toString('base64url');
    await changeRoleRoute(broker, authenticate('owner'), target, registry, { claims, signature });
  };
  await change('investigator', after);
  const reloaded = loadRouteRegistry();
  const replacements = { challenger: defaultSelection('challenger'), supervisor: modelIdentity(CLI_ROUTES.investigator),
    synthesis: defaultSelection('investigator') };
  for (const role of ['challenger', 'supervisor', 'synthesis'] as const) {
    const before = registry.roles[role].default;
    const changed = replacements[role];
    reloaded.roles[role] = { default: changed, allow: [before, changed] };
    assert.deepEqual(await readRoleRoute(sql, planPath, role, reloaded), { route: before, revision: 0 });
  }
  const fable = registry.roles.challenger.allow.find(route => route.model === 'claude-fable-5-2')!;
  await change('challenger', fable);
  assert.deepEqual(await readRoleRoute(sql, planPath, 'challenger', reloaded), { route: fable, revision: 1 });
});
