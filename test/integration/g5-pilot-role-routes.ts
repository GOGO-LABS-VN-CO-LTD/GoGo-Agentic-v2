import assert from 'node:assert/strict';
import { sign, type KeyObject } from 'node:crypto';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import type { PlanPath } from '../../src/contracts/scope.ts';
import type { Sql } from '../../src/persistence/postgres.ts';
import { loadRouteRegistry, Role, type RouteSelection } from '../../src/reasoning/routes.ts';

export function fixtureRouteRegistry() {
  const registry = loadRouteRegistry();
  const options = registry.roles;
  const alternate: Record<Role, RouteSelection> = {
    challenger: { provider: 'claude', family: 'claude', model: 'claude-fable-5-2' },
    supervisor: { provider: 'codex', family: 'gpt', model: 'gpt-6.2-sol' },
    investigator: { provider: 'openrouter', family: 'gpt', upstream: 'openai', model: 'openai/gpt-6.2-astra',
      maxPrice: { prompt: 8, completion: 40, request: 0.025, image: 0 } },
    synthesis: { provider: 'openrouter', family: 'gpt', upstream: 'openai', model: 'openai/gpt-6.2-sol',
      maxPrice: { prompt: 5, completion: 30, request: 0.025, image: 0 } },
  };
  for (const role of Role.options) {
    const route = alternate[role];
    if (!options[role].allow.some(value => canonicalDigest(value) === canonicalDigest(route))) options[role].allow.push(route);
  }
  return loadRouteRegistry(JSON.stringify(registry));
}

export async function exerciseRoleChanges(input: {
  mode: 'approved' | 'rejected'; path: PlanPath; runId: string; environmentId: string; ownerKey: KeyObject;
  file: (name: string, contents: string) => Promise<string>;
  cli: (file: string) => Promise<unknown>;
  query: Sql['query'];
}) {
  const { mode, path, runId, environmentId, ownerKey, file, cli, query } = input;
  const registry = fixtureRouteRegistry();
  const routes = registry.roles;
  const claims = (role: Role, nonce: string) => ({
    version: 1, environmentId, scope: path.scope, goalId: path.goalId, runId, role, planDigest: null,
    registryDigest: canonicalDigest(registry), expectedRevision: 0, before: routes[role].default,
    after: routes[role].allow.find(value => canonicalDigest(value) !== canonicalDigest(routes[role].default))!,
    nonce, expiresAt: new Date(Date.now() + 90_000).toISOString(),
  });
  const proof = async (value: ReturnType<typeof claims>, filename = value.nonce + '.json') => file(filename, JSON.stringify({
    claims: value, signature: sign(null, Buffer.from(canonicalDigest({ domain: 'g5-owner-route-change-v1', claims: value }), 'ascii'),
      ownerKey).toString('base64url'),
  }));
  const submit = async (value: ReturnType<typeof claims>) => cli(await proof(value));
  const audit = async () => (await query(`SELECT role,revision,route,audit FROM v2.goal_role_routes
    WHERE goal_id=$1 AND revision>0 ORDER BY role`, [path.goalId])).rows;
  if (mode === 'approved') {
    for (const role of Role.options) {
      const value = claims(role, 'approved-' + role);
      const filename = await proof(value);
      const receipt = await cli(filename);
      assert.partialDeepStrictEqual(receipt, { role, revision: 1, before: value.before, after: value.after,
        proofDigest: canonicalDigest(value) });
      assert.deepEqual(await cli(filename), receipt);
      assert.deepEqual((await query(`SELECT body FROM v2.goal_reasoning_defaults WHERE goal_id=$1`, [path.goalId])).rows,
        [{ body: Object.fromEntries(Role.options.map(item => [item, routes[item].default])) }]);
      if (role === 'challenger') {
        const changed = { ...value, expiresAt: new Date(Date.parse(value.expiresAt) - 1_000).toISOString() };
        const conflict = await proof(changed, 'critic-nonce-conflict.json');
        await assert.rejects(cli(conflict), /BLOCKED role_route_nonce/u);
      }
    }
    const rows = await audit();
    assert.deepEqual(rows.map(row => row.role), [...Role.options].sort());
    return;
  }
  const value = claims('challenger', 'reject-route');
  await assert.rejects(cli(await file('route-no-proof.json', '{}')), /BLOCKED route_change/u);
  await assert.rejects(submit({ ...value, scope: { ...path.scope, productId: 'other-product' }, nonce: 'wrong-scope' }),
    /BLOCKED role_route_proof/u);
  await assert.rejects(submit({ ...value, expectedRevision: 1, nonce: 'stale-route' }), /BLOCKED role_route_stale/u);
  await assert.rejects(submit({ ...value, expiresAt: '2000-01-01T00:00:00Z', nonce: 'expired-route' }), /BLOCKED role_route_proof/u);
  const api = claims('investigator', 'over-price');
  assert.ok(api.after.provider === 'openrouter');
  await assert.rejects(submit({ ...api, after: { ...api.after, maxPrice: { ...api.after.maxPrice, request: 10 } } }),
    /BLOCKED role_route_allowlist/u);
  assert.deepEqual(await audit(), []);
  const race = await Promise.allSettled([submit({ ...value, nonce: 'race-route-a' }), submit({ ...value, nonce: 'race-route-b' })]);
  assert.equal(race.filter(outcome => outcome.status === 'fulfilled').length, 1);
  const refusal = race.find(outcome => outcome.status === 'rejected');
  assert.ok(refusal?.status === 'rejected');
  const error: unknown = refusal.reason;
  assert.ok(error instanceof Error && 'stderr' in error);
  assert.match(String(error.stderr), /BLOCKED role_route_stale/u);
  assert.equal((await audit()).length, 1);
}
