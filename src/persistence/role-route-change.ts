import { z } from 'zod';
import type { KeyObject } from 'node:crypto';
import { canonicalDigest, planDigest } from '../contracts/digests.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { deny, digest, revision, sameScope, sameSubject, SubjectSchema } from '../contracts/scope.ts';
import type { GoalPath } from '../contracts/scope.ts';
import { modelIdentity, pinnedCritic, Role, RouteSelection } from '../reasoning/routes.ts';
import type { RouteRegistry } from '../reasoning/routes.ts';
import { databaseTime, goalKey, loadPlan, lockGoal, requestGoalClosed } from './commands.ts';
import { SignedRouteChange, verifyG5RouteChangeSignature } from './g5-owner-key.ts';
import type { ConnectionBroker, Sql } from './postgres.ts';

const auditSchema = z.strictObject({ actor: SubjectSchema, proofDigest: digest, role: Role, revision,
  before: RouteSelection, after: RouteSelection });

export async function readRoleRoute(sql: Sql, path: GoalPath, role: Role, registry: RouteRegistry) {
  const { rows: [row] } = await sql.query(`SELECT revision,route FROM v2.goal_role_routes
    WHERE (scope_id,goal_id,role)=($1,$2,$3) ORDER BY revision DESC LIMIT 1`, [...goalKey(path), role]);
  if (row) return { route: RouteSelection.parse(row.route), revision: revision.parse(Number(row.revision)) };
  const { rows: [defaults] } = await sql.query(`SELECT body->($3::text) AS route FROM v2.goal_reasoning_defaults
    WHERE (scope_id,goal_id)=($1,$2)`, [...goalKey(path), role]);
  return { route: defaults ? RouteSelection.parse(defaults.route) : registry.roles[role].default, revision: 0 };
}

// The caller holds the Goal lock, as does the Owner command.
export async function seedGoalRoleRoutes(sql: Sql, path: GoalPath, registry: RouteRegistry, sealCritic = true) {
  const defaults = Object.fromEntries(Role.options.map(role => [role, registry.roles[role].default]));
  const keys = goalKey(path);
  const inserted = await sql.query(`INSERT INTO v2.goal_reasoning_defaults (scope_id,goal_id,body,critic_sealed)
    VALUES ($1,$2,$3,$4) ON CONFLICT (scope_id,goal_id) DO NOTHING`, [...keys, defaults, sealCritic]);
  if (sealCritic && inserted.rowCount === 0) {
    await sql.query(`UPDATE v2.goal_reasoning_defaults SET critic_sealed=true
      WHERE (scope_id,goal_id)=($1,$2) AND NOT critic_sealed`, [...keys]);
  }
}

export async function changeRoleRoute(broker: Pick<ConnectionBroker, 'run'>, context: TenantContext,
  target: { path: GoalPath; runId: string; environmentId: string; key: KeyObject }, registry: RouteRegistry, input: unknown) {
  const proof = SignedRouteChange.parse(input);
  const { claims } = proof;
  const { path, runId, environmentId } = target;
  if (context.channel !== 'cli' || context.principal.role !== 'owner' || !sameScope(path.scope, context.principal.scope)
      || claims.goalId !== path.goalId || claims.runId !== runId || claims.environmentId !== environmentId
      || !sameScope(claims.scope, path.scope) || !verifyG5RouteChangeSignature(target.key, proof)) {
    return deny('role_route_proof');
  }
  return broker.run(context, { purpose: 'command', action: 'read' }, async sql => {
    const head = await lockGoal(sql, path, 'metadata');
    const keys = goalKey(path);
    const { rows: [goal] } = await sql.query(`SELECT owner_actor,owner_id,body->>'environmentId' AS environment
      FROM v2.goals WHERE (scope_id,goal_id)=($1,$2)`, [...keys]);
    const actor = context.principal.subject;
    if (!goal || goal.environment !== environmentId || !sameSubject(actor, { actorId: String(goal.owner_actor),
      principalId: String(goal.owner_id) })) return deny('role_route_owner');

    const proofDigest = canonicalDigest(claims);
    const { rows: [record] } = await sql.query('SELECT audit FROM v2.goal_role_routes WHERE scope_id=$1 AND nonce=$2',
      [keys[0], claims.nonce]);
    if (record) {
      const existing = auditSchema.parse(record.audit);
      if (existing.proofDigest !== proofDigest || !sameSubject(actor, existing.actor)) return deny('role_route_nonce');
      return existing;
    }

    const ttl = Date.parse(claims.expiresAt) - Date.parse(await databaseTime(sql));
    if (ttl <= 0 || ttl > 5 * 60_000 || await requestGoalClosed(sql, path, head)
        || claims.registryDigest !== canonicalDigest(registry)) return deny('role_route_proof');
    const { role } = claims;
    const allowed = registry.roles[role].allow;
    const before = canonicalDigest(claims.before);
    const after = canonicalDigest(claims.after);
    if (!allowed.some(route => canonicalDigest(route) === after) || before === after) return deny('role_route_allowlist');

    const state = head.plan_id !== null ? await loadPlan(sql, context, path, head) : undefined;
    const criticPin = role === 'challenger' && state ? pinnedCritic(state.plan.pinnedModels) : undefined;
    if (role === 'challenger' && !state) {
      // G5 seals the candidate route while holding this Goal lock, before its first reservation.
      const sealed = await sql.query(`SELECT 1 FROM v2.goal_reasoning_defaults
        WHERE (scope_id,goal_id)=($1,$2) AND critic_sealed`, [...keys]);
      if (sealed.rowCount) return deny('role_route_requires_successor');
    }
    if (claims.planDigest !== (state ? planDigest(state.plan) : null)) return deny('role_route_plan');
    if (role === 'challenger' && state && (!criticPin
        || canonicalDigest(modelIdentity(criticPin)) !== canonicalDigest(modelIdentity(claims.after)))) {
      return deny('role_route_requires_successor');
    }
    const current = await readRoleRoute(sql, path, role, registry);
    const selected = criticPin ? modelIdentity(criticPin) : current.route;
    if (current.revision !== claims.expectedRevision || canonicalDigest(selected) !== before) return deny('role_route_stale');
    const audit = auditSchema.parse({ actor, proofDigest, role, revision: current.revision + 1,
      before: selected, after: claims.after });
    await seedGoalRoleRoutes(sql, path, registry, false);
    await sql.query(`INSERT INTO v2.goal_role_routes (scope_id,goal_id,role,revision,route,nonce,proof_digest,audit)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, [...keys, role, audit.revision, audit.after, claims.nonce, proofDigest, audit]);
    return audit;
  });
}
