import { randomUUID } from 'node:crypto';
import { canonicalDigest, sha256 } from '../../../src/contracts/digests.ts';
import type { TenantContext } from '../../../src/contracts/identity.ts';
import type { GoalPath } from '../../../src/contracts/scope.ts';
import { productionCriticRoute, productionPlannerRoute } from '../../../src/entry/production-planning.ts';
import { workflowKey } from '../../../src/persistence/commands.ts';
import { PrincipalBroker } from '../../../src/persistence/policy.ts';
import { scopeKey, withConnection } from '../../../src/persistence/postgres.ts';
import type { ConnectionPool, DenialAuthority } from '../../../src/persistence/postgres.ts';
import type { TelegramIntakeRoute } from '../../../src/persistence/telegram-intake.ts';
import { installTelegramPlanningManifest } from '../../../src/persistence/telegram-planning-manifest.ts';
import type { PlanningClaimsBinding, TelegramPlanningClaims } from '../../../src/planning/telegram-planning-manifest.ts';
import { modelIdentity } from '../../../src/reasoning/routes.ts';
import { gogo } from '../../contracts/fixtures.ts';
import { planningLauncherManifest, planningTestClaims, planningTestKey, planningTestWindow, signPlanningManifest }
  from '../../fixtures/telegram-planning-manifest.ts';
import { fixtureDeployment, provision } from '../pg-fixture.ts';

type Key = ReturnType<typeof planningTestKey>;

// TGP-P1b step 2 (#574): the planning commission of one route on one database, reusable by the commission, publish, I6 and
// Temporal cases. Test qualification values throughout; production ones are Owner commissions.
// The pinned Owner key, the worker (`planning-worker`) and goal_read reader (`origin-reader`) memberships, both slots'
// read-only launchers registered and enabled for the signed window, and that window open (lane g3) around now.
export async function seedTelegramPlanningCommission(admin: ConnectionPool, owner: TenantContext, key: Key) {
  const scope = scopeKey(gogo);
  await provision(admin, async sql => {
    await sql.query('INSERT INTO v2.g5_owner_key_pin (environment_id,spki_digest,spki) VALUES ($1,$2,$3)',
      [fixtureDeployment.environmentId, key.signerKeyId, key.publicKey.export({ format: 'der', type: 'spki' })]);
    for (const [service, privileges, purposes] of [['planning-worker', ['command', 'dispatch', 'read', 'export'], ['command', 'planning', 'reason', 'verify']],
      ['origin-reader', ['goal_read'], ['command']]] as const) {
      await sql.query(`INSERT INTO v2.memberships (scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
        VALUES ($1,$2,$2,'service',$3,$5,$4)`, [scope, service, owner.scopeEpoch, privileges, purposes]);
      await sql.query(`INSERT INTO v2.identity_bindings (channel,external_digest,actor_id,scope_id,principal_id,epoch,active)
        VALUES ('worker',$1,$2,$3,$2,$4,true)`, [sha256(service), service, scope, owner.scopeEpoch]);
    }
    for (const destination of ['openrouter', 'claude'] as const) {
      const manifest = planningLauncherManifest(gogo, destination);
      const keys = [scope, manifest.manifestId, manifest.manifestVersion];
      await sql.query('INSERT INTO v2.tool_manifests VALUES ($1,$2,$3,$4,$5)', [...keys, canonicalDigest(manifest), manifest]);
      await sql.query('INSERT INTO v2.tool_enablement VALUES ($1,$2,$3,true)', keys);
    }
    await sql.query(`INSERT INTO v2.reasoning_windows (scope_id,window_id,starts_at,ends_at,max_calls,openrouter_cap_micros,lane)
      VALUES ($1,$2,statement_timestamp()-interval '1 minute',statement_timestamp()+interval '23 hours',20,5000000,'g3')`,
    [scope, planningTestWindow]);
  });
}

export function telegramPlanningBinding(route: TelegramIntakeRoute): PlanningClaimsBinding {
  return { environmentId: fixtureDeployment.environmentId, scope: gogo, route, planner: modelIdentity(productionPlannerRoute),
    critic: modelIdentity(productionCriticRoute), now: new Date() };
}

// The signed claims the lane commissions: the harness Owner key signs the direct-input authorization (tgp1b-intake-design.md
// §1) and no acceptance requirement (§4: those park before spend until an acceptance register is collected). `capMicros`
// omitted is the fixture default (one planner turn, tgp1b-cap.md §1).
export function telegramPlanningClaims(route: TelegramIntakeRoute, owner: TenantContext, key: Key, capMicros?: number): TelegramPlanningClaims {
  return planningTestClaims({ environmentId: fixtureDeployment.environmentId, scope: gogo, route, signerKeyId: key.signerKeyId,
    ...(capMicros === undefined ? {} : { capMicros }), worker: { actorId: 'planning-worker', principalId: 'planning-worker' },
    grantor: owner.principal.subject, policyVersion: fixtureDeployment.rolePolicy.policyId, directInput: true, acceptance: [] });
}

// The worker and reader sessions, each through its own verified worker identity.
export async function telegramPlanningWorkers(app: ConnectionPool, journal: DenialAuthority) {
  const brokerFor = (service: string) => new PrincipalBroker(app, journal, fixtureDeployment, () => Promise.resolve({
    externalId: service, sessionId: service, channel: 'worker' }));
  const workerBroker = brokerFor('planning-worker');
  const readerBroker = brokerFor('origin-reader');
  return { workerBroker, readerBroker, worker: await workerBroker.resolve(undefined, gogo), reader: await readerBroker.resolve(undefined, gogo) };
}

// The whole commission, installed at revision 1: what the publish, I6 and Temporal cases start from.
export async function commissionTelegramPlanning(admin: ConnectionPool, app: ConnectionPool, journal: DenialAuthority,
  owner: TenantContext, route: TelegramIntakeRoute, capMicros?: number) {
  const key = planningTestKey();
  await seedTelegramPlanningCommission(admin, owner, key);
  const binding = telegramPlanningBinding(route);
  const claims = telegramPlanningClaims(route, owner, key, capMicros);
  const sign = (revision: number) => signPlanningManifest({ ...structuredClone(claims), revision }, key.privateKey);
  const pinned = await installTelegramPlanningManifest(admin, sign(1), binding);
  return { key, claims, binding, pinned: pinned.digest, ...await telegramPlanningWorkers(app, journal),
    install: (revision: number) => installTelegramPlanningManifest(admin, sign(revision), binding) };
}

// The Goal's create (sequence 1) projected on a fresh lineage, as TemporalStore.commit does: the claim's input.
export async function projectGoalCreate(admin: ConnectionPool, path: GoalPath) {
  const scope = scopeKey(path.scope);
  const key = workflowKey(fixtureDeployment.environmentId, path);
  const lineage = randomUUID();
  const token = canonicalDigest({ fixture: 'create-projection', goal: path.goalId });
  await withConnection(admin, async sql => {
    await sql.query(`INSERT INTO v2.workflow_steps (scope_id,goal_id,sequence,lineage,token,fingerprint,phase,wait,approval_requested)
      VALUES ($1,$2,1,$3,$4,$4,'intake',NULL,false)`, [scope, path.goalId, lineage, token]);
    await sql.query(`UPDATE v2.goal_heads SET workflow_key=$3, workflow_lineage=$4, workflow_sequence=1, workflow_token=$5,
      workflow_phase='intake' WHERE scope_id=$1 AND goal_id=$2`, [scope, path.goalId, key, lineage, token]);
  });
  return { path, logicalRunId: `goal-${key}`, createCursor: { sequence: 1, token } };
}
