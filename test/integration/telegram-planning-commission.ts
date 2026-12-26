import assert from 'node:assert/strict';
import type { TenantContext } from '../../src/contracts/identity.ts';
import type { GoalPath } from '../../src/contracts/scope.ts';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import { productionCriticRoute, productionPlannerRoute } from '../../src/entry/production-planning.ts';
import { PostgresBrainAudit } from '../../src/persistence/brain-audit.ts';
import { PrincipalBroker } from '../../src/persistence/policy.ts';
import { scopeKey, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, DenialAuthority } from '../../src/persistence/postgres.ts';
import type { TelegramIntakeRoute } from '../../src/persistence/telegram-intake.ts';
import { installTelegramPlanningManifest, readTelegramPlanningManifest } from '../../src/persistence/telegram-planning-manifest.ts';
import { modelIdentity } from '../../src/reasoning/routes.ts';
import { gogo, workspace } from '../contracts/fixtures.ts';
import { planningLauncherManifest, planningLauncherPin, planningTestClaims, planningTestKey, planningTestWindow, signPlanningManifest }
  from '../fixtures/telegram-planning-manifest.ts';
import type { TelegramPlanningClaims } from '../../src/planning/telegram-planning-manifest.ts';
import { fixtureDeployment, provision } from './pg-fixture.ts';

const sqlState = (error: unknown) => error instanceof Error && 'code' in error ? error.code : undefined;

// TGP-P1b step 2 §4.1 (#574) against real roles: the Owner-signed planning manifest installs only under the pinned
// Owner key and only forward; the reasoning worker's `command` membership reads the pin, reads the direct intake origin
// and writes the Brain audit; a `goal_read` reader sees the origin but neither the pin nor the audit path; another
// purpose or epoch sees nothing. Test qualification: the Owner key here is a per-run test key.
export async function telegramPlanningCommissionCases({ admin, app, journal, owner, route, goal }: {
  admin: ConnectionPool; app: ConnectionPool; journal: DenialAuthority; owner: TenantContext; route: TelegramIntakeRoute; goal: GoalPath;
}) {
  const key = planningTestKey();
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
    // tgp1b-producer.md §2a: both slots' read-only launchers registered and enabled for the signed window, and that
    // window open (lane g3) around now. Test qualification values; production ones are Owner commissions.
    for (const destination of ['openrouter', 'claude'] as const) {
      const manifest = planningLauncherManifest(gogo, destination);
      const key = [scope, manifest.manifestId, manifest.manifestVersion];
      await sql.query('INSERT INTO v2.tool_manifests VALUES ($1,$2,$3,$4,$5)', [...key, canonicalDigest(manifest), manifest]);
      await sql.query('INSERT INTO v2.tool_enablement VALUES ($1,$2,$3,true)', key);
    }
    await sql.query(`INSERT INTO v2.reasoning_windows (scope_id,window_id,starts_at,ends_at,max_calls,openrouter_cap_micros,lane)
      VALUES ($1,$2,statement_timestamp()-interval '1 minute',statement_timestamp()+interval '23 hours',20,5000000,'g3')`,
    [scope, planningTestWindow]);
  });
  const binding = { environmentId: fixtureDeployment.environmentId, scope: gogo, route, planner: modelIdentity(productionPlannerRoute),
    critic: modelIdentity(productionCriticRoute), now: new Date() };
  // tgp1b-cap.md §1 defaults: the signed route window total holds two planner turns (2 x 425984), so the start cases can
  // show both Goals reserving on one window and a race for the last reservation.
  const claims = planningTestClaims({ environmentId: fixtureDeployment.environmentId, scope: gogo, route, signerKeyId: key.signerKeyId,
    capMicros: 851_968, worker: { actorId: 'planning-worker', principalId: 'planning-worker' }, grantor: owner.principal.subject,
    policyVersion: fixtureDeployment.rolePolicy.policyId,
    // tgp1b-intake-design.md §1, test qualification only: the harness Owner key signs the direct-input authorization.
    directInput: true,
    // tgp1b-intake-design.md §4: signed acceptance requirements park before spend until an acceptance register is
    // collected (Owner item); the lane commissions none so the claimed synthesis positive path can run.
    acceptance: [] });
  const claimsFor = (draft: TelegramPlanningClaims) => signPlanningManifest(draft, key.privateKey);
  const edit = (change: (draft: TelegramPlanningClaims) => void, signer = key.privateKey) => {
    const draft = structuredClone(claims);
    change(draft);
    return signPlanningManifest(draft, signer);
  };

  // Install: wrong signer, another Product and a rollback are refused; the same manifest again converges.
  const other = planningTestKey();
  await assert.rejects(installTelegramPlanningManifest(admin, edit(draft => { draft.signerKeyId = other.signerKeyId; }, other.privateKey), binding),
    { message: 'planning_manifest_signature' });
  await assert.rejects(installTelegramPlanningManifest(admin, edit(draft => { draft.scope = { ...workspace, productId: 'other' }; }), binding),
    { message: 'planning_manifest_binding' });
  // A grantor other than the route's bound Owner, or a worker without the planning purpose, installs nothing.
  await assert.rejects(installTelegramPlanningManifest(admin, edit(draft => {
    draft.publishGrantPolicy.grantor = { actorId: 'origin-reader', principalId: 'origin-reader' }; }), binding),
  { message: 'planning_manifest_subjects' });
  await assert.rejects(installTelegramPlanningManifest(admin, edit(draft => {
    draft.worker = { actorId: 'origin-reader', principalId: 'origin-reader' }; }), binding),
  { message: 'planning_manifest_subjects' });
  // tgp1b-producer.md §2a: a worker without read/export/verify, a launcher disabled or bound to another window, or a
  // pin with another digest installs nothing.
  await provision(admin, sql => sql.query(`INSERT INTO v2.memberships (scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
    VALUES ($1,'partial-worker','partial-worker','service',$2,ARRAY['command','planning','reason'],ARRAY['command','dispatch'])`,
  [scope, owner.scopeEpoch]).then(() => undefined));
  await assert.rejects(installTelegramPlanningManifest(admin, edit(draft => {
    draft.worker = { actorId: 'partial-worker', principalId: 'partial-worker' }; }), binding),
  { message: 'planning_manifest_subjects' });
  await assert.rejects(installTelegramPlanningManifest(admin, edit(draft => {
    draft.providerGrantPolicy.launchers.challenger.manifestHash = 'e'.repeat(64); }), binding),
  { message: 'planning_manifest_launchers' });
  const challenger = planningLauncherManifest(gogo, 'claude');
  const toggle = (enabled: boolean) => provision(admin, sql => sql.query(`UPDATE v2.tool_enablement SET enabled=$4
    WHERE scope_id=$1 AND manifest_id=$2 AND manifest_version=$3`, [scope, challenger.manifestId, challenger.manifestVersion, enabled])
    .then(() => undefined));
  await toggle(false);
  await assert.rejects(installTelegramPlanningManifest(admin, claimsFor(claims), binding), { message: 'planning_manifest_launchers' });
  await toggle(true);
  // Another window: the signed window's launchers are not registered for it.
  const otherWindow = structuredClone(claims);
  otherWindow.budget.windowId = 'window-2';
  for (const [slot, destination] of [['synthesis', 'openrouter'], ['challenger', 'claude']] as const) {
    otherWindow.providerGrantPolicy.launchers[slot] = planningLauncherPin(gogo, destination, 'window-2');
  }
  await assert.rejects(installTelegramPlanningManifest(admin, claimsFor(otherWindow), binding), { message: 'planning_manifest_launchers' });
  // tgp1b-cap.md §1: the signed cap is the route window's total. A signed or a provisioned window cap one micro below a
  // full planner reservation (425984) installs nothing; so does reinstalling once the window is bound.
  // The provisioned cap is changed by the superuser (no runtime role updates a window's cap).
  const provisionedCap = (micros: number) => withConnection(admin, sql => sql.query(`UPDATE v2.reasoning_windows
    SET openrouter_cap_micros = $3 WHERE scope_id = $1 AND window_id = $2`, [scope, planningTestWindow, micros]).then(() => undefined));
  await assert.rejects(installTelegramPlanningManifest(admin, edit(draft => { draft.revision = 1; draft.budget.capMicros = 425_983; }), binding),
    { message: 'planning_manifest_budget' });
  await provisionedCap(425_983);
  await assert.rejects(installTelegramPlanningManifest(admin, edit(draft => { draft.revision = 1; }), binding),
    { message: 'planning_manifest_budget' });
  await provisionedCap(5_000_000);
  await installTelegramPlanningManifest(admin, edit(draft => { draft.revision = 1; }), binding);
  const pinned = await installTelegramPlanningManifest(admin, edit(draft => { draft.revision = 2; }), binding);
  await installTelegramPlanningManifest(admin, edit(draft => { draft.revision = 2; }), binding);
  await provisionedCap(425_983);
  await assert.rejects(installTelegramPlanningManifest(admin, edit(draft => { draft.revision = 2; }), binding),
    { message: 'planning_manifest_budget' });
  await provisionedCap(5_000_000);
  await assert.rejects(installTelegramPlanningManifest(admin, edit(draft => { draft.revision = 1; draft.rollback = 'Older.'; }), binding),
    { message: 'planning_manifest_conflict' });
  // tgp1b-intake-design.md §1: the installer appended exactly one live record of the signed direct-input authorization
  // (revision 1 signed it first; revision 2 converges on it). A record around the installer for an authorization no
  // installed manifest signs, or for another worker, fails RLS; a revoked record is never re-enabled.
  const authorizations = () => withConnection(admin, async sql => (await sql.query(`SELECT authorization_id, worker_principal,
    request_revision::int AS request_revision, revoked_at IS NULL AS live FROM v2.telegram_planning_input_authorizations
    WHERE (environment_id, route_id) = ($1,$2)`, [fixtureDeployment.environmentId, route.routeId])).rows);
  assert.deepEqual(await authorizations(), [{ authorization_id: 'direct-input-1', worker_principal: 'planning-worker', request_revision: 1, live: true }]);
  for (const [authorizationId, worker] of [['forged-input', 'planning-worker'], ['direct-input-1', 'origin-reader']] as const) {
    await assert.rejects(provision(admin, sql => sql.query(`INSERT INTO v2.telegram_planning_input_authorizations
      (environment_id, route_id, authorization_id, scope_id, manifest_digest, worker_actor, worker_principal, request_revision)
      VALUES ($1,$2,$3,$4,$5,$6,$6,1)`, [fixtureDeployment.environmentId, route.routeId, authorizationId, scope, pinned.digest, worker])
      .then(() => undefined)), (error: unknown) => sqlState(error) === '42501', authorizationId + worker);
  }
  // An update that leaves the record live (or re-enables a revoked one) fails the revoke policy's check.
  await assert.rejects(provision(admin, sql => sql.query(`UPDATE v2.telegram_planning_input_authorizations SET revoked_at = NULL
    WHERE (environment_id, route_id) = ($1,$2)`, [fixtureDeployment.environmentId, route.routeId]).then(() => undefined)),
  (error: unknown) => sqlState(error) === '42501');
  assert.deepEqual(await authorizations(), [{ authorization_id: 'direct-input-1', worker_principal: 'planning-worker', request_revision: 1, live: true }]);
  // A row written around the installer: a signer that is not the pinned Owner key fails RLS, a lower revision the trigger.
  for (const [revision, signer, code] of [[3, other.signerKeyId, '42501'], [1, key.signerKeyId, '23514']] as const) {
    await assert.rejects(provision(admin, sql => sql.query(`INSERT INTO v2.telegram_planning_manifests
      (environment_id,route_id,scope_id,revision,manifest_digest,signer_digest,body) VALUES ($1,$2,$3,$4,$5,$6,'{}')`,
    [fixtureDeployment.environmentId, route.routeId, scope, revision, sha256(String(revision)), signer]).then(() => undefined)),
    (error: unknown) => sqlState(error) === code);
  }
  // Append-only for every runtime role.
  await assert.rejects(provision(admin, sql => sql.query('DELETE FROM v2.telegram_planning_manifests').then(() => undefined)),
    (error: unknown) => sqlState(error) === '42501');

  const brokerFor = (service: string) => new PrincipalBroker(app, journal, fixtureDeployment, () => Promise.resolve({
    externalId: service, sessionId: service, channel: 'worker' }));
  const workerBroker = brokerFor('planning-worker');
  const readerBroker = brokerFor('origin-reader');
  const worker = await workerBroker.resolve(undefined, gogo);
  const reader = await readerBroker.resolve(undefined, gogo);
  const command = { purpose: 'command', action: 'read' } as const;
  const origins = (sql: { query: (text: string, values: unknown[]) => Promise<{ rows: { n?: number }[] }> }) =>
    sql.query(`SELECT count(*)::int AS n FROM v2.goal_evidence_origins WHERE scope_id=$1 AND goal_id=$2 AND origin='direct'`,
      [scope, goal.goalId]).then(result => result.rows[0]?.n);

  // The worker reads the latest pin and the direct origin.
  const read = await workerBroker.transactions.run(worker, command, sql => readTelegramPlanningManifest(sql, binding));
  assert.equal(read.digest, pinned.digest);
  assert.equal(await workerBroker.transactions.run(worker, command, origins), 1);
  // goal_read: the origin is readable, the pin is not.
  assert.equal(await readerBroker.transactions.run(reader, command, origins), 1);
  await assert.rejects(readerBroker.transactions.run(reader, command, sql => readTelegramPlanningManifest(sql, binding)),
    { message: 'planning_manifest_unpinned' });
  // A purpose outside the worker's profile binds no membership: neither origin nor pin is visible. (`reason` and `verify`
  // are in the 2a profile, tgp1b-producer.md §0; `execution` never is.)
  assert.equal(await workerBroker.transactions.run(worker, { purpose: 'execution', action: 'read' }, origins), 0);

  // The audit path: the same `command` membership writes the Brain `none` record; goal_read cannot.
  const auditBinding = (activityId: string) => Object.freeze({
    temporal: Object.freeze({ workflowId: 'goal-' + 'e'.repeat(64), runId: 'run-tgp1b', activityId, attempt: 1 }),
    path: goal, participantId: 'planner:synthesis', role: 'synthesis' as const, critiqueRequestDigest: null, deliveryAttemptId: 'attempt-tgp1b',
  });
  const signal = new AbortController().signal;
  await new PostgresBrainAudit(workerBroker.transactions, worker).record(auditBinding('planner'), { kind: 'none' }, signal);
  await assert.rejects(new PostgresBrainAudit(readerBroker.transactions, reader).record(auditBinding('reader'), { kind: 'none' }, signal));
  // A membership epoch moved past the context's: the old context reads no origin.
  await provision(admin, sql => sql.query(`UPDATE v2.memberships SET epoch=epoch+1 WHERE scope_id=$1 AND principal_id='origin-reader'`,
    [scope]).then(() => undefined));
  assert.notEqual(await readerBroker.transactions.run(reader, command, origins).catch(() => 'denied'), 1);
  return { pinned: pinned.digest, workerBroker, worker, readerBroker, reader, binding,
    install: (revision: number) => installTelegramPlanningManifest(admin, edit(draft => { draft.revision = revision; }), binding) };
}
