import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import { GrantSchema } from '../../src/contracts/expansion.ts';
import type { Grant } from '../../src/contracts/expansion.ts';
import type { GoalPath } from '../../src/contracts/scope.ts';
import { workflowKey } from '../../src/persistence/commands.ts';
import { scopeKey, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionBroker, ConnectionPool } from '../../src/persistence/postgres.ts';
import { claimTelegramPlanning, TelegramPlanningAttempts } from '../../src/persistence/telegram-planning-claim.ts';
import type { PlanningClaimReceipt, PlanningClaimRef, PlanningGrantBinding } from '../../src/persistence/telegram-planning-claim.ts';
import { ingressRequest } from '../../src/persistence/ingress-policy.ts';
import { PolicyGate } from '../../src/persistence/policy.ts';
import type { PrincipalBroker } from '../../src/persistence/policy.ts';
import type { PlanningClaimsBinding, TelegramPlanningClaims } from '../../src/planning/telegram-planning-manifest.ts';
import { fixtureDeployment, provision } from './pg-fixture.ts';

const sqlState = (error: unknown) => error instanceof Error && 'code' in error ? error.code : undefined;

// TGP-P1b step 2 (#574, tgp1b-grant.md) against real roles: the planning claim and its one `plan.publish` grant.
// The create projection is written here as the workflow store would leave it (this PG case has no Temporal); the
// Temporal production case projects it for real.
export async function telegramPlanningClaimCases({ admin, goal, other, owner, commission, liveCases }: {
  admin: ConnectionPool; goal: GoalPath; other: GoalPath; owner: TenantContext;
  // Storage commit 1 and the budget cases: they need both live attempts, so they run once the second Goal is claimed and
  // before its grants expire or are revoked. The function they return runs after the revocation below.
  liveCases?: (receipt: PlanningClaimReceipt, claimRef: PlanningClaimRef, claims: TelegramPlanningClaims,
    other: { receipt: PlanningClaimReceipt; claimRef: PlanningClaimRef }) => Promise<(() => Promise<void>) | void>;
  commission: { workerBroker: PrincipalBroker<unknown>; worker: TenantContext;
    readerBroker: { transactions: Pick<ConnectionBroker, 'run'> }; reader: TenantContext; binding: PlanningClaimsBinding;
    install: (revision: number) => Promise<unknown> };
}) {
  const scope = scopeKey(goal.scope);
  // Project the create (sequence 1) on a fresh lineage, as TemporalStore.commit does.
  const project = async (path: GoalPath) => {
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
  };
  const input = await project(goal);
  const token = input.createCursor.token;
  const { workerBroker, worker, readerBroker, reader, binding } = commission;
  // Per Goal: attempts; publish grants/epochs; provider grants/epochs; binding rows.
  const counts = (path: GoalPath = goal) => withConnection(admin, async sql => z.object({ attempts: z.int(), grants: z.int(), epochs: z.int(),
    provider: z.int(), providerEpochs: z.int(), bindings: z.int() }).parse((await sql.query(`SELECT
      (SELECT count(*)::int FROM v2.telegram_planning_attempts WHERE scope_id=$1 AND goal_id=$2) AS attempts,
      (SELECT count(*)::int FROM v2.grants g JOIN v2.telegram_planning_attempts a ON (a.scope_id, a.grant_id) = (g.scope_id, g.grant_id)
        WHERE a.goal_id=$2) AS grants,
      (SELECT count(*)::int FROM v2.grant_epochs e JOIN v2.telegram_planning_attempts a ON (a.scope_id, a.grant_id) = (e.scope_id, e.grant_id)
        WHERE a.goal_id=$2) AS epochs,
      (SELECT count(*)::int FROM v2.grants g JOIN v2.telegram_planning_attempt_grants b USING (scope_id, grant_id)
        JOIN v2.telegram_planning_attempts a USING (scope_id, attempt_id) WHERE a.goal_id=$2 AND g.grant_id LIKE 'tgp-grant-%') AS provider,
      (SELECT count(*)::int FROM v2.grant_epochs e JOIN v2.telegram_planning_attempt_grants b USING (scope_id, grant_id)
        JOIN v2.telegram_planning_attempts a USING (scope_id, attempt_id) WHERE a.goal_id=$2 AND e.grant_id LIKE 'tgp-grant-%') AS "providerEpochs",
      (SELECT count(*)::int FROM v2.telegram_planning_attempt_grants b JOIN v2.telegram_planning_attempts a USING (scope_id, attempt_id)
        WHERE a.goal_id=$2) AS bindings`,
  [scope, path.goalId])).rows[0]));
  const nothing = { attempts: 0, grants: 0, epochs: 0, provider: 0, providerEpochs: 0, bindings: 0 };
  const minted = { attempts: 1, grants: 1, epochs: 1, provider: 6, providerEpochs: 6, bindings: 7 };

  // Refusals first: stale cursor, another logical Run, a session without the planning purpose. Nothing is written.
  for (const wrong of [{ ...input, createCursor: { sequence: 1, token: 'f'.repeat(64) } }, { ...input, createCursor: { sequence: 2, token } },
    { ...input, logicalRunId: 'goal-' + 'e'.repeat(64) }]) {
    assert.deepEqual(await claimTelegramPlanning(workerBroker.transactions, worker, wrong, binding), { kind: 'parked', code: 'unclaimable' });
  }
  await assert.rejects(claimTelegramPlanning(readerBroker.transactions, reader, input, binding));
  assert.deepEqual(await counts(), nothing);

  // Rollback between two grants: the last business grant insert fails, so the attempt, every binding row and every grant
  // and epoch written before it roll back with it.
  await withConnection(admin, async sql => {
    await sql.query(`CREATE FUNCTION public.tgp_fail_last_grant() RETURNS trigger LANGUAGE plpgsql AS $f$
      BEGIN IF NEW.grant_id LIKE 'tgp-grant-%' AND NEW.purpose = 'reasoning-launch' AND NOT NEW.export_allowed THEN
        RAISE EXCEPTION 'tgp_injected_failure'; END IF; RETURN NEW; END $f$`);
    await sql.query('CREATE TRIGGER tgp_fail_last_grant BEFORE INSERT ON v2.grants FOR EACH ROW EXECUTE FUNCTION public.tgp_fail_last_grant()');
  });
  try {
    await assert.rejects(claimTelegramPlanning(workerBroker.transactions, worker, input, binding), /tgp_injected_failure/u);
  } finally {
    await withConnection(admin, sql => sql.query('DROP TRIGGER tgp_fail_last_grant ON v2.grants; DROP FUNCTION public.tgp_fail_last_grant()'));
  }
  assert.deepEqual(await counts(), nothing);

  // Two concurrent claims and a duplicate wake: one attempt, one plan ID, one grant and epoch, the same expiry.
  const [first, second] = await Promise.all([claimTelegramPlanning(workerBroker.transactions, worker, input, binding),
    claimTelegramPlanning(workerBroker.transactions, worker, input, binding)]);
  assert.equal(first.kind, 'claimed');
  assert.deepEqual(second, first);
  assert.deepEqual(await claimTelegramPlanning(workerBroker.transactions, worker, input, binding), first);
  assert.deepEqual(await counts(), minted);
  assert.ok(first.kind === 'claimed');
  const { receipt } = first;
  // tgp1b-producer.md §2a table: exactly seven roots, each with its own resource, action, purpose, export flag and
  // capability ID; Owner -> worker, no parent, no delegation, under the signed provider policy version.
  const claims = first.manifest.claims;
  const launchers = claims.providerGrantPolicy.launchers;
  const brain = claims.providerGrantPolicy.brainId;
  const minted7 = await withConnection(admin, async sql => (await sql.query(`SELECT b.binding, g.grant_id, g.resource_kind, g.resource_id,
      g.action, g.purpose, g.export_allowed, g.delegation_allowed, g.parent_id, g.capability_id, g.policy_version, g.grantor_actor,
      g.grantee_actor, extract(epoch FROM g.expires_at - g.issued_at)::int AS ttl
    FROM v2.telegram_planning_attempt_grants b JOIN v2.grants g USING (scope_id, grant_id, revision, revoke_epoch)
    WHERE b.scope_id=$1 AND b.attempt_id=$2 ORDER BY b.binding COLLATE "C"`, [scope, receipt.attemptId])).rows);
  const row = (binding: string, kind: string, resource: string, action: string, purpose: string, exportAllowed: boolean, capability: string | null,
    policy: string) => ({ binding, kind, resource, action, purpose, exportAllowed, capability, policy });
  const synth = launchers.synthesis.manifestId;
  const challengerTool = launchers.challenger.manifestId;
  const provider = claims.providerGrantPolicy.policyVersion;
  assert.deepEqual(minted7.map(entry => row(String(entry.binding), String(entry.resource_kind), String(entry.resource_id), String(entry.action),
    String(entry.purpose), Boolean(entry.export_allowed), entry.capability_id === entry.grant_id ? null : String(entry.capability_id),
    String(entry.policy_version))), [
    row('business_challenger', 'tool', challengerTool, 'read', 'reasoning-launch', false, challengerTool, provider),
    row('business_synthesis', 'tool', synth, 'read', 'reasoning-launch', true, synth, provider),
    row('caller_evidence_export', 'brain', brain, 'export', 'verify', true, null, provider),
    row('caller_evidence_read', 'brain', brain, 'read', 'reason', false, null, provider),
    row('caller_preplan_challenger', 'tool', challengerTool, 'read', 'reason', true, null, provider),
    row('caller_preplan_synthesis', 'tool', synth, 'read', 'reason', true, null, provider),
    row('publish', 'plan', receipt.planId, 'publish', 'planning', false, null, claims.publishGrantPolicy.policyVersion),
  ]);
  assert.ok(minted7.every(entry => entry.parent_id === null && entry.delegation_allowed === false
    && entry.grantor_actor === owner.principal.subject.actorId && entry.grantee_actor === 'planning-worker' && entry.ttl === 1800));
  assert.deepEqual(receipt.grants.map(pin => pin.grantId), minted7.map(entry => entry.grant_id));
  assert.equal(receipt.grantSetDigest, canonicalDigest(receipt.grants));
  // The grant: Owner -> worker, exact plan resource, purpose planning, TTL within the signed policy and window.
  const grant = await withConnection(admin, async sql => (await sql.query(`SELECT grantor_actor, grantor_principal, grantee_actor,
      grantee_principal, resource_kind, resource_id, action, purpose, delegation_allowed, export_allowed, parent_id,
      extract(epoch FROM expires_at - issued_at)::int AS ttl FROM v2.grants WHERE scope_id=$1 AND grant_id=$2`,
  [scope, receipt.grant.grantId])).rows[0]);
  assert.deepEqual(grant, { grantor_actor: owner.principal.subject.actorId, grantor_principal: owner.principal.subject.principalId,
    grantee_actor: 'planning-worker', grantee_principal: 'planning-worker', resource_kind: 'plan', resource_id: receipt.planId,
    action: 'publish', purpose: 'planning', delegation_allowed: false, export_allowed: false, parent_id: null, ttl: 1800 });
  // The worker's live caller grant for plan.publish on exactly that plan, under purpose planning.
  const live = await workerBroker.transactions.run(worker, { purpose: 'planning', action: 'read' }, async sql => (await sql.query(
    `SELECT body FROM v2.policy_caller_grants($1,$2,1,0,'plan',$3,'plan.publish')`, [scope, receipt.grant.grantId, receipt.planId])).rows);
  assert.equal(live.length, 1);
  // TypeScript accepts the minted body: a direct root grant on exactly that plan, never exportable or delegable.
  const body = GrantSchema.parse(live[0]?.body);
  assert.ok(body.kind === 'direct' && body.capability.resource.resourceId === receipt.planId && body.capability.purpose === 'planning'
    && body.capability.action === 'publish' && !body.capability.exportAllowed && !body.delegationAllowed);

  // The worker's attempt port: live verification, the plan.publish grant reference, and PolicyGate accepting it.
  const attempts = new TelegramPlanningAttempts(workerBroker.transactions, worker, () => binding);
  const claimRef = { attemptId: receipt.attemptId, planId: receipt.planId, grantId: receipt.grant.grantId, grantSetDigest: receipt.grantSetDigest };
  assert.equal(await attempts.verify(claimRef), true);
  await assert.rejects(attempts.verify({ ...claimRef, planId: 'tgp-plan-' + '9'.repeat(64) }), { message: 'planning_unclaimable' });
  await assert.rejects(attempts.verify({ ...claimRef, grantSetDigest: 'e'.repeat(64) }), { message: 'planning_grant_set_mismatch' });

  // Caller and business proofs through SQL under the runtime role, each by (attempt, binding).
  const grantOf = async (attemptId: string, name: PlanningGrantBinding) => {
    const found = await attempts.grantOf({ attemptId }, name);
    assert.ok(found, name);
    return found;
  };
  const callerRows = (purpose: 'reason' | 'verify', action: 'read' | 'export', grant: Grant, operation: string) =>
    workerBroker.transactions.run(worker, { purpose, action }, async sql => (await sql.query(
      'SELECT body FROM v2.policy_caller_grants($1,$2,$3,$4,$5,$6,$7)', [scope, grant.grantId, grant.revision, grant.revokeEpoch,
        grant.capability.resource.kind, grant.capability.resource.resourceId, operation])).rows.length);
  const callerSynthesis = await grantOf(receipt.attemptId, 'caller_preplan_synthesis');
  const callerChallenger = await grantOf(receipt.attemptId, 'caller_preplan_challenger');
  const businessSynthesis = await grantOf(receipt.attemptId, 'business_synthesis');
  const businessChallenger = await grantOf(receipt.attemptId, 'business_challenger');
  assert.equal(await callerRows('reason', 'read', callerSynthesis, 'effect.preplan_read'), 1);
  assert.equal(await callerRows('reason', 'read', callerChallenger, 'effect.preplan_read'), 1);
  assert.equal(await callerRows('reason', 'read', await grantOf(receipt.attemptId, 'caller_evidence_read'), 'evidence.read'), 1);
  assert.equal(await callerRows('verify', 'export', await grantOf(receipt.attemptId, 'caller_evidence_export'), 'evidence.export'), 1);
  // Swap caller/business: a business grant is no caller grant (purpose reasoning-launch, not reason) ...
  assert.equal(await callerRows('reason', 'read', businessSynthesis, 'effect.preplan_read'), 0);
  // ... and a caller grant is no business grant: the business proof (0026 control_grant) matches only the launcher's
  // registered capability under purpose reasoning-launch.
  const control = (grant: Grant, capability: Grant['capability']) => workerBroker.transactions.run(worker, { purpose: 'reason', action: 'read' },
    async sql => (await sql.query('SELECT v2.control_grant($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,NULL,NULL,NULL) AS ok', [scope,
      grant.grantId, grant.revision, grant.revokeEpoch, grant.grantee.actorId, grant.grantee.principalId, capability.resource.kind,
      capability.resource.resourceId, capability.action, capability.purpose, capability.capabilityId, grant.policyVersion])).rows[0]?.ok);
  assert.equal(await control(businessSynthesis, businessSynthesis.capability), true);
  assert.equal(await control(businessChallenger, businessChallenger.capability), true);
  assert.equal(await control(callerSynthesis, businessSynthesis.capability), false);
  assert.ok(businessSynthesis.capability.exportAllowed && !businessChallenger.capability.exportAllowed);
  assert.equal(await attempts.grantOf({ attemptId: 'tgp-attempt-' + '9'.repeat(64) }, 'business_synthesis'), undefined);
  const planResource = { scope: goal.scope, kind: 'plan' as const, resourceId: receipt.planId };
  const publish = await ingressRequest({ grant: attempts.grant }, worker, 'plan.publish', planResource, 'planning');
  assert.deepEqual(publish.grant, receipt.grant);
  assert.equal(await attempts.grant(worker, { ...publish, resource: { ...planResource, resourceId: 'tgp-plan-' + '9'.repeat(64) } }), undefined);
  assert.equal(await attempts.grant(worker, { ...publish, operation: 'goal.read' }), undefined);
  // PolicyGate accepts the minted grant (caller-grant lookup + decision). Checked without recording: an allow for
  // plan.publish is recorded only with the publish command's own `command` binding (0075 record_policy_allow), which
  // the publish path supplies; a `read` binding is refused there by design (Linux run 51790708464).
  await workerBroker.transactions.run(worker, { purpose: 'planning', action: 'read' },
    sql => new PolicyGate(workerBroker as never).checkIn(sql, worker, publish, { kind: 'explain' }));
  // The same check for another plan's resource refuses.
  await assert.rejects(workerBroker.transactions.run(worker, { purpose: 'planning', action: 'read' },
    sql => new PolicyGate(workerBroker as never).checkIn(sql, worker,
      { ...publish, resource: { ...planResource, resourceId: 'tgp-plan-' + '9'.repeat(64) } }, { kind: 'explain' })));

  // A second Goal of the same Product, same worker, Brain and launchers: its own attempt and seven distinct grants.
  // Lookups by (attempt, binding) never cross; one attempt's receipt with the other's set digest is refused.
  const otherInput = await project(other);
  const second2 = await claimTelegramPlanning(workerBroker.transactions, worker, otherInput, binding);
  assert.ok(second2.kind === 'claimed');
  assert.deepEqual(await counts(other), minted);
  const otherReceipt = second2.receipt;
  assert.notEqual(otherReceipt.attemptId, receipt.attemptId);
  assert.equal(new Set([...receipt.grants, ...otherReceipt.grants].map(pin => pin.grantId)).size, 14);
  assert.notEqual((await grantOf(otherReceipt.attemptId, 'caller_preplan_synthesis')).grantId, callerSynthesis.grantId);
  const otherRef = { attemptId: otherReceipt.attemptId, planId: otherReceipt.planId, grantId: otherReceipt.grant.grantId,
    grantSetDigest: otherReceipt.grantSetDigest };
  assert.equal(await attempts.verify(otherRef), true);
  await assert.rejects(attempts.verify({ ...claimRef, grantSetDigest: otherReceipt.grantSetDigest }), { message: 'planning_grant_set_mismatch' });
  await assert.rejects(attempts.verify({ ...otherRef, grantId: receipt.grant.grantId }), { message: 'planning_unclaimable' });
  const revokedCases = liveCases ? await liveCases(receipt, claimRef, claims, { receipt: otherReceipt, claimRef: otherRef }) : undefined;

  // Expiry and revocation of one provider grant park the attempt (live and replay), on the second Goal. The expiry is
  // written by the superuser on both stored tuples (nobody else may), then restored.
  const otherExport = await grantOf(otherReceipt.attemptId, 'caller_evidence_export');
  const setExpiry = (expression: string) => withConnection(admin, client => transaction(client, async sql => {
    await sql.query('SET LOCAL session_replication_role = replica');
    for (const table of ['grants', 'telegram_planning_attempt_grants']) {
      await sql.query(`UPDATE v2.${table} SET expires_at = ${expression} WHERE scope_id = $1 AND grant_id = $2`, [scope, otherExport.grantId]);
    }
  }));
  await setExpiry("issued_at + interval '1 millisecond'");
  await assert.rejects(attempts.verify(otherRef), { message: 'planning_grant_expired' });
  assert.deepEqual(await claimTelegramPlanning(workerBroker.transactions, worker, otherInput, binding), { kind: 'parked', code: 'grant_expired' });
  await setExpiry(`'${otherExport.expiresAt}'::timestamptz`);
  assert.equal(await attempts.verify(otherRef), true);
  // Revocation versus a planning holder, two connections: while the worker's planning transaction holds the gate shared,
  // the epoch bump (a policy change, 0026 lock_policy_change) waits; after it commits, the attempt parks.
  const bump = () => provision(admin, async sql => {
    await sql.query("SET LOCAL lock_timeout = '300ms'");
    await sql.query('UPDATE v2.grant_epochs SET revoke_epoch = revoke_epoch + 1 WHERE scope_id = $1 AND grant_id = $2', [scope, otherExport.grantId]);
  });
  await workerBroker.transactions.run(worker, { purpose: 'planning', action: 'read', recoveryShared: true }, async () => {
    await assert.rejects(bump(), (error: unknown) => sqlState(error) === '55P03');
  });
  assert.equal(await attempts.verify(otherRef), true);
  await bump();
  await assert.rejects(attempts.verify(otherRef), { message: 'planning_grant_revoked' });
  assert.deepEqual(await claimTelegramPlanning(workerBroker.transactions, worker, otherInput, binding), { kind: 'parked', code: 'grant_revoked' });
  assert.deepEqual(await counts(other), minted);
  if (revokedCases) await revokedCases();
  // The first attempt is untouched by the second's revocation.
  assert.equal(await attempts.verify(claimRef), true);

  // No runtime role writes claims, binding rows or provider grants directly.
  for (const statement of [`INSERT INTO v2.telegram_planning_attempt_grants (attempt_id) VALUES ('tgp-attempt-${'0'.repeat(64)}')`,
    'DELETE FROM v2.telegram_planning_attempt_grants', `UPDATE v2.telegram_planning_attempt_grants SET expires_at = expires_at + interval '1 hour'`,
    `INSERT INTO v2.grants (grant_id) VALUES ('tgp-grant-${'0'.repeat(64)}')`]) {
    await assert.rejects(workerBroker.transactions.run(worker, { purpose: 'planning', action: 'read' }, sql => sql.query(statement)),
      (error: unknown) => sqlState(error) === '42501');
  }
  await assert.rejects(provision(admin, sql => sql.query('DELETE FROM v2.telegram_planning_attempt_grants').then(() => undefined)),
    (error: unknown) => sqlState(error) === '42501');
  for (const statement of [`INSERT INTO v2.telegram_planning_attempts (attempt_id) VALUES ('tgp-attempt-${'0'.repeat(64)}')`,
    'DELETE FROM v2.telegram_planning_attempts', `UPDATE v2.telegram_planning_attempts SET expires_at = expires_at + interval '1 hour'`]) {
    await assert.rejects(workerBroker.transactions.run(worker, { purpose: 'planning', action: 'read' }, sql => sql.query(statement)),
      (error: unknown) => sqlState(error) === '42501');
  }
  await assert.rejects(provision(admin, sql => sql.query('DELETE FROM v2.telegram_planning_attempts').then(() => undefined)),
    (error: unknown) => sqlState(error) === '42501');

  // Write-side fence: while a planning transaction holds its shared keys, a route write, a Topic binding deactivation
  // (0099 fences only activations) and an Owner pin write wait. The pin is written by the superuser: no runtime role may
  // rewrite a filled pin, and the trigger fires for every role.
  const env = fixtureDeployment.environmentId;
  const asProvision = (write: string) => provision(admin, async sql => {
    await sql.query("SET LOCAL lock_timeout = '300ms'");
    assert.ok(((await sql.query(write)).rowCount ?? 0) > 0, write);
  });
  const fenced = [
    [`telegram-planning-manifest:${env}:${binding.route.routeId}`,
      () => asProvision(`UPDATE v2.telegram_intake_routes SET active = active WHERE route_id = '${binding.route.routeId}'`)],
    [`telegram-intake-binding:${binding.route.botId}`, () => asProvision(`UPDATE v2.telegram_bindings SET active = false
      WHERE environment_id = '${env}' AND bot_id = '${binding.route.botId}' AND active`)],
    [`telegram-planning-pin:${env}`, () => withConnection(admin, client => transaction(client, async sql => {
      await sql.query("SET LOCAL lock_timeout = '300ms'");
      assert.ok(((await sql.query('UPDATE v2.g5_owner_key_pin SET spki_digest = spki_digest')).rowCount ?? 0) > 0);
    }))],
  ] as const;
  // The holder is a worker planning transaction on the app pool: the admin pool has one connection, and every write
  // below takes it (a holder on the admin pool would wait on itself until the idle-in-transaction timeout, PG-A 51823464692).
  for (const [key, write] of fenced) {
    await workerBroker.transactions.run(worker, { purpose: 'planning', action: 'read' }, async holder => {
      await holder.query('SELECT pg_advisory_xact_lock_shared(hashtextextended($1, 0))', [key]);
      await assert.rejects(write(), (error: unknown) => sqlState(error) === '55P03');
    });
  }
  // Without a holder the same route and pin writes go through (and change nothing).
  await fenced[0][1]();
  await fenced[2][1]();
  // DELETE is fenced too, and unreachable: no runtime role holds DELETE on a route, a Topic binding or the pin.
  for (const table of ['telegram_intake_routes', 'telegram_bindings', 'g5_owner_key_pin']) {
    await assert.rejects(provision(admin, sql => sql.query(`DELETE FROM v2.${table}`).then(() => undefined)),
      (error: unknown) => sqlState(error) === '42501');
  }

  // A new manifest revision wins over the receipt: the replay parks and mints nothing.
  await commission.install(3);
  assert.deepEqual(await claimTelegramPlanning(workerBroker.transactions, worker, input, binding), { kind: 'parked', code: 'manifest_changed' });
  assert.deepEqual(await counts(), minted);
  return receipt;
}
