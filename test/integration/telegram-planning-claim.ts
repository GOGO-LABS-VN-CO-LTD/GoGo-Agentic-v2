import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import { GrantSchema } from '../../src/contracts/expansion.ts';
import type { GoalPath } from '../../src/contracts/scope.ts';
import { workflowKey } from '../../src/persistence/commands.ts';
import { scopeKey, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionBroker, ConnectionPool } from '../../src/persistence/postgres.ts';
import { claimTelegramPlanning, TelegramPlanningAttempts } from '../../src/persistence/telegram-planning-claim.ts';
import { ingressRequest } from '../../src/persistence/ingress-policy.ts';
import { PolicyGate } from '../../src/persistence/policy.ts';
import type { PrincipalBroker } from '../../src/persistence/policy.ts';
import type { PlanningClaimsBinding } from '../../src/planning/telegram-planning-manifest.ts';
import { fixtureDeployment, provision } from './pg-fixture.ts';

const sqlState = (error: unknown) => error instanceof Error && 'code' in error ? error.code : undefined;

// TGP-P1b step 2 (#574, tgp1b-grant.md) against real roles: the planning claim and its one `plan.publish` grant.
// The create projection is written here as the workflow store would leave it (this PG case has no Temporal); the
// Temporal production case projects it for real.
export async function telegramPlanningClaimCases({ admin, goal, owner, commission }: {
  admin: ConnectionPool; goal: GoalPath; owner: TenantContext;
  commission: { workerBroker: PrincipalBroker<unknown>; worker: TenantContext;
    readerBroker: { transactions: Pick<ConnectionBroker, 'run'> }; reader: TenantContext; binding: PlanningClaimsBinding;
    install: (revision: number) => Promise<unknown> };
}) {
  const scope = scopeKey(goal.scope);
  const key = workflowKey(fixtureDeployment.environmentId, goal);
  const lineage = randomUUID();
  const token = canonicalDigest({ fixture: 'create-projection', goal: goal.goalId });
  // Project the create (sequence 1) on a fresh lineage, as TemporalStore.commit does.
  await withConnection(admin, async sql => {
    await sql.query(`INSERT INTO v2.workflow_steps (scope_id,goal_id,sequence,lineage,token,fingerprint,phase,wait,approval_requested)
      VALUES ($1,$2,1,$3,$4,$4,'intake',NULL,false)`, [scope, goal.goalId, lineage, token]);
    await sql.query(`UPDATE v2.goal_heads SET workflow_key=$3, workflow_lineage=$4, workflow_sequence=1, workflow_token=$5,
      workflow_phase='intake' WHERE scope_id=$1 AND goal_id=$2`, [scope, goal.goalId, key, lineage, token]);
  });
  const { workerBroker, worker, readerBroker, reader, binding } = commission;
  const input = { path: goal, logicalRunId: `goal-${key}`, createCursor: { sequence: 1, token } };
  const counts = () => withConnection(admin, async sql => z.object({ attempts: z.int(), grants: z.int(), epochs: z.int() }).parse((await sql.query(`SELECT
      (SELECT count(*)::int FROM v2.telegram_planning_attempts WHERE scope_id=$1 AND goal_id=$2) AS attempts,
      (SELECT count(*)::int FROM v2.grants WHERE scope_id=$1 AND grant_id LIKE 'tgp-publish-%') AS grants,
      (SELECT count(*)::int FROM v2.grant_epochs WHERE scope_id=$1 AND grant_id LIKE 'tgp-publish-%') AS epochs`,
  [scope, goal.goalId])).rows[0]));

  // Refusals first: stale cursor, another logical Run, a session without the planning purpose. Nothing is written.
  for (const wrong of [{ ...input, createCursor: { sequence: 1, token: 'f'.repeat(64) } }, { ...input, createCursor: { sequence: 2, token } },
    { ...input, logicalRunId: 'goal-' + 'e'.repeat(64) }]) {
    assert.deepEqual(await claimTelegramPlanning(workerBroker.transactions, worker, wrong, binding), { kind: 'parked', code: 'unclaimable' });
  }
  await assert.rejects(claimTelegramPlanning(readerBroker.transactions, reader, input, binding));
  assert.deepEqual(await counts(), { attempts: 0, grants: 0, epochs: 0 });

  // Two concurrent claims and a duplicate wake: one attempt, one plan ID, one grant and epoch, the same expiry.
  const [first, second] = await Promise.all([claimTelegramPlanning(workerBroker.transactions, worker, input, binding),
    claimTelegramPlanning(workerBroker.transactions, worker, input, binding)]);
  assert.equal(first.kind, 'claimed');
  assert.deepEqual(second, first);
  assert.deepEqual(await claimTelegramPlanning(workerBroker.transactions, worker, input, binding), first);
  assert.deepEqual(await counts(), { attempts: 1, grants: 1, epochs: 1 });
  assert.ok(first.kind === 'claimed');
  const { receipt } = first;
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
  const claimRef = { attemptId: receipt.attemptId, planId: receipt.planId, grantId: receipt.grant.grantId };
  assert.equal(await attempts.verify(claimRef), true);
  await assert.rejects(attempts.verify({ ...claimRef, planId: 'tgp-plan-' + '9'.repeat(64) }), { message: 'planning_unclaimable' });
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

  // No runtime role writes claims or publish grants directly.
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
  for (const [key, write] of fenced) {
    await withConnection(admin, client => transaction(client, async holder => {
      await holder.query('SELECT pg_advisory_xact_lock_shared(hashtextextended($1, 0))', [key]);
      await assert.rejects(write(), (error: unknown) => sqlState(error) === '55P03');
    }));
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
  assert.deepEqual(await counts(), { attempts: 1, grants: 1, epochs: 1 });
  return receipt;
}
