import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import type { TestContext } from 'node:test';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import type { Goal } from '../../src/contracts/domain.ts';
import type { UsageInvocation } from '../../src/contracts/usage.ts';
import { workflowKey } from '../../src/persistence/commands.ts';
import { startPilotPlanner } from '../../src/persistence/effects.ts';
import { genesis } from '../../src/persistence/journal.ts';
import { postgresPool, scopeKey, transaction, withConnection } from '../../src/persistence/postgres.ts';
import { appendUsage } from '../../src/persistence/usage.ts';
import { settlement } from '../../src/reasoning/receipt.ts';
import { reasoningApiReserveMicros, ROUTES } from '../../src/reasoning/routes.ts';
import { pilotPlanPath } from '../../tools/g5-pilot-dispatch.ts';
import { gogo } from '../contracts/fixtures.ts';
import { bootstrap, effectGrantRef, fixtureBroker, fixtureDeployment, startPostgres, storeGrant } from './pg-fixture.ts';
import { seedReasoningScope } from './reasoning-fixture.ts';

export async function g5WindowRedCase(t: TestContext) {
  const postgres = await startPostgres();
  const db = postgresPool(postgres.getConnectionUri(), 2);
  t.after(async () => {
    await db.end();
    await postgres.stop();
  });
  await bootstrap(db);
  await withConnection(db, sql => sql.query('UPDATE v2.recovery_gate SET is_open=true WHERE singleton'));
  const scope = gogo;
  const { ownerContext, workerContext, investigatorManifest, effectPolicy } = await seedReasoningScope(db, scope);
  const broker = fixtureBroker(db, { head: () => Promise.resolve(genesis) }, true);
  const owner = ownerContext.principal.subject;
  const worker = workerContext.principal.subject;
  const window = 'run-a-window';
  const key = [scopeKey(scope), window];
  const route = ROUTES.synthesis;
  const micros = reasoningApiReserveMicros(route);
  const manifest = { ...investigatorManifest, budgetScopeId: window,
    capability: { ...investigatorManifest.capability, purpose: 'reason' } };
  const manifestDigest = canonicalDigest(manifest);
  const grant = effectGrantRef(workerContext, 'effect.preplan_read', manifest.capability.resource, 'reason');
  const now = new Date().toISOString();
  const pilotRun = (runId: string) => {
    const path = pilotPlanPath({ scope }, runId);
    const invocationId = canonicalDigest({ path, kind: 'pilot-planner' });
    const invocation: UsageInvocation = {
      version: 1, invocationId, scope, costCenterId: 'pilot', brainId: null, issueId: '372',
      work: { kind: 'planning', planningWorkId: path.planId, goalId: path.goalId },
      agentRole: 'synthesis', phase: 'plan', traceId: invocationId, correlationId: invocationId,
      requested: { provider: route.provider, model: route.model, family: route.family },
      route: route.ledger, billingAccountId: 'pilot', reservedAt: now,
    };
    return { path, invocation, envelopeDigest: canonicalDigest({ path, manifestDigest }) };
  };
  const runA = pilotRun('run-a');
  const runB = pilotRun('run-b');
  await withConnection(db, client => transaction(client, async sql => {
    await sql.query(`UPDATE v2.tool_manifests SET body=$4,digest=$5
      WHERE (scope_id,manifest_id,manifest_version)=($1,$2,$3)`,
    [key[0], manifest.manifestId, manifest.manifestVersion, manifest, manifestDigest]);
    await storeGrant(sql, { version: 1, kind: 'direct', ...grant, policyVersion: 'policy-1', grantor: owner,
      grantee: worker, granteeScope: scope, capability: manifest.capability, issuedAt: now,
      expiresAt: '2999-01-01T00:00:00Z', delegationAllowed: false }, ownerContext);
    await sql.query(`INSERT INTO v2.reasoning_windows
      (scope_id,window_id,starts_at,ends_at,max_calls,openrouter_cap_micros,lane)
      VALUES ($1,$2,clock_timestamp()-interval '1 minute',clock_timestamp()+interval '10 minutes',2,$3,'g3')`,
    [...key, 2 * micros]);
    // Seed the fresh Goal projection and pinned envelope that precede the effects transaction.
    for (const { path, envelopeDigest } of [runA, runB]) {
      const goalPath = { scope, goalId: path.goalId };
      const { environmentId } = fixtureDeployment;
      const goal: Goal = { version: 1, path: goalPath, environmentId, owner, createdAt: now,
        phase: 'intake', workflowSequence: 1, projectionLag: 0, objective: 'Plan a pilot run' };
      const goalKey = [key[0], path.goalId];
      const eventId = path.goalId + '-create';
      const event = { version: 1, path: goalPath, kind: 'goal_phase', sequence: 1, commandId: eventId, eventId,
        correlationId: eventId, scopeEpoch: workerContext.scopeEpoch, occurredAt: now,
        reference: { evidenceId: eventId, revision: 1, digest: envelopeDigest } };
      await sql.query('INSERT INTO v2.goals VALUES ($1,$2,$3,$4,$5)',
        [...goalKey, owner.principalId, owner.actorId, goal]);
      await sql.query(`INSERT INTO v2.goal_heads (scope_id,goal_id,revision,sequence,scope_epoch,workflow_phase,
        workflow_lineage,workflow_sequence,workflow_token,workflow_key)
        VALUES ($1,$2,1,1,$3,'intake',$4,1,$5,$6)`,
      [...goalKey, workerContext.scopeEpoch, randomUUID(), envelopeDigest, workflowKey(environmentId, goalPath)]);
      await sql.query('INSERT INTO v2.inbox VALUES ($1,$2,$3,$3,$4,$5,$6,$7)',
        [...goalKey, eventId, owner.actorId, owner.principalId, envelopeDigest, event]);
      await sql.query(`INSERT INTO v2.outbox (scope_id,goal_id,sequence,command_id,event_id,body,workflow_control)
        VALUES ($1,$2,1,$3,$3,$4,'{"kind":"create"}')`, [...goalKey, eventId, event]);
      await sql.query('INSERT INTO v2.pilot_planning_envelopes VALUES ($1,$2,$3,$4,1,$5,$6)',
        [...goalKey, worker.actorId, worker.principalId, envelopeDigest, manifestDigest]);
    }
  }));

  const start = (run: typeof runA) => startPilotPlanner({
    ...run, broker, policy: effectPolicy, context: workerContext, window, manifestDigest,
    taskId: 'plan', revision: 1, signal: t.signal,
    check: () => Promise.resolve(true), recheck: () => Promise.resolve(),
  });
  const snapshot = () => withConnection(db, async sql => ({
    counters: (await sql.query(`SELECT calls,reserved_micros FROM v2.reasoning_windows
      WHERE (scope_id,window_id)=($1,$2)`, key)).rows,
    reservations: (await sql.query(`SELECT * FROM v2.g3_reservations
      WHERE (scope_id,window_id)=($1,$2) ORDER BY invocation_id`, key)).rows,
    settlements: (await sql.query(`SELECT u.* FROM v2.usage_ledger u JOIN v2.g3_reservations r USING (scope_id,invocation_id)
      WHERE (r.scope_id,r.window_id)=($1,$2) AND u.kind='settlement' ORDER BY u.invocation_id,u.record_id`, key)).rows,
  }));
  await start(runA);
  await broker.run(workerContext, { purpose: 'reason', action: 'read' },
    sql => appendUsage(sql, settlement(runA.invocation), runA.path));
  const spentA = await snapshot();
  assert.deepEqual(spentA.counters, [{ calls: 1, reserved_micros: micros }]);
  assert.equal(spentA.reservations.length, 1);
  assert.equal(spentA.settlements.length, 1);

  await start(runB).catch((error: unknown) => {
    assert.match(String(error), /pilot_planner_envelope_changed/u);
  });
  assert.deepEqual(await snapshot(), spentA, 'RUN B changed the counters or history of RUN A');
}
