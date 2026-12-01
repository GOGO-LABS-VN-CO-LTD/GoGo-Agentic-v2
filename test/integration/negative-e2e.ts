import assert from 'node:assert/strict';
import type { TestContext } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { Client } from '@temporalio/client';
import { defaultPayloadConverter, WorkflowNotFoundError } from '@temporalio/common';
import { NativeConnection } from '@temporalio/worker';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import type { Grant } from '../../src/contracts/expansion.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import type { GoalPath } from '../../src/contracts/scope.ts';
import { Commands, workflowKey } from '../../src/persistence/commands.ts';
import { goalResource } from '../../src/persistence/ingress-policy.ts';
import { genesis } from '../../src/persistence/journal.ts';
import { PolicyDenied, PolicyGate, PrincipalBroker } from '../../src/persistence/policy.ts';
import { scopeKey, scopeParts, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { readTrace } from '../../src/persistence/trace-readback.ts';
import { GoalIngress } from '../../src/temporal/ingress.ts';
import { GoalOrder } from '../../src/temporal/store.ts';
import { opaqueWorkflowId } from '../../src/temporal/wire.ts';
import { createGoalWorker } from '../../src/temporal/worker.ts';
import { gogo, organization, workspace } from '../contracts/fixtures.ts';
import { emptyGoalIntake } from '../fixtures/goal-artifacts.ts';
import { fixtureDeployment, provision, storeGrant } from './pg-fixture.ts';
import { fields, goalFor, namespace } from './temporal-fixture.ts';
import type { TemporalTopology } from './temporal-topology.ts';

export async function negativeE2eCases(t: TestContext, { admin, first }: TemporalTopology,
  pool: ConnectionPool, workerContext: TenantContext) {
  const { environmentId } = fixtureDeployment;
  const path = { scope: gogo, goalId: 'negative-e2e' };
  const organizationId = 'negative-e2e-other-tenant';
  const target = { ...path, scope: { ...gogo, organizationId } };
  const credential = 'negative-e2e-owner-credential';
  const subject = { principalId: 'negative-e2e-owner', actorId: 'negative-e2e-owner' };
  const sessionId = 'negative-e2e-session';
  const principals = new PrincipalBroker(pool, { head: () => Promise.resolve(genesis) }, fixtureDeployment,
    (externalId: string) => Promise.resolve({ channel: 'cli', sessionId, externalId }));
  await provision(admin, async sql => {
    for (const scope of [{ ...organization, organizationId }, { ...workspace, organizationId }, target.scope]) {
      await sql.query('INSERT INTO v2.scopes(root_kind,root_id,workspace,product) VALUES ($1,$2,$3,$4)', scopeParts(scope));
    }
    await sql.query(`INSERT INTO v2.memberships(scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
      VALUES ($1,$2,$2,'owner',1,ARRAY['planning','command']::v2.id[],ARRAY['command','goal_read'])`,
    [scopeKey(gogo), subject.principalId]);
    await sql.query(`INSERT INTO v2.identity_bindings(channel,external_digest,actor_id,scope_id,principal_id,epoch,active)
      VALUES ('cli',$1,$2,$3,$2,1,true)`, [sha256(credential), subject.principalId, scopeKey(gogo)]);
  });
  const owner = await principals.resolve(credential, gogo);
  const grants = new Map<string, { grantId: string; revision: number; revokeEpoch: number }>();
  await provision(admin, async sql => {
    for (const action of ['create', 'read']) {
      const ref = { grantId: `negative-e2e-${action}`, revision: 1, revokeEpoch: 0 };
      const grant: Extract<Grant, { kind: 'direct' }> = {
        ...ref, version: 1, kind: 'direct', policyVersion: 'negative-e2e', grantor: subject, grantee: subject, granteeScope: gogo,
        capability: { version: 1, capabilityId: ref.grantId, action, purpose: 'planning', resource: goalResource(path), exportAllowed: false },
        issuedAt: '2020-01-01T00:00:00Z', expiresAt: '2300-01-01T00:00:00Z', delegationAllowed: false,
      };
      await storeGrant(sql, grant, owner);
      grants.set(`goal.${action}`, ref);
    }
  });
  const broker = principals.transactions;
  const policy = { gate: new PolicyGate(principals), grant: (_context: TenantContext, request: { operation: string }) =>
    Promise.resolve(grants.get(request.operation)) };
  const commands = new Commands(broker, policy, emptyGoalIntake);
  const client = new Client({ connection: first.connection, namespace });
  const ingress = new GoalIngress(broker, commands, client, environmentId, policy);
  const command = { ...fields(path, 'create', 0), correlationId: 'negative-e2e-create', kind: 'create_goal',
    goal: { ...goalFor(path), owner: subject, environmentId, objective: 'Verify the GoGo Goal ingress and workflow projection' } };
  const handle = (target: GoalPath) => client.workflow.getHandle(opaqueWorkflowId(workflowKey(environmentId, target)));
  const bounded = <T>(read: () => Promise<T>) => first.connection.withDeadline(Date.now() + 5_000, read);

  // This checkout has no production Activity-to-execution handoff. These cases pin the reachable
  // ingress and projection checkpoints while CLI admission and workspace evidence remain pending.
  await t.test('Negative E2E control — GoGo ingress, trace and Activity projection', async st => {
    const connection = await NativeConnection.connect({ address: first.address });
    try {
      const identity = 'negative-e2e-worker';
      const order = new GoalOrder(broker, workerContext, gogo, commands);
      const worker = await createGoalWorker({ connection, namespace, environmentId, scope: gogo, buildId: identity,
        identity, order, notifyWorkflow: () => Promise.resolve() });
      await worker.runUntil(async () => {
        const { event, delivery } = await ingress.submit(owner, command);
        assert.equal(delivery, 'sent');
        const run = handle(path);
        try {
          assert.deepEqual(await readTrace(policy, owner, environmentId, path, command.correlationId), { events: [{
            sequence: event.sequence, commandId: command.commandId, kind: event.kind, eventId: command.eventId,
            referenceId: path.goalId,
          }] });
          const signal = AbortSignal.any([st.signal, AbortSignal.timeout(30_000)]);
          for (;;) {
            const events = (await bounded(() => run.fetchHistory())).events ?? [];
            const scheduled = events.find(entry => entry.activityTaskScheduledEventAttributes?.activityType?.name === 'commit');
            const started = scheduled?.eventId && events.find(entry => {
              const start = entry.activityTaskStartedEventAttributes;
              return start?.identity === identity && start.scheduledEventId?.toString() === scheduled.eventId?.toString();
            });
            const completion = started?.eventId && events.find(entry => {
              const done = entry.activityTaskCompletedEventAttributes;
              return done?.startedEventId?.toString() === started.eventId?.toString();
            })?.activityTaskCompletedEventAttributes;
            const payload = completion?.result?.payloads?.[0];
            if (payload) {
              assert.partialDeepStrictEqual(defaultPayloadConverter.fromPayload(payload), { kind: 'ok', cursor: { sequence: event.sequence } });
              break;
            }
            await delay(100, undefined, { signal });
          }
        } finally {
          await bounded(() => run.terminate());
        }
      });
    } finally {
      await connection.close();
    }
  });

  await t.test('Negative E2E tenant replay — cross-scope denial at ingress', async () => {
    const denial: unknown = await ingress.submit(owner, { ...command, path: target, goal: { ...command.goal, path: target } })
      .then(() => assert.fail('cross-scope command reached workflow delivery'), (error: unknown) => error);
    assert.ok(denial instanceof PolicyDenied);
    const { rows } = await withConnection(admin, sql => sql.query(`SELECT scope_id, principal_id, session_id, correlation_id,
      operation, outcome, code, target_digest FROM v2.policy_decisions WHERE decision_id=$1`, [denial.decisionId]));
    assert.deepEqual(rows, [{ scope_id: scopeKey(gogo), principal_id: subject.principalId, session_id: sessionId,
      correlation_id: command.correlationId, operation: 'goal.create', outcome: 'deny', code: 'cross_scope_resource',
      target_digest: canonicalDigest(goalResource(target)) }]);
    await assert.rejects(bounded(() => handle(target).describe()), WorkflowNotFoundError);
  });
}
