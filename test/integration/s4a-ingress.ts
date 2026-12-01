import { emptyGoalIntake } from '../fixtures/goal-artifacts.ts';
import assert from 'node:assert/strict';
import type { Client } from '@temporalio/client';
import { canonicalDigest, canonicalize, sha256 } from '../../src/contracts/digests.ts';
import type { Grant, GrantRef } from '../../src/contracts/expansion.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import type { PolicyBinding, PolicyRequest } from '../../src/contracts/policy.ts';
import { policyRequestFields } from '../../src/contracts/policy.ts';
import type { Goal } from '../../src/contracts/domain.ts';
import { Commands } from '../../src/persistence/commands.ts';
import type { IngressPolicy } from '../../src/persistence/ingress-policy.ts';
import { PolicyDenied, PolicyGate, PrincipalBroker } from '../../src/persistence/policy.ts';
import { scopeKey, scopeParts, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionBroker, ConnectionPool, DenialAuthority } from '../../src/persistence/postgres.ts';
import { GoalIngress, scopedGoalCli } from '../../src/temporal/ingress.ts';
import { REDRIVE_SIGNAL } from '../../src/temporal/workflows/protocol.ts';
import { gogo, organization, productB } from '../contracts/fixtures.ts';
import { parkedIncident, parkedSnapshot } from '../fixtures/parked-snapshot.ts';
import { fixtureDeployment, provision, storeGrant } from './pg-fixture.ts';

export async function assertRawGrantRefused(broker: ConnectionBroker, context: TenantContext,
  request: PolicyRequest, binding: PolicyBinding, targetDigest = canonicalDigest(request.resource)) {
  const fields = policyRequestFields(request);
  const receipt = { decisionId: sha256(request.correlationId), requestDigest: canonicalDigest(fields),
    requestBytes: canonicalize(1, fields), correlationId: request.correlationId,
    targetBytes: canonicalize(1, request.resource), targetDigest };
  await assert.rejects(broker.run(context, { purpose: request.purpose, action: 'read' }, sql => sql.query(
    'SELECT v2.record_policy_allow($1,$2,$3,$4,$5)', [receipt, request.operation, 'command', binding, request.grant])),
  /policy_allow_grant_invalid/);
}

export async function productBCliCase(db: ConnectionPool, app: ConnectionPool, journal: DenialAuthority, client?: Client) {
  const credential = 's4a-b-owner-credential';
  const subject = { actorId: 's4a-b-owner', principalId: 's4a-b-owner' };
  const principals = new PrincipalBroker(app, journal, fixtureDeployment,
    (externalId: string) => Promise.resolve({ channel: 'cli', externalId, sessionId: 's4a-b-session' }));
  const path = { scope: productB, goalId: 's4a-b-goal' };
  await provision(db, async sql => {
    for (const scope of [organization, { ...organization, workspaceId: productB.workspaceId }, productB]) {
      await sql.query(`INSERT INTO v2.scopes(root_kind,root_id,workspace,product)
        VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`, scopeParts(scope));
    }
    await sql.query(`INSERT INTO v2.memberships(scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
      VALUES ($1,$2,$2,'owner',1,ARRAY['planning','command','execution']::v2.id[],ARRAY['command','goal_read'])`, [scopeKey(productB), subject.principalId]);
    await sql.query(`INSERT INTO v2.identity_bindings(channel,external_digest,actor_id,scope_id,principal_id,epoch,active)
      VALUES ('cli',$1,$2,$3,$2,1,true)`, [sha256(credential), subject.principalId, scopeKey(productB)]);
  });
  const context = await principals.resolve(credential, productB);
  const grants = new Map<string, GrantRef>();
  const addGrant = (action: string, purpose = action === 'control' ? 'execution' : 'planning',
    resourceId = path.goalId, label = action) => provision(db, async sql => {
    const grant: Extract<Grant, { kind: 'direct' }> = {
      version: 1, kind: 'direct', grantId: `s4a-b-grant-${label}`, revision: 1, revokeEpoch: 1,
      grantor: subject, grantee: subject, granteeScope: productB, policyVersion: 's4a-policy-grants',
      issuedAt: '2020-01-01T00:00:00Z', expiresAt: '2300-01-01T00:00:00Z', delegationAllowed: false,
      capability: { version: 1, capabilityId: 's4a-b-goal-capability', action,
        purpose, exportAllowed: false,
        resource: { kind: 'goal', scope: productB, resourceId } },
    };
    await storeGrant(sql, grant, context);
    grants.set(label, { grantId: grant.grantId, revision: grant.revision, revokeEpoch: grant.revokeEpoch });
  });
  await addGrant('create');
  await addGrant('read');
  let redriveGrant = 'read';
  const policy: IngressPolicy = { gate: new PolicyGate(principals), grant: (_context, request) =>
    Promise.resolve(grants.get(request.operation === 'goal.create' ? 'create' : request.operation === 'goal.redrive' ? redriveGrant : 'read')) };
  const commands = new Commands(principals.transactions, policy, emptyGoalIntake);
  const goal: Goal = { version: 1, path, environmentId: fixtureDeployment.environmentId, owner: subject, phase: 'intake',
    workflowSequence: 0, projectionLag: 0, objective: 'Scoped synthetic arrival', createdAt: '2026-01-01T00:00:00Z' };
  const command = { kind: 'create_goal', commandId: 's4a-b-create', eventId: 's4a-b-event', correlationId: 's4a-b-create',
    expectedRevision: 0, path, goal };
  if (client) {
    const ingress = new GoalIngress(principals.transactions, commands, client, fixtureDeployment.environmentId, policy);
    const printed: string[] = [];
    const run = (argv: string[]) => scopedGoalCli(ingress, principals, credential, argv, line => printed.push(line));
    await assert.rejects(run(['status', path.goalId]), /explicit_goal_scope_required/);
    await assert.rejects(run(['--scope', JSON.stringify(gogo), 'status', path.goalId]), /invalid_principal_binding/);
    await run(['--scope', JSON.stringify(productB), 'create', JSON.stringify(command)]);
    assert.match(printed[0] ?? '', /"delivery":"sent"/);
    await run(['--scope', JSON.stringify(productB), 'status', path.goalId]);
    assert.match(printed[1] ?? '', /"commandRevision":1/);
  } else {
    const event = await commands.execute(context, command);
    assert.deepEqual(await commands.execute(context, command), event);
    await assert.rejects(commands.execute(context, { ...command, path: { ...path, scope: gogo },
      goal: { ...goal, path: { ...path, scope: gogo } } }), PolicyDenied);
    const signals: string[] = [];
    const recorder = { connection: { withDeadline: (_deadline: number, work: () => Promise<void>) => work() },
      workflow: { getHandle: () => ({
        query: async () => {
          const committed = await withConnection(db, sql => sql.query(`SELECT target_digest FROM v2.policy_decisions
            WHERE operation='goal.redrive' AND outcome='allow' AND correlation_id=$1`, [parkedIncident.incidentId + '/1']));
          assert.deepEqual(committed.rows, [{ target_digest: canonicalDigest({ kind: 'goal', scope: productB, resourceId: path.goalId }) }]);
          return parkedSnapshot(fixtureDeployment.environmentId, path);
        },
        signal: (name: string) => { signals.push(name); return Promise.resolve(); },
      }) },
    } as unknown as Client;
    const ingress = new GoalIngress(principals.transactions, commands, recorder, fixtureDeployment.environmentId, policy);
    const denial = await ingress.redrive(context, path, parkedIncident).then(() => assert.fail('unexpected redrive'), (error: unknown) => error);
    assert.ok(denial instanceof PolicyDenied);
    assert.deepEqual(signals, []);
    assert.deepEqual((await withConnection(db, sql => sql.query('SELECT operation,outcome,code FROM v2.policy_decisions WHERE decision_id=$1',
      [denial.decisionId]))).rows, [{ operation: 'goal.redrive', outcome: 'deny', code: 'grant_invalid_or_expired' }]);
    await addGrant('control');
    await addGrant('read', 'execution', path.goalId, 'wrong-action');
    await addGrant('control', 'planning', path.goalId, 'wrong-purpose');
    await addGrant('control', 'execution', 'another-goal', 'wrong-target');
    for (const label of ['wrong-action', 'wrong-purpose', 'wrong-target', 'mismatched-digest']) {
      const grant = grants.get(label === 'mismatched-digest' ? 'control' : label)!;
      const resource = { kind: 'goal', scope: productB, resourceId: path.goalId } as const;
      const request = { version: 1, operation: 'goal.redrive', resource, purpose: 'execution', correlationId: label, grant } as const;
      await assertRawGrantRefused(principals.transactions, context, request, { kind: 'read' },
        label === 'mismatched-digest' ? sha256(label) : canonicalDigest(resource));
    }
    redriveGrant = 'control';
    await ingress.redrive(context, path, parkedIncident);
    assert.deepEqual(signals, [REDRIVE_SIGNAL]);
  }
  await withConnection(db, async sql => {
    const goals = await sql.query('SELECT scope_id FROM v2.goals WHERE goal_id=$1', [path.goalId]);
    assert.deepEqual(goals.rows, [{ scope_id: scopeKey(productB) }]);
    const decisions = await sql.query(`SELECT scope_id,operation,command_id FROM v2.policy_decisions
      WHERE principal_id=$1 AND outcome='allow' ORDER BY operation`, [subject.principalId]);
    assert.deepEqual(decisions.rows, [
      { scope_id: scopeKey(productB), operation: 'goal.create', command_id: command.commandId },
      { scope_id: scopeKey(productB), operation: client ? 'goal.read' : 'goal.redrive', command_id: null },
    ]);
  });
}
