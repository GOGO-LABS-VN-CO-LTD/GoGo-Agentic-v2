import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import type { TestContext } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import { EventSchema } from '../../src/contracts/domain.ts';
import type { Goal } from '../../src/contracts/domain.ts';
import { LifecycleRecordSchema } from '../../src/contracts/lifecycle.ts';
import type { GoalWait } from '../../src/contracts/lifecycle.ts';
import { Commands, goalKey, workflowKey } from '../../src/persistence/commands.ts';
import type { Command, CommandAuthority } from '../../src/persistence/commands.ts';
import { goalResource } from '../../src/persistence/ingress-policy.ts';
import { PolicyGate, PrincipalBroker } from '../../src/persistence/policy.ts';
import { scopeParts, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, DenialAuthority } from '../../src/persistence/postgres.ts';
import { GoalOrder } from '../../src/temporal/store.ts';
import { reduce } from '../../src/temporal/workflows/protocol.ts';
import type { Snapshot } from '../../src/temporal/workflows/protocol.ts';
import { gogo, organization, workspace } from '../contracts/fixtures.ts';
import { emptyGoalIntake } from '../fixtures/goal-artifacts.ts';
import { fixtureDeployment, provision, storeGrant } from './pg-fixture.ts';

export async function handoffTraceCase(t: TestContext, admin: ConnectionPool, app: ConnectionPool, journal: DenialAuthority) {
  const path = { scope: gogo, goalId: 'handoff-trace' };
  const keys = [...goalKey(path)];
  const { environmentId } = fixtureDeployment;
  const ownerId = 'handoff-trace-owner';
  const recipientId = 'handoff-trace-recipient';
  const workerId = 'handoff-trace-worker';
  const principals = new PrincipalBroker(app, journal, fixtureDeployment, (name: string) => Promise.resolve({
    channel: name === workerId ? 'worker' as const : 'api' as const, sessionId: name, externalId: name,
  }));
  const identities = [[ownerId, 'owner', 'api'], [recipientId, 'employee', 'api'], [workerId, 'service', 'worker']] as const;
  await provision(admin, async sql => {
    for (const scope of [organization, workspace, gogo]) {
      await sql.query(`INSERT INTO v2.scopes(root_kind,root_id,workspace,product)
        VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`, scopeParts(scope));
    }
    for (const [id, role, channel] of identities) {
      await sql.query(`INSERT INTO v2.memberships(scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
        VALUES ($1,$2,$2,$3,1,ARRAY['command','execution','planning'],ARRAY['command','goal_read'])`, [keys[0], id, role]);
      await sql.query(`INSERT INTO v2.identity_bindings(channel,external_digest,actor_id,scope_id,principal_id,epoch,active)
        VALUES ($1,$2,$3,$4,$3,1,true)`, [channel, sha256(id), id, keys[0]]);
    }
  });
  const owner = await principals.resolve(ownerId, gogo);
  const recipient = await principals.resolve(recipientId, gogo);
  const worker = await principals.resolve(workerId, gogo);
  const grants = [
    [owner, 'create', 'planning'],
    [owner, 'control', 'execution'],
    [worker, 'control', 'execution'],
  ] as const;
  await provision(admin, async sql => {
    for (const [caller, action, purpose] of grants) {
      const grantId = `${caller.principal.subject.principalId}-${action}`;
      await storeGrant(sql, {
        version: 1, kind: 'direct', grantId, revision: 1, revokeEpoch: 0, policyVersion: 'handoff-trace',
        grantor: owner.principal.subject, grantee: caller.principal.subject, granteeScope: gogo,
        issuedAt: '2020-01-01T00:00:00Z', expiresAt: '2999-01-01T00:00:00Z', delegationAllowed: false,
        capability: { version: 1, capabilityId: grantId, action, purpose, resource: goalResource(path), exportAllowed: false },
      }, owner);
    }
  });

  const reference = { evidenceId: 'handoff-trace-request', revision: 1, digest: sha256('Review the proposed rollout') };
  const checkpoint = { evidenceId: 'handoff-trace-checkpoint', revision: 1, digest: sha256('Waiting for rollout review') };
  const answer = { evidenceId: 'handoff-trace-ack', revision: 1, digest: sha256('Rollout review acknowledged') };
  const unexpectedPlan = () => assert.fail('handoff trace has no plan');
  const authority: CommandAuthority = {
    resolvePlanDigests: unexpectedPlan, resolveDecision: unexpectedPlan, resolveReplan: unexpectedPlan,
    bindAnswer: (_context, _path, control) => Promise.resolve(canonicalDigest(control.answer) === canonicalDigest(answer)),
    // The fixture accepts the committed expiry receipt as its reconciliation evidence.
    reconcileLifecycle: (_context, _path, control) => Promise.resolve(control.kind === 'resume'
      && canonicalDigest(control.evidence) === canonicalDigest(expiryEvidence)),
  };
  const commands = new Commands(principals.transactions, {
    gate: new PolicyGate(principals),
    grant: (context, request) => {
      const action = {
        'goal.create': 'create', 'goal.control.owner': 'control', 'goal.control.worker': 'control',
      }[request.operation];
      return Promise.resolve(action && grants.some(([caller, granted]) => caller === context && granted === action)
        ? { grantId: `${context.principal.subject.principalId}-${action}`, revision: 1, revokeEpoch: 0 } : undefined);
    },
  }, emptyGoalIntake, authority);
  const order = new GoalOrder(principals.transactions, worker, gogo, commands);
  const ref = { goal: workflowKey(environmentId, path), lineage: randomUUID() };
  let state: Snapshot = {
    ...ref, reasoningQueue: '', cursor: { sequence: 0, token: null }, phase: 'intake', wait: null,
    admission: false, reasoning: false, pausedFrom: null, fence: false, pending: null, wake: 0,
  };
  const anchor = () => ({ ref, cursor: state.cursor });
  async function projectNext(sequence: number) {
    const pending = await order.poll(anchor());
    assert.equal(pending.kind, 'event');
    assert.equal(pending.sequence, sequence);
    const next = reduce(state, pending.control);
    const result = await order.commit({ ref, before: state.cursor, pending, phase: next.phase, wait: next.wait, admission: next.admission });
    assert.equal(result.kind, 'ok');
    state = { ...next, cursor: result.cursor };
  }
  const fields = (kind: string, expectedRevision: number) => ({
    path, expectedRevision, commandId: `handoff-trace-${kind}`, eventId: `handoff-trace-${kind}`, correlationId: path.goalId,
  });
  const goal: Goal = { version: 1, path, environmentId, owner: owner.principal.subject, phase: 'intake',
    workflowSequence: 0, projectionLag: 0, objective: 'Trace a rollout handoff', createdAt: '2020-01-01T00:00:00Z' };
  const created = await commands.execute(owner, { ...fields('create', 0), kind: 'create_goal', goal });
  await projectNext(created.sequence);
  const started = await commands.execute(owner, { ...fields('start', created.sequence), kind: 'goal_control',
    control: { kind: 'start_reasoning' } });
  await projectNext(started.sequence);
  assert.deepEqual(await order.claim(anchor()), { status: 'ready', path });

  const clock = () => withConnection(admin, async sql => {
    const { rows } = await sql.query('SELECT clock_timestamp() AS now');
    const now: unknown = rows[0]?.now;
    assert.ok(now instanceof Date);
    return now.getTime();
  });
  const epoch = started.sequence;
  assert.ok(epoch > 1);
  const deadlineMs = await clock() + 5_000;
  const wait: GoalWait = { kind: 'handoff', reference, epoch, deadline: new Date(deadlineMs).toISOString(),
    recipientDigest: canonicalDigest(recipient.principal.subject) };
  assert.equal(await order.finish(anchor(), path, { kind: 'reasoned', checkpoint, wait }), 'complete');
  const reasonedSequence = started.sequence + 1;
  await projectNext(reasonedSequence);

  const readGoal = () => withConnection(admin, async sql => {
    const head = (await sql.query(`SELECT revision::integer, sequence::integer, workflow_sequence::integer,
      workflow_phase, workflow_wait, workflow_terminal_pending, workflow_token FROM v2.goal_heads
      WHERE (scope_id,goal_id)=($1,$2)`, keys)).rows[0];
    const inbox = (await sql.query(`SELECT body FROM v2.inbox WHERE (scope_id,goal_id)=($1,$2)
      ORDER BY (body->>'sequence')::bigint`, keys)).rows.map(row => EventSchema.parse(row.body));
    const outbox = (await sql.query(`SELECT body,workflow_control FROM v2.outbox WHERE (scope_id,goal_id)=($1,$2)
      ORDER BY sequence`, keys)).rows.map(row => ({
      event: EventSchema.parse(row.body), control: LifecycleRecordSchema.parse(row.workflow_control),
    }));
    const executions = (await sql.query('SELECT run_id FROM v2.executions WHERE (scope_id,goal_id)=($1,$2)', keys)).rows;
    return { head, inbox, outbox, executions };
  });

  const before = await readGoal();
  const reasoned = before.outbox.at(-1);
  assert.ok(reasoned?.control.kind === 'reasoned' && reasoned.control.wait);
  assert.equal(reasoned.event.sequence, reasonedSequence);
  assert.deepEqual(reasoned.control.wait, wait);
  const persistedWait = reasoned.control.wait;
  const logicalId = persistedWait.reference.evidenceId;
  const waitDigest = canonicalDigest(persistedWait.reference);
  assert.deepEqual(before.head, {
    revision: reasonedSequence, sequence: reasonedSequence, workflow_sequence: reasonedSequence,
    workflow_phase: 'waiting_input', workflow_wait: { kind: 'handoff', epoch, digest: waitDigest,
      deadlineMs, recipientDigest: wait.recipientDigest }, workflow_terminal_pending: false, workflow_token: state.cursor.token,
  });
  assert.deepEqual(before.inbox, before.outbox.map(row => row.event));
  assert.deepEqual(before.executions, []);
  assert.ok(await clock() < deadlineMs, 'handoff deadline passed before stale ack');
  await assert.rejects(commands.execute(recipient, {
    ...fields('stale-ack', reasonedSequence), kind: 'goal_control',
    control: { kind: 'answer', wait: persistedWait.reference, epoch: epoch - 1, answer },
  }), { message: 'stale_goal_wait' });
  assert.ok(await clock() < deadlineMs, 'handoff must still be open when rejecting the stale ack');
  assert.deepEqual(await readGoal(), before);
  t.diagnostic(`negative control: ${logicalId} epoch ${epoch - 1} rejected as stale_goal_wait at sequence ${reasonedSequence}`);

  const activeWait = state.wait;
  assert.ok(activeWait);
  const remaining = deadlineMs - await clock();
  if (remaining > 0) await delay(remaining + 1, undefined, { signal: t.signal });
  assert.ok(await clock() >= deadlineMs);
  const expireSequence = reasonedSequence + 1;
  assert.deepEqual(await order.recoveryTimer(anchor(), activeWait), { kind: 'applied', sequence: expireSequence });
  await projectNext(expireSequence);
  const expired = await readGoal();
  assert.equal(expired.head?.workflow_sequence, expireSequence);
  assert.equal(expired.head.workflow_phase, 'paused');
  assert.equal(expired.head.workflow_wait, null);
  const expiry = expired.outbox.at(-1);
  assert.ok(expiry && expiry.event.sequence === expireSequence);
  assert.deepEqual(expiry.control, { kind: 'expire', wait: persistedWait.reference, epoch });
  const expiryEvidence = expiry.event.reference;

  const resume: Command = { ...fields('resume', expireSequence), kind: 'goal_control',
    control: { kind: 'resume', evidence: expiryEvidence } };
  const resumed = await commands.execute(owner, resume);
  assert.equal(resumed.sequence, expireSequence + 1);
  await projectNext(resumed.sequence);
  const beforeReplay = await readGoal();
  assert.deepEqual(await commands.execute(owner, resume), resumed);
  const final = await readGoal();
  assert.deepEqual(final, beforeReplay);
  assert.deepEqual(final.inbox, final.outbox.map(row => row.event));
  assert.deepEqual(final.outbox.map(row => row.control.kind), ['create', 'start_reasoning', 'reasoned', 'expire', 'resume']);
  assert.deepEqual(final.outbox.slice(-3), [reasoned, expiry, { event: resumed, control: resume.control }]);
  assert.equal(expiry.event.reference.digest, canonicalDigest(expiry.control));
  assert.equal(resumed.reference.digest, canonicalDigest(resume.control));
  assert.deepEqual(final.head, {
    ...expired.head, revision: resumed.sequence, sequence: resumed.sequence, workflow_sequence: resumed.sequence,
    workflow_phase: 'reasoning', workflow_wait: null, workflow_terminal_pending: false, workflow_token: state.cursor.token,
  });
  assert.deepEqual(final.executions, []);
  t.diagnostic(`${logicalId} epoch ${epoch}: reasoned ${reasonedSequence}, expire ${expireSequence}, resume ${resumed.sequence} (replayed)`);
}
