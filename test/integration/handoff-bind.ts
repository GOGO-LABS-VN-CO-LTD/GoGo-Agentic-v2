import assert from 'node:assert/strict';
import type { WorkflowHandle } from '@temporalio/client';
import type { TestContext } from 'node:test';
import { z } from 'zod';
import { canonicalDigest, planBytes, planDigest, sha256 } from '../../src/contracts/digests.ts';
import type { PlanVersion } from '../../src/contracts/domain.ts';
import type { Grant } from '../../src/contracts/expansion.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import type { EvidenceRef, GoalPath, Product } from '../../src/contracts/scope.ts';
import { Commands, goalKey } from '../../src/persistence/commands.ts';
import type { IngressPolicy } from '../../src/persistence/ingress-policy.ts';
import { goalResource } from '../../src/persistence/ingress-policy.ts';
import { PolicyGate, PrincipalBroker } from '../../src/persistence/policy.ts';
import { scopeKey, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { openRouterTurn } from '../../src/reasoning/api-turn.ts';
import type { GoalIngress } from '../../src/temporal/ingress.ts';
import { STATE_QUERY } from '../../src/temporal/workflows/protocol.ts';
import type { Snapshot } from '../../src/temporal/workflows/protocol.ts';
import { ROUTES } from '../../src/reasoning/routes.ts';
import { gogo, grant } from '../contracts/fixtures.ts';
import { emptyGoalIntake } from '../fixtures/goal-artifacts.ts';
import { launcherEnvironment, launcherFixture } from './g2-regressions.ts';
import { assertPolicyDenial, fixtureDeployment, provision, storeGrant } from './pg-fixture.ts';
import { closeWindow, openWindow, proofText, reasoningFixture, seedReasoningScope } from './reasoning-fixture.ts';
import { fields } from './temporal-fixture.ts';

export const recipientA = { actorId: 'handoff-actor-a', principalId: 'handoff-recipient-a' };
const recipientB = { actorId: 'handoff-actor-b', principalId: 'handoff-recipient-b' };
const recipients = [recipientA, recipientB] as const;

export async function handoffRecipients(admin: ConnectionPool, owner: TenantContext, path: GoalPath,
  plan: PlanVersion, resolve: (id: string) => Promise<TenantContext>, grantRecipient = true) {
  const { scope } = path;
  const task = plan.tasks[0] ?? assert.fail('handoff task unavailable');
  const taskResource = { kind: 'task' as const, scope, resourceId: task.path.taskId };
  const makeGrant = (subject: typeof recipientA, action: string, resource: typeof taskResource | ReturnType<typeof goalResource>,
    purpose = 'execution', capabilityId = path.goalId + '-task-handoff') => ({
    ...grant(subject, { version: 1, capabilityId, action, purpose, resource, exportAllowed: false },
      [path.goalId, subject.principalId, action].join('-'), scope),
    kind: 'direct' as const, expiresAt: '2999-01-01T00:00:00Z',
  });
  const authorize = makeGrant(owner.principal.subject, 'reassign_handoff', taskResource);
  const receiveA = makeGrant(recipientA, 'receive_handoff', taskResource);
  const receiveB = makeGrant(recipientB, 'receive_handoff', taskResource);
  const answerGrants = recipients.map(subject => makeGrant(subject, 'control', goalResource(path)));
  await provision(admin, async sql => {
    for (const { actorId, principalId } of recipients) {
      await sql.query(`INSERT INTO v2.memberships (scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
        VALUES ($1,$2,$3,'employee',$4,ARRAY['execution','command'],ARRAY['goal_read','command'])`,
      [scopeKey(scope), principalId, actorId, owner.scopeEpoch]);
      await sql.query(`INSERT INTO v2.identity_bindings (channel,external_digest,actor_id,scope_id,principal_id,epoch,active)
        VALUES ('api',$1,$2,$3,$4,$5,true)`, [sha256(principalId), actorId, scopeKey(scope), principalId, owner.scopeEpoch]);
    }
    for (const entry of [authorize, receiveA, ...(grantRecipient ? [receiveB] : []), ...answerGrants]) {
      await storeGrant(sql, entry, owner);
    }
  });
  const a = await resolve(recipientA.principalId);
  const b = await resolve(recipientB.principalId);
  const ref = ({ grantId, revision, revokeEpoch }: Grant) => ({ grantId, revision, revokeEpoch });
  return {
    a, b, answerGrants,
    binding: (checkpoint: EvidenceRef, epoch: number, deadline: string) => ({
      checkpoint,
      handoff: { version: 1 as const, path: task.path, handoffId: path.goalId + '-handoff',
        from: owner.principal.subject, recipient: a.principal.subject, grant: ref(receiveA),
        epoch, scopeEpoch: plan.scopeEpoch, planDigest: planDigest(plan), state: 'pending' as const,
        correlationId: path.goalId, question: null, evidence: [checkpoint], deadline },
      recipient: { context: b, externalDigest: sha256(recipientB.principalId) },
      capability: authorize.capability, authorization: ref(authorize), grant: ref(receiveB),
      grants: [authorize, receiveB],
    }),
  };
}

export async function handoffCommandState(admin: ConnectionPool, path: GoalPath) {
  return withConnection(admin, async sql => {
    const keys = [...goalKey(path)];
    const head = z.object({ revision: z.number(), workflow_sequence: z.number(), workflow_wait: z.json() })
      .parse((await sql.query(`SELECT revision::int, workflow_sequence::int, workflow_wait
        FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2)`, keys)).rows[0]);
    const counts = (await sql.query(`SELECT
      (SELECT count(*)::int FROM v2.reasoning_segments WHERE (scope_id,goal_id)=($1,$2)) AS turns,
      (SELECT count(*)::int FROM v2.delivery_attempts WHERE (scope_id,goal_id)=($1,$2) AND started_at IS NOT NULL) AS dispatches,
      (SELECT count(*)::int FROM v2.usage_ledger l JOIN v2.usage_reservations r USING (scope_id,invocation_id)
        WHERE (r.scope_id,r.goal_id)=($1,$2) AND l.kind='settlement') AS settlements,
      (SELECT count(*)::int FROM v2.outbox WHERE (scope_id,goal_id)=($1,$2) AND workflow_control->>'kind'='answer') AS answers,
      (SELECT count(*)::int FROM v2.outbox WHERE (scope_id,goal_id)=($1,$2) AND workflow_control->>'kind'='reassign_handoff') AS reassignments`, keys)).rows[0];
    return { head, counts: z.object({ turns: z.number(), dispatches: z.number(), settlements: z.number(),
      answers: z.number(), reassignments: z.number() }).parse(counts) };
  });
}

export async function handoffBindPostgresCase(t: TestContext, admin: ConnectionPool, app: ConnectionPool,
  journal: Parameters<typeof seedReasoningScope>[2], reuseTaskId = false) {
  assert.ok(journal);
  const scope: Product = { ...gogo, productId: reuseTaskId ? 'handoff-reused-task-pg' : 'handoff-bind-pg' };
  const seeded = await seedReasoningScope(admin, scope, journal);
  const principals = new PrincipalBroker(app, journal, fixtureDeployment, (context: string) => Promise.resolve({
    channel: 'api' as const, externalId: context, sessionId: context,
  }));
  const goalId = reuseTaskId ? 'handoff-reused-task-command' : 'handoff-bind-command';
  const f = await reasoningFixture(admin, principals.transactions, seeded, goalId, { investigator: true });
  t.after(f.retireClaim);
  const people = await handoffRecipients(admin, f.ownerContext, f.path, f.plan, id => principals.resolve(id, scope));
  const ownerGrant = (action: string, purpose: string) => ({
    ...grant(f.ownerContext.principal.subject, { version: 1, capabilityId: action, action, purpose,
      resource: goalResource(f.path), exportAllowed: false }, f.path.goalId + '-' + action, scope),
    kind: 'direct' as const, expiresAt: '2999-01-01T00:00:00Z',
  });
  const controlGrant = ownerGrant('control', 'execution');
  await provision(admin, sql => storeGrant(sql, controlGrant, f.ownerContext));
  const policy: IngressPolicy = { gate: new PolicyGate(principals), grant: (context, request) => {
    const entry = [controlGrant, ...people.answerGrants].find(granted =>
      granted.grantee.principalId === context.principal.subject.principalId
      && canonicalDigest(granted.capability.resource) === canonicalDigest(request.resource));
    return Promise.resolve(entry && { grantId: entry.grantId, revision: entry.revision, revokeEpoch: entry.revokeEpoch });
  } };

  await f.begin();
  await openWindow(admin, scope, f.window, 'g3');
  t.after(() => closeWindow(admin, scope, f.window));
  const { home, slots, root } = await launcherEnvironment(t);
  const { launcher, launched } = launcherFixture(home, () => assert.fail('expected bounded API transport'));
  const runtime = await f.runtime(launcher, slots, root, {
    recipient: () => recipientA,
    apiTurn: openRouterTurn('fixture-key', () => Promise.resolve(Response.json({
      id: goalId + '-model', model: ROUTES.investigator.model, usage: { cost: 0.00042 },
      choices: [{ message: { content: JSON.stringify({ kind: 'proposal', citations: [f.input.ref],
        summary: 'Review the recorded evidence.', claims: [{ kind: 'verified_fact', statement: proofText(f.path.goalId),
          quote: proofText(f.path.goalId), citation: f.input.ref }] }) } }],
    }))),
  });
  assert.equal(await f.run(runtime), 'complete');
  assert.deepEqual(launched, []);
  await f.project();
  const wait = f.snapshot.wait;
  assert.ok(wait?.kind === 'handoff');
  assert.equal(wait.recipientDigest, canonicalDigest(people.a.principal.subject));
  const { rows: [outbox] } = await withConnection(admin, sql => sql.query(`SELECT workflow_control->'checkpoint' AS checkpoint
    FROM v2.outbox WHERE (scope_id,goal_id,sequence)=($1,$2,$3)`, [...f.keys, f.snapshot.cursor.sequence]));
  const checkpoint = outbox?.checkpoint as EvidenceRef;
  assert.equal(canonicalDigest(checkpoint), wait.digest);
  if (reuseTaskId) {
    // Model the persisted plan history after a material replan, with the old task grants still live.
    const oldPath = { ...f.plan.path, planId: 'superseded-plan' };
    const oldPlan = { ...f.plan, path: oldPath, revision: f.plan.revision - 1,
      tasks: f.plan.tasks.map(task => ({ ...task, path: { ...task.path, ...oldPath } })) };
    await withConnection(admin, async sql => {
      const keys = [...f.keys, oldPath.planId];
      await sql.query(`INSERT INTO v2.plan_versions (scope_id,goal_id,plan_id,revision,digest,body,canonical_bytes)
        VALUES ($1,$2,$3,$4,$5,$6,$7)`, [...keys, oldPlan.revision, planDigest(oldPlan), oldPlan, planBytes(oldPlan)]);
      await sql.query(`INSERT INTO v2.plan_tasks (scope_id,goal_id,plan_id,task_id)
        SELECT $1,$2,$3,unnest($4::text[])`, [...keys, oldPlan.tasks.map(task => task.path.taskId)]);
      await sql.query('UPDATE v2.goal_heads SET plan_id=$3 WHERE (scope_id,goal_id)=($1,$2)', [...f.keys, f.plan.path.planId]);
    });
  }
  const before = await handoffCommandState(admin, f.path);
  const answer = { evidenceId: 'rollout-review-answer', revision: 1, digest: sha256('Rollout evidence reviewed.') };
  const command = { ...fields(f.path, 'reassign', f.snapshot.cursor.sequence), kind: 'goal_control', control: {
    kind: 'reassign_handoff', wait: checkpoint, epoch: wait.epoch, recipientDigest: canonicalDigest(people.b.principal.subject),
  } } as const;
  t.diagnostic(JSON.stringify({ commandDigest: canonicalDigest(command), waitDigest: wait.digest,
    epoch: command.control.epoch, expectedRevision: command.expectedRevision }));
  const binding = people.binding(checkpoint, wait.epoch, new Date(wait.deadlineMs).toISOString());
  let hasBinding = false;
  const authority = {
    resolvePlanDigests: f.resolvePlanDigests,
    resolveDecision: () => assert.fail('handoff has no decision'),
    resolveReplan: () => assert.fail('handoff has no replan'),
    bindAnswer: (_context: TenantContext, path: GoalPath, control: { answer: EvidenceRef }) => Promise.resolve(
      canonicalDigest(path) === canonicalDigest(f.path) && canonicalDigest(control.answer) === canonicalDigest(answer)),
  };
  if (reuseTaskId) {
    const commands = new Commands(principals.transactions, policy, emptyGoalIntake, authority);
    await assert.rejects(commands.execute(f.ownerContext, command), { message: 'invalid_handoff_reassignment' });
    assert.deepEqual(await handoffCommandState(admin, f.path), before);
    return;
  }
  const commands = new Commands(principals.transactions, policy, emptyGoalIntake, {
    ...authority,
    resolveHandoffReassignment: (_context: TenantContext, path: GoalPath, ref: EvidenceRef) => Promise.resolve(
      hasBinding && canonicalDigest(path) === canonicalDigest(f.path) && canonicalDigest(ref) === wait.digest ? binding : undefined),
  });
  await assert.rejects(commands.execute(f.ownerContext, command), { message: 'invalid_handoff_reassignment' });
  assert.deepEqual(await handoffCommandState(admin, f.path), before);
  hasBinding = true;
  const event = await commands.execute(f.ownerContext, command);
  assert.equal(event.sequence, before.head.revision + 1);
  await f.project();
  assert.deepEqual(f.snapshot.wait, { ...wait, recipientDigest: command.control.recipientDigest, epoch: wait.epoch + 1 });
  assert.deepEqual(await commands.execute(f.ownerContext, command), event);
  const moved = await handoffCommandState(admin, f.path);
  assert.deepEqual(moved.counts, { ...before.counts, reassignments: 1 });
  const control = { kind: 'answer', wait: checkpoint, epoch: wait.epoch + 1, answer } as const;
  await assertPolicyDenial(admin, commands.execute(people.a, {
    ...fields(f.path, 'old-recipient-answer', moved.head.revision), kind: 'goal_control', control,
  }), 'stale_handoff_recipient');
  assert.deepEqual(await handoffCommandState(admin, f.path), moved);
  const respond = { ...fields(f.path, 'new-recipient-answer', moved.head.revision), kind: 'goal_control', control } as const;
  const accepted = await commands.execute(people.b, respond);
  await f.project();
  assert.equal(f.snapshot.wait, null);
  assert.deepEqual(await commands.execute(people.b, respond), accepted);
  const after = await handoffCommandState(admin, f.path);
  assert.deepEqual(after.counts, { ...moved.counts, answers: 1 });
  t.diagnostic(JSON.stringify({ checkpoint, recipientA: wait.recipientDigest, recipientB: command.control.recipientDigest,
    previousEpoch: wait.epoch, epoch: wait.epoch + 1, reassignEventId: event.eventId, answerEventId: accepted.eventId }));
}

export async function verifyHandoffRestart(t: TestContext, inputs: {
  admin: ConnectionPool;
  path: GoalPath;
  ingress: GoalIngress;
  owner: TenantContext;
  recipients: Awaited<ReturnType<typeof handoffRecipients>>;
  setBinding: (binding: ReturnType<Awaited<ReturnType<typeof handoffRecipients>>['binding']>) => void;
  handle: WorkflowHandle;
  checkpoint: EvidenceRef;
  citation: EvidenceRef;
  settlement: { invocationId: string; recordId: string };
  answer: EvidenceRef;
  restart: () => Promise<void>;
  eventually: <T>(description: string, read: () => Promise<T | null>) => Promise<T>;
}) {
  const { admin, path, ingress, owner, recipients, setBinding, handle, checkpoint, citation, settlement,
    answer, restart, eventually } = inputs;
  const digest = canonicalDigest(checkpoint);
  const a = canonicalDigest(recipients.a.principal.subject);
  const b = canonicalDigest(recipients.b.principal.subject);
  const current = await eventually('A handoff wait in Temporal and PostgreSQL', async () => {
    const state = await handle.query<Snapshot>(STATE_QUERY);
    const db = await handoffCommandState(admin, path);
    if (state.cursor.sequence !== db.head.workflow_sequence || !state.wait || state.wait.digest !== digest) return null;
    assert.deepEqual(db.head.workflow_wait, state.wait);
    assert.equal(state.wait.kind, 'handoff');
    assert.equal(state.wait.recipientDigest, a);
    return { wait: state.wait, revision: Number(db.head.revision) };
  });
  const { epoch, deadlineMs } = current.wait;
  setBinding(recipients.binding(checkpoint, epoch, new Date(deadlineMs).toISOString()));
  const { runId } = await handle.describe();
  const reassigned = await ingress.submit(owner, {
    ...fields(path, 'reassign', current.revision), kind: 'goal_control',
    control: { kind: 'reassign_handoff', wait: checkpoint, epoch, recipientDigest: b },
  });
  assert.equal(reassigned.delivery, 'sent');
  const moved = await eventually('B handoff wait in Temporal and PostgreSQL', async () => {
    const state = await handle.query<Snapshot>(STATE_QUERY);
    const db = await handoffCommandState(admin, path);
    if (state.cursor.sequence !== reassigned.event.sequence || db.head.workflow_sequence !== state.cursor.sequence
        || db.head.revision !== state.cursor.sequence) return null;
    assert.deepEqual(state.wait, { ...current.wait, recipientDigest: b, epoch: epoch + 1 });
    assert.deepEqual(db.head.workflow_wait, state.wait);
    assert.equal(db.counts.reassignments, 1);
    return db;
  });

  await restart();
  assert.equal((await handle.describe()).runId, runId);
  assert.deepEqual((await handle.query<Snapshot>(STATE_QUERY)).wait, moved.head.workflow_wait);
  const control = { kind: 'answer', wait: checkpoint, epoch: epoch + 1, answer } as const;
  await assertPolicyDenial(admin, ingress.submit(recipients.a, {
    ...fields(path, 'old-recipient-answer', Number(moved.head.revision)), kind: 'goal_control', control,
  }), 'stale_handoff_recipient');
  assert.deepEqual(await handoffCommandState(admin, path), moved);
  assert.deepEqual((await handle.query<Snapshot>(STATE_QUERY)).wait, moved.head.workflow_wait);

  const command = { ...fields(path, 'new-recipient-answer', Number(moved.head.revision)), kind: 'goal_control', control } as const;
  const accepted = await ingress.submit(recipients.b, command);
  assert.equal(accepted.delivery, 'sent');
  await eventually('B answer consumed the wait', async () => {
    const state = await handle.query<Snapshot>(STATE_QUERY);
    const db = await handoffCommandState(admin, path);
    if (state.cursor.sequence < accepted.event.sequence || db.head.workflow_sequence < accepted.event.sequence) return null;
    assert.equal(state.wait, null);
    assert.equal(db.head.workflow_wait, null);
    return db;
  });
  assert.deepEqual((await ingress.submit(recipients.b, command)).event, accepted.event);
  const after = await handoffCommandState(admin, path);
  assert.equal(after.counts.answers, 1);
  assert.equal(after.counts.dispatches, moved.counts.dispatches);
  assert.equal(after.counts.settlements, moved.counts.settlements);
  t.diagnostic(JSON.stringify({ workflowId: handle.workflowId, runId, checkpoint, citation, settlement, from: a, to: b,
    epochBefore: epoch, epochAfter: epoch + 1, reassignEventId: reassigned.event.eventId,
    rejected: { code: 'stale_handoff_recipient', turns: 0, dispatches: 0, settlements: 0 },
    answerEventId: accepted.event.eventId, answerEvents: after.counts.answers }));
}
