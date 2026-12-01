import assert from 'node:assert/strict';
import type { TestContext } from 'node:test';
import { canonicalDigest, planBytes, planDigest } from '../../src/contracts/digests.ts';
import { ApprovalSchema } from '../../src/contracts/domain.ts';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import type { TelegramAddress, TenantContext } from '../../src/contracts/identity.ts';
import type { PlanVersion } from '../../src/contracts/domain.ts';
import type { Grant, GrantRef } from '../../src/contracts/expansion.ts';
import { deny } from '../../src/contracts/scope.ts';
import type { GoalPath } from '../../src/contracts/scope.ts';
import { Commands } from '../../src/persistence/commands.ts';
import type { CommandAuthority } from '../../src/persistence/commands.ts';
import { goalResource } from '../../src/persistence/ingress-policy.ts';
import { PolicyDenied, PolicyGate, PrincipalBroker } from '../../src/persistence/policy.ts';
import { scopeKey, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, DenialAuthority } from '../../src/persistence/postgres.ts';
import { ReviewTicket } from '../../src/planning/owner-review.ts';
import { OwnerReview } from '../../src/planning/review-ingress.ts';
import { TelegramReplay } from '../../src/planning/telegram-replay.ts';
import { emptyGoalIntake } from '../fixtures/goal-artifacts.ts';
import { address, v1ReviewCallback, v1ReviewCommand, v1ReviewRef } from '../fixtures/telegram-review.ts';
import { fixtureDeployment, provision, resolveFixtureIdentity, seedFixtureIdentity, storeGrant } from './pg-fixture.ts';

type ReplayFixture = { target: GoalPath; candidate: PlanVersion; telegram: TenantContext; policy: CommandAuthority };
type ReplayDatabase<Fixture extends ReplayFixture> = {
  reviewFixture(label: string): Promise<Fixture>;
  advance(fixture: Fixture, sequence: number): Promise<{ lineage: string; sequence: number; token: string | null }>;
  admin: ConnectionPool;
  app: ConnectionPool;
  journal: DenialAuthority;
  owner: TenantContext;
  admission: TenantContext;
};

export async function telegramReplayCases<Fixture extends ReplayFixture>(parent: TestContext, db: ReplayDatabase<Fixture>) {
  await parent.test('G4 #16 Telegram replay through OwnerReview and Commands with PostgreSQL RLS', async t => {
    const { admin, app, journal, owner, admission } = db;
    const fixture = await db.reviewFixture('g4-telegram-replay');
    const { target, candidate, telegram } = fixture;
    const keys = [scopeKey(target.scope), target.goalId];
    const candidateDigest = planDigest(candidate);
    const { topicId, userId, ...receivingBot } = address;
    const otherUser = '403';
    const otherSubject = { actorId: 'telegram-other-owner', principalId: 'telegram-other-owner' };
    const other = createTrustedAdapter((telegramAddress: TelegramAddress) => ({
      version: 1, channel: 'gogo_telegram', authenticatedActorId: otherSubject.actorId, scopeEpoch: owner.scopeEpoch,
      boundScope: target.scope, sessionId: 'telegram-other-owner', telegram: telegramAddress,
      selectedPrincipal: { version: 1, scope: target.scope, role: 'owner', subject: otherSubject },
    }), target.scope)({ ...address, userId: otherUser });
    const refs = new Map<string, GrantRef>();
    await provision(admin, async sql => {
      await sql.query(`INSERT INTO v2.memberships(scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
        VALUES ($1,$2,$2,'owner',$3,ARRAY['owner-review','command']::v2.id[],ARRAY['command','goal_read'])`,
      [keys[0], otherSubject.principalId, owner.scopeEpoch]);
      await seedFixtureIdentity(sql, other);
      const approval = { ...candidate.path, kind: 'approval', taskId: null, resourceId: candidate.path.planId } as const;
      for (const [operation, action, resource, caller] of [
        ['goal.read', 'read', goalResource(target), owner],
        ['telegram.command.goal-review', 'open', goalResource(target), owner],
        ['telegram.command.goal-approve', 'approve', goalResource(target), owner],
        ['owner_review.open', 'open', approval, owner],
        ['owner_review.respond', 'respond', approval, owner],
        ['telegram.command.goal-approve', 'approve', goalResource(target), other],
      ] as const) {
        const grantId = target.goalId + '/' + caller.principal.subject.principalId + '/' + operation;
        const grant: Extract<Grant, { kind: 'direct' }> = { version: 1, kind: 'direct', grantId, revision: 1, revokeEpoch: 0,
          policyVersion: 'policy-1', grantor: owner.principal.subject, grantee: caller.principal.subject, granteeScope: target.scope,
          capability: { version: 1, capabilityId: 'g4-telegram-replay', action, resource, purpose: 'owner-review', exportAllowed: false },
          issuedAt: '2020-01-01T00:00:00Z', expiresAt: '2999-01-01T00:00:00Z', delegationAllowed: false };
        await storeGrant(sql, grant, owner);
        refs.set(caller.principal.subject.principalId + '/' + operation, { grantId, revision: grant.revision, revokeEpoch: grant.revokeEpoch });
      }
    });

    function compose() {
      const principals = new PrincipalBroker(app, journal, fixtureDeployment, () => Promise.reject(new Error('use replay binding')));
      const policy = { gate: new PolicyGate(principals), grant: (context: TenantContext, { operation }: { operation: string }) =>
        Promise.resolve(refs.get(context.principal.subject.principalId + '/' + operation)) };
      const authority: CommandAuthority = { ...fixture.policy,
        verifyReviewTopic: (_context, path, bound) => Promise.resolve(canonicalDigest(path) === canonicalDigest(target)
          && bound.botId === receivingBot.botId && bound.chatId === receivingBot.chatId && bound.topicId === topicId) };
      const commands = new Commands(principals.transactions, policy, emptyGoalIntake, authority);
      // Stop at the PostgreSQL boundary. The fixture advances the committed order through GoalOrder.
      const reviews = new OwnerReview(principals.transactions, {
        submit: async (context, input) => ({ event: await commands.execute(context, input), delivery: 'pending' }),
      }, policy, authority);
      const adapter = new TelegramReplay(reviews, { botId: receivingBot.botId, botUsername: 'ProjectBot', reviewRef: v1ReviewRef,
        async resolve(sender) {
          if (sender.chatId !== receivingBot.chatId || sender.topicId !== topicId) return deny('review_topic_mismatch');
          if (sender.userId !== userId && sender.userId !== otherUser) return deny('invalid_principal_binding');
          return { path: target, context: await resolveFixtureIdentity(app, sender.userId === userId ? telegram : other, journal) };
        },
      });
      return { adapter, commands, broker: principals.transactions };
    }

    let service = compose();
    const read = () => service.broker.run(telegram, { purpose: 'command', action: 'read' }, async sql => {
      const { rows: [role] } = await sql.query(`SELECT pg_has_role(current_user,'v2_app','MEMBER') AS app,
        (SELECT rolbypassrls OR rolsuper FROM pg_roles WHERE rolname=current_user) AS bypass,
        row_security_active('v2.owner_reviews') AND row_security_active('v2.approvals')
          AND row_security_active('v2.policy_decisions') AS rls`);
      assert.deepEqual(role, { app: true, bypass: false, rls: true });
      const tickets = (await sql.query(`SELECT r.body, i.event_id AS receipt_id, a.reference_digest, p.role, p.principal_id
        FROM v2.owner_reviews r JOIN v2.outbox o USING (scope_id,goal_id,sequence)
        JOIN v2.inbox i USING (scope_id,goal_id,command_id) JOIN v2.audit a USING (scope_id,goal_id,sequence,command_id)
        JOIN v2.policy_decisions p USING (scope_id,goal_id,command_id)
        WHERE (r.scope_id,r.goal_id)=($1,$2) ORDER BY r.sequence`, keys)).rows;
      const decisions = (await sql.query(`SELECT r.review_id, a.body, i.event_id AS receipt_id, o.workflow_control,
          p.role, p.principal_id
        FROM v2.owner_review_responses r JOIN v2.outbox o USING (scope_id,goal_id,sequence)
        JOIN v2.inbox i USING (scope_id,goal_id,command_id) JOIN v2.policy_decisions p USING (scope_id,goal_id,command_id)
        JOIN v2.approvals a USING (scope_id,goal_id,command_id)
        WHERE (r.scope_id,r.goal_id)=($1,$2) ORDER BY r.sequence`, keys)).rows;
      const { rows: [counts] } = await sql.query(`SELECT
        (SELECT count(*)::int FROM v2.owner_reviews WHERE (scope_id,goal_id)=($1,$2)) AS tickets,
        (SELECT count(*)::int FROM v2.owner_review_responses WHERE (scope_id,goal_id)=($1,$2)) AS responses,
        (SELECT count(*)::int FROM v2.approvals WHERE (scope_id,goal_id)=($1,$2)) AS approvals,
        (SELECT count(*)::int FROM v2.outbox WHERE (scope_id,goal_id)=($1,$2) AND workflow_control->>'kind'='approve') AS decision_intents,
        (SELECT count(*)::int FROM v2.outbox WHERE (scope_id,goal_id)=($1,$2) AND delivery_channel='owner-review') AS notices,
        (SELECT admission_open FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2)) AS admitted`, keys);
      return { tickets, decisions, counts };
    });

    const before = await read();
    assert.deepEqual(await service.adapter.dispatch({ ...v1ReviewCommand, message: {
      ...v1ReviewCommand.message, from: { ...v1ReviewCommand.message.from, is_bot: true },
    } }), { ignored: 'bot_origin' });
    assert.deepEqual(await read(), before);

    const opened = await service.adapter.dispatch(v1ReviewCommand);
    assert.ok('card' in opened && opened.card && 'event' in opened);
    const { card, event: opening } = opened;
    assert.equal(card.status.plan?.digest, candidateDigest);
    const button = card.buttons.find(button => button.kind === 'approve');
    assert.ok(button);
    const callback = { ...v1ReviewCallback, callback_query: { ...v1ReviewCallback.callback_query, data: button.callbackData } };
    const issued = await read();
    assert.equal(issued.tickets.length, 1);
    const [ticketRow] = issued.tickets;
    const ticket = ReviewTicket.parse(ticketRow?.body);
    assert.equal(ticket.reviewId, card.reviewId);
    assert.equal(ticket.plan?.digest, candidateDigest);
    assert.deepEqual(ticket.plan?.path, candidate.path);
    assert.equal(ticket.scopeEpoch, candidate.scopeEpoch);
    assert.equal(ticket.membershipEpoch, owner.scopeEpoch);
    assert.deepEqual(ticket.telegram, address);
    assert.deepEqual(ticket.owner, owner.principal.subject);
    assert.equal(ticketRow?.reference_digest, canonicalDigest(ticket));
    assert.equal(ticketRow?.receipt_id, opening.eventId);
    assert.equal(ticketRow?.role, 'owner');
    assert.equal(ticketRow?.principal_id, owner.principal.subject.principalId);

    await db.advance(fixture, opening.sequence);
    service = compose();
    assert.deepEqual(await service.adapter.dispatch(v1ReviewCommand), { event: opening });
    assert.deepEqual(await read(), issued);

    await t.test('bot-origin callback and historical V1 button create no decision or notice', async () => {
      assert.deepEqual(await service.adapter.dispatch({ ...callback, callback_query: { ...callback.callback_query,
        from: { ...callback.callback_query.from, is_bot: true } } }), { ignored: 'bot_origin' });
      await assert.rejects(service.adapter.dispatch(v1ReviewCallback), /invalid_review_callback/);
      assert.deepEqual(await read(), issued);
    });

    await t.test('wrong Owner, topic, successor digest and epoch each deny admission', async () => {
      async function denied(envelope: unknown, code: string) {
        const error = await service.adapter.dispatch(envelope).then(() => assert.fail('unexpected approval'), (error: unknown) => error);
        assert.ok(error instanceof PolicyDenied);
        const { rows } = await withConnection(admin, sql => sql.query('SELECT operation,code FROM v2.policy_decisions WHERE decision_id=$1',
          [error.decisionId]));
        assert.deepEqual(rows, [{ operation: code === 'goal_owner_required' ? 'telegram.command.goal-approve' : 'owner_review.respond', code }]);
        assert.deepEqual(await read(), issued);
      }
      await denied({ ...callback, callback_query: { ...callback.callback_query,
        from: { ...callback.callback_query.from, id: Number(otherUser) } } }, 'goal_owner_required');
      await assert.rejects(service.adapter.dispatch({ ...callback, callback_query: { ...callback.callback_query,
        message: { ...callback.callback_query.message, message_thread_id: Number(topicId) + 1 } } }), /review_topic_mismatch/);
      assert.deepEqual(await read(), issued);
      const nextPath = { ...candidate.path, planId: candidate.path.planId + '-successor' };
      const successor = { ...candidate, path: nextPath, revision: candidate.revision + 1,
        tasks: candidate.tasks.map(task => ({ ...task, path: { ...nextPath, taskId: task.path.taskId } })) };
      assert.notEqual(planDigest(successor), candidateDigest);
      await withConnection(admin, sql => sql.query(`INSERT INTO v2.plan_versions (scope_id,goal_id,plan_id,revision,digest,body,canonical_bytes)
        VALUES ($1,$2,$3,$4,$5,$6,$7)`, [...keys, nextPath.planId, successor.revision, planDigest(successor), successor, planBytes(successor)]));
      const plan = (value: string) => withConnection(admin, sql => sql.query(
        'UPDATE v2.goal_heads SET plan_id=$3 WHERE (scope_id,goal_id)=($1,$2)', [...keys, value]));
      const epoch = (value: number) => withConnection(admin, sql => sql.query(
        'UPDATE v2.goal_heads SET scope_epoch=$3 WHERE (scope_id,goal_id)=($1,$2)', [...keys, value]));
      await plan(nextPath.planId);
      try { await denied(callback, 'policy_sql_recheck_denied'); }
      finally { await plan(candidate.path.planId); }
      await epoch(candidate.scopeEpoch + 1);
      try { await denied(callback, 'policy_sql_recheck_denied'); }
      finally { await epoch(candidate.scopeEpoch); }
    });

    const result = await service.adapter.dispatch(callback);
    assert.ok('event' in result);
    const committed = await read();
    assert.deepEqual(committed.counts, { tickets: 1, responses: 1, approvals: 1, decision_intents: 1,
      notices: Number(before.counts?.notices) + 2, admitted: false });
    assert.equal(committed.decisions.length, 1);
    const [decision] = committed.decisions;
    const approval = ApprovalSchema.parse(decision?.body);
    assert.equal(approval.planDigest, candidateDigest);
    assert.equal(approval.scopeEpoch, candidate.scopeEpoch);
    assert.equal(approval.approvalId, result.event.reference.evidenceId);
    assert.deepEqual(approval.owner, owner.principal.subject);
    assert.equal(decision?.review_id, card.reviewId);
    assert.equal(decision?.receipt_id, result.event.eventId);
    assert.equal(decision?.role, 'owner');
    assert.equal(decision?.principal_id, owner.principal.subject.principalId);
    assert.deepEqual(decision?.workflow_control, { kind: 'approve', approvalId: approval.approvalId });

    const proof = await db.advance(fixture, result.event.sequence);
    assert.ok(proof.token);
    const commandId = 'g4-telegram-replay-admission';
    await service.commands.ordered(admission, { kind: 'admit_plan', path: target, approvalId: approval.approvalId,
      expectedRevision: proof.sequence, commandId, eventId: commandId, correlationId: commandId }, proof);
    const admitted = await read();
    assert.deepEqual(admitted.counts, { ...committed.counts, admitted: true });
    service = compose();
    assert.deepEqual(await service.adapter.dispatch(v1ReviewCommand), { event: opening });
    assert.deepEqual(await service.adapter.dispatch(callback), { event: result.event });
    assert.deepEqual(await read(), admitted);
    await t.test('a second click with a new update ID records a denial without another approval', async () => {
      // Denial receipts have no business-row binding.
      const denials = () => service.broker.run(telegram, { purpose: 'command', action: 'read' }, async sql =>
        (await sql.query(`SELECT decision_id,principal_id FROM v2.policy_decisions
          WHERE (scope_id,principal_id)=($1,$2) AND operation='owner_review.respond' AND outcome='deny'
          ORDER BY decision_id`, [keys[0], owner.principal.subject.principalId])).rows);
      const before = await denials();
      const secondClick = { ...callback, update_id: callback.update_id + 1 };
      const error = await service.adapter.dispatch(secondClick).then(() => assert.fail('unexpected approval'), (error: unknown) => error);
      const recorded = (await denials()).filter(row => !before.some(prior => prior.decision_id === row.decision_id));
      assert.equal(recorded.length, 1, 'app role sees one new owner_review.respond denial');
      assert.ok(error instanceof PolicyDenied);
      assert.deepEqual(recorded, [{ decision_id: error.decisionId, principal_id: owner.principal.subject.principalId }]);
      assert.deepEqual(await read(), admitted);
    });
    t.diagnostic(JSON.stringify({ goal: target.goalId, owner: owner.principal.subject, planDigest: candidateDigest,
      scopeEpoch: candidate.scopeEpoch, reviewId: card.reviewId, commandReceipt: opening.eventId,
      approvalId: approval.approvalId, callbackReceipt: result.event.eventId, counts: admitted.counts }));
  });
}
