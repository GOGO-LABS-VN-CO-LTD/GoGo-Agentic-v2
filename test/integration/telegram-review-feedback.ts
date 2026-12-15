import assert from 'node:assert/strict';
import type { TestContext } from 'node:test';
import { z } from 'zod';
import { GrantRefSchema } from '../../src/contracts/expansion.ts';
import { id } from '../../src/contracts/scope.ts';
import type { GoalPath, Product } from '../../src/contracts/scope.ts';
import { telegramOnce } from '../../src/entry/telegram.ts';
import { postgresPool, scopeKey, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, DenialAuthority } from '../../src/persistence/postgres.ts';
import { telegramReviewCommandId } from '../../src/persistence/telegram-poll.ts';
import type { TelegramBotTransport } from '../../src/telegram/get-updates.ts';
import type { PilotConfig } from '../../tools/g5-pilot.ts';
import { emptyGoalIntake } from '../fixtures/goal-artifacts.ts';

export type FeedbackCase = 'record' | 'atomic' | 'stale';

type Fixture = {
  config: PilotConfig; appDsn: string; admin: ConnectionPool; journal: DenialAuthority;
  route: { botId: string; chatId: string; topicId: string; ownerUserId: string };
  target: GoalPath & { scope: Product }; planDigest: string; reviewRef: string; bound: unknown;
  supersede(): Promise<string>;
};

export async function telegramReviewFeedbackCase(t: TestContext, mode: FeedbackCase, fixture: Fixture) {
  const { config, appDsn, admin, journal, route, target, planDigest, reviewRef } = fixture;
  const bound = z.object({ bindingId: id, reviewRef: z.uuid(), pollExternalId: id, grants: z.array(
    GrantRefSchema.extend({ action: z.enum(['read', 'question']) }),
  ) }).parse(fixture.bound);
  assert.equal(bound.reviewRef, reviewRef);
  const questionGrant = bound.grants.find(({ action }) => action === 'question');
  assert.ok(questionGrant);
  const { grantId, revision, revokeEpoch } = questionGrant;
  const callerGrant = { grantId, revision, revokeEpoch };
  const scope = scopeKey(target.scope);
  const query = (statement: string, args: unknown[] = []) => withConnection(admin, sql => sql.query(statement, args));
  const receiptId = (updateId: number) => telegramReviewCommandId(route.botId, updateId);
  const feedbackRows = async () => (await query(`SELECT u.update_id::int, u.event_id, u.disposition, f.subtype, f.note_text,
        f.review_id, f.plan_digest, f.review_revision::int, f.sender_id, i.body, p.decision_id, p.binding_kind, p.operation
      FROM v2.telegram_review_feedback f
      JOIN v2.inbox i USING (scope_id,goal_id,command_id)
      JOIN v2.telegram_updates u USING (scope_id,goal_id,command_id,event_id)
      JOIN v2.policy_decisions p USING (scope_id,goal_id,command_id,actor_id,principal_id)
      WHERE u.bot_id=$1 AND p.outcome='allow' ORDER BY u.update_id`, [route.botId])).rows;
  const effects = async () => (await query(`SELECT h.revision::int,h.plan_id,h.admission_open,h.workflow_wait,
      (SELECT count(*)::int FROM v2.outbox WHERE (scope_id,goal_id)=($1,$2)) AS outbox,
      (SELECT count(*)::int FROM v2.owner_reviews WHERE (scope_id,goal_id)=($1,$2)) AS reviews,
      (SELECT count(*)::int FROM v2.owner_review_responses WHERE (scope_id,goal_id)=($1,$2)) AS responses,
      (SELECT count(*)::int FROM v2.approvals WHERE (scope_id,goal_id)=($1,$2)) AS approvals,
      (SELECT count(*)::int FROM v2.replan_triggers WHERE (scope_id,goal_id)=($1,$2)) AS replan,
      (SELECT count(*)::int FROM v2.grants WHERE scope_id=$1) AS grants,
      (SELECT count(*)::int FROM v2.scheduler_claims WHERE scope_id=$1) AS claims
      FROM v2.goal_heads h WHERE (scope_id,goal_id)=($1,$2)`, [scope, target.goalId])).rows;
  function update(updateId: number, name = 'goal-question', text = 'Which test proves the plan?', ref = reviewRef) {
    return { update_id: updateId, message: {
      from: { id: Number(route.ownerUserId), is_bot: false },
      chat: { id: Number(route.chatId) }, message_thread_id: Number(route.topicId), is_topic_message: true,
      text: `/${name}@ProjectBot ${ref} ${text}`,
    } };
  }

  const acks: (string | number)[][] = [];
  async function run(updates: unknown[], options: { loseAck?: boolean; deactivate?: boolean } = {}) {
    const pool = postgresPool(appDsn, 2, { connectionTimeoutMillis: 4_000 });
    let nextAck = 0;
    const transport: TelegramBotTransport = async request => {
      if (request.method === 'getUpdates') return { status: 200, body: { ok: true, result: updates } };
      assert.deepEqual(request.body, { chat_id: route.chatId, message_thread_id: Number(route.topicId), text: 'feedback_recorded' });
      const sent = z.object({ update_id: z.number() }).parse(updates[nextAck++]);
      const committed = (await feedbackRows()).find(row => row.update_id === sent.update_id);
      assert.equal(committed?.event_id, receiptId(sent.update_id), 'independent PG connection sees note, inbox and disposition at ACK');
      acks.push([sent.update_id, request.body.text]);
      return options.loseAck ? { status: 500, body: {} } : { status: 200, body: { ok: true, result: { message_id: 71 } } };
    };
    try {
      return await telegramOnce({
        pool, journal, deployment: { ...config, telegramProduct: target.scope }, intake: emptyGoalIntake,
        bot: { botId: route.botId, username: 'ProjectBot', tokenRef: '/fixture/telegram/project' },
        pollOperator: { externalId: bound.pollExternalId, sessionId: 'feedback-operator' }, senderSessionId: 'feedback-sender',
        grant: (_context, request) => Promise.resolve(request.operation === 'telegram.command.goal-question' ? callerGrant : undefined),
        authority: {
          reviewTelegramProduct: target.scope,
          async verifyReviewTopic(_context, path, sender) {
            assert.deepEqual(path, target);
            assert.deepEqual(sender, { botId: route.botId, chatId: route.chatId, topicId: route.topicId, userId: route.ownerUserId });
            if (options.deactivate) await query('UPDATE v2.telegram_bindings SET active=false WHERE binding_id=$1', [bound.bindingId]);
            return true;
          },
          resolvePlanDigests: () => assert.fail('unexpected plan authority lookup'),
          resolveDecision: () => assert.fail('unexpected decision'),
          resolveReplan: () => assert.fail('unexpected replan'),
        },
        transportForBot: () => transport,
      });
    } finally {
      await pool.end();
    }
  }

  const before = await effects();
  assert.equal(before[0]?.responses, 0);
  assert.equal(before[0]?.approvals, 0);
  if (mode === 'record') {
    const result = await run([update(101), update(102, 'goal-suggest-change', 'Add a rollback step.')]);
    assert.deepEqual(result.dispositions, [101, 102].map(updateId => ({
      updateId, disposition: 'command', eventId: receiptId(updateId), reply: { code: 'feedback_recorded' },
    })));
    const rows = await feedbackRows();
    assert.deepEqual(rows.map(row => [row.update_id, row.event_id, row.subtype, row.note_text]), [
      [101, receiptId(101), 'question', 'Which test proves the plan?'],
      [102, receiptId(102), 'change_suggestion', 'Add a rollback step.'],
    ]);
    for (const row of rows) {
      assert.equal(row.review_id, reviewRef);
      assert.equal(row.plan_digest, planDigest);
      assert.equal(row.sender_id, route.ownerUserId);
      assert.equal(row.operation, 'telegram.command.goal-question');
      assert.equal(row.binding_kind, 'command');
      assert.equal(row.disposition, 'command');
      assert.equal(row.review_revision, before[0]?.revision);
      assert.deepEqual(row.body, { code: 'feedback_recorded', receiptId: row.event_id, decisionId: row.decision_id });
    }
    assert.deepEqual(acks, [[101, 'feedback_recorded'], [102, 'feedback_recorded']]);
  } else if (mode === 'atomic') {
    const first = update(101);
    await assert.rejects(run([first], { loseAck: true }), /telegram_reply_unconfirmed/u);
    const committed = await feedbackRows();
    assert.equal(committed.length, 1);
    assert.equal((await run([first])).dispositions[0]?.eventId, committed[0]?.event_id);
    assert.deepEqual(await feedbackRows(), committed);

    await query(`CREATE FUNCTION v2.tg6_fail_disposition() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN RAISE EXCEPTION 'tg6_fixture_disposition_failure'; END $$`);
    await query(`CREATE TRIGGER tg6_fail_disposition BEFORE INSERT ON v2.telegram_updates
      FOR EACH ROW EXECUTE FUNCTION v2.tg6_fail_disposition()`);
    const second = update(102, 'goal-suggest-change', 'Add a rollback step.');
    try {
      await assert.rejects(run([second]), /tg6_fixture_disposition_failure/u);
      assert.deepEqual(await feedbackRows(), committed);
      assert.deepEqual((await query(`SELECT
        (SELECT count(*)::int FROM v2.telegram_review_feedback WHERE command_id=$1) AS notes,
        (SELECT count(*)::int FROM v2.inbox WHERE command_id=$1) AS inbox,
        (SELECT count(*)::int FROM v2.policy_decisions WHERE command_id=$1 AND outcome='allow') AS allows,
        (SELECT count(*)::int FROM v2.telegram_updates WHERE (bot_id,update_id)=($2,102)) AS dispositions,
        (SELECT next_offset::int FROM v2.telegram_polls WHERE bot_id=$2) AS cursor`,
      [receiptId(102), route.botId])).rows, [{ notes: 0, inbox: 0, allows: 0, dispositions: 0, cursor: 102 }]);
      assert.deepEqual(acks, [[101, 'feedback_recorded'], [101, 'feedback_recorded']]);
    } finally {
      await query('DROP TRIGGER tg6_fail_disposition ON v2.telegram_updates');
      await query('DROP FUNCTION v2.tg6_fail_disposition()');
    }
    assert.equal((await run([second])).dispositions[0]?.eventId, receiptId(102));
    const retried = await feedbackRows();
    assert.equal(retried.length, 2);
    await assert.rejects(run([update(102, 'goal-suggest-change', 'Changed text.')]), /telegram_poll_cursor_conflict/u);
    assert.deepEqual(await feedbackRows(), retried);
    assert.deepEqual(acks, [[101, 'feedback_recorded'], [101, 'feedback_recorded'], [102, 'feedback_recorded']]);
  } else {
    const reject = update(101);
    const otherRef = '00000000-0000-4000-8000-000000000354';
    const result = await run([
      update(101, 'goal-question', 'Wrong review', otherRef),
      { ...reject, update_id: 102, message: { ...reject.message, from: { id: 4999, is_bot: false } } },
      { ...reject, update_id: 103, message: { ...reject.message, message_thread_id: 399 } },
      { ...reject, update_id: 104, message: { ...reject.message, text: reject.message.text.replace('@ProjectBot', '@OtherBot') } },
      { ...reject, update_id: 105, message: { ...reject.message, text: `/goal-question@ProjectBot ${reviewRef}  ` } },
      { ...reject, update_id: 106, message: { ...reject.message, forward_origin: { type: 'user' } } },
      { ...reject, update_id: 107, message: { ...reject.message, sender_chat: { id: Number(route.chatId) } } },
      { ...reject, update_id: 108, message: { ...reject.message, from: { id: Number(route.ownerUserId), is_bot: true } } },
    ]);
    assert.deepEqual(result.dispositions.map(row => row.disposition), [...Array<string>(7).fill('rejected'), 'bot_origin']);
    assert.equal((await run([update(109)], { deactivate: true })).dispositions[0]?.disposition, 'rejected');
    assert.deepEqual(await effects(), before);
    await query('UPDATE v2.telegram_bindings SET active=true WHERE binding_id=$1', [bound.bindingId]);
    await fixture.supersede();
    const superseded = await effects();
    assert.equal((await run([update(110)])).dispositions[0]?.disposition, 'rejected');
    assert.deepEqual(await effects(), superseded);
    assert.deepEqual(await feedbackRows(), []);
    assert.deepEqual((await query(`SELECT
      (SELECT count(*)::int FROM v2.telegram_review_feedback WHERE (scope_id,goal_id)=($1,$2)) AS notes,
      (SELECT count(*)::int FROM v2.policy_decisions
        WHERE (scope_id,goal_id,operation,outcome)=($1,$2,'telegram.command.goal-question','allow')) AS allows`,
    [scope, target.goalId])).rows, [{ notes: 0, allows: 0 }]);
    assert.deepEqual(acks, []);
    t.diagnostic('wrong sender, topic, ref, forward, anonymous, bot and stale/revoked route leave no feedback receipt');
    return;
  }
  assert.deepEqual(await effects(), before);
}
