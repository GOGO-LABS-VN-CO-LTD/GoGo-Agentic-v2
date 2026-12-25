import assert from 'node:assert/strict';
import type { TestContext } from 'node:test';
import { z } from 'zod';
import { DomainDenial } from '../../src/contracts/scope.ts';
import { sha256 } from '../../src/contracts/digests.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import { telegramIntakeGoalCreatedReply, telegramIntakeRepoUnclearReply, telegramOnce } from '../../src/entry/telegram.ts';
import { PrincipalBroker } from '../../src/persistence/policy.ts';
import { scopeKey, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, DenialAuthority } from '../../src/persistence/postgres.ts';
import { telegramIntakeGoalPath, telegramIntakeRouteId } from '../../src/persistence/telegram-intake.ts';
import { gogo, productB } from '../contracts/fixtures.ts';
import { emptyGoalIntake } from '../fixtures/goal-artifacts.ts';
import { address } from '../fixtures/telegram-review.ts';
import { fixtureDeployment, provision } from './pg-fixture.ts';
import { seedTelegramBinding, seedTelegramPollOperator } from './telegram-long-poll.ts';

const route = { routeId: telegramIntakeRouteId(fixtureDeployment.environmentId, gogo, address.botId, address.chatId), scope: gogo,
  botId: address.botId, chatId: address.chatId, ownerUserId: address.userId,
  repository: 'GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2-sandbox', baseRef: 'main', allowedPaths: ['src', 'test'] };
const text = (updateId: number, body: string, overrides: Record<string, unknown> = {}) => ({ update_id: updateId, message: {
  message_id: updateId, date: 1_766_448_000 + updateId, text: body, from: { id: Number(address.userId), is_bot: false }, chat: { id: Number(address.chatId) },
  message_thread_id: 500 + updateId, is_topic_message: true, ...overrides,
} });

// #269 A1 + #376 A2 against real RLS: the poll operator resolves the commissioned route with no Goal binding, foreign
// senders and a second message in a claimed Topic are refused, an authorized request creates exactly one Goal bound to
// its Topic through the 0100 definers, and any other Goal-bound lane on the bot stops intake before getUpdates.
export async function telegramIntakeCase(t: TestContext, { admin, app, journal, owner }:
  { admin: ConnectionPool; app: ConnectionPool; journal: DenialAuthority; owner: TenantContext }) {
  const insert = `INSERT INTO v2.telegram_intake_routes
    (route_id,environment_id,bot_id,chat_id,scope_id,owner_user_id,repository,base_ref,allowed_paths) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`;
  const row = (id: string, chat: string = route.chatId) => [id, fixtureDeployment.environmentId, route.botId, chat, scopeKey(gogo),
    route.ownerUserId, route.repository, route.baseRef, route.allowedPaths];
  await provision(admin, async sql => {
    await seedTelegramPollOperator(sql, owner);
    const { actorId, principalId } = owner.principal.subject;
    await sql.query(`INSERT INTO v2.identity_bindings (channel,external_digest,actor_id,scope_id,principal_id,epoch,active)
      VALUES ('gogo_telegram',$1,$2,$3,$4,$5,true) ON CONFLICT DO NOTHING`,
    [sha256(route.ownerUserId), actorId, scopeKey(gogo), principalId, owner.scopeEpoch]);
    await sql.query(insert, row(route.routeId));
  });
  // One active route per chat.
  await assert.rejects(provision(admin, sql => sql.query(insert, row('intake-duplicate')).then(() => undefined)), { code: '23505' });
  // The runtime login cannot commission or rewrite a route.
  await assert.rejects(withConnection(app, sql => sql.query(insert, row('intake-app', '-2002'))), { code: '42501' });
  await assert.rejects(withConnection(app, sql => sql.query('UPDATE v2.telegram_intake_routes SET active=false')), { code: '42501' });

  const counts = () => withConnection(admin, async sql => z.object({ goals: z.int(), inbox: z.int(), bindings: z.int(),
    decisions: z.int() }).parse((await sql.query(`SELECT
    (SELECT count(*)::int FROM v2.goals) AS goals, (SELECT count(*)::int FROM v2.inbox) AS inbox,
    (SELECT count(*)::int FROM v2.telegram_bindings) AS bindings, (SELECT count(*)::int FROM v2.policy_decisions) AS decisions`)).rows[0]));
  const ledger = () => withConnection(admin, async sql => (await sql.query(`SELECT update_id::int,disposition,goal_id,command_id
    FROM v2.telegram_updates WHERE bot_id=$1 ORDER BY update_id`, [route.botId])).rows);
  // A poll operator's bot setting alone does not commission another Product's bot.
  const foreignBot = '987654';
  await provision(admin, async sql => {
    const foreign = row('intake-product-b');
    foreign[2] = foreignBot;
    foreign[4] = scopeKey(productB);
    await sql.query(insert, foreign);
    await seedTelegramBinding(sql, 'intake-product-b-bound', { scope: productB, goalId: 'foreign-goal' },
      'GoGo-BE#907', { ...address, botId: foreignBot });
  });
  const operator = new PrincipalBroker(app, journal, fixtureDeployment, () => Promise.resolve({
    externalId: 'telegram-poll-service', sessionId: 'telegram-poll-service', channel: 'worker' }));
  const context = await operator.resolve(undefined, gogo);
  await operator.transactions.run(context, { action: 'read', purpose: 'telegram-poll' }, async sql => {
    for (const [botId, expected] of [[route.botId, false], [foreignBot, null]] as const) {
      await sql.query("SELECT set_config('v2.telegram_bot',$1,true)", [botId]);
      const result = await sql.query('SELECT v2.telegram_intake_bot_bound($1,$2) AS bound', [fixtureDeployment.environmentId, botId]);
      assert.equal(result.rows[0]?.bound, expected);
    }
  });
  const baseline = await counts();
  const sent: unknown[] = [];
  let polls = 0;
  let refuseCreate = false;
  const run = (updates: unknown[], gate: () => Promise<void> = () => Promise.resolve()) => telegramOnce({
    pool: app, journal, deployment: { ...fixtureDeployment, telegramProduct: gogo },
    bot: { botId: route.botId, username: 'ProjectBot', tokenRef: '/fixture/telegram/project' },
    pollOperator: { externalId: 'telegram-poll-service', sessionId: 'telegram-poll-service' }, senderSessionId: 'tg-intake-owner',
    host: { gate, verifyBot: () => Promise.resolve(), intakeRoute: route },
    authority: { resolvePlanDigests: () => assert.fail('plan'), resolveDecision: () => assert.fail('decision'),
      resolveReplan: () => assert.fail('replan') },
    grant: () => Promise.resolve(undefined), intake: { ...emptyGoalIntake, resolve: (...args) =>
      refuseCreate ? Promise.reject(new DomainDenial('fixture_refused')) : emptyGoalIntake.resolve(...args) },
    transportForBot: () => async request => {
      if (request.method === 'getUpdates') {
        polls++;
        return Promise.resolve({ status: 200, body: { ok: true, result: updates } });
      }
      if (request.method === 'closeForumTopic') {
        const { rows } = await withConnection(admin, sql => sql.query(`SELECT t.reply_state,u.disposition FROM v2.telegram_intake_topics t
          JOIN v2.telegram_updates u USING (bot_id,generation,update_id) WHERE t.route_id=$1 AND t.topic_id=$2`,
        [route.routeId, String(request.body.message_thread_id)]));
        assert.deepEqual(rows, [{ reply_state: 'closing', disposition: 'rejected' }]);
        sent.push(request.body);
        return { status: 403, body: { ok: false, error_code: 403, description: 'Forbidden' } };
      }
      if (request.body.text === telegramIntakeGoalCreatedReply.text) {
        await withConnection(admin, async sql => {
          const { rows } = await sql.query(`SELECT reply_state,
            pg_try_advisory_xact_lock(hashtextextended('telegram-intake-binding:' || bot_id, 0)) AS can_revoke
            FROM v2.telegram_intake_topics WHERE route_id=$1 AND topic_id=$2`,
          [route.routeId, String(request.body.message_thread_id)]);
          assert.deepEqual(rows, [{ reply_state: 'sending', can_revoke: false }]);
        });
      }
      sent.push(request.body);
      return Promise.resolve({ status: 200, body: { ok: true, result: { message_id: 900 + sent.length } } });
    },
  });

  const updates = [
    text(1, '/goal-new@ProjectBot Thêm validation cho input'), text(2, 'Thêm regression test cho validation'),
    text(3, 'Forwarded', { forward_origin: { type: 'hidden_user', sender_user_name: 'x' } }),
    text(4, 'Wrong Owner', { from: { id: 999, is_bot: false } }), text(5, 'Wrong chat', { chat: { id: -9999 } }),
    text(6, '/goal-new@ProjectBot repo:other-org/other-repo X'), text(7, 'Bổ sung cho yêu cầu 1', { message_thread_id: 501 }),
    text(8, 'Bot', { from: { id: Number(route.botId), is_bot: true } }), text(9, 'repo: other-org/other-repo X'),
    text(10, 'repo: other/x', { message_thread_id: 501 }),
  ];
  const first = await run(updates);
  const goal = (topic: number) => telegramIntakeGoalPath(fixtureDeployment.environmentId, route, String(topic));
  assert.deepEqual(first.dispositions.map(({ updateId, disposition, eventId }) => [updateId, disposition, eventId]), [
    [1, 'reply', null], [2, 'reply', null], [3, 'rejected', null], [4, 'rejected', null], [5, 'rejected', null],
    [6, 'rejected', null], [7, 'rejected', null], [8, 'bot_origin', null], [9, 'reply', null], [10, 'rejected', null]]);
  assert.deepEqual(sent.map(body => (body as { message_thread_id: number }).message_thread_id), [501, 502, 509]);
  assert.deepEqual(first.dispositions.flatMap(({ reply }) => reply && 'text' in reply ? [reply.text] : []),
    [telegramIntakeGoalCreatedReply.text, telegramIntakeGoalCreatedReply.text, telegramIntakeRepoUnclearReply.text]);
  const claims = () => withConnection(admin, async sql => (await sql.query(`SELECT topic_id,update_id::int,route_id,goal_id
    FROM v2.telegram_intake_topics ORDER BY topic_id`)).rows);
  assert.deepEqual(await claims(), [{ topic_id: '501', update_id: 1, route_id: route.routeId, goal_id: goal(501).goalId },
    { topic_id: '502', update_id: 2, route_id: route.routeId, goal_id: goal(502).goalId }]);
  // #376 A2: one Goal, request receipt, short create grant and review-less Topic binding per accepted request.
  const intakeRows = () => withConnection(admin, async sql => (await sql.query(`SELECT
    (SELECT json_agg(g.goal_id ORDER BY g.goal_id) FROM v2.goals g WHERE g.goal_id LIKE 'tg-%') AS goals,
    (SELECT json_agg(json_build_array(b.request_namespace,b.request_id,b.goal_id) ORDER BY b.goal_id) FROM v2.request_bindings b
      WHERE b.request_namespace='telegram-intake') AS requests,
    (SELECT json_agg(json_build_array(t.topic_id,t.goal_id,t.review_ref,t.allowed_user_ids) ORDER BY t.topic_id)
      FROM v2.telegram_bindings t WHERE t.binding_id ~ '^g5-telegram-intake-goal-') AS bindings,
    (SELECT json_agg(json_build_array(r.resource_id,r.action,r.purpose,r.expires_at - r.issued_at <= interval '15 minutes')
      ORDER BY r.resource_id) FROM v2.grants r WHERE r.grant_id ~ '^g5-telegram-intake-create-') AS grants,
    (SELECT json_agg(h.workflow_wake_sequence < h.sequence) FROM v2.goal_heads h WHERE h.goal_id LIKE 'tg-%') AS flushable`)).rows[0]);
  const ids = [goal(501).goalId, goal(502).goalId].sort();
  assert.deepEqual(await intakeRows(), {
    goals: ids, requests: ids.map(id => ['telegram-intake', id, id]),
    bindings: [['501', goal(501).goalId, null, [route.ownerUserId]], ['502', goal(502).goalId, null, [route.ownerUserId]]],
    grants: ids.map(id => [id, 'create', 'planning', true]), flushable: [true, true] });
  // Only the Owner's Telegram session on its own claim reaches the definers.
  await operator.transactions.run(context, { action: 'read', purpose: 'telegram-poll' }, async sql => {
    await sql.query("SELECT set_config('v2.telegram_bot',$1,true)", [route.botId]);
    const minted = await sql.query('SELECT v2.telegram_intake_create_grant($1::jsonb,$2,$3,$4,$5) AS ref',
      [JSON.stringify(gogo), goal(503).goalId, route.chatId, '503', fixtureDeployment.rolePolicy.policyId]);
    assert.equal(minted.rows[0]?.ref, null);
    await sql.query('SAVEPOINT bind_probe');
    await assert.rejects(sql.query('SELECT v2.bind_telegram_intake_goal($1,$2,$3,$4)',
      [scopeKey(gogo), goal(501).goalId, route.chatId, '501']), { code: '42501' });
    await sql.query('ROLLBACK TO SAVEPOINT bind_probe');
  });
  // A binding without a review is only ever an intake binding.
  await assert.rejects(provision(admin, sql => sql.query(`INSERT INTO v2.telegram_bindings
    (binding_id,environment_id,bot_id,chat_id,topic_id,scope_id,goal_id,review_ref,allowed_user_ids)
    VALUES ('provisioned-no-review',$1,$2,$3,'599',$4,'some-goal',NULL,ARRAY[$5])`,
  [fixtureDeployment.environmentId, route.botId, route.chatId, scopeKey(gogo), route.ownerUserId]).then(() => undefined)), { code: '23514' });
  // The runtime login claims through its poll lane only; it cannot rewrite or release a claim.
  await assert.rejects(withConnection(app, sql => sql.query('UPDATE v2.telegram_intake_topics SET update_id=0')), { code: '42501' });
  await assert.rejects(withConnection(app, sql => sql.query('DELETE FROM v2.telegram_intake_topics')), { code: '42501' });
  assert.deepEqual(await ledger(), first.dispositions.map(({ updateId, disposition }) =>
    ({ update_id: updateId, disposition, goal_id: null, command_id: null })));
  const created2 = await counts();
  assert.deepEqual([created2.goals - baseline.goals, created2.inbox - baseline.inbox, created2.bindings - baseline.bindings],
    [2, 2, 2], 'two requests, two Goals, two create commands, two Topic bindings');

  // Redelivery of the same batch replays the ledger without a second reply.
  const replay = await run(updates);
  assert.deepEqual(replay.dispositions.map(({ disposition, eventId }) => [disposition, eventId]),
    first.dispositions.map(({ disposition, eventId }) => [disposition, eventId]));
  assert.equal(sent.length, 3);
  assert.deepEqual(await counts(), created2, 'the replay creates nothing new');
  // Text in an intake Goal's Topic is that Goal's: never a second request, and intake keeps polling.
  const later = await run([text(11, 'Bổ sung: cả form đăng ký', { message_thread_id: 501 }), text(12, 'Yêu cầu khác')]);
  assert.deepEqual(later.dispositions.map(({ updateId, disposition }) => [updateId, disposition]), [[11, 'rejected'], [12, 'reply']]);
  assert.equal((await counts()).goals, created2.goals + 1);
  // F-04: a Topic whose earlier binding was revoked is never rebound by intake, even without an intake claim.
  await provision(admin, async sql => {
    await seedTelegramBinding(sql, 'revoked-520', { scope: gogo, goalId: 'earlier-goal' }, 'GoGo-BE#907', { ...address, topicId: '520' });
    await sql.query("UPDATE v2.telegram_bindings SET active=false WHERE binding_id='revoked-520'");
  });
  const beforeRevoked = await counts();
  const revoked = await run([text(14, 'Yêu cầu trong Topic đã thu hồi', { message_thread_id: 520 })]);
  assert.deepEqual(revoked.dispositions.map(({ disposition }) => disposition), ['rejected']);
  assert.deepEqual(await counts(), { ...beforeRevoked, decisions: (await counts()).decisions }, 'zero Goal, command or binding');

  // A Goal-bound lane on the same bot owns the shared cursor: intake stops before getUpdates.
  const beforeRace = polls;
  await assert.rejects(run([{ update_id: 15, callback_query: { id: 'cb', data: 'approve' } }], async () => {
    if (polls === beforeRace) return;
    await provision(admin, async sql => {
      await seedTelegramBinding(sql, 'intake-bound-507', { scope: gogo, goalId: 'intake-running-goal' },
        'GoGo-BE#907', { ...address, topicId: '507' });
      // A concurrent intake cannot acquire its fence while this activation is uncommitted.
      await withConnection(app, async other => {
        const probe = await other.query("SELECT pg_try_advisory_xact_lock(hashtextextended('telegram-intake-binding:' || $1,0)) AS acquired",
          [route.botId]);
        assert.equal(probe.rows[0]?.acquired, false);
      });
    });
  }), /telegram_intake_bot_bound/);
  assert.deepEqual(await ledger(), [...first.dispositions, ...later.dispositions, ...revoked.dispositions].map(({ updateId, disposition }) =>
    ({ update_id: updateId, disposition, goal_id: null, command_id: null })));
  const boundPolls = polls;
  await assert.rejects(run([text(10, 'while bound')]), /telegram_intake_bot_bound/);
  assert.equal(polls, boundPolls);
  await provision(admin, sql => sql.query("UPDATE v2.telegram_bindings SET active=false WHERE binding_id='intake-bound-507'")
    .then(() => undefined));
  refuseCreate = true;
  const beforeEffects = sent.length;
  const deniedBatch = [text(16, 'New request'), text(17, 'Follow-up', { message_thread_id: 516 })];
  assert.deepEqual((await run(deniedBatch)).dispositions.map(d => d.disposition), ['rejected', 'rejected']);
  await run(deniedBatch);
  assert.deepEqual(sent.slice(beforeEffects), [
    { chat_id: route.chatId, message_thread_id: 516 },
    { chat_id: route.chatId, message_thread_id: 516, text: 'Yêu cầu bị từ chối. Vui lòng mở Topic mới để gửi yêu cầu.' }]);
  const refusal = await withConnection(admin, sql => sql.query(`SELECT close_result,reply_state FROM v2.telegram_intake_topics
    WHERE route_id=$1 AND topic_id='516'`, [route.routeId]));
  assert.deepEqual(refusal.rows, [{ close_result: 'forbidden', reply_state: 'refusal_reply_sent' }]);
  const afterBound = await counts();

  // A revoked route stops the host before getUpdates.
  await provision(admin, sql => sql.query('UPDATE v2.telegram_intake_routes SET active=false').then(() => undefined));
  const before = polls;
  await assert.rejects(run([text(20, 'after revoke')]), /telegram_host_route_lost/);
  assert.equal(polls, before);
  assert.deepEqual(await counts(), afterBound);
  t.diagnostic(JSON.stringify({ intake: first.dispositions.length, replies: sent.length }));
}
