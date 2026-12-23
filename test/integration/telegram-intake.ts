import assert from 'node:assert/strict';
import type { TestContext } from 'node:test';
import { sha256 } from '../../src/contracts/digests.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import { telegramOnce } from '../../src/entry/telegram.ts';
import { scopeKey, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, DenialAuthority } from '../../src/persistence/postgres.ts';
import { telegramIntakeRouteId } from '../../src/persistence/telegram-intake.ts';
import { gogo } from '../contracts/fixtures.ts';
import { emptyGoalIntake } from '../fixtures/goal-artifacts.ts';
import { address } from '../fixtures/telegram-review.ts';
import { fixtureDeployment, provision } from './pg-fixture.ts';
import { seedTelegramBinding, seedTelegramPollOperator } from './telegram-long-poll.ts';

const route = { routeId: telegramIntakeRouteId(fixtureDeployment.environmentId, gogo, address.botId, address.chatId), scope: gogo,
  botId: address.botId, chatId: address.chatId, ownerUserId: address.userId,
  repository: 'GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2-sandbox', baseRef: 'main', allowedPaths: ['src', 'test'] };
const text = (updateId: number, body: string, overrides: Record<string, unknown> = {}) => ({ update_id: updateId, message: {
  message_id: updateId, text: body, from: { id: Number(address.userId), is_bot: false }, chat: { id: Number(address.chatId) },
  message_thread_id: 500 + updateId, is_topic_message: true, ...overrides,
} });

// #269 A1 against real RLS: the poll operator resolves the commissioned route with no Goal binding, a bound Topic and
// foreign senders are refused, and an authorized request still creates no Goal.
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
    await seedTelegramBinding(sql, 'intake-bound-507', { scope: gogo, goalId: 'intake-running-goal' }, 'GoGo-BE#907',
      { ...address, topicId: '507' });
  });
  // One active route per chat.
  await assert.rejects(provision(admin, sql => sql.query(insert, row('intake-duplicate')).then(() => undefined)), { code: '23505' });
  // The runtime login cannot commission or rewrite a route.
  await assert.rejects(withConnection(app, sql => sql.query(insert, row('intake-app', '-2002'))), { code: '42501' });
  await assert.rejects(withConnection(app, sql => sql.query('UPDATE v2.telegram_intake_routes SET active=false')), { code: '42501' });

  const counts = () => withConnection(admin, async sql => (await sql.query(`SELECT
    (SELECT count(*)::int FROM v2.goals) AS goals, (SELECT count(*)::int FROM v2.inbox) AS inbox,
    (SELECT count(*)::int FROM v2.telegram_bindings) AS bindings, (SELECT count(*)::int FROM v2.policy_decisions) AS decisions`)).rows[0]);
  const ledger = () => withConnection(admin, async sql => (await sql.query(`SELECT update_id::int,disposition,goal_id,command_id
    FROM v2.telegram_updates WHERE bot_id=$1 ORDER BY update_id`, [route.botId])).rows);
  const baseline = await counts();
  const sent: unknown[] = [];
  let polls = 0;
  const run = (updates: unknown[]) => telegramOnce({
    pool: app, journal, deployment: { ...fixtureDeployment, telegramProduct: gogo },
    bot: { botId: route.botId, username: 'ProjectBot', tokenRef: '/fixture/telegram/project' },
    pollOperator: { externalId: 'telegram-poll-service', sessionId: 'telegram-poll-service' }, senderSessionId: 'tg-intake-owner',
    host: { gate: () => Promise.resolve(), verifyBot: () => Promise.resolve(), intakeRoute: route },
    authority: { resolvePlanDigests: () => assert.fail('plan'), resolveDecision: () => assert.fail('decision'),
      resolveReplan: () => assert.fail('replan') },
    grant: () => assert.fail('intake must not resolve a grant'), intake: emptyGoalIntake,
    transportForBot: () => request => {
      if (request.method === 'getUpdates') {
        polls++;
        return Promise.resolve({ status: 200, body: { ok: true, result: updates } });
      }
      sent.push(request.body);
      return Promise.resolve({ status: 200, body: { ok: true, result: { message_id: 900 + sent.length } } });
    },
  });

  const updates = [
    text(1, '/goal-new@ProjectBot Thêm validation cho input'), text(2, 'Thêm regression test cho validation'),
    text(3, 'Forwarded', { forward_origin: { type: 'hidden_user', sender_user_name: 'x' } }),
    text(4, 'Wrong Owner', { from: { id: 999, is_bot: false } }), text(5, 'Wrong chat', { chat: { id: -9999 } }),
    text(6, '/goal-new@ProjectBot repo:other-org/other-repo X'), text(7, 'Running Goal conversation'),
    text(8, 'Bot', { from: { id: Number(route.botId), is_bot: true } }),
  ];
  const first = await run(updates);
  assert.deepEqual(first.dispositions.map(({ updateId, disposition, eventId }) => [updateId, disposition, eventId]), [
    [1, 'reply', null], [2, 'reply', null], [3, 'rejected', null], [4, 'rejected', null], [5, 'rejected', null],
    [6, 'rejected', null], [7, 'rejected', null], [8, 'bot_origin', null]]);
  assert.deepEqual(sent.map(body => (body as { message_thread_id: number }).message_thread_id), [501, 502]);
  assert.deepEqual(await ledger(), first.dispositions.map(({ updateId, disposition }) =>
    ({ update_id: updateId, disposition, goal_id: null, command_id: null })));
  assert.deepEqual(await counts(), baseline, 'A1 creates no Goal, command, binding or policy receipt');

  // Redelivery of the same batch replays the ledger without a second reply.
  const replay = await run(updates);
  assert.deepEqual(replay.dispositions.map(({ disposition }) => disposition), first.dispositions.map(({ disposition }) => disposition));
  assert.equal(sent.length, 2);

  // A revoked route stops the host before getUpdates.
  await provision(admin, sql => sql.query('UPDATE v2.telegram_intake_routes SET active=false').then(() => undefined));
  const before = polls;
  await assert.rejects(run([text(20, 'after revoke')]), /telegram_host_route_lost/);
  assert.equal(polls, before);
  assert.deepEqual(await counts(), baseline);
  t.diagnostic(JSON.stringify({ intake: first.dispositions.length, replies: sent.length }));
}
