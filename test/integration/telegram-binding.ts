import assert from 'node:assert/strict';
import type { TestContext } from 'node:test';
import type { PlanVersion } from '../../src/contracts/domain.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import type { GoalPath } from '../../src/contracts/scope.ts';
import { ReviewTicket } from '../../src/planning/owner-review.ts';
import { scopeKey, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, Sql } from '../../src/persistence/postgres.ts';
import { telegramReviewCommandId } from '../../src/persistence/telegram-poll.ts';
import { personal, productB } from '../contracts/fixtures.ts';
import { address, v1ReviewCallback, v1ReviewCommand, v1ReviewRef } from '../fixtures/telegram-review.ts';
import { provision } from './pg-fixture.ts';
import { seedTelegramBinding, seedTelegramPollOperator, seedTelegramReviewGrants, telegramOnceProcess } from './telegram-long-poll.ts';

const other = { ...v1ReviewCommand, update_id: 102,
  message: { ...v1ReviewCommand.message, message_id: 102, message_thread_id: 302, text: '/goal-review@ProjectBot GoGo-BE#908' } };
const botB = '1002';
const success = (...updates: unknown[]) => ({ status: 200, body: { ok: true, result: updates } });

export async function telegramBindingCase(t: TestContext, fixture: {
  admin: ConnectionPool; appUrl: string; directory: string; journalKey: Buffer; owner: TenantContext;
  advance(goal: 'first' | 'second'): Promise<unknown>;
  first: { target: GoalPath; candidate: PlanVersion }; second: { target: GoalPath; candidate: PlanVersion };
}) {
  const { admin, first, second, owner } = fixture;
  await provision(admin, async sql => {
    await seedTelegramPollOperator(sql, owner);
    await seedTelegramBinding(sql, 'topic-301', first.target, v1ReviewRef);
    await seedTelegramBinding(sql, 'topic-302', second.target, 'GoGo-BE#908', { ...address, topicId: '302' });
    await seedTelegramBinding(sql, 'partner-topic', second.target, 'GoGo-BE#908', { ...address, botId: botB, topicId: '302' });
    await seedTelegramBinding(sql, 'foreign-product', { ...first.target, scope: productB }, v1ReviewRef, { ...address, topicId: '303' });
    await seedTelegramBinding(sql, 'foreign-personal', { ...first.target, scope: personal }, v1ReviewRef, { ...address, topicId: '304' });
  });
  await assert.rejects(provision(admin, sql => seedTelegramBinding(sql, 'duplicate-topic', second.target, v1ReviewRef)),
    { code: '23505' });
  await seedTelegramReviewGrants(admin, first.target, first.candidate, owner);
  await seedTelegramReviewGrants(admin, second.target, second.candidate, owner, 'telegram-topic-302');
  const launch = telegramOnceProcess(t, fixture);
  const reviewPlans = JSON.stringify([first.candidate, second.candidate]);

  async function readback(botId: string) {
    return withConnection(admin, async sql => {
      const { rows: receipts } = await sql.query(`SELECT u.bot_id,u.update_id::int,u.disposition,u.goal_id,u.command_id,u.event_id
        FROM v2.telegram_updates u JOIN v2.inbox i USING (scope_id,goal_id,command_id,event_id)
        JOIN v2.outbox o USING (scope_id,goal_id,command_id,event_id)
        WHERE u.bot_id=$1 ORDER BY u.update_id`, [botId]);
      const { rows: counts } = await sql.query(`SELECT g.goal_id,
        (SELECT count(*)::int FROM v2.inbox i WHERE (i.scope_id,i.goal_id)=(g.scope_id,g.goal_id)) AS events,
        (SELECT count(*)::int FROM v2.outbox o WHERE (o.scope_id,o.goal_id)=(g.scope_id,g.goal_id)) AS outbox
        FROM v2.goals g WHERE g.scope_id=$1 AND g.goal_id=ANY($2::text[]) ORDER BY g.goal_id`,
      [scopeKey(first.target.scope), [first.target.goalId, second.target.goalId]]);
      const { rows: [totals] } = await sql.query(`SELECT
        (SELECT count(*)::int FROM v2.inbox) AS events, (SELECT count(*)::int FROM v2.outbox) AS outbox,
        (SELECT count(*)::int FROM v2.owner_reviews) AS checkpoints, (SELECT count(*)::int FROM v2.approvals) AS approvals`);
      return { receipts, totals, counts: counts.map(row => ({
        goal_id: String(row.goal_id), events: Number(row.events), outbox: Number(row.outbox),
      })) };
    });
  }

  async function request(offset: number, bot = 'A', options: { lookup?: boolean; fence?: boolean; omitVerifier?: boolean } = {}) {
    const child = launch({ pause: options.lookup === true || options.fence === true, environment: { V2_TELEGRAM_TEST_BOT: bot,
      V2_TELEGRAM_TEST_AFTER_COMMIT: '', V2_TELEGRAM_TEST_PAUSE_BINDING: options.lookup ? '1' : '',
      V2_TELEGRAM_TEST_HOLD_FENCE: options.fence ? '1' : '', V2_TELEGRAM_TEST_OMIT_VERIFIER: options.omitVerifier ? '1' : '0',
      V2_TELEGRAM_TEST_REVIEW_PLANS: reviewPlans } });
    assert.deepEqual(await child.read(), { kind: 'request', request: { method: 'getUpdates', body: { offset, timeout: 30, allowed_updates: ['message', 'callback_query'] } } });
    return child;
  }

  async function result(child: Awaited<ReturnType<typeof request>>, messages = 2) {
    const result = await child.read();
    const exit = await child.done;
    assert.equal(child.messages.length, messages);
    return { result, code: exit.code };
  }

  async function once(offset: number, updates: unknown[], bot = 'A') {
    const child = await request(offset, bot);
    child.reply(success(...updates));
    return result(child);
  }

  const before = await readback(address.botId);
  assert.deepEqual(before.counts, [first.target.goalId, second.target.goalId].sort().map(goal_id => ({
    goal_id, events: 2, outbox: 2,
  })));
  const denied = { result: { status: 'blocked', code: 'telegram_once_failed' }, code: 1 };
  const missingVerifier = await request(0, 'A', { omitVerifier: true });
  missingVerifier.reply(success(v1ReviewCommand));
  assert.deepEqual(await result(missingVerifier), denied, 'F-02 missing host verifier');
  assert.deepEqual(await readback(address.botId), before);
  async function assertRejectedReceipt(botId: string, updateId: number, nextOffset: number) {
    await withConnection(admin, async sql => {
      const { rows } = await sql.query(`SELECT disposition,goal_id,command_id,event_id
        FROM v2.telegram_updates WHERE (bot_id,update_id)=($1,$2)`, [botId, updateId]);
      assert.deepEqual(rows, [{ disposition: 'rejected', goal_id: null, command_id: null, event_id: null }]);
      const cursor = await sql.query('SELECT next_offset::int FROM v2.telegram_polls WHERE bot_id=$1', [botId]);
      assert.deepEqual(cursor.rows, [{ next_offset: nextOffset }]);
    });
  }
  const wrongRef = { ...v1ReviewCommand, update_id: 100, message: { ...v1ReviewCommand.message, text: other.message.text } };
  const execution = await once(0, [wrongRef, v1ReviewCommand, other]);
  await assertRejectedReceipt(address.botId, 100, 103);
  const after = await readback(address.botId);
  t.diagnostic(JSON.stringify({ execution, receipts: after.receipts, delta: after.counts.map((row, index) => ({
    goalId: row.goal_id, events: row.events - Number(before.counts[index]?.events),
    outbox: row.outbox - Number(before.counts[index]?.outbox),
  })) }));
  assert.deepEqual(after.receipts.map(row => [row.update_id, row.goal_id, row.command_id]), [
    [101, first.target.goalId, telegramReviewCommandId(address.botId, 101)],
    [102, second.target.goalId, telegramReviewCommandId(address.botId, 102)],
  ]);
  assert.equal(execution.code, 0);
  assert.deepEqual(execution.result, { status: 'completed', offset: 0,
    dispositions: [{ updateId: 100, disposition: 'rejected', eventId: null },
      ...after.receipts.map(row => ({ updateId: row.update_id, disposition: 'command', eventId: row.event_id }))] });
  assert.deepEqual(after.counts, before.counts.map(row => ({
    ...row, events: row.events + 1, outbox: row.outbox + 1,
  })));
  const replay = await once(103, [wrongRef, v1ReviewCommand, other]);
  assert.deepEqual(replay, { ...execution, result: { ...execution.result, offset: 103 } });
  assert.deepEqual(await readback(address.botId), after);

  await fixture.advance('second');
  const botBUpdate = { ...other, update_id: 101, message: { ...other.message, text: '/goal-review@PartnerBot GoGo-BE#908' } };
  const botBExecution = await once(0, [botBUpdate], 'B');
  const botBState = await readback(botB);
  assert.deepEqual(botBState.receipts.map(row => [row.update_id, row.goal_id, row.event_id]), [
    [101, second.target.goalId, telegramReviewCommandId(botB, 101)],
  ]);
  assert.deepEqual(botBExecution, { code: 0, result: { status: 'completed', offset: 0,
    dispositions: [{ updateId: 101, disposition: 'command', eventId: botBState.receipts[0]?.event_id }] } });
  assert.deepEqual(botBState.counts, after.counts.map(row => row.goal_id === second.target.goalId
    ? { ...row, events: row.events + 1, outbox: row.outbox + 1 } : row));
  t.diagnostic(JSON.stringify({ botB: botBExecution, receipts: botBState.receipts }));

  const command = (update_id: number, message: Partial<typeof v1ReviewCommand.message> = {}) => ({
    ...v1ReviewCommand, update_id, message: { ...v1ReviewCommand.message, ...message },
  });
  async function callback(target: GoalPath, updateId: number, topic: number) {
    const { rows: [savedTicket] } = await withConnection(admin, sql => sql.query(
      'SELECT body FROM v2.owner_reviews WHERE (scope_id,goal_id)=($1,$2) ORDER BY sequence DESC LIMIT 1',
      [scopeKey(target.scope), target.goalId]));
    const ticket = ReviewTicket.parse(savedTicket?.body);
    const approve = ticket.buttons.find(button => button.kind === 'approve');
    assert.ok(approve);
    return { ...v1ReviewCallback, update_id: updateId,
      callback_query: { ...v1ReviewCallback.callback_query, data: ticket.reviewId + '.' + approve.token,
        message: { ...v1ReviewCallback.callback_query.message, message_thread_id: topic } } };
  }

  const beforeApprove = await readback(botB);
  const approval = await once(102, [await callback(second.target, 102, 302)], 'B');
  const approvalEvent = telegramReviewCommandId(botB, 102);
  assert.deepEqual(approval, { code: 0, result: { status: 'completed', offset: 102,
    dispositions: [{ updateId: 102, disposition: 'command', eventId: approvalEvent }] } }, 'F-03 valid callback');
  const approved = await readback(botB);
  assert.deepEqual(approved.receipts.at(-1), {
    bot_id: botB, update_id: 102, disposition: 'command', goal_id: second.target.goalId, command_id: approvalEvent, event_id: approvalEvent,
  });
  assert.deepEqual(approved.counts, beforeApprove.counts.map(row => row.goal_id === second.target.goalId
    ? { ...row, events: row.events + 1, outbox: row.outbox + 1 } : row));

  const { rows: approvals } = await withConnection(admin, sql => sql.query(
    "SELECT approval_id,body->>'decision' AS decision FROM v2.approvals WHERE (scope_id,goal_id)=($1,$2)",
    [scopeKey(second.target.scope), second.target.goalId]));
  assert.deepEqual(approvals, [{ approval_id: approvalEvent, decision: 'approve' }]);
  t.diagnostic(JSON.stringify({ label: 'F-03 valid callback', approval, receipt: approved.receipts.at(-1) }));

  const oldUpdate = await callback(first.target, 103, 301);
  await fixture.advance('first');
  const beforeRebind = await readback(address.botId);
  const inFlight = await request(103, 'A', { lookup: true });
  inFlight.reply(success(oldUpdate));
  assert.deepEqual(await inFlight.read(), { kind: 'after_binding_lookup' });
  await provision(admin, async sql => {
    const moved = await sql.query("UPDATE v2.telegram_bindings SET topic_id='306' WHERE binding_id='topic-301'");
    assert.equal(moved.rowCount, 1);
  });
  inFlight.closeInput();

  assert.deepEqual(await inFlight.read(), { kind: 'binding_fence_denied' });
  const stale = await result(inFlight, 4);
  assert.deepEqual(stale, rejectedResult(103, 103));
  await assertRejectedReceipt(address.botId, 103, 104);
  assert.deepEqual(await readback(address.botId), beforeRebind);
  t.diagnostic(JSON.stringify({ label: 'F-03 old callback fenced after lookup', botId: address.botId, updateId: 103, ...stale,
    events: 0, outbox: 0, outbound: 0 }));

  const newUpdate = command(104, { message_thread_id: 306 });
  const moved = await once(104, [oldUpdate, newUpdate]);
  const eventId = telegramReviewCommandId(address.botId, 104);
  const dispositions = [{ updateId: 103, disposition: 'rejected', eventId: null },
    { updateId: 104, disposition: 'command', eventId }];
  assert.deepEqual(moved, { code: 0, result: { status: 'completed', offset: 104, dispositions } }, 'F-01 rebind redelivery');
  await assertRejectedReceipt(address.botId, 103, 105);
  const rebound = await readback(address.botId);
  assert.deepEqual(rebound.receipts, [...beforeRebind.receipts, {
    bot_id: address.botId, update_id: 104, disposition: 'command', goal_id: first.target.goalId, command_id: eventId, event_id: eventId,
  }]);
  assert.deepEqual(rebound.counts, beforeRebind.counts.map(row => row.goal_id === first.target.goalId
    ? { ...row, events: row.events + 1, outbox: row.outbox + 1 } : row));
  assert.deepEqual(await once(105, [oldUpdate, newUpdate]), { code: 0, result: { status: 'completed', offset: 105, dispositions } });
  assert.deepEqual(await readback(address.botId), rebound);
  t.diagnostic(JSON.stringify({ label: 'F-01 rebind redelivery', ...moved, receipt: rebound.receipts.at(-1), events: 1, outbox: 1 }));

  // Hold the sender transaction at the fence while a separate provisioner tries the rebind.
  // The lock timeout proves the UPDATE had to wait, even if the test runner is busy.
  const oldCard = await callback(first.target, 105, 306);
  const held = await request(105, 'A', { fence: true });
  held.reply(success(newUpdate));
  assert.deepEqual(await held.read(), { kind: 'binding_fence_held' });
  const rebind = (sql: Sql) => sql.query(
    "UPDATE v2.telegram_bindings SET goal_id=$1,review_ref=$2 WHERE binding_id='topic-301'",
    [second.target.goalId, 'GoGo-BE#908']);
  try {
    await assert.rejects(provision(admin, async sql => {
      await sql.query("SET LOCAL lock_timeout = '300ms'");
      await rebind(sql);
    }), { code: '55P03' });
  } finally {
    held.closeInput();
  }
  assert.deepEqual(await result(held, 3), { code: 0, result: { status: 'completed', offset: 105,
    dispositions: [{ updateId: 104, disposition: 'command', eventId }] } });
  await provision(admin, async sql => assert.equal((await rebind(sql)).rowCount, 1));

  function rejectedResult(offset: number, updateId: number) {
    return { code: 0, result: { status: 'completed', offset,
      dispositions: [{ updateId, disposition: 'rejected', eventId: null }] } };
  }

  async function assertDenied(label: string, update: { update_id: number }, offset: number, bot = 'A') {
    const botId = bot === 'A' ? address.botId : botB;
    const previous = await readback(botId);
    assert.deepEqual(await once(offset, [update], bot), rejectedResult(offset, update.update_id), label);
    await assertRejectedReceipt(botId, update.update_id, update.update_id + 1);
    assert.deepEqual(await readback(botId), previous, label);
  }

  await assertDenied('old callback after same-topic rebind to a different Goal', oldCard, 105);
  await assertDenied('wrong receiving bot', command(103), 103, 'B');
  await assertDenied('topic unbound on receiving bot', command(104, { text: '/goal-review@PartnerBot ' + v1ReviewRef }), 104, 'B');
  await assertDenied('wrong Goal review ref', command(106, { message_thread_id: 306 }), 106);
  const withUsername = { id: Number(address.userId), is_bot: false, username: 'fixture_owner' };
  async function setOwnerActive(active: boolean) {
    await provision(admin, sql => sql.query('UPDATE v2.memberships SET active=$3 WHERE (scope_id,principal_id)=($1,$2)',
      [scopeKey(owner.principal.scope), owner.principal.subject.principalId, active]).then(result => assert.equal(result.rowCount, 1)));
  }
  await setOwnerActive(false);
  try {
    await assertDenied('revoked membership still in topic ACL', { ...other, update_id: 107 }, 107);
  } finally {
    await setOwnerActive(true);
  }
  await assertDenied('wrong chat', command(108, { chat: { id: -2002 }, message_thread_id: 306 }), 108);
  await assertDenied('wrong topic', command(109, { message_thread_id: 305 }), 109);
  await assertDenied('different numeric sender with Owner username', command(110, {
    from: { ...withUsername, id: 402 }, message_thread_id: 306,
  }), 110);
  await assertDenied('Product B binding', command(111, { message_thread_id: 303 }), 111);
  await assertDenied('Personal binding', command(112, { message_thread_id: 304 }), 112);
}
