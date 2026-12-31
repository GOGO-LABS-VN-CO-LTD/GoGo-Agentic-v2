import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import { sha256 } from '../../src/contracts/digests.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import type { GoalPath } from '../../src/contracts/scope.ts';
import { drainTelegramControlNotices, telegramControlNoticeReceiver } from '../../src/entry/telegram-control-notices.ts';
import { Commands, workflowKey } from '../../src/persistence/commands.ts';
import type { GoalArtifactIntake } from '../../src/persistence/commands.ts';
import { PolicyGate, PrincipalBroker } from '../../src/persistence/policy.ts';
import { scopeKey, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, DenialAuthority } from '../../src/persistence/postgres.ts';
import { enqueueTelegramWorkflowNotice } from '../../src/persistence/telegram-intake-notices.ts';
import { TelegramPoll } from '../../src/persistence/telegram-poll.ts';
import type { TelegramBotTransport } from '../../src/telegram/get-updates.ts';
import { GoalOrder } from '../../src/temporal/store.ts';
import type { WorkflowNotice } from '../../src/temporal/store.ts';
import { gogo } from '../contracts/fixtures.ts';
import { address } from '../fixtures/telegram-review.ts';
import { fixtureDeployment, provision } from './pg-fixture.ts';

// I6d 5c-2a (#574, tgp1b-i6d5c-shape.md test row "notice"; migration 0136) against real RLS: a workflow block notice on
// an intake Goal becomes one durable `status` row on the Goal's intake binding before the relay ACKs it, and the poll
// operator sends it once under the bot's poll lease. Telegram is faked; the control worker, the poll operator, the
// source event, the binding and every definer are real.
const controlWorker = 'tg-control-worker';
const rows = z.array(z.object({ sequence: z.string(), kind: z.string(), state: z.string(), binding_id: z.string(), topic_id: z.string(),
  event_id: z.string(), text: z.string(), message_id: z.string().nullable() }));

export async function telegramWorkflowNoticeCases(input: { admin: ConnectionPool; app: ConnectionPool; journal: DenialAuthority;
  owner: TenantContext; goalArtifacts: GoalArtifactIntake; goal: (topic: number) => GoalPath; create: (topic: number) => Promise<void> }) {
  const { admin, app, journal, owner, goal } = input;
  const scope = scopeKey(gogo);
  await provision(admin, async sql => {
    await sql.query(`INSERT INTO v2.memberships (scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
      VALUES ($1,$2,$2,'service',$3,ARRAY['command','jobs']::v2.id[],ARRAY['read','goal_read','command','jobs'])`,
    [scope, controlWorker, owner.scopeEpoch]);
    await sql.query(`INSERT INTO v2.identity_bindings (channel,external_digest,actor_id,scope_id,principal_id,epoch,active)
      VALUES ('worker',$1,$2,$3,$2,$4,true)`, [sha256(controlWorker), controlWorker, scope, owner.scopeEpoch]);
  });
  const policy = { environmentId: fixtureDeployment.environmentId, rolePolicy: fixtureDeployment.rolePolicy };
  const service = new PrincipalBroker(app, journal, policy, () => Promise.resolve({ channel: 'worker' as const, externalId: controlWorker,
    sessionId: controlWorker }));
  const worker = await service.resolve(undefined, gogo);
  const commands = new Commands(service.transactions, { gate: new PolicyGate(service), grant: () => Promise.resolve(undefined) },
    input.goalArtifacts);
  const order = new GoalOrder(service.transactions, worker, gogo, commands);
  const receiver = telegramControlNoticeReceiver(service.transactions, worker, gogo);
  const operators = new PrincipalBroker(app, journal, policy, () => Promise.resolve({ channel: 'worker' as const,
    externalId: 'telegram-poll-service', sessionId: 'telegram-poll-service' }));
  const operator = await operators.resolve(undefined, gogo);
  const poll = new TelegramPoll(app, operators.transactions, operator, address.botId);

  const outbox = (path: GoalPath) => withConnection(admin, async sql => rows.parse((await sql.query(`SELECT sequence::text,kind,state,
      binding_id,topic_id,event_id,payload->>'text' AS text,message_id::text FROM v2.telegram_outbox WHERE scope_id=$1 AND goal_id=$2
      ORDER BY sequence`, [scope, path.goalId])).rows));
  const undelivered = (path: GoalPath) => withConnection(admin, async sql => Number((await sql.query(`SELECT count(*)::int AS n
      FROM v2.outbox WHERE scope_id=$1 AND goal_id=$2 AND delivery_channel='workflow-notice' AND delivered_at IS NULL`,
  [scope, path.goalId])).rows[0]?.n));
  // The real producer of a block notice: the control worker records the workflow block on the Goal.
  const block = async (path: GoalPath) => {
    assert.equal(await order.block({ goal: workflowKey(fixtureDeployment.environmentId, path), lineage: randomUUID() },
      { id: randomUUID(), reason: 'GOAL_PERMANENT_FAILURE' }), 'recorded');
    const event = await withConnection(admin, async sql => z.string().parse((await sql.query(`SELECT event_id FROM v2.outbox
      WHERE scope_id=$1 AND goal_id=$2 AND delivery_channel='workflow-notice' ORDER BY sequence DESC LIMIT 1`,
    [scope, path.goalId])).rows[0]?.event_id));
    return { path, eventId: event, code: 'GOAL_PERMANENT_FAILURE' } satisfies WorkflowNotice;
  };
  const sends: { thread: number; text: string }[] = [];
  let lost = false;
  const transport: TelegramBotTransport = request => {
    if (request.method !== 'sendMessage') return Promise.reject(new Error('fixture_unexpected_method'));
    const body = request.body as { message_thread_id: number; text: string };
    sends.push({ thread: body.message_thread_id, text: body.text });
    // The request reached Telegram and its reply was lost.
    if (lost) return Promise.reject(new Error('fixture_reply_lost'));
    return Promise.resolve({ status: 200, body: { ok: true, result: { message_id: 7000 + sends.length } } });
  };
  const gate = () => Promise.resolve();

  // Positive: the relay ACKs only after the durable row; the row is the Goal's intake binding, its Topic and code.
  await input.create(507);
  const first = await block(goal(507));
  assert.equal(await undelivered(goal(507)), 1);
  assert.equal(await order.deliverNotice(goal(507), receiver), true);
  assert.equal(await undelivered(goal(507)), 0);
  const binding = 'g5-telegram-intake-goal-' + sha256(`${scope}\n${goal(507).goalId}`);
  assert.deepEqual(await outbox(goal(507)), [{ sequence: '1', kind: 'status', state: 'pending', binding_id: binding, topic_id: '507',
    event_id: first.eventId, text: 'Goal đang bị chặn: GOAL_PERMANENT_FAILURE', message_id: null }]);
  // A retry after the enqueue committed (a lost ACK to the relay) finds the same row.
  assert.equal(await enqueueTelegramWorkflowNotice(service.transactions, worker, gogo, first), 1);
  assert.equal((await outbox(goal(507))).length, 1);
  // Another code for the event, an event that is no notice, or another caller: refused, nothing written.
  await assert.rejects(enqueueTelegramWorkflowNotice(service.transactions, worker, gogo, { ...first, code: 'GOAL_INVALID_INPUT' }),
    /telegram_notice_source/);
  const created = await withConnection(admin, async sql => z.string().parse((await sql.query(`SELECT event_id FROM v2.outbox
    WHERE scope_id=$1 AND goal_id=$2 ORDER BY sequence LIMIT 1`, [scope, goal(507).goalId])).rows[0]?.event_id));
  await assert.rejects(enqueueTelegramWorkflowNotice(service.transactions, worker, gogo, { ...first, eventId: created }),
    /telegram_notice_source/);
  await assert.rejects(enqueueTelegramWorkflowNotice(operators.transactions, operator, gogo, first), /telegram_notice_producer/);
  assert.equal((await outbox(goal(507))).length, 1);

  // The poll operator sends it once, to the Goal's Topic, and records the message ID; a second pass sends nothing.
  assert.deepEqual(await drainTelegramControlNotices(poll, gogo, transport, gate), { sent: 1, halted: 0 });
  assert.deepEqual(sends, [{ thread: 507, text: 'Goal đang bị chặn: GOAL_PERMANENT_FAILURE' }]);
  assert.deepEqual((await outbox(goal(507))).map(row => [row.state, row.message_id]), [['sent', '7001']]);
  assert.deepEqual(await drainTelegramControlNotices(poll, gogo, transport, gate), { sent: 0, halted: 0 });
  assert.equal(sends.length, 1);

  // Binding lost before the enqueue: nothing is written and the relay does not ACK the event.
  await input.create(509);
  const orphan = await block(goal(509));
  await provision(admin, sql => sql.query('UPDATE v2.telegram_bindings SET active=false WHERE scope_id=$1 AND goal_id=$2',
    [scope, goal(509).goalId]).then(() => undefined));
  await assert.rejects(order.deliverNotice(goal(509), receiver), /telegram_notice_unbound/);
  assert.equal(await undelivered(goal(509)), 1);
  assert.deepEqual(await outbox(goal(509)), []);
  assert.equal(orphan.path.goalId, goal(509).goalId);

  // The Telegram reply is lost after the request left: delivery_unknown, and no later pass sends it again.
  await input.create(511);
  await block(goal(511));
  assert.equal(await order.deliverNotice(goal(511), receiver), true);
  lost = true;
  await assert.rejects(drainTelegramControlNotices(poll, gogo, transport, gate), /telegram_delivery_unknown/);
  assert.deepEqual((await outbox(goal(511))).map(row => [row.state, row.message_id]), [['delivery_unknown', null]]);
  lost = false;
  assert.deepEqual(await drainTelegramControlNotices(poll, gogo, transport, gate), { sent: 0, halted: 0 });
  assert.deepEqual(sends.map(send => send.thread), [507, 511]);
}
