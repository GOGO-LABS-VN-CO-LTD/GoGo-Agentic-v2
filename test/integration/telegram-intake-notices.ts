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
import { scopeKey, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionBroker, ConnectionPool, DenialAuthority, Sql } from '../../src/persistence/postgres.ts';
import { enqueueTelegramWorkflowNotice, pendingTelegramIntakeNotices, PostgresTelegramIntakeNotices }
  from '../../src/persistence/telegram-intake-notices.ts';
import { telegramPollOperator } from '../../src/entry/telegram-production-config.ts';
import { drainTelegramOutbox } from '../../src/telegram/outbox.ts';
import { TelegramPoll } from '../../src/persistence/telegram-poll.ts';
import type { TelegramBotTransport } from '../../src/telegram/get-updates.ts';
import { GoalOrder } from '../../src/temporal/store.ts';
import type { WorkflowNotice } from '../../src/temporal/store.ts';
import { gogo, grant, grantRef, productB } from '../contracts/fixtures.ts';
import { address } from '../fixtures/telegram-review.ts';
import { goalResource } from '../../src/persistence/ingress-policy.ts';
import { fixtureDeployment, provision, storeGrant } from './pg-fixture.ts';

// I6d 5c-2a (#574, tgp1b-i6d5c-shape.md test row "notice"; migration 0136) against real RLS: a workflow block notice on
// an intake Goal becomes one durable `status` row on the Goal's intake binding before the relay ACKs it, and the poll
// operator sends it once under the bot's poll lease. Telegram is faked; the control worker, the poll operator, the
// source event, the binding and every definer are real.
const controlWorker = 'tg-control-worker';
const rows = z.array(z.object({ sequence: z.string(), kind: z.string(), state: z.string(), binding_id: z.string(), topic_id: z.string(),
  event_id: z.string(), text: z.string(), message_id: z.string().nullable() }));

// `race`: concurrent migration-owner connections for the writers that must wait on a notice fence; the admin pool has one
// connection and observes them.
export async function telegramWorkflowNoticeCases(input: { admin: ConnectionPool; race: ConnectionPool; app: ConnectionPool; journal: DenialAuthority;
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
  const workerBroker = (externalId: string) => new PrincipalBroker(app, journal, policy,
    () => Promise.resolve({ channel: 'worker' as const, externalId, sessionId: externalId }));
  const service = workerBroker(controlWorker);
  const worker = await service.resolve(undefined, gogo);
  const commands = new Commands(service.transactions, { gate: new PolicyGate(service), grant: () => Promise.resolve(undefined) },
    input.goalArtifacts);
  const order = new GoalOrder(service.transactions, worker, gogo, commands);
  const receiver = telegramControlNoticeReceiver(service.transactions, worker, gogo);
  // F-27: the sender is the poll operator commissioned for (environment, Product, bot): its external identity is the
  // production one (telegramPollOperator), bound here to the fixture's poll service principal, for this bot and for
  // another bot of the same Product.
  const commissioned = (botId: string) => telegramPollOperator({ environmentId: fixtureDeployment.environmentId, scope: gogo,
    bot: { botId } } as never, scope).externalId;
  const foreignBot = String(BigInt(address.botId) + 1n);
  await provision(admin, async sql => {
    for (const botId of [address.botId, foreignBot]) {
      await sql.query(`INSERT INTO v2.identity_bindings (channel,external_digest,actor_id,scope_id,principal_id,epoch,active)
        SELECT channel,$1,actor_id,scope_id,principal_id,epoch,true FROM v2.identity_bindings
        WHERE channel='worker' AND external_digest=$2 AND scope_id=$3 AND active`, [sha256(commissioned(botId)), sha256('telegram-poll-service'), scope]);
    }
  });
  const pollAs = async (externalId: string) => {
    const brokered = workerBroker(externalId);
    return { broker: brokered, poll: new TelegramPoll(app, brokered.transactions, await brokered.resolve(undefined, gogo), address.botId) };
  };
  const { broker: operators, poll } = await pollAs(commissioned(address.botId));
  const operator = await operators.resolve(undefined, gogo);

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
  // F-28: Topics Telegram refuses with 400 (closed or deleted Topic).
  const refused = new Set<number>();
  const transport: TelegramBotTransport = request => {
    if (request.method !== 'sendMessage') return Promise.reject(new Error('fixture_unexpected_method'));
    const body = request.body as { message_thread_id: number; text: string };
    sends.push({ thread: body.message_thread_id, text: body.text });
    if (refused.has(body.message_thread_id)) {
      return Promise.resolve({ status: 400, body: { ok: false, error_code: 400, description: 'Bad Request: message thread not found' } });
    }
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
  assert.deepEqual(await drainTelegramControlNotices(poll, gogo, transport, gate), { sent: 1, halted: 0, held: 0 });
  assert.deepEqual(sends, [{ thread: 507, text: 'Goal đang bị chặn: GOAL_PERMANENT_FAILURE' }]);
  assert.deepEqual((await outbox(goal(507))).map(row => [row.state, row.message_id]), [['sent', '7001']]);
  assert.deepEqual(await drainTelegramControlNotices(poll, gogo, transport, gate), { sent: 0, halted: 0, held: 0 });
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
  const second = await block(goal(511));
  assert.equal(second.code, first.code);
  await assert.rejects(enqueueTelegramWorkflowNotice(service.transactions, worker, gogo, { ...first, path: second.path }),
    /telegram_notice_source/);
  assert.deepEqual([await outbox(second.path), (await outbox(first.path)).length], [[], 1]);

  // A copied Goal from another environment retains its source event and its local routing tuple.
  const sourceEnvironment = (environment: string) => withConnection(admin, async sql => {
    assert.equal((await sql.query(`UPDATE v2.goals SET body=jsonb_set(body,'{environmentId}',to_jsonb($3::text))
      WHERE (scope_id,goal_id)=($1,$2)`, [scope, second.path.goalId, environment])).rowCount, 1);
  });
  await sourceEnvironment('restore-fixture');
  try {
    await assert.rejects(enqueueTelegramWorkflowNotice(service.transactions, worker, gogo, second), /telegram_notice_source/);
    assert.deepEqual(await outbox(second.path), []);
  } finally { await sourceEnvironment(fixtureDeployment.environmentId); }
  assert.equal(await order.deliverNotice(goal(511), receiver), true);
  lost = true;
  await assert.rejects(drainTelegramControlNotices(poll, gogo, transport, gate), /telegram_delivery_unknown/);
  assert.deepEqual((await outbox(goal(511))).map(row => [row.state, row.message_id]), [['delivery_unknown', null]]);
  lost = false;
  assert.deepEqual(await drainTelegramControlNotices(poll, gogo, transport, gate), { sent: 0, halted: 0, held: 0 });
  assert.deepEqual(sends.map(send => send.thread), [507, 511]);
  // Record two reasoning events under the commissioned reasoning worker's own Goal grant.
  const reasoningHead = async (path: GoalPath) => {
    const broker = workerBroker('planning-worker');
    const reasoningWorker = await broker.resolve(undefined, gogo);
    const ref = grantRef('tg-reasoning-notice');
    const permission = grant(reasoningWorker.principal.subject, { version: 1, capabilityId: ref.grantId, action: 'record',
      purpose: 'reason', exportAllowed: false, resource: goalResource(path) }, ref.grantId);
    await provision(admin, sql => storeGrant(sql, { ...permission, kind: 'direct', grantor: owner.principal.subject,
      policyVersion: fixtureDeployment.rolePolicy.policyId, expiresAt: '2999-01-01T00:00:00Z' }, owner));
    const recorder = new Commands(broker.transactions, { gate: new PolicyGate(broker),
      grant: () => Promise.resolve(ref) }, input.goalArtifacts);
    for (const code of ['provider_busy', 'reconciliation_required']) {
      await recorder.recordReasoningNotice(reasoningWorker, path, { sequence: 1, attempt: randomUUID(), provider: 'codex', code });
    }
    const events = await withConnection(admin, async sql => (await sql.query(`SELECT n.code,o.event_id FROM v2.outbox o
      JOIN v2.reasoning_notices n USING (scope_id,goal_id,event_id)
      WHERE (o.scope_id,o.goal_id)=($1,$2) AND o.delivery_channel='reasoning-notice' ORDER BY o.sequence`, [scope, path.goalId])).rows);
    assert.deepEqual(events.map(row => row.code), ['provider_busy', 'reconciliation_required']);
    const code = 'GOAL_REASONING_RECONCILIATION_REQUIRED';
    await assert.rejects(enqueueTelegramWorkflowNotice(service.transactions, worker, gogo,
      { path, eventId: z.string().parse(events[0]?.event_id), code }), /telegram_notice_source/);
    assert.deepEqual(await outbox(path), []);
    assert.equal(await order.deliverNotice(path, receiver), true);
    assert.deepEqual((await outbox(path)).map(row => [row.sequence, row.event_id, row.text]),
      [['1', events[1]?.event_id, 'Goal đang bị chặn: ' + code]]);
  };
  await telegramWorkflowNoticeFenceCases({ admin, race: input.race, service, worker, order, receiver, poll, pollAs, commissioned, foreignBot, block, outbox,
    undelivered, sends, refused, transport, reasoningHead, create: input.create, goal });
}

type FenceInput = Readonly<{ admin: ConnectionPool; race: ConnectionPool; service: { transactions: ConnectionBroker }; worker: TenantContext; order: GoalOrder;
  receiver: ReturnType<typeof telegramControlNoticeReceiver>; poll: TelegramPoll;
  pollAs: (externalId: string) => Promise<{ poll: TelegramPoll }>; commissioned: (botId: string) => string;
  foreignBot: string; block: (path: GoalPath) => Promise<WorkflowNotice>;
  outbox: (path: GoalPath) => Promise<z.infer<typeof rows>>; undelivered: (path: GoalPath) => Promise<number>;
  sends: { thread: number; text: string }[]; refused: Set<number>; transport: TelegramBotTransport;
  reasoningHead: (path: GoalPath) => Promise<void>; create: (topic: number) => Promise<void>; goal: (topic: number) => GoalPath }>;

// tgp1b-i6d5c2a-review.md Q2: the fences of the notice path against concurrent writers, a foreign operator, a failed
// enqueue, a dead sender and a refused Topic. Races use a barrier inside the notice transaction (the Owner gate it
// reads before commit) and a writer on another connection (the `race` pool), observed waiting on its lock from the
// admin connection. The barrier is released before the 5 s authority bound (transactionIO) whatever was observed, and the
// observation is asserted after the release; nothing sleeps for an outcome.
async function telegramWorkflowNoticeFenceCases(input: FenceInput) {
  const { admin, race, service, worker, order, receiver, poll, block, outbox, undelivered, sends, transport, goal } = input;
  const scope = scopeKey(gogo);
  const open = () => Promise.resolve();
  const notice = async (topic: number) => {
    await input.create(topic);
    const queued = await block(goal(topic));
    assert.equal(await order.deliverNotice(goal(topic), receiver), true);
    return queued;
  };
  const states = async (topic: number) => (await outbox(goal(topic))).map(row => [row.state, row.message_id]);
  const threads = () => sends.map(send => send.thread);
  // The gate holds the n-th call (the one inside the dispatch transaction is the third of a Goal's pass) until released.
  const held = (at: number) => {
    let calls = 0;
    let release!: () => void;
    let reached!: () => void;
    const released = new Promise<void>(resolve => { release = resolve; });
    const arrived = new Promise<void>(resolve => { reached = resolve; });
    const gate = async () => { if (++calls === at) { reached(); await released; } };
    return { gate, arrived, release };
  };
  // A writer on a `race` connection is waiting on a lock (its statement carries the marker). Gives up once the writer
  // finished (it did not wait) or after 2 s, well inside the 5 s bound of the transaction the barrier holds.
  const waiting = async (marker: string, finished: () => boolean) => {
    const deadline = Date.now() + 2_000;
    while (!finished() && Date.now() < deadline) {
      const blocked = await withConnection(admin, async sql => Number((await sql.query(`SELECT count(*)::int AS n FROM pg_stat_activity
        WHERE datname=current_database() AND wait_event_type='Lock' AND query LIKE $1`, ['%' + marker + '%'])).rows[0]?.n));
      if (blocked > 0) return true;
      await new Promise(resolve => setTimeout(resolve, 10));
    }
    return false;
  };
  const route = (column: 'active' | 'owner_user_id', value: string | boolean, marker = 'notice-route-writer', on = admin) => provision(on,
    sql => sql.query(`/* ${marker} */ UPDATE v2.telegram_intake_routes SET ${column}=$3 WHERE scope_id=$1 AND bot_id=$2
      AND environment_id=$4`, [scope, address.botId, value, fixtureDeployment.environmentId]).then(() => undefined));
  const owner = await withConnection(admin, async sql => z.string().parse((await sql.query(`SELECT owner_user_id FROM v2.telegram_intake_routes
    WHERE scope_id=$1 AND bot_id=$2 AND environment_id=$3 AND active`, [scope, address.botId, fixtureDeployment.environmentId])).rows[0]?.owner_user_id));
  const binding = (path: GoalPath, change: string) => provision(admin, sql => sql.query(`UPDATE v2.telegram_bindings SET ${change}
    WHERE scope_id=$1 AND goal_id=$2`, [scope, path.goalId]).then(() => undefined));

  const observeWriter = async <T>(operation: Promise<T>, arrived: Promise<void>, release: () => void,
    marker: string, write: () => Promise<void>) => {
    let finished = false;
    let writer: Promise<void> | undefined;
    try {
      await Promise.race([arrived, operation.then(() => assert.fail('operation finished before barrier: ' + marker))]);
      writer = write().finally(() => { finished = true; });
      assert.equal(await Promise.race([waiting(marker, () => finished), writer.then(() => false)]), true,
        'statement must wait on the held lock: ' + marker);
      assert.equal(finished, false, 'statement finished before release: ' + marker);
    } finally {
      release();
      await Promise.allSettled([operation, writer]);
    }
    await writer;
    return operation;
  };
  // F-25, the notice transaction first: a route revoke waits for the dispatch check to commit, and the send goes out.
  await notice(513);
  const barrier = held(3);
  const drained = drainTelegramControlNotices(poll, gogo, transport, barrier.gate);
  const result = await observeWriter(drained, barrier.arrived, barrier.release, 'f25-route-revoke',
    () => route('active', false, 'f25-route-revoke', race));
  assert.deepEqual(result, { sent: 1, halted: 0, held: 0 });
  assert.equal(threads().at(-1), 513);
  await route('active', true);
  // The same on the enqueue: a route revoke waits for the producer's transaction to commit.
  await input.create(515);
  const queued = await block(goal(515));
  let enqueued!: () => void;
  let resume!: () => void;
  const inEnqueue = new Promise<void>(resolve => { enqueued = resolve; });
  const resumed = new Promise<void>(resolve => { resume = resolve; });
  const producer = service.transactions.run(worker, { purpose: 'jobs', action: 'read' }, async sql => {
    await sql.query('SELECT v2.enqueue_telegram_workflow_notice($1,$2,$3,$4)', [scope, goal(515).goalId, queued.eventId, queued.code]);
    enqueued();
    await resumed;
  });
  await observeWriter(producer, inEnqueue, resume, 'f25-owner-change',
    () => route('owner_user_id', '9' + owner.slice(1), 'f25-owner-change', race));
  // The Owner change committed first (only the route changed, the binding did not): no enqueue, no dispatch.
  await assert.rejects(enqueueTelegramWorkflowNotice(service.transactions, worker, gogo, queued).then(() => 'enqueued'), /telegram_notice_unbound/);
  const before = sends.length;
  assert.deepEqual(await drainTelegramControlNotices(poll, gogo, transport, open), { sent: 0, halted: 0, held: 0 });
  assert.equal(sends.length, before);
  assert.deepEqual(await states(515), [['pending', null]]);
  await route('owner_user_id', owner);
  assert.deepEqual(await drainTelegramControlNotices(poll, gogo, transport, open), { sent: 1, halted: 0, held: 0 });
  assert.equal(threads().at(-1), 515);

  // F-26: the binding lost after the claim and before the dispatch check: nothing is sent, the row returns to pending;
  // the same pin restored sends it once; a binding moved to another Topic never sends it there.
  const claimedThen = async (topic: number, change: string) => {
    const [pinned] = await pendingTelegramIntakeNotices(poll, gogo, '');
    assert.ok(pinned && pinned.path.goalId === goal(topic).goalId);
    const store = new PostgresTelegramIntakeNotices(poll, pinned);
    const racing = { head: () => store.head(), canDispatch: (event: string, gate: () => Promise<void>) => store.canDispatch(event, gate),
      finish: (...args: Parameters<typeof store.finish>) => store.finish(...args),
      start: async (position: number) => { const attempt = await store.start(position); await binding(goal(topic), change); return attempt; } };
    return drainTelegramOutbox(racing, transport, { chatId: pinned.chatId, topicId: pinned.topicId }, open);
  };
  await notice(519);
  const count = sends.length;
  assert.deepEqual(await claimedThen(519, 'active=false'), { sent: [], halted: null, deferred: 1 });
  assert.equal(sends.length, count);
  assert.deepEqual(await states(519), [['pending', null]]);
  await binding(goal(519), 'active=true');
  assert.deepEqual(await drainTelegramControlNotices(poll, gogo, transport, open), { sent: 1, halted: 0, held: 0 });
  assert.deepEqual([threads().slice(count), await states(519)], [[519], [['sent', String(7000 + sends.length)]]]);
  await notice(521);
  assert.deepEqual(await claimedThen(521, "topic_id='5210'"), { sent: [], halted: null, deferred: 1 });
  assert.deepEqual(await drainTelegramControlNotices(poll, gogo, transport, open), { sent: 0, halted: 1, held: 0 });
  assert.deepEqual([threads().includes(5210), await states(521)], [false, [['pending', null]]]);
  // The pin restored (the binding back on its Topic): sent once there.
  await binding(goal(521), "topic_id='521'");
  assert.deepEqual(await drainTelegramControlNotices(poll, gogo, transport, open), { sent: 1, halted: 0, held: 0 });
  assert.equal(threads().at(-1), 521);

  // F-27: an operator commissioned for another bot of the Product, paired with this bot, reads, claims, dispatches and
  // finishes nothing of this bot's, and does not turn its 'sending' row into delivery_unknown. This bot's commissioned
  // operator is the positive control.
  await notice(523);
  const [own] = await pendingTelegramIntakeNotices(poll, gogo, '');
  assert.ok(own && own.path.goalId === goal(523).goalId);
  const mine = new PostgresTelegramIntakeNotices(poll, own);
  const head = await mine.head();
  assert.ok(head?.state === 'pending');
  const attempt = await mine.start(head.sequence);
  assert.ok(attempt);
  for (const foreign of [input.commissioned(input.foreignBot), 'telegram-poll-service']) {
    const { poll: other } = await input.pollAs(foreign);
    const theirs = new PostgresTelegramIntakeNotices(other, own);
    await assert.rejects(pendingTelegramIntakeNotices(other, gogo, ''), /telegram_notice_sender/, foreign);
    await assert.rejects(theirs.head(), /telegram_notice_sender/, foreign);
    await assert.rejects(other.withBot((sql: Sql) => sql.query('SELECT v2.start_telegram_intake_notice($1,$2,$3,$4,$5,$6)',
      [scope, own.path.goalId, own.bindingId, own.chatId, own.topicId, head.sequence])), /telegram_notice_sender/, foreign);
    await assert.rejects(other.withBot((sql: Sql) => sql.query('SELECT v2.telegram_intake_notice_dispatch($1,$2,$3,$4,$5,$6,$7,$8)',
      [scope, own.path.goalId, own.bindingId, own.chatId, own.topicId, head.sequence, head.eventId, attempt])), /telegram_notice_sender/, foreign);
    await assert.rejects(theirs.finish(head.sequence, attempt, { kind: 'sent', messageId: 1 }), /telegram_notice_sender/, foreign);
    const seen: number = await other.withBot((sql: Sql) => sql.query(`SELECT payload FROM v2.telegram_outbox WHERE scope_id=$1 AND goal_id=$2`,
      [scope, own.path.goalId])).then(result => result.rows.length, () => 0);
    assert.equal(seen, 0, foreign);
  }
  assert.deepEqual(await states(523), [['sending', null]]);
  await mine.finish(head.sequence, attempt, { kind: 'released' });
  assert.deepEqual(await drainTelegramControlNotices(poll, gogo, transport, open), { sent: 1, halted: 0, held: 0 });
  assert.equal(threads().at(-1), 523);

  // The producer: another purpose or another Product is refused; nothing is written.
  await input.create(525);
  const source = await block(goal(525));
  await assert.rejects(service.transactions.run(worker, { purpose: 'command', action: 'read' }, sql => sql.query(
    'SELECT v2.enqueue_telegram_workflow_notice($1,$2,$3,$4)', [scope, goal(525).goalId, source.eventId, source.code])), /telegram_notice_producer/);
  await assert.rejects(service.transactions.run(worker, { purpose: 'jobs', action: 'read' }, sql => sql.query(
    'SELECT v2.enqueue_telegram_workflow_notice($1,$2,$3,$4)', [scopeKey(productB), goal(525).goalId, source.eventId, source.code])),
  /telegram_notice_producer/);
  // A fault after the insert and before the commit leaves no row and the event unacknowledged upstream.
  await assert.rejects(order.deliverNotice(goal(525), async delivered => {
    await service.transactions.run(worker, { purpose: 'jobs', action: 'read' }, async sql => {
      await sql.query('SELECT v2.enqueue_telegram_workflow_notice($1,$2,$3,$4)', [scope, goal(525).goalId, delivered.eventId, delivered.code]);
      throw new Error('fixture_fault_before_commit');
    });
  }), /fixture_fault_before_commit/);
  assert.deepEqual([await outbox(goal(525)), await undelivered(goal(525))], [[], 1]);
  // Two retries of the same event converge on one row and one sequence.
  const [left, right] = await Promise.all([enqueueTelegramWorkflowNotice(service.transactions, worker, gogo, source),
    enqueueTelegramWorkflowNotice(service.transactions, worker, gogo, source)]);
  assert.deepEqual([left, right, (await outbox(goal(525))).length], [left, left, 1]);
  assert.equal(await order.deliverNotice(goal(525), receiver), true);
  assert.deepEqual(await drainTelegramControlNotices(poll, gogo, transport, open), { sent: 1, halted: 0, held: 0 });

  // Another attempt neither dispatches nor finishes the claim; once its holder is gone, the next pass under the lease
  // records the orphan 'sending' row as delivery_unknown and sends nothing.
  await input.create(527);
  await input.reasoningHead(goal(527));
  const successor = await block(goal(527));
  assert.equal(await order.deliverNotice(goal(527), receiver), true);
  const preseeded = await outbox(goal(527));
  assert.deepEqual(preseeded.map(row => [row.sequence, row.state]), [['1', 'pending'], ['2', 'pending']]);
  assert.equal(preseeded[1]?.event_id, successor.eventId);
  await poll.exclusive(async () => {
    await assert.rejects(poll.exclusive(open), /telegram_poll_busy/);
    const [dead] = await pendingTelegramIntakeNotices(poll, gogo, '');
    assert.ok(dead && dead.path.goalId === goal(527).goalId);
    const holder = new PostgresTelegramIntakeNotices(poll, dead);
    const row = await holder.head();
    assert.ok(row?.state === 'pending');
    const claim = await holder.start(row.sequence);
    assert.ok(claim);
    const stranger = randomUUID();
    const dispatched = await poll.withBot((sql: Sql) => sql.query('SELECT v2.telegram_intake_notice_dispatch($1,$2,$3,$4,$5,$6,$7,$8) AS allowed',
      [scope, dead.path.goalId, dead.bindingId, dead.chatId, dead.topicId, row.sequence, row.eventId, stranger]));
    assert.equal(dispatched.rows[0]?.allowed, false);
    await assert.rejects(new PostgresTelegramIntakeNotices(poll, dead).finish(row.sequence, stranger, { kind: 'sent', messageId: 1 }),
      /telegram_outbox_claim_lost/);
    assert.deepEqual(await states(527), [['sending', null], ['pending', null]]);
  });
  const quiet = sends.length;
  for (const pass of ['recover orphan', 'retry with pending successor']) {
    assert.deepEqual(await drainTelegramControlNotices(poll, gogo, transport, open), { sent: 0, halted: 1, held: 0 }, pass);
    assert.deepEqual([sends.length, await states(527)], [quiet, [['delivery_unknown', null], ['pending', null]]], pass);
  }

  // F-28: Telegram refuses the Topic of the first Goal in the pass; the next Goal is still sent, the refused row stays
  // pending with no message ID; a closed gate stops both.
  await notice(529);
  await notice(531);
  const [first, second] = [529, 531].sort((a, b) => goal(a).goalId.localeCompare(goal(b).goalId)) as [number, number];
  input.refused.add(first);
  assert.deepEqual(await drainTelegramControlNotices(poll, gogo, transport, open), { sent: 1, halted: 1, held: 1 });
  assert.deepEqual([await states(first), (await states(second))[0]?.[0]], [[['pending', null]], 'sent']);
  const closed = sends.length;
  await assert.rejects(drainTelegramControlNotices(poll, gogo, transport, () => Promise.reject(new Error('telegram_gate_closed'))),
    /telegram_gate_closed/);
  assert.equal(sends.length, closed);
  input.refused.delete(first);
  assert.deepEqual(await drainTelegramControlNotices(poll, gogo, transport, open), { sent: 1, halted: 1, held: 0 });
  assert.deepEqual(await states(first), [['sent', String(7000 + sends.length)]]);

  // A route replacement commits while the producer is waiting for A's shared lock. Its final read sees active B,
  // which was absent from the lock scan. Only a new transaction may use B.
  await input.create(533);
  const replacementSource = await block(goal(533));
  const swap = held(1);
  const replacementId = randomUUID();
  const originalId = await withConnection(admin, async sql => z.string().parse((await sql.query(
    'SELECT route_id FROM v2.telegram_intake_routes WHERE (environment_id,bot_id,scope_id)=($1,$2,$3) AND active',
    [fixtureDeployment.environmentId, address.botId, scope])).rows[0]?.route_id));
  const replacing = provision(race, async sql => {
    assert.equal((await sql.query('UPDATE v2.telegram_intake_routes SET active=false WHERE route_id=$1 AND active',
      [originalId])).rowCount, 1);
    await sql.query(`INSERT INTO v2.telegram_intake_routes
      (route_id,environment_id,bot_id,chat_id,scope_id,owner_user_id,repository,base_ref,allowed_paths)
      SELECT $2,environment_id,bot_id,chat_id,scope_id,owner_user_id,repository,base_ref,allowed_paths
      FROM v2.telegram_intake_routes WHERE route_id=$1`, [originalId, replacementId]);
    await swap.gate();
  });
  try {
    await observeWriter(replacing, swap.arrived, swap.release, 'f25-replaced-route', async () => {
      const result = await service.transactions.run(worker, { purpose: 'jobs', action: 'read' }, sql => sql.query(
        '/* f25-replaced-route */ SELECT v2.enqueue_telegram_workflow_notice($1,$2,$3,$4) AS sequence',
        [scope, replacementSource.path.goalId, replacementSource.eventId, replacementSource.code]));
      assert.deepEqual(result.rows, [{ sequence: null }]);
    });
    assert.deepEqual(await outbox(goal(533)), []);
    assert.equal(await enqueueTelegramWorkflowNotice(service.transactions, worker, gogo, replacementSource), 1);
  } finally {
    await withConnection(admin, client => transaction(client, async sql => {
      await sql.query('DELETE FROM v2.telegram_intake_routes WHERE route_id=$1', [replacementId]);
      await sql.query('UPDATE v2.telegram_intake_routes SET active=true WHERE route_id=$1', [originalId]);
    }));
  }
}
