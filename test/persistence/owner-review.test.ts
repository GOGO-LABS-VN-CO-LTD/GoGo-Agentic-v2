import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import type { Client } from '@temporalio/client';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import { recordOwnerDecision } from '../../src/contracts/admission.ts';
import { planBytes, planDigest } from '../../src/contracts/digests.ts';
import { reviewButtons, reviewFacts } from '../../src/planning/owner-review.ts';
import { gogoGoal, telegramReview } from '../../src/planning/review-ingress.ts';
import type { TelegramReviewGateway } from '../../src/planning/review-ingress.ts';
import { address, RecordingTelegram, replaySession } from '../fixtures/telegram-review.ts';
import { authenticate, decisionAuthority, end, epoch, evidence, gogo, now, owner, personal, planAuthority, planPath, session } from '../contracts/fixtures.ts';
import type { Callback } from '../../src/contracts/domain.ts';
import { independentCritique } from '../fixtures/critique.ts';

import { telegramOnce, telegramReport } from '../../src/entry/telegram.ts';
import { sendTopicReply } from '../../src/telegram/get-updates.ts';
import { Commands, claimNext } from '../../src/persistence/commands.ts';
import type { Command } from '../../src/persistence/commands.ts';
import { PolicyGate, PrincipalBroker } from '../../src/persistence/policy.ts';
import { rolePolicyDigest } from '../../src/contracts/policy.ts';
import { migrations, scopeKey } from '../../src/persistence/postgres.ts';
import type { Connection } from '../../src/persistence/postgres.ts';
import { fixtureDeployment } from '../integration/pg-fixture.ts';
import { LegacyCommandsFixture, LegacyGoalIngressFixture } from '../fixtures/legacy-ingress.ts';
import { emptyGoalIntake } from '../fixtures/goal-artifacts.ts';
import { v1ReviewCallback, v1ReviewCommand, v1ReviewRef } from '../fixtures/telegram-review.ts';

const path = { scope: gogo, goalId: planPath.goalId };
const cli = authenticate('owner');
const ticket = 'c497a8bb-91ed-4b36-ae6c-dc0faa0e22c2';
const plan = planAuthority().plan;
const digest = planDigest(plan);

void test('V2-011 the review card uses stored facts, independent reviewers and the exact plan code', () => {
  const critiques = independentCritique(plan).flatMap(entry => entry.kind === 'verdict' ? [entry.critique] : []);
  const facts = reviewFacts({ version: 1, path, environmentId: 'fixture', objective: 'Review the example change',
    owner, phase: 'awaiting_approval', workflowSequence: 2, projectionLag: 0, createdAt: now },
  plan, null, critiques);
  assert.deepEqual(Object.keys(facts), ['title', 'repository', 'branch', 'pic', 'reviewer', 'description', 'goal', 'note', 'approvalCode']);
  assert.equal(facts.approvalCode, digest.slice(0, 12));
  assert.deepEqual(facts.note.estimate, plan.planning.estimate);
  assert.deepEqual(facts.reviewer.map(entry => entry.servedModel), critiques.map(entry => entry.servedModel));
});

void test('V2-011 replay Gateway routes approve and reject only after verified dispatch', async () => {
  const [approve, reject] = reviewButtons(undefined, null, null, false);
  assert.ok(approve && reject);
  const gateway = new RecordingTelegram(replaySession(cli, path));
  const received: unknown[] = [];
  const submit = {
    authorizeTelegram: () => Promise.resolve(),
    open: () => assert.fail('unexpected review'),
    status: () => assert.fail('unexpected status'),
    respond(context: typeof cli, ...args: unknown[]) {
      received.push([context.channel, context.principal.subject, ...args]);
      return Promise.reject(new Error('fixture_dispatched'));
    },
  };
  for (const { kind, token } of [approve, reject]) {
    const update = { path, address, verified: true, input: {
      command: '/goal-' + kind, callbackData: `${ticket}.${token}`, response: { kind },
    } };
    await assert.rejects(telegramReview(submit, gateway, update), /fixture_dispatched/);
    await assert.rejects(telegramReview(submit, gateway, { ...update, verified: false }), /unverified_telegram_delivery/);
    await assert.rejects(telegramReview(submit, gateway, {
      ...update, input: { ...update.input, callbackData: update.input.callbackData.slice(0, -1) },
    }), /invalid_review_callback/);
  }
  assert.deepEqual(received, [approve, reject].map(({ kind, token }) =>
    ['gogo_telegram', owner, path, ticket, { kind }, { kind: 'telegram', token }]));
  assert.throws(() => createTrustedAdapter(() => ({ ...session(owner, personal, 'owner'), channel: 'gogo_telegram',
    telegram: address }), gogo)(null), /invalid_principal_binding/);
});

void test('Telegram gateway update IDs preserve the status and review command contracts', async t => {
  const context = replaySession(cli, path)(address);
  const status = { phase: 'awaiting_approval' as const, revision: 2, scopeEpoch: epoch, plan: null };
  const card = { reviewId: ticket, taskId: null, confirmationDigest: null, expiresAt: end, status, question: null, buttons: [] };
  const reviews = {
    authorizeTelegram: () => Promise.resolve(),
    open: () => Promise.resolve(card),
    status: () => Promise.resolve(status),
    respond: () => assert.fail('unexpected response'),
    replayTelegram: () => Promise.resolve({
      event: { version: 1 as const, kind: 'goal_phase' as const, eventId: ticket, commandId: ticket, correlationId: ticket,
        path, sequence: 2, scopeEpoch: epoch, occurredAt: now, reference: { evidenceId: ticket, revision: 1, digest } },
      card,
    }),
  };
  const gateway: TelegramReviewGateway<string> = {
    verify: command => Promise.resolve({ context, path, input: { command }, updateId: 101 }),
    send: () => assert.fail('unexpected send'),
  };
  await t.test('/goal-status returns the status', async () => {
    assert.deepEqual(await telegramReview(reviews, gateway, '/goal-status'), status);
  });
  await t.test('/goal-review returns the card directly', async () => {
    assert.deepEqual(await telegramReview(reviews, gateway, '/goal-review'), card);
  });
});

void test('V2-011 CLI confirmation takes a full digest and node approvals use their separate lane', async () => {
  const received: unknown[] = [];
  const submit = {
    open: () => assert.fail('unexpected review'),
    status: () => assert.fail('unexpected status'),
    respond(_context: typeof cli, ...args: unknown[]) {
      received.push(args);
      return Promise.reject(new Error('fixture_dispatched'));
    },
  };
  assert.throws(() => gogoGoal(submit, cli, ['approve', path.goalId, ticket, digest.slice(0, 12)]));
  for (const verb of ['approve', 'approve-node']) {
    await assert.rejects(gogoGoal(submit, cli, [verb, path.goalId, ticket, digest]), /fixture_dispatched/);
  }
  assert.deepEqual(received, [false, true].map(task => [path, ticket, { kind: 'approve' }, { kind: 'cli', digest, task }]));
});

void test('V2-011 a model worker using the Owner subject and session still cannot author approval', () => {
  const worker = createTrustedAdapter(() => ({ ...session(owner, gogo, 'owner'), channel: 'worker' }))(null);
  const live = planAuthority();
  const callback: Callback = { version: 1, action: 'approve', path: live.plan.path, callbackId: 'test-owner-callback',
    taskId: null, executionRunId: null, subject: owner, sessionId: cli.sessionId, expiresAt: end, planDigest: digest,
    scopeEpoch: epoch, expectedRevision: live.revision };
  assert.throws(() => recordOwnerDecision(worker, callback, decisionAuthority(live, callback)), /current_owner_required/);
});

void test('F-01 telegramOnce waits for Owner constraint text', async t => {
  const context = replaySession(cli, path)(address);
  const buttons = reviewButtons(undefined, null, null, false);
  const card = { reviewId: ticket, owner, sessionId: context.sessionId, membershipEpoch: epoch,
    telegram: address, commandRevision: 3, scopeEpoch: plan.scopeEpoch, expiresAt: end, runApprovalId: null, question: null,
    plan: { path: plan.path, digest, revision: plan.revision, manifestDigest: digest, confirmationDigest: digest, taskId: null },
    buttons };
  const goal = { version: 1, path, environmentId: fixtureDeployment.environmentId, objective: 'Review the plan',
    owner, phase: 'awaiting_approval', workflowSequence: 3, projectionLag: 0, createdAt: now };
  const connection: Connection = {
    release() {},
    query(statement, parameters) {
      const rows = statement.startsWith('SELECT pg_try_advisory_lock') ? [{ acquired: true }]
        : statement.includes('v2.resolve_principal') ? [{ scope_id: scopeKey(gogo), actor_id: owner.actorId,
          principal_id: owner.principalId, role: parameters?.[0] === 'worker' ? 'service' : 'owner', epoch }]
        : statement.includes('v2.policy_facts') ? [{ environment_id: fixtureDeployment.environmentId,
          policy_digest: rolePolicyDigest(fixtureDeployment.rolePolicy) }]
        : statement.includes('v2.lock_open_gate') ? [{ ready: true }]
        : statement.includes('v2.telegram_poll_operator') ? [{ allowed: true }]
        : statement.includes('RETURNING next_offset') ? [{ next_offset: 0, epoch: '1', generation: '0' }]
        : statement.includes('v2.finish_telegram_poll') ? [{ finished: true }]
        : statement.includes('FROM v2.telegram_bindings') ? [{ binding_id: 'fixture-topic', goal_id: path.goalId, review_ref: v1ReviewRef }]
        : statement.includes('FROM v2.goals') ? [{ owner_actor: owner.actorId, owner_id: owner.principalId }]
        : statement.includes('FROM v2.goal_heads') ? [{ revision: 3, sequence: 3, scope_epoch: plan.scopeEpoch,
          plan_id: plan.path.planId, admission_open: false, workflow_phase: 'awaiting_approval' }]
        : statement.includes('FROM v2.owner_reviews') ? [{ body: card }]
        : statement.includes('FROM v2.plan_versions') ? [{ plan, goal, digest, canonical_bytes: planBytes(plan) }]
        : [];
      return Promise.resolve({ rows, rowCount: rows.length || Number(statement.startsWith('UPDATE v2.telegram_polls')) });
    },
  };
  const operations: string[] = [];
  t.mock.method(PolicyGate.prototype, 'authorize', () => Promise.resolve());
  const submitted: Command[] = [];
  t.mock.method(Commands.prototype, 'executeTelegramReview', (_context: unknown, command: Command) => {
    submitted.push(command);
    return Promise.resolve({ eventId: command.eventId });
  });
  const reject = buttons.find(button => button.kind === 'reject')!;
  const changes = buttons.find(button => button.kind === 'request_changes')!;
  const callback = (token: string) => ({ ...v1ReviewCallback,
    callback_query: { ...v1ReviewCallback.callback_query, data: ticket + '.' + token } });
  const replies: string[] = [];
  const poll = (update: unknown) => telegramOnce({
    pool: { connect: () => Promise.resolve(connection), end: () => Promise.resolve() },
    journal: { head: () => Promise.resolve({ sequence: 0, hash: '0'.repeat(64) }) },
    deployment: { ...fixtureDeployment, telegramProduct: gogo },
    bot: { botId: address.botId, username: 'ProjectBot', tokenRef: '/fixture/telegram/project' },
    senderSessionId: context.sessionId, pollOperator: { externalId: 'fixture', sessionId: 'fixture' },
    authority: { verifyReviewTopic: () => Promise.resolve(true),
      resolvePlanDigests: () => assert.fail('unexpected live plan authority'),
      resolveDecision: () => assert.fail('unexpected approval authority'),
      resolveReplan: () => assert.fail('unexpected replan authority'),
    }, intake: emptyGoalIntake,
    transportForBot: () => request => {
      if (request.method === 'sendMessage') {
        replies.push(request.body.text);
        return Promise.resolve({ status: 200, body: { ok: true, result: { message_id: 91 } } });
      }
      return Promise.resolve({ status: 200, body: { ok: true, result: [update] } });
    },
    grant: (_context, { operation }) => {
      operations.push(operation);
      return Promise.resolve({ grantId: 'fixture', revision: 1, revokeEpoch: 0 });
    },
  });
  assert.equal((await poll(callback(reject.token))).dispositions[0]?.disposition, 'command');
  const prompted = await poll(callback(changes.token));
  assert.deepEqual(prompted.dispositions[0], { updateId: v1ReviewCallback.update_id, disposition: 'reply',
    eventId: null, reply: { code: 'telegram_request_changes_text' } });
  assert.equal(submitted.length, 1);
  const prefix = '/goal-request-changes@ProjectBot ';
  assert.ok(replies[0]?.includes(prefix + ticket + '.' + changes.token));
  const message = (token: string, text: string) => ({ ...v1ReviewCommand, message: { ...v1ReviewCommand.message,
    text: prefix + ticket + '.' + token + ' ' + text } });
  assert.equal((await poll(message(changes.token, ' '))).dispositions[0]?.disposition, 'rejected');
  assert.equal((await poll(message(reject.token, 'Use this constraint'))).dispositions[0]?.disposition, 'rejected');
  assert.equal(submitted.length, 1);
  const text = 'Narrow scope to the first task.\nKeep the existing rollback.';
  assert.equal((await poll(message(changes.token, text))).dispositions[0]?.disposition, 'command');
  const command = submitted.at(-1);
  assert.ok(command?.kind === 'respond_owner_review');
  assert.deepEqual(command.response, { kind: 'request_changes', text });
  assert.equal(command.planDigest, digest);
  assert.deepEqual(operations, ['telegram.command.goal-reject', 'telegram.command.goal-request-changes',
    'telegram.command.goal-request-changes']);
});

void test('#508 Telegram sendMessage returns the confirmed message ID', async () => {
  assert.equal(await sendTopicReply(() => Promise.resolve({
    status: 200, body: { ok: true, result: { message_id: 123 } },
  }), address.chatId, address.topicId, 'Goal cancelled'), 123);
});

void test('F-02 unbound CLI Goal terminal event remains claimable via events', async () => {
  const outbox = new Map<string, unknown[]>();
  const goal = { version: 1, path, environmentId: fixtureDeployment.environmentId, objective: 'Complete through CLI',
    owner, phase: 'intake', workflowSequence: 0, projectionLag: 0, createdAt: now };
  let head: Record<string, unknown> | undefined;
  const connection: Connection = {
    release() {},
    query(statement, params) {
      let rows: Record<string, unknown>[] = [];
      if (statement.includes('v2.resolve_principal')) rows = [{ scope_id: scopeKey(gogo), actor_id: owner.actorId,
        principal_id: owner.principalId, role: 'owner', epoch }];
      if (statement.includes('v2.policy_facts')) rows = [{ environment_id: fixtureDeployment.environmentId,
        policy_digest: rolePolicyDigest(fixtureDeployment.rolePolicy) }];
      if (statement.includes('v2.lock_open_gate')) rows = [{ ready: true }];
      if (statement.startsWith('INSERT INTO v2.goal_heads')) head = { revision: 0, sequence: 0, scope_epoch: epoch,
        plan_id: null, admission_open: false };
      if (statement.includes('FROM v2.goal_heads') && head) rows = [head];
      if (statement.includes("body->>'environmentId'") && params?.[2] === goal.environmentId) rows = [{ found: true }];
      if (statement.startsWith('SELECT owner_id,owner_actor')) rows = [{ owner_id: owner.principalId, owner_actor: owner.actorId }];
      if (statement.startsWith('SELECT clock_timestamp')) rows = [{ now: new Date(now) }];
      if (statement.includes('v2.has_telegram_goal_binding')) {
        assert.deepEqual(params, [scopeKey(path.scope), path.goalId]);
        rows = [{ bound: false }];
      }
      if (statement.startsWith('INSERT INTO v2.outbox')) {
        const channel = String(params?.[7]);
        outbox.set(channel, [...outbox.get(channel) ?? [], params?.[5]]);
      }
      if (statement.includes('RETURNING o.body')) {
        const event = outbox.get(String(params?.[5]))?.shift();
        if (event) rows = [{ body: event }];
      }
      return Promise.resolve({ rows, rowCount: rows.length || Number(statement.startsWith('UPDATE v2.goal_heads')) });
    },
  };
  const principals = new PrincipalBroker({ connect: () => Promise.resolve(connection), end: () => Promise.resolve() },
    { head: () => Promise.resolve({ sequence: 0, hash: '0'.repeat(64) }) }, fixtureDeployment,
    () => Promise.resolve({ channel: 'cli', externalId: 'fixture', sessionId: cli.sessionId }));
  const ownerContext = await principals.resolve(undefined, gogo);
  const broker = principals.transactions;
  const commands = new LegacyCommandsFixture(broker, { reviewTelegramProduct: gogo,
    resolvePlanDigests: () => assert.fail('unexpected plan resolution'),
    resolveDecision: () => assert.fail('unexpected decision'),
    resolveReplan: () => assert.fail('unexpected replan'),
    reconcileLifecycle: () => Promise.resolve(true),
  });
  const ingress = new LegacyGoalIngressFixture(broker, commands, {} as Client, goal.environmentId);
  const receipt: string[] = [];
  await ingress.operatorCli(ownerContext, ['create', JSON.stringify({ kind: 'create_goal', goal, path,
    commandId: 'cli-create', eventId: 'cli-create', correlationId: 'cli-create', expectedRevision: 0 })], line => receipt.push(line));
  assert.equal(receipt.length, 1);
  const claim = () => claimNext(broker, ownerContext, path, { workerId: 'existing-consumer', leaseMs: 5000 });
  assert.equal((await claim())?.event.eventId, 'cli-create');
  // Bring the workflow projection to the state immediately before the terminal command.
  head = { ...head, revision: 3, sequence: 3, workflow_phase: 'verifying', workflow_sequence: 3 };
  const event = await commands.execute(ownerContext, { kind: 'goal_control', control: { kind: 'complete', evidence },
    path, commandId: 'cli-complete', eventId: 'cli-complete', correlationId: 'cli-complete', expectedRevision: 3 });
  assert.deepEqual((await claim())?.event, event);
});

void test('F-02 upgrade after 0095 restores unbound pending terminal events', () => {
  const db = new DatabaseSync(':memory:');
  try {
    db.exec(`ATTACH ':memory:' AS v2;
      CREATE TABLE v2.goals(scope_id, goal_id, body);
      CREATE TABLE v2.telegram_bindings(scope_id, goal_id, environment_id, active);
      CREATE TABLE v2.outbox(scope_id, goal_id, delivery_channel, delivered_at, telegram_send_started_at,
        claimant_id, claim_token, claim_expires_at);
      INSERT INTO v2.goals VALUES ('s','cli','{"environmentId":"dev"}'), ('s','bound','{"environmentId":"dev"}');
      INSERT INTO v2.telegram_bindings VALUES ('s','cli','other',true), ('s','cli','dev',false), ('s','bound','dev',true);
      INSERT INTO v2.outbox VALUES
        ('s','cli','telegram-terminal',NULL,NULL,'worker','token',1),
        ('s','bound','telegram-terminal',NULL,NULL,NULL,NULL,NULL),
        ('s','cli','telegram-terminal',1,NULL,NULL,NULL,NULL),
        ('s','cli','telegram-terminal',NULL,1,NULL,NULL,NULL),
        ('s','cli','owner-review',NULL,NULL,NULL,NULL,NULL);`);
    // Exercise the registered backfill DML offline against rows from the old routing rule.
    for (const file of migrations.filter(name => name > '0095_telegram_terminal_receipt.sql' && name < '0098')) {
      const sql = readFileSync(new URL('../../migrations/' + file, import.meta.url), 'utf8');
      for (const [update] of sql.matchAll(/^UPDATE v2\.outbox\b[^;]+;/gmu)) db.exec(update);
    }
    assert.deepEqual(db.prepare('SELECT delivery_channel FROM v2.outbox ORDER BY rowid').all()
      .map(row => row.delivery_channel), ['events', 'telegram-terminal', 'telegram-terminal', 'telegram-terminal', 'owner-review']);
    assert.deepEqual(Object.values(db.prepare('SELECT claimant_id,claim_token,claim_expires_at FROM v2.outbox WHERE rowid=1').get() ?? {}),
      [null, null, null]);
  } finally {
    db.close();
  }
});

void test('F-03 Telegram accepts terminal send before ACK is lost', async () => {
  const event = { version: 1, path, eventId: 'cli-complete', commandId: 'cli-complete', correlationId: 'cli-complete',
    sequence: 4, scopeEpoch: epoch, kind: 'goal_phase', occurredAt: now, reference: evidence };
  const goal = { version: 1, path, environmentId: fixtureDeployment.environmentId, objective: 'Review the plan',
    owner, phase: 'completed', workflowSequence: 4, projectionLag: 0, createdAt: now };
  let sent = 0;
  let sendStarted = false;
  let delivered = false;
  let rejected = false;
  let failAuthorization = true;
  const connection: Connection = {
    release() {},
    query(statement, params) {
      let rows: Record<string, unknown>[] = [];
      if (statement.includes('v2.resolve_principal')) rows = [{ scope_id: scopeKey(gogo), actor_id: owner.actorId,
        principal_id: owner.principalId, role: params?.[0] === 'worker' ? 'service' : 'owner', epoch }];
      if (statement.includes('v2.policy_facts')) rows = [{ environment_id: fixtureDeployment.environmentId,
        policy_digest: rolePolicyDigest(fixtureDeployment.rolePolicy) }];
      if (statement.includes('v2.lock_open_gate')) rows = [{ ready: true }];
      if (statement.includes('v2.telegram_poll_operator')) rows = [{ allowed: true }];
      if (statement.includes('FROM v2.telegram_bindings')) rows = [{ binding_id: 'fixture-topic', goal_id: path.goalId, review_ref: v1ReviewRef }];
      if (statement.includes('FROM v2.goals')) rows = [{ body: goal }];
      if (statement.includes('v2.lock_telegram_binding')) rows = [{ active: true }];
      if (statement.includes('FROM v2.workflow_steps')) rows = [{ phase: 'completed' }];
      if (statement.includes('RETURNING o.body') && !delivered && !(sendStarted && statement.includes('telegram_send_started_at IS NULL'))) {
        rows = [{ body: event }];
      }
      if (statement.includes('SET telegram_send_started_at')) {
        sendStarted = !statement.includes('telegram_send_started_at=NULL');
        return Promise.resolve({ rows, rowCount: 1 });
      }
      if (statement.startsWith('SELECT 1 FROM v2.outbox')) rows = [{ found: true }];
      if (statement.includes('UPDATE v2.outbox SET delivered_at')) {
        delivered = params?.[5] === true;
        return Promise.resolve({ rows, rowCount: 1 });
      }
      return Promise.resolve({ rows, rowCount: rows.length });
    },
  };
  const config = {
    pool: { connect: () => Promise.resolve(connection), end: () => Promise.resolve() },
    journal: { head: () => Promise.resolve({ sequence: 0, hash: '0'.repeat(64) }) },
    deployment: { ...fixtureDeployment, telegramProduct: gogo }, reportOwner: address,
    bot: { botId: address.botId, username: 'ProjectBot', tokenRef: '/fixture/telegram/project' },
    senderSessionId: replaySession(cli, path)(address).sessionId, pollOperator: { externalId: 'fixture', sessionId: 'fixture' },
    authority: { verifyReviewTopic: () => failAuthorization && sendStarted
      ? Promise.reject(new Error('fixture_authority_unavailable')) : Promise.resolve(true),
      resolvePlanDigests: () => assert.fail('unexpected plan resolution'),
      resolveDecision: () => assert.fail('unexpected decision'),
      resolveReplan: () => assert.fail('unexpected replan'),
    }, intake: emptyGoalIntake,
    transportForBot: () => () => {
      sent++;
      if (sent === 1) return Promise.reject(new Error('fixture_lost_send_reply'));
      if (rejected) return Promise.resolve({ status: 429, body: { ok: false, error_code: 429, description: 'rate limited' } });
      return Promise.resolve({ status: 200, body: { ok: true, result: { message_id: 91 } } });
    },
    grant: () => Promise.resolve(undefined),
  };
  await assert.rejects(telegramReport(config), /fixture_authority_unavailable/);
  assert.equal(sent, 0);
  assert.equal(sendStarted, false);
  failAuthorization = false;
  await assert.rejects(telegramReport(config), /fixture_lost_send_reply|telegram_report_send_unconfirmed/);
  const replay = await telegramReport(config);
  assert.equal(sent, 1);
  assert.equal(replay, false);
  assert.equal(sendStarted, true);
  assert.equal(delivered, false);

  // A separate delivery with an explicit rejection can be attempted again.
  sendStarted = false;
  rejected = true;
  await assert.rejects(telegramReport(config), /telegram_reply_rejected/);
  assert.equal(sendStarted, false);
  rejected = false;
  assert.equal(await telegramReport(config), true);
  assert.equal(delivered, true);
});
