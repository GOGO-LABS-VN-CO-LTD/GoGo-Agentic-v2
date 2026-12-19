import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import { recordOwnerDecision } from '../../src/contracts/admission.ts';
import { planBytes, planDigest } from '../../src/contracts/digests.ts';
import { reviewButtons, reviewFacts } from '../../src/planning/owner-review.ts';
import { gogoGoal, telegramReview } from '../../src/planning/review-ingress.ts';
import type { TelegramReviewGateway } from '../../src/planning/review-ingress.ts';
import { address, RecordingTelegram, replaySession } from '../fixtures/telegram-review.ts';
import { authenticate, decisionAuthority, end, epoch, gogo, now, owner, personal, planAuthority, planPath, session } from '../contracts/fixtures.ts';
import type { Callback } from '../../src/contracts/domain.ts';
import { independentCritique } from '../fixtures/critique.ts';

import { telegramOnce } from '../../src/entry/telegram.ts';
import { sendTopicReply } from '../../src/telegram/get-updates.ts';
import { Commands } from '../../src/persistence/commands.ts';
import type { Command } from '../../src/persistence/commands.ts';
import { PolicyGate } from '../../src/persistence/policy.ts';
import { rolePolicyDigest } from '../../src/contracts/policy.ts';
import { scopeKey } from '../../src/persistence/postgres.ts';
import type { Connection } from '../../src/persistence/postgres.ts';
import { fixtureDeployment } from '../integration/pg-fixture.ts';
import { emptyGoalIntake } from '../fixtures/goal-artifacts.ts';
import { v1ReviewCallback, v1ReviewRef } from '../fixtures/telegram-review.ts';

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

void test('#508 telegramOnce submits both Owner replan buttons', async t => {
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
  for (const kind of ['reject', 'request_changes'] as const) {
    const token = buttons.find(button => button.kind === kind)!.token;
    const update = { ...v1ReviewCallback, callback_query: { ...v1ReviewCallback.callback_query, data: ticket + '.' + token } };
    const result = await telegramOnce({ pool: { connect: () => Promise.resolve(connection), end: () => Promise.resolve() },
      journal: { head: () => Promise.resolve({ sequence: 0, hash: '0'.repeat(64) }) },
      deployment: { ...fixtureDeployment, telegramProduct: gogo },
      bot: { botId: address.botId, username: 'ProjectBot', tokenRef: '/fixture/telegram/project' },
      senderSessionId: context.sessionId, pollOperator: { externalId: 'fixture', sessionId: 'fixture' },
      authority: { verifyReviewTopic: () => Promise.resolve(true),
        resolvePlanDigests: () => assert.fail('unexpected live plan authority'),
        resolveDecision: () => assert.fail('unexpected approval authority'),
        resolveReplan: () => assert.fail('unexpected replan authority'),
      }, intake: emptyGoalIntake,
      transportForBot: () => () => Promise.resolve({ status: 200, body: { ok: true, result: [update] } }),
      grant: (_context, { operation }) => {
        operations.push(operation);
        return Promise.resolve({ grantId: 'fixture', revision: 1, revokeEpoch: 0 });
      },
    });
    assert.equal(result.dispositions[0]?.disposition, 'command', kind);
    const command = submitted.at(-1);
    assert.ok(command?.kind === 'respond_owner_review');
    assert.equal(command.response.kind, kind);
    assert.equal(command.planDigest, digest);
  }
  assert.deepEqual(operations, ['telegram.command.goal-reject', 'telegram.command.goal-request-changes']);
});

void test('#508 Telegram sendMessage returns the confirmed message ID', async () => {
  assert.equal(await sendTopicReply(() => Promise.resolve({
    status: 200, body: { ok: true, result: { message_id: 123 } },
  }), address.chatId, address.topicId, 'Goal cancelled'), 123);
});
