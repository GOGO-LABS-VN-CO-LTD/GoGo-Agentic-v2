import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import { recordOwnerDecision } from '../../src/contracts/admission.ts';
import { planDigest } from '../../src/contracts/digests.ts';
import { reviewButtons, reviewFacts } from '../../src/planning/owner-review.ts';
import { gogoGoal, telegramReview } from '../../src/planning/review-ingress.ts';
import type { TelegramReviewGateway } from '../../src/planning/review-ingress.ts';
import { address, RecordingTelegram, replaySession } from '../fixtures/telegram-review.ts';
import { authenticate, decisionAuthority, end, epoch, gogo, now, owner, personal, planAuthority, planPath, session } from '../contracts/fixtures.ts';
import type { Callback } from '../../src/contracts/domain.ts';
import { independentCritique } from '../fixtures/critique.ts';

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
