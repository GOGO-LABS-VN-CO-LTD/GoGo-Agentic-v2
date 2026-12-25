import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import { recordOwnerDecision } from '../../src/contracts/admission.ts';
import { planDigest } from '../../src/contracts/digests.ts';
import { reviewButtons, reviewFacts } from '../../src/planning/owner-review.ts';
import { gogoGoal, telegramReview } from '../../src/planning/review-ingress.ts';
import type { OwnerReview, TelegramReviewGateway } from '../../src/planning/review-ingress.ts';
import { renderGoalStatus } from '../../src/planning/goal-status.ts';
import { TelegramReplay } from '../../src/planning/telegram-replay.ts';
import type { TelegramReplaySource } from '../../src/planning/telegram-replay.ts';
import type { TelegramAddress } from '../../src/contracts/identity.ts';
import { address, RecordingTelegram, replaySession, v1ReviewCommand } from '../fixtures/telegram-review.ts';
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

void test('#353 /goal-status answers only through the Goal coordinator bot in its bound Topic', async t => {
  const coordinator = { botId: '1006', username: 'AgentManagerBot' };
  const roster = { product: gogo, roles: [{ id: 'backend-engineer', kind: 'specialist' as const, bot: { botId: address.botId, username: 'DevBot' } }],
    agentManager: coordinator };
  const binding = { bindingId: 'goal-status-topic', path, reviewRef: ticket };
  const ownerAt = replaySession(cli, path);
  const poll = { botId: coordinator.botId, epoch: '1', generation: '0', updateId: 11 };
  const calls: unknown[] = [];
  const reviews = {
    authorizeTelegram: (_context: unknown, target: unknown, operation: string) => {
      calls.push(['authorize', target, operation]);
      return Promise.resolve();
    },
    telegramGoalStatus: (_context: unknown, target: unknown, source: { binding: unknown; readPublication?: unknown }) => {
      calls.push(['status', target, source.binding, source.readPublication]);
      return Promise.resolve('Goal: fixture projection');
    },
    telegramReplyFence: async (_context: unknown, target: unknown, bound: unknown, send: () => Promise<void>) => {
      calls.push(['fence', target, bound]);
      await send();
      return true;
    },
    telegramCatalog: () => assert.fail('/goal-status must not read the /status catalog'),
  } as unknown as OwnerReview;
  const source = (bot: typeof coordinator, overrides: Partial<TelegramReplaySource> = {}): TelegramReplaySource => ({
    botId: bot.botId, botUsername: bot.username, catalogProduct: gogo,
    catalog: { environmentId: 'fixture-environment', roster },
    resolve: (sender: TelegramAddress) => Promise.resolve({ context: ownerAt(sender), path, binding }),
    ...overrides,
  });
  const update = (text: string) => ({ update_id: poll.updateId, message: { ...v1ReviewCommand.message, text } });
  const replyTo = { ...address, botId: coordinator.botId };
  const readPublication = () => ({ conflict: false as const });
  // The reply carries a fence: the caller sends through it so the read binding is re-locked at send time.
  const sentThroughFence = async (result: unknown) => {
    const { fence, ...reply } = result as { fence?: (send: () => Promise<void>) => Promise<boolean> };
    assert.equal(typeof fence, 'function', 'a /goal-status reply must be sent through its binding fence');
    assert.equal(await fence!(() => { calls.push(['send']); return Promise.resolve(); }), true);
    return reply;
  };

  await t.test('the coordinator bot replies with the bound projection in both mention forms', async () => {
    for (const text of ['/goal-status@AgentManagerBot', '@AgentManagerBot /goal-status']) {
      calls.length = 0;
      assert.deepEqual(await sentThroughFence(await new TelegramReplay(reviews, source(coordinator)).dispatch(update(text), poll)),
        { code: 'telegram_command_goal_status', text: 'Goal: fixture projection', replyTo }, text);
      assert.deepEqual(calls, [['authorize', path, 'telegram.command.goal-status'], ['status', path, binding, undefined],
        ['fence', path, binding], ['send']], text);
    }
  });

  await t.test('another role bot, a Goal argument, a missing coordinator or a missing binding is refused with no read', async () => {
    const devBot = { botId: address.botId, username: 'DevBot' };
    const refusals: [string, TelegramReplay, string][] = [
      ['role bot', new TelegramReplay(reviews, source(devBot)), '/goal-status@DevBot'],
      ['argument', new TelegramReplay(reviews, source(coordinator)), '/goal-status@AgentManagerBot other-goal'],
      ['no coordinator', new TelegramReplay(reviews, source(coordinator, {
        catalog: { environmentId: 'fixture-environment', roster: { product: roster.product, roles: roster.roles } } })), '/goal-status@AgentManagerBot'],
      ['no binding', new TelegramReplay(reviews, source(coordinator, {
        resolve: sender => Promise.resolve({ context: ownerAt(sender), path }) })), '/goal-status@AgentManagerBot'],
      ['unbound sender', new TelegramReplay(reviews, source(coordinator, { resolve: () => Promise.resolve(null) })), '/goal-status@AgentManagerBot'],
    ];
    for (const [label, replay, text] of refusals) {
      calls.length = 0;
      assert.deepEqual(await replay.dispatch(update(text), poll), { ignored: 'rejected' }, label);
      assert.deepEqual(calls, [], label);
    }
    await assert.rejects(new TelegramReplay(reviews, source(devBot)).dispatch(update('/goal-status@DevBot')),
      /telegram_role_binding_unavailable/);
  });

  await t.test('the host pilot authorizes /goal-status once through its own gate', async () => {
    calls.length = 0;
    // The host pilot has no roster: its deployment pins the AgentManager bot and allows only /goal-status.
    // Its publish ledger reader comes from the deployment, not from a roster.
    const host: TelegramReplaySource = { botId: coordinator.botId, botUsername: coordinator.username, catalogProduct: gogo,
      resolve: sender => Promise.resolve({ context: ownerAt(sender), path, binding }), commands: ['goal-status'], readPublication,
      authorizeCatalog: (_context, target) => { calls.push(['host', target]); return Promise.resolve(); } };
    const result = await new TelegramReplay(reviews, host).dispatch(update('/goal-status@AgentManagerBot'), poll);
    assert.deepEqual(calls, [['host', path], ['status', path, binding, readPublication]]);
    assert.deepEqual(await sentThroughFence(result), { code: 'telegram_command_goal_status', text: 'Goal: fixture projection', replyTo });
    assert.deepEqual(calls, [['host', path], ['status', path, binding, readPublication], ['fence', path, binding], ['send']]);
  });
});

void test('#353 the /goal-status reply states phase, blocker, task, agent, PR and settled usage as facts', () => {
  const usage = { settled: 0, inputTokens: { knownSubtotal: null, reportedCount: 0, missingCount: 0 },
    outputTokens: { knownSubtotal: null, reportedCount: 0, missingCount: 0 } };
  assert.equal(renderGoalStatus({ goalId: 'goal-a', phase: 'intake', blockers: [], plan: null, tasks: [], usage }, []),
    'Goal: goal-a\nGiai đoạn: intake\nChặn: không\nPlan: chưa có\nPR: chưa có\nUsage đã settle: chưa có');
  const status = { goalId: 'goal-a', phase: 'executing', blockers: ['chờ Owner trả lời', 'task task-b failed'],
    plan: { planId: 'plan-a', revision: 2, digest: digest, scopeEpoch: 1 },
    tasks: [{ taskId: 'task-a', states: ['running' as const], agents: ['builder-a'] },
      { taskId: 'task-b', states: ['failed' as const], agents: [] }, { taskId: 'task-c', states: [], agents: [] }],
    usage: { settled: 3, inputTokens: { knownSubtotal: 1500, reportedCount: 2, missingCount: 1 },
      outputTokens: { knownSubtotal: 400, reportedCount: 3, missingCount: 0 } } };
  const pr = 'PR: #7 https://github.com/o/r/pull/7 · head ' + 'a'.repeat(40);
  assert.equal(renderGoalStatus(status, [pr]), ['Goal: goal-a', 'Giai đoạn: executing', 'Chặn: chờ Owner trả lời; task task-b failed',
    'Plan: plan-a · revision 2', 'Task task-a: running · agent builder-a', 'Task task-b: failed', 'Task task-c: chưa chạy', pr,
    'Usage đã settle: 3 lượt · input 1500 token (1 lượt chưa báo) · output 400 token'].join('\n'));
  const long = renderGoalStatus({ ...status, tasks: Array.from({ length: 128 }, (_, n) => ({ taskId: 'task-' + 'x'.repeat(40) + n,
    states: ['queued' as const], agents: [] })) }, [pr]);
  assert.ok(long.length <= 4096);
  assert.ok(long.endsWith('\n… Còn task/PR trong Goal này\nUsage đã settle: 3 lượt · input 1500 token (1 lượt chưa báo) · output 400 token'));
});
