import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { sha256 } from '../../src/contracts/digests.ts';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import type { TelegramAddress, TenantContext } from '../../src/contracts/identity.ts';
import { deny } from '../../src/contracts/scope.ts';
import type { GoalPath } from '../../src/contracts/scope.ts';
import { PolicyGate, PrincipalBroker } from '../../src/persistence/policy.ts';
import { scopeKey, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, DenialAuthority } from '../../src/persistence/postgres.ts';
import { OwnerReview } from '../../src/planning/review-ingress.ts';
import { TelegramReplay } from '../../src/planning/telegram-replay.ts';
import { address, replaySession, v1ReviewCommand, v1ReviewRef } from '../fixtures/telegram-review.ts';
import { fixtureDeployment, resolveFixtureIdentity } from './pg-fixture.ts';

// SHA-256 of the full UTF-8 text from V1 0072f72: roleHelpText and the
// formatCommandCatalog call in telegram.js, using profiles from skills/roles.
const bots = [
  { botId: '1001', botUsername: 'ProjectBot',
    profile: { id: 'project-manager', name: 'Project Manager', kind: 'coordinator', department: 'Delivery',
      description: 'Kế hoạch dự án và quản trị rủi ro' },
    help: 'f77a6997485d4a94325c1be2996948935b03b2f15f27ff3c80789a9483e37750',
    commands: '3a02366c861a366cf64b132ef0653d4c6d4ba3af512ace857bf239ee60135881' },
  { botId: '1002', botUsername: 'DevBot',
    profile: { id: 'backend-engineer', name: 'Backend Engineer', kind: 'specialist', department: 'Engineering',
      description: 'API, business logic và data flow' },
    help: 'adefceb03fccd0750d1990e5944c2153c7f4df6b91bdae134c9a03ee86f01cde',
    commands: 'd3bc48db968c0df7ac2529dee53e9e074846ac4b3e2a8b9d69e6f9a93cc20b9f' },
  { botId: '1003', botUsername: 'ReviewBot',
    profile: { id: 'code-reviewer', name: 'Code Reviewer', kind: 'reviewer', department: 'Quality',
      description: 'Review độc lập không sửa code' },
    help: 'fd67b4ea84b878fdddcd90a78e695121c299d83a74f5eaea38095de0c55b0105',
    commands: '5ed29521783dc6b9e2f3e9dfb9612818997c4bb19975ae9f9c6956621ac84cb1' },
  { botId: '1004', botUsername: 'ReleaseBot',
    profile: { id: 'release-manager', name: 'Release Manager', kind: 'release', department: 'Operations',
      description: 'Điều phối bàn giao và phát hành có phê duyệt' },
    help: '3eb398ceb9bf4c7c8ac557f6d0d7d5d78574f614686728d68d1a2011c54139d9',
    commands: 'f762efed554f48a33571787953cf4de0c3035357c4e616e5ef506946f9622ec9' },
] as const;
const [coordinator, , reviewer, release] = bots;
const commandsWithoutGoals = 'edbf68573d9b0a0991b05b9fb37384fbea0030bc9604439eadd0303a7edf3495';

// V1 ownerHelpPage(0, username, profile).markup.
const firstPage = { inline_keyboard: [
  [{ text: '🧑‍💻 Vai trò', callback_data: 'gogo:help:0' }, { text: '💬 Ví dụ hỏi', callback_data: 'gogo:help:1' }],
  [{ text: '🔐 Owner duyệt', callback_data: 'gogo:help:2' }, { text: '📋 Commands', callback_data: 'gogo:help:3' }],
  [{ text: '🛠️ Xử lý lỗi', callback_data: 'gogo:help:4' }],
] };

// Redacted Telegram update IDs and addresses use the existing replay fixture.
const envelope = (text: string, overrides: Partial<typeof v1ReviewCommand.message> = {}) => ({
  update_id: 201,
  message: { ...v1ReviewCommand.message, message_id: 201, text, ...overrides },
});

async function dispatchCases(t: TestContext, reviews: OwnerReview, path: GoalPath,
  authenticate: (address: TelegramAddress) => TenantContext | Promise<TenantContext>) {
  function compose(bot: (typeof bots)[number], goals = true) {
    let resolutions = 0;
    const source = { botId: bot.botId, botUsername: bot.botUsername, reviewRef: v1ReviewRef,
      help: { profile: bot.profile, ...(goals && { goalCoordinatorBotId: coordinator.botId }) },
      async resolve(sender: TelegramAddress) {
        ++resolutions;
        const context = await authenticate({ ...address, botId: bot.botId, userId: sender.userId });
        return { context, path };
      },
    };
    return { replay: new TelegramReplay(reviews, source), resolutions: () => resolutions };
  }

  for (const command of ['help', 'commands'] as const) {
    await t.test('/' + command + ' matches V1 for all four receiving roles', async () => {
      for (const bot of bots) {
        const { replay, resolutions } = compose(bot);
        const update = envelope('/' + command + '@' + bot.botUsername);
        const reply = await replay.dispatch(update);
        assert.equal(resolutions(), 1);
        assert.ok('text' in reply && typeof reply.text === 'string');
        assert.equal(sha256(reply.text), bot[command]);
        if (command === 'help') {
          assert.deepEqual(reply, { text: reply.text, parse_mode: 'HTML', reply_markup: firstPage });
        } else {
          assert.deepEqual(reply, { text: reply.text });
          assert.ok(reply.text.includes('@' + bot.botUsername + ' /details'));
          if (bot === coordinator) {
            assert.match(reply.text, /@ProjectBot \/pending\b/);
            assert.match(reply.text, /@ProjectBot \/goal-review\b/);
            assert.match(reply.text, /@ProjectBot \/dashboard-init\b/);
          }
          if (bot === reviewer) {
            assert.match(reply.text, /@ReviewBot \/review\b/);
            assert.doesNotMatch(reply.text, /\/publish\b/);
          }
          if (bot === release) assert.match(reply.text, /\/release-status@ReleaseBot\b/);
        }
        const mentionFirst = envelope('@' + bot.botUsername + ' /' + command);
        assert.deepEqual(await replay.dispatch({ ...mentionFirst, update_id: update.update_id + 1 }), reply);
        assert.deepEqual(await replay.dispatch(update), reply);
      }
      if (command === 'commands') {
        const reply = await compose(coordinator, false).replay.dispatch(envelope('/commands@ProjectBot'));
        assert.ok('text' in reply && typeof reply.text === 'string');
        assert.equal(sha256(reply.text), commandsWithoutGoals);
      }
    });

    await t.test('/' + command + ' denies wrong bindings and ignores bot origin before resolution', async () => {
      const { replay, resolutions } = compose(coordinator);
      const text = '/' + command + '@ProjectBot';
      const { from, chat, message_thread_id } = v1ReviewCommand.message;
      assert.deepEqual(await replay.dispatch(envelope(text, { from: { ...from, is_bot: true } })), { ignored: 'bot_origin' });
      await assert.rejects(replay.dispatch(envelope('/' + command + '@ReviewBot')), /unsupported_telegram_replay_command/);
      await assert.rejects(replay.dispatch(envelope('@ReviewBot /' + command)), /unsupported_telegram_replay_command/);
      assert.equal(resolutions(), 0);
      await assert.rejects(replay.dispatch(envelope(text, { chat: { id: chat.id - 1 } })), /review_topic_mismatch/);
      await assert.rejects(replay.dispatch(envelope(text, { message_thread_id: message_thread_id + 1 })), /review_topic_mismatch/);
      await assert.rejects(replay.dispatch(envelope(text, { from: { ...from, id: from.id + 10 } })), /invalid_principal_binding/);
    });
  }
}

type HelpDatabase = {
  reviewFixture: (label: string) => Promise<{ target: GoalPath; reviews: OwnerReview; telegram: TenantContext }>;
  admin: ConnectionPool;
  app: ConnectionPool;
  journal: DenialAuthority;
};

export async function telegramHelpReplayCases(parent: TestContext, { reviewFixture, admin, app, journal }: HelpDatabase) {
  await parent.test('G4 #16 Telegram help and commands replay with PostgreSQL', async t => {
    const { target, reviews, telegram } = await reviewFixture('g4-telegram-help-replay');
    const session = replaySession(telegram, target);
    const read = () => withConnection(admin, async sql => {
      const { rows: [state] } = await sql.query(`SELECT
        (SELECT count(*)::int FROM v2.owner_reviews WHERE (scope_id,goal_id)=($1,$2)) AS reviews,
        (SELECT count(*)::int FROM v2.approvals WHERE (scope_id,goal_id)=($1,$2)) AS approvals,
        (SELECT count(*)::int FROM v2.effect_receipts WHERE (scope_id,goal_id)=($1,$2)) AS receipts,
        (SELECT count(*)::int FROM v2.outbox WHERE (scope_id,goal_id)=($1,$2)) AS outbox,
        (SELECT admission_open FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2)) AS admission_open`,
      [scopeKey(target.scope), target.goalId]);
      assert.equal(typeof state?.admission_open, 'boolean');
      return state;
    });
    const before = await read();
    await dispatchCases(t, reviews, target, bound => resolveFixtureIdentity(app, session(bound), journal));
    assert.deepEqual(await read(), before);
  });
}

// Run the dispatch contract without services. The PostgreSQL suite runs the
// same cases with a persisted principal and independently checks business rows.
if (import.meta.main) {
  void test('G4 #16 Telegram help and commands replay offline', async t => {
    const scope = { version: 1, kind: 'organization', organizationId: 'fixture-company',
      workspaceId: 'fixture-workspace', productId: 'fixture-product' } as const;
    const path = { scope, goalId: 'fixture-goal' };
    const subject = { actorId: 'fixture-owner', principalId: 'fixture-owner' };
    const unavailable = () => assert.fail('offline help must not invoke review persistence or ingress');
    const principals = new PrincipalBroker({ connect: unavailable, end: unavailable }, { head: unavailable }, fixtureDeployment, unavailable);
    const reviews = new OwnerReview(principals.transactions, { submit: unavailable },
      { gate: new PolicyGate(principals), grant: unavailable });
    const session = createTrustedAdapter((bound: TelegramAddress) => {
      if (bound.userId !== address.userId) return deny('invalid_principal_binding');
      return { version: 1, channel: 'gogo_telegram', authenticatedActorId: subject.actorId,
        selectedPrincipal: { version: 1, scope, subject, role: 'owner' }, boundScope: scope,
        scopeEpoch: 1, sessionId: 'fixture-session', telegram: bound };
    }, scope);
    await dispatchCases(t, reviews, path, session);
  });
}
