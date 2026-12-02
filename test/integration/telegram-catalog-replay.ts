import assert from 'node:assert/strict';
import type { TestContext } from 'node:test';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import type { TelegramAddress } from '../../src/contracts/identity.ts';
import { deny } from '../../src/contracts/scope.ts';
import type { Product } from '../../src/contracts/scope.ts';
import { Commands } from '../../src/persistence/commands.ts';
import { PolicyGate, PrincipalBroker } from '../../src/persistence/policy.ts';
import { scopeKey, scopeParts, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, DenialAuthority } from '../../src/persistence/postgres.ts';
import { OwnerReview } from '../../src/planning/review-ingress.ts';
import { TelegramReplay } from '../../src/planning/telegram-replay.ts';
import { gogo, organization, personal, productB } from '../contracts/fixtures.ts';
import { emptyGoalIntake } from '../fixtures/goal-artifacts.ts';
import { address, v1ReviewCommand, v1ReviewRef } from '../fixtures/telegram-review.ts';
import { fixtureDeployment, provision, seedFixtureIdentity } from './pg-fixture.ts';

const receivingBot = { ...address, botId: '1002' };
const target = { scope: gogo, goalId: 'g4-telegram-catalog' };
const owner = { actorId: 'telegram-catalog-owner', principalId: 'telegram-catalog-owner' };
const sessionId = 'verified-catalog-owner';
const envelope = (text: string, updateId = 201, overrides: Partial<typeof v1ReviewCommand.message> = {}) => ({
  update_id: updateId,
  message: { ...v1ReviewCommand.message, message_id: updateId, text, ...overrides },
});

// Owner's V1 command decisions, independent of the registry under test.
const keep = [
  'help', 'commands', 'team', 'skills', 'status', 'goal-new', 'goal-replan', 'goal-review', 'goal-reopen', 'goal-rebind',
  'goal-list', 'goal-status', 'goal-run', 'goal-retry', 'goal-resolution', 'goal-debt', 'goal-publish', 'goal-close',
  'details', 'pending', 'pr-plan', 'pr-audit', 'pr-audit-status', 'pr-merge', 'staff', 'request-role', 'approve-role',
  'deny-role', 'handoff', 'accept', 'review', 'release-bind', 'release-check', 'release-status', 'finish',
  'sprint-start', 'sprint-close', 'retro', 'retro-propose', 'retro-approve', 'retro-reject', 'retro-complete',
];
const pending = {
  'goal-claude': ' NODE --undo',
  'dashboard-init': '',
  'dashboard-bind': ' KEY 456 --note ghi chú',
  'dashboard-repair': ' KEY --absent --note ghi chú',
  pipeline: '',
  'pipeline-status': '',
  'pipeline-approve': '',
  task: ' be#123',
  assign: '',
  approve: '',
  run: '',
  publish: '',
};

type CatalogDatabase = { admin: ConnectionPool; app: ConnectionPool; journal: DenialAuthority };

export async function telegramCatalogReplayCases(t: TestContext, { admin, app, journal }: CatalogDatabase) {
  await provision(admin, async sql => {
    for (const scope of [organization, { ...organization, workspaceId: gogo.workspaceId },
      { ...organization, workspaceId: productB.workspaceId }, gogo, productB, personal]) {
      await sql.query('INSERT INTO v2.scopes(root_kind,root_id,workspace,product) VALUES ($1,$2,$3,$4)', scopeParts(scope));
    }
    for (const scope of [gogo, productB]) {
      await sql.query(`INSERT INTO v2.memberships (scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
        VALUES ($1,$2,$2,'owner',1,ARRAY['command']::v2.id[],ARRAY['command','goal_read'])`, [scopeKey(scope), owner.actorId]);
      const session = createTrustedAdapter(() => ({
        version: 1, channel: 'gogo_telegram', scopeEpoch: 1, sessionId, boundScope: scope,
        authenticatedActorId: owner.actorId, selectedPrincipal: { version: 1, scope, role: 'owner', subject: owner },
        telegram: receivingBot,
      }), scope)(null);
      await seedFixtureIdentity(sql, session);
    }
  });
  await withConnection(admin, async sql => {
    const keys = [scopeKey(gogo), target.goalId];
    const goal = { version: 1, path: target, environmentId: fixtureDeployment.environmentId, owner,
      phase: 'intake', workflowSequence: 0, projectionLag: 0, objective: 'Replay catalog commands in the bound Goal topic',
      createdAt: '2020-01-01T00:00:00Z' };
    await sql.query('INSERT INTO v2.goals (scope_id,goal_id,owner_id,owner_actor,body) VALUES ($1,$2,$3,$4,$5)',
      [...keys, owner.principalId, owner.actorId, goal]);
    await sql.query('INSERT INTO v2.goal_heads (scope_id,goal_id,scope_epoch) VALUES ($1,$2,1)', keys);
  });
  const brokerFor = (product: Product) => new PrincipalBroker(app, journal, fixtureDeployment,
    (telegram: TelegramAddress) => Promise.resolve({ channel: 'gogo_telegram', externalId: telegram.userId, sessionId, telegram }), product);
  const principals = brokerFor(gogo);
  const otherProduct = brokerFor(productB);
  const policy = { gate: new PolicyGate(principals), grant: () => Promise.resolve(undefined) };
  const commands = new Commands(principals.transactions, policy, emptyGoalIntake);
  const reviews = new OwnerReview(principals.transactions, {
    submit: async (context, input) => ({ event: await commands.execute(context, input), delivery: 'pending' }),
  }, policy);
  const source = {
    botId: receivingBot.botId, botUsername: 'DevBot', reviewRef: v1ReviewRef, catalogProduct: gogo,
    async resolve(sender: TelegramAddress) {
      if (sender.chatId !== receivingBot.chatId || sender.topicId !== receivingBot.topicId) return deny('review_topic_mismatch');
      return { context: await principals.resolve(sender, gogo), path: target };
    },
  };
  const replay = new TelegramReplay(reviews, source);
  const pendingReply = { code: 'telegram_command_pending', text: 'chưa hỗ trợ trong V2' };
  const read = () => withConnection(admin, async sql => {
    const { rows: [state] } = await sql.query(`SELECT
      (SELECT count(*)::int FROM v2.inbox) AS domain_events,
      (SELECT count(*)::int FROM v2.outbox) AS command_outbox,
      (SELECT count(*)::int FROM v2.checkpoints) AS checkpoints,
      (SELECT count(*)::int FROM v2.effect_receipts) AS effect_receipts,
      (SELECT count(*)::int FROM v2.action_intents) AS action_intents,
      (SELECT count(*)::int FROM v2.delivery_attempts) AS delivery_attempts`);
    return state;
  });
  const before = await read();
  assert.deepEqual(before, { domain_events: 0, command_outbox: 0, checkpoints: 0, effect_receipts: 0,
    action_intents: 0, delivery_attempts: 0 });

  await t.test('/run@DevBot returns the exact PENDING reply for the bound Owner', async () => {
    assert.deepEqual(await replay.dispatch(envelope('/run@DevBot')), pendingReply);
    assert.deepEqual(await read(), before);
  });

  await t.test('catalog matches all 55 Owner dispositions by command name', async () => {
    const { telegramCommandCatalog } = await import('../../src/planning/telegram-help.ts');
    const groups = { KEEP: keep, MERGE: ['cancel'], PENDING: Object.keys(pending) };
    for (const [disposition, names] of Object.entries(groups)) {
      assert.deepEqual(telegramCommandCatalog.filter(row => row[5] === disposition).map(row => row[0]).sort(), names.slice().sort());
    }
    assert.equal(new Set(telegramCommandCatalog.map(row => row[0])).size, telegramCommandCatalog.length);
  });

  await t.test('all 12 PENDING commands have zero effects in either mention form and on replay', async () => {
    let updateId = 202;
    for (const [name, args] of Object.entries(pending)) {
      for (const text of [`/${name}@DevBot${args}`, `@DevBot /${name}${args}`]) {
        const delivery = envelope(text, updateId++);
        assert.deepEqual(await replay.dispatch(delivery), pendingReply, text);
        assert.deepEqual(await read(), before, text);
        assert.deepEqual(await replay.dispatch(delivery), pendingReply, text);
        assert.deepEqual(await read(), before, text);
      }
    }
  });

  await t.test('each of the 39 KEEP commands without a handler has its own reply', async () => {
    for (const [index, name] of keep.entries()) {
      if (name === 'help' || name === 'commands' || name === 'goal-review') continue;
      const text = `/${name}@DevBot`;
      assert.deepEqual(await replay.dispatch(envelope(text, 250 + index)),
        { code: 'telegram_command_unimplemented', text: 'chưa có trong V2' }, text);
      assert.deepEqual(await read(), before, text);
    }
  });

  await t.test('catalog replies require the receiving bot, numeric sender ACL, topic and GoGo scope', async () => {
    const { from, chat, message_thread_id } = v1ReviewCommand.message;
    for (const command of ['run', 'team']) {
      const text = `/${command}@DevBot`;
      assert.deepEqual(await replay.dispatch(envelope(text, 301, { from: { ...from, is_bot: true } })), { ignored: 'bot_origin' });
      await assert.rejects(replay.dispatch(envelope(`/${command}@ReviewBot`)), /unsupported_telegram_replay_command/);
      await assert.rejects(replay.dispatch(envelope(`@ReviewBot /${command}`)), /unsupported_telegram_replay_command/);
      await assert.rejects(replay.dispatch(envelope(text, 302, { from: { ...from, id: from.id + 1 } })), /invalid_principal_binding/);
      await assert.rejects(replay.dispatch(envelope(text, 303, { chat: { id: chat.id - 1 } })), /review_topic_mismatch/);
      await assert.rejects(replay.dispatch(envelope(text, 304, { message_thread_id: message_thread_id + 1 })), /review_topic_mismatch/);
      const switchedProduct = new TelegramReplay(reviews, { ...source,
        resolve: async sender => ({ context: await otherProduct.resolve(sender, productB), path: { ...target, scope: productB } }),
      });
      await assert.rejects(switchedProduct.dispatch(envelope(text, 305)), /review_topic_mismatch/);
      const switchedPersonal = new TelegramReplay(reviews, { ...source,
        resolve: async sender => ({ context: await principals.resolve(sender, personal), path: target }),
      });
      await assert.rejects(switchedPersonal.dispatch(envelope(text, 306)), /invalid_principal_binding/);
      assert.deepEqual(await read(), before);
    }
    for (const text of ['/unknown@DevBot', '/cancel@DevBot', '/help@DevBot status', '/commands@DevBot status', '/goal-review@DevBot']) {
      await assert.rejects(replay.dispatch(envelope(text)), /unsupported_telegram_replay_command/);
    }
  });
}
