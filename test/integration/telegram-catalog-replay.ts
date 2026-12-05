import assert from 'node:assert/strict';
import type { TestContext } from 'node:test';
import { planBytes, planDigest } from '../../src/contracts/digests.ts';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import type { TelegramAddress } from '../../src/contracts/identity.ts';
import { deny, sameGoal } from '../../src/contracts/scope.ts';
import type { Product } from '../../src/contracts/scope.ts';
import { Commands } from '../../src/persistence/commands.ts';
import { goalResource } from '../../src/persistence/ingress-policy.ts';
import { PolicyGate, PrincipalBroker } from '../../src/persistence/policy.ts';
import { scopeKey, scopeParts, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, DenialAuthority } from '../../src/persistence/postgres.ts';
import { OwnerReview } from '../../src/planning/review-ingress.ts';
import { TelegramReplay } from '../../src/planning/telegram-replay.ts';
import { gogo, isolation, model, organization, personal, planAuthority, planningMetadata, productB, task } from '../contracts/fixtures.ts';
import { emptyGoalIntake } from '../fixtures/goal-artifacts.ts';
import { address, v1ReviewCommand, v1ReviewRef } from '../fixtures/telegram-review.ts';
import { fixtureDeployment, provision, seedFixtureIdentity, storeGrant } from './pg-fixture.ts';

const receivingBot = { ...address, botId: '1002' };
const target = { scope: gogo, goalId: 'g4-telegram-catalog' };
const otherTarget = { scope: gogo, goalId: 'g4-telegram-catalog-other' };
const owner = { actorId: 'telegram-catalog-owner', principalId: 'telegram-catalog-owner' };
const sessionId = 'verified-catalog-owner';
const envelope = (text: string, updateId = 201, overrides: Partial<typeof v1ReviewCommand.message> = {}) => ({
  update_id: updateId,
  message: { ...v1ReviewCommand.message, message_id: updateId, text, ...overrides },
});

// Staffing oracle from the V1 inventory at master@0072f72, with fixture bot IDs.
const roles = [
  { id: 'project-manager', kind: 'coordinator', bot: { botId: '1003', username: 'PMBot' } },
  { id: 'backend-engineer', kind: 'specialist', bot: { botId: receivingBot.botId, username: 'DevBot' } },
  { id: 'code-reviewer', kind: 'reviewer', bot: { botId: '1004', username: 'ReviewBot' } },
  { id: 'release-manager', kind: 'release', bot: { botId: '1005', username: 'ReleaseBot' } },
] as const;
const provisioned = ['ai-engineer', 'business-analyst', 'data-engineer', 'database-engineer', 'devops-engineer',
  'frontend-engineer', 'mobile-engineer', 'qa-engineer', 'security-engineer', 'tech-lead'];
const staffingPending = ['delivery-manager', 'product-designer', 'product-manager', 'product-owner', 'solution-architect',
  'support-engineer', 'technical-writer', 'test-automation-engineer', 'ui-engineer', 'ux-researcher', 'ux-writer'];
const roster = { product: gogo, roles: [...roles,
  ...provisioned.map((id, n) => ({ id, kind: 'specialist' as const, bot: { botId: String(1100 + n), username: id.replaceAll('-', '_') + '_bot' } })),
  ...staffingPending.map(id => ({ id, kind: 'specialist' as const })),
],
  agentManager: { botId: '1006', username: 'AgentManagerBot' } };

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
        VALUES ($1,$2,$2,'owner',1,ARRAY['command','owner-review']::v2.id[],ARRAY['command','goal_read'])`, [scopeKey(scope), owner.actorId]);
      const session = createTrustedAdapter(() => ({
        version: 1, channel: 'gogo_telegram', scopeEpoch: 1, sessionId, boundScope: scope,
        authenticatedActorId: owner.actorId, selectedPrincipal: { version: 1, scope, role: 'owner', subject: owner },
        telegram: receivingBot,
      }), scope)(null);
      await seedFixtureIdentity(sql, session);
      if (scope === gogo) {
        for (const path of [target, otherTarget]) {
          await storeGrant(sql, { version: 1, kind: 'direct', grantId: path.goalId, revision: 1, revokeEpoch: 0,
            policyVersion: 'policy-1', grantor: owner, grantee: owner, granteeScope: scope,
            capability: { version: 1, capabilityId: path.goalId, action: 'read', resource: goalResource(path), purpose: 'owner-review',
              exportAllowed: false }, issuedAt: '2020-01-01T00:00:00Z', expiresAt: '2999-01-01T00:00:00Z', delegationAllowed: false }, session);
        }
      }
    }
  });
  await withConnection(admin, async sql => {
    for (const path of [target, otherTarget]) {
      const keys = [scopeKey(gogo), path.goalId];
      const goal = { version: 1, path, environmentId: fixtureDeployment.environmentId, owner,
        phase: 'intake', workflowSequence: 0, projectionLag: 0, objective: 'Replay catalog commands in the bound Goal topic',
        createdAt: '2020-01-01T00:00:00Z' };
      await sql.query('INSERT INTO v2.goals (scope_id,goal_id,owner_id,owner_actor,body) VALUES ($1,$2,$3,$4,$5)',
        [...keys, owner.principalId, owner.actorId, goal]);
      await sql.query('INSERT INTO v2.goal_heads (scope_id,goal_id,scope_epoch) VALUES ($1,$2,1)', keys);
    }
    const base = planAuthority().plan;
    const path = { ...otherTarget, planId: 'other-plan' };
    const tasks = [{ ...task, path: { ...path, taskId: task.path.taskId } }];
    const plan = { ...base, path, requestedBy: owner, scopeEpoch: 1, tasks,
      planning: planningMetadata({ ...base, requestedBy: owner, tasks }, fixtureDeployment.environmentId) };
    const keys = [scopeKey(gogo), path.goalId, path.planId];
    await sql.query(`INSERT INTO v2.plan_versions (scope_id,goal_id,plan_id,revision,digest,body,canonical_bytes)
      VALUES ($1,$2,$3,$4,$5,$6,$7)`, [...keys, plan.revision, planDigest(plan), plan, planBytes(plan)]);
    await sql.query('INSERT INTO v2.plan_tasks (scope_id,goal_id,plan_id,task_id) VALUES ($1,$2,$3,$4)', [...keys, task.path.taskId]);
    await sql.query('UPDATE v2.goal_heads SET plan_id=$3 WHERE (scope_id,goal_id)=($1,$2)', keys);
    const run = { ...tasks[0]!.path, executionRunId: 'catalog-run' };
    await sql.query('INSERT INTO v2.executions (scope_id,goal_id,plan_id,task_id,run_id,body) VALUES ($1,$2,$3,$4,$5,$6)',
      [...keys, run.taskId, run.executionRunId, { version: 1, path: run, agentId: 'catalog-agent', planDigest: planDigest(plan),
        scopeEpoch: 1, leaseEpoch: 1, state: 'running', sessionId, isolation, invocationId: 'catalog-invocation',
        fixRoundId: null, requestedModel: model, servedModel: null }]);
  });
  const brokerFor = (product: Product) => new PrincipalBroker(app, journal, fixtureDeployment,
    (telegram: TelegramAddress) => Promise.resolve({ channel: 'gogo_telegram', externalId: telegram.userId, sessionId, telegram }), product);
  const principals = brokerFor(gogo);
  const otherProduct = brokerFor(productB);
  const policy = { gate: new PolicyGate(principals), grant: (_context: unknown, request: { resource: { resourceId: string } }) =>
    Promise.resolve({ grantId: request.resource.resourceId, revision: 1, revokeEpoch: 0 }) };
  const commands = new Commands(principals.transactions, policy, emptyGoalIntake);
  const reviews = new OwnerReview(principals.transactions, {
    submit: async (context, input) => ({ event: await commands.execute(context, input), delivery: 'pending' }),
  }, policy, { reviewTelegramProduct: gogo, verifyReviewTopic: (_context, path, sender) =>
    Promise.resolve(sameGoal(path, sender.topicId === receivingBot.topicId ? target : otherTarget)) });
  const source = {
    botId: receivingBot.botId, botUsername: 'DevBot', reviewRef: v1ReviewRef, catalogProduct: gogo,
    catalog: { environmentId: fixtureDeployment.environmentId, roster },
    async resolve(sender: TelegramAddress) {
      const routes = new Map([[receivingBot.topicId, target], [String(Number(receivingBot.topicId) + 2), otherTarget]]);
      const path = routes.get(sender.topicId);
      if (sender.chatId !== receivingBot.chatId || !path) return deny('review_topic_mismatch');
      return { context: await principals.resolve(sender, gogo), path };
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

  await t.test('each of the 37 KEEP commands without a handler has its own reply', async () => {
    for (const [index, name] of keep.entries()) {
      if (['help', 'commands', 'goal-review', 'status', 'team'].includes(name)) continue;
      const text = `/${name}@DevBot`;
      assert.deepEqual(await replay.dispatch(envelope(text, 250 + index)),
        { code: 'telegram_command_unimplemented', text: 'chưa có trong V2' }, text);
      assert.deepEqual(await read(), before, text);
    }
  });

  await t.test('both mention forms and all four receiving role kinds read the bound catalog', async () => {
    const status = `Goal: ${target.goalId}\nGiai đoạn: intake\nPlan: chưa có\nExecution: chưa chạy\nPR: chưa có`;
    const known = ['GoGo · Team', 'project-manager: @PMBot (bot ID 1003)', 'backend-engineer: @DevBot (bot ID 1002)',
      'code-reviewer: @ReviewBot (bot ID 1004)', 'release-manager: @ReleaseBot (bot ID 1005)',
      'delivery-manager: staffing pending', 'AgentManager: @AgentManagerBot (bot ID 1006)'];
    for (const { bot } of roles) {
      const caller = new TelegramReplay(reviews, { ...source, botId: bot.botId, botUsername: bot.username });
      for (const command of ['status', 'team'] as const) {
        for (const text of [`/${command}@${bot.username}`, `@${bot.username} /${command}`]) {
          const reply = await caller.dispatch(envelope(text));
          assert.ok('code' in reply && 'text' in reply);
          assert.equal(reply.code, `telegram_command_${command}`);
          if (command === 'status') assert.equal(reply.text, status);
          else {
            const lines = reply.text.split('\n');
            for (const line of known) assert.ok(lines.includes(line), line);
            assert.equal(lines.filter(line => line.endsWith('staffing pending')).length, 11);
            assert.equal(lines.filter(line => line.includes('(bot ID ') && !line.startsWith('AgentManager:')).length, 14);
            assert.equal(lines.length, 27);
          }
        }
      }
    }
    const otherTopic = Number(receivingBot.topicId) + 2;
    assert.deepEqual(await replay.dispatch(envelope('/status@DevBot', 310, { message_thread_id: otherTopic })), {
      code: 'telegram_command_status', text: `Goal: ${otherTarget.goalId}\nGiai đoạn: intake\nPlan: other-plan · revision 1\nExecution: running\nPR: chưa có`,
    });
    assert.deepEqual(await read(), before);
  });

  await t.test('catalog replies require the receiving bot, numeric sender ACL, topic and GoGo scope', async () => {
    const { from, chat, message_thread_id } = v1ReviewCommand.message;
    for (const command of ['run', 'status', 'team']) {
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
    for (const command of ['status', 'team']) {
      const text = `/${command}@DevBot`;
      for (const roles of [roster.roles.filter(role => role.id !== 'backend-engineer'),
        roster.roles.map(role => role.id === 'backend-engineer' ? { id: role.id, kind: role.kind } : role)]) {
        const unprovisioned = new TelegramReplay(reviews, { ...source, catalog: { ...source.catalog, roster: { ...roster, roles } } });
        await assert.rejects(unprovisioned.dispatch(envelope(text)), /telegram_role_binding_unavailable/);
      }
      const foreign = new TelegramReplay(reviews, { ...source, catalog: { ...source.catalog, roster: { ...roster, product: productB } } });
      await assert.rejects(foreign.dispatch(envelope(text)), /telegram_role_binding_unavailable/);
      await assert.rejects(replay.dispatch(envelope(`${text} ${otherTarget.goalId}`)), /unsupported_telegram_replay_command/);
    }
    for (const text of ['/unknown@DevBot', '/cancel@DevBot', '/help@DevBot status', '/commands@DevBot status', '/goal-review@DevBot']) {
      await assert.rejects(replay.dispatch(envelope(text)), /unsupported_telegram_replay_command/);
    }
  });
}
