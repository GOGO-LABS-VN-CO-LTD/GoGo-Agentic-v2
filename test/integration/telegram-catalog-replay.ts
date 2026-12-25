import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type { TestContext } from 'node:test';
import { canonicalDigest, planBytes, planDigest } from '../../src/contracts/digests.ts';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import { publishDeliveryKey, stopEvidence } from '../../src/contracts/execution.ts';
import type { StopResult } from '../../src/contracts/execution.ts';
import type { TelegramAddress } from '../../src/contracts/identity.ts';
import { deny, sameGoal } from '../../src/contracts/scope.ts';
import type { GoalPath, Product } from '../../src/contracts/scope.ts';
import { telegramOnce } from '../../src/entry/telegram.ts';
import { SandboxPublisher } from '../../src/execution/internal/publisher.ts';
import { SavedWorkStore } from '../../src/execution/internal/saved-work.ts';
import { createLinkedWorktree, TrustedWorkspaceRegistry, workspaceEntry } from '../../src/execution/internal/worktrees.ts';
import type { WorkspaceBinding } from '../../src/execution/internal/worktrees.ts';
import { Commands } from '../../src/persistence/commands.ts';
import { goalResource } from '../../src/persistence/ingress-policy.ts';
import { PolicyGate, PrincipalBroker } from '../../src/persistence/policy.ts';
import { FileDenialJournal } from '../../src/persistence/journal.ts';
import { migrate, postgresPool, scopeKey, scopeParts, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, DenialAuthority, Sql } from '../../src/persistence/postgres.ts';
import { OwnerReview } from '../../src/planning/review-ingress.ts';
import { TelegramReplay } from '../../src/planning/telegram-replay.ts';
import { gogo, isolation, model, organization, personal, planAuthority, planningMetadata, productB, task } from '../contracts/fixtures.ts';
import { emptyGoalIntake } from '../fixtures/goal-artifacts.ts';
import { address, v1ReviewCommand, v1ReviewRef } from '../fixtures/telegram-review.ts';
import { restoreEmptyFixture } from './brain-inventory-fixture.ts';
import { fixtureDeployment, provision, resolveFixtureIdentity, seedDeployment, seedFixtureIdentity, storeGrant } from './pg-fixture.ts';
import { seedTelegramBinding, seedTelegramPollOperator } from './telegram-long-poll.ts';

const receivingBot = { ...address, botId: '1002' };
const target = { scope: gogo, goalId: 'g4-telegram-catalog' };
const otherTarget = { scope: gogo, goalId: 'g4-telegram-catalog-other' };
const owner = { actorId: 'telegram-catalog-owner', principalId: 'telegram-catalog-owner' };
const sessionId = 'verified-catalog-owner';
const otherTopic = Number(receivingBot.topicId) + 2;
const ownerSession = (scope: Product) => createTrustedAdapter(() => ({
  version: 1, channel: 'gogo_telegram', scopeEpoch: 1, sessionId, boundScope: scope,
  authenticatedActorId: owner.actorId, selectedPrincipal: { version: 1, scope, role: 'owner', subject: owner },
  telegram: receivingBot,
}), scope)(null);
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
  'frontend-engineer', 'mobile-engineer', 'qa-engineer', 'security-engineer', 'solution-architect'];
const staffingPending = ['delivery-manager', 'product-designer', 'product-manager', 'product-owner', 'sre-engineer',
  'support-engineer', 'tech-lead', 'technical-writer', 'test-automation-engineer', 'ui-engineer', 'ux-researcher'];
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

// `session` opens one more single-connection admin pool, closed with the database (#353 lock choreography).
type CatalogDatabase = { admin: ConnectionPool; app: ConnectionPool; journal: DenialAuthority; session: () => ConnectionPool };

export async function withCatalogDatabase(host: ConnectionPool, adminUri: string, temporary: string,
  run: (db: CatalogDatabase) => Promise<void>) {
  const directory = await mkdtemp(join(temporary, 'telegram-catalog-'));
  const journal = new FileDenialJournal(join(directory, 'journal'), join(directory, 'witness', 'head.json'), randomBytes(32));
  await mkdir(join(directory, 'journal'), { mode: 0o700 });
  await mkdir(join(directory, 'witness'), { mode: 0o700 });
  await journal.initialize();
  const database = 'v2_telegram_catalog';
  const pools: ConnectionPool[] = [];
  function pool(role?: 'app' | 'recovery' | 'brain_inventory_verifier') {
    const url = new URL(adminUri);
    url.pathname = '/' + database;
    if (role) {
      url.username = 'v2_' + role + '_fixture';
      url.password = 'v2-' + role + '-fixture';
    }
    // The poll advisory lock and its broker require independent app sessions.
    const connection = postgresPool(url.href, role === 'app' ? 2 : 1, { connectionTimeoutMillis: 5_000, allowExitOnIdle: true });
    pools.push(connection);
    return connection;
  }
  await withConnection(host, sql => sql.query(`CREATE DATABASE ${database}`));
  try {
    const admin = pool();
    await withConnection(admin, sql => sql.query(`GRANT CREATE ON DATABASE ${database} TO v2_owner;
      GRANT CREATE ON SCHEMA public TO v2_owner; CREATE EXTENSION vector WITH SCHEMA public`));
    await migrate(admin);
    await seedDeployment(admin);
    await restoreEmptyFixture(pool('recovery'), pool('brain_inventory_verifier'), journal);
    await run({ admin, app: pool('app'), journal, session: () => pool() });
  } finally {
    await Promise.all(pools.map(connection => connection.end()));
    await withConnection(host, sql => sql.query(`DROP DATABASE ${database}`));
  }
}

async function seedCatalog({ admin }: CatalogDatabase) {
  await provision(admin, async sql => {
    for (const scope of [organization, { ...organization, workspaceId: gogo.workspaceId },
      { ...organization, workspaceId: productB.workspaceId }, gogo, productB, personal]) {
      await sql.query('INSERT INTO v2.scopes(root_kind,root_id,workspace,product) VALUES ($1,$2,$3,$4)', scopeParts(scope));
    }
    for (const scope of [gogo, productB]) {
      await sql.query(`INSERT INTO v2.memberships (scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
        VALUES ($1,$2,$2,'owner',1,ARRAY['owner-review']::v2.id[],ARRAY['goal_read'])`, [scopeKey(scope), owner.actorId]);
      const session = ownerSession(scope);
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
  });
  const addPlan = (goal: GoalPath, planId: string) => withConnection(admin, async sql => {
    const base = planAuthority().plan;
    const path = { ...goal, planId };
    const tasks = [{ ...task, path: { ...path, taskId: task.path.taskId } }];
    const plan = { ...base, path, requestedBy: owner, scopeEpoch: 1, tasks,
      planning: planningMetadata({ ...base, requestedBy: owner, tasks }, fixtureDeployment.environmentId) };
    const keys = [scopeKey(gogo), path.goalId, path.planId];
    await sql.query(`INSERT INTO v2.plan_versions (scope_id,goal_id,plan_id,revision,digest,body,canonical_bytes)
      VALUES ($1,$2,$3,$4,$5,$6,$7)`, [...keys, plan.revision, planDigest(plan), plan, planBytes(plan)]);
    await sql.query('INSERT INTO v2.plan_tasks (scope_id,goal_id,plan_id,task_id) VALUES ($1,$2,$3,$4)', [...keys, task.path.taskId]);
    await sql.query('UPDATE v2.goal_heads SET plan_id=$3 WHERE (scope_id,goal_id)=($1,$2)', keys);
    return plan;
  });
  const addRun = async (sql: Sql, plan: Awaited<ReturnType<typeof addPlan>>, executionRunId: string, leaseEpoch: number) => {
    const run = { ...plan.tasks[0]!.path, executionRunId };
    await sql.query('INSERT INTO v2.executions (scope_id,goal_id,plan_id,task_id,run_id,body) VALUES ($1,$2,$3,$4,$5,$6)',
      [scopeKey(gogo), run.goalId, run.planId, run.taskId, run.executionRunId,
        { version: 1, path: run, agentId: 'catalog-agent', planDigest: planDigest(plan),
          scopeEpoch: 1, leaseEpoch, state: 'running', sessionId, isolation, invocationId: 'catalog-invocation',
          fixRoundId: null, requestedModel: model, servedModel: null }]);
    return run;
  };
  const otherPlan = await addPlan(otherTarget, 'other-plan');
  const otherRun = await withConnection(admin, sql => addRun(sql, otherPlan, 'catalog-run', 1));
  const read = () => withConnection(admin, async sql => {
    const { rows: [state] } = await sql.query(`SELECT
      (SELECT count(*)::int FROM v2.inbox) AS domain_events,
      (SELECT count(*)::int FROM v2.outbox) AS command_outbox,
      (SELECT count(*)::int FROM v2.checkpoints) AS checkpoints,
      (SELECT count(*)::int FROM v2.run_checkpoints) AS run_checkpoints,
      (SELECT count(*)::int FROM v2.effect_receipts) AS effect_receipts,
      (SELECT count(*)::int FROM v2.action_intents) AS action_intents,
      (SELECT count(*)::int FROM v2.delivery_attempts) AS delivery_attempts`);
    return state;
  });
  const before = await read();
  assert.deepEqual(before, { domain_events: 0, command_outbox: 0, checkpoints: 0, run_checkpoints: 0, effect_receipts: 0,
    action_intents: 0, delivery_attempts: 0 });

  return { addPlan, addRun, otherPlan, otherRun, before, read };
}

const brokerFor = ({ app, journal }: CatalogDatabase, product: Product) => new PrincipalBroker(app, journal, fixtureDeployment,
  (telegram: TelegramAddress) => Promise.resolve({ channel: 'gogo_telegram', externalId: telegram.userId, sessionId, telegram }), product);

export async function telegramCatalogReplayCases(t: TestContext, db: CatalogDatabase) {
  const { read, before } = await seedCatalog(db);
  const principals = brokerFor(db, gogo);
  const otherProduct = brokerFor(db, productB);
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
      const routes = new Map([[receivingBot.topicId, target], [String(otherTopic), otherTarget]]);
      const path = routes.get(sender.topicId);
      if (sender.chatId !== receivingBot.chatId || !path) return deny('review_topic_mismatch');
      return { context: await principals.resolve(sender, gogo), path };
    },
  };
  const replay = new TelegramReplay(reviews, source);
  const pendingReply = { code: 'telegram_command_pending', text: 'chưa hỗ trợ trong V2' };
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

  // Keep the protected PostgreSQL A TAP label. Three of the original 39 now have read handlers.
  await t.test('each of the 39 KEEP commands without a handler has its own reply', async () => {
    const unimplemented = keep.filter(name => !['help', 'commands', 'goal-review', 'status', 'team', 'goal-status'].includes(name));
    assert.equal(unimplemented.length, 36);
    // #353: /goal-status belongs to the AgentManager. A role bot refuses it instead of the placeholder.
    await assert.rejects(replay.dispatch(envelope('/goal-status@DevBot', 249)), /telegram_role_binding_unavailable/);
    for (const [index, name] of unimplemented.entries()) {
      const text = `/${name}@DevBot`;
      assert.deepEqual(await replay.dispatch(envelope(text, 250 + index)),
        { code: 'telegram_command_unimplemented', text: 'chưa có trong V2' }, text);
      assert.deepEqual(await read(), before, text);
    }

    // Check both read commands with both mention forms for every receiving role.
    const status = `Goal: ${target.goalId}\nGiai đoạn: intake\nPlan: chưa có\nExecution: chưa chạy\nPR: chưa có`;
    const inventory = await readFile(new URL('../../docs/parity/v1-parity-inventory.md', import.meta.url), 'utf8');
    const staffing = inventory.split('## Staffing')[1]!.split('## Unknowns')[0]!;
    const expectedRoles = [...staffing.matchAll(/^\| ([a-z-]+) \| .* \| (Provisioned|Staffing pending) \|/gmu)]
      .map(([, id, state]) => [id, state === 'Provisioned' ? 'provisioned' : 'staffing pending']);
    assert.equal(expectedRoles.filter(([, state]) => state === 'provisioned').length, 14);
    assert.equal(expectedRoles.filter(([, state]) => state === 'staffing pending').length, 11);
    for (const { bot } of roles) {
      const caller = new TelegramReplay(reviews, { ...source, botId: bot.botId, botUsername: bot.username });
      for (const command of ['status', 'team'] as const) {
        for (const text of [`/${command}@${bot.username}`, `@${bot.username} /${command}`]) {
          const reply = await caller.dispatch(envelope(text));
          assert.ok('code' in reply && 'text' in reply);
          assert.equal(reply.code, `telegram_command_${command}`);
          if (command === 'status') assert.equal(reply.text, status);
          else {
            const [heading, ...lines] = reply.text.split('\n');
            assert.equal(heading, 'GoGo · Team');
            assert.equal(lines.pop(), 'AgentManager: @AgentManagerBot (bot ID 1006)');
            const actual = lines.map(line => {
              const match = /^([a-z-]+): (staffing pending|@[A-Za-z][A-Za-z0-9_]* \(bot ID [1-9][0-9]*\))$/u.exec(line);
              assert.ok(match, line);
              return [match[1], match[2] === 'staffing pending' ? match[2] : 'provisioned'];
            });
            assert.deepEqual(actual.sort(), expectedRoles.sort());
            for (const { id, bot } of roles) assert.ok(lines.includes(`${id}: @${bot.username} (bot ID ${bot.botId})`), id);
          }
        }
      }
    }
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

export async function telegramCatalogPollCases(t: TestContext, db: CatalogDatabase, repository: string) {
  const { admin, app, journal } = db;
  const { addPlan, addRun, otherPlan, otherRun, before, read } = await seedCatalog(db);
  const principals = brokerFor(db, gogo);
  const verifiedOwner = await resolveFixtureIdentity(app, ownerSession(gogo), journal);
  await provision(admin, async sql => {
    await seedTelegramPollOperator(sql, verifiedOwner);
    await seedTelegramBinding(sql, 'catalog-topic', target, v1ReviewRef, receivingBot);
    await seedTelegramBinding(sql, 'catalog-other-topic', otherTarget, v1ReviewRef,
      { ...receivingBot, topicId: String(otherTopic) });
  });
  const run = (updates: unknown[], sent: unknown[], publicationLedgerPath?: string) => telegramOnce({
    pool: app, journal, deployment: { ...fixtureDeployment, telegramProduct: gogo },
    bot: { botId: receivingBot.botId, username: 'DevBot', tokenRef: '/fixture/telegram/dev' },
    roleCatalog: roster, senderSessionId: sessionId,
    ...(publicationLedgerPath && { publicationLedgerPath }),
    pollOperator: { externalId: 'telegram-poll-service', sessionId: 'telegram-poll-service' },
    authority: {
      reviewTelegramProduct: gogo,
      verifyReviewTopic: (_context, path, sender) =>
        Promise.resolve(sameGoal(path, sender.topicId === receivingBot.topicId ? target : otherTarget)),
      resolvePlanDigests: () => assert.fail('catalog must not resolve a command plan'),
      resolveDecision: () => assert.fail('catalog must not resolve a command decision'),
      resolveReplan: () => assert.fail('catalog must not resolve a replan'),
    },
    intake: emptyGoalIntake, grant: (_context, { resource }) =>
      Promise.resolve({ grantId: resource.resourceId, revision: 1, revokeEpoch: 0 }),
    transportForBot: () => request => {
      if (request.method === 'getUpdates') return Promise.resolve({ status: 200, body: { ok: true, result: updates } });
      sent.push(request.body);
      return Promise.resolve({ status: 200, body: { ok: true, result: { message_id: 123 } } });
    },
  });

  await t.test('telegramOnce advances the full catalog batch for an Owner with only goal.read and goal_read', async () => {
    const sent: unknown[] = [];
    const updates = [envelope('/status@DevBot', 401), envelope('/team@DevBot', 402),
      envelope('/run@DevBot', 403)];
    const batch = await run(updates, sent);
    assert.deepEqual(batch.dispositions.map(row => 'reply' in row && row.reply && 'code' in row.reply ? row.reply.code : undefined),
      ['telegram_command_status', 'telegram_command_team', 'telegram_command_pending']);
    assert.deepEqual(sent, batch.dispositions.map(row => ({
      chat_id: receivingBot.chatId, message_thread_id: Number(receivingBot.topicId),
      text: 'reply' in row && row.reply && 'text' in row.reply ? row.reply.text : undefined,
    })));
    const { rows } = await withConnection(admin, sql =>
      sql.query('SELECT next_offset::int FROM v2.telegram_polls WHERE bot_id=$1', [receivingBot.botId]));
    assert.equal(rows[0]?.next_offset, 404);
    assert.deepEqual((await run(updates, sent)).dispositions,
      updates.map(update => ({ updateId: update.update_id, disposition: 'reply', eventId: null })));
    assert.equal(sent.length, 3);
    assert.deepEqual(await read(), before);
  });

  await t.test('telegramOnce shows a confirmed publisher receipt only in the current Goal attempt', async test => {
    const directory = await mkdtemp(join(tmpdir(), 'telegram-catalog-publish-'));
    test.after(() => rm(directory, { recursive: true, force: true }));
    const repo = join(directory, 'repo');
    const tenantRoot = join(directory, 'tenant');
    const git = (cwd: string, ...args: string[]) =>
      execFileSync('git', ['-C', cwd, ...args], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
    git(directory, 'clone', '--shared', '--no-checkout', '--quiet', repository, repo);
    git(repo, 'update-ref', 'refs/heads/catalog-base', 'HEAD');
    await mkdir(tenantRoot);
    const file = 'README.md';
    const manifest = workspaceEntry({ scope: gogo, repository: repo, ref: 'catalog-base', tenantRoot,
      worktreeRoot: join(tenantRoot, 'trees'), allowedPaths: [file], credentialRef: 'catalog-credential' });
    const binding: WorkspaceBinding = {
      version: 1, path: otherRun, repositoryId: manifest.repositoryId, canonicalRef: manifest.canonicalRef,
      baseOid: manifest.baseOid, queueId: 'catalog-queue', worktreeId: manifest.worktreeId, sessionId,
      credentialRef: manifest.credentialRef, leaseId: 'catalog-lease-1', leaseEpoch: 1, allowedPathsDigest: manifest.allowedPathsDigest,
    };
    const root = createLinkedWorktree(repo, manifest, binding);
    await writeFile(join(root, file), 'Approved catalog fixture change\n');
    const addLease = async (sql: Sql, lease: WorkspaceBinding, launchIntent: string, state: 'held' | 'released') => {
      const { path, worktreeId, leaseId, leaseEpoch } = lease;
      const body = { path, worktreeId, leaseId, epoch: leaseEpoch, scopeEpoch: 1, state, expiresAt: '2999-01-01T00:00:00Z' };
      await sql.query(`INSERT INTO v2.leases
        (scope_id,goal_id,plan_id,task_id,run_id,worktree_id,lease_id,epoch,scope_epoch,state,expires_at,body,launch_intent,launch_started)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,1,$9,$10,$11,$12,true)`,
      [scopeKey(gogo), path.goalId, path.planId, path.taskId, path.executionRunId, worktreeId, leaseId, leaseEpoch,
        state, body.expiresAt, body, launchIntent]);
    };

    const attemptId = 'catalog-attempt-1';
    await withConnection(admin, sql => addLease(sql, binding, attemptId, 'held'));
    const timestamp = '2026-12-01T00:00:00Z';
    const slotNonce = '7734b0eb-93d3-4d2c-99ab-6a0cf06e87c5';
    const containerId = 'c'.repeat(64);
    const observation = { attemptId, slotNonce, daemonId: 'fixture-daemon', containerId, exited: true,
      removed: true, everStarted: true, exitCode: 0, hostProcesses: 0 } as const;
    const stop: StopResult = { version: 1, outcome: 'verified_stopped', requestedSignal: 'TERM',
      signalDelivery: 'confirmed', killed: false, observation, evidence: stopEvidence(observation), recordedAt: timestamp,
      identity: { version: 1, path: otherRun, provider: 'codex', slotNonce, invocationId: 'catalog-invocation',
        attemptId, sessionId, hostId: 'fixture-host', bootId: '7734b0eb-93d3-4d2c-99ab-6a0cf06e87c5',
        daemonId: observation.daemonId, containerId, imageId: `sha256:${'d'.repeat(64)}`, startedAt: timestamp,
        pid: 7, pgid: 7, processStart: '123' } };
    const store = new SavedWorkStore(join(tenantRoot, 'artifacts'), gogo, new TrustedWorkspaceRegistry([manifest]), {
      assertCurrent: (candidate, receipt) => { assert.deepEqual(candidate, binding); assert.deepEqual(receipt, stop); },
    });
    const ledgerPath = join(directory, 'publish.sqlite');
    const pull = { number: 272, url: 'https://github.com/fixture/sandbox/pull/272' };
    let branchHead: string | undefined;
    let pullCreated = false;
    const publisher = new SandboxPublisher(ledgerPath, () => Promise.resolve({
      readRef: ref => Promise.resolve(ref === binding.canonicalRef ? binding.baseOid : branchHead ?? null),
      findPulls: () => Promise.resolve(pullCreated && branchHead ? [{ ...pull, sha: branchHead }] : []),
      push: (_root, _ref, _expectedOld, sha) => { branchHead = sha; return Promise.resolve(); },
      createPull: () => { pullCreated = true; return Promise.resolve(); },
    }));
    const runSql = <T>(work: (sql: Sql) => Promise<T>) => withConnection(admin, sql => transaction(sql, work));
    const receipt = await publisher.publish({
      binding, attemptId, store, stopped: { root, receipt: stop }, runSql,
      target: { repositoryId: 1, installationId: 1, owner: 'fixture', repo: 'sandbox' },
      write: { key: 'catalog-change', file, baseSha: binding.baseOid, baseRef: binding.canonicalRef },
      assertApproval: () => Promise.resolve(),
      leases: {
        withMutation: (_lease, work, _signal, fence) => runSql(async sql => {
          await fence?.lockGoal(sql);
          const { rows } = await sql.query('SELECT state FROM v2.leases WHERE scope_id=$1 AND lease_id=$2 FOR UPDATE',
            [scopeKey(gogo), binding.leaseId]);
          assert.equal(rows[0]?.state, 'held');
          return work({ assertHeld: () => Promise.resolve() }, sql);
        }),
        recordStop: () => runSql(async sql => {
          await sql.query(`UPDATE v2.leases SET state='released', body=jsonb_set(body,'{state}','"released"')
            WHERE scope_id=$1 AND lease_id=$2`, [scopeKey(gogo), binding.leaseId]);
          return 'released' as const;
        }),
      },
    });
    assert.match(branchHead ?? '', /^[a-f0-9]{40}$/u);
    assert.deepEqual(receipt, { status: 'published', ...pull, sha: branchHead });

    const firstPlan = await addPlan(target, 'catalog-independent-plan');
    await withConnection(admin, sql => addRun(sql, firstPlan, 'catalog-independent-run', 1));
    const statusLine = async (updateId: number, topic: number) => {
      const sent: unknown[] = [];
      const { dispositions: [result] } = await run([envelope('/status@DevBot', updateId, { message_thread_id: topic })], sent, ledgerPath);
      assert.ok(result && 'reply' in result && result.reply && 'code' in result.reply);
      assert.equal(result.reply.code, 'telegram_command_status');
      assert.deepEqual(sent, [{ chat_id: receivingBot.chatId, message_thread_id: topic, text: result.reply.text }]);
      return result.reply.text;
    };
    const prLine = `PR: #${pull.number} ${pull.url} · head ${branchHead}`;
    assert.equal(await statusLine(404, otherTopic),
      `Goal: ${otherTarget.goalId}\nGiai đoạn: intake\nPlan: other-plan · revision 1\nExecution: running\n${prLine}`);
    assert.equal(await statusLine(405, Number(receivingBot.topicId)),
      `Goal: ${target.goalId}\nGiai đoạn: intake\nPlan: catalog-independent-plan · revision 1\nExecution: running\nPR: chưa có`);
    // Develop keys successor publication rows by action and attempt instead of action alone.
    const inLedger = <T>(work: (db: DatabaseSync) => T) => {
      const ledger = new DatabaseSync(ledgerPath);
      try { return work(ledger); } finally { ledger.close(); }
    };
    const action = inLedger(ledger => {
      const key = ledger.prepare('SELECT key FROM g5_publish').get()?.key;
      assert.ok(typeof key === 'string');
      assert.equal(ledger.prepare('UPDATE g5_publish SET key=? WHERE key=?')
        .run(publishDeliveryKey(key, attemptId), key).changes, 1);
      return key;
    });
    const otherStatus = (pr: string) =>
      `Goal: ${otherTarget.goalId}\nGiai đoạn: intake\nPlan: other-plan · revision 1\nExecution: running\n${pr}`;
    const unverified = 'PR: publication chưa xác minh';
    assert.equal(await statusLine(406, otherTopic), otherStatus(prLine));
    // The marker SandboxPublisher writes when a replay finds the remote ref on another SHA.
    const conflicted = async (updateId: number) => {
      inLedger(ledger => {
        ledger.exec('CREATE TABLE IF NOT EXISTS g5_publish_conflicts (action_id TEXT PRIMARY KEY, evidence_digest TEXT NOT NULL)');
        ledger.prepare('INSERT INTO g5_publish_conflicts VALUES (?, ?) ON CONFLICT DO NOTHING')
          .run(action, canonicalDigest({ sha: branchHead, actual: 'f'.repeat(40) }));
      });
      try {
        assert.equal(await statusLine(updateId, otherTopic), otherStatus(unverified));
      } finally {
        inLedger(ledger => ledger.exec('DROP TABLE g5_publish_conflicts'));
      }
    };
    await test.test('F-04 a publish readback conflict voids the confirmed receipt', async () => {
      await conflicted(407);
      assert.equal(await statusLine(408, otherTopic), otherStatus(prLine));
    });
    await test.test('F-05 a lost acknowledgement reads the adopted receipt of the same delivery', async () => {
      const stored = inLedger(ledger => {
        const row = ledger.prepare('SELECT receipt FROM g5_publish').get()?.receipt;
        assert.ok(typeof row === 'string');
        assert.equal(ledger.prepare('UPDATE g5_publish SET receipt=NULL, pull_dispatched=1').run().changes, 1);
        return row;
      });
      assert.equal(await statusLine(409, otherTopic), otherStatus(unverified));
      // The rows the independent reader's adoption stores for this delivery.
      await runSql(async sql => {
        const delivery = [scopeKey(gogo), otherTarget.goalId, action, attemptId];
        const where = "FROM v2.delivery_attempts WHERE (scope_id,goal_id,action_id,attempt_id)=($1,$2,$3,$4) AND body->>'kind'='g5_publish'";
        await sql.query(`INSERT INTO v2.g5_publish_dispatches (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id)
          SELECT scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id ${where} ON CONFLICT DO NOTHING`, delivery);
        const adopted = await sql.query(`INSERT INTO v2.g5_publish_adopted_receipts
          (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id,receipt_digest,receipt)
          SELECT scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id,$5,$6::jsonb ${where}`,
        [...delivery, canonicalDigest(receipt), stored]);
        assert.equal(adopted.rowCount, 1);
      });
      assert.equal(await statusLine(410, otherTopic), otherStatus(prLine));
      await conflicted(411);
      assert.equal(await statusLine(412, Number(receivingBot.topicId)),
        `Goal: ${target.goalId}\nGiai đoạn: intake\nPlan: catalog-independent-plan · revision 1\nExecution: running\nPR: chưa có`);
      inLedger(ledger => assert.equal(ledger.prepare('UPDATE g5_publish SET receipt=?').run(stored).changes, 1));
      assert.equal(await statusLine(413, otherTopic), otherStatus(prLine));
    });
    await runSql(async sql => {
      const successor = await addRun(sql, otherPlan, 'catalog-successor-run', 2);
      await addLease(sql, { ...binding, path: successor, leaseId: 'catalog-lease-2', leaseEpoch: 2 }, 'catalog-attempt-2', 'held');
    });
    const stamped = await read();
    assert.equal(stamped?.effect_receipts, 1);
    assert.equal(await statusLine(414, otherTopic), otherStatus('PR: chưa có'));
    assert.deepEqual(await read(), stamped);

    await test.test('F-06 catalog evidence policies bind to the Goal Owner, not to a visible attempt', async () => {
      // Direct SELECTs as v2_app in the Telegram owner-review read context, without the Goal filter /status adds.
      const visible = () => principals.transactions.run(verifiedOwner, { purpose: 'owner-review', action: 'read' }, async sql => {
        const goals = async (table: string) => (await sql.query(`SELECT goal_id FROM v2.${table} ORDER BY goal_id`)).rows
          .map(row => String(row.goal_id));
        return { attempts: await goals('delivery_attempts'), receipts: await goals('effect_receipts'),
          adopted: await goals('g5_publish_adopted_receipts') };
      });
      const own = [otherTarget.goalId];
      assert.deepEqual(await visible(), { attempts: own, receipts: own, adopted: own });
      // A second Owner in the same scope takes the Goal that holds every publication row.
      const stranger = { actorId: 'telegram-catalog-stranger', principalId: 'telegram-catalog-stranger' };
      await provision(admin, async sql => {
        await sql.query(`INSERT INTO v2.memberships (scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
          VALUES ($1,$2,$2,'owner',1,ARRAY['owner-review']::v2.id[],ARRAY['goal_read'])`, [scopeKey(gogo), stranger.actorId]);
      });
      await withConnection(admin, async sql => {
        const moved = await sql.query(`UPDATE v2.goals SET owner_id=$3, owner_actor=$4, body=jsonb_set(body,'{owner}',$5::jsonb)
          WHERE (scope_id,goal_id)=($1,$2)`,
        [scopeKey(gogo), otherTarget.goalId, stranger.principalId, stranger.actorId, JSON.stringify(stranger)]);
        assert.equal(moved.rowCount, 1);
      });
      assert.deepEqual(await visible(), { attempts: [], receipts: [], adopted: [] });
      // The pilot Owner membership holds goal_read and command; command reads every attempt of the scope through scoped_read.
      await provision(admin, async sql => {
        const widened = await sql.query(`UPDATE v2.memberships SET privileges = ARRAY['goal_read', 'command']
          WHERE scope_id = $1 AND principal_id = $2`, [scopeKey(gogo), owner.principalId]);
        assert.equal(widened.rowCount, 1);
      });
      const widened = await visible();
      assert.deepEqual(widened.attempts, own, 'fixture: command must expose the other Owner attempt through scoped_read');
      // Not a catalog grant: scoped_read (0003_control.sql:361) gives command every effect receipt of the scope.
      assert.deepEqual(widened.receipts, widened.attempts);
      assert.deepEqual(widened.adopted, [], 'adopted receipt of another Owner Goal is readable');
    });
  });
}
