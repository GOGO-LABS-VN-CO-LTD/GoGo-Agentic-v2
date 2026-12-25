import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { TestContext } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { z } from 'zod';
import { canonicalDigest, planBytes, planDigest } from '../../src/contracts/digests.ts';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import type { TelegramAddress, TenantContext } from '../../src/contracts/identity.ts';
import { sameGoal } from '../../src/contracts/scope.ts';
import type { GoalPath, Product, Subject } from '../../src/contracts/scope.ts';
import type { UsageInvocation } from '../../src/contracts/usage.ts';
import { telegramOnce } from '../../src/entry/telegram.ts';
import { goalResource } from '../../src/persistence/ingress-policy.ts';
import { PrincipalBroker } from '../../src/persistence/policy.ts';
import { scopeKey, scopeParts, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, DenialAuthority } from '../../src/persistence/postgres.ts';
import { appendUsage } from '../../src/persistence/usage.ts';
import { settlement } from '../../src/reasoning/receipt.ts';
import { gogo, isolation, model, organization, planAuthority, planningMetadata, task } from '../contracts/fixtures.ts';
import { emptyGoalIntake } from '../fixtures/goal-artifacts.ts';
import { pull, seedPublication, writeLedger } from '../fixtures/telegram-goal-publication.ts';
import { v1ReviewCommand } from '../fixtures/telegram-review.ts';
import { fixtureDeployment, provision, resolveFixtureIdentity, seedFixtureIdentity, storeGrant } from './pg-fixture.ts';
import { seedTelegramBinding, seedTelegramPollOperator } from './telegram-long-poll.ts';

type GoalStatusDatabase = { admin: ConnectionPool; app: ConnectionPool; journal: DenialAuthority; session: () => ConnectionPool };

// The AgentManager bot receives Goal commands. The DevBot role bot shares the roster but not Goal commands.
const coordinator = { botId: '1006', username: 'AgentManagerBot' };
const route = { botId: coordinator.botId, chatId: String(v1ReviewCommand.message.chat.id),
  topicId: String(v1ReviewCommand.message.message_thread_id), userId: String(v1ReviewCommand.message.from.id) };
const otherRoute = { ...route, topicId: String(Number(route.topicId) + 2) };
// No Goal id is a substring of another, so the leak check below can match ids as plain text.
const target = { scope: gogo, goalId: 'g4-status-alpha' };
const otherTarget = { scope: gogo, goalId: 'g4-status-beta' };
const strangerTarget = { scope: gogo, goalId: 'g4-status-gamma' };
const owner = { actorId: 'goal-status-owner', principalId: 'goal-status-owner' };
const stranger = { actorId: 'goal-status-stranger', principalId: 'goal-status-stranger' };
const reviewRef = 'goal-status-review';
const sessionId = 'verified-goal-status-owner';
const roster = { product: gogo, roles: [
  { id: 'backend-engineer', kind: 'specialist' as const, bot: { botId: '1002', username: 'DevBot' } },
], agentManager: coordinator };
const ownerSession = (scope: Product) => createTrustedAdapter(() => ({
  version: 1, channel: 'gogo_telegram', scopeEpoch: 1, sessionId, boundScope: scope,
  authenticatedActorId: owner.actorId, selectedPrincipal: { version: 1, scope, role: 'owner', subject: owner },
  telegram: route,
}), scope)(null);
const message = (text: string, update_id: number, overrides: Partial<typeof v1ReviewCommand.message> = {}) =>
  ({ update_id, message: { ...v1ReviewCommand.message, message_id: update_id, text, ...overrides } });

async function seedGoal(admin: ConnectionPool, path: GoalPath, subject: Subject, phase: string | null, agentId: string) {
  return withConnection(admin, async sql => {
    const keys = [scopeKey(path.scope), path.goalId];
    await sql.query('INSERT INTO v2.goals (scope_id,goal_id,owner_id,owner_actor,body) VALUES ($1,$2,$3,$4,$5)', [...keys,
      subject.principalId, subject.actorId, { version: 1, path, environmentId: fixtureDeployment.environmentId, owner: subject,
        phase: 'intake', workflowSequence: 0, projectionLag: 0, objective: 'Report the Goal status in its Topic',
        createdAt: '2020-01-01T00:00:00Z' }]);
    await sql.query('INSERT INTO v2.goal_heads (scope_id,goal_id,scope_epoch) VALUES ($1,$2,1)', keys);
    const base = planAuthority().plan;
    const planPath = { ...path, planId: path.goalId + '-plan' };
    const tasks = [{ ...task, path: { ...planPath, taskId: task.path.taskId } }];
    const plan = { ...base, path: planPath, requestedBy: subject, scopeEpoch: 1, tasks,
      planning: planningMetadata({ ...base, requestedBy: subject, tasks }, fixtureDeployment.environmentId) };
    await sql.query(`INSERT INTO v2.plan_versions (scope_id,goal_id,plan_id,revision,digest,body,canonical_bytes)
      VALUES ($1,$2,$3,$4,$5,$6,$7)`, [...keys, planPath.planId, plan.revision, planDigest(plan), plan, planBytes(plan)]);
    await sql.query('INSERT INTO v2.plan_tasks (scope_id,goal_id,plan_id,task_id) VALUES ($1,$2,$3,$4)', [...keys, planPath.planId, task.path.taskId]);
    await sql.query('UPDATE v2.goal_heads SET plan_id=$3 WHERE (scope_id,goal_id)=($1,$2)', [...keys, planPath.planId]);
    if (phase) {
      await sql.query(`UPDATE v2.goal_heads SET sequence=1,workflow_sequence=1,workflow_token=$3,workflow_phase=$4
        WHERE (scope_id,goal_id)=($1,$2)`, [...keys, canonicalDigest({ path, phase }), phase]);
    }
    const run = { ...tasks[0]!.path, executionRunId: path.goalId + '-run' };
    await sql.query('INSERT INTO v2.executions (scope_id,goal_id,plan_id,task_id,run_id,body) VALUES ($1,$2,$3,$4,$5,$6)',
      [...keys, run.planId, run.taskId, run.executionRunId, { version: 1, path: run, agentId, planDigest: planDigest(plan),
        scopeEpoch: 1, leaseEpoch: 1, state: 'running', sessionId, isolation, invocationId: path.goalId + '-invocation',
        fixRoundId: null, requestedModel: model, servedModel: null }]);
    return plan;
  });
}

// Planning usage settled for the Goal through the production ledger writer.
async function settle(admin: ConnectionPool, path: GoalPath, invocationId: string, input: number, output: number) {
  const reservedAt = '2020-01-02T00:00:00Z';
  const requested = { provider: 'openrouter', family: 'claude', model: 'fixture-model' };
  const invocation: UsageInvocation = { version: 1, invocationId, scope: path.scope, brainId: null,
    work: { kind: 'planning', goalId: path.goalId, planningWorkId: invocationId }, agentRole: 'synthesis', phase: 'plan',
    issueId: null, traceId: invocationId, correlationId: invocationId, costCenterId: 'goal-status',
    billingAccountId: 'goal-status-account', requested, route: 'api', reservedAt };
  const usage = settlement(invocation, { raw: { source: 'provider', eventId: invocationId + '-response', sourceVersion: 'openrouter-chat-v1',
    usage: { input_tokens: input, output_tokens: output } }, served: requested, servedSource: 'provider_reported',
  providerRequestId: invocationId + '-response' }, true);
  await withConnection(admin, async sql => {
    await appendUsage(sql, { version: 1, kind: 'reservation', invocation, recordId: invocationId + '-reservation', recordedAt: reservedAt }, path);
    await appendUsage(sql, usage, path);
  });
}

export async function telegramGoalStatusCases(t: TestContext, { admin, app, journal, session }: GoalStatusDatabase) {
  const verified = await provision(admin, async sql => {
    for (const scope of [organization, { ...organization, workspaceId: gogo.workspaceId }, gogo]) {
      await sql.query('INSERT INTO v2.scopes(root_kind,root_id,workspace,product) VALUES ($1,$2,$3,$4)', scopeParts(scope));
    }
    for (const subject of [owner, stranger]) {
      await sql.query(`INSERT INTO v2.memberships (scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
        VALUES ($1,$2,$3,'owner',1,ARRAY['owner-review']::v2.id[],ARRAY['goal_read'])`, [scopeKey(gogo), subject.principalId, subject.actorId]);
    }
    await seedFixtureIdentity(sql, ownerSession(gogo));
    for (const path of [target, otherTarget]) {
      await storeGrant(sql, { version: 1, kind: 'direct', grantId: path.goalId, revision: 1, revokeEpoch: 0,
        policyVersion: 'policy-1', grantor: owner, grantee: owner, granteeScope: gogo,
        capability: { version: 1, capabilityId: path.goalId, action: 'read', resource: goalResource(path), purpose: 'owner-review',
          exportAllowed: false }, issuedAt: '2020-01-01T00:00:00Z', expiresAt: '2999-01-01T00:00:00Z', delegationAllowed: false },
      ownerSession(gogo));
    }
  }).then(() => resolveFixtureIdentity(app, ownerSession(gogo), journal));
  await provision(admin, async sql => {
    await seedTelegramPollOperator(sql, verified);
    await seedTelegramBinding(sql, 'goal-status-topic', target, reviewRef, route);
    await seedTelegramBinding(sql, 'goal-status-other-topic', otherTarget, reviewRef, otherRoute);
  });
  const plan = await seedGoal(admin, target, owner, 'executing', 'goal-status-builder');
  const otherPlan = await seedGoal(admin, otherTarget, owner, null, 'other-goal-builder');
  await seedGoal(admin, strangerTarget, stranger, null, 'stranger-builder');
  await withConnection(admin, sql => sql.query(`UPDATE v2.goal_heads SET workflow_wait=$3 WHERE (scope_id,goal_id)=($1,$2)`,
    [scopeKey(gogo), target.goalId, { kind: 'question', digest: canonicalDigest('goal-status-question'), epoch: 1, deadlineMs: 4102444800000 }]));
  await settle(admin, target, 'goal-status-usage-a', 1000, 200);
  await settle(admin, target, 'goal-status-usage-b', 500, 100);
  await settle(admin, otherTarget, 'goal-status-usage-other', 9000, 8000);
  await settle(admin, strangerTarget, 'goal-status-usage-stranger', 7000, 6000);
  const directory = await mkdtemp(join(tmpdir(), 'telegram-goal-status-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const publicationLedgerPath = join(directory, 'publish.sqlite');

  const sent: unknown[] = [];
  let revokeOnTopicCheck = false;
  // The roster poller, or the host pilot: no roster, its bot and binding pinned by the deployment.
  let checkedOut = 0;
  const pilotPool: ConnectionPool = {
    async connect() {
      assert.ok(checkedOut < 2, 'pilot poll attempted a third pool checkout');
      checkedOut++;
      try {
        const client = await app.connect();
        return { ...client, query: client.query.bind(client), release(destroy) { checkedOut--; client.release(destroy); } };
      } catch (error) {
        checkedOut--;
        throw error;
      }
    },
    end: () => Promise.resolve(),
  };
  const poller = (mode: 'roster' | 'host', gate = () => Promise.resolve()) => (...updates: unknown[]) => telegramOnce({
    pool: mode === 'host' ? pilotPool : app, journal, deployment: { ...fixtureDeployment, telegramProduct: gogo },
    bot: { ...coordinator, tokenRef: '/fixture/telegram/agent-manager' }, senderSessionId: sessionId, publicationLedgerPath,
    ...(mode === 'roster' ? { roleCatalog: roster } : { host: { gate, verifyBot: () => Promise.resolve(),
      binding: { address: route, path: target, bindingId: 'goal-status-topic', reviewRef } } }),
    pollOperator: { externalId: 'telegram-poll-service', sessionId: 'telegram-poll-service' },
    authority: {
      reviewTelegramProduct: gogo,
      verifyReviewTopic: async (_context, path, sender) => {
        if (revokeOnTopicCheck) {
          // The binding was resolved for this update. Deactivate it before the Goal read runs.
          revokeOnTopicCheck = false;
          await withConnection(admin, sql => sql.query("UPDATE v2.telegram_bindings SET active=false WHERE binding_id='goal-status-topic'"));
        }
        return sameGoal(path, sender.topicId === route.topicId ? target : otherTarget);
      },
      resolvePlanDigests: () => assert.fail('/goal-status must not resolve a command plan'),
      resolveDecision: () => assert.fail('/goal-status must not resolve a command decision'),
      resolveReplan: () => assert.fail('/goal-status must not resolve a replan'),
    },
    intake: emptyGoalIntake, grant: (_context, { resource }) =>
      Promise.resolve({ grantId: resource.resourceId, revision: 1, revokeEpoch: 0 }),
    transportForBot: () => request => {
      if (request.method === 'getUpdates') return Promise.resolve({ status: 200, body: { ok: true, result: updates } });
      sent.push(request.body);
      return Promise.resolve({ status: 200, body: { ok: true, result: { message_id: 123 } } });
    },
  });
  const run = poller('roster');
  const principals = new PrincipalBroker(app, journal, fixtureDeployment, (sender: TelegramAddress) =>
    Promise.resolve({ channel: 'gogo_telegram', externalId: sender.userId, sessionId, telegram: sender }), gogo);
  const routeA: TenantContext = await principals.resolve(route, gogo);
  // The usage reader as the Telegram Owner on route A, for a binding and a Goal.
  const usageFor = (bindingId: string, path: GoalPath, address = route, ref: string | null = reviewRef) => principals.transactions.run(routeA,
    { purpose: 'owner-review', action: 'read' }, async sql => (await sql.query(
      'SELECT v2.read_telegram_goal_usage($1,$2,$3,$4,$5,$6,$7,$8) AS units',
      [bindingId, scopeKey(gogo), path.goalId, address.botId, address.chatId, address.topicId, address.userId, ref])).rows[0]?.units);
  const reported = (value: number) => ({ status: 'reported', value });
  // Admin view of the backends blocked on a lock, by statement text (case-insensitive regular expression).
  const waitForLockWaiter = async (pattern: string) => {
    for (let attempt = 0; attempt < 500; attempt++) {
      const { rows } = await withConnection(admin, sql => sql.query(`SELECT count(*)::int AS waiting FROM pg_stat_activity
        WHERE wait_event_type = 'Lock' AND query ~* $1`, [pattern]));
      if (rows[0]?.waiting === 1) return;
      await delay(20);
    }
    // Name what did wait, so a miss shows where the flow actually stopped.
    const { rows } = await withConnection(admin, sql => sql.query(`SELECT usename, wait_event, left(query, 120) AS query
      FROM pg_stat_activity WHERE wait_event_type = 'Lock'`));
    assert.fail(`no backend waited on a lock for ${pattern}; lock waiters: ${JSON.stringify(rows)}`);
  };
  const counts = z.object({ inbox: z.int(), outbox: z.int(), checkpoints: z.int(), effects: z.int(), ledger: z.int(),
    bindings: z.int(), reads: z.int() });
  const effects = async () => counts.parse((await withConnection(admin, sql => sql.query(`SELECT
    (SELECT count(*)::int FROM v2.inbox) AS inbox, (SELECT count(*)::int FROM v2.outbox) AS outbox,
    (SELECT count(*)::int FROM v2.checkpoints) AS checkpoints, (SELECT count(*)::int FROM v2.effect_receipts) AS effects,
    (SELECT count(*)::int FROM v2.usage_ledger) AS ledger, (SELECT count(*)::int FROM v2.telegram_bindings WHERE active) AS bindings,
    (SELECT count(*)::int FROM v2.policy_decisions WHERE channel='gogo_telegram' AND operation='goal.read') AS reads`))).rows[0]);
  const projection = (path: GoalPath, planId: string, phase: string, blocker: string, agent: string, pr: string, usage: string) => [
    `Goal: ${path.goalId}`, `Giai đoạn: ${phase}`, `Chặn: ${blocker}`, `Plan: ${planId} · revision 1`,
    `Task ${task.path.taskId}: running · agent ${agent}`, pr, `Usage đã settle: ${usage}`].join('\n');
  const projectionA = (pr: string) => projection(target, plan.path.planId, 'executing', 'chờ Owner trả lời', 'goal-status-builder',
    pr, '2 lượt · input 1500 token · output 300 token');
  const expected = projectionA('PR: chưa có');
  let updateId = 501;

  await t.test('#353 the bound Owner reads the real Goal projection through telegramOnce', async () => {
    const before = await effects();
    const update = message('/goal-status@AgentManagerBot', updateId++);
    const batch = await run(update);
    assert.deepEqual(batch.dispositions, [{ updateId: update.update_id, disposition: 'reply', eventId: null,
      reply: { code: 'telegram_command_goal_status', text: expected } }]);
    assert.deepEqual(sent, [{ chat_id: route.chatId, message_thread_id: Number(route.topicId), text: expected }]);
    assert.deepEqual((await run(update)).dispositions, [{ updateId: update.update_id, disposition: 'reply', eventId: null }]);
    assert.equal(sent.length, 1);
    // One goal.read for the projection, one for the fence that re-locks the binding while the reply is sent.
    assert.deepEqual(await effects(), { ...before, reads: before.reads + 2 });
  });

  await t.test('#353 each Topic reads only its own Goal', async () => {
    const update = message('@AgentManagerBot /goal-status', updateId++, { message_thread_id: Number(otherRoute.topicId) });
    const batch = await run(update);
    const text = projection(otherTarget, otherPlan.path.planId, 'intake', 'không', 'other-goal-builder', 'PR: chưa có',
      '1 lượt · input 9000 token · output 8000 token');
    assert.deepEqual(batch.dispositions, [{ updateId: update.update_id, disposition: 'reply', eventId: null,
      reply: { code: 'telegram_command_goal_status', text } }]);
    assert.deepEqual(sent.at(-1), { chat_id: route.chatId, message_thread_id: Number(otherRoute.topicId), text });
    const replied = z.object({ text: z.string() }).parse(sent.at(-1)).text;
    for (const leaked of [target.goalId, strangerTarget.goalId, 'goal-status-builder', 'stranger-builder', '1500', '7000', pull.url]) {
      assert.ok(!replied.includes(leaked), leaked);
    }
  });

  await t.test('#353 the host pilot shows the confirmed PR from its publish ledger', async subtest => {
    // The host pilot is commissioned only for an Owner with purposes command + owner-review and privileges
    // command + goal_read (tools/g5-pilot-telegram-binding.ts): after the reply its poll relays queued review cards,
    // whose fence and Goal-owner read run under that command membership.
    const membership = (purposes: string[], privileges: string[]) => withConnection(admin, sql => sql.query(
      'UPDATE v2.memberships SET purposes=$3::v2.id[],privileges=$4 WHERE scope_id=$1 AND principal_id=$2',
      [scopeKey(gogo), owner.principalId, purposes, privileges]));
    await membership(['command', 'owner-review'], ['command', 'goal_read']);
    subtest.after(() => membership(['owner-review'], ['goal_read']));
    // Seeded here so a fixture error fails this case only.
    await seedPublication(admin, target, plan.path.planId);
    writeLedger(publicationLedgerPath);
    const before = await effects();
    const update = message('/goal-status@AgentManagerBot', updateId++);
    const batch = await poller('host')(update);
    const text = projectionA(`PR: #${pull.number} ${pull.url} · head ${pull.sha}`);
    assert.deepEqual(batch.dispositions, [{ updateId: update.update_id, disposition: 'reply', eventId: null,
      reply: { code: 'telegram_command_goal_status', text } }]);
    assert.deepEqual(sent.at(-1), { chat_id: route.chatId, message_thread_id: Number(route.topicId), text });
    const afterReply = await effects();
    assert.deepEqual(afterReply, { ...before, reads: before.reads + 2 });

    // Acquire an exclusive binding lock at the host check after the next projection commits.
    const sends = sent.length;
    await withConnection(session(), async holder => {
      await holder.query('BEGIN');
      let closed = false;
      let locked = false;
      const gate = async () => {
        if (closed) throw new Error('telegram_gate_closed');
        if (!locked && (await effects()).reads === afterReply.reads + 1) {
          await holder.query("SELECT 1 FROM v2.telegram_bindings WHERE binding_id='goal-status-topic' FOR UPDATE");
          locked = true;
        }
      };
      const polled = poller('host', gate)(message('/goal-status@AgentManagerBot', updateId++));
      try {
        await Promise.race([waitForLockWaiter('^SELECT v2\\.lock_telegram_binding_for_read'), polled.then(() => assert.fail('fence did not wait'))]);
        assert.ok(locked);
        closed = true;
      } finally {
        await holder.query('ROLLBACK');
        await Promise.allSettled([polled]);
      }
      assert.equal(sent.length, sends);
      await assert.rejects(polled, { message: 'telegram_gate_closed' });
    });
  });

  await t.test('#353 a wrong sender, Topic, role bot or argument is refused with zero effect', async () => {
    const before = await effects();
    const sends = sent.length;
    const { from } = v1ReviewCommand.message;
    const refused = [
      message('/goal-status@AgentManagerBot', updateId++, { from: { ...from, id: from.id + 1 } }),
      message('/goal-status@AgentManagerBot', updateId++, { message_thread_id: Number(route.topicId) + 1 }),
      message('/goal-status@DevBot', updateId++),
      message(`/goal-status@AgentManagerBot ${otherTarget.goalId}`, updateId++),
    ];
    const batch = await run(...refused);
    assert.deepEqual(batch.dispositions, refused.map(update => ({ updateId: update.update_id, disposition: 'rejected', eventId: null })));
    assert.equal(sent.length, sends);
    assert.deepEqual(await effects(), before);
  });

  await t.test('#353 the usage reader returns only the bound Goal settlements, and app reads see no usage rows', async () => {
    const direct = await principals.transactions.run(routeA, { purpose: 'owner-review', action: 'read' }, async sql => ({
      reservations: (await sql.query('SELECT goal_id FROM v2.usage_reservations')).rows,
      ledger: (await sql.query('SELECT invocation_id FROM v2.usage_ledger')).rows,
    }));
    assert.deepEqual(direct, { reservations: [], ledger: [] });
    assert.deepEqual(await usageFor('goal-status-topic', target), [
      { inputTokens: reported(1000), outputTokens: reported(200) }, { inputTokens: reported(500), outputTokens: reported(100) }]);
    // Route A cannot use its binding for another Goal, nor another Topic's binding.
    assert.equal(await usageFor('goal-status-topic', otherTarget), null);
    assert.equal(await usageFor('goal-status-other-topic', otherTarget), null);
    assert.equal(await usageFor('goal-status-other-topic', otherTarget, otherRoute), null);
  });

  await t.test('intake NULL matches only the exact active read route and never authorizes a command', async () => {
    const bindingId = 'g5-telegram-intake-goal-' + 'c'.repeat(64);
    const lock = (ref: string | null, command = false) => principals.transactions.run(routeA,
      { purpose: 'owner-review', action: 'read' }, async sql => (await sql.query(command
        ? 'SELECT v2.lock_telegram_binding($1,$2,$3,$4,$5,$6,$7,$8) AS active'
        : 'SELECT v2.lock_telegram_binding_for_read($1,$2,$3,$4,$5,$6,$7,$8) AS active',
      [bindingId, scopeKey(gogo), target.goalId, route.botId, route.chatId, route.topicId, route.userId, ref])).rows[0]?.active);
    const expectedUnits = await usageFor('goal-status-topic', target);
    await withConnection(admin, sql => sql.query(
      "UPDATE v2.telegram_bindings SET binding_id=$1,review_ref=NULL WHERE binding_id='goal-status-topic'", [bindingId]));
    try {
      assert.equal(await lock(null), true);
      // Grant command privilege temporarily to isolate the command lock's review requirement.
      await withConnection(admin, sql => sql.query(
        "UPDATE v2.memberships SET privileges=ARRAY['goal_read','command'] WHERE scope_id=$1 AND principal_id=$2",
        [scopeKey(gogo), owner.principalId]));
      try {
        assert.equal(await lock(null, true), false);
      } finally {
        await withConnection(admin, sql => sql.query(
          "UPDATE v2.memberships SET privileges=ARRAY['goal_read'] WHERE scope_id=$1 AND principal_id=$2",
          [scopeKey(gogo), owner.principalId]));
      }
      assert.equal(await lock(reviewRef), false);
      assert.deepEqual(await usageFor(bindingId, target, route, null), expectedUnits);
      assert.equal(await usageFor(bindingId, otherTarget, route, null), null);
      assert.equal(await usageFor(bindingId, target, otherRoute, null), null);
      assert.equal(await usageFor(bindingId, target), null);
      for (const reader of ['lock_telegram_binding_for_read', 'read_telegram_goal_usage']) {
        await assert.rejects(principals.transactions.run(routeA, { purpose: 'owner-review', action: 'read' }, async sql => {
          await sql.query("SELECT set_config('v2.policy',$1,true)", [canonicalDigest('stale-policy')]);
          await sql.query(`SELECT v2.${reader}($1,$2,$3,$4,$5,$6,$7,$8)`,
            [bindingId, scopeKey(gogo), target.goalId, route.botId, route.chatId, route.topicId, route.userId, null]);
        }), { code: '42501' });
      }
    } finally {
      await withConnection(admin, sql => sql.query(
        "UPDATE v2.telegram_bindings SET binding_id='goal-status-topic',review_ref=$2 WHERE binding_id=$1", [bindingId, reviewRef]));
    }
    assert.equal(await usageFor('goal-status-topic', target, route, null), null);
  });

  await t.test('#353 a rebind after the read and before the send stops the reply', async () => {
    const before = await effects();
    const sends = sent.length;
    const update = message('/goal-status@AgentManagerBot', updateId++);
    let rebind: Promise<unknown> | undefined;
    // The admin pool has one connection: the hold and the rebind each need their own session.
    const [holder, rebinder] = [session(), session()];
    const batch = await withConnection(holder, async hold => {
      // Hold the Goal read after it has locked its binding, queue the rebind of its Topic behind that lock, then release.
      // plan_tasks is read only by the task step of the read. Not usage_ledger: policy_decisions has a deferred FK to it
      // (0076), so the commit of the earlier goal-status allow already waits on that table, before the read starts.
      await hold.query('BEGIN');
      await hold.query('LOCK TABLE v2.plan_tasks IN ACCESS EXCLUSIVE MODE');
      const polled = run(update);
      try {
        // The Goal read blocks on its task step, after it locked the binding.
        await waitForLockWaiter('v2\\.plan_tasks');
        rebind = withConnection(rebinder, async sql => {
          await sql.query('BEGIN');
          await sql.query("UPDATE v2.telegram_bindings SET active=false WHERE binding_id='goal-status-topic'");
          await seedTelegramBinding(sql, 'goal-status-rebound', otherTarget, reviewRef, route);
          await sql.query('COMMIT');
        });
        await waitForLockWaiter('UPDATE v2\\.telegram_bindings');
      } catch (error) {
        await hold.query('COMMIT');
        await Promise.allSettled([polled, rebind]);
        throw error;
      }
      await hold.query('COMMIT');
      return polled;
    });
    await rebind;
    assert.deepEqual(batch.dispositions, [{ updateId: update.update_id, disposition: 'blocked_before_send', eventId: null }]);
    assert.equal(sent.length, sends, 'the reply of the old Goal must not reach the rebound Topic');
    assert.deepEqual(await effects(), { ...before, reads: before.reads + 2 });
    // Restore the Topic to the first Goal for the remaining cases.
    await withConnection(admin, async sql => {
      await sql.query("UPDATE v2.telegram_bindings SET active=false WHERE binding_id='goal-status-rebound'");
      await sql.query("UPDATE v2.telegram_bindings SET active=true WHERE binding_id='goal-status-topic'");
    });
  });

  await t.test('#353 a binding revoked between resolve and read is refused with zero effect', async () => {
    const before = await effects();
    const sends = sent.length;
    revokeOnTopicCheck = true;
    const update = message('/goal-status@AgentManagerBot', updateId++);
    assert.deepEqual((await run(update)).dispositions, [{ updateId: update.update_id, disposition: 'rejected', eventId: null }]);
    assert.equal(revokeOnTopicCheck, false);
    assert.equal(sent.length, sends);
    assert.deepEqual(await effects(), { ...before, bindings: before.bindings - 1 });
    const later = message('/goal-status@AgentManagerBot', updateId++);
    assert.deepEqual((await run(later)).dispositions, [{ updateId: later.update_id, disposition: 'rejected', eventId: null }]);
    assert.equal(sent.length, sends);
    // The usage reader refuses the revoked route as well.
    assert.equal(await usageFor('goal-status-topic', target), null);
  });
}
