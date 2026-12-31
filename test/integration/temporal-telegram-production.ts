import { unusedKeyCustody } from '../fixtures/key-custody.ts';
import assert from 'node:assert/strict';
import type { TestContext } from 'node:test';
import { z } from 'zod';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import { OPERATION_REGISTRY, rolePolicyDigest } from '../../src/contracts/policy.ts';
import { workflowKey } from '../../src/persistence/commands.ts';
import { genesis } from '../../src/persistence/journal.ts';
import { postgresPool, scopeKey, withConnection } from '../../src/persistence/postgres.ts';
import { telegramIntakeGoalPath } from '../../src/persistence/telegram-intake.ts';
import type { TelegramBotTransport } from '../../src/telegram/get-updates.ts';
import { opaqueWorkflowId, workflowQueues } from '../../src/temporal/wire.ts';
import { gogo } from '../contracts/fixtures.ts';
import { address } from '../fixtures/telegram-review.ts';
import { fixtureDeployment, provision } from './pg-fixture.ts';
import { commissionTelegramIntakeEvidence, intakeEvidenceState } from './telegram-intake-evidence.ts';
import { namespace } from './temporal-fixture.ts';
import type { TemporalTopology } from './temporal-topology.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import { seedTelegramPollOperator } from './telegram-long-poll.ts';

// Its own Owner user id: the lifecycle suite's fixtures never bind it.
const caseOwnerUserId = '7574001';
const text = (updateId: number, body: string, topicId: number) => ({ update_id: updateId, message: { message_id: updateId,
  date: 1_766_448_000 + updateId, text: body, from: { id: Number(caseOwnerUserId), is_bot: false }, chat: { id: Number(address.chatId) },
  message_thread_id: topicId, is_topic_message: true } });

// TGP-P1 (#574) F-08: the production lane against real PostgreSQL and a real Temporal frontend; only the Bot API is
// faked. Two crash windows: the process dies after the Goal commit and before Temporal sees the start, and after
// Temporal accepted the start but before PostgreSQL recorded the wake. Either way the relay leaves exactly one
// workflow execution per Goal, with the Goal's own workflow ID, on the profile's control queue.
// The frontend is the suite's current endpoint: earlier lifecycle cases restart the server.
export async function telegramProductionTemporalCase(t: TestContext, topology: TemporalTopology, ownerContext: TenantContext,
  endpoint: TemporalTopology['first']) {
  const [{ Client }, { telegramOnce }, { telegramProductionLanes }, { provisionedGrant, TelegramProductionConfigSchema, telegramProductionRoute }] =
    await Promise.all([import('@temporalio/client'), import('../../src/entry/telegram.ts'), import('../../src/entry/telegram-production.ts'),
      import('../../src/entry/telegram-production-config.ts')]);
  const config = TelegramProductionConfigSchema.parse({
    profile: 'telegram-production', environmentId: fixtureDeployment.environmentId, scope: gogo, rolePolicy: fixtureDeployment.rolePolicy,
    pins: { policyDigest: rolePolicyDigest(fixtureDeployment.rolePolicy), registryDigest: canonicalDigest(OPERATION_REGISTRY) },
    bot: { botId: address.botId, username: 'ProjectBot', tokenRef: '/fixture/telegram/project' },
    intake: { chatId: address.chatId, ownerUserId: caseOwnerUserId, repository: 'GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2-sandbox',
      baseRef: 'main', allowedPaths: ['src', 'test'] },
    senderSessionId: 'tg-intake-owner',
    database: { appDsnFile: '/fixture/custody/app.dsn', login: 'gogo_telegram_app', name: 'gogo_production' },
    temporal: { address: endpoint.address, namespace, controlBuildId: 'control-1', reasoningBuildId: 'reasoning-1' },
    journal: { directory: '/fixture/custody/journal', witness: '/fixture/custody/witness.json', keyFile: '/fixture/custody/journal.key' },
    gateFile: '/fixture/custody/gate', credentialRoot: '/fixture/custody/credentials', grantsFile: '/fixture/custody/grants.json',
    custodyRoot: '/fixture/custody', g5CustodyRoots: ['/fixture/g5'], forbiddenRoots: ['/fixture/share'],
    pollIntervalMs: 1000, relayIntervalMs: 1000,
  });
  const route = telegramProductionRoute(config);
  const owner = { actorId: 'tg-production-owner', principalId: 'tg-production-owner' };
  await provision(topology.admin, async sql => {
    await seedTelegramPollOperator(sql, ownerContext);
    await sql.query(`INSERT INTO v2.memberships (scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
      VALUES ($1,$2,$3,'owner',$4,ARRAY['command','jobs','planning','owner-review']::v2.id[],ARRAY['read','goal_read','command','jobs'])`,
    [scopeKey(gogo), owner.principalId, owner.actorId, ownerContext.scopeEpoch]);
    await sql.query(`INSERT INTO v2.identity_bindings (channel,external_digest,actor_id,scope_id,principal_id,epoch,active)
      VALUES ('gogo_telegram',$1,$2,$3,$4,$5,true)`, [sha256(route.ownerUserId), owner.actorId, scopeKey(gogo), owner.principalId,
      ownerContext.scopeEpoch]);
    await sql.query(`INSERT INTO v2.telegram_intake_routes
      (route_id,environment_id,bot_id,chat_id,scope_id,owner_user_id,repository,base_ref,allowed_paths) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
    [route.routeId, fixtureDeployment.environmentId, route.botId, route.chatId, scopeKey(gogo), route.ownerUserId, route.repository,
      route.baseRef, route.allowedPaths]);
  });
  const pool = postgresPool(topology.app, 4);
  t.after(() => pool.end());
  // Crash windows, one shot each: 'before' fails ahead of the frontend; 'after' fails once the frontend accepted.
  let crash: 'before' | 'after' | undefined;
  const client = new Client({ connection: endpoint.connection, namespace, interceptors: { workflow: [{
    async signalWithStart(input, next) {
      const window = crash;
      crash = undefined;
      if (window === 'before') throw new Error('fixture_crash_before_start');
      const started = await next(input);
      if (window === 'after') throw new Error('fixture_crash_after_start');
      return started;
    },
  }] } });
  let pending: unknown[] = [];
  const sent: unknown[] = [];
  const transport: TelegramBotTransport = request => {
    if (request.method === 'getUpdates') return Promise.resolve({ status: 200, body: { ok: true, result: pending } });
    sent.push(request.body);
    return Promise.resolve({ status: 200, body: { ok: true, result: { message_id: 900 + sent.length } } });
  };
  const host = { config, route, bot: config.bot, pool, journal: { head: () => Promise.resolve(genesis) },
    transport, client, grant: provisionedGrant(config, () => Promise.resolve(Buffer.from('{"version":1,"grants":[]}'))),
    verifyBot: () => Promise.resolve(), gate: () => Promise.resolve(),
    pollOperator: { externalId: 'telegram-poll-service', sessionId: 'telegram-poll-service' }, keyCustody: unusedKeyCustody,
    close: () => Promise.resolve() };
  // TGP-P1b: commissioned intake Brain, key and readers; the lane writes each request's direct evidence itself.
  const commissioned = await commissionTelegramIntakeEvidence(topology.admin, gogo, owner, 'temporal-lane', route);
  const { once, lane } = telegramProductionLanes(host, { control: commissioned.control }, client);
  const run = (updates: unknown[]) => {
    pending = updates;
    return telegramOnce(once);
  };
  const goal = (topic: number) => telegramIntakeGoalPath(fixtureDeployment.environmentId, route, String(topic));
  const workflowId = (topic: number) => opaqueWorkflowId(workflowKey(fixtureDeployment.environmentId, goal(topic)));
  const behind = () => withConnection(topology.admin, async sql => z.array(z.object({ goal_id: z.string() })).parse((await sql.query(
    `SELECT goal_id FROM v2.goal_heads WHERE goal_id = ANY($1::text[]) AND workflow_wake_sequence < sequence ORDER BY goal_id`,
    [[goal(501).goalId, goal(503).goalId]])).rows).map(row => row.goal_id));
  const execution = async (topic: number) => {
    const described = await client.workflow.getHandle(workflowId(topic)).describe();
    assert.equal(described.status.name, 'RUNNING');
    assert.equal(described.taskQueue, workflowQueues(fixtureDeployment.environmentId, gogo).control);
    return described.runId;
  };

  // Window 1: the Goal commits and its ACK is sent, but Temporal never saw the start.
  crash = 'before';
  assert.deepEqual((await run([text(1, '/goal-new@ProjectBot Thêm validation cho input', 501)])).dispositions
    .map(({ disposition }) => disposition), ['reply']);
  assert.deepEqual(await behind(), [goal(501).goalId]);
  await assert.rejects(client.workflow.getHandle(workflowId(501)).describe());
  assert.deepEqual(await lane.relay(), { checked: 1, woken: 1 });
  const first = await execution(501);
  assert.deepEqual(await behind(), []);

  // Window 2: Temporal accepts the start, then the process dies before PostgreSQL records the wake.
  crash = 'after';
  await run([text(2, 'Thêm regression test cho validation', 503)]);
  assert.deepEqual(await behind(), [goal(503).goalId]);
  const second = await execution(503);
  assert.deepEqual(await lane.relay(), { checked: 2, woken: 2 });
  assert.deepEqual(await behind(), []);
  // The relay signalled the running execution: still one run per Goal.
  assert.equal(await execution(503), second);
  assert.equal(await execution(501), first);

  // Redelivery and further passes start nothing new.
  await run([text(2, 'Thêm regression test cho validation', 503)]);
  await lane.relay();
  assert.equal(await execution(501), first);
  assert.equal(await execution(503), second);
  assert.equal(sent.length, 2, 'one ACK per request');
  // TGP-P1b: across both crash windows and the redelivery, each Goal has exactly one direct intake ref.
  for (const topic of [501, 503]) {
    assert.deepEqual(await intakeEvidenceState(topology.admin, goal(topic)), { sources: 1, documents: 1, source_acl: 1, document_acl: 1,
      artifacts: 1, bindings: 1, inputs: 1, directs: 1, far: true, pending: 0 });
  }
  t.diagnostic(JSON.stringify({ executions: 2 }));
}
