import { unusedKeyCustody } from '../../fixtures/key-custody.ts';
import type { Client } from '@temporalio/client';
import { z } from 'zod';
import { canonicalDigest, sha256 } from '../../../src/contracts/digests.ts';
import type { TenantContext } from '../../../src/contracts/identity.ts';
import { OPERATION_REGISTRY, rolePolicyDigest } from '../../../src/contracts/policy.ts';
import { telegramOnce } from '../../../src/entry/telegram.ts';
import { telegramProductionLanes } from '../../../src/entry/telegram-production.ts';
import { provisionedGrant, TelegramProductionConfigSchema, telegramProductionRoute } from '../../../src/entry/telegram-production-config.ts';
import type { TelegramProductionHost } from '../../../src/entry/telegram-production-config.ts';
import { workflowKey } from '../../../src/persistence/commands.ts';
import { scopeKey, withConnection } from '../../../src/persistence/postgres.ts';
import type { ConnectionPool, DenialAuthority } from '../../../src/persistence/postgres.ts';
import { telegramIntakeGoalPath } from '../../../src/persistence/telegram-intake.ts';
import type { TelegramBotTransport } from '../../../src/telegram/get-updates.ts';
import { opaqueWorkflowId } from '../../../src/temporal/wire.ts';
import { gogo } from '../../contracts/fixtures.ts';
import { address } from '../../fixtures/telegram-review.ts';
import { fixtureDeployment, provision } from '../pg-fixture.ts';
import { commissionTelegramIntakeEvidence } from '../telegram-intake-evidence.ts';
import { seedTelegramPollOperator } from '../telegram-long-poll.ts';

// One Telegram update in the bound intake chat, from the Owner, in a Topic.
export const telegramText = (updateId: number, body: string, topicId: number, overrides: Record<string, unknown> = {}) => ({
  update_id: updateId, message: { message_id: updateId, date: 1_766_448_000 + updateId, text: body,
    from: { id: Number(address.userId), is_bot: false }, chat: { id: Number(address.chatId) }, message_thread_id: topicId,
    is_topic_message: true, ...overrides } });

// TGP-P1 (#574): the production Telegram lane on one database, reusable by the lane, publish, I6 and Temporal cases. The
// intake route, the Owner's identity binding and the poll operator are provisioned; the Product's intake Brain, key and
// readers are commissioned (the lane writes the evidence itself). Telegram and Temporal are faked: `pending` is the next
// getUpdates batch, `temporal.down` makes signalWithStart fail, `sent` and `starts` record what the lane did.
export async function telegramProductionLaneFixture(admin: ConnectionPool, app: ConnectionPool, journal: DenialAuthority,
  owner: TenantContext, readerTag = 'pg-lane') {
  const config = TelegramProductionConfigSchema.parse({
    profile: 'telegram-production', environmentId: fixtureDeployment.environmentId, scope: gogo, rolePolicy: fixtureDeployment.rolePolicy,
    pins: { policyDigest: rolePolicyDigest(fixtureDeployment.rolePolicy), registryDigest: canonicalDigest(OPERATION_REGISTRY) },
    bot: { botId: address.botId, username: 'ProjectBot', tokenRef: '/fixture/telegram/project' },
    intake: { chatId: address.chatId, ownerUserId: address.userId, repository: 'GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2-sandbox',
      baseRef: 'main', allowedPaths: ['src', 'test'] },
    senderSessionId: 'tg-intake-owner',
    database: { appDsnFile: '/fixture/custody/app.dsn', login: 'gogo_telegram_app', name: 'gogo_production' },
    temporal: { address: '127.0.0.1:7233', namespace: 'gogo-telegram-production', controlBuildId: 'control-1', reasoningBuildId: 'reasoning-1' },
    journal: { directory: '/fixture/custody/journal', witness: '/fixture/custody/witness.json', keyFile: '/fixture/custody/journal.key' },
    gateFile: '/fixture/custody/gate', credentialRoot: '/fixture/custody/credentials', grantsFile: '/fixture/custody/grants.json',
    custodyRoot: '/fixture/custody', g5CustodyRoots: ['/fixture/g5'], forbiddenRoots: ['/fixture/share'], pollIntervalMs: 1000, relayIntervalMs: 1000,
  });
  const route = telegramProductionRoute(config);
  await provision(admin, async sql => {
    await seedTelegramPollOperator(sql, owner);
    const { actorId, principalId } = owner.principal.subject;
    await sql.query(`INSERT INTO v2.identity_bindings (channel,external_digest,actor_id,scope_id,principal_id,epoch,active)
      VALUES ('gogo_telegram',$1,$2,$3,$4,$5,true) ON CONFLICT DO NOTHING`,
    [sha256(route.ownerUserId), actorId, scopeKey(gogo), principalId, owner.scopeEpoch]);
    await sql.query(`INSERT INTO v2.telegram_intake_routes
      (route_id,environment_id,bot_id,chat_id,scope_id,owner_user_id,repository,base_ref,allowed_paths) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
    [route.routeId, fixtureDeployment.environmentId, route.botId, route.chatId, scopeKey(gogo), route.ownerUserId, route.repository,
      route.baseRef, route.allowedPaths]);
  });
  let pending: unknown[] = [];
  const temporal = { down: true };
  const sent: { message_thread_id: number; text: string }[] = [];
  const starts: string[] = [];
  // The start input of each accepted signalWithStart (the production lane pins `planning: 'claimed'`).
  const startArgs: unknown[] = [];
  const transport: TelegramBotTransport = request => {
    if (request.method === 'getUpdates') return Promise.resolve({ status: 200, body: { ok: true, result: pending } });
    sent.push(request.body as { message_thread_id: number; text: string });
    return Promise.resolve({ status: 200, body: { ok: true, result: { message_id: 900 + sent.length } } });
  };
  const client = { connection: { withDeadline: (_deadline: number, work: () => Promise<unknown>) => work() },
    workflow: { signalWithStart: (_type: unknown, options: { workflowId: string; args: unknown[] }) => {
      if (temporal.down) return Promise.reject(new Error('fixture_temporal_unavailable'));
      starts.push(options.workflowId);
      startArgs.push(...options.args);
      return Promise.resolve();
    } } } as unknown as Client;
  // No provisioned status grant: goal-status is denied for every Goal on this lane.
  const grant = provisionedGrant(config, () => Promise.resolve(Buffer.from(JSON.stringify({ version: 1, grants: [] }))));
  const host: TelegramProductionHost = { config, route, bot: config.bot, pool: app, journal, transport, client, grant,
    verifyBot: () => Promise.resolve(), gate: () => Promise.resolve(),
    pollOperator: { externalId: 'telegram-poll-service', sessionId: 'telegram-poll-service' }, keyCustody: unusedKeyCustody,
    close: () => Promise.resolve() };
  const intakeCommission = await commissionTelegramIntakeEvidence(admin, gogo, owner.principal.subject, readerTag, route);
  const { once, lane } = telegramProductionLanes(host, { control: intakeCommission.control });
  const run = (updates: unknown[]) => {
    pending = updates;
    return telegramOnce(once);
  };
  const goal = (topic: number) => telegramIntakeGoalPath(fixtureDeployment.environmentId, route, String(topic));
  const workflow = (topic: number) => opaqueWorkflowId(workflowKey(fixtureDeployment.environmentId, goal(topic)));
  const state = () => withConnection(admin, async sql => z.object({ goals: z.int(), bindings: z.int(), behind: z.array(z.string()).nullable() })
    .parse((await sql.query(`SELECT (SELECT count(*)::int FROM v2.goals WHERE goal_id LIKE 'tg-%') AS goals,
      (SELECT count(*)::int FROM v2.telegram_bindings WHERE binding_id ~ '^g5-telegram-intake-goal-') AS bindings,
      (SELECT json_agg(h.goal_id ORDER BY h.goal_id) FROM v2.goal_heads h
        WHERE h.goal_id LIKE 'tg-%' AND h.workflow_wake_sequence < h.sequence) AS behind`)).rows[0]));
  return { config, route, run, relay: () => lane.relay(), temporal, sent, starts, startArgs, goal, workflow, state, intakeCommission };
}
